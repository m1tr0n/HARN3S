#!/usr/bin/env node
// The global harness, Claude Code entry point (DECISIONS 2026-09-24). Installed by
// `npm run harness:global` into ~/.agent-harness/ and wired in the user settings
// (~/.claude/settings.json), so every project opened in Claude Code gets it.
//
// A project that wires its own hooks in `.claude/settings.json`
// is left entirely to them: this file then prints `{}` and does nothing, because
// Claude Code runs user and project hooks together and every refusal and note
// would otherwise come twice.
//
//   guard-command  PreToolUse Bash|Monitor|PowerShell — the same refusals as the Antigravity entry point
//   guard-read     PreToolUse Read|Grep|Glob        — refuses secret files
//   guard-write    PreToolUse Write|Edit|MultiEdit  — refuses out-of-workspace, .git/hooks, secret & unapproved protected writes
//   start          SessionStart                     — handoff note (shared pointer with Antigravity) + branch
//   stop           Stop                             — refreshes the pointer
//
// Claude Code's contract: a refusal is `hookSpecificOutput.permissionDecision: "deny"`;
// `{}` lets the tool run. Any failure here prints `{}` — a broken global guard must
// not stop work in every project on the machine.
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, trackSessionAnomaly } from "./audit.mjs";
import {
  FAIL_CLOSED_REASON,
  REFUSAL_RULES,
  SECRET_READ,
  classifyCommandRefusal,
  classifyWriteContent,
  classifyWriteRefusal,
  classifyWriteSyntax,
  extractReadCandidates,
  gitLine,
  grepOverSecretTree,
  grepTreeReason,
  handoff,
  isSecretPath,
  loadProtectedPaths,
  pendingDecisionText,
  powerShellOpaqueExec,
  powerShellSandboxRewrite,
  reasonFor,
  sandboxRequirementFor,
  sandboxWrapDisabled,
  sandboxWrapDisabledReason,
} from "./core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const denyRaw = (reason) => ({
  hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason },
});
const deny = (why) => denyRaw(reasonFor(why));
const PRE_TOOL = new Set(["guard-command", "guard-read", "guard-write"]);
const CLAUDE_GUARD_MATCHERS = {
  "guard-command": { re: /\b(?:Bash|Monitor|PowerShell)\b/i, hint: "guard-bash" },
  "guard-read": { re: /\b(?:Read|Grep|Glob)\b/i, hint: "guard-read" },
  "guard-write": { re: /\b(?:Write|Edit|MultiEdit)\b/i, hint: "guard-docs" },
};

function workspaceOf(input) {
  const p = input?.cwd || process.env.CLAUDE_PROJECT_DIR || input?.workspacePaths?.[0];
  return p ? path.resolve(String(p)) : null;
}

function safeAudit(event, ws) {
  try {
    appendHookAudit(event, ws);
  } catch {}
}

function safeAnomaly(ws, sessionId, event) {
  try {
    return trackSessionAnomaly(ws, sessionId, event);
  } catch {
    return null;
  }
}

/** The sandbox rewrite is POSIX `bash -c '…'`; PowerShell cannot run it, so such a command is refused instead. */
export const SANDBOX_SHELL_UNSUPPORTED = "SANDBOX_SHELL_UNSUPPORTED";
export const sandboxShellUnsupported = (toolName) => /^PowerShell$/i.test(String(toolName ?? ""));
export const sandboxShellReason = (why) =>
  `this command must run in the harness sandbox (${why}), whose wrapper is a POSIX shell the PowerShell tool cannot run; run it through the Bash tool instead, where it is sandboxed automatically`;

/** Claude Code matcher semantics: empty or `*` matches every tool, otherwise a case-sensitive full-match regex. */
export function matcherCovers(matcher, toolName) {
  const m = String(matcher ?? "").trim();
  if (!m || m === "*") return true;
  try {
    return new RegExp(`^(?:${m})$`).test(String(toolName));
  } catch {
    return m.split("|").includes(String(toolName));
  }
}

/**
 * True when the project's own Claude Code settings wire matching guard hooks; the global layer then stands aside.
 * With `toolName`, the project's guard must also cover that tool: a project still matching only `Bash` does not
 * guard `Monitor` or `PowerShell`, so the global guard keeps them.
 */
export function projectHarness(ws, hook = null, toolName = null) {
  if (!ws) return false;
  for (const f of ["settings.json", "settings.local.json"]) {
    let s;
    try {
      s = JSON.parse(readFileSync(path.join(ws, ".claude", f), "utf8"));
    } catch {
      continue;
    }
    const hooks = s?.hooks;
    if (!hooks || typeof hooks !== "object") continue;
    const hasPreGuard = (guardKey) => {
      const spec = CLAUDE_GUARD_MATCHERS[guardKey];
      const groups = Array.isArray(hooks.PreToolUse) ? hooks.PreToolUse : [];
      return groups.some(
        (g) =>
          Array.isArray(g?.hooks) &&
          g.hooks.some((h) => h?.command) &&
          (spec.re.test(String(g?.matcher ?? "")) ||
            g.hooks.some((h) => String(h.command).includes(spec.hint) || String(h.command).includes(guardKey))) &&
          (toolName == null || matcherCovers(g?.matcher, toolName))
      );
    };
    if (hook === "guard-command" || hook === "guard-read" || hook === "guard-write") {
      if (hasPreGuard(hook)) return true;
      continue;
    }
    if (hook === "start") {
      if (Array.isArray(hooks.SessionStart) && hooks.SessionStart.some((g) => Array.isArray(g?.hooks) && g.hooks.some((h) => h?.command))) {
        return true;
      }
      continue;
    }
    if (hook === "stop") {
      if (Array.isArray(hooks.Stop) && hooks.Stop.some((g) => Array.isArray(g?.hooks) && g.hooks.some((h) => h?.command))) {
        return true;
      }
      continue;
    }
    if (Object.keys(CLAUDE_GUARD_MATCHERS).some(hasPreGuard)) return true;
  }
  return false;
}

const handoffInput = (event, input) => ({
  hook_event_name: event,
  session_id: input?.session_id ?? null,
  transcript_path: input?.transcript_path ?? null,
  shell: "claude-code",
});

/** New text a write would put into the file (Write content, Edit new_string, MultiEdit edits). */
const newTextsOf = (inp) => [inp?.content, inp?.new_string, ...(Array.isArray(inp?.edits) ? inp.edits.map((e) => e?.new_string) : [])].filter((t) => typeof t === "string");

export function handle(hook, input) {
  const t0 = performance.now();
  if (PRE_TOOL.has(hook) && (!input || typeof input !== "object" || Array.isArray(input))) {
    safeAudit({ hook, shell: "claude-code", tool: hook, decision: "deny", reason: FAIL_CLOSED_REASON, durationMs: performance.now() - t0 }, process.cwd());
    return denyRaw(FAIL_CLOSED_REASON);
  }
  const ws = workspaceOf(input);
  if (projectHarness(ws, hook, PRE_TOOL.has(hook) ? input?.tool_name ?? null : null)) return {};
  const auditRoot = ws || process.cwd();
  const sessionId = input?.session_id ?? "default";
  const toolName = String(input?.tool_name ?? hook);
  switch (hook) {
    case "guard-command": {
      const command = String(input?.tool_input?.command ?? "");
      const protectedPaths = ws ? loadProtectedPaths(ws) : [];
      const refusal = classifyCommandRefusal(command, { protectedPaths, root: ws });
      if (refusal) {
        const anomaly = safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "deny", command });
        safeAudit({ session: sessionId, shell: "claude-code", hook, tool: toolName, decision: "deny", ruleId: refusal.ruleId, reason: refusal.reason, command, durationMs: performance.now() - t0 }, auditRoot);
        const res = deny(refusal.reason);
        if (anomaly?.warning) res.hookSpecificOutput.permissionDecisionReason = `${res.hookSpecificOutput.permissionDecisionReason}\n${anomaly.warning}`;
        return res;
      }
      const localSbx = ws ? path.join(ws, "scripts", "sandbox-run.mjs") : null;
      const globalSbx = path.join(process.env.AGENT_HARNESS_HOME || HERE, "sandbox-run.mjs");
      const sandboxScript =
        localSbx && existsSync(localSbx)
          ? "scripts/sandbox-run.mjs"
          : existsSync(globalSbx)
            ? globalSbx.replace(/\\/g, "/")
            : null;
      const cwd = typeof input?.cwd === "string" && input.cwd ? input.cwd : undefined; // audit F20
      const timeoutMs = input?.tool_input?.timeout;
      const psOpaque = sandboxShellUnsupported(toolName) ? powerShellOpaqueExec(command) : null; // fix 19
      const req = (sandboxScript ? sandboxRequirementFor(command, { root: ws, protectedPaths, sandboxScript, cwd, timeoutMs }) : null) ||
        (psOpaque ? { reason: `${psOpaque} requires OS sandbox confinement`, wrappedCommand: null } : null);
      if (req && sandboxWrapDisabled()) { // audit F21: no bare run of a command that needs the sandbox
        const anomaly = safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "deny", command });
        safeAudit({ session: sessionId, shell: "claude-code", hook, tool: toolName, decision: "deny", ruleId: REFUSAL_RULES.SANDBOX_WRAP_DISABLED, reason: req.reason, command, durationMs: performance.now() - t0 }, auditRoot);
        const res = denyRaw(sandboxWrapDisabledReason(req.reason));
        if (anomaly?.warning) res.hookSpecificOutput.permissionDecisionReason = `${res.hookSpecificOutput.permissionDecisionReason}\n${anomaly.warning}`;
        return res;
      }
      // Fix 19: PowerShell's own sandbox form on Linux and macOS; refused on Windows (user-space sandbox only).
      const psWrapped = req && sandboxShellUnsupported(toolName) ? powerShellSandboxRewrite(command, req.wrappedCommand) : null;
      if (req && sandboxShellUnsupported(toolName) && !psWrapped) {
        const anomaly = safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "deny", command });
        safeAudit({ session: sessionId, shell: "claude-code", hook, tool: toolName, decision: "deny", ruleId: SANDBOX_SHELL_UNSUPPORTED, reason: req.reason, command, durationMs: performance.now() - t0 }, auditRoot);
        const res = deny(sandboxShellReason(req.reason));
        if (anomaly?.warning) res.hookSpecificOutput.permissionDecisionReason = `${res.hookSpecificOutput.permissionDecisionReason}\n${anomaly.warning}`;
        return res;
      }
      if (req) {
        const anomaly = safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "sandbox", command });
        safeAudit({ session: sessionId, shell: "claude-code", hook, tool: toolName, decision: "sandbox", reason: req.reason, command, sandboxMode: "wrapped", durationMs: performance.now() - t0 }, auditRoot);
        return {
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "allow",
            permissionDecisionReason: `Sandboxed by harness: ${req.reason}`,
            updatedInput: { ...(input?.tool_input ?? {}), command: psWrapped ?? req.wrappedCommand },
            ...(anomaly?.warning ? { additionalContext: anomaly.warning } : {}),
          },
        };
      }
      const allowAnomaly = safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "allow", command });
      safeAudit({ session: sessionId, shell: "claude-code", hook, tool: toolName, decision: "allow", command, durationMs: performance.now() - t0 }, auditRoot);
      return allowAnomaly?.warning
        ? { hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: allowAnomaly.warning } }
        : {};
    }
    case "guard-read": {
      const candidates = extractReadCandidates(input?.tool_name, input?.tool_input);
      const targetRel = candidates[0] || "";
      if (candidates.some(isSecretPath)) {
        const anomaly = safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "deny", targetRel });
        safeAudit({ session: sessionId, shell: "claude-code", hook, tool: toolName, decision: "deny", ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: SECRET_READ, targetRel, durationMs: performance.now() - t0 }, auditRoot);
        const res = deny(SECRET_READ);
        if (anomaly?.warning) res.hookSpecificOutput.permissionDecisionReason = `${res.hookSpecificOutput.permissionDecisionReason}\n${anomaly.warning}`;
        return res;
      }
      const tree = grepOverSecretTree(input?.tool_name, input?.tool_input ?? {}, auditRoot);
      if (tree) {
        safeAudit({ session: sessionId, shell: "claude-code", hook, tool: toolName, decision: "deny", ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: `${tree} — tree-wide grep over secret files`, targetRel: tree, durationMs: performance.now() - t0 }, auditRoot);
        return deny(grepTreeReason(tree));
      }
      safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "allow", targetRel });
      safeAudit({ session: sessionId, shell: "claude-code", hook, tool: toolName, decision: "allow", targetRel, durationMs: performance.now() - t0 }, auditRoot);
      return {};
    }
    case "guard-write": {
      const inputObj = input?.tool_input ?? input?.toolCall?.args ?? {};
      const target = inputObj.file_path ?? inputObj.TargetFile ?? inputObj.Path ?? inputObj.path;
      const root = ws || process.cwd();
      const refusal = classifyWriteRefusal(target, root, { hasDecision: () => pendingDecisionText(root), planMode: input?.permission_mode === "plan" }) ||
        classifyWriteContent(target, root, newTextsOf(inputObj)) || classifyWriteSyntax(target, root, inputObj);
      if (refusal) {
        const anomaly = safeAnomaly(root, sessionId, { hook, tool: toolName, decision: "deny", targetRel: target });
        safeAudit({ session: sessionId, shell: "claude-code", hook, tool: toolName, decision: "deny", ruleId: refusal.ruleId, reason: refusal.reason, targetRel: target, durationMs: performance.now() - t0 }, root);
        return denyRaw(anomaly?.warning ? `${refusal.reason}\n${anomaly.warning}` : refusal.reason);
      }
      safeAnomaly(root, sessionId, { hook, tool: toolName, decision: "allow", targetRel: target });
      safeAudit({ session: sessionId, shell: "claude-code", hook, tool: toolName, decision: "allow", targetRel: target, durationMs: performance.now() - t0 }, root);
      return {};
    }
    case "start": {
      if (!ws || !existsSync(ws)) return {};
      if (process.env.HARNESS_NO_BG_SYNC !== "1") {
        const homeDir = process.env.AGENT_HARNESS_HOME || HERE;
        const syncScript = path.join(HERE, "harness-sync.mjs");
        const cfgFile = path.join(homeDir, "config.json");
        if (existsSync(syncScript) && existsSync(cfgFile)) {
          try {
            const cfg = JSON.parse(readFileSync(cfgFile, "utf8"));
            const lastPath = path.join(homeDir, "state", "last-sync.json");
            const last = existsSync(lastPath) ? JSON.parse(readFileSync(lastPath, "utf8")) : {};
            const intervalMs = (Number(cfg?.checkIntervalHours) > 0 ? Number(cfg.checkIntervalHours) : 6) * 3600 * 1000;
            if (!last?.checkedAt || Date.now() - Number(last.checkedAt) >= intervalMs) {
              const bg = spawn(process.execPath, [syncScript, "--background-check"], { detached: true, stdio: "ignore", windowsHide: true, env: process.env });
              bg.unref();
            }
          } catch {}
        }
      }
      const note = [handoff(handoffInput("SessionStart", input), ws), gitLine(ws)].filter(Boolean).join("\n");
      safeAudit({ session: sessionId, shell: "claude-code", hook, tool: "SessionStart", decision: "allow", reason: note ? "handoff" : "", durationMs: performance.now() - t0 }, ws);
      return note ? { hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: note } } : {};
    }
    case "stop": {
      if (ws) {
        handoff(handoffInput("Stop", input), ws);
        safeAudit({ session: sessionId, shell: "claude-code", hook, tool: "Stop", decision: "allow", durationMs: performance.now() - t0 }, ws);
      }
      return {};
    }
    default:
      return {};
  }
}

function failClosed(hook = "") {
  safeAudit({ hook, shell: "claude-code", tool: hook, decision: "deny", reason: FAIL_CLOSED_REASON }, process.cwd());
  process.stdout.write(JSON.stringify(denyRaw(FAIL_CLOSED_REASON)));
  process.exitCode = 2;
}

async function main() {
  const hook = process.argv[2] ?? "";
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  try {
    if (PRE_TOOL.has(hook)) {
      if (!raw.trim()) {
        failClosed(hook);
        return;
      }
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        failClosed(hook);
        return;
      }
      process.stdout.write(JSON.stringify(handle(hook, parsed)));
    } else {
      const parsed = raw.trim() ? JSON.parse(raw) : {};
      process.stdout.write(JSON.stringify(handle(hook, parsed)));
    }
  } catch {
    if (PRE_TOOL.has(hook)) failClosed(hook);
    else process.stdout.write("{}");
  }
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(() => {
    if (PRE_TOOL.has(process.argv[2] ?? "")) failClosed(process.argv[2] ?? "");
    else process.stdout.write("{}");
  });
}
