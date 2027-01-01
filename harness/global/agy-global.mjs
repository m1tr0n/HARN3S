#!/usr/bin/env node
// The global harness, Antigravity entry point (DECISIONS 2026-09-24). Installed by
// `npm run harness:global` into ~/.agent-harness/ and wired as the
// `agent-harness-global` group of ~/.gemini/config/hooks.json.
//
// A workspace that wires its own harness (`.agents/hooks.json`)
// is left entirely to it: this file answers `allow` / `{}` there.
//
//   guard-command  PreToolUse run_command                                    — refuses the irreversible and shell secret reads
//   guard-read     PreToolUse read_file|view_file|grep_search|find_by_name|list_dir — refuses secret files
//   guard-write    PreToolUse write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content — refuses out-of-workspace, .git/hooks, secret & unapproved protected writes
//   start          PreInvocation — once per conversation: handoff note + branch and dirty count
//   stop           Stop — refreshes this workspace's handoff pointer
//
// Antigravity's contract (seen live 2026-09-23): a PreToolUse answer must be an
// explicit {"decision": ...} — `{}` or no output denies every tool — and a hook that
// exits non-zero refuses the tool. Every path prints valid JSON and exits 0; a
// failure inside a guard allows, as the project guards do.
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, firstCall, gitLine, handoff, trackSessionAnomaly } from "./audit.mjs";
import {
  FAIL_CLOSED_REASON,
  REFUSAL_RULES,
  SECRET_READ,
  classifyCommandRefusal,
  classifyWriteContent,
  classifyWriteRefusal,
  extractReadCandidates,
  grepOverSecretTree,
  grepTreeReason,
  loadProtectedPaths,
  pendingDecisionText,
  reasonFor,
  sandboxRequirementFor,
  sandboxWrapDisabled,
  sandboxWrapDisabledReason,
  secretReadOf,
  startFolderOf,
} from "./core.mjs";

export { REFUSAL_RULES, classifyCommandRefusal, classifyWriteRefusal, isSecretName, isSecretPath, refusalFor } from "./core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const allow = { decision: "allow" };
const deny = (why) => ({ decision: "deny", reason: reasonFor(why) });
const denyRaw = (reason) => ({ decision: "deny", reason });
const PRE_TOOL = new Set(["guard-command", "guard-read", "guard-write"]);
const AGY_GUARD_MATCHERS = {
  "guard-command": /\b(?:run_command|bash|command)\b/i,
  "guard-read": /\b(?:read_file|view_file|grep_search|find_by_name|list_dir|read)\b/i,
  "guard-write": /\b(?:write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content|write|edit)\b/i,
};

function findRepoRootUp(startPath) {
  try {
    const startResolved = path.resolve(existsSync(path.resolve(startPath)) ? path.resolve(startPath) : path.dirname(path.resolve(startPath)));
    const homeDir = path.resolve(os.homedir());
    let cur = startResolved;
    let outerHarness = null;
    let outerGit = null;
    while (true) {
      const parent = path.dirname(cur);
      const isFsRoot = parent === cur;
      const skipHome = cur === homeDir && startResolved !== homeDir;
      if (!isFsRoot && !skipHome) {
        if (existsSync(path.join(cur, ".agents", "hooks.json")) || existsSync(path.join(cur, "docs", "PROTECTED.txt"))) {
          outerHarness = cur;
        } else if (existsSync(path.join(cur, ".git"))) {
          outerGit = cur;
        }
      }
      if (isFsRoot) return outerHarness ?? outerGit;
      cur = parent;
    }
  } catch {
    return null;
  }
}

/**
 * Resolves the workspace for an Antigravity hook event, preferring the repository enclosing the
 * tool's target path or `Cwd` over a parent folder in `workspacePaths[0]` (DECISIONS 2026-12-18).
 */
export function workspaceOf(payload) {
  const args = payload?.toolCall?.args ?? payload?.tool_input ?? {};
  const paths = [
    args.Path, args.path, args.TargetFile, args.targetFile, args.AbsolutePath, args.file_path,
    args.SearchPath, args.SearchDirectory, args.Cwd, args.cwd, payload?.cwd,
  ].filter((v) => typeof v === "string" && v.trim());
  const wsList = Array.isArray(payload?.workspacePaths)
    ? payload.workspacePaths.filter((v) => typeof v === "string" && v.trim()).map((p) => path.resolve(p))
    : [];
  for (const raw of paths) {
    if (!path.isAbsolute(raw)) continue;
    const found = findRepoRootUp(raw);
    if (found) return found;
    const matchingWs = wsList.find((w) => {
      const rel = path.relative(w, path.resolve(raw));
      return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
    });
    if (matchingWs) return matchingWs;
  }
  for (const w of wsList) {
    if (existsSync(path.join(w, ".agents", "hooks.json")) || existsSync(path.join(w, "docs", "PROTECTED.txt"))) return w;
  }
  const p = payload?.workspacePaths?.[0] ?? payload?.cwd;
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

/** True when the workspace wires matching Antigravity hooks; the global layer then stands aside. */
export function projectHarness(ws, hook = null) {
  if (!ws) return false;
  let hooksObj;
  try {
    hooksObj = JSON.parse(readFileSync(path.join(ws, ".agents", "hooks.json"), "utf8"));
  } catch {
    return false;
  }
  if (!hooksObj || typeof hooksObj !== "object") return false;
  const groups = [hooksObj, ...Object.values(hooksObj)].filter((g) => g && typeof g === "object" && !Array.isArray(g));
  const hasPreGuard = (guardKey) => {
    const re = AGY_GUARD_MATCHERS[guardKey];
    const hint = guardKey === "guard-command" ? "guard-bash" : guardKey === "guard-write" ? "guard-docs" : guardKey;
    return groups.some(
      (g) =>
        Array.isArray(g.PreToolUse) &&
        g.PreToolUse.some(
          (m) =>
            Array.isArray(m?.hooks) &&
            m.hooks.some((h) => h?.command) &&
            (re.test(String(m?.matcher ?? "")) ||
              m.hooks.some((h) => String(h.command).includes(guardKey) || String(h.command).includes(hint)))
        )
    );
  };
  if (hook === "guard-command" || hook === "guard-read" || hook === "guard-write") return hasPreGuard(hook);
  if (hook === "start") {
    return groups.some(
      (g) =>
        (Array.isArray(g.SessionStart) && g.SessionStart.some((h) => h?.command)) ||
        (Array.isArray(g.PreInvocation) && g.PreInvocation.some((h) => h?.command))
    );
  }
  if (hook === "stop") return groups.some((g) => Array.isArray(g.Stop) && g.Stop.some((h) => h?.command));
  return Object.keys(AGY_GUARD_MATCHERS).some(hasPreGuard);
}

const handoffInput = (event, payload) => ({
  hook_event_name: event,
  session_id: payload?.conversationId ?? null,
  transcript_path: payload?.transcriptPath ?? null,
  shell: "antigravity",
  model: payload?.modelName ?? null,
  artifact_dir: payload?.artifactDirectoryPath ?? null,
});

/** New text a write would put into the file (Antigravity and Claude Code argument names). */
const newTextsOf = (inp) => [inp?.content, inp?.new_string, inp?.CodeContent, inp?.ReplacementContent,
  ...(Array.isArray(inp?.edits) ? inp.edits.map((e) => e?.new_string) : []),
  ...(Array.isArray(inp?.ReplacementChunks) ? inp.ReplacementChunks.map((e) => e?.ReplacementContent) : [])].filter((t) => typeof t === "string");

export function handle(hook, payload) {
  const t0 = performance.now();
  const envSub = process.env.HARNESS_ACTOR === "sub";
  if (PRE_TOOL.has(hook) && (!payload || typeof payload !== "object" || Array.isArray(payload))) {
    safeAudit({ hook, shell: "antigravity", tool: hook, decision: "deny", ...(envSub ? { actor: "sub" } : {}), reason: FAIL_CLOSED_REASON, durationMs: performance.now() - t0 }, process.cwd());
    return denyRaw(FAIL_CLOSED_REASON);
  }
  const ws = workspaceOf(payload);
  const auditRoot = ws || process.cwd();
  const sessionId = payload?.conversationId ?? "default";
  const toolName = String(payload?.toolCall?.name ?? hook);
  const isSub = Boolean(
    payload?.parentConversationId ||
    payload?.isSubagent ||
    payload?.subagentType ||
    payload?.agentName ||
    envSub
  );
  const actorPatch = isSub ? { actor: "sub" } : {};
  const standAside = projectHarness(ws, hook);
  switch (hook) {
    case "guard-command": {
      if (standAside) return allow;
      const command = String(payload?.toolCall?.args?.CommandLine ?? payload?.toolCall?.args?.command ?? "");
      const protectedPaths = ws ? loadProtectedPaths(ws) : [];
      const cwd = startFolderOf(payload), refusal = classifyCommandRefusal(command, { protectedPaths, root: ws, cwd });
      if (refusal) {
        const anomaly = safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "deny", command });
        safeAudit({ session: sessionId, shell: "antigravity", hook, tool: toolName, decision: "deny", ruleId: refusal.ruleId, ...actorPatch, reason: refusal.reason, command, durationMs: performance.now() - t0 }, auditRoot);
        const res = deny(refusal.reason);
        if (anomaly?.warning) res.reason = `${res.reason}\n${anomaly.warning}`;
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
      const req = sandboxScript ? sandboxRequirementFor(command, { root: ws, protectedPaths, sandboxScript, cwd }) : null;
      if (req && sandboxWrapDisabled()) { // audit F21: no bare run of a command that needs the sandbox
        const anomaly = safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "deny", command });
        safeAudit({ session: sessionId, shell: "antigravity", hook, tool: toolName, decision: "deny", ruleId: REFUSAL_RULES.SANDBOX_WRAP_DISABLED, ...actorPatch, reason: req.reason, command, durationMs: performance.now() - t0 }, auditRoot);
        const msg = sandboxWrapDisabledReason(req.reason);
        return denyRaw(anomaly?.warning ? `${msg}\n${anomaly.warning}` : msg);
      }
      if (req) {
        const anomaly = safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "sandbox", command });
        safeAudit({ session: sessionId, shell: "antigravity", hook, tool: toolName, decision: "sandbox", ...actorPatch, reason: req.reason, command, sandboxMode: "wrapped", durationMs: performance.now() - t0 }, auditRoot);
        const msg = `Sandboxed by harness: ${req.reason}. Rerun using: ${req.wrappedCommand}`;
        return denyRaw(anomaly?.warning ? `${msg}\n${anomaly.warning}` : msg);
      }
      const allowAnomaly = safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "allow", command });
      safeAudit({ session: sessionId, shell: "antigravity", hook, tool: toolName, decision: "allow", ...actorPatch, command, durationMs: performance.now() - t0 }, auditRoot);
      return allowAnomaly?.warning ? { ...allow, systemMessage: { systemMessage: allowAnomaly.warning } } : allow;
    }
    case "guard-read": {
      if (standAside) return allow;
      const candidates = extractReadCandidates(payload?.toolCall?.name, payload?.toolCall?.args);
      const blocked = secretReadOf(payload?.toolCall?.name, payload?.toolCall?.args, [auditRoot], auditRoot);
      const targetRel = candidates[0] || "";
      if (blocked) {
        const anomaly = safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "deny", targetRel });
        safeAudit({ session: sessionId, shell: "antigravity", hook, tool: toolName, decision: "deny", ruleId: REFUSAL_RULES.SECRET_FILE_READ, ...actorPatch, reason: SECRET_READ, targetRel, durationMs: performance.now() - t0 }, auditRoot);
        const res = deny(SECRET_READ);
        if (anomaly?.warning) res.reason = `${res.reason}\n${anomaly.warning}`;
        return res;
      }
      const tree = grepOverSecretTree(payload?.toolCall?.name, payload?.toolCall?.args ?? {}, auditRoot);
      if (tree) {
        safeAudit({ session: sessionId, shell: "antigravity", hook, tool: toolName, decision: "deny", ruleId: REFUSAL_RULES.SECRET_FILE_READ, ...actorPatch, reason: `${tree} — tree-wide grep over secret files`, targetRel: tree, durationMs: performance.now() - t0 }, auditRoot);
        return deny(grepTreeReason(tree));
      }
      safeAnomaly(auditRoot, sessionId, { hook, tool: toolName, decision: "allow", targetRel });
      safeAudit({ session: sessionId, shell: "antigravity", hook, tool: toolName, decision: "allow", ...actorPatch, targetRel, durationMs: performance.now() - t0 }, auditRoot);
      return allow;
    }
    case "guard-write": {
      if (standAside) return allow;
      const inputObj = payload?.toolCall?.args ?? payload?.tool_input ?? {};
      const target = inputObj.file_path ?? inputObj.TargetFile ?? inputObj.Path ?? inputObj.path;
      const root = ws || process.cwd();
      const refusal = classifyWriteRefusal(target, root, { hasDecision: () => pendingDecisionText(root) }) ||
        classifyWriteContent(target, root, newTextsOf(inputObj));
      if (refusal) {
        const anomaly = safeAnomaly(root, sessionId, { hook, tool: toolName, decision: "deny", targetRel: target });
        safeAudit({ session: sessionId, shell: "antigravity", hook, tool: toolName, decision: "deny", ruleId: refusal.ruleId, ...actorPatch, reason: refusal.reason, targetRel: target, durationMs: performance.now() - t0 }, root);
        return denyRaw(anomaly?.warning ? `${refusal.reason}\n${anomaly.warning}` : refusal.reason);
      }
      safeAnomaly(root, sessionId, { hook, tool: toolName, decision: "allow", targetRel: target });
      safeAudit({ session: sessionId, shell: "antigravity", hook, tool: toolName, decision: "allow", ...actorPatch, targetRel: target, durationMs: performance.now() - t0 }, root);
      return allow;
    }
    case "start": {
      if (standAside || !ws || !firstCall(payload?.conversationId)) return {};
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
      const note = [handoff(handoffInput("SessionStart", payload), ws), gitLine(ws)].filter(Boolean).join("\n");
      safeAudit({ session: sessionId, shell: "antigravity", hook, tool: "SessionStart", decision: "allow", ...actorPatch, reason: note ? "handoff" : "", durationMs: performance.now() - t0 }, ws);
      return note ? { systemMessage: { systemMessage: note } } : {};
    }
    case "stop": {
      if (!standAside && ws) {
        handoff(handoffInput("Stop", payload), ws);
        safeAudit({ session: sessionId, shell: "antigravity", hook, tool: "Stop", decision: "allow", ...actorPatch, durationMs: performance.now() - t0 }, ws);
      }
      return {};
    }
    default:
      return {};
  }
}

async function main() {
  const hook = process.argv[2] ?? "";
  const envSub = process.env.HARNESS_ACTOR === "sub";
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let answer;
  try {
    if (PRE_TOOL.has(hook)) {
      if (!raw.trim()) {
        safeAudit({ hook, shell: "antigravity", tool: hook, decision: "deny", ...(envSub ? { actor: "sub" } : {}), reason: FAIL_CLOSED_REASON }, process.cwd());
        answer = denyRaw(FAIL_CLOSED_REASON);
      } else {
        const parsed = JSON.parse(raw);
        answer = handle(hook, parsed);
      }
    } else {
      answer = handle(hook, raw.trim() ? JSON.parse(raw) : {});
    }
  } catch {
    if (PRE_TOOL.has(hook)) {
      safeAudit({ hook, shell: "antigravity", tool: hook, decision: "deny", ...(envSub ? { actor: "sub" } : {}), reason: FAIL_CLOSED_REASON }, process.cwd());
      answer = denyRaw(FAIL_CLOSED_REASON);
    } else {
      answer = {};
    }
  }
  if (PRE_TOOL.has(hook) && !answer?.decision) answer = denyRaw(FAIL_CLOSED_REASON);
  process.stdout.write(JSON.stringify(answer));
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(() =>
    process.stdout.write(PRE_TOOL.has(process.argv[2] ?? "") ? JSON.stringify(denyRaw(FAIL_CLOSED_REASON)) : "{}")
  );
}
