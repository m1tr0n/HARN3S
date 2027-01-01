#!/usr/bin/env node
// Universal Antigravity 2.0 Adapter (v3.0 — Zero-Spawn In-Process Dispatch).
//
// Translates Antigravity hook payloads (`SessionStart`, `PreInvocation`, `PreToolUse`,
// `PostToolUse`, `Stop`) into the canonical `.claude/hooks/*.mjs` evaluators and runs
// them IN-PROCESS (<2ms overhead, zero nested Electron/V8 process cold-starts).
//
// Also enforces `.claude/settings.json` `permissions.deny` (`Bash(...)`, `Read(...)`)
// and `isSecretName` secret file protection across all Antigravity file tools.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, resolveStateDir, trackSessionAnomaly } from "../../harness/global/audit.mjs";
import {
  FAIL_CLOSED_REASON,
  REFUSAL_RULES,
  classifyCommandRefusal,
  loadProtectedPaths,
  readJsonSafe,
  segments,
  startFolderOf,
  updateJsonState,
} from "../../harness/global/core.mjs";
import { checkReadPaths, evaluate as evalGuardRead } from "./guard-read.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(HERE, "..", "..");
const MAX_DEBUG_SAMPLES = 50;

const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };
const safeAnomaly = (root, sessionId, event) => { try { return trackSessionAnomaly(root, sessionId, event); } catch { return null; } };

export const HOOKS = ["session-start", "handoff", "guard-bash", "guard-docs", "guard-read", "after-docs", "after-bash", "stop-checks"];

// guard-read loads statically (readDenyHit needs checkReadPaths); the rest load on demand
// (DECISIONS 2026-12-07): run as a hook, only the hook named on the command line; imported as a
// library (host-adapter, tests), all of them. A module that fails to load leaves no evaluator, and
// runHook then runs it as a child process, which fails closed for a guard.
const IN_PROCESS_EVALUATORS = { "guard-read": evalGuardRead };
const RUN_AS_MAIN = import.meta.main ?? Boolean(process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href);
await Promise.all(
  HOOKS.filter((h) => h !== "guard-read" && (!RUN_AS_MAIN || h === process.argv[2])).map(async (h) => {
    try {
      const { evaluate } = await import(`./${h}.mjs`);
      if (typeof evaluate === "function") IN_PROCESS_EVALUATORS[h] = evaluate;
    } catch { /* no in-process evaluator: runHook falls back to a child process */ }
  })
);

/** PreInvocation or SessionStart carries `invocationNum` or lacks `terminationReason`/`fullyIdle`. */
const isStartOrInvocation = (payload) =>
  payload != null && ("invocationNum" in payload || (!("fullyIdle" in payload) && !("terminationReason" in payload)));

const allow = { decision: "allow" };
const deny = (reason) => ({ decision: "deny", reason });

/** The command a `run_command` call will execute. */
export function commandOf(payload) {
  const args = payload?.toolCall?.args ?? {};
  return String(args.CommandLine ?? args.commandLine ?? args.command ?? "");
}

/** The file a write tool targets. `Path` (Antigravity 2.0) and `TargetFile` are supported. */
export function targetOf(payload) {
  const args = payload?.toolCall?.args ?? {};
  return String(args.Path ?? args.path ?? args.TargetFile ?? args.targetFile ?? args.AbsolutePath ?? args.file_path ?? "");
}

/**
 * Resolves the active repository root for a multi-workspace Antigravity session by walking upward
 * from the tool's target path, `Cwd`, `payload.cwd`, or `workspacePaths` until `.agents/hooks.json`,
 * `docs/PROTECTED.txt`, or `.git` is found; falls back to `fallbackRoot` (DECISIONS 2026-12-18).
 */
export function resolveWorkspaceRoot(payload, fallbackRoot = ROOT) {
  const args = payload?.toolCall?.args ?? {};
  const rawCandidates = [
    targetOf(payload),
    args.SearchPath,
    args.SearchDirectory,
    args.Cwd,
    args.cwd,
    payload?.cwd,
    ...(Array.isArray(payload?.workspacePaths) ? payload.workspacePaths : []),
  ].filter((v) => typeof v === "string" && v.trim());

  const hasHarness = (dir) => existsSync(path.join(dir, ".agents", "hooks.json")) || existsSync(path.join(dir, "docs", "PROTECTED.txt"));
  const homeDir = path.resolve(os.homedir());
  const findRepoUp = (startDir) => {
    const startResolved = path.resolve(startDir);
    let cur = startResolved;
    let outerHarness = null;
    let outerGit = null;
    while (true) {
      const parent = path.dirname(cur);
      const isFsRoot = parent === cur;
      const skipHome = cur === homeDir && startResolved !== homeDir;
      if (!isFsRoot && !skipHome) {
        if (hasHarness(cur)) outerHarness = cur;
        else if (existsSync(path.join(cur, ".git"))) outerGit = cur;
      }
      if (isFsRoot) return outerHarness ?? outerGit;
      cur = parent;
    }
  };

  const fallbackResolved = path.resolve(fallbackRoot);
  const fallbackHasHarness = hasHarness(fallbackResolved);
  for (const raw of rawCandidates) {
    try {
      const abs = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(fallbackRoot, raw);
      if (fallbackHasHarness) {
        const rel = path.relative(fallbackResolved, abs);
        if (rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))) return fallbackResolved;
      }
      const start = existsSync(abs) ? abs : path.dirname(abs);
      const found = findRepoUp(start);
      if (found) return found;
    } catch {}
  }
  return fallbackRoot;
}

/** Rules of one kind from `permissions.deny`: `Bash(git push -f:*)` → `git push -f:*`. */
export function denyRules(settingsObj, kind) {
  const denyList = settingsObj?.permissions?.deny ?? [];
  const prefix = `${kind}(`;
  return denyList.filter((r) => r.startsWith(prefix) && r.endsWith(")")).map((r) => r.slice(prefix.length, -1));
}

/**
 * The `Bash(...)` deny rule a command hits, or null. Uses recursive shell segment extraction
 * from `core.mjs` so subshells `$(...)`, backticks, and chained commands cannot bypass deny rules.
 */
export function bashDenyHit(command, rules) {
  const extracted = segments(command);
  for (const rule of rules) {
    const isPrefix = rule.endsWith(":*");
    const body = isPrefix ? rule.slice(0, -2) : rule;
    for (const segment of extracted) {
      if (isPrefix ? segment === body || segment.startsWith(body + " ") : segment === body) return rule;
    }
  }
  return null;
}

export function readDenyHit(values, rules = [], root = ROOT) {
  const denied = rules.map((r) => r.replace(/^\.\//, "").toLowerCase());
  for (const value of values) {
    if (typeof value !== "string" || !value.trim()) continue;
    try {
      const rel = path.relative(root, path.resolve(root, value)).split(path.sep).join("/").toLowerCase();
      const idx = denied.indexOf(rel);
      if (idx !== -1) return rules[idx].replace(/^\.\//, "");
    } catch {}
  }
  return checkReadPaths(values, root);
}

/** Antigravity payload → the Claude Code payload the existing hook reads. */
export function toClaudeInput(hook, payload) {
  const session_id = payload?.conversationId ?? null;
  switch (hook) {
    case "guard-bash":
      // Relative names in the command count from the folder it starts in.
      return { tool_name: "Bash", tool_input: { command: commandOf(payload) }, cwd: startFolderOf(payload), session_id, shell: "antigravity" };
    case "after-bash":
      return {
        tool_name: "Bash",
        tool_input: { command: commandOf(payload) },
        tool_response: payload?.toolResult ?? payload?.tool_response ?? payload?.output ?? {},
        session_id,
        shell: "antigravity",
      };
    case "guard-read":
      return { tool_name: String(payload?.toolCall?.name ?? "Read"), tool_input: payload?.toolCall?.args ?? {}, session_id, shell: "antigravity" };
    case "guard-docs":
    case "after-docs": {
      const name = payload?.toolCall?.name ?? "";
      const isWrite = name === "write_file" || name === "write_to_file" || name === "Write" || !name;
      // Pass the new text too, so guard-docs can refuse a write that switches hooks off (audit F21).
      return { tool_name: isWrite ? "Write" : "Edit", tool_input: { ...(payload?.toolCall?.args ?? {}), file_path: targetOf(payload) }, session_id, shell: "antigravity" };
    }
    case "handoff":
      return {
        hook_event_name: isStartOrInvocation(payload) ? "SessionStart" : "Stop",
        session_id,
        transcript_path: payload?.transcriptPath ?? null,
        shell: "antigravity",
        model: payload?.modelName ?? null,
        artifact_dir: payload?.artifactDirectoryPath ?? null,
      };
    case "session-start":
    case "stop-checks":
      return { session_id, shell: "antigravity" };
    default:
      return {};
  }
}

const PRE_TOOL = new Set(["guard-bash", "guard-docs", "guard-read"]);

/**
 * The existing hook's answer → Antigravity's contract for that event. With `rewrite` (the host runs the command a
 * hook returns; DECISIONS 2026-12-22) a command that needs the sandbox comes back with its wrapper, not as a refusal.
 */
export function toAgyOutput(hook, child, { rewrite = false } = {}) {
  let out = child.output ?? {};
  if (!child.output && child.stdout) {
    try {
      out = JSON.parse(child.stdout);
    } catch {
      out = {};
    }
  }
  switch (hook) {
    case "guard-bash":
    case "guard-docs":
    case "guard-read": {
      if (child.status === 2) return deny(String(child.stderr || "Refused by " + hook).trim());
      const specific = out?.hookSpecificOutput;
      if (specific?.permissionDecision === "deny") return deny(specific.permissionDecisionReason ?? "Refused by " + hook);
      if (hook === "guard-bash" && specific?.updatedInput?.command) {
        const reason = specific.permissionDecisionReason ?? "Sandboxed by harness";
        if (rewrite) return { decision: "sandbox", reason, command: specific.updatedInput.command, note: specific.additionalContext };
        return deny(`${reason}. Rerun using: ${specific.updatedInput.command}`);
      }
      return allow;
    }
    case "session-start":
    case "handoff":
    case "after-docs":
    case "after-bash": {
      const text = out?.hookSpecificOutput?.additionalContext;
      return text ? { systemMessage: { systemMessage: text } } : {};
    }
    case "stop-checks": {
      if (out?.decision === "block") return { decision: "continue", reason: out.reason };
      const text = out?.systemMessage ?? out?.hookSpecificOutput?.additionalContext;
      return text && text !== "Session clean." ? { systemMessage: { systemMessage: text } } : {};
    }
    default:
      return {};
  }
}

/** Per-hook atomic seen tracker — isolates parallel PreInvocation hooks in out-of-workspace stateDir. */
function firstCallOf(conversationId, hook, root = ROOT) {
  if (!conversationId) return true;
  const stateFile = path.join(resolveStateDir(root), `agy-state-${hook}.json`);
  const key = `${hook}:${conversationId}`;
  const state = readJsonSafe(stateFile, {});
  const seen = Array.isArray(state.conversations) ? state.conversations : [];
  if (seen.includes(key)) return false;
  updateJsonState(stateFile, (prev) => {
    const list = Array.isArray(prev.conversations) ? prev.conversations : [];
    return { ...prev, conversations: list.includes(key) ? list : [...list, key].slice(-100) };
  });
  return true;
}

function keepSample(hook, raw) {
  if (process.env.HARNESS_DEBUG_OBS !== "1" || !raw.includes('"conversationId"')) return;
  try {
    const obsDir = path.join(resolveStateDir(ROOT), "observations");
    mkdirSync(obsDir, { recursive: true });
    const samples = readdirSync(obsDir).filter((f) => f.startsWith("agy-")).sort();
    while (samples.length >= MAX_DEBUG_SAMPLES) {
      const oldest = samples.shift();
      if (oldest) try { unlinkSync(path.join(obsDir, oldest)); } catch {}
    }
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..*/, "");
    writeFileSync(path.join(obsDir, `agy-${stamp}-${hook}-${Date.now()}.json`), raw);
  } catch {}
}

/**
 * Dispatches hook evaluation in-process when an ESM `evaluate` export exists (<2ms),
 * falling back to `spawnSync` only for external scripts.
 */
function runHook(hook, input, root = ROOT) {
  const isPre = PRE_TOOL.has(hook);
  const evaluator = IN_PROCESS_EVALUATORS[hook];
  if (evaluator) {
    try {
      const res = evaluator(input, root, { audit: false });
      return {
        status: res.status ?? 0,
        output: res.output ?? {},
        stdout: "",
        stderr: res.stderr ?? "",
        ...(res.ruleId ? { ruleId: res.ruleId } : {}),
      };
    } catch {
      // guard-docs threw: its entry below asks the last-known-good fallback (DECISIONS 2026-12-07).
      if (hook !== "guard-docs") {
        return isPre
          ? { status: 2, output: {}, stdout: "", stderr: FAIL_CLOSED_REASON }
          : { status: 0, output: {}, stdout: "", stderr: "" };
      }
    }
  }
  // guard-docs without a working in-process evaluator runs through its entry, which imports nothing
  // from the working tree and falls back only when guard-docs cannot answer.
  const file = path.join(HERE, hook === "guard-docs" ? "guard-docs-entry.mjs" : `${hook}.mjs`);
  if (!existsSync(file)) {
    return isPre // a guard that is not there refuses (audit F09), other hooks stay quiet
      ? { status: 2, output: {}, stdout: "", stderr: FAIL_CLOSED_REASON }
      : { status: 0, output: {}, stdout: "", stderr: "" };
  }
  const child = spawnSync(process.execPath, [file], {
    cwd: root,
    input: JSON.stringify(input),
    encoding: "utf8",
    env: { ...process.env, ELECTRON_RUN_AS_NODE: "1", CLAUDE_PROJECT_DIR: root },
    timeout: 12_000,
  });
  if (isPre && (child.error || (child.status !== 0 && child.status !== 2))) {
    return { status: 2, output: {}, stdout: "", stderr: FAIL_CLOSED_REASON };
  }
  return { status: child.status, stdout: child.stdout ?? "", stderr: child.stderr ?? "" };
}

function settings(root = ROOT) {
  try {
    return JSON.parse(readFileSync(path.join(root, ".claude", "settings.json"), "utf8"));
  } catch {
    return {};
  }
}

export function handle(hook, raw, { rewrite = false } = {}) {
  const t0 = performance.now();
  const isPre = PRE_TOOL.has(hook);
  const envSub = process.env.HARNESS_ACTOR === "sub";
  let payload = {};
  if (isPre) {
    if (typeof raw !== "string" || !raw.trim()) {
      safeAudit({ hook, shell: "antigravity", tool: hook, decision: "deny", ...(envSub ? { actor: "sub" } : {}), reason: FAIL_CLOSED_REASON, durationMs: performance.now() - t0 }, ROOT);
      return deny(FAIL_CLOSED_REASON);
    }
    try {
      payload = JSON.parse(raw);
    } catch {
      safeAudit({ hook, shell: "antigravity", tool: hook, decision: "deny", ...(envSub ? { actor: "sub" } : {}), reason: FAIL_CLOSED_REASON, durationMs: performance.now() - t0 }, ROOT);
      return deny(FAIL_CLOSED_REASON);
    }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      safeAudit({ hook, shell: "antigravity", tool: hook, decision: "deny", ...(envSub ? { actor: "sub" } : {}), reason: FAIL_CLOSED_REASON, durationMs: performance.now() - t0 }, ROOT);
      return deny(FAIL_CLOSED_REASON);
    }
    // Audit F10: a guarded call whose command or target cannot be found is refused, not allowed.
    const missing = hook === "guard-bash" ? !String(commandOf(payload) ?? "").trim() : hook === "guard-docs" ? !String(targetOf(payload) ?? "").trim() : false;
    if (missing && payload.toolCall) {
      const why = `${FAIL_CLOSED_REASON}: the ${hook === "guard-bash" ? "command" : "target path"} field of ${payload.toolCall?.name ?? "the tool call"} was not found`;
      safeAudit({ hook, shell: "antigravity", tool: hook, decision: "deny", ...(envSub ? { actor: "sub" } : {}), reason: why, durationMs: performance.now() - t0 }, ROOT);
      return deny(why);
    }
  } else {
    try {
      payload = raw ? JSON.parse(raw) : {};
    } catch {
      payload = {};
    }
  }

  const activeRoot = resolveWorkspaceRoot(payload, ROOT);
  const isSub = Boolean(
    payload?.parentConversationId ||
    payload?.isSubagent ||
    payload?.subagentType ||
    payload?.agentName ||
    process.env.HARNESS_ACTOR === "sub"
  );
  const actorPatch = isSub ? { actor: "sub" } : {};
  const sessionId = payload?.conversationId ?? "default";
  const tool = String(payload?.toolCall?.name ?? hook);
  const command = hook === "guard-bash" ? commandOf(payload) : undefined;
  const targetRel = targetOf(payload) || (hook === "guard-read" ? String(payload?.toolCall?.args?.SearchPath ?? payload?.toolCall?.args?.SearchDirectory ?? "") : "");

  try {
    if (hook === "guard-bash") {
      const rule = bashDenyHit(command, denyRules(settings(activeRoot), "Bash"));
      if (rule) {
        const classifiedRuleId =
          classifyCommandRefusal(command, { protectedPaths: loadProtectedPaths(activeRoot), root: activeRoot })?.ruleId ||
          "SETTINGS_BASH_DENY";
        const anomaly = safeAnomaly(activeRoot, sessionId, { hook, tool, decision: "deny", command });
        safeAudit({ session: sessionId, shell: "antigravity", hook, tool, decision: "deny", ruleId: classifiedRuleId, ...actorPatch, reason: `Bash(${rule})`, command, durationMs: performance.now() - t0 }, activeRoot);
        let msg =
          `Refused: matches the deny rule Bash(${rule}) in .claude/settings.json. ` +
          "It is denied to every agent here. Do not ask the owner to run it by hand (AGENTS.md): " +
          "say that it was refused and why, and change approach.";
        if (anomaly?.warning) msg = `${msg}\n${anomaly.warning}`;
        return deny(msg);
      }
    }

    if (hook === "session-start" && !firstCallOf(payload?.conversationId, hook, activeRoot)) return {};
    if (hook === "handoff" && isStartOrInvocation(payload) && !firstCallOf(payload?.conversationId, hook, activeRoot)) return {};

    const child = runHook(hook, toClaudeInput(hook, payload), activeRoot);
    let agyOut = toAgyOutput(hook, child, { rewrite });

    let decision = "allow";
    let reason = "";
    if (isPre) {
      const spec = child.output?.hookSpecificOutput;
      if (hook === "guard-bash" && spec?.updatedInput?.command) {
        decision = "sandbox";
        reason = spec.permissionDecisionReason ?? "Sandboxed by harness";
      } else if (agyOut?.decision === "deny") {
        decision = "deny";
        reason = agyOut.reason ?? "";
      }
      const anomaly = safeAnomaly(activeRoot, sessionId, { hook, tool, decision, targetRel, command });
      if (decision === "deny" && anomaly?.warning && agyOut.reason !== FAIL_CLOSED_REASON) {
        agyOut = deny(`${agyOut.reason}\n${anomaly.warning}`);
      } else if (decision === "allow" && anomaly?.warning && !agyOut.systemMessage) {
        agyOut = { ...agyOut, systemMessage: { systemMessage: anomaly.warning } };
      }
    } else if (hook === "stop-checks") {
      if (agyOut?.decision === "continue") {
        decision = "deny";
        reason = String(agyOut.reason ?? "").slice(0, 120);
      } else if (agyOut?.systemMessage?.systemMessage) {
        decision = "warn";
        reason = String(agyOut.systemMessage.systemMessage).slice(0, 120);
      }
    } else if ((hook === "after-docs" || hook === "after-bash") && agyOut?.systemMessage?.systemMessage) {
      decision = "warn";
      reason = String(agyOut.systemMessage.systemMessage).slice(0, 120);
    } else if (agyOut?.systemMessage?.systemMessage) {
      reason = hook === "handoff" ? "handoff-note" : "session-note";
    }

    const auditRuleId = child.ruleId || (hook === "guard-read" && decision === "deny" ? REFUSAL_RULES.SECRET_FILE_READ : undefined);
    safeAudit({ session: sessionId, shell: "antigravity", hook, tool, decision, ...(auditRuleId ? { ruleId: auditRuleId } : {}), ...actorPatch, reason, targetRel, command, durationMs: performance.now() - t0 }, activeRoot);
    return agyOut;
  } catch {
    if (isPre) {
      safeAudit({ session: sessionId, shell: "antigravity", hook, tool, decision: "deny", ...actorPatch, reason: FAIL_CLOSED_REASON, targetRel, command, durationMs: performance.now() - t0 }, activeRoot);
      return deny(FAIL_CLOSED_REASON);
    }
    return {};
  }
}

async function main() {
  const hook = process.argv[2] ?? "";
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  keepSample(hook, raw);
  let answer;
  try {
    answer = HOOKS.includes(hook) ? handle(hook, raw) : {};
  } catch {
    answer = PRE_TOOL.has(hook) ? deny(FAIL_CLOSED_REASON) : {};
  }
  if (PRE_TOOL.has(hook) && !answer?.decision) answer = deny(FAIL_CLOSED_REASON);
  process.stdout.write(JSON.stringify(answer));
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(() =>
    process.stdout.write(PRE_TOOL.has(process.argv[2] ?? "") ? JSON.stringify(deny(FAIL_CLOSED_REASON)) : "{}")
  );
}
