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
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { FAIL_CLOSED_REASON, readJsonSafe, segments, updateJsonState } from "../../harness/global/core.mjs";
import { evaluate as evalAfterDocs } from "./after-docs.mjs";
import { evaluate as evalGuardBash } from "./guard-bash.mjs";
import { evaluate as evalGuardDocs } from "./guard-docs.mjs";
import { evaluate as evalGuardRead } from "./guard-read.mjs";
import { evaluate as evalHandoff } from "./handoff.mjs";
import { evaluate as evalSessionStart } from "./session-start.mjs";
import { evaluate as evalStopChecks } from "./stop-checks.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(HERE, "..", "..");
const OBSERVATIONS = path.join(HERE, ".observations");
const RAW_SAMPLES = 12;

export const HOOKS = ["session-start", "handoff", "guard-bash", "guard-docs", "guard-read", "after-docs", "stop-checks"];

const IN_PROCESS_EVALUATORS = {
  "guard-bash": evalGuardBash,
  "guard-docs": evalGuardDocs,
  "guard-read": evalGuardRead,
  "session-start": evalSessionStart,
  "handoff": evalHandoff,
  "after-docs": evalAfterDocs,
  "stop-checks": evalStopChecks,
};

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

/** Antigravity payload → the Claude Code payload the existing hook reads. */
export function toClaudeInput(hook, payload) {
  switch (hook) {
    case "guard-bash":
      return { tool_name: "Bash", tool_input: { command: commandOf(payload) } };
    case "guard-read":
      return { tool_name: String(payload?.toolCall?.name ?? "Read"), tool_input: payload?.toolCall?.args ?? {} };
    case "guard-docs":
    case "after-docs": {
      const name = payload?.toolCall?.name ?? "";
      const isWrite = name === "write_file" || name === "write_to_file" || name === "Write" || !name;
      return { tool_name: isWrite ? "Write" : "Edit", tool_input: { file_path: targetOf(payload) } };
    }
    case "handoff":
      return {
        hook_event_name: isStartOrInvocation(payload) ? "SessionStart" : "Stop",
        session_id: payload?.conversationId ?? null,
        transcript_path: payload?.transcriptPath ?? null,
        shell: "antigravity",
        model: payload?.modelName ?? null,
        artifact_dir: payload?.artifactDirectoryPath ?? null,
      };
    default:
      return {};
  }
}

const PRE_TOOL = new Set(["guard-bash", "guard-docs", "guard-read"]);

/** The existing hook's answer → Antigravity's contract for that event. */
export function toAgyOutput(hook, child) {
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
      if (hook === "guard-bash" && specific?.updatedInput?.command && process.env.HARNESS_NO_SANDBOX_WRAP !== "1") {
        return deny(`${specific.permissionDecisionReason ?? "Sandboxed by harness"}. Rerun using: ${specific.updatedInput.command}`);
      }
      return allow;
    }
    case "session-start":
    case "handoff":
    case "after-docs": {
      const text = out?.hookSpecificOutput?.additionalContext;
      return text ? { systemMessage: { systemMessage: text } } : {};
    }
    case "stop-checks": {
      if (out?.decision === "block") return { decision: "continue", reason: out.reason };
      const text = out?.hookSpecificOutput?.additionalContext;
      return text && text !== "Session clean." ? { systemMessage: { systemMessage: text } } : {};
    }
    default:
      return {};
  }
}

/** Per-hook atomic seen tracker — isolates parallel PreInvocation hooks from racing on one file. */
function firstCallOf(conversationId, hook) {
  if (!conversationId) return true;
  const stateFile = path.join(HERE, `.agy-state-${hook}.json`);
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
  if (!raw.includes('"conversationId"')) return;
  try {
    mkdirSync(OBSERVATIONS, { recursive: true });
    const samples = readdirSync(OBSERVATIONS).filter((f) => f.startsWith("agy-"));
    if (samples.length >= RAW_SAMPLES) return;
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..*/, "");
    writeFileSync(path.join(OBSERVATIONS, `agy-${stamp}-${hook}-${samples.length}.json`), raw);
  } catch {}
}

/**
 * Dispatches hook evaluation in-process when an ESM `evaluate` export exists (<2ms),
 * falling back to `spawnSync` only for external scripts.
 */
function runHook(hook, input) {
  const isPre = PRE_TOOL.has(hook);
  const evaluator = IN_PROCESS_EVALUATORS[hook];
  if (evaluator) {
    try {
      const res = evaluator(input, ROOT);
      return { status: res.status ?? 0, output: res.output ?? {}, stdout: "", stderr: res.stderr ?? "" };
    } catch {
      return isPre
        ? { status: 2, output: {}, stdout: "", stderr: FAIL_CLOSED_REASON }
        : { status: 0, output: {}, stdout: "", stderr: "" };
    }
  }
  const file = path.join(HERE, `${hook}.mjs`);
  if (!existsSync(file)) return { status: 0, output: {}, stdout: "", stderr: "" };
  const child = spawnSync(process.execPath, [file], {
    cwd: ROOT,
    input: JSON.stringify(input),
    encoding: "utf8",
    env: { ...process.env, ELECTRON_RUN_AS_NODE: "1", CLAUDE_PROJECT_DIR: ROOT },
    timeout: 12_000,
  });
  if (isPre && (child.error || (child.status !== 0 && child.status !== 2))) {
    return { status: 2, output: {}, stdout: "", stderr: FAIL_CLOSED_REASON };
  }
  return { status: child.status, stdout: child.stdout ?? "", stderr: child.stderr ?? "" };
}

function settings() {
  try {
    return JSON.parse(readFileSync(path.join(ROOT, ".claude", "settings.json"), "utf8"));
  } catch {
    return {};
  }
}

export function handle(hook, raw) {
  const isPre = PRE_TOOL.has(hook);
  let payload = {};
  if (isPre) {
    if (typeof raw !== "string" || !raw.trim()) return deny(FAIL_CLOSED_REASON);
    try {
      payload = JSON.parse(raw);
    } catch {
      return deny(FAIL_CLOSED_REASON);
    }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return deny(FAIL_CLOSED_REASON);
  } else {
    try {
      payload = raw ? JSON.parse(raw) : {};
    } catch {
      payload = {};
    }
  }

  try {
    if (hook === "guard-bash") {
      const rule = bashDenyHit(commandOf(payload), denyRules(settings(), "Bash"));
      if (rule) {
        return deny(
          `Refused: matches the deny rule Bash(${rule}) in .claude/settings.json. ` +
            "It is denied to every agent here. Do not ask the owner to run it by hand (AGENTS.md): " +
            "say that it was refused and why, and change approach."
        );
      }
    }

    if (hook === "session-start" && !firstCallOf(payload?.conversationId, hook)) return {};
    if (hook === "handoff" && isStartOrInvocation(payload) && !firstCallOf(payload?.conversationId, hook)) return {};

    return toAgyOutput(hook, runHook(hook, toClaudeInput(hook, payload)));
  } catch {
    return isPre ? deny(FAIL_CLOSED_REASON) : {};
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

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() =>
    process.stdout.write(PRE_TOOL.has(process.argv[2] ?? "") ? JSON.stringify(deny(FAIL_CLOSED_REASON)) : "{}")
  );
}
