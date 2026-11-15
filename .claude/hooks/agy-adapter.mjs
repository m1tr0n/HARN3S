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
import { isSecretName, readJsonSafe, segments, writeAtomicJson } from "../../harness/global/core.mjs";
import { evaluate as evalAfterDocs } from "./after-docs.mjs";
import { evaluate as evalGuardBash } from "./guard-bash.mjs";
import { evaluate as evalGuardDocs } from "./guard-docs.mjs";
import { evaluate as evalHandoff } from "./handoff.mjs";
import { evaluate as evalSessionStart } from "./session-start.mjs";
import { evaluate as evalStopChecks } from "./stop-checks.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(HERE, "..", "..");
const STATE = path.join(HERE, ".agy-state.json");
const OBSERVATIONS = path.join(HERE, ".observations");
const RAW_SAMPLES = 12;

export const HOOKS = ["session-start", "handoff", "guard-bash", "guard-docs", "guard-read", "after-docs", "stop-checks"];

const IN_PROCESS_EVALUATORS = {
  "guard-bash": evalGuardBash,
  "guard-docs": evalGuardDocs,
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

/** Every string argument that could be a path — the read tools name theirs differently. */
function pathArgs(payload) {
  const args = payload?.toolCall?.args ?? {};
  return Object.values(args).filter((v) => typeof v === "string" && v.length > 0 && v.length < 1024);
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

/**
 * The `Read(...)` deny rule or secret filename (`isSecretName`) a path hits, or null.
 */
export function readDenyHit(values, rules, root = ROOT) {
  const denied = rules.map((r) => r.replace(/^\.\//, ""));
  for (const value of values) {
    if (isSecretName(value)) return path.basename(value);
    let rel;
    try {
      rel = path.relative(root, path.resolve(root, value)).split(path.sep).join("/");
    } catch {
      continue;
    }
    const hit = denied.find((d) => rel === d);
    if (hit) return hit;
  }
  return null;
}

/** Antigravity payload → the Claude Code payload the existing hook reads. */
export function toClaudeInput(hook, payload) {
  switch (hook) {
    case "guard-bash":
      return { tool_name: "Bash", tool_input: { command: commandOf(payload) } };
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
    case "guard-docs": {
      if (child.status === 2) return deny(String(child.stderr || "Refused by " + hook).trim());
      const specific = out?.hookSpecificOutput;
      if (specific?.permissionDecision === "deny") return deny(specific.permissionDecisionReason ?? "Refused by " + hook);
      return allow;
    }
    case "session-start":
    case "handoff": {
      const text = out?.hookSpecificOutput?.additionalContext;
      return text ? { systemMessage: { systemMessage: text } } : {};
    }
    case "stop-checks":
      return out?.decision === "block" ? { decision: "continue", reason: out.reason } : {};
    default:
      return {};
  }
}

/** True the first time a conversation is seen by this hook — atomic write prevents parallel corruption. */
function firstCallOf(conversationId, hook) {
  if (!conversationId) return false;
  const key = `${hook}:${conversationId}`;
  const state = readJsonSafe(STATE, {});
  const seen = Array.isArray(state.conversations) ? state.conversations : [];
  if (seen.includes(key)) return false;
  try {
    writeAtomicJson(STATE, { ...state, conversations: [...seen, key].slice(-100) });
  } catch {
    /* non-fatal */
  }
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
  const evaluator = IN_PROCESS_EVALUATORS[hook];
  if (evaluator) {
    try {
      const res = evaluator(input, ROOT);
      return { status: res.status ?? 0, output: res.output ?? {}, stdout: "", stderr: res.stderr ?? "" };
    } catch {
      return { status: 0, output: {}, stdout: "", stderr: "" };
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
  let payload = {};
  try {
    payload = raw ? JSON.parse(raw) : {};
  } catch {
    payload = {};
  }

  if (hook === "guard-read") {
    const hit = readDenyHit(pathArgs(payload), denyRules(settings(), "Read"));
    return hit
      ? deny(
          `Refused: ${hit} holds secrets or is denied in .claude/settings.json (MODEL-RULES §5). ` +
            "`.env.example` is readable; ask the owner for non-secret configuration values instead."
        )
      : allow;
  }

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
}

const PRE_TOOL = new Set(["guard-bash", "guard-docs", "guard-read"]);

async function main() {
  const hook = process.argv[2] ?? "";
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  keepSample(hook, raw);
  let answer;
  try {
    answer = HOOKS.includes(hook) ? handle(hook, raw) : {};
  } catch {
    answer = {};
  }
  if (PRE_TOOL.has(hook) && !answer?.decision) answer = allow;
  process.stdout.write(JSON.stringify(answer));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => process.stdout.write(PRE_TOOL.has(process.argv[2] ?? "") ? JSON.stringify(allow) : "{}"));
}
