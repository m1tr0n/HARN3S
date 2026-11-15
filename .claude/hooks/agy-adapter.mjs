#!/usr/bin/env node
// The third shell. Antigravity runs the same six guards through this file.
//
// Antigravity has hooks (`.agents/hooks.json`), but its contract is not Claude
// Code's: the tool arrives as `toolCall.name` / `toolCall.args.CommandLine`
// instead of `tool_input.command`, a refusal is `{"decision":"deny"}` instead of
// exit 2 or `permissionDecision`, there is no SessionStart (only PreInvocation,
// before every model call), and PostToolUse may answer nothing but `{}`.
// Rewriting six guards for a second contract is six places to drift, which is
// what `zcode.json` avoided by pointing at the same files. This does the same:
// translate the payload in, run the existing hook, translate the answer out.
//
// Two things Claude Code does in its settings rather than in a hook, and which
// Antigravity would therefore silently lose, are enforced here from the SAME
// source — `.claude/settings.json` `permissions.deny`:
//   - `Bash(...)` rules (`git reset --hard`, `git push --force`, `prisma migrate
//     reset`, …) — `guard-bash.mjs` never needed them, the settings did it;
//   - `Read(...)` rules (`.env`, `.env.production`, the Meilisearch key) —
//     Antigravity has no read deny at all, so `guard-read` refuses its file
//     tools the paths Claude Code is refused.
//
// One trap, and the reason `allow()` is written out: Antigravity treats an
// empty answer or `{}` from PreToolUse as an invalid decision and DENIES the
// tool (manaflow-ai/cmux#5358 — every tool call refused). Every PreToolUse
// path below ends in an explicit decision. A failure inside the adapter allows,
// as every guard here does: a broken guard must not become a dead session.
//
// What does not cross: `after-bash.mjs` (Antigravity's PostToolUse payload has
// no command output to spool) and every PostToolUse message to the model
// (the contract only accepts `{}`). `after-docs.mjs` still runs for its side
// effects — LF line endings and the docs index.
//
//   echo '{"toolCall":{"name":"run_command","args":{"CommandLine":"git reset --hard"}}}' \
//     | node .claude/hooks/agy-adapter.mjs guard-bash
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
// From the file's own location, not the payload or the cwd: Antigravity's docs
// do not say which directory a hook runs in.
export const ROOT = path.resolve(HERE, "..", "..");
const STATE = path.join(HERE, ".agy-state.json");
const OBSERVATIONS = path.join(HERE, ".observations");
// The field names below were confirmed on live payloads on 2026-09-23
// (DECISIONS): `toolCall.args.CommandLine`, `TargetFile` for the write tools,
// `AbsolutePath` / `SearchPath` for the read tools. The first few raw payloads
// are still kept, so a changed contract shows up as evidence, not a guess.
const RAW_SAMPLES = 12;

export const HOOKS = ["session-start", "handoff", "guard-bash", "guard-docs", "guard-read", "after-docs", "stop-checks"];

/** PreInvocation carries `invocationNum`; Stop carries `fullyIdle` / `terminationReason`. */
const isInvocation = (payload) => payload != null && "invocationNum" in payload;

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
export function denyRules(settings, kind) {
  const deny = settings?.permissions?.deny ?? [];
  const prefix = `${kind}(`;
  return deny.filter((r) => r.startsWith(prefix) && r.endsWith(")")).map((r) => r.slice(prefix.length, -1));
}

/**
 * The `Bash(...)` deny rule a command hits, or null. `x:*` is a prefix, `x` is
 * exact — Claude Code's meaning. Each segment of a compound command is checked
 * on its own, so `git status && git reset --hard` is not a way around it.
 */
export function bashDenyHit(command, rules) {
  const segments = command.split(/&&|\|\||;|\||\n/).map((s) => s.trim()).filter(Boolean);
  for (const rule of rules) {
    const isPrefix = rule.endsWith(":*");
    const body = isPrefix ? rule.slice(0, -2) : rule;
    for (const segment of segments) {
      if (isPrefix ? segment === body || segment.startsWith(body + " ") : segment === body) return rule;
    }
  }
  return null;
}

/** The `Read(...)` deny rule a path hits, or null. Rules are `./`-relative to the root. */
export function readDenyHit(values, rules, root = ROOT) {
  const denied = rules.map((r) => r.replace(/^\.\//, ""));
  for (const value of values) {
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
      // The one hook that wants the transcript: it reads Antigravity's format
      // itself, and the next session — in whichever shell — reads it through
      // the pointer this leaves (DECISIONS 2026-09-23).
      return {
        hook_event_name: isInvocation(payload) ? "SessionStart" : "Stop",
        session_id: payload?.conversationId ?? null,
        transcript_path: payload?.transcriptPath ?? null,
        shell: "antigravity",
        model: payload?.modelName ?? null,
        artifact_dir: payload?.artifactDirectoryPath ?? null,
      };
    default:
      // session-start and stop-checks read nothing they need from the payload.
      // `transcript_path` is left out on purpose: Antigravity's transcript is
      // not Claude's JSONL, and the spend line would read it as zero.
      return {};
  }
}

/** The existing hook's answer → Antigravity's contract for that event. */
export function toAgyOutput(hook, child) {
  let out = {};
  try {
    out = child.stdout ? JSON.parse(child.stdout) : {};
  } catch {
    out = {};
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
      return text ? { injectSteps: [{ ephemeralMessage: text }] } : {};
    }
    case "stop-checks":
      return out?.decision === "block" ? { decision: "continue", reason: out.reason } : {};
    default:
      return {};
  }
}

function readState() {
  try {
    return JSON.parse(readFileSync(STATE, "utf8"));
  } catch {
    return {};
  }
}

/** True the first time a conversation is seen by this hook — PreInvocation fires on every model call. */
function firstCallOf(conversationId, hook) {
  if (!conversationId) return false;
  const key = `${hook}:${conversationId}`;
  const state = readState();
  const seen = Array.isArray(state.conversations) ? state.conversations : [];
  if (seen.includes(key)) return false;
  try {
    writeFileSync(STATE, JSON.stringify({ ...state, conversations: [...seen, key].slice(-100) }));
  } catch {
    /* a state file that cannot be written means the note may repeat; not worse */
  }
  return true;
}

function keepSample(hook, raw) {
  // Only what Antigravity sent: every real payload carries `conversationId`,
  // and hand-run or test payloads would otherwise use up the samples.
  if (!raw.includes('"conversationId"')) return;
  try {
    mkdirSync(OBSERVATIONS, { recursive: true });
    const samples = readdirSync(OBSERVATIONS).filter((f) => f.startsWith("agy-"));
    if (samples.length >= RAW_SAMPLES) return;
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..*/, "");
    writeFileSync(path.join(OBSERVATIONS, `agy-${stamp}-${hook}-${samples.length}.json`), raw);
  } catch {
    /* diagnostics only */
  }
}

function runHook(hook, input) {
  const file = path.join(HERE, `${hook}.mjs`);
  if (!existsSync(file)) return { status: 0, stdout: "", stderr: "" };
  const child = spawnSync(process.execPath, [file], {
    cwd: ROOT,
    input: JSON.stringify(input),
    encoding: "utf8",
    env: { ...process.env, CLAUDE_PROJECT_DIR: ROOT },
    // Under the per-hook timeouts in `.agents/hooks.json`, so the adapter
    // answers even when the hook it wraps hangs.
    timeout: hook === "stop-checks" ? 40_000 : hook === "after-docs" ? 25_000 : 12_000,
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
          `Refused: ${hit} is denied to every agent in this repository (.claude/settings.json permissions.deny, ` +
            "MODEL-RULES §8). `.env.example` is the template and is readable; ask the owner for a value instead.",
        )
      : allow;
  }

  if (hook === "guard-bash") {
    const rule = bashDenyHit(commandOf(payload), denyRules(settings(), "Bash"));
    if (rule) {
      return deny(
        `Refused: matches the deny rule Bash(${rule}) in .claude/settings.json. ` +
          "It is denied to every agent here. Do not ask the owner to run it by hand (AGENTS.md): " +
          "say that it was refused and why, and change approach.",
      );
    }
  }

  // Once per conversation and per hook: both answer a question a session asks
  // at its start, and PreInvocation fires before every model call.
  if (hook === "session-start" && !firstCallOf(payload?.conversationId, hook)) return {};
  if (hook === "handoff" && isInvocation(payload) && !firstCallOf(payload?.conversationId, hook)) return {};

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
  // The trap from the header: a PreToolUse answer without a decision is a deny.
  if (PRE_TOOL.has(hook) && !answer?.decision) answer = allow;
  process.stdout.write(JSON.stringify(answer));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => process.stdout.write(PRE_TOOL.has(process.argv[2] ?? "") ? JSON.stringify(allow) : "{}"));
}
