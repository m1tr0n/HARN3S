#!/usr/bin/env node
// The global harness, Claude Code entry point (DECISIONS 2026-09-24). Installed by
// `npm run harness:global` into ~/.agent-harness/ and wired in the user settings
// (~/.claude/settings.json), so every project opened in Claude Code gets it.
//
// A project that wires its own hooks in `.claude/settings.json` (as zapka.kz does)
// is left entirely to them: this file then prints `{}` and does nothing, because
// Claude Code runs user and project hooks together and every refusal and note
// would otherwise come twice.
//
//   guard-command  PreToolUse Bash       — the same refusals as the Antigravity entry point
//   guard-read     PreToolUse Read|Grep  — refuses secret files
//   start          SessionStart          — handoff note (shared pointer with Antigravity) + branch
//   stop           Stop                  — refreshes the pointer
//
// Claude Code's contract: a refusal is `hookSpecificOutput.permissionDecision: "deny"`;
// `{}` lets the tool run. Any failure here prints `{}` — a broken global guard must
// not stop work in every project on the machine.
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { SECRET_READ, gitLine, handoff, isSecretName, reasonFor, refusalFor } from "./core.mjs";

const deny = (why) => ({
  hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reasonFor(why) },
});

function workspaceOf(input) {
  const p = process.env.CLAUDE_PROJECT_DIR || input?.cwd;
  return p ? path.resolve(String(p)) : null;
}

/** True when the project's own Claude Code settings wire hooks; the global layer then stands aside. */
export function projectHarness(ws) {
  if (!ws) return false;
  for (const f of ["settings.json", "settings.local.json"]) {
    try {
      const s = JSON.parse(readFileSync(path.join(ws, ".claude", f), "utf8"));
      if (s?.hooks && Object.keys(s.hooks).length) return true;
    } catch { /* absent or unreadable: not a project harness */ }
  }
  return false;
}

const handoffInput = (event, input) => ({
  hook_event_name: event,
  session_id: input?.session_id ?? null,
  transcript_path: input?.transcript_path ?? null,
  shell: "claude-code",
});

export function handle(hook, input) {
  const ws = workspaceOf(input);
  if (projectHarness(ws)) return {};
  switch (hook) {
    case "guard-command": {
      const why = refusalFor(input?.tool_input?.command ?? "");
      return why ? deny(why) : {};
    }
    case "guard-read": {
      const t = input?.tool_input ?? {};
      const paths = [t.file_path, t.path, t.glob].filter((v) => typeof v === "string");
      return paths.some(isSecretName) ? deny(SECRET_READ) : {};
    }
    case "start": {
      if (!ws || !existsSync(ws)) return {};
      const note = [handoff(handoffInput("SessionStart", input), ws), gitLine(ws)].filter(Boolean).join("\n");
      return note ? { hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: note } } : {};
    }
    case "stop": {
      if (ws) handoff(handoffInput("Stop", input), ws);
      return {};
    }
    default:
      return {};
  }
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let answer;
  try {
    answer = handle(process.argv[2] ?? "", raw ? JSON.parse(raw) : {});
  } catch {
    answer = {};
  }
  process.stdout.write(JSON.stringify(answer));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => process.stdout.write("{}"));
}
