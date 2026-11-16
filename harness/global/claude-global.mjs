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
//   guard-command  PreToolUse Bash                  — the same refusals as the Antigravity entry point
//   guard-read     PreToolUse Read|Grep|Glob        — refuses secret files
//   guard-write    PreToolUse Write|Edit|MultiEdit  — refuses out-of-workspace, .git/hooks, secret & unapproved protected writes
//   start          SessionStart                     — handoff note (shared pointer with Antigravity) + branch
//   stop           Stop                             — refreshes the pointer
//
// Claude Code's contract: a refusal is `hookSpecificOutput.permissionDecision: "deny"`;
// `{}` lets the tool run. Any failure here prints `{}` — a broken global guard must
// not stop work in every project on the machine.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  FAIL_CLOSED_REASON,
  SECRET_READ,
  extractReadCandidates,
  gitLine,
  handoff,
  isSecretName,
  loadProtectedPaths,
  reasonFor,
  refusalFor,
  sandboxRequirementFor,
} from "./core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const denyRaw = (reason) => ({
  hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason },
});
const deny = (why) => denyRaw(reasonFor(why));
const PRE_TOOL = new Set(["guard-command", "guard-read", "guard-write"]);

function workspaceOf(input) {
  const p = input?.cwd || process.env.CLAUDE_PROJECT_DIR || input?.workspacePaths?.[0];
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
  if (PRE_TOOL.has(hook) && (!input || typeof input !== "object" || Array.isArray(input))) {
    return denyRaw(FAIL_CLOSED_REASON);
  }
  const ws = workspaceOf(input);
  if (projectHarness(ws)) return {};
  switch (hook) {
    case "guard-command": {
      const command = String(input?.tool_input?.command ?? "");
      const protectedPaths = ws ? loadProtectedPaths(ws) : [];
      const why = refusalFor(command, { protectedPaths, root: ws });
      if (why) return deny(why);
      const localSbx = ws ? path.join(ws, "scripts", "sandbox-run.mjs") : null;
      const globalSbx = path.join(process.env.AGENT_HARNESS_HOME || HERE, "sandbox-run.mjs");
      const sandboxScript =
        localSbx && existsSync(localSbx)
          ? "scripts/sandbox-run.mjs"
          : existsSync(globalSbx)
            ? globalSbx.replace(/\\/g, "/")
            : null;
      if (process.env.HARNESS_NO_SANDBOX_WRAP !== "1" && sandboxScript) {
        const req = sandboxRequirementFor(command, { root: ws, protectedPaths, sandboxScript });
        if (req) {
          return {
            hookSpecificOutput: {
              hookEventName: "PreToolUse",
              permissionDecision: "allow",
              permissionDecisionReason: `Sandboxed by harness: ${req.reason}`,
              updatedInput: { ...(input?.tool_input ?? {}), command: req.wrappedCommand },
            },
          };
        }
      }
      return {};
    }
    case "guard-read": {
      const candidates = extractReadCandidates(input?.tool_name, input?.tool_input);
      return candidates.some(isSecretName) ? deny(SECRET_READ) : {};
    }
    case "guard-write": {
      const inputObj = input?.tool_input ?? input?.toolCall?.args ?? {};
      const target = inputObj.file_path ?? inputObj.TargetFile ?? inputObj.Path ?? inputObj.path;
      if (!target) return {};
      const normTarget = String(target).replace(/\\/g, "/");
      if (normTarget.includes("/.gemini/antigravity/brain/")) return {};
      const root = ws || process.cwd();
      const rel = path.relative(root, path.resolve(root, normTarget)).split(path.sep).join("/");
      if (rel.startsWith("..") || path.posix.isAbsolute(rel)) {
        return denyRaw(`Blocked: ${target} is outside the workspace root (${root}); modifying host or global harness files is refused.`);
      }
      if (/^\.git\/(?:hooks(?:\/|$)|config$|info(?:\/|$))/i.test(rel)) {
        return denyRaw(`Blocked: modifying ${rel} is refused (git hooks and config are protected).`);
      }
      if (isSecretName(path.posix.basename(normTarget))) {
        return denyRaw(`Blocked: ${rel} is a secret/credential file; writing live secret files is refused (\`.env.example\` is allowed).`);
      }
      if (
        ws &&
        rel.toLowerCase() !== "docs/decisions.md" &&
        loadProtectedPaths(ws).some((p) => p.toLowerCase() === rel.toLowerCase())
      ) {
        let hasDecision = false;
        try {
          const diff = execFileSync("git", ["diff", "--unified=0", "HEAD", "--", "docs/DECISIONS.md"], {
            cwd: ws,
            encoding: "utf8",
          });
          hasDecision = /^\+## \d{4}-\d{2}-\d{2}\s+—/m.test(diff);
        } catch {}
        if (!hasDecision) {
          return denyRaw(`Blocked: ${rel} is protected (docs/PROTECTED.txt) and docs/DECISIONS.md has no pending entry.`);
        }
      }
      return {};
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

function failClosed() {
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
        failClosed();
        return;
      }
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        failClosed();
        return;
      }
      process.stdout.write(JSON.stringify(handle(hook, parsed)));
    } else {
      const parsed = raw.trim() ? JSON.parse(raw) : {};
      process.stdout.write(JSON.stringify(handle(hook, parsed)));
    }
  } catch {
    if (PRE_TOOL.has(hook)) failClosed();
    else process.stdout.write("{}");
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => {
    if (PRE_TOOL.has(process.argv[2] ?? "")) failClosed();
    else process.stdout.write("{}");
  });
}
