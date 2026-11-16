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
//   start          PreInvocation — once per conversation: handoff note + branch and dirty count
//   stop           Stop — refreshes this workspace's handoff pointer
//
// Antigravity's contract (seen live 2026-09-23): a PreToolUse answer must be an
// explicit {"decision": ...} — `{}` or no output denies every tool — and a hook that
// exits non-zero refuses the tool. Every path prints valid JSON and exits 0; a
// failure inside a guard allows, as the project guards do.
import { existsSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  FAIL_CLOSED_REASON,
  SECRET_READ,
  extractReadCandidates,
  firstCall,
  gitLine,
  handoff,
  isSecretName,
  loadProtectedPaths,
  reasonFor,
  refusalFor,
  sandboxRequirementFor,
} from "./core.mjs";

export { isSecretName, refusalFor } from "./core.mjs";

const allow = { decision: "allow" };
const deny = (why) => ({ decision: "deny", reason: reasonFor(why) });
const denyRaw = (reason) => ({ decision: "deny", reason });
const PRE_TOOL = new Set(["guard-command", "guard-read"]);

const workspaceOf = (payload) => {
  const p = payload?.workspacePaths?.[0];
  return p ? path.resolve(String(p)) : null;
};

/** True when the workspace wires its own Antigravity harness; the global one then stands aside. */
export function projectHarness(ws) {
  return Boolean(ws) && existsSync(path.join(ws, ".agents", "hooks.json"));
}

const handoffInput = (event, payload) => ({
  hook_event_name: event,
  session_id: payload?.conversationId ?? null,
  transcript_path: payload?.transcriptPath ?? null,
  shell: "antigravity",
  model: payload?.modelName ?? null,
  artifact_dir: payload?.artifactDirectoryPath ?? null,
});

export function handle(hook, payload) {
  if (PRE_TOOL.has(hook) && (!payload || typeof payload !== "object" || Array.isArray(payload))) {
    return denyRaw(FAIL_CLOSED_REASON);
  }
  const ws = workspaceOf(payload);
  const standAside = projectHarness(ws);
  switch (hook) {
    case "guard-command": {
      if (standAside) return allow;
      const command = String(payload?.toolCall?.args?.CommandLine ?? payload?.toolCall?.args?.command ?? "");
      const protectedPaths = ws ? loadProtectedPaths(ws) : [];
      const why = refusalFor(command, { protectedPaths, root: ws });
      if (why) return deny(why);
      if (process.env.HARNESS_NO_SANDBOX_WRAP !== "1" && ws && existsSync(path.join(ws, "scripts", "sandbox-run.mjs"))) {
        const req = sandboxRequirementFor(command, { root: ws, protectedPaths });
        if (req) return denyRaw(`Sandboxed by harness: ${req.reason}. Rerun using: ${req.wrappedCommand}`);
      }
      return allow;
    }
    case "guard-read": {
      if (standAside) return allow;
      const candidates = extractReadCandidates(payload?.toolCall?.name, payload?.toolCall?.args);
      return candidates.some(isSecretName) ? deny(SECRET_READ) : allow;
    }
    case "start": {
      if (standAside || !ws || !firstCall(payload?.conversationId)) return {};
      const note = [handoff(handoffInput("SessionStart", payload), ws), gitLine(ws)].filter(Boolean).join("\n");
      return note ? { systemMessage: { systemMessage: note } } : {};
    }
    case "stop": {
      if (!standAside && ws) handoff(handoffInput("Stop", payload), ws);
      return {};
    }
    default:
      return {};
  }
}

async function main() {
  const hook = process.argv[2] ?? "";
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let answer;
  try {
    if (PRE_TOOL.has(hook)) {
      if (!raw.trim()) {
        answer = denyRaw(FAIL_CLOSED_REASON);
      } else {
        const parsed = JSON.parse(raw);
        answer = handle(hook, parsed);
      }
    } else {
      answer = handle(hook, raw.trim() ? JSON.parse(raw) : {});
    }
  } catch {
    answer = PRE_TOOL.has(hook) ? denyRaw(FAIL_CLOSED_REASON) : {};
  }
  if (PRE_TOOL.has(hook) && !answer?.decision) answer = denyRaw(FAIL_CLOSED_REASON);
  process.stdout.write(JSON.stringify(answer));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() =>
    process.stdout.write(PRE_TOOL.has(process.argv[2] ?? "") ? JSON.stringify(denyRaw(FAIL_CLOSED_REASON)) : "{}")
  );
}
