#!/usr/bin/env node
// PreToolUse guard for Bash. Delegates to the unified recursive shell analyzer in
// `harness/global/core.mjs` and exports `evaluate(payload, root)` for zero-spawn
// in-process invocation by `agy-adapter.mjs`.
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { reasonFor, refusalFor } from "../../harness/global/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");

function loadProtectedPaths(root) {
  try {
    return readFileSync(path.join(root, "docs", "PROTECTED.txt"), "utf8")
      .split(/\r?\n/)
      .map((line) => line.replace(/#.*/, "").trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}

/**
 * Pure synchronous evaluator for both in-process adapter dispatch and CLI execution.
 * Returns `{ status: 0, output: object }`.
 */
export function evaluate(payload, root = DEFAULT_ROOT) {
  const command = String(payload?.tool_input?.command ?? "");
  if (!command.trim()) return { status: 0, output: {} };

  const protectedPaths = loadProtectedPaths(root);
  const why = refusalFor(command, { protectedPaths, root });
  if (!why) return { status: 0, output: {} };

  return {
    status: 0,
    output: {
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: reasonFor(why),
      },
    },
  };
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  if (!raw.trim()) {
    process.stdout.write("{}");
    return;
  }
  let payload = {};
  try {
    payload = JSON.parse(raw);
  } catch {
    process.stdout.write("{}");
    return;
  }
  const { output } = evaluate(payload);
  process.stdout.write(JSON.stringify(output));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => process.stdout.write("{}"));
}
