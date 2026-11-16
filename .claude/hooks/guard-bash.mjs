#!/usr/bin/env node
// PreToolUse guard for Bash. Delegates to the unified recursive shell analyzer in
// `harness/global/core.mjs` and exports `evaluate(payload, root)` for zero-spawn
// in-process invocation by `agy-adapter.mjs`.
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  FAIL_CLOSED_REASON,
  loadProtectedPaths,
  reasonFor,
  refusalFor,
  sandboxRequirementFor,
} from "../../harness/global/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");

const denyOutput = (reason) => ({
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: "deny",
    permissionDecisionReason: reason,
  },
});

/**
 * Pure synchronous evaluator for both in-process adapter dispatch and CLI execution.
 * Returns `{ status: 0, output: object }`.
 */
export function evaluate(payload, root = DEFAULT_ROOT) {
  const command = String(payload?.tool_input?.command ?? "");
  if (!command.trim()) return { status: 0, output: {} };

  const protectedPaths = loadProtectedPaths(root);
  const why = refusalFor(command, { protectedPaths, root });
  if (why) return { status: 0, output: denyOutput(reasonFor(why)) };

  if (process.env.HARNESS_NO_SANDBOX_WRAP !== "1") {
    const req = sandboxRequirementFor(command, { root, protectedPaths });
    if (req) {
      return {
        status: 0,
        output: {
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "allow",
            permissionDecisionReason: `Sandboxed by harness: ${req.reason}`,
            updatedInput: { ...(payload?.tool_input ?? {}), command: req.wrappedCommand },
          },
        },
      };
    }
  }

  return { status: 0, output: {} };
}

function failClosed() {
  process.stdout.write(JSON.stringify(denyOutput(FAIL_CLOSED_REASON)));
  process.exitCode = 2;
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  try {
    if (!raw.trim()) {
      failClosed();
      return;
    }
    const payload = JSON.parse(raw);
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      failClosed();
      return;
    }
    const { output } = evaluate(payload);
    process.stdout.write(JSON.stringify(output));
  } catch {
    failClosed();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(failClosed);
}
