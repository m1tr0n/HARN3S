#!/usr/bin/env node
// PreToolUse guard for Bash. Delegates to the unified recursive shell analyzer in
// `harness/global/core.mjs` and exports `evaluate(payload, root)` for zero-spawn
// in-process invocation by `agy-adapter.mjs`.
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, trackSessionAnomaly } from "../../harness/global/audit.mjs";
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

const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };
const safeAnomaly = (root, sessionId, event) => { try { return trackSessionAnomaly(root, sessionId, event); } catch { return null; } };

/**
 * Pure synchronous evaluator for both in-process adapter dispatch and CLI execution.
 * Returns `{ status: 0, output: object }`.
 */
export function evaluate(payload, root = DEFAULT_ROOT, opts = {}) {
  const t0 = performance.now();
  const shouldAudit = opts?.audit !== false;
  const sessionId = payload?.session_id || payload?.conversationId || "default";
  const shell = payload?.shell || "claude-code";
  const tool = String(payload?.tool_name || "Bash");
  const command = String(payload?.tool_input?.command ?? "");
  if (!command.trim()) {
    if (shouldAudit) safeAudit({ session: sessionId, shell, hook: "guard-bash", tool, decision: "allow", durationMs: performance.now() - t0 }, root);
    return { status: 0, output: {} };
  }

  const protectedPaths = loadProtectedPaths(root);
  const why = refusalFor(command, { protectedPaths, root });
  if (why) {
    let reason = reasonFor(why);
    if (shouldAudit) {
      const anomaly = safeAnomaly(root, sessionId, { hook: "guard-bash", tool, decision: "deny", command });
      if (anomaly?.warning) reason = `${reason}\n${anomaly.warning}`;
      safeAudit({ session: sessionId, shell, hook: "guard-bash", tool, decision: "deny", reason: why, command, durationMs: performance.now() - t0 }, root);
    }
    return { status: 0, output: denyOutput(reason) };
  }

  const req = sandboxRequirementFor(command, { root, protectedPaths });
  if (req && process.env.HARNESS_NO_SANDBOX_WRAP !== "1") {
    let anomaly = null;
    if (shouldAudit) {
      anomaly = safeAnomaly(root, sessionId, { hook: "guard-bash", tool, decision: "sandbox", command });
      safeAudit({ session: sessionId, shell, hook: "guard-bash", tool, decision: "sandbox", reason: req.reason, command, sandboxMode: "wrapped", durationMs: performance.now() - t0 }, root);
    }
    return {
      status: 0,
      output: {
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "allow",
          permissionDecisionReason: `Sandboxed by harness: ${req.reason}`,
          updatedInput: { ...(payload?.tool_input ?? {}), command: req.wrappedCommand },
          ...(anomaly?.warning ? { additionalContext: anomaly.warning } : {}),
        },
      },
    };
  }

  let allowAnomaly = null;
  if (shouldAudit) {
    const sandboxMode = req && process.env.HARNESS_NO_SANDBOX_WRAP === "1" ? "unwrapped-env" : undefined;
    allowAnomaly = safeAnomaly(root, sessionId, { hook: "guard-bash", tool, decision: "allow", command });
    safeAudit({ session: sessionId, shell, hook: "guard-bash", tool, decision: "allow", command, ...(sandboxMode ? { sandboxMode } : {}), durationMs: performance.now() - t0 }, root);
  }
  if (allowAnomaly?.warning) {
    return {
      status: 0,
      output: { hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: allowAnomaly.warning } },
    };
  }
  return { status: 0, output: {} };
}

function failClosed() {
  safeAudit({ hook: "guard-bash", shell: "claude-code", tool: "Bash", decision: "deny", reason: FAIL_CLOSED_REASON }, DEFAULT_ROOT);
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
