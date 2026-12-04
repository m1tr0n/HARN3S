#!/usr/bin/env node
// PreToolUse guard for Claude Code `Agent|Task` (docs/PLAN-OPUS-5-5.md, C8). Each sub-agent re-reads
// context and its report comes back into this one, so delegation multiplies cost; the harness caps
// sub-agents per session at HARNESS_MAX_SUBAGENTS (default 4). The count lives in the harness state
// directory and is checked and raised under its file lock, so parallel calls cannot overshoot.
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, resolveStateDir } from "../../harness/global/audit.mjs";
import { FAIL_CLOSED_REASON, REFUSAL_RULES, readJsonSafe, reasonFor, updateJsonState } from "../../harness/global/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");
export const DEFAULT_MAX_SUBAGENTS = 4;

const denyOutput = (reason) => ({
  hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason },
});
const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };
const safeSessionKey = (s) => (String(s || "default").trim() || "default").replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "_").slice(0, 64) || "default";

/** The limit from `HARNESS_MAX_SUBAGENTS`: a whole number ≥ 0, otherwise the default. */
export function maxSubagents(env = process.env) {
  const raw = String(env?.HARNESS_MAX_SUBAGENTS ?? "").trim();
  return /^\d{1,4}$/.test(raw) ? Number(raw) : DEFAULT_MAX_SUBAGENTS;
}

export const counterFile = (root, sessionId) => path.join(resolveStateDir(root), `subagents-${safeSessionKey(sessionId)}.json`);

/** Pure verdict for a session that has already started `started` sub-agents. */
export function decide(payload = {}, started = 0, max = maxSubagents()) {
  const sessionId = payload?.session_id || "default";
  const agent = String(payload?.tool_input?.subagent_type ?? payload?.tool_input?.description ?? "").slice(0, 60);
  if (started < max) return { decision: "allow", sessionId, agent, started };
  return {
    decision: "deny",
    ruleId: REFUSAL_RULES.SUBAGENT_LIMIT,
    sessionId,
    agent,
    started,
    reason: reasonFor(`this session has started ${started} sub-agents, the limit is ${max} (HARNESS_MAX_SUBAGENTS); finish the work in this context`),
  };
}

export function evaluate(payload = {}, root = DEFAULT_ROOT, opts = {}) {
  const t0 = performance.now();
  const max = opts?.max ?? maxSubagents();
  let verdict;
  try {
    const file = counterFile(root, payload?.session_id || "default");
    updateJsonState(file, (prev) => {
      const started = Number.isInteger(prev?.started) ? prev.started : 0;
      verdict = decide(payload, started, max);
      return verdict.decision === "allow" ? { ...prev, started: started + 1 } : prev;
    });
    // updateJsonState ignores a failed write; a count that did not stick would mean no limit.
    if (verdict?.decision === "allow" && readJsonSafe(file, {})?.started !== verdict.started + 1) verdict = null;
  } catch {
    verdict = null;
  }
  // The count could not be read or kept: refuse rather than delegate without a limit.
  if (!verdict) verdict = { decision: "deny", ruleId: REFUSAL_RULES.SUBAGENT_LIMIT, sessionId: payload?.session_id || "default", reason: reasonFor("the harness could not keep the sub-agent count for this session; finish the work in this context") };
  if (opts?.audit !== false) {
    safeAudit({ session: verdict.sessionId, shell: "claude-code", hook: "guard-agent", tool: payload?.tool_name || "Agent", decision: verdict.decision, ruleId: verdict.ruleId, reason: verdict.agent, durationMs: performance.now() - t0 }, root);
  }
  return verdict.decision === "allow"
    ? { status: 0, output: {} }
    : { status: 0, output: denyOutput(verdict.reason), ruleId: verdict.ruleId };
}

function failClosed() {
  safeAudit({ hook: "guard-agent", shell: "claude-code", tool: "Agent", decision: "deny", reason: FAIL_CLOSED_REASON }, DEFAULT_ROOT);
  process.stdout.write(JSON.stringify(denyOutput(FAIL_CLOSED_REASON)));
  process.stderr.write(FAIL_CLOSED_REASON);
  process.exitCode = 2;
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let payload;
  try { payload = JSON.parse(raw); } catch { return failClosed(); }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return failClosed();
  const { output } = evaluate(payload);
  process.stdout.write(JSON.stringify(output));
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(failClosed);
}
