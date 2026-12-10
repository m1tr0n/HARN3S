#!/usr/bin/env node
// PreToolUse guard for Claude Code `Agent|Task` (docs/PLAN-OPUS-5-5.md, C8). Each sub-agent re-reads
// context and its report comes back into this one, so delegation multiplies cost; the harness caps
// sub-agents per session at HARNESS_MAX_SUBAGENTS (default 4). The count lives in the harness state
// directory and is checked and raised under its file lock; a lock that cannot be taken or a count
// that cannot be read or kept is a refusal, so parallel calls cannot overshoot.
import { existsSync, readFileSync, unlinkSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, resolveStateDir } from "../../harness/global/audit.mjs";
import { FAIL_CLOSED_REASON, REFUSAL_RULES, acquireLock, reasonFor, writeAtomicJson } from "../../harness/global/core.mjs";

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

/** Number of sub-agents requested by one call (`Subagents` array on Antigravity, else 1). */
export function requestedSubagents(payload = {}) {
  const input = payload?.tool_input ?? payload?.toolCall?.args ?? {};
  return Array.isArray(input?.Subagents) && input.Subagents.length > 0 ? input.Subagents.length : 1;
}

/** Pure verdict for a session that has already started `started` sub-agents. */
export function decide(payload = {}, started = 0, max = maxSubagents()) {
  const sessionId = payload?.session_id || payload?.conversationId || "default";
  const input = payload?.tool_input ?? payload?.toolCall?.args ?? {};
  const batch = requestedSubagents(payload);
  const firstSub = Array.isArray(input?.Subagents) ? input.Subagents[0] : null;
  const agent = String(input?.subagent_type ?? input?.description ?? firstSub?.TypeName ?? firstSub?.Role ?? "").slice(0, 60);
  if (started + batch <= max) return { decision: "allow", sessionId, agent, started };
  const detail = batch > 1
    ? `this session has started ${started} sub-agents and requested ${batch} more, exceeding the limit of ${max} (HARNESS_MAX_SUBAGENTS); finish the work in this context`
    : `this session has started ${started} sub-agents, the limit is ${max} (HARNESS_MAX_SUBAGENTS); finish the work in this context`;
  return {
    decision: "deny",
    ruleId: REFUSAL_RULES.SUBAGENT_LIMIT,
    sessionId,
    agent,
    started,
    reason: reasonFor(detail),
  };
}

/** Tools that start a sub-agent; anything else the matcher sends is let through uncounted. */
export const SUBAGENT_TOOLS = Object.freeze(["Agent", "Task", "invoke_subagent", "spawn_agent", "subagent"]);

/** Reads the count: 0 when the file is absent, otherwise a whole number ≥ 0 or a thrown error. */
function readStarted(file) {
  if (!existsSync(file)) return { prev: {}, started: 0 };
  const prev = JSON.parse(readFileSync(file, "utf8"));
  const started = prev?.started ?? 0;
  if (!prev || typeof prev !== "object" || Array.isArray(prev) || !Number.isInteger(started) || started < 0) throw new Error("bad sub-agent counter");
  return { prev, started };
}

/** Checks and raises the count under the counter's lock; null when the count cannot be kept. */
function countUnderLock(file, payload, max, lockTimeoutMs) {
  const lockPath = `${file}.lock`;
  const token = acquireLock(lockPath, lockTimeoutMs);
  if (!token) return null;
  try {
    const { prev, started } = readStarted(file);
    const batch = requestedSubagents(payload);
    const verdict = decide(payload, started, max);
    if (verdict.decision !== "allow") return verdict;
    writeAtomicJson(file, { ...prev, started: started + batch });
    return readStarted(file).started === started + batch ? verdict : null;
  } catch {
    return null;
  } finally {
    try { if (readFileSync(lockPath, "utf8").trim() === token) unlinkSync(lockPath); } catch {}
  }
}

export function evaluate(payload = {}, root = DEFAULT_ROOT, opts = {}) {
  const t0 = performance.now();
  const max = opts?.max ?? maxSubagents();
  const tool = payload?.tool_name ?? payload?.toolCall?.name;
  const shell = payload?.shell || "claude-code";
  const sessionId = payload?.session_id || payload?.conversationId || "default";
  if (tool !== undefined && !SUBAGENT_TOOLS.includes(tool)) return { status: 0, output: {} };
  let verdict;
  try {
    verdict = countUnderLock(counterFile(root, sessionId), payload, max, opts?.lockTimeoutMs ?? 2000);
  } catch {
    verdict = null;
  }
  // The count could not be read or kept: refuse rather than delegate without a limit.
  if (!verdict) verdict = { decision: "deny", ruleId: REFUSAL_RULES.SUBAGENT_LIMIT, sessionId, reason: reasonFor("the harness could not keep the sub-agent count for this session; finish the work in this context") };
  if (opts?.audit !== false) {
    safeAudit({ session: verdict.sessionId, shell, hook: "guard-agent", tool: tool || "Agent", decision: verdict.decision, ruleId: verdict.ruleId, reason: verdict.agent, durationMs: performance.now() - t0 }, root);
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
