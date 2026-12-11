#!/usr/bin/env node
// PreToolUse guard for Claude Code `Agent|Task` (docs/PLAN-OPUS-5-5.md, C8). Each sub-agent re-reads
// context and its report comes back into this one, so delegation multiplies cost; the harness caps
// sub-agents per session at HARNESS_MAX_SUBAGENTS (default 4); `reviewer` and `web-fetch` have their
// own budgets (SEPARATE_BUDGETS). The count lives in the harness state
// directory and is checked and raised under its file lock; a lock that cannot be taken or a count
// that cannot be read or kept is a refusal, so parallel calls cannot overshoot.
import { closeSync, existsSync, lstatSync, openSync, readdirSync, readFileSync, readSync, unlinkSync } from "node:fs";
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

/**
 * Sub-agent types with their own per-session budget outside `HARNESS_MAX_SUBAGENTS` (DECISIONS
 * 2026-12-11): the review that `npm run verify` asks for, and `web-fetch`, which stands in for a
 * page-reading tool on some hosts and does not re-read this conversation.
 */
export const SEPARATE_BUDGETS = Object.freeze({ reviewer: 2, "web-fetch": 8 });

/**
 * The one project agent file allowed to declare each separately budgeted name: the protected
 * reviewer definition, and none for `web-fetch`, a host's own agent (DECISIONS 2026-12-11, review).
 */
export const BUDGET_DEFINITION = Object.freeze({ reviewer: ".claude/agents/reviewer.md", "web-fetch": null });
const MAX_AGENT_ENTRIES = 500;

/** The first `bytes` of a file as text: enough for its frontmatter. */
function readHead(file, bytes = 8192) {
  const fd = openSync(file, "r");
  try {
    const buf = Buffer.alloc(bytes);
    return buf.toString("utf8", 0, readSync(fd, buf, 0, bytes, 0));
  } finally {
    closeSync(fd);
  }
}

/**
 * Root-relative paths of the agent files under `.claude/agents` that declare `name` (frontmatter
 * `name:` or the file name, case ignored); null when that folder cannot be read whole: a link, a
 * read error, nesting deeper than 4 or more than MAX_AGENT_ENTRIES entries.
 */
export function agentFilesNamed(root, name) {
  const want = String(name ?? "").trim().toLowerCase();
  const base = path.join(root, ".claude", "agents");
  const found = [];
  let seen = 0;
  const walk = (dir, depth) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (++seen > MAX_AGENT_ENTRIES || depth > 4 || entry.isSymbolicLink()) throw new Error("agent folder not readable whole");
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(abs, depth + 1);
        continue;
      }
      if (!entry.isFile() || !/\.md$/i.test(entry.name)) continue;
      const front = /^---\r?\n([\s\S]*?)\r?\n---/.exec(readHead(abs))?.[1] ?? "";
      const declared = /^name\s*:\s*["']?([^"'\r\n#]*?)["']?\s*(?:#.*)?$/m.exec(front)?.[1]?.trim().toLowerCase();
      if (declared === want || entry.name.slice(0, -3).toLowerCase() === want) {
        found.push(path.relative(root, abs).split(path.sep).join("/"));
      }
    }
  };
  try {
    if (!existsSync(base)) return [];
    const st = lstatSync(base);
    if (st.isSymbolicLink() || !st.isDirectory()) return null;
    walk(base, 0);
    return found;
  } catch {
    return null;
  }
}

/** Whether `type` may use its own budget: no project agent file but its protected definition declares that name. */
export function separateBudgetHolds(root, type) {
  if (!Object.hasOwn(BUDGET_DEFINITION, type)) return false;
  const files = agentFilesNamed(root, type);
  return Array.isArray(files) && files.every((f) => f === BUDGET_DEFINITION[type]);
}

/**
 * The budget a call counts against: its type's own, while only that type's protected definition
 * declares the name under `root`, otherwise the shared one. A shared limit of 0 turns every sub-agent off.
 */
export function budgetOf(payload = {}, max = maxSubagents(), root = DEFAULT_ROOT) {
  const type = String(payload?.tool_input?.subagent_type ?? "").trim();
  if (!Object.hasOwn(SEPARATE_BUDGETS, type) || !separateBudgetHolds(root, type)) return { type: null, max };
  return { type, max: max === 0 ? 0 : SEPARATE_BUDGETS[type] };
}

export const counterFile = (root, sessionId) => path.join(resolveStateDir(root), `subagents-${safeSessionKey(sessionId)}.json`);

/** Pure verdict for a session that has already started `started` sub-agents of the budget `type` (null: the shared one). */
export function decide(payload = {}, started = 0, max = maxSubagents(), type = null) {
  const sessionId = payload?.session_id || "default";
  const agent = String(payload?.tool_input?.subagent_type ?? payload?.tool_input?.description ?? "").slice(0, 60);
  if (started < max) return { decision: "allow", sessionId, agent, started };
  const limit = max === 0
    ? "sub-agents are turned off for this session (HARNESS_MAX_SUBAGENTS=0)"
    : type
      ? `this session has started ${started} \`${type}\` sub-agents, the limit for that type is ${max}`
      : `this session has started ${started} sub-agents, the limit is ${max} (HARNESS_MAX_SUBAGENTS)`;
  return {
    decision: "deny",
    ruleId: REFUSAL_RULES.SUBAGENT_LIMIT,
    sessionId,
    agent,
    started,
    reason: reasonFor(`${limit}; finish the work in this context`),
  };
}

/** Tools that start a sub-agent; anything else the matcher sends is let through uncounted. */
export const SUBAGENT_TOOLS = Object.freeze(["Agent", "Task"]);

/**
 * Reads the counts: 0 when the file is absent, otherwise whole numbers ≥ 0 or a thrown error.
 * `started` is the shared budget; `byType` holds the separate ones (absent in older files).
 */
function readStarted(file) {
  if (!existsSync(file)) return { prev: {}, started: 0, byType: {} };
  const prev = JSON.parse(readFileSync(file, "utf8"));
  const whole = (n) => Number.isInteger(n) && n >= 0;
  const isMap = (o) => Boolean(o) && typeof o === "object" && !Array.isArray(o);
  const started = prev?.started === undefined ? 0 : prev.started;
  const byType = prev?.byType === undefined ? {} : prev.byType;
  if (!isMap(prev) || !whole(started) || !isMap(byType) || !Object.values(byType).every(whole)) throw new Error("bad sub-agent counter");
  return { prev, started, byType };
}

/** Checks and raises the count under the counter's lock; null when the count cannot be kept. */
function countUnderLock(file, payload, max, lockTimeoutMs, root = DEFAULT_ROOT) {
  const lockPath = `${file}.lock`;
  const token = acquireLock(lockPath, lockTimeoutMs);
  if (!token) return null;
  try {
    const { prev, started, byType } = readStarted(file);
    const budget = budgetOf(payload, max, root);
    const used = budget.type ? byType[budget.type] ?? 0 : started;
    const verdict = decide(payload, used, budget.max, budget.type);
    if (verdict.decision !== "allow") return verdict;
    writeAtomicJson(file, budget.type ? { ...prev, started, byType: { ...byType, [budget.type]: used + 1 } } : { ...prev, started: started + 1 });
    const after = readStarted(file);
    return (budget.type ? after.byType[budget.type] : after.started) === used + 1 ? verdict : null;
  } catch {
    return null;
  } finally {
    try { if (readFileSync(lockPath, "utf8").trim() === token) unlinkSync(lockPath); } catch {}
  }
}

export function evaluate(payload = {}, root = DEFAULT_ROOT, opts = {}) {
  const t0 = performance.now();
  const max = opts?.max ?? maxSubagents();
  const tool = payload?.tool_name;
  if (tool !== undefined && !SUBAGENT_TOOLS.includes(tool)) return { status: 0, output: {} };
  let verdict;
  try {
    verdict = countUnderLock(counterFile(root, payload?.session_id || "default"), payload, max, opts?.lockTimeoutMs ?? 2000, root);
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
