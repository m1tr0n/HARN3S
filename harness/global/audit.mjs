// Tamper-resistant out-of-workspace hook audit telemetry and session anomaly tracking.
// Shared between global hooks (~/.agent-harness/) and project hooks (.claude/hooks/*.mjs).
//   - Stores hash-chained JSONL logs (<= 400 B/line) in ~/.agent-harness/audit/<keyOf(ws)>/
//   - Session sensors (refusal streak, return to earlier content, repeated output) in ~/.agent-harness/state/<keyOf(ws)>/
//   - Notes of the global entry points: first call of a session, branch line, handoff
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  closeSync, existsSync, fstatSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, writeSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HOME, keyOf, readJsonSafe, updateJsonState, withFileLock } from "./core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const GENESIS_SHA256 = "0".repeat(64);
const MAX_AUDIT_LINE_BYTES = 399; // + "\n" <= 400 B
const VALID_DECISIONS = new Set(["allow", "deny", "sandbox", "warn"]);
const EDIT_TOOL_RE = /^(Write|Edit|MultiEdit|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content)$/i;
const W3C_TRACEPARENT_RE = /^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/i;
const MAX_VISITED_KEYS = 32;

const harnessHome = () => process.env.AGENT_HARNESS_HOME || HOME || path.join(os.homedir(), ".agent-harness");
const sha256Hex = (text) => createHash("sha256").update(text, "utf8").digest("hex");
const normalizeWs = (ws) => path.resolve(String(ws || process.cwd()));

function extractTraceId(event) {
  const explicit = event?.traceId ?? process.env.HARNESS_TRACE_ID ?? "";
  if (explicit) {
    const clean = String(explicit).replace(/[^0-9a-f]/gi, "").slice(0, 16).toLowerCase();
    if (clean) return clean;
  }
  const tp = String(event?.traceparent ?? process.env.TRACEPARENT ?? "").trim();
  const m = tp.match(W3C_TRACEPARENT_RE);
  return m ? m[1].slice(0, 16).toLowerCase() : "";
}

function safeSessionKey(sessionId) {
  const raw = String(sessionId ?? "default").trim() || "default";
  return raw.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "_").slice(0, 64) || "default";
}

/** Resolves tamper-resistant out-of-workspace state directory for `ws`. */
export const resolveStateDir = (ws) => path.join(harnessHome(), "state", keyOf(normalizeWs(ws)));

/** Resolves tamper-resistant out-of-workspace audit directory for `ws`. */
export const resolveAuditDir = (ws) => path.join(harnessHome(), "audit", keyOf(normalizeWs(ws)));

/**
 * Reads and updates one per-session record `<kind>-<session>.json` in the state directory under its
 * lock, and returns the record as it was before (null when there was none or it could not be read).
 * Hooks use it to say a message once per session; a caller treats a thrown error as "no record",
 * which gives the whole message.
 */
export function updateSessionRecord(ws, sessionId, kind, mutator) {
  const dir = resolveStateDir(ws);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, `${String(kind).replace(/[^a-z-]/g, "")}-${safeSessionKey(sessionId)}.json`);
  let before = null;
  updateJsonState(file, (prev) => {
    before = prev && typeof prev === "object" && !Array.isArray(prev) ? prev : null;
    return mutator(before ?? {});
  }, null);
  return before;
}

function sanitizeAuditText(raw) {
  return String(raw ?? "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "[REDACTED_KEY]")
    .replace(/\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{8,})\b/g, "[REDACTED]")
    .replace(/\b(Bearer)\s+[A-Za-z0-9._+/=-]{8,}/gi, "$1 [REDACTED]")
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, "$1[REDACTED]@")
    .replace(/\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|DSN|AUTH|CREDENTIAL)[A-Z0-9_]*)=("[^"]*"|'[^']*'|[^\s;]+)/gi, "$1=[REDACTED]")
    .replace(/\s+/g, " ")
    .trim();
}

function normalizeTargetRel(rawTarget, wsRoot) {
  if (!rawTarget) return "";
  const cleaned = sanitizeAuditText(rawTarget).replace(/\\/g, "/");
  if (!cleaned) return "";
  const abs = path.resolve(wsRoot, cleaned);
  const rel = path.relative(wsRoot, abs).split(path.sep).join("/");
  if (!rel.startsWith("..") && !path.isAbsolute(rel) && !path.posix.isAbsolute(rel)) return rel || ".";
  const homeDir = os.homedir().replace(/\\/g, "/").replace(/\/+$/, "");
  const normAbs = abs.replace(/\\/g, "/");
  return normAbs.startsWith(`${homeDir}/`) ? `~/${normAbs.slice(homeDir.length + 1)}` : path.posix.basename(normAbs);
}

function normalizeDecision(raw) {
  const d = String(raw ?? "allow").trim().toLowerCase();
  if (VALID_DECISIONS.has(d)) return d;
  if (d === "block" || d === "refuse") return "deny";
  return "warn";
}

function normalizeActor(event) {
  const raw = String(event?.actor ?? process.env.HARNESS_ACTOR ?? "").trim().toLowerCase();
  if (
    raw === "sub" ||
    raw === "subagent" ||
    raw === "worker" ||
    process.env.CLAUDE_SUBAGENT === "1" ||
    event?.isSubagent === true ||
    Boolean(String(event?.parentConversationId ?? "").trim()) ||
    Boolean(String(event?.subagentType ?? "").trim())
  ) {
    return "sub";
  }
  return "root";
}

/**
 * Condition-1 vs Condition-2 telemetry split (`root` vs `subagent` + output offloads,
 * alphaXiv:2611.harness-cg §3.3 Fig. 5, Table 5, Table 19).
 */
export function summarizeActorTelemetry(events = []) {
  const out = {
    root: { events: 0, denials: 0, warnings: 0 },
    sub: { events: 0, denials: 0, warnings: 0 },
    truncations: 0,
  };
  if (!Array.isArray(events)) return out;
  for (const ev of events) {
    if (!ev || typeof ev !== "object") continue;
    const bucket = String(ev.actor || "").toLowerCase() === "sub" ? out.sub : out.root;
    bucket.events++;
    const dec = String(ev.decision || "").toLowerCase();
    if (dec === "deny") bucket.denials++;
    else if (dec === "warn") bucket.warnings++;
    if (ev.truncated === true) out.truncations++;
  }
  return out;
}

function readTailState(logPath) {
  let fd = null;
  try {
    fd = openSync(logPath, "r");
    const size = fstatSync(fd).size;
    if (size === 0) return { seq: 1, prevSha256: GENESIS_SHA256, needsLeadingNewline: false };
    const chunkLen = Math.min(size, 2048);
    const start = size - chunkLen;
    const buf = Buffer.allocUnsafe(chunkLen);
    const bytesRead = readSync(fd, buf, 0, chunkLen, start);
    const rawChunk = buf.subarray(0, bytesRead).toString("utf8");
    const needsLeadingNewline = bytesRead > 0 && buf[bytesRead - 1] !== 10;
    const sliced = start > 0 && rawChunk.includes("\n") ? rawChunk.slice(rawChunk.indexOf("\n") + 1) : rawChunk;
    const lines = sliced.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const lastLine = lines[lines.length - 1] ?? "";
    if (!lastLine) return { seq: 1, prevSha256: GENESIS_SHA256, needsLeadingNewline };
    let seq = 1;
    try {
      const parsed = JSON.parse(lastLine);
      if (Number.isInteger(parsed?.seq) && parsed.seq >= 1) seq = parsed.seq + 1;
    } catch { /* fallback seq=1 on corrupted tail */ }
    return { seq, prevSha256: sha256Hex(lastLine), needsLeadingNewline };
  } finally {
    if (fd !== null) try { closeSync(fd); } catch {}
  }
}

function fitAuditEntry(entry) {
  const byteLen = () => Buffer.byteLength(JSON.stringify(entry), "utf8");
  const trimField = (key, minLen = 0, keepTail = false) => {
    if (typeof entry[key] !== "string") return;
    while (byteLen() > MAX_AUDIT_LINE_BYTES && entry[key].length > minLen) {
      const over = byteLen() - MAX_AUDIT_LINE_BYTES;
      const cut = Math.max(1, Math.min(entry[key].length - minLen, Math.ceil(over / 2)));
      entry[key] = keepTail ? entry[key].slice(cut) : entry[key].slice(0, entry[key].length - cut);
    }
  };
  trimField("reason", 0, false);
  trimField("targetRel", 0, true);
  trimField("session", 12, false);
  trimField("tool", 8, false);
  trimField("hook", 8, false);
  trimField("shell", 4, false);
  if (byteLen() > MAX_AUDIT_LINE_BYTES) {
    if (!entry.reason) delete entry.reason;
    if (!entry.targetRel) delete entry.targetRel;
    if (!entry.cmdDigest) delete entry.cmdDigest;
  }
  if (byteLen() > MAX_AUDIT_LINE_BYTES) {
    trimField("sandboxMode", 0, false);
    if (!entry.sandboxMode) delete entry.sandboxMode;
  }
  if (byteLen() > MAX_AUDIT_LINE_BYTES) {
    trimField("session", 0, false);
    trimField("tool", 0, false);
    trimField("hook", 0, false);
    trimField("shell", 1, false);
  }
  if (byteLen() > MAX_AUDIT_LINE_BYTES) {
    trimField("traceId", 8, false);
    trimField("ruleId", 16, false);
  }
  if (byteLen() > MAX_AUDIT_LINE_BYTES) {
    delete entry.traceId;
    delete entry.sandboxMode;
    if (entry.gitHeadDirty === null) delete entry.gitHeadDirty;
  }
  if (byteLen() > MAX_AUDIT_LINE_BYTES) {
    trimField("cmdDigest", 8, false);
    trimField("ruleId", 0, false);
    if (!entry.ruleId) delete entry.ruleId;
  }
  if (byteLen() > MAX_AUDIT_LINE_BYTES) {
    delete entry.cmdDigest;
    delete entry.actor;
    delete entry.truncated;
  }
  return JSON.stringify(entry);
}

/**
 * Appends a hash-chained compact JSONL hook audit event (`<= 400 B`) into
 * `~/.agent-harness/audit/<keyOf(ws)>/<sessionId>.jsonl`. Never logs raw secret values.
 */
export function appendHookAudit(event = {}, ws = process.cwd()) {
  const wsRoot = normalizeWs(ws);
  const auditDir = resolveAuditDir(wsRoot);
  const rawSession = String(event?.session ?? event?.sessionId ?? event?.conversationId ?? "default").trim() || "default";
  const safeSession = safeSessionKey(rawSession);
  const logPath = path.join(auditDir, `${safeSession}.jsonl`);
  const relCheck = path.relative(auditDir, logPath);
  if (relCheck.startsWith("..") || path.isAbsolute(relCheck)) throw new Error("Invalid session audit path");

  return withFileLock(logPath, () => {
    mkdirSync(auditDir, { recursive: true, mode: 0o700 });
    const { seq, prevSha256, needsLeadingNewline } = existsSync(logPath)
      ? readTailState(logPath)
      : { seq: 1, prevSha256: GENESIS_SHA256, needsLeadingNewline: false };

    const rawCmd = event?.command != null ? String(event.command) : "";
    const cmdDigest = event?.cmdDigest
      ? String(event.cmdDigest).replace(/[^0-9a-f]/gi, "").slice(0, 16)
      : rawCmd.trim()
        ? sha256Hex(rawCmd).slice(0, 16)
        : "";

    const traceId = extractTraceId(event);
    const sandboxMode = event?.sandboxMode ? sanitizeAuditText(event.sandboxMode).slice(0, 24) : "";
    const rawRuleId = event?.ruleId != null ? sanitizeAuditText(event.ruleId).toUpperCase().slice(0, 36) : "";
    const ruleId = /^[A-Z0-9_]{2,36}$/.test(rawRuleId) ? rawRuleId : "";
    const actor = normalizeActor(event);
    const truncated = Boolean(event?.truncated);
    const entry = {
      ts: String(event?.ts || new Date().toISOString()).slice(0, 30),
      seq,
      session: rawSession.replace(/[\r\n\t]+/g, " ").slice(0, 48),
      shell: sanitizeAuditText(event?.shell || "unknown").slice(0, 16) || "unknown",
      hook: sanitizeAuditText(event?.hook || "unknown").slice(0, 24) || "unknown",
      tool: sanitizeAuditText(event?.tool || "").slice(0, 28),
      decision: normalizeDecision(event?.decision),
      ...(ruleId ? { ruleId } : {}),
      reason: sanitizeAuditText(event?.reason ?? "").slice(0, 120),
      targetRel: normalizeTargetRel(event?.targetRel ?? event?.target ?? event?.file, wsRoot).slice(0, 80),
      cmdDigest,
      ...(traceId ? { traceId } : {}),
      ...(sandboxMode ? { sandboxMode } : {}),
      ...(actor === "sub" ? { actor: "sub" } : {}),
      ...(truncated ? { truncated: true } : {}),
      durationMs: Math.round(Math.max(0, Number(event?.durationMs) || 0) * 100) / 100,
      gitHeadDirty: typeof event?.gitHeadDirty === "boolean" ? event.gitHeadDirty : null,
      prevSha256,
    };

    const jsonLine = fitAuditEntry(entry);
    const fd = openSync(logPath, "a", 0o600);
    try {
      writeSync(fd, `${needsLeadingNewline ? "\n" : ""}${jsonLine}\n`, null, "utf8");
    } finally {
      try { closeSync(fd); } catch {}
    }
    return entry;
  }, 1500, 5000);
}

/** Reads parsed audit entries for `ws` (one session or all sessions sorted by `ts`). */
export function readHookAudit(ws = process.cwd(), sessionId = null) {
  const auditDir = resolveAuditDir(ws);
  if (!existsSync(auditDir)) return [];
  const files = sessionId
    ? [`${safeSessionKey(sessionId)}.jsonl`].filter((f) => existsSync(path.join(auditDir, f)))
    : readdirSync(auditDir).filter((f) => f.endsWith(".jsonl")).sort();
  const entries = [];
  for (const f of files) {
    try {
      const lines = readFileSync(path.join(auditDir, f), "utf8").split(/\r?\n/).filter(Boolean);
      for (const line of lines) {
        try { entries.push(JSON.parse(line)); } catch { /* skip partial line */ }
      }
    } catch {}
  }
  return sessionId ? entries : entries.sort((a, b) => String(a.ts || "").localeCompare(String(b.ts || "")));
}

const SENSOR_RING = 6;

/** When the last green `npm run verify` was recorded for this workspace (`scripts/verify.mjs`), or "". */
function lastGreenAt(stateDir) {
  const at = readJsonSafe(path.join(stateDir, "verify-state.json"), {})?.green?.at;
  return typeof at === "string" ? at : "";
}

/**
 * Session sensors (docs/PLAN-OPUS-5-5.md, C4). Each states a fact once, on the call that makes it
 * true: three refused tool calls in a row; a file written back to content it had earlier, for the
 * second time (`event.contentDigest`, sent after the write); the same command printing the same
 * output three times in a row with no edit between (`event.outputDigest`, sent after it ran).
 * A new green `npm run verify` clears the counters. The counts and `interventionType` (HOT/COLD)
 * stay in the result for metrics; only `warning` reaches the model.
 */
export function trackSessionAnomaly(ws = process.cwd(), sessionId = "default", event = null) {
  const wsRoot = normalizeWs(ws);
  const stateDir = resolveStateDir(wsRoot);
  const stateFile = path.join(stateDir, `anomaly-${safeSessionKey(sessionId)}.json`);

  const targetRaw = event?.targetRel ?? event?.target ?? event?.file ?? "";
  const targetRel = targetRaw ? normalizeTargetRel(targetRaw, wsRoot) : "";
  const decision = event?.decision ? normalizeDecision(event.decision) : null;
  const hookStr = String(event?.hook ?? "");
  const toolStr = String(event?.tool ?? "");
  const rawCmd = event?.command != null ? String(event.command) : "";
  const hex16 = (v) => String(v ?? "").replace(/[^0-9a-f]/gi, "").slice(0, 16).toLowerCase();
  const cmdDigest = event?.cmdDigest ? hex16(event.cmdDigest) : rawCmd.trim() ? sha256Hex(rawCmd).slice(0, 16) : "";
  const outputDigest = event?.outputDigest != null ? hex16(event.outputDigest) : "";
  const contentDigest = event?.contentDigest != null ? hex16(event.contentDigest) : "";
  const isGuardHook = /^guard-/i.test(hookStr);
  const shouldCountEdit = Boolean(targetRel) && (
    event?.isEdit === true ||
    (!isGuardHook && decision !== "deny" && (hookStr === "after-docs" || EDIT_TOOL_RE.test(toolStr) || (!toolStr && !decision)))
  );
  // The command sensor judges a command after it ran; the PreToolUse guards feed the revisit ratio.
  const actionKey = outputDigest ? "" : cmdDigest ? `${hookStr || "cmd"}:${cmdDigest}` : targetRel ? `${hookStr || "edit"}:${targetRel}` : "";
  const greenAt = event ? lastGreenAt(stateDir) : "";
  const map = (v) => (v && typeof v === "object" && !Array.isArray(v) ? { ...v } : {});
  const trips = [];

  const defaultState = {
    consecutiveDenials: 0, edits: {}, contents: {}, returns: {}, visitedKeys: [], firstVisitSteps: 0, revisitedSteps: 0,
    lastCmdDigest: "", lastOutputDigest: "", repeatedCmdStreak: 0, greenAt: "",
  };

  const state = event
    ? updateJsonState(stateFile, (prev) => {
        const fresh = event.resetChurn === true || event.verifiedPass === true || (Boolean(greenAt) && greenAt !== prev?.greenAt);
        let consecutiveDenials = fresh ? 0 : Number(prev?.consecutiveDenials) || 0;
        const edits = fresh ? {} : map(prev?.edits);
        const contents = fresh ? {} : map(prev?.contents);
        const returns = fresh ? {} : map(prev?.returns);
        let lastCmdDigest = fresh ? "" : String(prev?.lastCmdDigest ?? "");
        let lastOutputDigest = fresh ? "" : String(prev?.lastOutputDigest ?? "");
        let repeatedCmdStreak = fresh ? 0 : Number(prev?.repeatedCmdStreak) || 0;

        if (decision === "deny") {
          consecutiveDenials += 1;
          if (consecutiveDenials === 3) trips.push({ kind: "denials" });
        } else if (decision === "allow" || decision === "sandbox") {
          consecutiveDenials = 0;
        }

        if (shouldCountEdit) {
          edits[targetRel] = (Number(edits[targetRel]) || 0) + 1;
          // After an edit, the same output from a rerun is information, not a loop.
          lastCmdDigest = "";
          lastOutputDigest = "";
          repeatedCmdStreak = 0;
          if (contentDigest) {
            const ring = Array.isArray(contents[targetRel]) ? contents[targetRel].slice(-SENSOR_RING) : [];
            const at = ring.lastIndexOf(contentDigest);
            if (at >= 0 && at < ring.length - 1) {
              returns[targetRel] = (Number(returns[targetRel]) || 0) + 1;
              if (returns[targetRel] === 2) trips.push({ kind: "return", file: targetRel, editsAgo: ring.length - at, edit: edits[targetRel] });
            }
            if (ring[ring.length - 1] !== contentDigest) ring.push(contentDigest);
            contents[targetRel] = ring.slice(-SENSOR_RING);
          }
        }
        for (const m of [edits, contents, returns]) {
          const keys = Object.keys(m);
          for (const k of keys.slice(0, Math.max(0, keys.length - 200))) delete m[k];
        }

        const visitedKeys = Array.isArray(prev?.visitedKeys) ? [...prev.visitedKeys] : [];
        let firstVisitSteps = Number(prev?.firstVisitSteps) || 0;
        let revisitedSteps = Number(prev?.revisitedSteps) || 0;
        if (actionKey) {
          if (visitedKeys.includes(actionKey)) {
            revisitedSteps += 1;
          } else {
            firstVisitSteps += 1;
            visitedKeys.push(actionKey);
            if (visitedKeys.length > MAX_VISITED_KEYS) visitedKeys.shift();
          }
        }

        if (cmdDigest && outputDigest && decision !== "deny") {
          if (cmdDigest === lastCmdDigest && outputDigest === lastOutputDigest) {
            repeatedCmdStreak += 1;
            if (repeatedCmdStreak === 3) trips.push({ kind: "command", command: rawCmd });
          } else {
            lastCmdDigest = cmdDigest;
            lastOutputDigest = outputDigest;
            repeatedCmdStreak = 1;
          }
        }

        return {
          consecutiveDenials,
          edits,
          contents,
          returns,
          visitedKeys,
          firstVisitSteps,
          revisitedSteps,
          lastCmdDigest,
          lastOutputDigest,
          repeatedCmdStreak,
          greenAt: greenAt || String(prev?.greenAt ?? ""),
          updatedAt: new Date().toISOString(),
        };
      }, defaultState)
    : readJsonSafe(stateFile, defaultState);

  const consecutiveDenials = Number(state?.consecutiveDenials) || 0;
  const edits = map(state?.edits);
  const returns = map(state?.returns);
  const firstVisitSteps = Number(state?.firstVisitSteps) || 0;
  const revisitedSteps = Number(state?.revisitedSteps) || 0;
  const totalTrackedSteps = firstVisitSteps + revisitedSteps;
  const revisitRatio = totalTrackedSteps > 0 ? Math.round((revisitedSteps / totalTrackedSteps) * 1000) / 1000 : 0;
  const repeatedCmdStreak = Number(state?.repeatedCmdStreak) || 0;
  const churnFiles = Object.entries(edits)
    .filter(([, count]) => count >= 4)
    .map(([file, count]) => ({ file, count }))
    .sort((a, b) => b.count - a.count);
  const editCount = targetRel ? (Number(edits[targetRel]) || 0) : (churnFiles[0]?.count || 0);
  const maxReturns = Math.max(0, ...Object.values(returns).map((n) => Number(n) || 0));

  const sinceGreen = greenAt ? `Last green \`npm run verify\`: ${greenAt.slice(0, 16).replace("T", " ")} UTC.` : "No green `npm run verify` recorded yet.";
  const clip = (s, n) => {
    const one = String(s).replace(/\s+/g, " ").trim();
    return one.length > n ? `${one.slice(0, n)}…` : one;
  };
  const warnings = trips.map((t) =>
    t.kind === "denials"
      ? "Three tool calls in a row were refused. A refusal is final: change the approach instead of rephrasing the call."
      : t.kind === "return"
        ? `${t.file} is back to content it had ${t.editsAgo} edits ago, its second return to earlier content (edit ${t.edit}). ${sinceGreen}`
        : `\`${clip(t.command, 80)}\` printed the same output three times in a row with no edit between; running it again will not change it.`);

  let interventionType = "NONE";
  if (consecutiveDenials >= 5 || maxReturns >= 3 || repeatedCmdStreak >= 4) interventionType = "COLD";
  else if (consecutiveDenials >= 3 || maxReturns >= 2 || repeatedCmdStreak >= 3) interventionType = "HOT";

  return {
    anomaly: interventionType !== "NONE",
    interventionType,
    consecutiveDenials,
    editCount,
    repeatedCmdStreak,
    firstVisitSteps,
    revisitedSteps,
    revisitRatio,
    churnFiles,
    warning: warnings.length > 0 ? warnings.join(" ") : null,
  };
}

// --- Notes of the global entry points (claude-global.mjs, agy-global.mjs) ----

const stateDir = () => path.join(harnessHome(), "state");

export function firstCall(sessionId, hook = "start") {
  if (!sessionId) return true;
  const file = path.join(stateDir(), `seen-${hook}.json`), seen = readJsonSafe(file, []);
  if (Array.isArray(seen) && seen.includes(sessionId)) return false;
  updateJsonState(file, (prev) => { const list = Array.isArray(prev) ? prev : []; return list.includes(sessionId) ? list : [...list, sessionId].slice(-200); });
  return true;
}

export function gitLine(ws) {
  const run = (args) => spawnSync("git", args, { cwd: ws, encoding: "utf8", timeout: 5000 });
  let branch = run(["rev-parse", "--abbrev-ref", "HEAD"]);
  if (branch.status !== 0) branch = run(["symbolic-ref", "--short", "HEAD"]);
  if (branch.status !== 0) return null;
  const dirty = (run(["status", "--porcelain"]).stdout || "").split("\n").filter(Boolean).length;
  return `${path.basename(ws)} — branch ${branch.stdout.trim()}, ${dirty} uncommitted file(s).`;
}

export function handoff(input, ws) {
  const script = path.join(HERE, "handoff.mjs");
  if (!existsSync(script)) return null;
  const dir = stateDir();
  mkdirSync(dir, { recursive: true });
  const pointer = path.join(dir, `handoff-${keyOf(ws)}.json`);
  const r = spawnSync(process.execPath, [script], {
    cwd: ws, input: JSON.stringify(input), encoding: "utf8", timeout: 12000,
    env: { ...process.env, ELECTRON_RUN_AS_NODE: "1", CLAUDE_PROJECT_DIR: ws, AGENT_HARNESS_HANDOFF_POINTER: pointer, ZAPKA_HANDOFF_POINTER: pointer },
  });
  try { return JSON.parse(r.stdout)?.hookSpecificOutput?.additionalContext ?? null; } catch { return null; }
}
