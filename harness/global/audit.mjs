// Tamper-resistant out-of-workspace hook audit telemetry and session anomaly tracking.
// Shared between global hooks (~/.agent-harness/) and project hooks (.claude/hooks/*.mjs).
//   - Stores hash-chained JSONL logs (<= 400 B/line) in ~/.agent-harness/audit/<keyOf(ws)>/
//   - Tracks consecutive PreToolUse denials (>= 3) & edit churn (>= 4) in ~/.agent-harness/state/<keyOf(ws)>/
import { createHash } from "node:crypto";
import {
  closeSync, existsSync, fstatSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, writeSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { HOME, keyOf, readJsonSafe, updateJsonState, withFileLock } from "./core.mjs";

const GENESIS_SHA256 = "0".repeat(64);
const MAX_AUDIT_LINE_BYTES = 399; // + "\n" <= 400 B
const VALID_DECISIONS = new Set(["allow", "deny", "sandbox", "warn"]);
const EDIT_TOOL_RE = /^(Write|Edit|MultiEdit|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content)$/i;

const harnessHome = () => process.env.AGENT_HARNESS_HOME || HOME || path.join(os.homedir(), ".agent-harness");
const sha256Hex = (text) => createHash("sha256").update(text, "utf8").digest("hex");
const normalizeWs = (ws) => path.resolve(String(ws || process.cwd()));

function safeSessionKey(sessionId) {
  const raw = String(sessionId ?? "default").trim() || "default";
  return raw.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "_").slice(0, 64) || "default";
}

/** Resolves tamper-resistant out-of-workspace state directory for `ws`. */
export const resolveStateDir = (ws) => path.join(harnessHome(), "state", keyOf(normalizeWs(ws)));

/** Resolves tamper-resistant out-of-workspace audit directory for `ws`. */
export const resolveAuditDir = (ws) => path.join(harnessHome(), "audit", keyOf(normalizeWs(ws)));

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
  const trimField = (key, minLen = 0, keepTail = false) => {
    while (Buffer.byteLength(JSON.stringify(entry), "utf8") > MAX_AUDIT_LINE_BYTES && entry[key].length > minLen) {
      const over = Buffer.byteLength(JSON.stringify(entry), "utf8") - MAX_AUDIT_LINE_BYTES;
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

    const entry = {
      ts: String(event?.ts || new Date().toISOString()).slice(0, 30),
      seq,
      session: rawSession.replace(/[\r\n\t]+/g, " ").slice(0, 48),
      shell: sanitizeAuditText(event?.shell || "unknown").slice(0, 16) || "unknown",
      hook: sanitizeAuditText(event?.hook || "unknown").slice(0, 24) || "unknown",
      tool: sanitizeAuditText(event?.tool || "").slice(0, 28),
      decision: normalizeDecision(event?.decision),
      reason: sanitizeAuditText(event?.reason ?? "").slice(0, 120),
      targetRel: normalizeTargetRel(event?.targetRel ?? event?.target ?? event?.file, wsRoot).slice(0, 80),
      cmdDigest,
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

/**
 * Tracks per-session PreToolUse denial streaks (>= 3) and file edit churn (>= 4) in `stateDir`
 * so PostToolUse/adapter hooks can inject mid-session spin-loop warnings into `additionalContext`.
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
  const isGuardHook = /^guard-/i.test(hookStr);
  const shouldCountEdit = Boolean(targetRel) && (
    event?.isEdit === true ||
    (!isGuardHook && decision !== "deny" && (hookStr === "after-docs" || EDIT_TOOL_RE.test(toolStr) || (!toolStr && !decision)))
  );

  const state = event
    ? updateJsonState(stateFile, (prev) => {
        let consecutiveDenials = Number(prev?.consecutiveDenials) || 0;
        if (decision === "deny") consecutiveDenials += 1;
        else if (decision === "allow" || decision === "sandbox") consecutiveDenials = 0;

        const edits = { ...(prev?.edits && typeof prev.edits === "object" ? prev.edits : {}) };
        if (shouldCountEdit) edits[targetRel] = (Number(edits[targetRel]) || 0) + 1;
        const keys = Object.keys(edits);
        if (keys.length > 200) {
          for (const k of keys.slice(0, keys.length - 200)) delete edits[k];
        }
        return { consecutiveDenials, edits, updatedAt: new Date().toISOString() };
      }, { consecutiveDenials: 0, edits: {} })
    : readJsonSafe(stateFile, { consecutiveDenials: 0, edits: {} });

  const consecutiveDenials = Number(state?.consecutiveDenials) || 0;
  const edits = state?.edits && typeof state.edits === "object" ? state.edits : {};
  const churnFiles = Object.entries(edits)
    .filter(([, count]) => count >= 4)
    .map(([file, count]) => ({ file, count }))
    .sort((a, b) => b.count - a.count);
  const editCount = targetRel ? (Number(edits[targetRel]) || 0) : (churnFiles[0]?.count || 0);

  const warnings = [];
  if (consecutiveDenials >= 3) {
    warnings.push(
      `Spin-loop warning: ${consecutiveDenials} consecutive PreToolUse denials. Stop repeating blocked actions and change approach (MODEL-RULES §5).`
    );
  }
  const editTripped = shouldCountEdit ? editCount >= 4 : (!event && churnFiles.length > 0);
  if (editTripped) {
    const fileLabel = targetRel || churnFiles[0].file;
    const countLabel = targetRel ? editCount : churnFiles[0].count;
    warnings.push(
      `Edit-churn warning: ${fileLabel} edited ${countLabel}x (>= 4) in this session. Pause and diagnose root cause before editing again.`
    );
  }

  return {
    anomaly: consecutiveDenials >= 3 || editTripped,
    consecutiveDenials,
    editCount,
    churnFiles,
    warning: warnings.length > 0 ? warnings.join(" ") : null,
  };
}
