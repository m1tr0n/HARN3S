#!/usr/bin/env node
// PreToolUse on Write|Edit. Blocks edits to paths listed in docs/PROTECTED.txt
// unless a dated entry (`## YYYY-MM-DD — ...`) exists in docs/DECISIONS.md.
// Exports `evaluate(payload, root)` for zero-spawn in-process execution.
import { lstatSync, realpathSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, trackSessionAnomaly } from "../../harness/global/audit.mjs";
import {
  FAIL_CLOSED_REASON, REFUSAL_RULES, classifyWriteContent, classifyWriteRefusal, classifyWriteSyntax, isSecretPath, pendingDecisionText, realpathThroughAncestor,
} from "../../harness/global/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");
const DECISIONS = "docs/DECISIONS.md";

const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };
const safeAnomaly = (root, sessionId, event) => { try { return trackSessionAnomaly(root, sessionId, event); } catch { return null; } };

function toTargetRel(target, root) {
  if (!target) return "";
  const raw = String(target).replace(/\\/g, "/");
  try {
    const baseRoot = root ? path.resolve(root) : process.cwd();
    const rel = path.relative(baseRoot, path.resolve(baseRoot, raw)).split(path.sep).join("/");
    if (rel && !rel.startsWith("..") && !path.isAbsolute(rel) && !path.posix.isAbsolute(rel)) return rel;
  } catch {}
  return raw;
}

/** Text of the pending (uncommitted) DECISIONS entries, "" when none; it unlocks only the paths it names (audit F22). */
export function decisionsEntryAdded(root = DEFAULT_ROOT) {
  return pendingDecisionText(root);
}

/** New text a write would put into the file: Write content, Edit new_string, MultiEdit edits. */
const newTextsOf = (input) => [input?.content, input?.new_string, input?.CodeContent, input?.ReplacementContent,
  ...(Array.isArray(input?.edits) ? input.edits.map((e) => e?.new_string) : []),
  ...(Array.isArray(input?.ReplacementChunks) ? input.ReplacementChunks.map((e) => e?.ReplacementContent) : [])].filter((t) => typeof t === "string");

/**
 * Whether `target` lies in the scratchpad Claude Code made for a session (DECISIONS 2026-12-23): `<temp folder>/claude-<uid>/…/scratchpad/`,
 * one or two folders in between, each of them a real folder of this user. The way there and to the file holds no link, and the name is no
 * secret. Windows tells no owner of a folder, so none is known to be the session's.
 */
export function inSessionScratchpad(target) {
  const uid = process.getuid?.(), abs = path.resolve(String(target ?? ""));
  if (uid === undefined || !path.isAbsolute(String(target ?? "")) || isSecretPath(abs)) return false;
  return [...new Set([os.tmpdir(), "/tmp", "/private/tmp"].map((dir) => path.resolve(dir)))].some((temp) => {
    const names = path.relative(temp, abs).split(path.sep), pad = names.indexOf("scratchpad");
    if (names[0] !== `claude-${uid}` || pad < 2 || pad > 3 || pad === names.length - 1) return false;
    try {
      for (let n = 1; n <= pad + 1; n++) {
        const st = lstatSync(path.join(temp, ...names.slice(0, n)));
        if (!st.isDirectory() || st.uid !== uid) return false;
      }
      if (realpathThroughAncestor(abs) !== path.join(realpathSync(temp), ...names)) return false;
      const st = lstatSync(abs, { throwIfNoEntry: false });
      return !st || (st.isFile() && st.nlink === 1);
    } catch { return false; }
  });
}

/**
 * Pure synchronous Query function (Command-Query Separation).
 * Computes the file-write guard verdict with zero disk/audit/anomaly side effects.
 */
export function decide(payload = {}, root = DEFAULT_ROOT, opts = {}) {
  const sessionId = payload?.session_id || payload?.conversationId || "default";
  const shell = payload?.shell || "claude-code";
  const tool = String(payload?.tool_name ?? payload?.toolCall?.name ?? "Write");
  const input = payload?.tool_input ?? payload?.toolCall?.args ?? {};
  const target = input.file_path ?? input.TargetFile ?? input.Path ?? input.path;
  const targetRel = toTargetRel(target, root);

  if (!target) {
    return {
      decision: "allow",
      status: 0,
      ruleId: null,
      reason: null,
      rawReason: null,
      targetRel: "",
      sessionId,
      shell,
      tool,
    };
  }

  let refusal;
  try {
    const hasDecision = opts?.hasDecision !== undefined ? opts.hasDecision : () => decisionsEntryAdded(root);
    const planMode = payload?.permission_mode === "plan";
    refusal = classifyWriteRefusal(target, root, { hasDecision, planMode });
    if (refusal?.ruleId === REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE && inSessionScratchpad(target)) refusal = null;
    refusal ||= classifyWriteContent(target, root, newTextsOf(input)) || classifyWriteSyntax(target, root, input);
  } catch {
    return {
      decision: "deny",
      status: 2,
      ruleId: null,
      reason: FAIL_CLOSED_REASON,
      rawReason: FAIL_CLOSED_REASON,
      targetRel,
      sessionId,
      shell,
      tool,
    };
  }

  if (!refusal) {
    return {
      decision: "allow",
      status: 0,
      ruleId: null,
      reason: null,
      rawReason: null,
      targetRel,
      sessionId,
      shell,
      tool,
    };
  }

  let reason = refusal.reason;
  if (refusal.ruleId === REFUSAL_RULES.WRITE_PROTECTED_NO_DECISION) {
    reason = [
      refusal.reason,
      "",
      "AGENTS.md, protected files: a protected file changes only with an explicit diff, the",
      "owner's yes, and a dated DECISIONS entry in the same change. Do these first:",
      "",
      "  1. Read the target file and check docs/DECISIONS.md to ensure no closed decision is violated.",
      `  2. Append a dated entry (\`## YYYY-MM-DD — ...\`) to ${DECISIONS}: Decision / Why / Rejected alternatives / Verified by / Status (MODEL-RULES §4).`,
      "  3. Confirm the owner approved the change.",
      "",
      "The write is allowed as soon as the dated entry exists in docs/DECISIONS.md.",
    ].join("\n");
  }

  return {
    decision: "deny",
    status: 2,
    ruleId: refusal.ruleId,
    reason,
    rawReason: refusal.reason,
    targetRel,
    sessionId,
    shell,
    tool,
  };
}

/**
 * Command wrapper for both in-process adapter dispatch and CLI execution.
 * Returns `{ status: 0 | 2, output: object, stderr?: string }`.
 */
export function evaluate(payload = {}, root = DEFAULT_ROOT, opts = {}) {
  const t0 = performance.now();
  const shouldAudit = opts?.audit !== false;
  const verdict = decide(payload, root, opts);

  if (verdict.decision === "allow") {
    if (shouldAudit) {
      if (verdict.targetRel) safeAnomaly(root, verdict.sessionId, { hook: "guard-docs", tool: verdict.tool, decision: "allow", targetRel: verdict.targetRel });
      safeAudit({
        session: verdict.sessionId,
        shell: verdict.shell,
        hook: "guard-docs",
        tool: verdict.tool,
        decision: "allow",
        ruleId: verdict.ruleId,
        ...(verdict.targetRel ? { targetRel: verdict.targetRel } : {}),
        durationMs: performance.now() - t0,
      }, root);
    }
    return { status: 0, output: {} };
  }

  let reason = verdict.reason;
  if (verdict.reason === FAIL_CLOSED_REASON) {
    if (shouldAudit) safeAudit({ session: verdict.sessionId, shell: verdict.shell, hook: "guard-docs", tool: verdict.tool, decision: "deny", ruleId: verdict.ruleId, reason: FAIL_CLOSED_REASON, targetRel: verdict.targetRel, durationMs: performance.now() - t0 }, root);
    return { status: 2, output: {}, ...(verdict.ruleId ? { ruleId: verdict.ruleId } : {}), stderr: FAIL_CLOSED_REASON };
  }

  if (shouldAudit) {
    const anomaly = safeAnomaly(root, verdict.sessionId, { hook: "guard-docs", tool: verdict.tool, decision: "deny", targetRel: verdict.targetRel });
    if (anomaly?.warning) reason = `${reason}\n${anomaly.warning}`;
    safeAudit({ session: verdict.sessionId, shell: verdict.shell, hook: "guard-docs", tool: verdict.tool, decision: "deny", ruleId: verdict.ruleId, reason: verdict.rawReason, targetRel: verdict.targetRel, durationMs: performance.now() - t0 }, root);
  }
  return { status: 2, output: {}, ...(verdict.ruleId ? { ruleId: verdict.ruleId } : {}), stderr: reason };
}

function failClosed() {
  safeAudit({ hook: "guard-docs", shell: "claude-code", tool: "Write", decision: "deny", reason: FAIL_CLOSED_REASON }, DEFAULT_ROOT);
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: FAIL_CLOSED_REASON,
    },
  }));
  process.stderr.write(FAIL_CLOSED_REASON);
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
    const res = evaluate(payload);
    if (res.status === 2) {
      process.stderr.write(res.stderr ?? "Blocked by guard-docs");
      process.exitCode = 2;
    }
  } catch {
    failClosed();
  }
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(failClosed);
}
