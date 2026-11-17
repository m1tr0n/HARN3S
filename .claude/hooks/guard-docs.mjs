#!/usr/bin/env node
// PreToolUse on Write|Edit. Blocks edits to paths listed in docs/PROTECTED.txt
// unless a dated entry (`## YYYY-MM-DD — ...`) exists in docs/DECISIONS.md.
// Exports `evaluate(payload, root)` for zero-spawn in-process execution.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, trackSessionAnomaly } from "../../harness/global/audit.mjs";
import { FAIL_CLOSED_REASON, writeRefusalFor } from "../../harness/global/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");
const DECISIONS = "docs/DECISIONS.md";

const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };
const safeAnomaly = (root, sessionId, event) => { try { return trackSessionAnomaly(root, sessionId, event); } catch { return null; } };

export function decisionsEntryAdded(root = DEFAULT_ROOT) {
  const decPath = path.join(root, DECISIONS);
  if (!existsSync(decPath)) return false;
  let text = "";
  try {
    text = readFileSync(decPath, "utf8").replace(/\r\n/g, "\n");
  } catch {
    return false;
  }
  const sections = text.split(/^(?=## )/m);
  const refs = process.env.RULES_BASE_REF ? [process.env.RULES_BASE_REF, "HEAD"] : ["HEAD"];
  for (const ref of refs) {
    let diff = "";
    try {
      diff = execFileSync("git", ["diff", "--unified=0", ref, "--", DECISIONS], {
        cwd: root,
        encoding: "utf8",
      });
    } catch {
      continue;
    }
    const addedHeadings = [...diff.matchAll(/^\+(## \d{4}-\d{2}-\d{2}\s+—\s+\S.*)$/gm)].map((m) => m[1].trim());
    if (addedHeadings.length === 0) continue;
    const valid = addedHeadings.some((h) => {
      const sec = sections.find((s) => s.split("\n")[0].trim() === h);
      return sec && /^- \*\*Decision:\*\*\s+\S/m.test(sec) && /^- \*\*Why:\*\*\s+\S/m.test(sec) && /^- \*\*Status:\*\*\s+\S/m.test(sec);
    });
    if (valid) return true;
  }
  return false;
}

/**
 * Pure synchronous evaluator for both in-process adapter dispatch and CLI execution.
 * Returns `{ status: 0 | 2, output: object, stderr?: string }`.
 */
export function evaluate(payload, root = DEFAULT_ROOT, opts = {}) {
  const t0 = performance.now();
  const shouldAudit = opts?.audit !== false;
  const sessionId = payload?.session_id || payload?.conversationId || "default";
  const shell = payload?.shell || "claude-code";
  const tool = String(payload?.tool_name ?? payload?.toolCall?.name ?? "Write");
  const input = payload?.tool_input ?? payload?.toolCall?.args ?? {};
  const target = input.file_path ?? input.TargetFile ?? input.Path ?? input.path;
  if (!target) {
    if (shouldAudit) safeAudit({ session: sessionId, shell, hook: "guard-docs", tool, decision: "allow", durationMs: performance.now() - t0 }, root);
    return { status: 0, output: {} };
  }

  let why;
  try {
    why = writeRefusalFor(target, root, { hasDecision: () => decisionsEntryAdded(root) });
  } catch {
    if (shouldAudit) safeAudit({ session: sessionId, shell, hook: "guard-docs", tool, decision: "deny", reason: FAIL_CLOSED_REASON, targetRel: target, durationMs: performance.now() - t0 }, root);
    return { status: 2, output: {}, stderr: FAIL_CLOSED_REASON };
  }
  if (!why) {
    if (shouldAudit) {
      safeAnomaly(root, sessionId, { hook: "guard-docs", tool, decision: "allow", targetRel: target });
      safeAudit({ session: sessionId, shell, hook: "guard-docs", tool, decision: "allow", targetRel: target, durationMs: performance.now() - t0 }, root);
    }
    return { status: 0, output: {} };
  }

  let reason = why;
  if (why.includes("is protected (docs/PROTECTED.txt)")) {
    reason = [
      why,
      "",
      "MODEL-RULES §6 — a protected file changes only with an explicit diff, the",
      "owner's yes, and a dated DECISIONS entry in the same change. Do these first:",
      "",
      "  1. Read the target file and check docs/DECISIONS.md to ensure no closed decision is violated.",
      `  2. Append a dated entry (\`## YYYY-MM-DD — ...\`) to ${DECISIONS}: Decision / Why / Rejected alternatives / Status.`,
      "  3. Confirm the owner approved the change.",
      "",
      "The write is allowed as soon as the dated entry exists in docs/DECISIONS.md.",
    ].join("\n");
  }
  if (shouldAudit) {
    const anomaly = safeAnomaly(root, sessionId, { hook: "guard-docs", tool, decision: "deny", targetRel: target });
    if (anomaly?.warning) reason = `${reason}\n${anomaly.warning}`;
    safeAudit({ session: sessionId, shell, hook: "guard-docs", tool, decision: "deny", reason: why, targetRel: target, durationMs: performance.now() - t0 }, root);
  }
  return { status: 2, output: {}, stderr: reason };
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

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(failClosed);
}
