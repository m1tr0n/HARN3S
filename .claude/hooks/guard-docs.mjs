#!/usr/bin/env node
// PreToolUse on Write|Edit. Blocks edits to paths listed in docs/PROTECTED.txt
// unless a dated entry (`## YYYY-MM-DD — ...`) exists in docs/DECISIONS.md.
// Exports `evaluate(payload, root)` for zero-spawn in-process execution.
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { FAIL_CLOSED_REASON, isSecretName, loadProtectedPaths } from "../../harness/global/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");
const DECISIONS = "docs/DECISIONS.md";

export function decisionsEntryAdded(root = DEFAULT_ROOT) {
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
    if (/^\+## \d{4}-\d{2}-\d{2}\s+—/m.test(diff)) return true;
  }
  return false;
}

/**
 * Pure synchronous evaluator for both in-process adapter dispatch and CLI execution.
 * Returns `{ status: 0 | 2, output: object, stderr?: string }`.
 */
export function evaluate(payload, root = DEFAULT_ROOT) {
  const input = payload?.tool_input ?? payload?.toolCall?.args ?? {};
  const target = input.file_path ?? input.TargetFile ?? input.Path ?? input.path;
  if (!target) return { status: 0, output: {} };

  let normTarget;
  let relative;
  try {
    normTarget = String(target).replace(/\\/g, "/");
    const absTarget = path.resolve(root, normTarget);
    relative = path.relative(root, absTarget).split(path.sep).join("/");
  } catch {
    return { status: 2, output: {}, stderr: FAIL_CLOSED_REASON };
  }

  const isAgyArtifact = normTarget.includes("/.gemini/antigravity/brain/");
  if (isAgyArtifact) return { status: 0, output: {} };

  if (relative.startsWith("..") || path.posix.isAbsolute(relative)) {
    return {
      status: 2,
      output: {},
      stderr: `Blocked: ${target} is outside the workspace root (${root}); modifying host or global harness files is refused.`,
    };
  }

  if (/^\.git\/(?:hooks(?:\/|$)|config$|info(?:\/|$))/i.test(relative)) {
    return {
      status: 2,
      output: {},
      stderr: `Blocked: modifying ${relative} is refused (git hooks and config are protected).`,
    };
  }

  if (isSecretName(path.posix.basename(normTarget))) {
    return {
      status: 2,
      output: {},
      stderr: `Blocked: ${relative} is a secret/credential file; writing live secret files is refused (\`.env.example\` is allowed).`,
    };
  }

  if (relative.toLowerCase() === DECISIONS.toLowerCase()) return { status: 0, output: {} };

  let blocked = false;
  try {
    blocked = loadProtectedPaths(root).some((p) => p.toLowerCase() === relative.toLowerCase()) && !decisionsEntryAdded(root);
  } catch {
    return { status: 2, output: {}, stderr: FAIL_CLOSED_REASON };
  }

  if (!blocked) return { status: 0, output: {} };

  const reason = [
    `Blocked: ${relative} is protected (docs/PROTECTED.txt) and ${DECISIONS} has no pending entry.`,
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

  return { status: 2, output: {}, stderr: reason };
}

function failClosed() {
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
