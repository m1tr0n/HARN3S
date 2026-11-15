#!/usr/bin/env node
// PreToolUse on Write|Edit. Blocks edits to paths listed in docs/PROTECTED.txt
// unless a dated entry (`## YYYY-MM-DD — ...`) exists in docs/DECISIONS.md.
// Exports `evaluate(payload, root)` for zero-spawn in-process execution.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");
const DECISIONS = "docs/DECISIONS.md";

function protectedPaths(root) {
  const listing = readFileSync(path.join(root, "docs", "PROTECTED.txt"), "utf8");
  return listing
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*/, "").trim())
    .filter(Boolean);
}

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
  const target = payload?.tool_input?.file_path;
  if (!target) return { status: 0, output: {} };

  let relative;
  try {
    relative = path.relative(root, path.resolve(root, target)).split(path.sep).join("/");
  } catch {
    return { status: 0, output: {} };
  }

  if (relative.toLowerCase() === DECISIONS.toLowerCase()) return { status: 0, output: {} };

  let blocked = false;
  try {
    blocked = protectedPaths(root).some((p) => p.toLowerCase() === relative.toLowerCase()) && !decisionsEntryAdded(root);
  } catch {
    return { status: 0, output: {} };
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

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let payload = {};
  try {
    payload = raw ? JSON.parse(raw) : {};
  } catch {
    process.exit(0);
  }
  const res = evaluate(payload);
  if (res.status === 2) {
    process.stderr.write(res.stderr ?? "Blocked by guard-docs");
    process.exit(2);
  }
  process.exit(0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => process.exit(0));
}
