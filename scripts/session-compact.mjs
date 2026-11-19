#!/usr/bin/env node
// Recurrent Context Compression (RCC) & Session State Verifier (replaces rcc-compact.ts).
//
// Keeps docs/SESSION.md under the 4,000-character budget, verifies required sections,
// preserves an optional `## 🔒 Pinned Constraints` section (<= 400 chars),
// computes a deterministic SHA-256 provenance digest over completed items + DECISIONS.md,
// accumulates compaction counts cleanly, and safe-aborts before writing if > 4,000 chars.
//
// Usage:
//   node scripts/session-compact.mjs --check     # verify structure & char budget
//   node scripts/session-compact.mjs --dry-run   # preview compaction & SHA-256 digest
//   node scripts/session-compact.mjs --force     # compact Done items (>5) into docs/archive/
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { withFileLock, writeAtomicText } from "../harness/global/core.mjs";

const ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const SESSION_PATH = path.join(ROOT, "docs", "SESSION.md");
const DECISIONS_PATH = path.join(ROOT, "docs", "DECISIONS.md");
const ARCHIVE_DIR = path.join(ROOT, "docs", "archive");
const CHAR_LIMIT = 4000;
const KEEP_DONE_COUNT = 5;
const PINNED_HEADING = "## 🔒 Pinned Constraints";
const PINNED_CHAR_LIMIT = 400;

const REQUIRED_SECTIONS = [
  "## ✅ Done",
  "## 🔄 In progress",
  "## ⏸ Blocker",
  "## ❌ Problem",
  "## Assumptions",
  "## Next command for the owner",
];

const mode = process.argv.includes("--force")
  ? "force"
  : process.argv.includes("--dry-run")
    ? "dry-run"
    : "check";

if (!existsSync(SESSION_PATH)) {
  console.error("❌ docs/SESSION.md not found.");
  process.exit(1);
}

const sessionText = readFileSync(SESSION_PATH, "utf8");
const decisionsText = existsSync(DECISIONS_PATH) ? readFileSync(DECISIONS_PATH, "utf8") : "";

const missing = REQUIRED_SECTIONS.filter((h) => !sessionText.includes(h));
if (missing.length > 0) {
  console.error(`❌ docs/SESSION.md missing sections: ${missing.join(", ")}`);
  process.exit(1);
}

// Validate optional `## 🔒 Pinned Constraints` section size (<= 400 chars)
const pinnedMatch = sessionText.match(/(?:^|\r?\n)## 🔒 Pinned Constraints\r?\n([\s\S]*?)(?=\r?\n## |$)/);
if (pinnedMatch && pinnedMatch[1].trim().length > PINNED_CHAR_LIMIT) {
  console.error(
    `❌ ${PINNED_HEADING} body is ${pinnedMatch[1].trim().length} chars (limit ${PINNED_CHAR_LIMIT}).`
  );
  process.exit(1);
}

const digest = createHash("sha256")
  .update(sessionText)
  .update("\n---\n")
  .update(decisionsText)
  .digest("hex")
  .slice(0, 16);

const DONE_RE = /(## ✅ Done\r?\n)([\s\S]*?)(\r?\n## |$)/;
const doneMatch = sessionText.match(DONE_RE);
let priorCompactedCount = 0;
const doneLines = [];

if (doneMatch) {
  for (const raw of doneMatch[2].split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const rccMatch = /^- \*\[RCC Compacted (\d+) earlier milestone\(s\)/.exec(line);
    if (rccMatch) {
      priorCompactedCount += Number(rccMatch[1]);
      continue;
    }
    doneLines.push(line);
  }
}

console.log(
  `✓ SESSION.md size: ${sessionText.length}/${CHAR_LIMIT} chars | Done items: ${doneLines.length} | Digest: sha256:${digest}`
);

if (mode === "check") {
  if (sessionText.length > CHAR_LIMIT) {
    console.error(`❌ docs/SESSION.md exceeds ${CHAR_LIMIT} chars (${sessionText.length}). Run: npm run session:compact`);
    process.exit(1);
  }
  process.exit(0);
}

if (doneLines.length <= KEEP_DONE_COUNT && sessionText.length <= CHAR_LIMIT) {
  console.log(`Nothing to compact (${doneLines.length} Done items <= ${KEEP_DONE_COUNT} threshold).`);
  process.exit(0);
}

if (doneLines.length <= 1 && sessionText.length > CHAR_LIMIT) {
  console.error(
    `❌ Safe-abort: docs/SESSION.md is ${sessionText.length} chars (> ${CHAR_LIMIT}) with only ${doneLines.length} Done item; trim other sections manually.`
  );
  process.exit(1);
}

const buildCompacted = (keepCount) => {
  const archivedItems = doneLines.slice(0, Math.max(0, doneLines.length - keepCount));
  const keptItems = doneLines.slice(-keepCount);
  const totalCompacted = priorCompactedCount + archivedItems.length;
  const summaryBullet = `- *[RCC Compacted ${totalCompacted} earlier milestone(s) → docs/archive/session-history.md | sha256:${digest}]*`;
  const newDoneBlock = [summaryBullet, ...keptItems].join("\n");
  const updated = sessionText.replace(DONE_RE, (_m, h1, _body, h2) =>
    h2 ? `${h1}${newDoneBlock}\n${h2}` : `${h1}${newDoneBlock}\n`
  );
  return { archivedItems, totalCompacted, newDoneBlock, updated };
};

let keepCount = Math.min(KEEP_DONE_COUNT, Math.max(1, doneLines.length - 1));
let compacted = buildCompacted(keepCount);
while (compacted.updated.length > CHAR_LIMIT && keepCount > 1) {
  keepCount--;
  compacted = buildCompacted(keepCount);
}
const { archivedItems, totalCompacted, newDoneBlock, updated: updatedSession } = compacted;

if (mode === "dry-run") {
  console.log("\n--- Preview of compacted ## ✅ Done section ---");
  console.log(newDoneBlock);
  if (updatedSession.length > CHAR_LIMIT) {
    console.error(`❌ Preview still ${updatedSession.length} chars (> ${CHAR_LIMIT}); safe-abort would trigger.`);
    process.exit(1);
  }
  process.exit(0);
}

if (mode === "force") {
  // Safe-abort BEFORE mutating archive or SESSION.md if result still exceeds CHAR_LIMIT
  if (updatedSession.length > CHAR_LIMIT) {
    console.error(
      `❌ Safe-abort: docs/SESSION.md would remain ${updatedSession.length} chars (> ${CHAR_LIMIT}) after compacting Done items; no files written.`
    );
    process.exit(1);
  }
  if (archivedItems.length > 0) {
    let compactedNow = false;
    withFileLock(
      SESSION_PATH,
      () => {
        // Re-verify under lock to prevent duplicate archive writes on concurrent --force runs.
        if (!existsSync(SESSION_PATH) || readFileSync(SESSION_PATH, "utf8") !== sessionText) return;
        mkdirSync(ARCHIVE_DIR, { recursive: true });
        const archiveFile = path.join(ARCHIVE_DIR, "session-history.md");
        const stamp = new Date().toISOString().slice(0, 10);
        const entry = `\n## Archived ${stamp} (sha256:${digest})\n${archivedItems.join("\n")}\n`;
        const prev = existsSync(archiveFile) ? readFileSync(archiveFile, "utf8") : "# Archived Session Milestones\n";
        writeAtomicText(archiveFile, prev + entry, 0o644);
        writeAtomicText(SESSION_PATH, updatedSession, 0o644);
        compactedNow = true;
      },
      2000,
      10_000
    );
    if (compactedNow) {
      console.log(
        `✓ Compacted ${archivedItems.length} item(s) (${totalCompacted} total) to docs/archive/session-history.md (new size: ${updatedSession.length} chars).`
      );
    }
  }
}
