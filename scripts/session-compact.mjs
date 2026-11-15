#!/usr/bin/env node
// Recurrent Context Compression (RCC) & Session State Verifier (replaces rcc-compact.ts).
//
// Keeps docs/SESSION.md under the 4,000-character budget, verifies required sections,
// computes a deterministic SHA-256 provenance digest over completed items + DECISIONS.md,
// and archives older `Done` bullets into docs/archive/ when `--force` is passed.
//
// Usage:
//   node scripts/session-compact.mjs --check     # verify structure & char budget
//   node scripts/session-compact.mjs --dry-run   # preview compaction & SHA-256 digest
//   node scripts/session-compact.mjs --force     # compact Done items (>5) into docs/archive/
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

const ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const SESSION_PATH = path.join(ROOT, "docs", "SESSION.md");
const DECISIONS_PATH = path.join(ROOT, "docs", "DECISIONS.md");
const ARCHIVE_DIR = path.join(ROOT, "docs", "archive");
const CHAR_LIMIT = 4000;
const KEEP_DONE_COUNT = 5;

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

const digest = createHash("sha256")
  .update(sessionText)
  .update("\n---\n")
  .update(decisionsText)
  .digest("hex")
  .slice(0, 16);

const doneMatch = sessionText.match(/(## ✅ Done\r?\n)([\s\S]*?)(\r?\n## 🔄 In progress)/);
const doneLines = doneMatch
  ? doneMatch[2]
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("- *[RCC Compacted"))
  : [];

console.log(`✓ SESSION.md size: ${sessionText.length}/${CHAR_LIMIT} chars | Done items: ${doneLines.length} | Digest: sha256:${digest}`);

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

const buildCompacted = (keepCount) => {
  const archivedItems = doneLines.slice(0, Math.max(0, doneLines.length - keepCount));
  const keptItems = keepCount > 0 ? doneLines.slice(-keepCount) : [];
  const summaryBullet = `- *[RCC Compacted ${archivedItems.length} earlier milestone(s) → docs/archive/session-history.md | sha256:${digest}]*`;
  const newDoneBlock = [summaryBullet, ...keptItems].join("\n");
  const updated = sessionText.replace(
    /(## ✅ Done\r?\n)([\s\S]*?)(\r?\n## 🔄 In progress)/,
    (_m, h1, _body, h2) => `${h1}${newDoneBlock}\n${h2}`
  );
  return { archivedItems, newDoneBlock, updated };
};

let keepCount = Math.min(KEEP_DONE_COUNT, Math.max(0, doneLines.length - 1));
let compacted = buildCompacted(keepCount);
while (compacted.updated.length > CHAR_LIMIT && keepCount > 0) {
  keepCount--;
  compacted = buildCompacted(keepCount);
}
const { archivedItems, newDoneBlock, updated: updatedSession } = compacted;

if (mode === "dry-run") {
  console.log("\n--- Preview of compacted ## ✅ Done section ---");
  console.log(newDoneBlock);
  process.exit(updatedSession.length > CHAR_LIMIT ? 1 : 0);
}

if (mode === "force") {
  if (archivedItems.length > 0) {
    mkdirSync(ARCHIVE_DIR, { recursive: true });
    const archiveFile = path.join(ARCHIVE_DIR, "session-history.md");
    const stamp = new Date().toISOString().slice(0, 10);
    const entry = `\n## Archived ${stamp} (sha256:${digest})\n${archivedItems.join("\n")}\n`;
    const prev = existsSync(archiveFile) ? readFileSync(archiveFile, "utf8") : "# Archived Session Milestones\n";
    writeFileSync(archiveFile, prev + entry, "utf8");
    writeFileSync(SESSION_PATH, updatedSession, "utf8");
    console.log(`✓ Compacted ${archivedItems.length} item(s) to docs/archive/session-history.md (new size: ${updatedSession.length} chars).`);
  }
  if (updatedSession.length > CHAR_LIMIT) {
    console.error(`❌ docs/SESSION.md is still ${updatedSession.length} chars (> ${CHAR_LIMIT}) after compacting Done items; trim In progress/Assumptions.`);
    process.exit(1);
  }
}
