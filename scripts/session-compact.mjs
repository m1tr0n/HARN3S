#!/usr/bin/env node
// Recurrent Context Compression (RCC) & Session State Verifier (replaces rcc-compact.ts).
//
// Keeps docs/SESSION.md under the 4,000-character budget, verifies required sections,
// preserves optional `## 🔒 Pinned Constraints` (<= 400 chars) and
// `## 🚫 Dead ends (ruled out)` (<= 600 chars, Pattern 19 Dead-End Compaction),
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
import { fileURLToPath, pathToFileURL } from "node:url";
import { withFileLock, writeAtomicText } from "../harness/global/core.mjs";

const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
export const CHAR_LIMIT = 4000;
export const KEEP_DONE_COUNT = 5;
export const PINNED_HEADING = "## 🔒 Pinned Constraints";
export const PINNED_CHAR_LIMIT = 400;
export const DEAD_ENDS_HEADING = "## 🚫 Dead ends (ruled out)";
export const DEAD_ENDS_CHAR_LIMIT = 600;

export const REQUIRED_SECTIONS = [
  "## ✅ Done",
  "## 🔄 In progress",
  "## ⏸ Blocker",
  "## ❌ Problem",
  "## Assumptions",
  "## Next command for the owner",
];

function extractSectionBody(text, heading) {
  const escaped = heading.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(?:^|\\r?\\n)${escaped}\\r?\\n([\\s\\S]*?)(?=\\r?\\n## |$)`);
  const match = text.match(re);
  return match ? match[1].trim() : null;
}

export function compactSession({ root = DEFAULT_ROOT, mode = "check", quiet = false } = {}) {
  const wsRoot = path.resolve(root);
  const sessionPath = path.join(wsRoot, "docs", "SESSION.md");
  const decisionsPath = path.join(wsRoot, "docs", "DECISIONS.md");
  const archiveDir = path.join(wsRoot, "docs", "archive");
  const log = (msg) => { if (!quiet) console.log(msg); };
  const fail = (reason) => {
    if (!quiet) console.error(`❌ ${reason}`);
    return { ok: false, reason };
  };

  if (!existsSync(sessionPath)) return fail("docs/SESSION.md not found.");

  const sessionText = readFileSync(sessionPath, "utf8");
  const decisionsText = existsSync(decisionsPath) ? readFileSync(decisionsPath, "utf8") : "";

  const missing = REQUIRED_SECTIONS.filter((h) => !sessionText.includes(h));
  if (missing.length > 0) {
    return fail(`docs/SESSION.md missing sections: ${missing.join(", ")}`);
  }

  const pinnedBody = extractSectionBody(sessionText, PINNED_HEADING);
  if (pinnedBody !== null && pinnedBody.length > PINNED_CHAR_LIMIT) {
    return fail(`${PINNED_HEADING} body is ${pinnedBody.length} chars (limit ${PINNED_CHAR_LIMIT}).`);
  }

  const deadEndsBody = extractSectionBody(sessionText, DEAD_ENDS_HEADING);
  if (deadEndsBody !== null && deadEndsBody.length > DEAD_ENDS_CHAR_LIMIT) {
    return fail(`${DEAD_ENDS_HEADING} body is ${deadEndsBody.length} chars (limit ${DEAD_ENDS_CHAR_LIMIT}).`);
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

  log(
    `✓ SESSION.md size: ${sessionText.length}/${CHAR_LIMIT} chars | Done items: ${doneLines.length} | Digest: sha256:${digest}`
  );

  if (mode === "check") {
    if (sessionText.length > CHAR_LIMIT) {
      return fail(`docs/SESSION.md exceeds ${CHAR_LIMIT} chars (${sessionText.length}). Run: npm run session:compact`);
    }
    return {
      ok: true,
      mode,
      chars: sessionText.length,
      doneItems: doneLines.length,
      digest,
      deadEndsPreserved: deadEndsBody !== null,
      deadEndsChars: deadEndsBody ? deadEndsBody.length : 0,
    };
  }

  if (doneLines.length <= KEEP_DONE_COUNT && sessionText.length <= CHAR_LIMIT) {
    log(`Nothing to compact (${doneLines.length} Done items <= ${KEEP_DONE_COUNT} threshold).`);
    return {
      ok: true,
      mode,
      compacted: 0,
      chars: sessionText.length,
      doneItems: doneLines.length,
      digest,
      deadEndsPreserved: deadEndsBody !== null,
    };
  }

  if (doneLines.length <= 1 && sessionText.length > CHAR_LIMIT) {
    return fail(
      `Safe-abort: docs/SESSION.md is ${sessionText.length} chars (> ${CHAR_LIMIT}) with only ${doneLines.length} Done item; trim other sections manually.`
    );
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
    log("\n--- Preview of compacted ## ✅ Done section ---");
    log(newDoneBlock);
    if (updatedSession.length > CHAR_LIMIT) {
      return fail(`Preview still ${updatedSession.length} chars (> ${CHAR_LIMIT}); safe-abort would trigger.`);
    }
    return {
      ok: true,
      mode,
      compacted: archivedItems.length,
      totalCompacted,
      chars: updatedSession.length,
      digest,
      preview: newDoneBlock,
      deadEndsPreserved: deadEndsBody !== null,
    };
  }

  if (updatedSession.length > CHAR_LIMIT) {
    return fail(
      `Safe-abort: docs/SESSION.md would remain ${updatedSession.length} chars (> ${CHAR_LIMIT}) after compacting Done items; no files written.`
    );
  }
  let compactedNow = false;
  if (archivedItems.length > 0) {
    withFileLock(
      sessionPath,
      () => {
        // Re-verify under lock to prevent duplicate archive writes on concurrent --force runs.
        if (!existsSync(sessionPath) || readFileSync(sessionPath, "utf8") !== sessionText) return;
        mkdirSync(archiveDir, { recursive: true });
        const archiveFile = path.join(archiveDir, "session-history.md");
        const stamp = new Date().toISOString().slice(0, 10);
        const entry = `\n## Archived ${stamp} (sha256:${digest})\n${archivedItems.join("\n")}\n`;
        const prev = existsSync(archiveFile) ? readFileSync(archiveFile, "utf8") : "# Archived Session Milestones\n";
        writeAtomicText(archiveFile, prev + entry, 0o644);
        writeAtomicText(sessionPath, updatedSession, 0o644);
        compactedNow = true;
      },
      2000,
      10_000
    );
    if (compactedNow) {
      log(
        `✓ Compacted ${archivedItems.length} item(s) (${totalCompacted} total) to docs/archive/session-history.md (new size: ${updatedSession.length} chars).`
      );
    }
  }
  return {
    ok: true,
    mode,
    compacted: compactedNow ? archivedItems.length : 0,
    totalCompacted,
    chars: updatedSession.length,
    digest,
    deadEndsPreserved: deadEndsBody !== null,
  };
}

const isCliEntry = import.meta.main ?? Boolean(
  process.argv[1] &&
    (process.platform === "win32"
      ? path.resolve(fileURLToPath(import.meta.url)).toLowerCase() === path.resolve(process.argv[1]).toLowerCase()
      : path.resolve(fileURLToPath(import.meta.url)) === path.resolve(process.argv[1]))
);

if (isCliEntry) {
  const argv = process.argv.slice(2);
  const mode = argv.includes("--force") ? "force" : argv.includes("--dry-run") ? "dry-run" : "check";
  const rootIdx = argv.indexOf("--root");
  const root = rootIdx !== -1 && rootIdx + 1 < argv.length ? path.resolve(argv[rootIdx + 1]) : DEFAULT_ROOT;
  const res = compactSession({ root, mode });
  if (!res.ok) process.exit(1);
}
