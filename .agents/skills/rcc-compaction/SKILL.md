---
name: rcc-compaction
description: Trigger Recurrent Context Compression (RCC) to summarize past transcript turns and update docs/SESSION.md automatically. Use when context is getting bloated.
---

# Recurrent Context Compression (RCC)

Compresses active session state in `docs/SESSION.md` while preserving all `## ✅ Done` items and attaching a SHA-256 state digest (`sha256:...`) over the completed deliverables and `docs/DECISIONS.md` tail.

## When to use
- After completing a major milestone or subtask.
- Before handing off state between shells or subagents.

## Instructions
1. Preview the compacted state and provenance digest:
   ```bash
   npx tsx scripts/rcc-compact.ts --dry-run
   ```
2. Apply compaction to `docs/SESSION.md`:
   ```bash
   npx tsx scripts/rcc-compact.ts --force
   ```
3. Verify with `npm run session:check` and `npm run rules:check`.
