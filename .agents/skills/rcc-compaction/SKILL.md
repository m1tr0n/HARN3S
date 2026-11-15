---
name: rcc-compaction
disable-model-invocation: true
description: Recurrent Context Compression (RCC) for docs/SESSION.md with SHA-256 provenance digest.
---

# Recurrent Context Compression (RCC)

Keeps `docs/SESSION.md` under the 4,000-character budget by archiving older `## ✅ Done` milestones into `docs/archive/session-history.md` while stamping a cryptographic SHA-256 digest (`sha256:...`) over completed work and `docs/DECISIONS.md`.

## When to use
- When `docs/SESSION.md` approaches 4,000 characters or exceeds 5 completed milestones.
- Before handing off work between Claude Code, Antigravity, Codex CLI, or Cursor.

## Workflow
1. Check current `docs/SESSION.md` size, section integrity, and preview compaction:
   ```bash
   node scripts/session-compact.mjs --dry-run
   ```
2. Apply compaction (archives older `Done` items while keeping the 5 most recent items in `docs/SESSION.md`):
   ```bash
   npm run session:compact
   ```
3. Verify structure and rules:
   ```bash
   npm run session:check
   npm run rules:check
   ```
