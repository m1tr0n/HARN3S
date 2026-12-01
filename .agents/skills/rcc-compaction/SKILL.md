---
name: rcc-compaction
disable-model-invocation: true
description: Recurrent Context Compression (RCC) & Pattern 19 Dead-End Compaction for docs/SESSION.md.
---

# Recurrent Context Compression (RCC) & Dead-End Compaction

Keeps `docs/SESSION.md` under the 4,000-character budget by archiving older `## ✅ Done` milestones into `docs/archive/session-history.md` while stamping a cryptographic SHA-256 digest (`sha256:...`) over completed work and `docs/DECISIONS.md`.

## Pattern 19: Dead-End Compaction
- **Preserve Ruled-Out Hypotheses:** Record rejected approaches and failure causes in the optional `## 🚫 Dead ends (ruled out)` section (`<= 600` chars) and/or via `handoff.mjs --checkpoint --dead-ends "a;b"`.
- `scripts/session-compact.mjs` validates the 600-character budget for `## 🚫 Dead ends (ruled out)` and leaves it completely intact whenever `## ✅ Done` items are archived.
- On `SessionStart`, `.claude/hooks/handoff.mjs` automatically surfaces both checkpoint `deadEnds` and substantive `## 🚫 Dead ends (ruled out)` entries so the next session never repeats ruled-out dead ends.
- **Compaction Discipline (`tools=None` / Read-Only Summary):** When summarizing state for handoff or compaction, use read-only compression only—record the active goal, ruled-out dead ends, and file paths on disk rather than embedding raw file contents or running mutating tools.

## When to use
- When `docs/SESSION.md` approaches 4,000 characters or exceeds 5 completed milestones.
- Before handing off work between Claude Code, Antigravity, Codex CLI, or Cursor.

## Workflow
1. Check current `docs/SESSION.md` size, section integrity, and preview compaction:
   ```bash
   node scripts/session-compact.mjs --dry-run
   ```
2. Apply compaction (archives older `Done` items while keeping the 5 most recent items in `docs/SESSION.md` and preserving `## 🚫 Dead ends (ruled out)`):
   ```bash
   npm run session:compact
   ```
3. Verify structure and rules:
   ```bash
   npm run session:check
   npm run rules:check
   ```
