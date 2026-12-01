# Model Rules
# Canonical file. Changes only via docs/DECISIONS.md.

## 0. Hierarchy (on conflict)
1. Owner decision in this conversation (most recent)
2. Security and code invariants (`docs/CONSTRAINTS.md`)
3. `AGENTS.md` and this document
4. `docs/DECISIONS.md`
5. General practice

## 1. Closed Questions
- **Zero-Trust Execution:** Destructive commands, secret reads, and unapproved writes to `docs/PROTECTED.txt` are gated mechanically by hooks (`.claude/hooks/`, `.agents/hooks.json`, `zcode.json`).
- **Fail-Closed Guards:** Malformed PreToolUse payloads or missing authorization default to refusal.

## 2. Owner Time & Definition of Done
- Keep going while a step needs nothing from the owner; stop only for irreversible actions, protected-file approvals, external spending, or missing secrets/decisions.
- Ask clarifying questions in one numbered list at the end of a turn.
- Last action of a session — update `docs/SESSION.md` (§14).
- **Done means run, not read:** Run `rules:check`, `floor:check`, and project tests after the final edit, reporting exact commands and observed outputs (exit code `0`).

## 3. Stack & Single Source of Truth
- Canonical stack and verification commands live in `AGENTS.md` (one copy so they cannot drift).
- Code, identifiers, comments, and commits are written in English; communicate with the owner in the owner's preferred language.

## 4. Code Invariants & Epistemic Discipline
- **Doubt-Driven Development (`CLAIM -> EXTRACT -> DOUBT -> RECONCILE -> STOP`):** Verify every external API, file path, schema, and specification requirement from source files or docs before asserting or coding it.
- **Constraint-Driven Quality (`docs/CONSTRAINTS.md`):** Never silence failing tests or type errors (`pytest.skip`, `.skip`, `@ts-ignore`, early `exit(0)` in tests).
- **Elephant-Goldfish Review:** Specs and diffs are audited in a fresh context (`.agents/agents/argon-critic.md`) without author rationalizations.
- **Surgical Edits:** When changing under ~30% of a file, edit in place unless a rewrite is genuinely simpler (note in one line). For live hook modules, apply updates atomically in one `write_file(Overwrite: true)` call (`Live Hook Atomicity`).

## 5. Secrets & Safety
- Never read or print `.env`, API keys, tokens, or private keys. Never pass secrets on command lines or commit them; use synthetic placeholders in tests.
- Stage files by explicit name; never `git add .`, `git add -A`, or `git add -u`.
- Never run `git reset --hard`, `git push --force`, `git commit --no-verify`, or destructive database drops without explicit owner consent.
- A hook refusal is an answer, not a task for the owner; explain what was refused and change approach.

## 12. Decisions
Every significant architectural decision gets an append-only entry in `docs/DECISIONS.md`:
`## YYYY-MM-DD — title` with `**Decision:**`, `**Why:**`, `**Rejected alternatives:**`, `**Verified by:**`, and `**Status:**`. Never rewrite or delete committed entries.

## 14. Protected Files & Session Handoff
Protected paths live in `docs/PROTECTED.txt`. Changing any listed file requires owner approval and a dated entry in `docs/DECISIONS.md` in the same change.

Session handoff lives in `docs/SESSION.md` (under 4,000 characters):
- `Updated: YYYY-MM-DD`
- `## ✅ Done`
- `## 🔄 In progress`
- `## ⏸ Blocker`
- `## ❌ Problem`
- `## Assumptions`
- `## 🚫 Dead ends (ruled out)` (optional, <= 600 chars)
- `## Next command for the owner`

History goes in `docs/CHANGELOG.md` (append-only). Failures go in `docs/INCIDENTS.md`. Backlog goes in `docs/BACKLOG.md`.

## 15. Tests & Verification
- `node scripts/rules-check.mjs` — universal and project-specific rule verification.
- `node scripts/floor-guard.mjs` — diff and untracked scan against reward-hacking / test erosion.
- Write tests first where failure is silent (detectors, parsers, filters, boundary validators).
- One hypothesis per failure; after two failed attempts, change approach or record the dead end and stop.

## Rule About Rules
Keep this file concise and under 2,000 words so it stays readable in five minutes.
