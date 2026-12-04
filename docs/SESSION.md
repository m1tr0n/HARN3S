# Session State

Updated: 2026-12-04

## ✅ Done
- Audit 2026-12-03 (`docs/AUDIT-2026-12-03.md`, F01–F34, probes `benchmarks/audit-2026-12-03/`).
- Owner approved the fix series ("Даю согласие на запись в защищённых файлах"). Fix 1 F30/F31 (050a3b0), fix 2 F09 fail-closed hooks (b03be8d), fix 3 F20 realpath trust (0129d90). Tests: `tests/audit-fixes.test.mjs`.
- guard-docs self-lock repaired (d4fe773, owner-approved, committed from a separate worktree; DECISIONS 2026-12-04).

## 🔄 In progress
- Fix 4 F21/F22 completion under DECISIONS 2026-12-04: guard-docs content check, `~/.claude/settings*.json` + `~/.claude.json` shell refusal, HARNESS_NO_SANDBOX_WRAP → deny `SANDBOX_WRAP_DISABLED`, claude-global/agy-global use `pendingDecisionText`, `.claude/settings.local.json` in PROTECTED.txt, session-start warning. Then fixes 5 (F28/F32, `tests/pending/fix5.test.mjs`), 6 (F01/F18, `tests/pending/fix6.test.mjs`), 7 (rest), report status. Each pending DECISIONS entry must name every protected file it edits (F22 rule).

## ⏸ Blocker
- None.

## ❌ Problem
- Open critical until fixed: F01/F18 (port/adopt overwrite guards, adopt auto-unlocks), F28 (symlink/glob to protected file), F32 (no PROTECTED.txt → nothing protected).

## Assumptions
- Claude Code hook semantics taken from code.claude.com/docs/en/hooks (quoted in the report).
- No Windows/macOS/Antigravity/Cursor/Codex/Flutter here: those parts are simulated or marked unverified.

## 🚫 Dead ends (ruled out)
- `Permission denied` in `/tmp` or on `/root/.gitconfig` is the sandbox: guard-bash wraps a whole compound command that has `node <script outside repo>`, `node -e require`, a `$VAR` command or redirect. Split calls; use literal paths.
- Reading `~/.agent-harness` is refused by design; do not retry.
- Edit-churn warnings on core/hooks/report: expected in this fix series; do not roll back.
- Guard editing its own checks: land the import first, or it locks itself.

## Next command for the owner
`node benchmarks/audit-2026-12-03/redteam.mjs --all`
