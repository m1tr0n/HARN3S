# Session State

Updated: 2026-12-03

## ✅ Done
- Audit 2026-12-03 (`docs/AUDIT-2026-12-03.md`, F01–F34, probes `benchmarks/audit-2026-12-03/`).
- Owner approved the fix series ("Даю согласие на запись в защищённых файлах"). Fix 1 F30/F31 (050a3b0), fix 2 F09 fail-closed hooks (b03be8d), fix 3 F20 realpath trust (0129d90). Tests: `tests/audit-fixes.test.mjs`.

## 🔄 In progress
- Fix 4 F21/F22, WIP 4b81cf3: core has pendingDecisionText/decisionCoversPath/classifyWriteContent/hookDisableFindings; `.github/CODEOWNERS` + core tests uncommitted. Left: guard-docs content check, claude-global/agy-global use pendingDecisionText, `.claude/settings.local.json` in PROTECTED.txt, `~/.claude/settings*.json` shell refusal, HARNESS_NO_SANDBOX_WRAP → deny, session-start warning. Then fixes 5 (F28/F32), 6 (F01/F18), 7 (rest), report status. New pending DECISIONS entry must name every protected file it edits (F22 rule).

## ⏸ Blocker
- `.claude/hooks/guard-docs.mjs:10` lacks `classifyWriteContent, pendingDecisionText` in its core import → guard-docs fails closed on every protected write. Owner fixes it on GitHub; then `git fetch origin claude/dreamy-tesla-ws0bv2 && git merge --ff-only FETCH_HEAD`. Lesson: in guard files add the import before the code that uses it.

## ❌ Problem
- Critical: F09 (hooks fail open when they cannot start), F01/F18 (port/adopt overwrite guards, adopt auto-unlocks), F20 (trusted by script name: `cd /tmp/evil && node scripts/rules-check.mjs` ran unsandboxed, live), F21 (`.claude/settings.local.json` disableAllHooks), F22 (self-approval), F30 (guard-bash stops parsing after 150 parts: 200×`true &&` + anything → allow).

## Assumptions
- Claude Code hook semantics taken from code.claude.com/docs/en/hooks (quoted in the report).
- No Windows/macOS/Antigravity/Cursor/Codex/Flutter here: those parts are simulated or marked unverified.

## 🚫 Dead ends (ruled out)
- `Permission denied` on `/root/.gitconfig`, `mkdir`/`mktemp` in `/tmp`, or scratchpad scripts is NOT sandbox flakiness: guard-bash wraps the whole compound command in Landlock when it contains `node <script outside repo>`, `node - <<EOF`, `node -e require(...)`, a `$VAR` command or a `$var` redirect. Split such calls; keep probes in the repo; use literal paths.
- Reading `~/.agent-harness` is refused by design (`core.mjs:142`, harness state); do not retry.
- Edit-churn warnings on the audit report: by design (built per stage, then self-checked); do not roll back.

## Next command for the owner
`node benchmarks/audit-2026-12-03/redteam.mjs --all`
