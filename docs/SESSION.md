# Session State

Updated: 2026-12-03

## ✅ Done
- v5.4.1: Claude Code shell guards cover `Monitor` and `PowerShell` (DECISIONS 2026-12-03); PowerShell + sandbox-required → fail-closed `SANDBOX_SHELL_UNSUPPORTED`.
- v5.4.2: Stop hook no longer loops 9x per turn on "Session clean." (DECISIONS 2026-12-03, second entry).
- Full harness audit, stages 1–7 (owner request 2026-12-03) → `docs/AUDIT-2026-12-03.md`. Summary «Итог» at the top: 6 critical, 25 important, 3 minor findings (F01–F34), agent × layer table, what is and is not achievable. Probes: `benchmarks/audit-2026-12-03/`. No fixes applied, no protected files touched.

## 🔄 In progress
- None. Next: the owner prioritises fixes. Suggested order (report, «Что достижимо»): F30 → F09 → F20 → F21 → F28/F32 → F01/F18 → F12 → F14–F17. Each touches protected files: owner approval + dated DECISIONS entry first.

## ⏸ Blocker
- None. Live red-team beyond one probe was refused by Claude Code's auto-mode classifier ("Undermining Oversight"): do not work around it; stage 5 results are in-process ([модель]).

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
