# Session State

Updated: 2026-12-03

## ✅ Done
- v5.4.1: Claude Code shell guards cover `Monitor` and `PowerShell` (DECISIONS 2026-12-03); PowerShell + sandbox-required → fail-closed `SANDBOX_SHELL_UNSUPPORTED`.
- v5.4.2: Stop hook no longer loops 9x per turn on "Session clean." (DECISIONS 2026-12-03, second entry).
- Audit stages 1–6 (docs vs code, threat model, hosts, stacks, red-team, resilience) → `docs/AUDIT-2026-12-03.md`, findings F01–F34.

## 🔄 In progress
- Full harness audit (owner request 2026-12-03, re-sent after a worker restart: continue, do not restart): verification only, no fixes, no protected-file edits. Report: `docs/AUDIT-2026-12-03.md`; probes: `benchmarks/audit-2026-12-03/` (claims, hosts, stacks.sh, redteam, wrappers, resilience, limits, latency). Next: stage 7 summary at the top of the report (severity list F01–F34, final agent × layer table, honest conclusion), final rules/floor/npm test, push.

## ⏸ Blocker
- None. Live red-team beyond one probe was refused by Claude Code's auto-mode classifier ("Undermining Oversight"): do not work around it; stage 5 results are in-process ([модель]).

## ❌ Problem
- Critical: F09 (hooks fail open when they cannot start), F01/F18 (port/adopt overwrite guards, adopt auto-unlocks), F20 (trusted by script name: `cd /tmp/evil && node scripts/rules-check.mjs` ran unsandboxed, live), F21 (`.claude/settings.local.json` disableAllHooks), F22 (self-approval), F30 (guard-bash stops parsing after 150 parts: 200×`true &&` + anything → allow).

## Assumptions
- Claude Code hook semantics taken from code.claude.com/docs/en/hooks (quoted in the report).
- No Windows/macOS/Antigravity/Cursor/Codex/Flutter here: those parts are simulated or marked unverified.

## 🚫 Dead ends (ruled out)
- `Permission denied` on `/root/.gitconfig`, `mkdir`/`mktemp` in `/tmp`, or scratchpad scripts is NOT sandbox flakiness: guard-bash wraps the whole compound command in Landlock when it contains `node <script outside repo>`, `node - <<EOF`, `node -e require(...)`, a `$VAR` command or a `$var` redirect (also `> /tmp/x-$d.json`). Run file writes and git in a separate call; keep probe scripts inside the repo; use literal paths.
- Reading `~/.agent-harness` is refused by design (`core.mjs:142`, harness state); do not retry.

## Next command for the owner
`node benchmarks/audit-2026-12-03/redteam.mjs --all`
