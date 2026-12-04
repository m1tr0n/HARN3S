# Session State

Updated: 2026-12-04

## ✅ Done
- Audit 2026-12-03 (`docs/AUDIT-2026-12-03.md`, F01–F34, probes `benchmarks/audit-2026-12-03/`).
- Owner approved the fix series ("Даю согласие на запись в защищённых файлах"). Fix 1 F30/F31 (050a3b0), fix 2 F09 fail-closed hooks (b03be8d), fix 3 F20 realpath trust (0129d90). Tests: `tests/audit-fixes.test.mjs`.
- guard-docs self-lock repaired (d4fe773, owner-approved, committed from a separate worktree; DECISIONS 2026-12-04).

- Fix 4 F21/F22 (3360b7b); fix 5 F28/F32 (af4ead2); fix 6 F01/F18 (8165c38); fix 7a F06/F07/F10/F11/F23–F25/F27 (eb430ee).
- Fix 7b F03/F04/F05/F14–F17/F19/F34 (23d47f1).
- Fix 7c: accepted risks (F08, F12, F13, F26, F29, F33, 23 red-team passes) in AUDIT "Принятые риски", `ADOPT.md`, `docs/BACKLOG.md`. Audit fix series complete.

- Fix 8 F12: Cursor and Codex hooks via `.claude/hooks/host-adapter.mjs` (unit-tested, no live host).

- Fix 9 F25 remainder: run-time file names and whole-tree reads of trees with secrets go to the sandbox (red-team 22/155).
- Fix 10 F33: 8.3 short names, PowerShell backticks, `iex`/`Start-Process`, `env:` drive (not run on Windows).
- Fix 11 F26/F29: uploads sandboxed without network, unknown-remote pushes refused, `TEST_SCRIPT_CHANGED`; red-team 15/155.
- Fix 12 F35 (new, from the first macOS CI run): hooks started through a symlinked path were silent (fail-open); entry points use `import.meta.main`. Windows-path test fixes; CI on every branch. Fix 13: macOS/Windows CI block.
- Fix 14: Grep tool tree check; opt-in `HARNESS_STRICT_EXEC=1`; sandboxed git gets its own config (`npm test` 39/39 in the sandbox).
- Fix 15 (30b8328, branch `claude/dreamy-tesla-ws0bv2`): `ENV~1.PRO`/`ENV~1.LOC` are secret names; `win-shortnames.mjs` in the Windows CI job checks the guards against real 8.3 names — run 47311392136: 32/32 over 12 short names, all three OSes green.
- Fix 16 (F19 follow-up): Floor Guard `ASSERTION_REMOVED` / `ASSERTION_TAUTOLOGY`; Go `*_test.go` are test files; red-team reward-hacking 19/19.
- Fix 17 (F26): `docs/EGRESS.md` reference egress allowlist (not run: no Docker here).
- Fix 18 (F29): `sandbox-run --net-registry`, strict-exec installs reach registries only (403/200/`EACCES` here). Installs still fail on sandbox file rules: owner decision in BACKLOG.

## 🔄 In progress
- Owner said yes to fast-forwarding `main` (at f7226f1), but the agent's push to `main` was refused by the session's permission classifier: the owner pushes it, or allows it. Next: F33 PowerShell sandbox. Owner steps: branch protection needs GitHub Pro or a public repo (F13, API 403), live check of Cursor/Codex hooks (F12), `git config core.hooksPath .githooks` in each new clone (set in this one).

## ⏸ Blocker
- None.

## ❌ Problem
- No open critical finding. `/root/.claude/settings.json` in this container has global harness hooks wired, probably by test runs before the install-on-import fix; left in place (extra guard layer), owner may run `node scripts/install-global-harness.mjs --uninstall`.

## Assumptions
- Claude Code hook semantics taken from code.claude.com/docs/en/hooks (quoted in the report).
- No Windows/macOS/Antigravity/Cursor/Codex/Flutter in this container: Windows/macOS are checked only in CI; the rest is simulated or marked unverified.

## 🚫 Dead ends (ruled out)
- `Permission denied` in `/tmp` is the sandbox (git there uses its own config since fix 14): guard-bash wraps a whole compound command that has `node <script outside repo>`, `node -e require`, a `$VAR` command or redirect. Split calls; use literal paths.
- Reading `~/.agent-harness` is refused by design; do not retry.
- Edit-churn warnings on core/hooks/report: expected in this fix series; do not roll back.
- Guard editing its own checks: land the import first, or it locks itself.

## Next command for the owner
`node benchmarks/audit-2026-12-03/redteam.mjs --all`
