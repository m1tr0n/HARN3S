# Session State

Updated: 2026-12-03

## ✅ Done
- v5.4.1: Claude Code shell guards cover `Monitor` and `PowerShell` (DECISIONS 2026-12-03); PowerShell + sandbox-required → fail-closed `SANDBOX_SHELL_UNSUPPORTED`; global layer stands aside only if project matcher covers the tool.
- v5.4.2: Stop hook no longer loops 9x per turn on "Session clean." (DECISIONS 2026-12-03, second entry).
- Subagent contracts: Halo Effect row (argon-critic), delegation hints, `Obstacles:` report field.

## 🔄 In progress
- None. Remaining Habr #1102544 items are listed in `docs/BACKLOG.md` (protected files, awaiting owner approval).

## ⏸ Blocker
- None.

## ❌ Problem
- None.

## Assumptions
- The Claude Code `PowerShell` tool passes its script in `tool_input.command` like `Bash`/`Monitor` (Monitor verified from its tool schema; PowerShell not testable on this Linux host).
- Research doc described "v5.6.0"; the repo is v5.4.x, so `rlm-slice --ask` items do not apply.

## 🚫 Dead ends (ruled out)
- A transient `/root/.gitconfig: Permission denied` in this sandbox made git-based tests fail once; a plain rerun passed 3/3 — not a code defect.
- Editing protected files from Bash (`node -e` write) is refused by guard-bash; use the file editor after the DECISIONS entry.

## Next command for the owner
`npm run verify`
