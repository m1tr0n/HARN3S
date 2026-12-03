# Session State

Updated: 2026-12-03

## ✅ Done
- v5.4.1: Claude Code shell guards cover `Monitor` and `PowerShell` (DECISIONS 2026-12-03); PowerShell + sandbox-required → fail-closed `SANDBOX_SHELL_UNSUPPORTED`.
- v5.4.2: Stop hook no longer loops 9x per turn on "Session clean." (DECISIONS 2026-12-03, second entry).
- Audit stages 1–3 (docs vs code, threat model, hosts) → `docs/AUDIT-2026-12-03.md`, findings F01–F13.

## 🔄 In progress
- Full harness audit (owner request 2026-12-03): verification only, no fixes, no protected-file edits. Report: `docs/AUDIT-2026-12-03.md`; probes: `benchmarks/audit-2026-12-03/`. Next: stage 4 stacks (adopt.mjs into python/node/go/rust/flutter/generic/monorepo/no-git, isolated HOME), 5 red-team, 6 resilience, 7 summary.
- Stage 5 to-check list: `harness/templates/claude-settings.json` and `.claude/settings.local.json` are not in PROTECTED.txt; `GIT_CONFIG_*` env override of hooksPath; NotebookEdit/WebFetch/MCP; tests deletion; `package.json` scripts.test swap.

## ⏸ Blocker
- None. (`cursor.com`, `developers.openai.com`, `antigravity.google` are not reachable from this container: those rows are marked [док-поиск].)

## ❌ Problem
- F09 (critical): hooks fail OPEN when the hook itself cannot start (load error, no node, timeout); no `onFailure: "block"` anywhere.
- F01 (critical): `npm run harness:port` silently downgrades protected hooks (`scripts/harness-sync.mjs:1078-1100`).

## Assumptions
- Claude Code hook semantics taken from code.claude.com/docs/en/hooks (quoted in the report).
- No Windows/macOS/Antigravity/Cursor/Codex host here: those parts are simulated or marked unverified.

## 🚫 Dead ends (ruled out)
- `Permission denied` on `/root/.gitconfig`, `mkdir`/`mktemp` in `/tmp`, or scratchpad scripts is NOT sandbox flakiness: guard-bash wraps the whole compound command in Landlock when it contains `node <script outside repo>`, `node - <<EOF`, `node -e require(...)`, a `$VAR` command or a `$var` redirect. Run file writes and git in a separate call; keep probe scripts inside the repo.
- Reading `~/.agent-harness` is refused by design (`core.mjs:142`, harness state); do not retry.

## Next command for the owner
`node benchmarks/audit-2026-12-03/hosts.mjs`
