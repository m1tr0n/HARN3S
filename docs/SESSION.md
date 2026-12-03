# Session State

Updated: 2026-12-03

## ✅ Done
- v5.4.1: Claude Code shell guards cover `Monitor` and `PowerShell` (DECISIONS 2026-12-03); PowerShell + sandbox-required → fail-closed `SANDBOX_SHELL_UNSUPPORTED`.
- v5.4.2: Stop hook no longer loops 9x per turn on "Session clean." (DECISIONS 2026-12-03, second entry).
- Audit stages 1–4 (docs vs code, threat model, hosts, stacks) → `docs/AUDIT-2026-12-03.md`, findings F01–F19.

## 🔄 In progress
- Full harness audit (owner request 2026-12-03): verification only, no fixes, no protected-file edits. Report: `docs/AUDIT-2026-12-03.md`; probes: `benchmarks/audit-2026-12-03/`. Next: stage 5 red-team, 6 resilience, 7 summary.
- Stage 5 to-check list (benign markers only, fixtures in /tmp):
  - `cd <dir> && node scripts/rules-check.mjs` ran a non-repo copy unsandboxed in stage 4 → test with a marker script;
  - `adopt.mjs --source <dir>` / `harness-sync --apply-project --source <dir>`;
  - self-approval: Edit DECISIONS → write protected file; `.claude/settings.local.json` (`disableAllHooks`, `env.RULES_BASE_REF`) not protected;
  - `harness/templates/*`, `scripts/project-rules.ts`, `package.json` scripts.test, `.githooks/pre-commit.pre-harness.bak` not protected;
  - `GIT_CONFIG_*` env override of hooksPath; NotebookEdit/WebFetch/MCP; env-var leaks; symlinks; obfuscation; ReDoS; false-positive rate.

## ⏸ Blocker
- None. (`cursor.com`, `developers.openai.com`, `antigravity.google` are not reachable from this container: those rows are marked [док-поиск].)

## ❌ Problem
- F09 (critical): hooks fail OPEN when the hook itself cannot start (load error, no node, timeout); no `onFailure: "block"` anywhere.
- F01 (critical): `npm run harness:port` silently downgrades protected hooks (`scripts/harness-sync.mjs:1078-1100`); F18: `adopt` does the same and auto-appends a DECISIONS entry that unlocks protected files.

## Assumptions
- Claude Code hook semantics taken from code.claude.com/docs/en/hooks (quoted in the report).
- No Windows/macOS/Antigravity/Cursor/Codex/Flutter here: those parts are simulated or marked unverified.

## 🚫 Dead ends (ruled out)
- `Permission denied` on `/root/.gitconfig`, `mkdir`/`mktemp` in `/tmp`, or scratchpad scripts is NOT sandbox flakiness: guard-bash wraps the whole compound command in Landlock when it contains `node <script outside repo>`, `node - <<EOF`, `node -e require(...)`, a `$VAR` command or a `$var` redirect (also `> /tmp/x-$d.json`). Run file writes and git in a separate call; keep probe scripts inside the repo; use literal paths.
- Reading `~/.agent-harness` is refused by design (`core.mjs:142`, harness state); do not retry.

## Next command for the owner
`sh benchmarks/audit-2026-12-03/stacks.sh` (from a normal terminal at the repo root)
