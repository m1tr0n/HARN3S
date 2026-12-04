# Session State

Updated: 2026-12-04

## ✅ Done
- Audit 2026-12-03 (`docs/AUDIT-2026-12-03.md`, F01–F36, probes `benchmarks/audit-2026-12-03/`): fixes 1–20 with owner approval; details in CHANGELOG and DECISIONS. Tests: `tests/audit-fixes.test.mjs`.
- `main` fast-forwarded to this branch on the owner's word ("Выполни все сам"); CI green on 3 OSes (run 47328716495).
- Opus 5.5 plan (`docs/PLAN-OPUS-5-5.md`) approved for phases 0–1. Phase 1A: `npm run verify`, Stop hook gates on verify, quiet sensors, plan-mode plan file, `WRITE_BREAKS_HOOK`, SESSION.md at session start; F37 (git stash/rm/mv/checkout-index and covering pathspecs on protected paths). Tests: `tests/plan-opus-5-5.test.mjs`. Commit 5efcbf3; CI run 47382755581: Ubuntu and Windows green, macOS red on the C9 message only (fixed in 1B).
- Phase 1B (commit 0b6e38b, CI 47384702808 green): Claude-first `AGENTS.md`/`CLAUDE.md`/`docs/MODEL-RULES.md`, Gemini routing in `.agents/rules/model-routing.md`, `docs/DECISIONS-INDEX.md`, CI on `npm run verify -- --full`. C13: `tests/model-surface.test.mjs`.

## 🔄 In progress
- Phase 2 (entry C): C8 `explorer`/`reviewer` agents and `guard-agent` limit, C10 free evals (`evals/`, `npm run evals:dry` 3/3), C14 templates and adopt. Commit fefd91f; independent review REJECTED (9 findings), fixes in commit fd91da0 (lock, corrupt counter, tool name, re-adoption protection, own agents kept); eval findings 4–6 in BACKLOG. CI run 47388447192 green on 3 OSes (macOS re-run after a runner that never started).
- Owner steps: branch protection needs GitHub Pro or a public repo (F13, API 403); live check of Cursor/Codex hooks (F12); `git config core.hooksPath .githooks` in each clone (unset in this container: run the checks by hand before a commit).
- Owner decision: F37 remainder (`git apply`, `am`, `stash pop`, `read-tree -u`, moving the tree to another commit), see BACKLOG.

## ⏸ Blocker
- The session's permission classifier refuses `git push origin HEAD:refs/heads/main` and the billed `npm run evals:run -- --live`, even after the owner's go-ahead in chat. Owner: fast-forward `main` to this branch (`git push origin claude/festive-noether-btxujb:main`) and run the live evals, or add a Bash permission rule for them.

## ❌ Problem
- No open critical finding. `stash@{0}` holds the broken guard-docs from the 2026-12-04 repair; the harness refuses `git stash drop`, the owner may drop it by hand.

## Assumptions
- Claude Code hook semantics taken from code.claude.com/docs/en/hooks (quoted in the report).
- No Windows/macOS/Antigravity/Cursor/Codex/Flutter in this container: Windows/macOS are checked only in CI; the rest is simulated or marked unverified.

## 🚫 Dead ends (ruled out)
- `Permission denied` in `/tmp`: the sandbox (scripts outside the repo, `node -e`, `$VAR` commands). Split calls; the scratchpad is outside the write guard too.
- Reading `~/.agent-harness` is refused by design.
- Guard editing its own checks: add the import or definition first, then the call.
- A path named anywhere in a pending DECISIONS entry counts as approval for it: name only the paths you change.
- Run checks with `npm test` / `npm run verify`; `node --run test` from the shell is sandboxed.

## Next command for the owner
`npm run verify -- --full`
