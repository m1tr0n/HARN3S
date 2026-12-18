# Session State

Updated: 2026-12-18

## ✅ Done
- Audits 2026-12-03 and 2026-12-07, Opus 5.5 plan, second wave (step A), fallback write guard (step B), optimizer round 2026-12-11, Claude Code's user folder, sandbox path and agent-config work: history in CHANGELOG, decisions in DECISIONS.
- A self-locked guard is a known limit (BACKLOG).
- 2026-12-15 (DECISIONS "Close bash arithmetic injection…"): guard refuses dynamic bash arithmetic (`DYNAMIC_COMMAND`), control constructs, .NET dynamic code; after-docs runs only protected checkers and declared `tsx`.
- 2026-12-18 (DECISIONS "Six-pillar harness hardening…", branch `feat/six-pillars-hardening`): added `--blind-packet` retelling-stripped acceptance + `verifyClaimedPaths` grounding (`critic-gate.mjs`), 6 modern-model instruction rules + ignore opt-out + `CLAIMS.md` integrity check (`rules-check.mjs`), multi-workspace Antigravity root resolution (`agy-adapter.mjs`, `agy-global.mjs`), `--self-test` planted-failure verifier (`verify.mjs`), and `docs/CLAIMS.md` + `tests/six-pillars.test.mjs`.
- 2026-12-18 (DECISIONS "Command guard reads code bash runs from values…", owner's "Fix guard bypasses"): `trap` actions walked, values split by `IFS`, `${!x}`, `${…@P}`, `declare -n`, `[ -v ]`, prompt strings, variable command names refused. Branch `claude/guard-dynamic-code-bypasses` from f2fbc01 (moving to `main` is refused while protected files differ). No reviewer run (budget).

## 🔄 In progress
- Repository is public as `m1tr0n/HARN3S` with the `main` ruleset. `main` takes only commits with green `verify` on 3 OSes: push the branch, wait for CI, then fast-forward `main`. `origin` here still names the old URL (GitHub redirects; the harness refuses `git remote set-url`).
- Branch `claude/smoke-check-hosts-179650177012007` stays (remote deletes refused); it holds only the reverted f5eb2f8.
- Owner steps: live check of Cursor/Codex hooks (F12); live check on Antigravity of the agent tool names, the `jetski` brain path and that hooks start in the repository root (`.agents/hooks.json` now names `.claude/hooks/...`); `git config core.hooksPath .githooks` in each other clone.
- Owner decisions: a plan for the self-lock limit; billed evals.
- Done 2026-12-11/12 (owner's picks, CHANGELOG): auto memory off … rule check 23; test first; then (/goal) faster after-docs, `ASSERTION_WEAKENED`, three small fixes, F37 remainder (merge/rebase/cherry-pick left as gap `f37-commit-import`).
- Optional: delete `~/.agent-harness/audit/` for clean metrics (logs before 2026-12-11 hold test events).

## ⏸ Blocker
- PR #5 conflicts with `main` in CHANGELOG, DECISIONS, DECISIONS-INDEX and SESSION (both appended). Owner: resolve on GitHub keeping both sides (the branch already holds `main`'s text), or allow a local `git merge origin/main`.

## ❌ Problem
- `compat (26)` red: Node 26.15 update, not PR #4 (BACKLOG).

## Assumptions
- Claude Code hook semantics taken from code.claude.com/docs/en/hooks (quoted in the report).
- No Windows/macOS/Antigravity/Cursor/Codex/Flutter in this container: Windows/macOS are checked only in CI; the rest is simulated or marked unverified.

## 🚫 Dead ends (ruled out)
- `Permission denied` in `/tmp`: the sandbox (`node -e`, scripts outside the repo). Split calls.
- Reading `~/.agent-harness` is refused by design.
- Guard editing its own checks: definition first, then the call. Locked anyway: the owner runs `git checkout <commit> -- <file>` in their own terminal.
- A path in a pending DECISIONS entry counts as approval, even in "not changed": name only the paths you change.
- Run checks with `npm test` / `npm run verify`.
- `/goal` with a condition that needs the owner loops until Claude Code's cap of 9: give it only conditions the agent can meet alone.

## Next command for the owner
`npm run verify -- --full`
