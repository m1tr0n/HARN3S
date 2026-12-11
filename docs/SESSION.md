# Session State

Updated: 2026-12-11

## ✅ Done
- Audit 2026-12-03 fixes 1–20, Opus 5.5 plan phases 1A, 1B and 2, article review steps 1–3, billed on/off evals: history in CHANGELOG, decisions in DECISIONS.
- Guard smoke check removed 2026-12-06 (six rejected reviews); a self-locked guard is a known limit (BACKLOG).
- External audit 2026-12-07: verified fixes in 281c080 (CI 47793889558 green on 3 OSes, `main` fast-forwarded); rejected and deferred items in BACKLOG.
- Second wave (step A, DECISIONS "Second wave from the external audit", ad2242c): Codex patches, private `/proc`, Floor Guard approval by dated entry, zcode parity, v5.5, pinned adopt actions, `compat` CI job, lazy agy-adapter.
- Step B (DECISIONS "Fallback write guard for a self-locked guard-docs"): the Write/Edit hook runs `guard-docs-entry.mjs`; a last-known-good `lkg-write-guard.mjs` outside the repository repairs only a named, parseable hook module when guard-docs cannot answer.
- Optimizer round 2026-12-11 (DECISIONS of that date and its two review entries): own budgets for `reviewer` (2) and `web-fetch` (8), churn since the last commit, precise sandbox note, rules-check edit phase, tests off the live audit, latency per hook, held-out scan of `evals/hidden` (4f7e547, da7f4ad, 46ec137); no third review (budget, BACKLOG).
- Claude Code's user folder (DECISIONS of that title): the shell may not write what Claude Code loads in every project; relative paths follow `cd`; download, clone and unpack tools count as writes.
- 2026-12-11 (DECISIONS "Sandbox path, foreign instructions, …", owner's /goal): sandbox wrapper works from any directory; note on third-party code inside the project; `claude mcp add`/`plugin install` refused; managed policy and bulk home writes refused; rule check 21 "agent setup"; F34 paired with a bare node start. No reviewer run (budget). CI 48809069608 green on 3 OSes; `main` at dd58e5a. Ideas from 12 external repositories in BACKLOG.

## 🔄 In progress
- Repository is public as `m1tr0n/HARN3S` with the `main` ruleset. `main` takes only commits with green `verify` on 3 OSes: push the branch, wait for CI, then fast-forward `main`. `origin` here still names the old URL (GitHub redirects; the harness refuses `git remote set-url`).
- Branch `claude/smoke-check-hosts-179650177012007` stays: the harness refuses remote deletes; it holds only f5eb2f8, already reverted.
- Owner steps: live check of Cursor/Codex hooks (F12); live check on Antigravity of the agent tool names, the `jetski` brain path and that hooks start in the repository root (`.agents/hooks.json` now names `.claude/hooks/...`); `git config core.hooksPath .githooks` in each other clone.
- Owner decisions: F37 remainder; a plan for the self-lock limit; billed evals; auto memory (keep, or refuse shell writes and switch it off); which external-repository ideas to take (BACKLOG).
- Optional owner step: delete `~/.agent-harness/audit/` for clean metrics; logs from before 2026-12-11 hold test events.

## ⏸ Blocker
- None.

## ❌ Problem
- No open critical finding.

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
