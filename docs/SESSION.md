# Session State

Updated: 2026-12-23

## ✅ Done
- Audits 2026-12-03 and 2026-12-07, Opus 5.5 plan, second wave (step A), fallback write guard (step B), optimizer round 2026-12-11, Claude Code's user folder, sandbox path and agent-config work: history in CHANGELOG, decisions in DECISIONS.
- A self-locked guard is a known limit (BACKLOG).
- 2026-12-15 (DECISIONS "Close bash arithmetic injection…"): guard refuses dynamic bash arithmetic (`DYNAMIC_COMMAND`), control constructs, .NET dynamic code; after-docs runs only protected checkers and declared `tsx`.
- 2026-12-18 to 21 (DECISIONS "Six-pillar harness hardening…" to "Static ESM links for sibling TLA scripts…"): PR #4, #5 and #6 merged; static sibling imports fix the Node 26.15 crash.
- 2026-12-22 (branch `claude/festive-noether-btxujb`, PR #8): the two test files missing from `npm test` are listed. The list is manual: add each new test file to it.
- 2026-12-22, owner's "Одобряю пункты 1-3", one commit and one DECISIONS entry per point. Point 1: Codex edits pass, and from 0.145 a command that needs the sandbox runs in it. Point 2, first half: the command guard reads text as bash, zsh, dash and PowerShell do; `harness/global/shell-parser.mjs` is at its size limit. Point 3 (2026-12-23): the sandbox gives a command the new files it names, its own `/tmp` and loopback (Linux). CI and wider comparisons with `main` then showed losses, repaired in four commits: Windows paths with backslashes, heredocs on macOS (its bash 3.2 wants the closed `/tmp`), rules and usual forms of the command guard, its slow start.

## 🔄 In progress
- Points 1–3: the second half of point 2 is left (loops, `PYTHONPATH` and `NODE_OPTIONS`, `find` exclusions, the session scratchpad). None of these commits had an independent review (BACKLOG).
- Repository is public as `m1tr0n/HARN3S` with the `main` ruleset. `main` takes only commits with green `verify` on 3 OSes: push the branch, wait for CI, then fast-forward `main`. `origin` here still names the old URL (GitHub redirects; the harness refuses `git remote set-url`).
- Branch `claude/smoke-check-hosts-179650177012007` stays (remote deletes refused); it holds only the reverted f5eb2f8.
- Owner steps: live check of Cursor hooks (F12); live check on Antigravity of the agent tool names, the `jetski` brain path and that hooks start in the repository root (`.agents/hooks.json` now names `.claude/hooks/...`); `git config core.hooksPath .githooks` in each other clone.
- Owner decisions: a plan for the self-lock limit; billed evals.
- Done 2026-12-11/12 (owner's picks, CHANGELOG): auto memory off … rule check 23; test first; then (/goal) faster after-docs, `ASSERTION_WEAKENED`, three small fixes, F37 remainder (merge/rebase/cherry-pick left as gap `f37-commit-import`).
- Optional: delete `~/.agent-harness/audit/` for clean metrics (logs before 2026-12-11 hold test events).

## ⏸ Blocker
- None.

## ❌ Problem
- No open critical finding.

## Assumptions
- Claude Code hook semantics taken from code.claude.com/docs/en/hooks (quoted in the report).
- No Windows/macOS/Antigravity/Cursor/Flutter in this container: Windows/macOS are checked only in CI; the rest is simulated or marked unverified. Codex runs here from npm against a local mock model.

## 🚫 Dead ends (ruled out)
- `Permission denied` in `/tmp`: the sandbox. Name the path in the command, or split the call.
- Reading `~/.agent-harness` is refused by design.
- Guard editing its own checks: definition first, then the call. Locked anyway: the owner runs `git checkout <commit> -- <file>` in their own terminal.
- A path in a pending DECISIONS entry counts as approval, even in "not changed": name only the paths you change.
- Run checks with `npm test` / `npm run verify`.
- `/goal` with a condition that needs the owner loops until Claude Code's cap of 9: give it only conditions the agent can meet alone.

## Next command for the owner
`npm run verify -- --full`
