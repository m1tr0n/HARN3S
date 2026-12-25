# Session State

Updated: 2026-12-25

## ✅ Done
- Up to 2026-12-21: audits, Opus 5.5 plan, fallback write guard, optimizer rounds, PR #4 to #7 merged (CHANGELOG, DECISIONS). A self-locked guard is a known limit (BACKLOG).
- 2026-12-22/23 (branch `claude/festive-noether-btxujb`, PR #8): `npm test` lists its files by hand, so add each new test file to it. Codex edits pass, and from 0.145 a command that needs the sandbox runs in it. The command guard reads text as bash, zsh, dash and PowerShell do; loops, conditions and brace lists run in the kernel sandbox (not on Windows). The sandbox gives a command the new files it names, its own `/tmp` and loopback (Linux).
- 2026-12-24 (branch `claude/happy-franklin-3v87h2`, on top of PR #8, both in `main` as 9ab553b; DECISIONS "Command guard and sandbox: another spelling or a second name…"): the owner's list of commands that passed although their plain form is refused is closed. `core.mjs`, `shell-parser.mjs` and `sandbox-run.mjs` are at their size limits (BACKLOG).
- 2026-12-24/25 (in `main` as d1bf8b4; DECISIONS "Six small faults…"): Floor Guard, verify and the Stop hook work without a commit; adoption fills `.gitignore`; kept output is private, recognised secrets are cut. Open: BACKLOG.
- 2026-12-25 (branch `claude/wizardly-brown-f8ezr0`, from d1bf8b4; DECISIONS "Command guard: a folder git tracks…"): a recursive delete is compared with git's list of tracked files, asked for once; no complete answer means a refusal.

## 🔄 In progress
- `claude/russian-labels-179821816722502` (from `main` d1bf8b4) holds the branch above and Russian labels for kept output; waits for the owner's word for `main`. Then two sessions change `core.mjs`, one by one.
- No review of their own had: the last three guard fixes of PR #8, the corrections after the reviews of 2026-12-24/25.
- Repository is public as `m1tr0n/HARN3S` with the `main` ruleset. `main` takes only commits with green `verify` on 3 OSes: push the branch, wait for CI, then, on the owner's word, fast-forward `main`. A macOS job cancelled after 15 minutes without a step (run 51547775770) found no free machine: run the failed jobs again. `origin` here still names the old URL (GitHub redirects; the harness refuses `git remote set-url`).
- Branch `claude/smoke-check-hosts-179650177012007` stays (remote deletes refused); it holds only the reverted f5eb2f8.
- Owner steps: live check of Cursor hooks (F12); live check on Antigravity of the agent tool names, the `jetski` brain path and that hooks start in the repository root (`.agents/hooks.json` now names `.claude/hooks/...`); `git config core.hooksPath .githooks` in each other clone.
- Owner decisions: a plan for the self-lock limit; billed evals.
- Left from 2026-12-11/12 (CHANGELOG): merge, rebase and cherry-pick of protected files, gap `f37-commit-import`.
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
