# Session State

Updated: 2026-12-05

## ✅ Done
- Audit 2026-12-03 (`docs/AUDIT-2026-12-03.md`, F01–F36, probes `benchmarks/audit-2026-12-03/`): fixes 1–20 with owner approval; details in CHANGELOG and DECISIONS. Tests: `tests/audit-fixes.test.mjs`.
- `main` fast-forwarded to this branch on the owner's word ("Выполни все сам"); CI green on 3 OSes (run 47328716495).
- Opus 5.5 plan (`docs/PLAN-OPUS-5-5.md`) approved for phases 0–1. Phase 1A: `npm run verify`, Stop hook gates on verify, quiet sensors, plan-mode plan file, `WRITE_BREAKS_HOOK`, SESSION.md at session start; F37 (git stash/rm/mv/checkout-index and covering pathspecs on protected paths). Tests: `tests/plan-opus-5-5.test.mjs`. Commit 5efcbf3; CI run 47382755581: Ubuntu and Windows green, macOS red on the C9 message only (fixed in 1B).
- Phase 1B (commit 0b6e38b, CI 47384702808 green): Claude-first `AGENTS.md`/`CLAUDE.md`/`docs/MODEL-RULES.md`, Gemini routing in `.agents/rules/model-routing.md`, `docs/DECISIONS-INDEX.md`, CI on `npm run verify -- --full`. C13: `tests/model-surface.test.mjs`.

## 🔄 In progress
- Phase 2 done (C8 agents and sub-agent limit, C10 evals, C14 templates; review fixes fd91da0); details in CHANGELOG and DECISIONS.
- Repository is public as `m1tr0n/HARN3S` with the `main` ruleset (F13 closed). `main` accepts only commits with green `verify` on 3 OSes: push the branch, wait for CI, then fast-forward `main`. `origin` here still names the old URL (GitHub redirects; the harness refuses `git remote set-url`).
- Phase 2 follow-ups (latest DECISIONS entry): `guard-agent` in the start-up self-check, eval dry check on the prepared tree, approved files named in eval prompts, `evals:report` defaults. Next: evals with the harness on and off (billed, owner's call).
- Article review plan (2026-12-05, approved): step 1 done (hook import check, `.scratch/`, short sandbox note; review fixes in the latest DECISIONS entry). Step 2 done: `verify` runs a non-Node project's tests from `scripts/verify.config.json`, written by adopt. Step 3 done: eval variant `off=bare`, transcripts, refusal counts, 7 tasks incl. two adopted fixture projects (dry 7/7). `main` at abbf514 on the owner's word. Billed on/off run done (BACKLOG): on 6/7, off 7/7, on costs about twice as much; c9 on failed by a guard self-lock; fixed by the guard smoke check. Five reviews REJECTED it (history in CHANGELOG and DECISIONS). The fifth found UDP and signals open to probed code on Linux without user namespaces, also on `main` (8cc2321); fixed on this branch. The probe's cost is now an exception in CONSTRAINTS and CODING-STANDARDS; the probe runs on Linux only (macOS could not end a hung probe). Next: a sixth review in a fresh session (sub-agent limit), then CI, `main`, billed c9 rerun. Owner step: delete branch `claude/smoke-check-hosts-179650177012007` on GitHub (the harness refuses remote deletes).
- Owner steps: live check of Cursor/Codex hooks (F12); `git config core.hooksPath .githooks` in each other clone (set in this container).
- Owner decision: F37 remainder (`git apply`, `am`, `stash pop`, `read-tree -u`, moving the tree to another commit), see BACKLOG.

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
- Guard editing its own checks: definition first, then the call.
- A path named in a pending DECISIONS entry counts as approval: name only the paths you change.
- Run checks with `npm test` / `npm run verify`.
- `/goal` with a condition that needs the owner loops until Claude Code's cap of 9: give it only conditions the agent can meet alone.

## Next command for the owner
`npm run verify -- --full`
