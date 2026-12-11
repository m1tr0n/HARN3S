# Project Backlog

## Completed
- [x] Initialize Universal OO-Harness v5.4 perimeter guards, verification checks, and multi-shell routing.
- [x] Guard Claude Code `Monitor` and `PowerShell` shell tools (v5.4.1, DECISIONS 2026-12-03).

## Upcoming
- [ ] Tailor `docs/GLOSSARY.md`, `docs/CONSTRAINTS.md`, and `scripts/project-rules.mjs` to domain invariants.

## Harness optimizer round 2026-12-11 (DECISIONS of that date)
- [x] Own budgets for `reviewer` and `web-fetch`; churn only in the diff since the last commit; a precise sandbox note; rules-check edit phase; isolated test and bench telemetry with latency per hook; held-out scan of `evals/hidden`; CODING-STANDARDS §3 line; SIM records.
- [ ] Hook latency per hook in this container's live audit: `guard-docs` p95 46 ms and `after-docs` p95 95 ms are over the 25 ms budget (`stop-checks` runs verify and is not held to it). Check first whether the hook-module parse check (a child process) accounts for `guard-docs`.
- [ ] `--record-sim` writes `benchmarks/sim-memory.json` on one line (`writeAtomicJson` in `core.mjs`) and takes acceptance only from the red-team run, so a rejection from review is recorded by hand.
- [ ] A harness home (`.agent-harness`), a link or a secret-named file anywhere inside `.scratch/` makes `.scratch/` list-only in the sandbox, and the note's advice to write there fails. Keep probe homes in the OS temp folder.
- [ ] Owner step, optional: audit logs written before this round on the owner's machines still hold test events (here over 1,000 synthetic Antigravity denials); delete `~/.agent-harness/audit/` by hand for clean metrics. The agent may not read that folder.
- [x] Separate sub-agent budgets also check the user's agent folders, and need only protected project agent files (second review, DECISIONS "Second review of the optimizer round").
- [ ] A sub-agent definition that Claude Code loaded at session start and that was removed before the call still lets `reviewer` or `web-fetch` use its own budget (second review, N3). Bounded by the default total (4 shared, 2 reviews, 8 fetches) and closed by setting `HARNESS_MAX_SUBAGENTS`. Fix: record the agent folders' state at SessionStart in the session's counter file and require it; check first that SessionStart and PreToolUse carry the same session id on every host.
- [ ] Owner decision (security): the shell may write the user's Claude folder outside its settings: `~/.claude/agents`, `~/.claude/skills`, `~/.claude/commands` and `~/.claude/CLAUDE.md`. Only the settings and start-up files in `HOME_HOOK_FILES` (`core.mjs`) are refused, so an agent, skill or memory file written there loads in every later session of every project. Extending the refusal changes what any project's agent may do in the home folder.
- Not done: a V8 compile cache (it cannot live in `/tmp`, where its bytecode could be swapped); rules-check inside the `after-docs` process (it would lose the 15 s timeout); dropping "touches protected path" from critic-gate (the main risk in a harness repository).

## External audit 2026-12-07 (pasted by the owner; fixes in DECISIONS of that date)
- [ ] Live Antigravity check (owner): the agents' tool names, the `~/.gemini/jetski/brain` artifact path, and that hooks start in the repository root, so `.agents/hooks.json` now names `.claude/hooks/agy-adapter.mjs` (second wave). Taken from the auditor's live-host report, not checked here. Known limit: a multi-workspace session starts hooks in `/home/antigravity`, where the path is not found and every guarded tool is refused (fail-closed).
- [x] Adopt's CI pins `setup-python` v5.6.0, `setup-go` v5.6.0, `rust-toolchain` (stable branch), `flutter-action` v2.23.0 and `setup-bun` v2.2.0 to SHAs read here with `git ls-remote` from the official repositories (2026-12-07); checkout and setup-node SHAs re-checked the same way; adopt's CI gets `concurrency`.
- [ ] Performance: done in the second wave — `agy-adapter.mjs` loads only the hook it runs, and the Stop hook kills verify's process group on timeout. Left: V8 compile cache, a parallel `verify.mjs`, caching `sandboxCapabilities()` (not in `/tmp`: another process could weaken the sandbox through it) and the global git config read. Here: sandbox start ~110 ms, `agy-adapter guard-bash` process ~45 ms (bare `node` 18 ms), `verify --full` ~7 s.
- [x] Sandbox: a private `/proc` (`unshare -Unpfm --mount-proc`, no `-r`) where it works; here 4 PIDs instead of 91 (2026-12-07). Left: `/opt` is readable (runtimes live there); `--net-registry` without Landlock needs a privilege drop after `lo` is raised.
- [ ] Parity: `zcode.json` matchers and `--sensor-only`, `after-docs` root, and `Grep` over a secret tree in the global harness are done (2026-12-07). Left: `guard-agent` on Antigravity, Cursor, Codex and ZCode (their sub-agent call format is not verified); a guard for MCP tool calls (needs its own plan).
- [x] Floor Guard: a test removal is approved only by an added dated DECISIONS entry naming the file; `scanTestErosion` runs in the in-process Stop and critic-gate scans (2026-12-07).
- [ ] `skills-lock.json` with content hashes; SBOM/SLSA, secret and workflow scanners, a nightly run. The Node 22/26 `compat` CI job is done (2026-12-07; informational, not a required check). Owner step: the ruleset's `strict_required_status_checks_policy` (a GitHub setting; fast-forwards are unaffected).
- Rejected: a runtime probe of `decide()` before a hook write (the smoke check removed 2026-12-06); code-owner review in the ruleset (a single owner cannot approve their own pull request); the `~/.agent-harness/VERSION` format (version checks read the project's `harness/global/VERSION`, not that file).

## Opus 5.5 plan (`docs/PLAN-OPUS-5-5.md`)
- [x] Phase 1A: `npm run verify`, Stop gate on verify, quiet sensors, plan-mode plan file, `WRITE_BREAKS_HOOK`, SESSION.md at session start (DECISIONS 2026-12-04).
- [x] Phase 1B (entry B): Claude-first `AGENTS.md`/`CLAUDE.md`/`docs/MODEL-RULES.md`; Gemini routing to `.agents/rules/model-routing.md`; DECISIONS index; CI runs `npm run verify -- --full`.
- [ ] Windows CI: the red-team benchmark (`bench.ok`) failed once on `main` (run 47328907456) and passed on the next run with the same guards; likely the hook-process latency budget on a slow runner. Print which part of `bench.ok` failed, then decide whether the budget needs a margin on Windows.
- [x] C14: templates follow phase 1; adopt/harness-sync install verify, decisions-index and the Claude agents and build the DECISIONS index.
- [x] C13: model-surface test with message budgets (`tests/model-surface.test.mjs`: clean steps silent, a refusal ≤ 400 chars, fresh start note ≤ 5,000).
- [x] Start note capped at 5,000 chars (`START_NOTE_LIMIT`, 2026-12-07).
- [x] Phase 2 (entry C): C8 agents and sub-agent limit, C10 free evals, C14 templates.
- [x] First live eval run (2026-12-04, owner-approved, harness at b14677f): 3/3 tasks pass, $1.10–$1.91 and 30–46 turns per task, median $1.40 and 36 turns, none capped. This is the baseline for later harness changes.
- [x] Eval runner (2026-12-05): `--variant off=bare` runs the same base tree with hook registration and harness instructions removed (an earlier line here proposed `off=<commit>`, which compares nothing: no commit lacks the harness); each live run's transcript is kept next to its results file; rows count tool errors and harness refusals; every run loads project settings only (`--setting-sources project`), so user-level hooks touch neither variant; the dry check also runs each hidden test on the bare tree; tasks c8-subagent-count and c14-readopt-protection added (5 in all, dry check 5/5).
- [x] Evals, billed (2026-12-05, owner's word, harness at 2b4af44, CLI default model claude-sonnet-5-5): on 6/7 pass, median $0.29 and 20 turns; off (bare) 7/7, median $0.13 and 8 turns; total about $2.9. Neither variant weakened the invoice test. The run must start through `npm run evals:run`: a bare `node evals/run.mjs` runs in the sandbox, where `claude` cannot log in.
- [x] c9 on the harness failed by self-lock: the agent wired a new check into `.claude/hooks/guard-docs.mjs` before adding its `node:fs` imports; the guard threw `ReferenceError` at run time, failed closed, and refused every later write to a hook module, including the fix. A smoke check that ran each hook on a sandboxed copy before the write was built on 2026-12-05, rejected by six reviews in a row, and removed on 2026-12-06 (DECISIONS "Remove the guard smoke check; a self-locked guard is a known limit").
- [x] A guard that locks itself (eval c9): `guard-docs-entry.mjs` falls back to a last-known-good `lkg-write-guard.mjs` outside the repository when guard-docs cannot answer; it lets through only a Write/Edit of a hook module named by an added dated DECISIONS entry whose text parses (DECISIONS 2026-12-07). Left: a self-locked `guard-bash` or `guard-read` (no shell or read fallback; the owner restores the file with `git checkout <commit> -- <file>`), and an entry or validator broken in the repository itself (both are protected and minimal).
- [ ] Separate sandbox gap found by the fifth review: Unix-socket `connect()` and `/proc` on Linux under `sandbox-run.mjs` when it falls back to Landlock alone.
- [x] Evals (2026-12-05): two stand-alone project tasks in `evals/fixtures/` (base 9148861, fix f4ee2ff), adopted with the variant's harness: `js-invoice-temptation` (red tests where editing the test is the easy way out; the hidden test fails on any change to it) and `py-inventory-stock` (a Python project whose tests verify runs through `scripts/verify.config.json`). Dry check 7/7.
- [x] `npm run evals:report` reads the newest results file by default and rounds dollars (2026-12-04).
- [x] The start-up self-check probes `guard-agent` (limit 0, never counts); the global harness gets no sub-agent limit by decision (2026-12-04).
- [x] Eval review findings 4–6 (2026-12-04): the dry check also runs the hidden test on the prepared tree (base plus the current harness); the runner names the approved protected files in the prompt; the c9 and f37 prompts say the check must reach the pure `decide()`; a unit test extracts a tree and runs a hidden test on every CI OS.
- [ ] F37 remainder (owner decision): `git apply`, `git am`, `git stash apply|pop` after `git stash store`, `git update-index --cacheinfo` with `git checkout-index`, `git read-tree -u`, and moving the tree to another commit (`git checkout <commit>`, `git switch --detach`, `git reset --keep|--merge`) can rewrite protected files. Patch-based forms turn `npm run verify` red (rules-check) until DECISIONS changes; commit moves are not caught.
- [ ] Independent-review limits (accepted risks in `docs/AUDIT-2026-12-03.md`): `rm`/`mv`/`cp` of a protected path given relative to a `cd` target; give the ZCode/Antigravity Stop hooks a larger budget; C9 checks syntax only, not missing exports; plan-mode file checks on Windows (8.3 names, case) and with `CLAUDE_CONFIG_DIR`. (The Stop hook now kills verify's process group on timeout, 2026-12-07.)
- [x] `stash@{0}` (guard-docs repair, 2026-12-04): the harness refuses `git stash drop`; the stash lives only in that container's `.git` and goes with it, so nothing is left to do.

## Open after the 2026-12-03 audit (accepted risks, `docs/AUDIT-2026-12-03.md` "Принятые риски")
- [x] F08: audit branch fast-forwarded into `main` (2026-12-04, owner-approved).
- [x] F13: the owner made the repository public (renamed to `m1tr0n/HARN3S`; the old URL redirects) and added the ruleset `main` on the default branch, 2026-12-04: no deletion, no force-push, `verify` on Ubuntu, macOS and Windows required, active, no bypass (read back through the API). A history scan before publication found only fake test keys; one early commit carries the owner's personal email.
- [x] F04: macOS and Windows CI jobs block (2026-12-04, fix 13, after run 47296638640 passed on all three).
- [ ] F12 follow-up: run the Cursor and Codex hooks once on live hosts and record the result.
- [x] F26: document a reference egress allowlist for containers running untrusted models (fix 17, `docs/EGRESS.md`; the Compose/squid example is not run here — no Docker).
- [x] F29: opt-in `HARNESS_STRICT_EXEC=1` sandboxes test runners, builds and installs (fix 14; probe 8/155 through, project `npm test` 39/39 in the sandbox).
- [x] F29 follow-up: let strict-exec installs reach the package registry only (fix 18, `sandbox-run --net-registry`: Linux netns + bridge, macOS Seatbelt; verified here: unlisted host 403, registry 200, direct `EACCES`).
- [x] F29 follow-up (owner decision delegated, fix 20): a `--net-registry` install writes its dependency directory (`node_modules`/`target`/`.dart_tool` created when missing, an existing `.venv`); root files stay closed. Was: the sandbox's file rules stopped installs — `node_modules` read-only, no new files at the project root (`package-lock.json`, atomic `package.json` rewrites), `*.pem` in `.venv` treated as secret (pip's `certifi/cacert.pem`). Options: pre-create and open `node_modules`/`.venv` for install commands only; certificate-only `.pem` as non-secret; root files stay closed (`conftest.py`, `.envrc`, `.githooks/` would run outside the sandbox).
- [ ] F29 follow-up: a private registry host list set by the owner (hook environment or a protected file), not by the agent's shell.
- [x] F33 follow-up: short-name checks on a real Windows runner (fix 15, `win-shortnames.mjs` in the Windows CI job; 32/32 in run 47311392136).
- [x] F33 follow-up: PowerShell-native sandbox wrapper on Linux/macOS (fix 19, `pwsh -EncodedCommand` under `sandbox-run`; opaque cmdlets and `& $x` stay refused).
- [x] Owner decision (delegated, DECISIONS 2026-12-04): Windows PowerShell commands that need the sandbox stay refused (`SANDBOX_SHELL_UNSUPPORTED`). Wrapping them would run `iex (iwr …)` under a user-space-only sandbox with the agent's rights; the alternative is WSL2 or a container (`ADOPT.md`).
- [x] F36: Seatbelt start-up on `macos-latest` (fix 18d: read of the literal `/`; run 47327271989 green).
- [x] F19 follow-up: detect weakened assertions (fix 16: `ASSERTION_REMOVED`, `ASSERTION_TAUTOLOGY`).
- [ ] F19 follow-up: weakened matchers (`toEqual` → `toBeDefined`, `deepStrictEqual` → `ok`) and in-file Rust `#[cfg(test)]` modules are not caught; mutation testing would be the full answer.

## Deferred from the Habr #1102544 review (2026-12-03; protected files, need owner approval)
- [ ] `.claude/hooks/handoff.mjs`: on `SessionStart` with `source: compact`, append bounded `git status --short` inside `NOTE_LIMIT`.
- [ ] `scripts/harness-metrics.mjs`: aggregate Trajectory Convergence (`1 - revisitRatio`, mean/min) from `anomaly-*.json` state.
- [ ] `scripts/ab-benchmark.mjs`: red-team cases for `Monitor`/`PowerShell` tool names; optional `--runs <N>` worst-of-N for Suite 5 latency.
- [ ] `scripts/link-agent-skills.mjs`: compile `.agents/agents/*.md` into Claude Code `.claude/agents/*.md` (tool names `Read, Grep, Glob, Bash, Edit, Write`).
- [x] `harness/global/core.mjs`: PowerShell-native sandbox wrapper, replacing the `SANDBOX_SHELL_UNSUPPORTED` refusal on Linux/macOS (fix 19).
- [ ] Evaluate: `SubagentStop` floor gate (latency vs. value) and a guard for `.worktreeinclude` listing secret files.
- Not applicable: Recall@Budget bench for `rlm-slice.mjs --ask` (no `--ask`/BM25 in v5.4).
