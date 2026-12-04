# Project Backlog

## Completed
- [x] Initialize Universal OO-Harness v5.4 perimeter guards, verification checks, and multi-shell routing.
- [x] Guard Claude Code `Monitor` and `PowerShell` shell tools (v5.4.1, DECISIONS 2026-12-03).

## Upcoming
- [ ] Tailor `docs/GLOSSARY.md`, `docs/CONSTRAINTS.md`, and `scripts/project-rules.mjs` to domain invariants.

## Open after the 2026-12-03 audit (accepted risks, `docs/AUDIT-2026-12-03.md` "Принятые риски")
- [x] F08: audit branch fast-forwarded into `main` (2026-12-04, owner-approved).
- [ ] F13: ruleset with `verify (ubuntu-latest)` required and no force-push/deletion of `main` — needs GitHub Pro or a public repository (API answered 403, 2026-12-04).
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
