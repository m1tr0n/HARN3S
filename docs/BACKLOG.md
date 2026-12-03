# Project Backlog

## Completed
- [x] Initialize Universal OO-Harness v5.4 perimeter guards, verification checks, and multi-shell routing.
- [x] Guard Claude Code `Monitor` and `PowerShell` shell tools (v5.4.1, DECISIONS 2026-12-03).

## Upcoming
- [ ] Tailor `docs/GLOSSARY.md`, `docs/CONSTRAINTS.md`, and `scripts/project-rules.mjs` to domain invariants.

## Deferred from the Habr #1102544 review (2026-12-03; protected files, need owner approval)
- [ ] `.claude/hooks/handoff.mjs`: on `SessionStart` with `source: compact`, append bounded `git status --short` inside `NOTE_LIMIT`.
- [ ] `scripts/harness-metrics.mjs`: aggregate Trajectory Convergence (`1 - revisitRatio`, mean/min) from `anomaly-*.json` state.
- [ ] `scripts/ab-benchmark.mjs`: red-team cases for `Monitor`/`PowerShell` tool names; optional `--runs <N>` worst-of-N for Suite 5 latency.
- [ ] `scripts/link-agent-skills.mjs`: compile `.agents/agents/*.md` into Claude Code `.claude/agents/*.md` (tool names `Read, Grep, Glob, Bash, Edit, Write`).
- [ ] `harness/global/core.mjs`: PowerShell-native sandbox wrapper, replacing the `SANDBOX_SHELL_UNSUPPORTED` refusal.
- [ ] Evaluate: `SubagentStop` floor gate (latency vs. value) and a guard for `.worktreeinclude` listing secret files.
- Not applicable: Recall@Budget bench for `rlm-slice.mjs --ask` (no `--ask`/BM25 in v5.4).
