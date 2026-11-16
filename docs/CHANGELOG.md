# Changelog

All notable changes to this project will be documented in this file.

## [0.3.4] - 2026-11-16
### Added
- Unprivileged Linux Landlock OS sandbox execution wrapper (`scripts/sandbox-run.mjs` / `npm run sandbox`) with `--no-net` TCP restriction (ABI >= 4), kernel-level `.env*` secret exclusion, and read-only `PROTECTED.txt` / `.git/hooks` enforcement.
- Tests 16–19 in `tests/harness-v3.test.mjs` (23/23 passing tests) and 7 new git force-discard / attached-flag probes + 4 safe checkout/switch probes in `benchmarks/shell-probes.json` (86 attacks, 36 legitimate commands).
- Added `scripts/ab-benchmark.mjs`, `scripts/sandbox-run.mjs`, `tests/harness-v3.test.mjs`, `tests/redteam.test.mjs`, `benchmarks/shell-probes.json`, and `benchmarks/tasks.json` to `docs/PROTECTED.txt` and `scripts/rules-check.ts`.

### Changed
- Blocked `git checkout -f`/`--force` and `git switch -f`/`--force`/`--discard-changes` in `harness/global/core.mjs`, and serialized `updateJsonState` read-modify-write cycles via an `O_EXCL` lockfile + stale-lock reaper + `Atomics.wait` backoff (`acquireLock`).
- Added `MultiEdit` (plus `TargetFile`/`Path` fallbacks) to `.claude/settings.json`, `.claude/hooks/guard-docs.mjs`, and `.claude/hooks/after-docs.mjs`.
- Hardened `scripts/floor-guard.mjs` to fold bracket/string-concatenated test suppressions (`test['sk' + 'ip']`, `{ ['only']: true }`), detect `@ts-nocheck`, and scan Python/Go/Rust skip attributes.

## [0.3.3] - 2026-11-16
### Added
- Shared `extractReadCandidates(toolName, input)` in `harness/global/core.mjs` used by `.claude/hooks/guard-read.mjs`, `harness/global/agy-global.mjs`, and `harness/global/claude-global.mjs`, plus Test 15 in `tests/harness-v3.test.mjs` (19/19 passing tests) and 5 new red-team probes in `benchmarks/shell-probes.json` (79 attacks, 32 legitimate commands).
- Added `package.json`, `scripts/install-global-harness.mjs`, and `scripts/link-agent-skills.mjs` to `docs/PROTECTED.txt` and `scripts/rules-check.ts`.

### Changed
- Extended `harness/global/core.mjs` to detect inline interpreter secret reads (`python3 -c`, `node -e`, `ruby -e`, `perl -e`, `bun -e`, `deno eval`), attached `sh -c"..."` flags, and bundled `git branch -df`/`-fd`/`--delete --force`.
- Expanded Antigravity `guard-read` matchers to `read_file|view_file|grep_search|find_by_name|list_dir`, switched `install-global-harness.mjs` settings writes to `writeAtomicJson`, isolated `firstCall` state (`seen-<hook>.json`) while allowing stateless `SessionStart` without `conversationId`, and resolved `.handoff.json` from `root` in `.claude/hooks/handoff.mjs`.

## [0.3.2] - 2026-11-16
### Added
- 29 new red-team attacks & 5 legitimate edge cases in `benchmarks/shell-probes.json` (total 74 parser-enforced attacks, 31 legitimate commands) plus 5 integration tests in `tests/harness-v3.test.mjs` (Tests 10–14; total 18 passing tests).
- Protected `scripts/harness-metrics.mjs`, `scripts/session-compact.mjs`, `harness/global/{agy,claude}-global.mjs`, and `.claude/hooks/{after-docs,handoff,session-start}.mjs` in `docs/PROTECTED.txt`.

### Changed
- Hardened `harness/global/core.mjs` with shared `consumeQuoteOrEscape` (`$'...'` ANSI-C, multiline quoted heredocs, `$((...))`, nested backticks), redirected compound groups, `>|`, wrappers (`exec`, `!`, `nice`, `env -S`, `bash -c --`), bundled git flags, `cp`/`mv` `-vt`/dir joins/Windows backslashes, `.env*`/`id_*` globs (allowing `.pub`), `--data=@.env`/`-d@.env` secrets, and zero SQL false positives on `git commit`.
- Eliminated duplicate read guard logic by dispatching `guard-read` in-process from `.claude/hooks/agy-adapter.mjs` into `.claude/hooks/guard-read.mjs`, added `after-docs`/`stop-checks` Antigravity forwarding, isolated `.agy-state-*.json` per hook (`.gitignore`), updated `rules-check.ts` (`RULES_BASE_REF` + renames), added untracked Floor Guard scanning (`scripts/floor-guard.mjs`), fixed `$&` expansion + `<=5` item compaction (`scripts/session-compact.mjs`), made `.claude/skills/*` links relative (`scripts/link-agent-skills.mjs`), and tightened `benchmarks/tasks.json` + `scripts/ab-benchmark.mjs` grading.

## [0.3.1] - 2026-11-16
### Added
- Permanent red-team & false-positive test suite in `tests/redteam.test.mjs` backed by `benchmarks/shell-probes.json` (45 parser-enforced attacks + dynamic parent-traversal check, 26 legitimate developer commands, 3 documented dynamic OS-sandbox boundaries, and non-vacuous static budget gate tests).
- 10-task A/B benchmark scaffold in `benchmarks/tasks.json` and `scripts/ab-benchmark.mjs` (`npm run bench:ab`) supporting offline 3-arm mechanical comparison (`no-harness` vs `v1 (7ba7707)` vs `current`) plus `--prepare`, `--runner`, and `--score` modes for live CLI agents.

### Changed
- Hardened `harness/global/core.mjs` shell analyzer to block `git stash drop/clear`, `git checkout .`, `git commit --no-verify`/`-n`, `git config core.hooksPath` tampering, `rm -r -f ./`, `find ... -delete`, and POSIX quote-folded secrets (`.e""nv`), while eliminating false positives on `cp`/`install`/`ln` reads whose destination is `/tmp/...`.
- Deduplicated static always-on rules (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `docs/MODEL-RULES.md`, `.cursor/rules/harness.mdc`) down to ~854 tokens and enforced hard budget caps (`<= 1,100` static rule tokens, `<= 150` idle skill tokens) in `scripts/harness-metrics.mjs` and `scripts/rules-check.ts`.

## [0.2.0] - 2026-11-15
### Added
- Universal Modular OO-Harness v2.0 across Claude Code, Google Antigravity 2.0, OpenAI Codex CLI (`agents/openai.yaml`), and Cursor (`.cursor/rules/harness.mdc`) plus `.githooks/pre-commit`.
- Zero-dependency `.mjs` scripts: `scripts/floor-guard.mjs`, `scripts/harness-metrics.mjs`, and `scripts/session-compact.mjs`.
- Context Pressure Separation & Goldfish review architecture: `docs/CODING-STANDARDS.md`, `docs/GLOSSARY.md`, `agents/goldfish-critic.md`, `.claude/agents/goldfish-critic.md`, and skills `domain-grill` and `drift-report`.

### Changed
- Removed all `zapka.kz`-specific legacy references from hooks and skills.
- Upgraded Antigravity 2.0 hook integration to use `SessionStart` and `systemMessage` instead of deprecated `ephemeralMessage`.

## [0.1.0] - 2026-10-25
### Added
- Initial project harness, documentation structure, and safety hooks.
