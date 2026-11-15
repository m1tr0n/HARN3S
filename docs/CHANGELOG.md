# Changelog

All notable changes to this project will be documented in this file.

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
