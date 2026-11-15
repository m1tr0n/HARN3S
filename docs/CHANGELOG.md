# Changelog

All notable changes to this project will be documented in this file.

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
