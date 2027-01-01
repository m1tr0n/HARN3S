# H-RN3S — Universal OO-Harness (v5.5)

Zero-dependency, cross-shell AI coding harness with fail-closed pre-tool guards, Windows/POSIX shell & NTFS hardening, Floor Guard anti-reward-hacking sensors, Pattern 8 RLM Slicer, Pattern 19 Dead-End Compaction, Pattern 27 Hook Latency Degradation checks, and 5-Tier Quota-Aware Model Routing.

**What protects you on which agent** (audit `docs/AUDIT-2026-12-03.md`):

| Agent | Instructions | Pre-tool guards (block on failure) | Pre-commit + CI |
| :--- | :--- | :--- | :--- |
| Claude Code ≥ 2.1.314 | `CLAUDE.md` → `AGENTS.md` | yes: shell (with Linux/macOS sandbox), write, read | yes |
| Antigravity 2.0 | `GEMINI.md`, `AGENTS.md` | yes, via `agy-adapter.mjs` (sandbox = refusal with a rerun recipe); not tested on a live host | yes |
| ZCode | `AGENTS.md` | `zcode.json`, Claude Code schema; not tested on a live host | yes |
| Cursor | `.cursor/rules/harness.mdc`, `AGENTS.md` | `.cursor/hooks.json` → `host-adapter.mjs` (shell, read, `preToolUse` writes; `failClosed`; sandbox = refusal with a rerun recipe); not tested on a live host | yes |
| OpenAI Codex CLI | `AGENTS.md` | `.codex/hooks.json` → `host-adapter.mjs` (`PreToolUse`: shell, `apply_patch`, reads); trust the hooks once with `/hooks`; checked on live 0.179 (Linux, 2026-12-22): from 0.145 on Linux and macOS a command that needs the sandbox runs in it, otherwise it is refused with a rerun recipe | yes |
| Aider, OpenCode, Cline, OpenHands | `AGENTS.md` if the agent reads it | none | yes (Aider: only with `--git-commit-verify`) |

Hooks run with the agent's own user rights. Against a hostile or uncensored model they are an early-warning layer, not a boundary: run such agents in a container or VM without secrets, with read-only harness files, an egress allowlist ([docs/EGRESS.md](docs/EGRESS.md)) and server-side branch protection.

## 🤖 For AI Agents: 1-Command Project Adoption & Tailoring

If a user asks you to protect, onboard, or integrate `H-RN3S` into any existing or new repository, follow **[ADOPT.md](ADOPT.md)** end to end:

1. **Bootstrap & Adopt (1 command):**
   ```bash
   git clone https://github.com/m1tr0n/HARN3S.git ~/.agent-harness/repo   # skip if already cloned
   node ~/.agent-harness/repo/scripts/adopt.mjs --target . --bootstrap-global
   ```
2. **Tailor 5 domain files to the user's project plan** (`AGENTS.md`, `docs/GLOSSARY.md`, `docs/CONSTRAINTS.md`, `scripts/project-rules.mjs`, `.agents/agents/{argon-critic,flash-worker}.md`), append an entry to `docs/DECISIONS.md`, and update `docs/SESSION.md`.
3. **Verify readiness:**
   ```bash
   node scripts/rules-check.mjs
   node scripts/ab-benchmark.mjs --redteam
   node scripts/floor-guard.mjs
   ```

## Core Architecture

- **Unified Guard Core (`harness/global/`):** Quote-aware recursive shell parser (`shell-parser.mjs`), where a path leads and what is secret there (`paths.mjs`), atomic persistence + `REFUSAL_RULES` perimeter (`core.mjs`), hash-chained out-of-workspace audit & loop detector (`audit.mjs`), JEV critic gate (`critic-gate.mjs`), and global Antigravity/Claude wrappers (`agy-global.mjs`, `claude-global.mjs`).
- **Project Hooks (`.claude/hooks/`):** Zero-spawn in-process CQS evaluators (`guard-bash.mjs`, `guard-docs.mjs`, `guard-read.mjs`, `after-docs.mjs`, `after-bash.mjs`, `session-start.mjs`, `stop-checks.mjs`, `handoff.mjs`, `agy-adapter.mjs`).
- **Zero-Dependency Verification (`scripts/`):** `rules-check.mjs`, `floor-guard.mjs`, `ab-benchmark.mjs` (`ASR=0%`, `FPR=0%`, `EffSMS=100%`, `p95<=25ms`), `harness-metrics.mjs`, `session-compact.mjs`, `rlm-slice.mjs`, `sandbox-run.mjs`, `adopt.mjs`.
- **Sterile Templates (`harness/templates/`):** Ready-to-tailor starter docs, subagent definitions, `project-rules.mjs`, CI workflow, and `package.starter.json`.

## Verification Commands

```bash
npm run rules:check
npm run floor:check
npm run session:check
npm run harness:redteam
npm test
```
