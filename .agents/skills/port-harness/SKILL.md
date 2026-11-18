---
name: port-harness
disable-model-invocation: true
description: Port or verify the universal OO-Harness v4.1 across Claude Code, Antigravity 2.0, Codex CLI, and Cursor.
---

# Porting & Wiring the Universal Harness

The harness is defined by four verifiable properties — **proven by a refusal, not by a file existing**:

1. **One lean entry point:** `AGENTS.md` (<80 lines) routes every shell (`CLAUDE.md`, `GEMINI.md`, `.cursor/rules/harness.mdc`) to `docs/MODEL-RULES.md`, `docs/DECISIONS.md`, `docs/SESSION.md`, and `docs/GLOSSARY.md`.
2. **Guards run before the act (or at commit boundary):** Destructive commands, secret reads (`.env`, private keys), and edits to `docs/PROTECTED.txt` without a pending `docs/DECISIONS.md` entry are refused mechanically.
3. **Zero duplication:** Every shell points at the same hook scripts (`.claude/hooks/*.mjs`), the same canonical skills (`.agents/skills/*`), and the same reviewer persona (`agents/goldfish-critic.md`).
4. **Guards are self-protected:** Every file that controls a guard is listed in `docs/PROTECTED.txt` and verified by `npm run rules:check` and `.githooks/pre-commit`.

## 4-Shell Architecture Matrix

| Shell | Hook / Rule Entry Point | Skill Discovery | Fallback Enforcement |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `.claude/settings.json` (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`) | `.claude/skills/*` (symlinks to `.agents/skills/*`) | Live hooks + `.githooks/pre-commit` |
| **Google Antigravity 2.0** | `.agents/hooks.json` → `.claude/hooks/agy-adapter.mjs` | `.agents/skills/*` (real directories) | Live hooks + `.githooks/pre-commit` |
| **OpenAI Codex CLI** | `AGENTS.md` | `.agents/skills/*` + `agents/openai.yaml` | OS Sandbox + `.githooks/pre-commit` |
| **Cursor** | `.cursor/rules/harness.mdc` (`alwaysApply: true`) | `.agents/skills/*` | `.githooks/pre-commit` |

## Wiring Steps (New Machine or New Repository)

1. **Link Skills, Codex Metadata & Git Hooks:**
   ```bash
   npm run skills:link
   ```
   *(Links `.claude/skills/* -> .agents/skills/*`, generates `agents/openai.yaml` for every skill, and sets `git config core.hooksPath .githooks`.)*
2. **Install / Update the Global Floor Layer (`~/.agent-harness`):**
   ```bash
   npm run harness:global
   node scripts/install-global-harness.mjs --check
   ```
3. **Verify All Deterministic Guards:**
   ```bash
   npm run rules:check
   npm run floor:check
   npm run session:check
   npm run self-search
   ```
4. **Prove Refusals (Smoke Test):**
   - `echo '{"toolCall":{"name":"run_command","args":{"CommandLine":"git reset --hard"}}}' | node .claude/hooks/agy-adapter.mjs guard-bash` → must return `{"decision":"deny",...}`
   - `echo '{"toolCall":{"name":"read_file","args":{"Path":".env"}}}' | node .claude/hooks/agy-adapter.mjs guard-read` → must return `{"decision":"deny",...}`
5. **Check SIM `transferScope` on Model Change or Porting (`arXiv:2611.18856` Table 8):**
   Run `npm run self-search -- --strict` and `node scripts/ab-benchmark.mjs --synthesize-models` to audit `benchmarks/sim-memory.json` before trusting carried-over tweaks:
   - `universal`: transfers across repos and models without recalibration.
   - `repo-calibrated`: must be re-verified against the target repo's paths, hooks, and test/lint gates (`rules:check`, `floor:check`).
   - `model-specific`: requires empirical recalibration (`--ablate-skills --trials 3` and `--runner-preset <gemini|claude|codex>` with `--split evolve --optimizer-view` + `--record-sim`) whenever the underlying model or CLI runner changes.
