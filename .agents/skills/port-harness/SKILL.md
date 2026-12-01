---
name: port-harness
disable-model-invocation: true
description: Port or verify the universal OO-Harness v5.2+ (synced from https://github.com/m1tr0n/H-RN3S.git) across Claude Code, Antigravity 2.0, ZCode, Codex CLI, and Cursor.
---

# Porting & Wiring the Universal OO-Harness

Canonical upstream source: `https://github.com/m1tr0n/H-RN3S.git`.

A port is finished only when four verifiable properties hold in the target shell — **proven by a refusal, not by a file existing**:

1. **One lean entry point:** `AGENTS.md` routes every shell (`CLAUDE.md`, `GEMINI.md`, `.cursor/rules/harness.mdc`) to `docs/MODEL-RULES.md`, `docs/DECISIONS.md`, `docs/SESSION.md`, `docs/GLOSSARY.md`, and `docs/CONSTRAINTS.md`.
2. **Guards run before the act (or at commit boundary):** Destructive commands, secret reads (`.env`, private keys), and edits to `docs/PROTECTED.txt` without a pending `docs/DECISIONS.md` entry are refused mechanically.
3. **Zero duplication:** Every shell points at the same hook scripts (`.claude/hooks/*.mjs`), the same `harness/global/*.mjs` systems core, and the same canonical skills (`.agents/skills/*`).
4. **Guards are self-protected:** Every file that controls a guard is listed in `docs/PROTECTED.txt` and verified by `npm run rules:check`, `npm run floor:check`, and `.githooks/pre-commit`.

## 4-Shell Architecture Matrix

| Shell | Hook / Rule Entry Point | Skill Discovery | Fallback Enforcement |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `.claude/settings.json` (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`) | `.claude/skills/*` (junctions/symlinks to `.agents/skills/*`) | Live hooks + `.githooks/pre-commit` |
| **Google Antigravity 2.0** | `.agents/hooks.json` → `.claude/hooks/agy-adapter.mjs` | `.agents/skills/*` (real directories) | Live hooks + `.githooks/pre-commit` |
| **OpenAI Codex CLI** | `AGENTS.md` | `.agents/skills/*` + `agents/openai.yaml` | OS Sandbox + `.githooks/pre-commit` |
| **Cursor** | `.cursor/rules/harness.mdc` (`alwaysApply: true`) | `.agents/skills/*` | `.githooks/pre-commit` |

## Wiring Steps (New Machine or Target Repository)

1. **Bootstrap `~/.agent-harness` from upstream (`https://github.com/m1tr0n/H-RN3S.git`):**
   ```bash
   node scripts/bootstrap.mjs
   ```
2. **Apply the universal executable layer to a project without overwriting domain docs:**
   ```bash
   node ~/.agent-harness/harness-sync.mjs --apply-project .
   # or inside this repo:
   npm run harness:port
   ```
   *(Это также автоматически подключает Quota-Aware маршрутизацию моделей `Argon → Flash-Lite / Neon / Hydrogen`: `.agents/rules/model-routing.md`, `.agents/agents/*.md` и `scripts/setup-model-routing.mjs`.)*
3. **Link Skills, Codex `agents/openai.yaml` Metadata & Git Hooks:**
   ```bash
   npm run skills:link
   ```
4. **Verify All Deterministic Guards:**
   ```bash
   npm run rules:check
   npm run floor:check
   npm run session:check
   npm test
   ```
5. **Prove Refusals (Smoke Test):**
   - `echo '{"toolCall":{"name":"run_command","args":{"CommandLine":"git reset --hard"}}}' | node .claude/hooks/agy-adapter.mjs guard-bash` → must return `{"decision":"deny",...}`
   - `echo '{"toolCall":{"name":"read_file","args":{"Path":".env"}}}' | node .claude/hooks/agy-adapter.mjs guard-read` → must return `{"decision":"deny",...}`
