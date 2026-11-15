---
name: drift-report
disable-model-invocation: true
description: Brownfield codebase cartography and doc-vs-code drift detector (EGM Bootstrap + OpenAI Doc-Gardening).
---

# Drift Report & Brownfield Cartography

Combines Google EGM's `/egm-bootstrap` and `/egm-drift-report` with OpenAI's **Doc-Gardening** pattern.

## Modes of Operation

### Mode A: Brownfield Bootstrap (When Entering an Existing Codebase)
When the harness is added to an existing repository that lacks accurate documentation:
1. Scan `package.json` / build manifests, entry points, directory structure, test runners, and CI workflows (delegate heavy exploration to a `research` subagent as a Context Firewall).
2. Populate **`docs/GLOSSARY.md`** with the core domain entities actually present in the code.
3. Record the real test, lint, typecheck, and build commands in `package.json` / `AGENTS.md`.
4. Verify no phantom scripts or dead references exist.

### Mode B: Doc-vs-Code Drift Audit (Periodic Maintenance)
When checking whether documentation and rules have drifted from reality:
1. **Protected List & Script Audit:** Run `npm run rules:check` and `npm run self-search`.
2. **Cross-Check Claims Against Code:**
   - Every file path, script name, or npm command mentioned in `AGENTS.md`, `docs/MODEL-RULES.md`, `docs/CODING-STANDARDS.md`, and `.agents/skills/*/SKILL.md` must exist on disk.
   - Every active decision in `docs/DECISIONS.md` must match current code boundaries.
   - Every term in `docs/GLOSSARY.md` must match actual identifiers in `src/` or `scripts/`.
3. **Output:** Report a concise table of `[DRIFT | STALE | PHANTOM_REF]` findings with exact file paths and proposed fixes.
