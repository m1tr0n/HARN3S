---
name: maker-checker
description: Zero-context Goldfish Critic & Disprove-First verification rubric for specs and code diffs.
---

# Maker-Checker (Goldfish Critic & Disprove-First Verifier)

Use this skill to verify specifications, architectural designs, or code diffs before merging or completing high-impact work.

## Delegation & Context Isolation Rule (MANDATORY)
A true review requires a **fresh context window** without the builder's sunk-cost conversation history (`google/elephant-goldfish-model` + `cloudflare/security-audit-skill`):
1. Spawn a fresh subagent (`invoke_subagent` in Antigravity, `Agent` tool in Claude Code, `spawn_agent` in Codex, `Task` in Cursor) and instruct it to read **`agents/goldfish-critic.md`** and **`docs/CODING-STANDARDS.md`** first.
2. Pass **only** the target files, `git diff`, `docs/GLOSSARY.md`, and `docs/DECISIONS.md` (`GoldfishContext`). Do not pass parent chat deliberations.
3. If your environment lacks a fresh-context subagent tool, state explicitly that subagent isolation is unavailable before running the deterministic checks below.

## Deterministic & Adversarial Verification Steps
1. **Run Computational Sensors First:**
   ```bash
   npm run rules:check
   npm run floor:check
   npm run session:check
   ```
   *(Plus project test/typecheck/lint commands if configured in `package.json`.)*
2. **Execute the 3-Lens Goldfish Rubric (`agents/goldfish-critic.md`):**
   - **Lens 1 — Comprehension & Spec Alignment:** Can the diff or spec be understood without chat history? Does every domain identifier match `docs/GLOSSARY.md`? Are any closed decisions in `docs/DECISIONS.md` violated?
   - **Lens 2 — Coding Standards (`docs/CODING-STANDARDS.md`):** Are modules deep (narrow interface, hidden complexity) rather than shallow pass-through wrappers? Are external inputs validated at boundaries? Are operations idempotent?
   - **Lens 3 — Disprove-First Security & Edge Cases:** Attempt to disprove correctness. Check for unguarded shell/SQL interpolation, path traversal, race conditions, or silent failure paths.
3. **UI / Browser Verification (When Frontend/UI is Modified):**
   - In Antigravity / UI tasks: run live browser or Playwright smoke checks against the running server without relying on unverified host assumptions.
   - In CLI shells: run headless Playwright / smoke checks against the running server.
4. **Verdict:** Output `APPROVE` or `REQUEST_CHANGES` with exact `file:line` citations and remediation steps.
