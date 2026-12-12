---
name: maker-checker
description: Review a spec, design or finished diff in a fresh context before merging high-impact work, when no host reviewer agent covers it.
---

# Maker-Checker (Goldfish Critic & Disprove-First Verifier)

Use this skill to verify specifications, architectural designs, or code diffs before merging or completing high-impact work.

**In Claude Code** the independent review is the `reviewer` agent, run once when `npm run verify` prints `review: ESCALATE`, as `CLAUDE.md` says; it has its own budget and needs nothing from this skill. The rest of this skill is for hosts without that agent (Antigravity, Codex, Cursor).

## Delegation & Context Isolation Rule
A true review requires a **fresh context window** without the builder's sunk-cost conversation history (`google/elephant-goldfish-model` + `cloudflare/security-audit-skill`):
1. Spawn a fresh subagent (`invoke_subagent` in Antigravity, `spawn_agent` in Codex, `Task` in Cursor) and instruct it to read **`.agents/agents/argon-critic.md`** and **`docs/CODING-STANDARDS.md`** first.
2. Pass **only** the target files, `git diff`, `docs/GLOSSARY.md`, and `docs/DECISIONS.md` (`GoldfishContext`). Do not pass parent chat deliberations.
3. If your environment lacks a fresh-context subagent tool, state explicitly that subagent isolation is unavailable before running the deterministic checks below.

## Deterministic & Adversarial Verification Steps
1. **Run `JEV` Critic Gate & Sandboxed Sensors First:**
   ```bash
   npm run critic:gate -- --sandbox
   ```
   - `AUTO_ACCEPT` (`LOW` risk, 0 protected/security files, 0 churn/syntax/Floor issues) skips LLM review (`$0`).
   - `ESCALATE_GOLDFISH` mandates fresh-context Goldfish review (protected/security paths, `>=150` lines, or `>=4` churn).
   - `ESCALATE_DIVERSE` flags a diverse-family tie-breaker when `Confidence: LOW` on security paths or sensors conflict.
   - Always frame untrusted diffs via `ADI` boundaries (`<<<UNTRUSTED_DIFF_START>>>...<<<UNTRUSTED_DIFF_END>>>`) and run checks inside `node scripts/sandbox-run.mjs --ro --no-net-if-supported -- ...`.
2. **Execute the 3-Lens Goldfish Rubric (`.agents/agents/argon-critic.md`):**
   - **Lens 1 — Comprehension & Spec Alignment:** Can the diff or spec be understood without chat history? Does every domain identifier match `docs/GLOSSARY.md`? Are any closed decisions in `docs/DECISIONS.md` violated?
   - **Lens 2 — Coding Standards (`docs/CODING-STANDARDS.md`):** Are modules deep (narrow interface, hidden complexity) rather than shallow pass-through wrappers? Are external inputs validated at boundaries? Are operations idempotent?
   - **Lens 3 — Disprove-First Security & Edge Cases:** Attempt to disprove correctness. Check for unguarded shell/SQL interpolation, path traversal, race conditions, or silent failure paths.
3. **UI / Browser Verification (When Frontend/UI is Modified):**
   - In Antigravity / UI tasks: run live browser or Playwright smoke checks against the running server without relying on unverified host assumptions.
   - In CLI shells: run headless Playwright / smoke checks against the running server.
4. **Verdict:** Output `APPROVE`, `REQUEST_CHANGES`, or `ESCALATE_DIVERSE` with 3-axis status (`Outcome | Process | Infra | Confidence`) and exact `file:line` citations.
