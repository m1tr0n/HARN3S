# Project Agent Entry Point (`AGENTS.md`)

## Read-First
1. Read this file (`AGENTS.md`), then `docs/MODEL-RULES.md`, `docs/GLOSSARY.md`, `docs/CONSTRAINTS.md`, `docs/CODING-STANDARDS.md`, latest entries in `docs/DECISIONS.md`, and `docs/SESSION.md`.
2. **Project Stack:** Node.js 24+ Universal Agent Harness (zero runtime dependencies, cross-shell)
3. **Verification Commands:**
   - Rule checks: `node scripts/rules-check.mjs`
   - Floor guard: `node scripts/floor-guard.mjs`
   - Session budget: `node scripts/session-compact.mjs --check`
   - Project tests: `npm test`

## Invariants
- **Secrets Never Leave the Boundary:** Never read, print, commit, or transmit `.env`, API keys, tokens, or private keys (`guard-read.mjs`, `guard-bash.mjs`).
- **Zero-Trust Protected Files:** Paths in `docs/PROTECTED.txt` change only with owner approval and a dated entry in `docs/DECISIONS.md` (`guard-docs.mjs`).
- **Zero Test Erosion:** Never suppress failing checks with `.skip`, `.only`, `pytest.skip`, `@ts-ignore`, or early `exit(0)` in tests (`scripts/floor-guard.mjs`).
- **Verification Before Done:** Report a task complete only after running rules, floor checks, and tests with exit code `0`.

## How to work
- Record significant architectural choices in `docs/DECISIONS.md` (append-only).
- Maintain live handoff state in `docs/SESSION.md` (`<= 4000` chars) and milestone history in `docs/CHANGELOG.md`.
- Log prevented failures in `docs/INCIDENTS.md` and upcoming items in `docs/BACKLOG.md`.

## Quota-Aware Model Routing (Argon Brain -> Flash-Lite / Neon / Hydrogen Executors)
The lead architect orchestrates work across Antigravity 2.0 model tiers via `npm run critic:gate`, `invoke_subagent`, `send_message`, and (for 3+ independent branches) `swarm`. Files in `.agents/agents/*.md` omit a hardcoded `model:` field so `invoke_subagent(Model=...)` controls routing dynamically:
- **Tier 0 (`$0` local gate):** `node harness/global/critic-gate.mjs --fast-precheck`
- **Tier 1 (Fast read-only exploration — 5h pool):** `invoke_subagent(TypeName="flash-explorer", Model="flash_lite")` -> `gemini-3.5-flash-lite`
- **Tier 2 (Implementation & tests — 5h pool):** `invoke_subagent(TypeName="flash-worker", Model="flash")` -> `gemini-4-hydrogen-tiered-high` (or `"inherit"` under `Gemini 4 Neon`)
- **Tier 3 (Hard algorithms & Goldfish review — 5h pool):** `invoke_subagent(TypeName="argon-critic" | "flash-worker", Model="pro")` -> `gemini-4-hydrogen-tiered-xhigh` (`Model: "inherit"` on `Gemini 4 Argon` only for `ESCALATE_DIVERSE`)
- **Tier 4 (3+ parallel modules):** `swarm(action="add", model="gemini-4-neon-medium" | "gemini-4-hydrogen-high")`

### Orchestration Invariants
1. **Single-Turn Delegation (`Argon Quota Shield`):** Delegate large log reads (`scripts/rlm-slice.mjs`), repo reconnaissance (`flash_lite`), and test runs (`flash`) instead of flooding root context.
2. **Elephant-Goldfish Zero-Bias Review:** Pass `argon-critic` only the formal spec, changed file list, and `git diff`—never author rationalizations. Return defects via `send_message(Recipient="<workerId>")` rather than rewriting worker code in the root turn.
3. **No Polling:** End the turn after `invoke_subagent` and wait for automatic `Reactive Wakeup`.
