---
name: autopilot-build
disable-model-invocation: true
description: Universal multi-tier feature autopilot (Argon Brain -> Flash-Lite / Neon / Hydrogen High & XHigh Executors + Goldfish Review).
---

# Universal Feature Autopilot (`/autopilot-build`)

Executes end-to-end feature delivery across Antigravity 2.0 quota pools automatically via `npm run critic:gate`, `invoke_subagent`, `send_message`, and `swarm` (unless the owner explicitly requests direct main-thread execution per `MODEL-RULES §0`).

## Step 0: Subagent Discovery & `Argon Quota Shield`
- Subagents `flash-explorer`, `flash-worker`, and `argon-critic` live in `.agents/agents/` without a hardcoded `model:` override so `Model` in `invoke_subagent` controls tier routing dynamically.
- Keep the root `Gemini 4 Argon` context lean: offload oversized logs/specs with `scripts/rlm-slice.mjs` and delegate reading/testing to 5-hour pool workers.

## Step 1: Codebase & Spec Reconnaissance (Tier 1 — `flash_lite`)
1. Call `invoke_subagent(TypeName="flash-explorer", Model="flash_lite", Role="Flash-Lite Codebase Explorer")` with a focused query covering target modules, function signatures, schemas, tests, and `docs/GLOSSARY.md` terms.
2. End the turn and wait for automatic `Reactive Wakeup` (do not poll).

## Step 2: Architecture & `DESIGN-IT-TWICE` (`Gemini 4 Argon`)
1. Compare at least two interface designs for any non-trivial module and pick the deeper module (narrow interface hiding complexity).
2. Reconcile domain invariants and quality thresholds against `docs/GLOSSARY.md`, `docs/CONSTRAINTS.md`, and `docs/CODING-STANDARDS.md` via `CLAIM -> EXTRACT -> DOUBT -> RECONCILE -> STOP`.
3. Prepare an unambiguous implementation spec (exact file paths, exported symbols, edge cases, and acceptance tests) for a zero-context worker.

## Step 3: Implementation & Tests (Tier 2 / Tier 3 / Tier 4)
1. **Standard coding, UI, tests (Tier 2):** `invoke_subagent(TypeName="flash-worker", Model="flash")` (or `"inherit"` under `Gemini 4 Neon`).
2. **Complex algorithms & parsers (Tier 3):** `invoke_subagent(TypeName="flash-worker", Model="pro")` (`gemini-4-hydrogen-tiered-xhigh`).
3. **Large parallel swarm (Tier 4, 3+ independent branches):** `swarm(action="add", model="gemini-4-neon-medium" | "gemini-4-hydrogen-high")`.
4. Save the worker's `conversationId` and wait for `Reactive Wakeup`.

## Step 4: Goldfish Zero-Bias Review (Tier 0 -> Tier 3 -> Escalation)
1. **Tier 0 (`$0` tokens):** Run `npm run critic:gate -- --fast-precheck`.
2. **Tier 3 (5h pool default):** Call `invoke_subagent(TypeName="argon-critic", Model="pro", Role="Goldfish Auditor")` passing **only** the formal spec, changed files, and `git diff` (no builder rationalizations) plus verification requirements (`npm run rules:check`, `npm run floor:check`, `npm test`).
3. **Escalation:** Invoke `argon-critic` with `Model: "inherit"` on `Gemini 4 Argon` only for `ESCALATE_DIVERSE` or critical security/domain risks.
4. **On `VERDICT: REJECTED`:** Wake the worker via `send_message(Recipient="<workerConversationId>", Message="<exact defects>")`—never rewrite worker code in the main turn.

## Step 5: Completion
When `argon-critic` returns `VERDICT: APPROVED` and `npm run rules:check`, `npm run floor:check`, and tests exit `0`, update `docs/SESSION.md` and deliver a concise summary with clickable file paths.
