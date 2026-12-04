# Quota-Aware Model Routing (Argon Brain -> Flash-Lite / Neon / Hydrogen Executors)

The main session agent operates on **Gemini 4 Argon** (weekly quota pool) as Principal Architect ("Elephant" in **Google Elephant-Goldfish Model**), Orchestrator, and Final Acceptor.
Routing across quota pools happens programmatically via `critic:gate`, `invoke_subagent`, `send_message`, and `swarm` (unless the owner explicitly requests direct main-thread execution per `MODEL-RULES §0`).

> **Note:** Subagent specs in `.agents/agents/*.md` omit a hardcoded `model:` field so the `Model` parameter passed to `invoke_subagent` controls execution tier dynamically.

## 5-Tier Model Routing Matrix

| Tier | Task / Role | Mechanism / `Model` Parameter | Target Model & Pool | Policy (`commandExecutionPolicy`) |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0** | Deterministic diff precheck (`rules:check`, `floor:check`) | `node harness/global/critic-gate.mjs --fast-precheck` | `$0` tokens (local scripts) | Read-Only |
| **Tier 1** | Fast read-only codebase/spec exploration | `invoke_subagent(TypeName="flash-explorer", Model="flash_lite")` | `gemini-3.5-flash-lite` (5h pool, 0% Argon quota) | `off` (Read-Only) |
| **Tier 2** | Implementation, UI, migrations, tests | `invoke_subagent(TypeName="flash-worker", Model="flash")` (or `"inherit"` under Neon) | `gemini-4-hydrogen-tiered-high` (5h pool) | `sandbox` (Write) |
| **Tier 3** | Complex algorithms & Goldfish review | `invoke_subagent(TypeName="argon-critic" \| "flash-worker", Model="pro")` | `gemini-4-hydrogen-tiered-xhigh` (5h pool, 0% Argon quota) | `sandbox` (critic does not edit) |
| **Tier 4** | Parallel swarm of 3+ independent modules | `swarm(action="add", model="gemini-4-neon-medium" \| "gemini-4-hydrogen-high")` | `Gemini 4 Neon Medium` / `Hydrogen High` (`Quota Heavy`) | Sandbox / Worktree |

*Escalation note:* Calling `argon-critic` with `Model: "inherit"` (on `Gemini 4 Argon`) is reserved for `ESCALATE_DIVERSE` or critical security/domain risks.

## Argon Quota Shield
1. **Single-Turn Delegation:** Do not flood the root `Gemini 4 Argon` turn with huge logs or test outputs; use `scripts/rlm-slice.mjs`, `flash_lite` explorers, and `flash` workers.
2. **Context Control:** Beyond 25-30 turns, recommend `/compact` or handoff (`node scripts/session-compact.mjs --force` + `.claude/hooks/handoff.mjs`).

## EGM Zero-Bias Goldfish Handoff & Auto-Wake Loop
1. Pass `argon-critic` only the formal spec, changed files, and `git diff`—never builder rationalizations.
2. If `argon-critic` returns `VERDICT: REJECTED`, never rewrite worker code in the main turn: wake the worker via `send_message(Recipient="<workerConversationId>", Message="<defect list>")`.
3. **No polling:** after `invoke_subagent`, end the turn and wait for the automatic Reactive Wakeup.
