---
name: harness-optimizer
description: SelfSearch reflection pattern. Reads session logs to propose instructions and process improvements based on past failures.
---

# Harness Optimizer (SelfSearch Trajectory Miner & Guardrail Synthesis)

This skill implements the project's closed-loop harness optimization workflow (`AGENTS.md` Swarm #4, `docs/MODEL-RULES.md` §14–15, `docs/token-economy.md`). Instead of relying on manual guesswork or unverified claims, it mines real session JSONL transcripts and pairs every learned rule with a boundary-pinned regression test.

## When to use
Invoke at the end of a complex session (`docs/MODEL-RULES.md` §14), after `/goal` completes, or whenever repeated tool/test failures occur.

## 3-Stage Closed-Loop Workflow

### Stage 1: Empirical Trajectory Mining & Failure Attribution
Do not guess where tokens or retries were wasted. Run the trajectory miner, token profiler, and pre-flight impact analyzer across the active session and all recursively spawned subagents:
```bash
npm run self-search
npx tsx scripts/token-report.ts --agy
npx tsx scripts/ast-graph.ts --diff
```
Review the measured telemetry across five dimensions:
1. **Root-Cause Failure Attribution (*AgentErrorBench / AgentDebug* taxonomy):** Inspect `failureAttribution` in `npm run self-search` across six deterministic root-cause classes: `GUARD_OR_HOOK_REFUSAL` (blocked `sleep`/`cat`/`git add .`/protected docs), `SHELL_ENV_OR_LOADER_MISMATCH` (`node -e` CJS loader errors, `npx tsx -e` quoting, PowerShell `curl` alias), `RATCHET_OR_INVARIANT_DRIFT` (`rules:check`, `comment-counts`, `env-wiring`, `sanction-gate`, `account-live`, `i18n:debt`), `STATIC_TYPE_OR_LINT_ERROR`, `TEST_ASSERTION_OR_TIMEOUT`, and `INFRA_OR_RUNTIME_ERROR`.
2. **Cognitive Deadlocks (`arXiv:2509.13941`), Retry Spirals ($\ge 3\times$), & Edit-Churn Hotspots ($\ge 5$ edits):** Inspect `unproductiveRetryCount` (re-running a failed command with zero intervening code edits), commands failing $\ge 3\times$, and files edited $\ge 5\times$ (`editChurnHotspots`, signaling trial-and-error edit-test ping-pong loops).
3. **Behavioral Harness Discipline (*SWE-agent ACI `arXiv:2405.15793`, SWT-Bench `arXiv:2406.12952`, FastContext `arXiv:2606.14066`, Observation Masking `arXiv:2508.21433`, & SoL-Pi Reducer*):** Track **Reducer Compliance (%)** (`node scripts/run-check.mjs`), **Sliced-View Compliance (%)** (`StartLine`/`EndLine` on $>46$ KB files), **Truncated Observations (`truncatedObservationCount` / `truncatedObservationBytes`)** (`<truncated N bytes>` markers from unbounded tool outputs), **Blind Edits (`blindEditCount`)** (`replace_file_content` before `view_file`), **Redundant Re-Reads (`redundantFileReads`)** (re-reading an identical slice of an unchanged file), and **Untested App Streaks (`untestedAppEditStreaks`)** ($\ge 3$ consecutive `app/` edits without an intervening test run or `tests/` edit).
4. **MAST Multi-Agent Failure Taxonomy (`arXiv:2503.13657`), Killed Tasks, & ACI Tool Error Taxonomy (`arXiv:2405.15793` / `arXiv:2407.16741`):** Inspect **Status Polling Loops (`statusPollingCount`)** (consecutive `manage_task` `status`/`list` or `manage_subagents` `list` turns violating Reactive Wakeup), **Subagent Budget & Thrashing Hotspots (`subagentHotspots`)** (`AGENTS.md` Swarm #3: per-subagent `turns`, `outputTokens`, `failures`, `toolErrors`), hung tasks terminated via `manage_task` (`kill`), and ACI root-cause classes (`toolErrorTaxonomy`: `VIEW_PATH_OR_RANGE_INVALID`, `EDIT_SEARCH_REPLACE_MISMATCH`, `WRITE_OVERWRITE_OR_GUARD_BLOCK`, `TIMER_OR_TASK_CONFLICT`, `OTHER_TOOL_ERROR`).
5. **Prompt Cache Tears (Partial & 100% Invalidations) & Meta-Harness Prescriptions (`arXiv:2603.28052`):** Inspect drops $>50\%$ in `cache_read_tokens` (including 100% cache invalidations where `after === 0` and `input_tokens >= 5,000`), subagent token spend, and `synthesizeHarnessPrescriptions`.

### Stage 2: Dual Synthesis (Feedforward Rule + Non-Vacuous Boundary-Pinned Sensor)
Prompt prose alone degrades as context grows (`docs/MODEL-RULES.md` §15: *"Tests first where a failure is silent — a detector, filter or parser whose 'found nothing' looks exactly like 'nothing there'"*). Every lesson must produce two artifacts:
1. **Feedforward Rule / Static Critic:** Add a concise, generalizable rule in `.agents/skills/you-should-know/SKILL.md` or an AST/static rule in `scripts/ai-code-review.ts` (`npm run audit:ai`).
2. **Non-Vacuous Boundary-Pinned Sensor:** Add an automated detector in `tests/self-search-guardrails.test.ts` that (a) tests its positive trigger (bad input fires), (b) tests its negative trigger (clean input passes), and (c) scans the real repository files on disk so it is never vacuous.

### Stage 3: Context-Budget & Regression Validation
1. If a protected file (`docs/PROTECTED.txt`) is modified, record the owner-approved entry in `docs/DECISIONS.md` (with `Decision`, `Why`, `Rejected alternatives`, `Verified by`, `Status`).
2. Run the verification battery through `node scripts/run-check.mjs` (`DECISIONS.md` 2026-09-24) and verify exit code `0` on every step:
   - `node scripts/run-check.mjs npx vitest run tests/self-search-guardrails.test.ts tests/token-report.test.ts`
   - `npx tsx scripts/token-report.ts --static --strict` (ensures skills stay under the 400-line / 7,500-byte context budget)
   - `npm run audit:ai`
   - `node scripts/run-check.mjs npm run lint`
   - `node scripts/run-check.mjs npx tsc --noEmit`
   - `node scripts/run-check.mjs npm run rules:check`
   - `npm run session:check`
3. Report the measured telemetry and verified checks to the user.

