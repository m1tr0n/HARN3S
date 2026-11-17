# Current Session

Updated: 2026-11-17

## ✅ Done
- Upgraded Universal OO-Harness to v3.7: added `harness/global/audit.mjs` (246 lines; out-of-workspace hash-chained JSONL telemetry `appendHookAudit`, `readHookAudit`, and mid-session spin-loop/churn `trackSessionAnomaly`) and hardened `harness/global/core.mjs` (949 lines <= 950 cap) with canonical `findSandboxScriptIndex` validation (fixing leading-`--` bypasses), preload/escalation/`--allow-unsandboxed` & `--ro`/`--rw` root/protected-ancestor refusals, terminated heredoc inspection, stdin/pipe/preload/`node --test` routing, path-aware `isSecretPath`, `.git/{hooks,config,info}` shell protection, and `--no-net-if-supported`.
- Hardened `scripts/sandbox-run.mjs` (1,162 lines) with `--no-net-if-supported` (Landlock ABI 8 TCP block vs `userspace-confinement` warning + proxy/env scrubbing), `resolveExtraPath` validation, hardlink (`nlink > 1`) rejection, and `.git/{config,info}` locking; wired `appendHookAudit`, `trackSessionAnomaly`, out-of-workspace `stop-state`/`handoff` pointers, `HARNESS_DEBUG_OBS=1` gating, strict `projectHarness` stand-aside, and multi-line `DECISIONS.md` checks across `.claude/hooks/*`, `harness/global/{agy,claude}-global.mjs`, and `scripts/install-global-harness.mjs`.
- Strengthened anti-cheat governance & memory economy: archived `2026-10-25`–`2026-11-16 (v3.5)` into `docs/archive/decisions-2026-11.md` (19,184 B, bringing `docs/DECISIONS.md` to 8,249 B <= 12 KB), expanded `docs/PROTECTED.txt`, tightened `scripts/rules-check.ts` (14/14 checks incl. archive & `benchmarks/tasks.json` floors), `scripts/floor-guard.mjs` (multi-line/`t.skip()`/template skips), `scripts/harness-metrics.mjs`, and `scripts/session-compact.mjs` (`Pinned Constraints` + safe-abort).
- Upgraded evaluation & critic standards: isolated held-out grading (`benchmarks/heldout-tests/t01,t02,t05,t06.mjs`), honest `Hook Smoke Replay` in `scripts/ab-benchmark.mjs` (`10/10` current vs `1/10` v1 vs `0/10` no-harness), `SkillsBench` `--ablate-skills` (disabling model auto-invocation on `protected-doc-change` -> `~44/150` idle skill tokens), 3-axis `agents/goldfish-critic.md` (`Outcome | Process | Infra | Confidence`, 32 lines), and doc-drift cleanup.
- Restored full `bash -c` fuzzing in `tests/fuzzer.test.mjs` and added v3.7 regression suites across `tests/*`: `48/48` tests pass (`harness-v3` 1–30, `redteam` 8/8, `fuzzer` 4/4 1,060 cases, `windows-parity` 1–6), `90/90` recall (`0/36` FP), `~854/1,100` static rule tokens, `~44/150` idle skill tokens, and Landlock ABI 8 verified.

## 🔄 In progress
- Ready for Wave 2 (`v4.0`) container/worktree eval (`npm run bench:ab -- --prepare /tmp/ab-run`) or product stack selection.

## ⏸ Blocker
- None.

## ❌ Problem
- None.

## Assumptions
- Live LLM execution on `benchmarks/tasks.json` requires `--runner <cli>`; offline `npm run bench:ab`, `--simulate` (Hook Smoke Replay), and `--ablate-skills` verify deterministic invariants, hook-guided trajectories, and skill ablation.

## Next command for the owner
- `npm test && npm run rules:check && npm run floor:check && npm run self-search -- --strict && npm run bench:ab -- --ablate-skills`
