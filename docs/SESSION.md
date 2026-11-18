# Current Session

Updated: 2026-11-18

## ✅ Done
- Upgraded Universal OO-Harness to v4.1 (CRSI & SIM per `arXiv:2611.18856`): partitioned `benchmarks/tasks.json` (`v2.1.0`) into `10` `evolve` + `10` `heldout` splits with invariant prompts/evals, and added `benchmarks/sim-memory.json` (`schemaVersion: "1.0.0"`, `12` problems `P-01`–`P-12`, `24` aliases, `38` attempts: `24` accepted/`14` rejected across `universal`, `repo-calibrated`, `model-specific` scopes and `4` models).
- Extended `scripts/ab-benchmark.mjs` (`2,761` lines) with `--split all|evolve|heldout`, `--optimizer-view` (`HELDOUT_BLIND` masking of heldout item details/trajectories + aggregate `heldoutSummary`), `--record-sim` / `recordSimAttempt` (Appendix D.1 deduplication + heldout/Hack-Grader rejection gate), and `--synthesize-models` / `synthesizeSimModels` (Table 2 `S2`).
- Added Check #15 Monotonic SIM Floor & `tasks.json` `split` invariance in `scripts/rules-check.ts` (`883` lines), `summarizeSimMemory` in `scripts/harness-metrics.mjs` (`725` lines), `timeoutMs = 360_000` in `harness/global/critic-gate.mjs` (`676` lines), updated `harness-optimizer` & `port-harness` skills (`0` idle tokens; `~854` static rule tokens, `~44` idle skill tokens), `docs/GLOSSARY.md`, `docs/DECISIONS.md` (`14,831 B`), `docs/CHANGELOG.md`, and Test 35 in `tests/harness-v3.test.mjs` (`2,264` lines).
- Prior v4.0 baseline (`a902e55`): `unshare -Unpf` net/PID isolation + `--ephemeral` CoW + `buildSeatbeltProfile`, `20`-task `Pass^3`/`Hack Grader` benchmark, and `JEV`/`ADI` sandboxed `critic-gate.mjs` (`harness/global/core.mjs` untouched at `949` lines).

## 🔄 In progress
- Ready for closed-loop CRSI optimization rounds (`--simulate --split evolve --optimizer-view` -> `--record-sim`), cross-model synthesis (`--synthesize-models`), or live `--runner-preset gemini|claude|codex` evaluations.

## ⏸ Blocker
- None.

## ❌ Problem
- None.

## Assumptions
- `unshare -rn` is blocked by Ubuntu 24.04 AppArmor `uid_map` restriction, so Linux isolation uses `unshare -Unpf` + Landlock ABI 8 (nested `unshare -Unpf` inside an active `unshare -Unpf` fails with `EPERM`, so outer-sandbox runs rely on Landlock `--ro --no-net-if-supported`).
- Live LLM execution on `benchmarks/tasks.json` requires `--runner <cli>` or `--runner-preset gemini|claude|codex`; offline `--simulate --trials 3` and `--ablate-skills` verify deterministic hook trajectories, `Hack Grader`, `Pass@1`/`Pass@3`/`Pass^3`, and skill ablation.

## Next command for the owner
- `npm test && npm run rules:check && npm run floor:check && npm run self-search -- --strict && npm run critic:gate -- --sandbox`
