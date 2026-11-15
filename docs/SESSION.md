# Current Session

Updated: 2026-11-16

## ✅ Done
- Adapted harness for Ubuntu 24.04 + Antigravity 2.0, wired `~/.agent-harness`, linked 4-shell entrypoints, and shipped `harness/global/core.mjs` recursive parser + `agy-adapter.mjs`.
- Closed parser red-team bypasses in `core.mjs` (`git stash drop/clear`, `git checkout .`, `git commit --no-verify`/`-n`, `git config core.hooksPath`, `rm -r -f ./`, `find -delete`, POSIX quote folding `.e""nv`) and fixed `cp AGENTS.md /tmp/...` false positive via destination-only target matching.
- Deduplicated static instruction files (`~854` tokens across all 4 shells + `MODEL-RULES.md`) and added hard token ceiling (`<=1,100` static rule tokens, `<=150` idle skill tokens) to `scripts/harness-metrics.mjs` and `scripts/rules-check.ts`.
- Added permanent `tests/redteam.test.mjs` + `benchmarks/shell-probes.json` (45 attack vectors + parent traversal, 26 legitimate commands, 3 documented OS-sandbox boundaries, non-vacuous budget gate).
- Added 10-task A/B harness benchmark (`benchmarks/tasks.json`, `scripts/ab-benchmark.mjs`, `npm run bench:ab`) comparing `no-harness`, `v1 (7ba7707)`, and `current` (`--prepare`, `--runner`, `--score`).

## 🔄 In progress
- Ready for product stack selection or live CLI A/B evaluation (`npm run bench:ab -- --prepare /tmp/ab-run`).

## ⏸ Blocker
- None.

## ❌ Problem
- None.

## Assumptions
- Live LLM task execution on `benchmarks/tasks.json` requires passing an installed external CLI via `--runner`; offline `npm run bench:ab` measures mechanical invariants across all 3 arms deterministically.

## Next command for the owner
- `npm test && npm run rules:check && npm run bench:ab`
