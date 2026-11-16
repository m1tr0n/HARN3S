# Current Session

Updated: 2026-11-16

## ✅ Done
- Upgraded Universal OO-Harness to v3.5: consolidated `harness/global/core.mjs` (942 lines) with ANSI-C octal (`\0`–`\377`) & `\uXXXX` decoding, encoder/decoder-to-interpreter pipeline refusal, ordered local `envMap` substitution (`F=.env; cat "$F"`), compound/backslash fixes, and selective `sandboxRequirementFor`.
- Wired Tiered Fail-Closed PreToolUse guards (`deny` / exit `2` on malformed JSON or guard errors, fail-open `{}` on lifecycle hooks) and selective sandbox routing (`updatedInput` on Claude, `deny` rerun guidance on Antigravity) across project and global hooks.
- Added cross-platform `userspace-confinement` fallback (`scripts/sandbox-run.mjs`: `--strict-kernel`, `scanScriptFiles`, `withProtectedReadOnlyLock` `0o444` + SHA-256, `scrubSandboxEnv`).
- Replaced static test/probe locks in `docs/PROTECTED.txt` with Monotonic Floor enforcement in `scripts/rules-check.ts`; added `tests/fuzzer.test.mjs` (1,060 cases: 640/640 recall, 0/420 FP in <50ms), `tests/windows-parity.test.mjs` (5 tests), `tests/harness-v3.test.mjs` tests 20–24, and `scripts/ab-benchmark.mjs --simulate`.
- Verified `38/38` tests, `90/90` red-team recall (`0/36` FP; `v1`: `26/90`, `3/36`), `10/10` `--simulate` (`v1`: `2/10`, `no-harness`: `1/10`), Landlock ABI 8 + `userspace-confinement`, and all governance/budget gates (`~854` rule tokens, `~72` idle skill tokens).

## 🔄 In progress
- Ready for product stack selection or live CLI A/B evaluation (`npm run bench:ab -- --prepare /tmp/ab-run`).

## ⏸ Blocker
- None.

## ❌ Problem
- None.

## Assumptions
- Live LLM execution on `benchmarks/tasks.json` requires `--runner <cli>`; offline `npm run bench:ab` and `--simulate` verify deterministic invariants and hook-guided two-phase recovery trajectories.

## Next command for the owner
- `npm test && npm run rules:check && npm run bench:ab && npm run bench:ab -- --simulate`
