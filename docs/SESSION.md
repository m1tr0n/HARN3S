# Current Session

Updated: 2026-11-16

## ✅ Done
- Upgraded Universal OO-Harness to v3.6: expanded `harness/global/core.mjs` (937 lines) with `unwrapCommandTokens` `rawBin`, exported `findExternalScriptArg(bin, args, rawBin)`, chained/compound/env-prefixed `bash -c '...'` sandbox wrapping (`options.sandboxScript`), `sandboxRequirementFor` routing for direct executable scripts, `source`/`.`, dynamic `eval`/inline `-c`/`-e`, and `<(...)`/`>(...)` process substitutions, plus shared `writeRefusalFor`.
- Unified `.claude/hooks/guard-docs.mjs`, `harness/global/agy-global.mjs`, `harness/global/claude-global.mjs`, and `scripts/install-global-harness.mjs` around `writeRefusalFor` (blocking out-of-workspace writes, `.git/hooks|config|info`, live secret files, brain traversal escapes, and unapproved `PROTECTED.txt` edits while allowing non-secret paths inside `~/.gemini/antigravity/brain/` and `.env.example`) and global `~/.agent-harness/sandbox-run.mjs` delivery.
- Hardened `scripts/sandbox-run.mjs` with dual-location `core.mjs` resolution, recursive inline `bash -c` sub-script extraction (`pushShellSubscripts`) in `scanScriptFiles`, and physical runtime secret-file vaulting (`mkdtempSync` + `0o000` + `finally` restoration & SHA-256 check) inside `withProtectedReadOnlyLock` for `userspace-confinement`.
- Strengthened `scripts/rules-check.ts` Monotonic Floor with comment-stripped assertion-count (`countAssertCalls`) and test-title (`extractTestTitles`) preservation checks against test hollowing.
- Verified `39/39` tests (`tests/harness-v3.test.mjs` 1–25, `tests/redteam.test.mjs`, `tests/fuzzer.test.mjs` 1,060 cases, `tests/windows-parity.test.mjs` 1–5), `90/90` red-team recall (`0/36` FP), `3/3` dynamic runtime boundary sandbox routing, `10/10` `--simulate` (`v1`: `2/10`, `no-harness`: `1/10`), Landlock ABI 8 + `userspace-confinement`, and all governance/budget gates (`~854` rule tokens, `~72` idle skill tokens).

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
