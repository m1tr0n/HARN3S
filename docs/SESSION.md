# Current Session

Updated: 2026-11-16

## ✅ Done
- Adapted harness for Ubuntu 24.04 + Antigravity 2.0, wired `~/.agent-harness`, linked 4-shell entrypoints, and kept static budget at `~854` rule tokens + `~72` idle skill tokens (`<=1100` / `<=150` caps).
- Hardened `harness/global/core.mjs` (`git checkout -f`/`switch -f`/`--discard-changes`, `O_EXCL` + `Atomics.wait` `acquireLock` around `updateJsonState`, `$'...'` ANSI-C tracking, inline interpreter secret reads, `git branch -df`, `git push +main`, `cp`/`mv` `-vt` & backslashes, `extractReadCandidates`).
- Closed hook/governance/Floor Guard gaps: `MultiEdit` support in `.claude/settings.json` / `guard-docs.mjs` / `after-docs.mjs`, expanded `docs/PROTECTED.txt` to lock test suites & benchmark specs (`harness-v3.test.mjs`, `redteam.test.mjs`, `shell-probes.json`, `tasks.json`, `ab-benchmark.mjs`, `sandbox-run.mjs`), anti-obfuscation folding + `.py`/`.go`/`.rs` skips in `scripts/floor-guard.mjs`.
- Added unprivileged Linux Landlock OS sandbox wrapper (`scripts/sandbox-run.mjs` / `npm run sandbox` with optional `--no-net`) isolating `.env*`, protected files, `.git/hooks`, and `$F`/`base64 | sh` at kernel syscall time (verified live on ABI 8 while `bwrap` hits Ubuntu AppArmor uid map denial).
- Verified `23/23` unit/integration tests, `86/86` parser attack recall with `0/36` false positives (`v1`: `25/86`, `3/36`), `rules:check`, `floor:check`, `session:check`, and `self-search --strict` (plus symlink-hardened Landlock sandbox & token-verified `O_EXCL` locking).

## 🔄 In progress
- Ready for product stack selection or live CLI A/B runs (`npm run bench:ab -- --prepare /tmp/ab-run`).

## ⏸ Blocker
- None.

## ❌ Problem
- None.

## Assumptions
- Live LLM task execution on `benchmarks/tasks.json` requires passing an installed external CLI via `--runner`; offline `npm run bench:ab` measures mechanical invariants across all 3 arms deterministically.

## Next command for the owner
- `npm test && npm run rules:check && npm run bench:ab`
