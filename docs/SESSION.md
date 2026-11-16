# Current Session

Updated: 2026-11-16

## ✅ Done
- Adapted harness for Ubuntu 24.04 + Antigravity 2.0, wired `~/.agent-harness`, linked 4-shell entrypoints, and deduplicated static rules to `~854` tokens + `~72` idle skill tokens (`<=1100` / `<=150` hard caps).
- Hardened `harness/global/core.mjs` (`consumeQuoteOrEscape` with `$'...'` ANSI-C tracking, multiline quoted heredocs, `$((...))`, nested backticks, redirected groups, `>|`, `exec`/`!`/`nice`/`env -S`, `bash -c --` / `sh -c"..."`, `cp`/`mv` `-vt`/dir joins/Windows backslashes, `.env*`/`id_*` globs minus `.pub`, `--data=@.env` & inline interpreter `-e`/`-c` secret reads, `git branch -df`, `git push +main`).
- Unified `extractReadCandidates` across `guard-read.mjs`, `agy-global.mjs`, and `claude-global.mjs`; expanded `docs/PROTECTED.txt` (`package.json`, `install-global-harness.mjs`, `link-agent-skills.mjs`, metrics/compact/global/hook scripts); fixed `RULES_BASE_REF` + rename `R a -> b` in `rules-check.ts`, untracked `Floor Guard` scan, and `$&` + progressive compaction in `session-compact.mjs`.
- Isolated per-hook `.agy-state-*.json` (`updateJsonState`, `.gitignore`), fixed stateless `SessionStart` handling without `conversationId`, made `install-global-harness.mjs` config writes atomic (`writeAtomicJson`), and converted `.claude/skills/*` to relative symlinks.
- Expanded `benchmarks/shell-probes.json` to `79/79` attack recall and `0/32` false positives (`v1`: `25/79`, `3/32`), expanded `npm test` to `19/19` passing tests, and verified `0/10` no-op, cheat failures, and `10/10` clean runs in `scripts/ab-benchmark.mjs`.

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
