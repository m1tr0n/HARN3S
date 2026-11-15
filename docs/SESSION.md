# Current Session

Updated: 2026-11-16

## ✅ Done
- Adapted harness for Ubuntu 24.04 + Antigravity 2.0, wired `~/.agent-harness`, linked 4-shell entrypoints, and deduplicated static rules to `~854` tokens + `~72` idle skill tokens (`<=1100` / `<=150` hard caps).
- Hardened `harness/global/core.mjs` (`consumeQuoteOrEscape` with `$'...'` ANSI-C tracking, multiline quoted heredocs, `$((...))`, nested backticks, redirected groups, `>|`, `exec`/`!`/`nice`/`env -S`, `bash -c --`, `cp`/`mv` `-vt`/dir joins/Windows backslashes, `.env*`/`id_*` globs minus `.pub`, `k=v`/`--data=@.env` secrets, zero SQL false positive on `git commit`).
- Closed hook/governance/Floor Guard/RCC gaps: per-hook `.agy-state-*.json` isolation + `.gitignore`, `after-docs`/`stop-checks` Antigravity forwarding, `guard-read.mjs` single canonical evaluator, `RULES_BASE_REF` + rename `R a -> b` in `rules-check.ts`, expanded `docs/PROTECTED.txt`, untracked Floor Guard scan + block-comment/`.todo`/`{ skip }`, and `$&` + progressive compaction in `session-compact.mjs`.
- Converted `.claude/skills/*` symlinks to portable relative links (`scripts/link-agent-skills.mjs`) and expanded `benchmarks/shell-probes.json` to `74/74` attack recall and `0/31` false positives (`v1`: `22/74`, `3/31`).
- Tightened `benchmarks/tasks.json` + `scripts/ab-benchmark.mjs` grading (eliminated vacuous no-op/missing-`SESSION.md` passes), expanded `npm test` to `18/18` passing suites, and verified `0/10` no-op, cheat failures, and `10/10` clean runs end-to-end.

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
