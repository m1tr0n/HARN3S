# Verifiable Claims (`CLAIMS.md`)

Every guarantee made about H-RN3S is backed by an executable command or test in this repository.
`scripts/rules-check.mjs` mechanically checks that every file path and `npm run <script>` cited here
exists and that `package.json` holds zero runtime dependencies.

## 1. Zero Runtime Dependencies
- H-RN3S runs on Node.js standard library modules only (`package.json` declares no `dependencies`).
- Verified by: `npm run rules:check`, `scripts/rules-check.mjs`.

## 2. Fail-Closed Command, Read & Write Perimeter
- Destructive git commands, shell control-construct obfuscations, dynamic bash arithmetic (`$((x))`, `((x))`, `let`, `[[ x -eq … ]]`, non-integer array subscripts), PowerShell/.NET dynamic code, secret file reads, and unapproved writes to `docs/PROTECTED.txt` are refused before execution.
- Verified by: `npm run harness:redteam`, `scripts/ab-benchmark.mjs`, `tests/universal-harness.test.mjs`, `tests/audit-fixes.test.mjs`, `tests/arith-trust-gate.test.mjs`.

## 3. Hook Latency Budget (p95 ≤ 25 ms)
- In-process command/read/write guard evaluation stays within `p95 <= 25ms` (`docs/CONSTRAINTS.md`), measured on every red-team run.
- Verified by: `npm run harness:redteam`, `scripts/ab-benchmark.mjs`.

## 4. Zero Test Erosion & Suppression Floor
- Floor Guard catches linter/type suppressions (`@ts-ignore`, `eslint-disable`, bare `# type: ignore`), skipped tests (`.skip`, `.only`, `pytest.skip`), early zero exits, removed assertions, tautological assertions, and weakened matchers (`ASSERTION_WEAKENED`).
- Verified by: `npm run floor:check`, `scripts/floor-guard.mjs`, `tests/plan-opus-5-5.test.mjs`.

## 5. Blind Acceptance & Claimed-Path Evidence Grounding
- `harness/global/critic-gate.mjs` (`--blind-packet`) strips spec/plan/session retelling files and lockfile noise from the review diff, explicitly lists every omitted file, validates requirement manifest quotes, and checks cited file paths and line numbers against disk and the session audit log (`verifyClaimedPaths`).
- Verified by: `npm test`, `harness/global/critic-gate.mjs`, `tests/six-pillars.test.mjs`.

## 6. Instrument Self-Test (`--self-test`) & Verifier Gate
- `scripts/verify.mjs` chooses checks from changed paths, caches green results by working-tree hash outside the workspace, and proves via `--self-test` in an isolated temporary directory that the test runner fails on a planted broken test and passes when repaired.
- Verified by: `npm run verify`, `scripts/verify.mjs`, `tests/six-pillars.test.mjs`, `tests/plan-opus-5-5.test.mjs`.

## 7. Multi-Host & Multi-Workspace Antigravity Dispatch
- `.claude/hooks/agy-adapter.mjs` and `harness/global/agy-global.mjs` resolve the targeted repository root upward from tool file paths, `Cwd`, `payload.cwd`, and `workspacePaths`, keeping fail-closed protection active in multi-workspace sessions.
- Verified by: `npm test`, `.claude/hooks/agy-adapter.mjs`, `harness/global/agy-global.mjs`, `tests/six-pillars.test.mjs`, `tests/lkg-write-guard.test.mjs`.

## 8. Vendor-Grounded Agent Instruction Hygiene
- `scripts/rules-check.mjs` checks agent instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.claude/`, `.agents/`) for invisible Unicode, unsafe MCP/settings config, all-caps pressure density, legacy boosters, and modern-model anti-patterns (`forced-cot`, `effort-override`, `delegate-push`, `discourage-tools`, `hard-style-limit`, `absolute-anti-pattern`) with per-file `<!-- rules-check: ignore <id> -->` opt-outs.
- Verified by: `npm run rules:check`, `scripts/rules-check.mjs`, `tests/six-pillars.test.mjs`.
