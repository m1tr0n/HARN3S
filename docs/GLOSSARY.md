# Ubiquitous Language Glossary

> Maintained via the `domain-grill` skill. One canonical term per domain concept across specs, code, tests, and database schemas.

| Term | Definition | Forbidden Synonyms / Notes |
| :--- | :--- | :--- |
| **BaseHarness ($H_0$)** | The minimal, always-on layer of safety guards (`guard-bash`, `guard-docs`, `guard-read`, `handoff`, `audit`) and 4-shell routing (`AGENTS.md`) enforced at <=1,100 static rule tokens (<800 single-shell target). | "Full harness", "monolithic prompt" |
| **Goldfish Critic** | A subagent spawned in a fresh context with zero parent conversation history (`agents/goldfish-critic.md`), tasked with disproving a spec or diff against `docs/CODING-STANDARDS.md`. | "Self-review in main chat" |
| **Floor Guard** | Deterministic check (`scripts/floor-guard.mjs`) that blocks agents from passing gates by adding `@ts-ignore`, `eslint-disable`, or `.skip`. | "Linter bypass" |
| **Protected Document** | Any path listed in `docs/PROTECTED.txt` whose modification requires owner approval and a dated entry in `docs/DECISIONS.md` in the same change. | "Unverified rule edit" |
| **SIM (Self-Improvement Memory)** | Structured append-only history (`benchmarks/sim-memory.json`) tracking root problems, aliases, accepted and rejected attempts, `evolve`/`heldout` trajectories, and Table 8 `transferScope` (`universal`, `repo-calibrated`, `model-specific`) across models (`arXiv:2611.18856` Appendix D.3). | "Success-only changelog", "ad-hoc scratch notes" |
| **CRSI (Continual Recursive Self-Improvement)** | Closed-loop harness optimization where an agent diagnoses failures on the visible `evolve` split (`--optimizer-view`), proposes edits gated by blind `heldout` regression checks and `Hack Grader`, and records outcomes in `SIM` (`arXiv:2611.18856`). | "Blind self-edit", "single-split overfitting" |
| **HOT / COLD Intervention & Fast Pre-Check** | Two-tier loop recovery (`audit.mjs` & `SIM`): `HOT` = in-context pivot on first thrash threshold (`>=3` repeats/denials), `COLD` = checkpoint rollback when `HOT` fails (`>=4–5`); `Fast Pre-Check` = `<5s` sandboxed `floor:check` -> `rules:check` -> touched tests gate before full `npm test` (`critic-gate.mjs`, per `AutoRL` `arXiv:2611.17790`). | "Unbounded retry", "test-first slow gate" |
| **Evidence Bundle & Harness Sensitivity** | Structured verification packet (`critic-gate.mjs`: `threeAxis`, `gateStatus`, `perceptor`, `unwrappedBypassCount`) passed to `Goldfish Critic` (`Harness-of-Harness`), and per-task `ΔPass^k(current - baseline)` classification (`harness-sensitive` / `saturated` / `unsolved` / `regressed`, `ab-benchmark.mjs`, `Evo-Bench`). | "Raw transcript dump", "uncalibrated task score" |
