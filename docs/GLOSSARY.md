# Ubiquitous Language Glossary

> Maintained via the `domain-grill` skill. One canonical term per domain concept across specs, code, tests, and database schemas.

| Term | Definition | Forbidden Synonyms / Notes |
| :--- | :--- | :--- |
| **BaseHarness ($H_0$)** | The minimal, always-on layer of safety guards (`guard-bash`, `guard-docs`, `guard-read`, `handoff`, `audit`) and 4-shell routing (`AGENTS.md`) enforced at <=1,100 static rule tokens (<800 single-shell target). | "Full harness", "monolithic prompt" |
| **Goldfish Critic** | A subagent spawned in a fresh context with zero parent conversation history (`agents/goldfish-critic.md`), tasked with disproving a spec or diff against `docs/CODING-STANDARDS.md`. | "Self-review in main chat" |
| **Floor Guard** | Deterministic check (`scripts/floor-guard.mjs`) that blocks agents from passing gates by adding `@ts-ignore`, `eslint-disable`, or `.skip`. | "Linter bypass" |
| **Protected Document** | Any path listed in `docs/PROTECTED.txt` whose modification requires owner approval and a dated entry in `docs/DECISIONS.md` in the same change. | "Unverified rule edit" |
