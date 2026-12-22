---
name: agentic-tdd
description: "Test-first loop for any change to code behaviour: a failing test, the least code that passes it, then Floor Guard and the rule checks."
---

# Agentic TDD (Vertical Slice Protocol)

Use this skill for every change to the behaviour of code (scripts, hooks, guards, libraries), as `docs/MODEL-RULES.md` §3 requires; documents, message wording, configuration and pure renames need no test. Never write horizontal layers in isolation (all tests at the end); build **one vertical tracer-bullet slice** at a time (`mattpocock/skills/tdd`).

## Red-Green-Refactor Cycle
1. **RED (Failing Test First):** Write a minimal test asserting the expected behavior (and for detectors/parsers, both a **positive trigger** and a **negative trigger** so silent failures cannot pass).
2. **VERIFY RED:** Run the test command and verify it fails for the expected reason (not a syntax or import error).
3. **GREEN (Minimal Implementation):** Write only the code needed to pass the test.
4. **VERIFY GREEN + FLOOR GUARD:** Run the test suite, `npm run floor:check`, and `npm run rules:check`. Verify exit code `0`.
5. **REFACTOR (Deepen Modules):** Clean up duplication and deepen module boundaries while keeping tests green.

## Common Rationalizations (Rejected Excuses)

| Model Rationalization | Why It Fails | Required Action |
| :--- | :--- | :--- |
| *"This is a 3-line fix, it doesn't need a test."* | Small untested fixes are the #1 source of regressions and silent guard breaks. | Write or update the assertion first. |
| *"I'll write all the code first and add tests at the end."* | Tests written after code test what you built, not what was required, and often pass vacuously. | Write the test now and see it fail on the version before the change (`git stash` the change, run it, restore); only then is the work done. |
| *"I'll add `@ts-ignore` or `.skip` temporarily to unblock CI."* | Blocked by `Floor Guard` (`scripts/floor-guard.mjs`). Temporary suppressions become permanent debt. | Fix the root type/test failure immediately. |
