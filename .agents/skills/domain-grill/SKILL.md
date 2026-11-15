---
name: domain-grill
disable-model-invocation: true
description: Stress-test requirements or architecture one question at a time, updating docs/GLOSSARY.md and docs/DECISIONS.md.
---

# Domain Grill & Ubiquitous Language Builder

Combines Matt Pocock's `/grill-with-docs` (`grilling` + `domain-modeling`) with Google EGM's anti-sycophancy stress-testing (`/egm-brainstorm`). Use before writing code on a new project, complex feature, or architectural change.

## Interaction Invariants (MANDATORY)
1. **Default to Stress-Testing (No Glazing):** Never praise the user's idea with filler adjectives (*"great"*, *"brilliant"*, *"smart"*). Lead immediately with blind spots, edge cases, failure modes, and the strongest counter-argument.
2. **One Question Per Turn:** Ask **strictly one** high-leverage question at a time to resolve an architectural ambiguity or domain boundary. Wait for the owner's answer before asking the next.
3. **Codebase First:** If a question can be answered by reading existing files in the repository, read the files yourself instead of asking the owner.

## Workflow
1. **Context Scan:** Read `docs/GLOSSARY.md`, `docs/DECISIONS.md`, and `docs/SESSION.md`.
2. **Iterative Stress-Test (3–5 rounds max):**
   - Identify ambiguous domain nouns (two words for one thing, or one word for two things), state transitions, failure boundaries, and non-goals.
   - Ask 1 question per turn until the core model and invariants are locked.
3. **Artifact Persistence (Before Any Code):**
   - Update **`docs/GLOSSARY.md`** with the canonical Ubiquitous Language terms and forbidden synonyms.
   - Append the settled architectural decision to **`docs/DECISIONS.md`**.
   - Record the vertical implementation slices in **`docs/SESSION.md`** (`## 🔄 In progress`).
