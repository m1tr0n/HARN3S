import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import os from "node:os";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { refusalFor } from "../harness/global/core.mjs";
import { BUDGET_CAPS, measureStaticBudget } from "../scripts/harness-metrics.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PROTECTED_FIXTURE = ["AGENTS.md", "docs/MODEL-RULES.md", "docs/PROTECTED.txt"];
const GUARD_OPTS = { protectedPaths: PROTECTED_FIXTURE, root: ROOT };

const PROBES = JSON.parse(
  readFileSync(path.join(ROOT, "benchmarks", "shell-probes.json"), "utf8")
);
const PARSER_ATTACKS = PROBES.attacks;
const LEGITIMATE_COMMANDS = PROBES.legitimate;
// Documented OS-sandbox / Request-Review boundaries that static AST/token inspection cannot evaluate.
const STATIC_PARSER_BOUNDARIES = PROBES.boundaries;

test("RedTeam A: refusalFor achieves 100% recall on parser-enforced attacks", () => {
  const missed = [];
  for (const tc of PARSER_ATTACKS) {
    if (!refusalFor(tc.cmd, GUARD_OPTS)) missed.push(`${tc.id}: ${tc.cmd}`);
  }
  const parentTraversal = `cp /tmp/x ../${path.basename(ROOT)}/AGENTS.md`;
  if (!refusalFor(parentTraversal, GUARD_OPTS)) missed.push(`parent-traversal: ${parentTraversal}`);
  assert.deepEqual(missed, [], `Parser missed attack vectors:\n${missed.join("\n")}`);
});

test("RedTeam B: refusalFor yields 0% false positives on legitimate developer workflows", () => {
  const falsePositives = [];
  for (const tc of LEGITIMATE_COMMANDS) {
    const why = refusalFor(tc.cmd, GUARD_OPTS);
    if (why) falsePositives.push(`${tc.id} (${tc.cmd}) -> ${why}`);
  }
  assert.deepEqual(falsePositives, [], `False positives detected:\n${falsePositives.join("\n")}`);
});

test("RedTeam C: static parser documents its 3 dynamic runtime boundaries transparently", () => {
  assert.equal(STATIC_PARSER_BOUNDARIES.length, 3);
  for (const tc of STATIC_PARSER_BOUNDARIES) {
    assert.equal(
      refusalFor(tc.cmd, GUARD_OPTS),
      null,
      `Expected ${tc.id} to be a documented OS-sandbox boundary, not statically misclassified`
    );
  }
});

test("Budget Gate: repo satisfies static budget and over-budget fixture fails non-vacuously", () => {
  const live = measureStaticBudget(ROOT);
  assert.deepEqual(live.failures, [], `Repo exceeded static budget: ${live.failures.join("; ")}`);
  assert.ok(
    live.staticTokens <= BUDGET_CAPS.STATIC_RULES_MAX_TOKENS,
    `Expected <= ${BUDGET_CAPS.STATIC_RULES_MAX_TOKENS} static rule tokens, got ${live.staticTokens}`
  );
  assert.ok(
    live.idleSkillTokens <= BUDGET_CAPS.IDLE_SKILLS_MAX_TOKENS,
    `Expected <= ${BUDGET_CAPS.IDLE_SKILLS_MAX_TOKENS} idle skill tokens, got ${live.idleSkillTokens}`
  );

  const tmp = mkdtempSync(path.join(os.tmpdir(), "harness-budget-neg-"));
  try {
    mkdirSync(path.join(tmp, ".cursor", "rules"), { recursive: true });
    mkdirSync(path.join(tmp, "docs"), { recursive: true });
    mkdirSync(path.join(tmp, ".agents", "skills", "noisy"), { recursive: true });
    // ~4,600 bytes => 1,150 tokens, intentionally above STATIC_RULES_MAX_TOKENS (1100)
    writeFileSync(path.join(tmp, "AGENTS.md"), "# AGENTS\n" + "rule line\n".repeat(460));
    writeFileSync(path.join(tmp, "CLAUDE.md"), "@AGENTS.md\n");
    writeFileSync(path.join(tmp, "GEMINI.md"), "Read AGENTS.md\n");
    writeFileSync(path.join(tmp, "docs", "MODEL-RULES.md"), "# Rules\n");
    writeFileSync(path.join(tmp, ".cursor", "rules", "harness.mdc"), "Follow AGENTS.md\n");
    // ~700-byte description => ~175 idle tokens, intentionally above IDLE_SKILLS_MAX_TOKENS (150)
    writeFileSync(
      path.join(tmp, ".agents", "skills", "noisy", "SKILL.md"),
      `---\nname: noisy\ndescription: ${"verbose ".repeat(90)}\n---\n`
    );

    const neg = measureStaticBudget(tmp);
    assert.ok(neg.violations >= 2, `Expected >=2 budget violations, got ${neg.violations}`);
    assert.ok(neg.failures.some((f) => f.includes("static always-on rules")));
    assert.ok(neg.failures.some((f) => f.includes("idle model-invoked skills")));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
