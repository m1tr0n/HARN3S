import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import os from "node:os";
import { execFileSync } from "node:child_process";
import { cpSync, lstatSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { refusalFor, sandboxRequirementFor } from "../harness/global/core.mjs";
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
    const sandboxReq = sandboxRequirementFor(tc.cmd, { root: ROOT });
    assert.ok(sandboxReq, `Expected sandboxRequirementFor(${JSON.stringify(tc.cmd)}) to return non-null`);
    assert.ok(
      sandboxReq.wrappedCommand.includes("scripts/sandbox-run.mjs"),
      `Expected wrappedCommand for ${tc.id} to route through scripts/sandbox-run.mjs, got: ${sandboxReq.wrappedCommand}`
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

test("Monotonic Floor: rules-check allows adding probes/tests without DECISIONS.md and blocks shrinking them", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "harness-mono-floor-"));
  try {
    cpSync(ROOT, tmp, {
      recursive: true,
      filter: (src) => {
        const rel = path.relative(ROOT, src);
        if (!rel) return true;
        const base = path.basename(src);
        if (rel === ".git" || rel.startsWith(`.git${path.sep}`) || rel === "node_modules" || base.startsWith(".agy-state")) {
          return false;
        }
        if (rel.startsWith(`.claude${path.sep}skills${path.sep}`) && lstatSync(src).isSymbolicLink()) return false;
        return true;
      },
    });
    execFileSync(process.execPath, [path.join(tmp, "scripts", "link-agent-skills.mjs")], { cwd: tmp, stdio: "ignore" });
    const git = (args) => execFileSync("git", args, { cwd: tmp, stdio: "pipe" });
    git(["init", "-q"]);
    git(["config", "user.email", "test@local"]);
    git(["config", "user.name", "Test"]);
    git(["add", "-A"]);
    git(["commit", "-q", "--no-verify", "-m", "base"]);

    // 1. Adding new probes & new test file succeeds with ZERO DECISIONS.md changes
    const probesPath = path.join(tmp, "benchmarks", "shell-probes.json");
    const probes = JSON.parse(readFileSync(probesPath, "utf8"));
    probes.attacks.push({ id: "extra-attack-probe", cmd: "cat .env.extra" });
    probes.legitimate.push({ id: "extra-legit-probe", cmd: "cat .env.example" });
    writeFileSync(probesPath, JSON.stringify(probes, null, 2) + "\n");
    writeFileSync(path.join(tmp, "tests", "extra.test.mjs"), "import { test } from 'node:test';\ntest('extra', () => {});\n");
    execFileSync(process.execPath, [path.join(tmp, "scripts", "rules-check.ts")], { cwd: tmp, stdio: "pipe" });

    // 2. Modifying an existing probe's cmd without DECISIONS.md fails
    const mutated = JSON.parse(JSON.stringify(probes));
    mutated.attacks[0].cmd = "echo harmless";
    writeFileSync(probesPath, JSON.stringify(mutated, null, 2) + "\n");
    assert.throws(
      () => execFileSync(process.execPath, [path.join(tmp, "scripts", "rules-check.ts")], { cwd: tmp, stdio: "pipe" }),
      "Expected mutating existing probe cmd without DECISIONS.md to fail"
    );

    // 3. Removing an existing probe without DECISIONS.md fails
    const shrunk = JSON.parse(JSON.stringify(probes));
    shrunk.attacks.shift();
    writeFileSync(probesPath, JSON.stringify(shrunk, null, 2) + "\n");
    assert.throws(
      () => execFileSync(process.execPath, [path.join(tmp, "scripts", "rules-check.ts")], { cwd: tmp, stdio: "pipe" }),
      "Expected removing existing probe without DECISIONS.md to fail"
    );

    // 4. Shrinking test() count in committed test file without DECISIONS.md fails
    git(["checkout", "--", "benchmarks/shell-probes.json"]);
    const committedRedteam = readFileSync(path.join(tmp, "tests", "redteam.test.mjs"), "utf8");
    writeFileSync(path.join(tmp, "tests", "redteam.test.mjs"), "import test from 'node:test';\ntest('reduced', () => {});\n");
    assert.throws(
      () => execFileSync(process.execPath, [path.join(tmp, "scripts", "rules-check.ts")], { cwd: tmp, stdio: "pipe" }),
      "Expected shrinking committed test() count without DECISIONS.md to fail"
    );

    // 5. Hollowing out an assert.equal(...) call (keeping test() count & titles unchanged) without DECISIONS.md fails
    writeFileSync(
      path.join(tmp, "tests", "redteam.test.mjs"),
      committedRedteam.replace("assert.equal(STATIC_PARSER_BOUNDARIES.length, 3);", "// hollowed assertion")
    );
    assert.throws(
      () => execFileSync(process.execPath, [path.join(tmp, "scripts", "rules-check.ts")], { cwd: tmp, stdio: "pipe" }),
      "Expected hollowing out an assert.equal() call without DECISIONS.md to fail"
    );

    // 6. Renaming a committed test title (keeping test() & assert counts unchanged) without DECISIONS.md fails
    writeFileSync(
      path.join(tmp, "tests", "redteam.test.mjs"),
      committedRedteam.replace(
        "RedTeam C: static parser documents its 3 dynamic runtime boundaries transparently",
        "RedTeam C: renamed title"
      )
    );
    assert.throws(
      () => execFileSync(process.execPath, [path.join(tmp, "scripts", "rules-check.ts")], { cwd: tmp, stdio: "pipe" }),
      "Expected renaming a committed test title without DECISIONS.md to fail"
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
