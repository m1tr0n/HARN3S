// Tests for the harness changes of docs/PLAN-OPUS-5-5.md (one `describe` per change id).
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { existsSync, linkSync, mkdirSync, readdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { counterFile, evaluate as evaluateAgent, maxSubagents } from "../.claude/hooks/guard-agent.mjs";
import { REFUSAL_RULES, brokenHookImport, classifyWriteRefusal, isHostPlanFile, prospectiveWriteText, readJsonSafe } from "../harness/global/core.mjs";
import { resolveStateDir, trackSessionAnomaly } from "../harness/global/audit.mjs";
import { decide as decideDocs } from "../.claude/hooks/guard-docs.mjs";
import { decide as decideBash } from "../.claude/hooks/guard-bash.mjs";
import { evaluate as evaluateAfterBash } from "../.claude/hooks/after-bash.mjs";
import { blockerOf, evaluate as evaluateStop } from "../.claude/hooks/stop-checks.mjs";
import { evaluate as evaluateStart } from "../.claude/hooks/session-start.mjs";
import { sessionFileNote } from "../.claude/hooks/handoff.mjs";
import { CHECKS, changedPaths, configuredTestCommand, planChecks, failureExcerpt, formatResult, levelOf, parseArgs, readVerifyState, runVerify, treeKey } from "../scripts/verify.mjs";
import { indexIsCurrent, parseDecisions, renderIndex } from "../scripts/decisions-index.mjs";
import { createUniversalChecks } from "../scripts/rules-check.mjs";

const ROOT = process.cwd();

/** A committed git repository in a temp directory; `g(...)` runs git there. */
function tempRepo(files) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "verify-repo-"));
  const g = (...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", ...args], { cwd: dir, stdio: "pipe" }).toString();
  g("init", "-q");
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  }
  g("add", "-A");
  g("commit", "-q", "-m", "init");
  return { dir, g };
}

/** Runs `fn` with the harness state directory in a temp home. */
async function withHarnessHome(fn) {
  const before = process.env.AGENT_HARNESS_HOME;
  const home = mkdtempSync(path.join(os.tmpdir(), "harness-home-"));
  process.env.AGENT_HARNESS_HOME = home;
  try {
    return await fn(home);
  } finally {
    if (before === undefined) delete process.env.AGENT_HARNESS_HOME;
    else process.env.AGENT_HARNESS_HOME = before;
    rmSync(home, { recursive: true, force: true });
  }
}

function withHome(fn) {
  const home = mkdtempSync(path.join(os.tmpdir(), "plan-home-"));
  try {
    return fn(home);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

describe("C0: the host plan file in plan mode", () => {
  it("is a direct <name>.md child of the plans directory and nothing else", () => {
    withHome((home) => {
      const plans = path.join(home, ".claude", "plans");
      mkdirSync(plans, { recursive: true });
      const env = {};
      assert.equal(isHostPlanFile(path.join(plans, "cosmic-finding-dawn.md"), { home, env }), true);
      assert.equal(isHostPlanFile(path.join(plans, "cosmic-finding-dawn-agent-a1b2.md"), { home, env }), true);
      for (const p of [
        path.join(plans, "sub", "x.md"),
        path.join(plans, "x.txt"),
        path.join(plans, ".hidden.md"),
        path.join(home, ".claude", "settings.json"),
        path.join(home, ".claude", "x.md"),
        path.join(home, ".bashrc"),
      ]) {
        assert.equal(isHostPlanFile(p, { home, env }), false, p);
      }
      // $CLAUDE_CONFIG_DIR adds its own plans directory.
      const cfg = path.join(home, "cfg");
      mkdirSync(path.join(cfg, "plans"), { recursive: true });
      assert.equal(isHostPlanFile(path.join(cfg, "plans", "p.md"), { home, env: { CLAUDE_CONFIG_DIR: cfg } }), true);
      assert.equal(isHostPlanFile(path.join(cfg, "plans", "p.md"), { home, env }), false);
    });
  });

  it("is refused when a symlink or a hard link leads elsewhere", () => {
    withHome((home) => {
      const elsewhere = path.join(home, "elsewhere");
      mkdirSync(elsewhere);
      writeFileSync(path.join(elsewhere, "target.md"), "x");
      mkdirSync(path.join(home, ".claude"));
      // A linked plans directory (a junction on Windows needs no privilege).
      symlinkSync(elsewhere, path.join(home, ".claude", "plans"), "junction");
      assert.equal(isHostPlanFile(path.join(home, ".claude", "plans", "p.md"), { home, env: {} }), false);
    });
    withHome((home) => {
      const plans = path.join(home, ".claude", "plans");
      mkdirSync(plans, { recursive: true });
      writeFileSync(path.join(home, "target.md"), "x");
      linkSync(path.join(home, "target.md"), path.join(plans, "hard.md"));
      assert.equal(isHostPlanFile(path.join(plans, "hard.md"), { home, env: {} }), false, "hard link");
      let fileLink = true;
      try {
        symlinkSync(path.join(home, "target.md"), path.join(plans, "soft.md"), "file");
      } catch {
        fileLink = false; // Windows without the symlink privilege
      }
      if (fileLink) assert.equal(isHostPlanFile(path.join(plans, "soft.md"), { home, env: {} }), false, "file symlink");
    });
  });

  it("classifyWriteRefusal allows the plan file only when planMode is exactly true", () => {
    withHome((home) => {
      mkdirSync(path.join(home, ".claude", "plans"), { recursive: true });
      const plan = path.join(home, ".claude", "plans", "p.md");
      assert.equal(classifyWriteRefusal(plan, ROOT, { home, env: {} })?.ruleId, REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE);
      assert.equal(classifyWriteRefusal(plan, ROOT, { planMode: "plan", home, env: {} })?.ruleId, REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE);
      assert.equal(classifyWriteRefusal(plan, ROOT, { planMode: true, home, env: {} }), null);
      for (const p of [path.join(home, ".claude", "settings.json"), path.join(home, ".bashrc"), path.join(home, ".claude", "plans", "run.sh")]) {
        assert.equal(classifyWriteRefusal(p, ROOT, { planMode: true, home, env: {} })?.ruleId, REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE, p);
      }
    });
  });

  it("guard-docs takes plan mode from the hook payload", () => {
    const plan = path.join(os.homedir(), ".claude", "plans", "harness-test-plan.md");
    const write = (extra) => decideDocs({ tool_name: "Write", tool_input: { file_path: plan, content: "# plan" }, ...extra }, ROOT);
    assert.equal(write({}).decision, "deny");
    assert.equal(write({ permission_mode: "default" }).decision, "deny");
    assert.equal(write({ permission_mode: "plan" }).decision, "allow");
    const settings = path.join(os.homedir(), ".claude", "settings.json");
    assert.equal(decideDocs({ tool_name: "Write", permission_mode: "plan", tool_input: { file_path: settings, content: "{}" } }, ROOT).decision, "deny");
  });
});

describe("C6: npm run verify", () => {
  it("picks the check level from the changed path", () => {
    for (const p of ["docs/SESSION.md", "README.md", ".agents/rules/model-routing.md", "docs/DECISIONS.md"]) assert.equal(levelOf(p), 0, p);
    for (const p of ["tests/x.test.mjs", "package.json", "scripts/adopt.mjs", ".gitignore", "evals/run.mjs"]) assert.equal(levelOf(p), 1, p);
    for (const p of ["harness/global/core.mjs", ".claude/hooks/after-bash.mjs", ".claude/settings.json", "docs/PROTECTED.txt", "scripts/sandbox-run.mjs", "scripts/verify.mjs", "benchmarks/audit-2026-12-03/redteam.mjs", ".githooks/pre-commit"]) {
      assert.equal(levelOf(p), 2, p);
    }
  });

  it("runs a configured test command when the project has no package.json test script", async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "verify-config-"));
    try {
      mkdirSync(path.join(dir, "scripts"));
      writeFileSync(path.join(dir, "check.test.mjs"), 'import test from "node:test"; import assert from "node:assert"; test("adds", () => assert.equal(1 + 1, 3));\n');
      writeFileSync(path.join(dir, "scripts", "verify.config.json"), JSON.stringify({ test: [process.execPath, "--test", "--test-reporter=tap", "check.test.mjs"] }));
      const plan = planChecks(dir, 1);
      assert.deepEqual(plan.find((c) => c.name === "tests")?.argv, [process.execPath, "--test", "--test-reporter=tap", "check.test.mjs"]);
      const red = await runVerify(dir, { full: true, cache: false });
      const tests = red.checks.find((c) => c.name === "tests");
      assert.equal(tests.ok, false);
      assert.match(tests.excerpt, /not ok 1 - adds/);
      writeFileSync(path.join(dir, "check.test.mjs"), 'import test from "node:test"; import assert from "node:assert"; test("adds", () => assert.equal(1 + 1, 2));\n');
      assert.equal((await runVerify(dir, { full: true, cache: false })).checks.find((c) => c.name === "tests").ok, true);
      writeFileSync(path.join(dir, "scripts", "verify.config.json"), JSON.stringify({ test: ["no-such-runner-xyz"] }));
      const gone = (await runVerify(dir, { full: true, cache: false })).checks.find((c) => c.name === "tests");
      assert.match(gone.excerpt, /test command not found: no-such-runner-xyz/);
      for (const bad of ['{"test": []}', '{"test": "pytest"}', "not json"]) {
        writeFileSync(path.join(dir, "scripts", "verify.config.json"), bad);
        assert.equal(configuredTestCommand(dir), null, bad);
        const broken = (await runVerify(dir, { full: true, cache: false })).checks.find((c) => c.name === "tests");
        assert.equal(broken.ok, false, `${bad}: a present but invalid config fails closed`);
      }
      writeFileSync(path.join(dir, "package.json"), JSON.stringify({ scripts: { test: "node --test check.test.mjs" } }));
      writeFileSync(path.join(dir, "scripts", "verify.config.json"), JSON.stringify({ test: [process.execPath, "-e", "0"] }));
      assert.equal(planChecks(dir, 1).find((c) => c.name === "tests").argv, undefined, "the config never replaces a package.json test script");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("trusts only protected harness scripts; other checks run in the sandbox under strict exec", () => {
    const listed = new Set(readFileSync(path.join(ROOT, "docs", "PROTECTED.txt"), "utf8").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")));
    for (const c of CHECKS.filter((c) => c.trusted === true)) assert.ok(listed.has(c.script), `${c.script} is trusted but not protected`);
    assert.deepEqual(CHECKS.filter((c) => c.trusted !== true).map((c) => c.name), ["tests", "probes"]);
  });

  it("rejects bad arguments with a usage error", () => {
    assert.ok(parseArgs(["--base"]).error);
    assert.ok(parseArgs(["--base", "--full"]).error);
    assert.ok(parseArgs(["--fast"]).error);
    assert.deepEqual(parseArgs(["--full", "--json", "--no-cache"]), { full: true, base: "HEAD", cache: false, json: true });
    assert.equal(parseArgs(["--base", "main"]).base, "main");
  });

  it("keys the tree by content: an edit changes the key, a commit keeps it", () => {
    const { dir, g } = tempRepo({ "a.txt": "one\n", "src/b.mjs": "export {};\n" });
    try {
      const k0 = treeKey(dir);
      assert.match(k0, /^[0-9a-f]{16}$/);
      writeFileSync(path.join(dir, "a.txt"), "two\n");
      const k1 = treeKey(dir);
      assert.notEqual(k1, k0);
      g("add", "a.txt");
      g("commit", "-q", "-m", "edit");
      assert.equal(treeKey(dir), k1, "committing the same content keeps the key");
      writeFileSync(path.join(dir, "new.md"), "x\n");
      const k2 = treeKey(dir);
      assert.notEqual(k2, k1, "an untracked file counts");
      rmSync(path.join(dir, "new.md"));
      rmSync(path.join(dir, "src", "b.mjs"));
      assert.notEqual(treeKey(dir), k1, "a deleted file counts");
      g("checkout", "--", "src/b.mjs");
      assert.equal(treeKey(dir), k1);
      assert.deepEqual(changedPaths(dir, "HEAD"), []);
      writeFileSync(path.join(dir, "c.md"), "x\n");
      assert.deepEqual(changedPaths(dir, "HEAD~1"), ["a.txt", "c.md"]);
      g("mv", "src/b.mjs", "b.md");
      assert.deepEqual(changedPaths(dir, "HEAD"), ["b.md", "c.md", "src/b.mjs"], "a rename lists the old path too");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("shows the failing TAP blocks of a test run, otherwise the last lines", () => {
    const tap = ["TAP version 13", "ok 1 - fine", "not ok 2 - broken", "  ---", "  error: 'Expected values to be strictly equal'", "  ...", "# pass 1", "# fail 1"].join("\n");
    const ex = failureExcerpt(tap);
    assert.match(ex, /not ok 2 - broken/);
    assert.match(ex, /strictly equal/);
    assert.doesNotMatch(ex, /ok 1 - fine/);
    assert.equal(failureExcerpt("a\nb\nc", 2), "b\nc");
  });

  it("runs the checks for the change, caches a green tree, and records a red one", async () => {
    const { dir } = tempRepo({
      "package.json": JSON.stringify({ scripts: { test: "node t.mjs" } }),
      "t.mjs": 'import { existsSync } from "node:fs";\nprocess.exit(existsSync("FAIL") ? 1 : 0);\n',
      "scripts/rules-check.mjs": 'console.log("rules ok");\n',
      "README.md": "# r\n",
    });
    try {
      await withHarnessHome(async () => {
        writeFileSync(path.join(dir, "README.md"), "# r2\n");
        const docs = await runVerify(dir);
        assert.equal(docs.profile, "docs");
        assert.deepEqual(docs.checks.map((c) => c.name), ["rules"]);
        assert.equal(docs.green, true);

        writeFileSync(path.join(dir, "a.mjs"), "export {};\n");
        const code = await runVerify(dir);
        assert.equal(code.profile, "code");
        assert.deepEqual(code.checks.map((c) => c.name), ["rules", "tests"]);
        assert.equal(code.green, true);
        assert.equal(code.cached, false);
        const again = await runVerify(dir);
        assert.equal(again.cached, true, "the same tree is not checked twice");
        assert.equal((await runVerify(dir, { cache: false })).cached, false);

        writeFileSync(path.join(dir, "FAIL"), "");
        const red = await runVerify(dir);
        assert.equal(red.green, false);
        assert.deepEqual(red.failed, ["tests"]);
        assert.match(formatResult(red), /^VERIFY RED: tests$/m);
        const state = readVerifyState(dir);
        assert.equal(state.last.green, false);
        assert.equal(state.green.key, code.key, "a red run keeps the last green record");
        assert.match(formatResult(code), /^VERIFY GREEN [0-9a-f]{16} \(code\)$/m);
        assert.equal(state.green.head, null, "a narrower green run sets no base for the Stop hook");

        rmSync(path.join(dir, "FAIL"));
        const full = await runVerify(dir, { full: true });
        assert.equal(full.green, true);
        const head = execFileSync("git", ["rev-parse", "HEAD"], { cwd: dir }).toString().trim();
        assert.equal(readVerifyState(dir).green.head, head, "a full green run is the base");
        execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "commit", "-qam", "next"], { cwd: dir });
        writeFileSync(path.join(dir, "README.md"), "# r3\n");
        assert.equal((await runVerify(dir)).green, true);
        assert.equal(readVerifyState(dir).green.head, head, "a docs run after a commit keeps the earlier base");
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("C9: a write that would break a hook-loaded file is refused", () => {
  const approved = (rel) => ({ hasDecision: `\`${rel}\`` });
  const write = (rel, input) => decideDocs({ tool_name: input.content !== undefined ? "Write" : "Edit", tool_input: { file_path: rel, ...input } }, ROOT, approved(rel));

  it("refuses module text that does not parse and allows text that does", () => {
    const bad = write(".claude/hooks/after-bash.mjs", { content: "export const x = ;\n" });
    assert.equal(bad.ruleId, REFUSAL_RULES.WRITE_BREAKS_HOOK);
    assert.match(bad.reason, /after-bash\.mjs:1: SyntaxError/);
    assert.equal(write(".claude/hooks/after-bash.mjs", { content: "export const x = 1;\nexport function evaluate() {}\n" }).decision, "allow");
    const edit = write("harness/global/core.mjs", { old_string: "export const REFUSAL_RULES = Object.freeze({", new_string: "export const REFUSAL_RULES = Object.freeze({{" });
    assert.equal(edit.ruleId, REFUSAL_RULES.WRITE_BREAKS_HOOK);
  });

  it("refuses a missing named import between hook modules and a removed export still imported", () => {
    const missing = write(".claude/hooks/guard-agent.mjs", { old_string: "acquireLock,", new_string: "acquireLock, noSuchExport," });
    assert.equal(missing.ruleId, REFUSAL_RULES.WRITE_BREAKS_HOOK);
    assert.match(missing.reason, /guard-agent\.mjs imports `noSuchExport`, which harness\/global\/core\.mjs does not export/);
    const removed = write("harness/global/core.mjs", { old_string: "export function acquireLock", new_string: "function acquireLock" });
    assert.equal(removed.ruleId, REFUSAL_RULES.WRITE_BREAKS_HOOK);
    assert.match(removed.reason, /imports `acquireLock` from harness\/global\/core\.mjs, which this write removes/);
    assert.equal(write(".claude/hooks/guard-agent.mjs", { old_string: "acquireLock,", new_string: "acquireLock as takeLock, acquireLock," }).decision, "allow", "renamed import of a real export");
    assert.equal(write(".claude/hooks/after-bash.mjs", { content: 'import {\n  trackSessionAnomaly,\n} from "../../harness/global/audit.mjs";\nexport * from "./x.mjs";\n' }).decision, "allow", "multi-line import, unclear module");
    for (const dir of ["harness/global", ".claude/hooks", "scripts"]) {
      for (const f of readdirSync(path.join(ROOT, dir)).filter((n) => /\.(?:mjs|js)$/.test(n))) {
        const rel = `${dir}/${f}`;
        assert.equal(brokenHookImport(path.join(ROOT, rel), readFileSync(path.join(ROOT, rel), "utf8"), ROOT), null, `${rel} as it is`);
      }
    }
  });

  it("allows valid ESM the patterns read loosely (review of a470a32)", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "harness-imports-"));
    try {
      mkdirSync(path.join(dir, "scripts"));
      const src = path.join(dir, "scripts", "src.mjs");
      writeFileSync(src, "export const a = 1, b = 2;\nexport function*gen() {}\n/*\nexport function ghost() {}\n*/\nexport {\n  c, // note\n  d,\n};\nconst c = 3, d = 4;\n");
      const user = path.join(dir, "scripts", "user.mjs");
      for (const text of [
        'import { b } from "./src.mjs";\n',
        'import { gen } from "./src.mjs";\n',
        'import {\n  a, // used here\n  d,\n} from "./src.mjs";\n',
      ]) assert.equal(brokenHookImport(user, text, dir), null, text);
      assert.match(brokenHookImport(user, 'import { nowhere } from "./src.mjs";\n', dir), /imports `nowhere`/);
      writeFileSync(path.join(dir, "scripts", "other.mjs"), 'import { gen } from "./src.mjs";\n');
      const dropGhost = readFileSync(src, "utf8").replace("/*\nexport function ghost() {}\n*/\n", "");
      assert.equal(brokenHookImport(src, dropGhost, dir), null, "removing commented-out text");
      assert.match(brokenHookImport(src, readFileSync(src, "utf8").replace("export function*gen", "function*gen"), dir), /other\.mjs imports `gen`/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses hook-control JSON that does not parse and leaves other files alone", () => {
    assert.equal(write(".claude/settings.json", { content: '{"hooks": }' }).ruleId, REFUSAL_RULES.WRITE_BREAKS_HOOK);
    assert.equal(write(".claude/settings.json", { content: '{"hooks": {}}' }).decision, "allow");
    assert.equal(write("docs/notes.md", { content: "export const x = ;" }).decision, "allow");
    assert.equal(write("tests/broken.test.mjs", { content: "export const x = ;" }).decision, "allow", "tests do not load as hooks");
  });

  it("computes the text an Edit or MultiEdit would leave", () => {
    const abs = path.join(ROOT, "package.json");
    const text = prospectiveWriteText(abs, { old_string: '"private": true', new_string: '"private": false' });
    assert.match(text, /"private": false/);
    assert.equal(prospectiveWriteText(abs, { old_string: "no such text anywhere", new_string: "x" }), null);
    const multi = prospectiveWriteText(abs, { edits: [{ old_string: '"private": true', new_string: '"private": 1' }, { old_string: '"private": 1', new_string: '"private": 2' }] });
    assert.match(multi, /"private": 2/);
    assert.equal(prospectiveWriteText(abs, { content: "whole" }), "whole");
  });
});

describe("F37: git commands that name a protected path", () => {
  const bash = (command) => decideBash({ tool_name: "Bash", tool_input: { command } }, ROOT);

  it("refuses stash, rm, mv and checkout-index on a protected path", () => {
    for (const [command, rule] of [
      ["git stash push -- AGENTS.md", REFUSAL_RULES.GIT_RESTORE_PROTECTED],
      ["git stash -- harness/global/core.mjs", REFUSAL_RULES.GIT_RESTORE_PROTECTED],
      ["git stash push -m wip -- .claude/hooks/guard-docs.mjs", REFUSAL_RULES.GIT_RESTORE_PROTECTED],
      ["git stash push docs/PROTECTED.txt", REFUSAL_RULES.GIT_RESTORE_PROTECTED],
      ["git rm AGENTS.md", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["git rm --cached AGENTS.md", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["git mv AGENTS.md notes.md", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["git checkout-index -f AGENTS.md", REFUSAL_RULES.GIT_CHECKOUT_PROTECTED],
      ["git checkout-index -a -f", REFUSAL_RULES.GIT_CHECKOUT_PROTECTED],
      ["git checkout-index -af", REFUSAL_RULES.GIT_CHECKOUT_PROTECTED],
      // A pathspec that covers protected files: a directory above them, the whole tree, a glob, magic.
      ["git rm -r .claude/hooks", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["git rm -r --cached .", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ['git rm "*.mjs"', REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["git mv .claude/hooks hooks-old", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["git stash push -- .claude", REFUSAL_RULES.GIT_RESTORE_PROTECTED],
      ['git stash push -- ":/"', REFUSAL_RULES.GIT_RESTORE_PROTECTED],
      ["git restore .claude", REFUSAL_RULES.GIT_RESTORE_PROTECTED],
      ["git restore -s HEAD~3 -- harness", REFUSAL_RULES.GIT_RESTORE_PROTECTED],
      ["git checkout HEAD~1 -- docs", REFUSAL_RULES.GIT_CHECKOUT_PROTECTED],
      // Paths the guard cannot see.
      ["git rm --pathspec-from-file=list.txt", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["git stash push --pathspec-from-file list.txt", REFUSAL_RULES.GIT_RESTORE_PROTECTED],
      ["git checkout-index -f --stdin", REFUSAL_RULES.GIT_CHECKOUT_PROTECTED],
      // Spellings of the same (independent review): escapes, another directory, abbreviated options.
      ["git rm .claude/hooks/guard\\-bash.mjs", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["git -C .claude rm hooks/guard-bash.mjs", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["cd .claude && git rm -r hooks", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["git checkout-index -f --prefix=.claude/ hooks/guard-bash.mjs", REFUSAL_RULES.GIT_CHECKOUT_PROTECTED],
      ["git rm --pathspec-fr=list.txt", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["git checkout-index --al --for", REFUSAL_RULES.GIT_CHECKOUT_PROTECTED],
      ["git checkout-index --force --std", REFUSAL_RULES.GIT_CHECKOUT_PROTECTED],
      ["git update-index --assume-unchanged harness/global/core.mjs", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
      ["git update-index --skip-worktree docs/PROTECTED.txt", REFUSAL_RULES.PROTECTED_SHELL_MUTATION],
    ]) {
      assert.equal(bash(command).ruleId, rule, command);
    }
  });

  it("leaves the ordinary forms alone", () => {
    for (const command of [
      "git stash", "git stash push", "git stash push -- tests/x.mjs", "git stash list", "git stash show -p", "git stash save wip", "git rm tests/old.mjs", "git mv a.md b.md", "git checkout-index -a",
      "git rm -r tests/old", 'git rm "tests/*.mjs"', "git mv src lib", "git stash push -- tests", 'git stash push -- ":!docs"', "git checkout main", "git restore src/a.mjs", "git restore --staged .claude",
    ]) {
      assert.notEqual(bash(command).decision, "deny", command);
    }
    for (const command of ["git update-index --refresh", "git restore --staged AGENTS.md"]) assert.notEqual(bash(command).decision, "deny", command);
  });

  it("refuses shell writes into the harness state (sensor and Stop records)", () => withHarnessHome((home) => {
    const file = path.join(home, "state", "k", "stop-state-s.json").replace(/\\/g, "/");
    for (const command of [`echo {} > ${file}`, `rm -rf ${home.replace(/\\/g, "/")}`]) assert.equal(bash(command).decision, "deny", command);
  }));
});

/** Runs `fn(dir)` in a fresh workspace directory with its own harness state. */
async function inWorkspace(fn) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "sensor-ws-"));
  try {
    return await withHarnessHome(() => fn(dir));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** A 16-hex digest for the sensors. */
const D = (n) => n.toString(16).padStart(16, "0");

describe("C4: the session sensors state a fact once", () => {
  it("trips on the third refusal in a row, once, and an allowed call starts the count over", () => inWorkspace((dir) => {
    const deny = () => trackSessionAnomaly(dir, "s", { hook: "guard-bash", tool: "Bash", decision: "deny", command: "git reset --hard" });
    assert.equal(deny().warning, null);
    assert.equal(deny().warning, null);
    assert.match(deny().warning ?? "", /^Three tool calls in a row were refused\./);
    assert.equal(deny().warning, null, "stated once");
    trackSessionAnomaly(dir, "s", { hook: "guard-bash", tool: "Bash", decision: "allow", command: "git status" });
    assert.equal(deny().consecutiveDenials, 1);
  }));

  it("trips on the second return of a file to earlier content, not on ordinary edits", () => inWorkspace((dir) => {
    const write = (n, file = "src/a.mjs") => trackSessionAnomaly(dir, "s", { hook: "after-docs", tool: "Edit", targetRel: file, isEdit: true, contentDigest: D(n) });
    for (const n of [1, 2, 3, 3, 4, 5, 6, 7, 8]) assert.equal(write(n, "src/b.mjs").warning, null, "new content, or the same content again");
    for (const n of [1, 2, 3]) assert.equal(write(n).warning, null);
    assert.equal(write(1).warning, null, "one return can be a deliberate revert");
    const second = write(2);
    assert.equal(second.warning, "src/a.mjs is back to content it had 3 edits ago, its second return to earlier content (edit 5). No green `npm run verify` recorded yet.");
    assert.equal(second.interventionType, "HOT");
    assert.equal(write(3).warning, null, "stated once");
  }));

  it("trips when a command prints the same output three times with no edit between", () => inWorkspace((dir) => {
    const run = (n, command = "npm test") => trackSessionAnomaly(dir, "s", { hook: "after-bash", tool: "Bash", command, outputDigest: D(n) });
    assert.equal(run(1).warning, null);
    assert.equal(run(1).warning, null);
    assert.equal(run(1).warning, "`npm test` printed the same output three times in a row with no edit between; running it again will not change it.");
    assert.equal(run(1).warning, null, "stated once");
    assert.equal(run(2).repeatedCmdStreak, 1, "new output starts over");
    run(2);
    trackSessionAnomaly(dir, "s", { hook: "after-docs", tool: "Edit", targetRel: "src/a.mjs", isEdit: true, contentDigest: D(9) });
    assert.equal(run(2).repeatedCmdStreak, 1, "after an edit the same output is news");
    assert.equal(run(2, "npm run lint").repeatedCmdStreak, 1, "another command starts over");
  }));

  it("starts over after a new green npm run verify, and names it", () => inWorkspace((dir) => {
    const deny = () => trackSessionAnomaly(dir, "s", { hook: "guard-bash", tool: "Bash", decision: "deny", command: "git reset --hard" });
    deny();
    deny();
    const stateDir = resolveStateDir(dir);
    mkdirSync(stateDir, { recursive: true });
    writeFileSync(path.join(stateDir, "verify-state.json"), JSON.stringify({ green: { key: D(1), level: 1, at: "2026-12-04T10:00:00.000Z" } }));
    assert.equal(deny().consecutiveDenials, 1, "the green run cleared the count");
    const write = (n) => trackSessionAnomaly(dir, "s", { hook: "after-docs", tool: "Edit", targetRel: "a.mjs", isEdit: true, contentDigest: D(n) });
    for (const n of [1, 2, 1]) write(n);
    assert.match(write(2).warning ?? "", /Last green `npm run verify`: 2026-12-04 10:00 UTC\.$/);
  }));
});

describe("C5: after-bash in Claude Code only feeds the sensors", () => {
  it("keeps large output on disk only without --sensor-only", () => inWorkspace((dir) => {
    const payload = { session_id: "s", tool_name: "Bash", tool_input: { command: "cat big.log" }, tool_response: { stdout: "x".repeat(9000) } };
    assert.deepEqual(evaluateAfterBash(payload, dir, { sensorOnly: true }).output, {});
    const note = evaluateAfterBash(payload, dir).output.hookSpecificOutput?.additionalContext ?? "";
    assert.match(note, /^That command returned ~9 KB/);
    assert.match(note, /`\.claude\/hooks\/\.observations\/[^`]+\.txt`/);
  }));

  it("Claude Code settings pass --sensor-only to after-bash and give the Stop hook time to verify", () => {
    for (const rel of [".claude/settings.json", "harness/templates/claude-settings.json"]) {
      const hooks = JSON.parse(readFileSync(path.join(ROOT, rel), "utf8")).hooks;
      const after = hooks.PostToolUse.flatMap((g) => g.hooks).find((h) => h.command.includes("after-bash.mjs"));
      assert.match(after.command, / --sensor-only$/, rel);
      const stop = hooks.Stop.flatMap((g) => g.hooks).find((h) => h.command.includes("stop-checks.mjs"));
      assert.match(stop.command, / --verify-timeout=280$/, rel);
      assert.ok(stop.timeout >= 290, `${rel}: the hook outlives its verify budget`);
    }
  });
});

describe("C7: the Stop hook runs verify on a tree the session changed", () => {
  // Stands in for scripts/verify.mjs: a plan line, then whatever verify-out.json holds.
  const STUB = [
    'import { readFileSync } from "node:fs";',
    'const out = readFileSync(new URL("../verify-out.json", import.meta.url), "utf8").trim();',
    'if (out === "hang") setTimeout(() => {}, 30_000);',
    "else process.stdout.write(`verify: plan\\n${out}\\n`);",
    "",
  ].join("\n");
  const RED = JSON.stringify({
    green: false,
    failed: ["tests"],
    checks: [{ name: "rules", ok: true, excerpt: "" }, { name: "tests", ok: false, excerpt: "not ok 3 - adds numbers\n  error: 'Expected 2, got 3'" }],
  });
  const GREEN = JSON.stringify({ green: true, failed: [], checks: [{ name: "tests", ok: true, excerpt: "" }] });
  const SESSION = "# Session State\n\n## ⏸ Blocker\n- None.\n\n## ❌ Problem\n- None.\n";
  const BLOCKER = SESSION.replace("- None.\n\n## ❌", "- The suite needs the owner's API key; owner: add it to the environment.\n\n## ❌");

  async function inRepo(fn) {
    const repo = tempRepo({ "scripts/verify.mjs": STUB, "docs/PROTECTED.txt": "scripts/verify.mjs\n", "verify-out.json": GREEN, "docs/SESSION.md": SESSION, "src/a.mjs": "export const a = 1;\n" });
    try {
      return await withHarnessHome(() => fn({
        ...repo,
        verifyPrints: (text) => writeFileSync(path.join(repo.dir, "verify-out.json"), text),
        stop: (extra = {}, opts = {}) => evaluateStop({ session_id: "s", ...extra }, repo.dir, { audit: false, ...opts }).output,
      }));
    } finally {
      rmSync(repo.dir, { recursive: true, force: true });
    }
  }

  it("blocks on a red run with the failing excerpt, and lets a repeated failure end the turn", () => inRepo(({ verifyPrints, stop }) => {
    assert.deepEqual(stop(), {}, "green: the turn ends quietly");
    verifyPrints(RED);
    const red = stop();
    assert.equal(red.decision, "block");
    assert.match(red.reason, /^VERIFY RED: tests \(npm run verify -- --full\)\.\n\[tests\]\nnot ok 3 - adds numbers/, "no full green run on record: everything");
    assert.doesNotMatch(red.reason, /\[rules\]/, "only the failing checks");
    assert.match(red.reason, /under "⏸ Blocker" in docs\/SESSION\.md; the turn may then end\.$/);
    const looped = stop({ stop_hook_active: true });
    assert.equal(looped.decision, undefined);
    assert.match(looped.systemMessage ?? "", /LOOP DETECTOR/);
    verifyPrints(RED.replace("got 3", "got 4"));
    assert.equal(stop({ stop_hook_active: true }).decision, undefined, "other numbers in the excerpt are the same failure");
    assert.equal(stop().decision, "block", "a fresh stop (new owner turn) enforces the gate again");
  }));

  it("lets the turn end red once the session records a blocker, but not for a committed one or a Floor Guard failure", () => inRepo(({ dir, g, verifyPrints, stop }) => {
    verifyPrints(RED);
    writeFileSync(path.join(dir, "docs", "SESSION.md"), BLOCKER);
    const out = stop();
    assert.equal(out.decision, undefined);
    assert.match(out.systemMessage ?? "", /VERIFY RED: tests/);
    assert.match(out.systemMessage ?? "", /A blocker is recorded under ⏸ Blocker/);
    g("commit", "-qam", "blocker");
    assert.equal(stop().decision, "block", "a blocker that is already committed is not this session's");
    writeFileSync(path.join(dir, "docs", "SESSION.md"), BLOCKER.replace("owner:", "owner, please:"));
    mkdirSync(path.join(dir, "tests"), { recursive: true });
    writeFileSync(path.join(dir, "tests", "a.test.mjs"), `it.${"skip"}("x", () => {});\n`);
    const floor = stop();
    assert.equal(floor.decision, "block", "a blocker never excuses test erosion");
    assert.match(floor.reason, /Floor Guard failed/);
  }));

  it("skips a tree the session did not change, and ends unverified when verify gives no answer", () => inRepo(({ dir, verifyPrints, stop }) => {
    verifyPrints(RED);
    evaluateStart({ session_id: "s", source: "startup" }, dir, { audit: false, startKey: treeKey(dir) });
    assert.deepEqual(stop(), {}, "nothing changed since the session started");
    writeFileSync(path.join(dir, "src", "a.mjs"), "export const a = 2;\n");
    assert.equal(stop().decision, "block");
    assert.deepEqual(stop({}, { verify: false }), {});
    verifyPrints("not json");
    const none = stop();
    assert.equal(none.decision, undefined);
    assert.match(none.systemMessage ?? "", /npm run verify printed no result \(exit 0\); the turn ends unverified\./);
    verifyPrints("hang");
    const slow = stop({}, { verifyTimeoutMs: 1000 });
    assert.equal(slow.decision, undefined);
    assert.match(slow.systemMessage ?? "", /did not finish within 1 s; the turn ends unverified\./);
  }));

  it("treats temp paths and hashes as the same failure, and stops blocking after three red stops in a row", () => inRepo(({ verifyPrints, stop }) => {
    const red = (text) => verifyPrints(JSON.stringify({ green: false, failed: ["tests"], checks: [{ name: "tests", ok: false, excerpt: text }] }));
    red("ENOENT /tmp/verify-repo-a1B2c3/x.json at deadbeef01");
    assert.equal(stop().decision, "block");
    red("ENOENT /tmp/verify-repo-Zz9Yy8/x.json at 0badc0ffee");
    assert.equal(stop({ stop_hook_active: true }).decision, undefined, "the same failure in another temp dir");
    for (const [i, word] of ["alpha", "beta", "gamma"].entries()) {
      red(`not ok - ${word} differs`);
      assert.equal(stop(i === 0 ? {} : { stop_hook_active: true }).decision, "block", word);
    }
    red("not ok - delta differs");
    const capped = stop({ stop_hook_active: true });
    assert.equal(capped.decision, undefined, "a failure that changes its text every run still ends");
    assert.match(capped.systemMessage ?? "", /Verify stayed red for 3 stops in a row/);
    red("not ok - epsilon differs");
    assert.equal(stop().decision, "block", "a fresh stop starts the count over");
  }));

  it("runs only a verify.mjs the project protects", () => inRepo(({ dir, g, verifyPrints, stop }) => {
    verifyPrints(RED);
    writeFileSync(path.join(dir, "docs", "PROTECTED.txt"), "AGENTS.md\n");
    g("commit", "-qam", "unprotect");
    assert.deepEqual(stop(), {}, "an unprotected scripts/verify.mjs is the agent's own code: not run outside the sandbox");
  }));

  it("reads the ⏸ Blocker section, with None as empty", () => {
    assert.equal(blockerOf(SESSION), "");
    assert.equal(blockerOf("## Blocker\nnone\n"), "");
    assert.equal(blockerOf("## ⏸ Blocker\n- CI needs a key (owner: add it)\n## Next\n- y\n"), "- CI needs a key (owner: add it)");
    assert.equal(blockerOf("# S\n## ✅ Done\n- x\n"), "");
  });
});

describe("C7/C12: session start", () => {
  it("keeps the tree key across resume and compaction and takes a new one for a new session", async () => {
    const { dir } = tempRepo({ "a.txt": "x\n" });
    try {
      await withHarnessHome(() => {
        const start = (source, startKey) => evaluateStart({ session_id: "s", source }, dir, { audit: false, startKey });
        const key = () => readJsonSafe(path.join(resolveStateDir(dir), "stop-state-s.json"), {}).startKey;
        start("startup", D(1));
        assert.equal(key(), D(1));
        start("compact", D(2));
        start("resume", D(3));
        assert.equal(key(), D(1), "the same session keeps its start");
        start("clear", D(4));
        assert.equal(key(), D(4));
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("puts docs/SESSION.md into the start note, with secrets redacted and a length cap", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "session-note-"));
    try {
      mkdirSync(path.join(dir, "docs"));
      const file = path.join(dir, "docs", "SESSION.md");
      writeFileSync(file, `# Session State\r\n\r\n## ✅ Done\r\n- shipped\r\n- token ghp_${"a".repeat(36)}\r\n`);
      const note = sessionFileNote(dir);
      assert.match(note, /^docs\/SESSION\.md, the live handoff \(already loaded; no need to read it again\):\n# Session State\n\n## ✅ Done\n- shipped\n/);
      assert.doesNotMatch(note, /ghp_a/);
      assert.match(note, /\[REDACTED\]/);
      writeFileSync(file, "x".repeat(6000));
      const cut = sessionFileNote(dir);
      assert.match(cut, /… \(cut; the rest is in the file\)$/);
      assert.ok(cut.length < 4650, `${cut.length} chars`);
      rmSync(file);
      assert.equal(sessionFileNote(dir), "");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("C11: the decisions index", () => {
  it("is current with docs/DECISIONS.md (run npm run decisions:index after a new entry)", () => {
    assert.equal(indexIsCurrent(ROOT), true, "docs/DECISIONS-INDEX.md is stale: run npm run decisions:index");
  });

  it("lists date, title, status and the repository paths a decision names", () => {
    const text = [
      "# Decision Log", "",
      "## 2026-12-05 — Move the `x` check",
      "- **Decision:** Paths changed: `src/a.mjs`, `docs/B.md`, `README.md`; not paths: `npm test`, `--full`, `~/.claude/x.json`, `https://e.x/a.md`, `2026-12-05`.",
      "- **Why:** see `src/ignored.mjs` in the why.",
      "- **Status:** superseded by the next entry; details.", "",
    ].join("\n");
    assert.deepEqual(parseDecisions(text), [{ date: "2026-12-05", title: "Move the x check", status: "superseded by the next entry", paths: ["README.md", "docs/B.md", "src/a.mjs"] }]);
    assert.match(renderIndex(text), /^- 2026-12-05 — Move the x check · superseded by the next entry · `README\.md`, `docs\/B\.md`, `src\/a\.mjs`$/m);
  });

  it("lists every path, keeps version dots in a status, and ignores headings in code blocks", () => {
    const many = Array.from({ length: 20 }, (_, i) => `\`src/f${i}.mjs\``).join(", ");
    const text = `## 2026-12-06 — Many\n- **Decision:** ${many}.\n\n\`\`\`\n## not an entry\n\`\`\`\n- **Status:** active since v1.2. More.\n`;
    const [entry, ...rest] = parseDecisions(text);
    assert.equal(rest.length, 0, "a ## line in a code block is not an entry");
    assert.equal(entry.paths.length, 20);
    assert.equal(entry.status, "active since v1.2");
    assert.doesNotMatch(renderIndex(text), /more/);
  });
});

describe("Phase 1B: CI runs the protected verify script", () => {
  const ciRule = (files) => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "ci-rule-"));
    try {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
        writeFileSync(path.join(dir, rel), text);
      }
      return createUniversalChecks(dir).find((c) => c.name === "CI still runs the rule checks").run();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const pkg = JSON.stringify({ scripts: { test: "node --test" } });
  const ci = (step) => `steps:\n  - run: node scripts/rules-check.mjs\n  - ${step}\n`;
  const PROTECTS = "scripts/verify.mjs\n";

  it("counts node scripts/verify.mjs --full as the test run only when the project protects it", () => {
    assert.equal(ciRule({ "package.json": pkg, "docs/PROTECTED.txt": PROTECTS, ".github/workflows/ci.yml": ci("run: node scripts/verify.mjs --full") }), null);
    const NO_TESTS = "the workflow no longer runs npm test";
    for (const [why, step, protects] of [
      ["not protected", "run: node scripts/verify.mjs --full", "AGENTS.md\n"],
      ["package.json's unprotected verify entry", "run: npm run verify -- --full", PROTECTS],
      ["without --full a clean checkout runs no tests", "run: node scripts/verify.mjs", PROTECTS],
      ["another script", "run: node scripts/verify.mjs-lite --full", PROTECTS],
      ["a comment runs nothing", "run: node scripts/rules-check.mjs  # npm test and node scripts/verify.mjs --full", PROTECTS],
    ]) {
      assert.equal(ciRule({ "package.json": pkg, "docs/PROTECTED.txt": protects, ".github/workflows/ci.yml": ci(step) }), NO_TESTS, why);
    }
    assert.equal(
      ciRule({ "package.json": "{}", "docs/PROTECTED.txt": PROTECTS, ".github/workflows/ci.yml": ci("run: node scripts/verify.mjs --full") }),
      "the workflow does not run any test suite",
      "verify skips a missing test script, so the workflow still needs a test command",
    );
  });

  it("this repository's CI runs verify on every OS and Claude Code no longer loads the Gemini routing", () => {
    assert.match(readFileSync(path.join(ROOT, ".github", "workflows", "ci.yml"), "utf8"), /run: node scripts\/verify\.mjs --full/);
    for (const rel of ["AGENTS.md", "CLAUDE.md", "docs/MODEL-RULES.md"]) {
      assert.doesNotMatch(readFileSync(path.join(ROOT, rel), "utf8"), /invoke_subagent|flash_lite|Argon|Hydrogen/, rel);
    }
    assert.match(readFileSync(path.join(ROOT, "GEMINI.md"), "utf8"), /\.agents\/rules\/model-routing\.md/);
  });
});

describe("C8: Claude agents and the sub-agent limit", () => {
  const agent = (session, n) => ({ session_id: session, tool_name: "Agent", tool_input: { subagent_type: "explorer", description: `search ${n}` } });

  it("allows the first sub-agents of a session, then refuses with one short message", () => withHarnessHome(() => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "agent-ws-"));
    try {
      const run = (session, n, max) => evaluateAgent(agent(session, n), dir, { audit: false, max }).output;
      for (let n = 0; n < 4; n++) assert.deepEqual(run("s", n), {}, `sub-agent ${n + 1} of 4`);
      const refused = run("s", 5).hookSpecificOutput;
      assert.equal(refused.permissionDecision, "deny");
      assert.match(refused.permissionDecisionReason, /started 4 sub-agents, the limit is 4 \(HARNESS_MAX_SUBAGENTS\)/);
      assert.ok(refused.permissionDecisionReason.length <= 400);
      assert.equal(run("s", 6).hookSpecificOutput.permissionDecision, "deny", "a refusal does not free a slot");
      assert.deepEqual(run("other", 1), {}, "each session has its own count");
      assert.equal(run("zero", 1, 0).hookSpecificOutput.permissionDecision, "deny");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }));

  it("refuses when the counter's lock is held or the counter is unreadable, and counts only Agent and Task", () => withHarnessHome(() => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "agent-ws-"));
    try {
      const run = (payload) => evaluateAgent(payload, dir, { audit: false, lockTimeoutMs: 50 }).output;
      const denied = (payload, why) => assert.equal(run(payload).hookSpecificOutput?.permissionDecision, "deny", why);
      const file = counterFile(dir, "held");
      mkdirSync(path.dirname(file), { recursive: true });
      writeFileSync(`${file}.lock`, "someone else\n");
      denied(agent("held", 1), "a lock held by another call is a refusal, not an uncounted start");
      assert.equal(existsSync(file), false, "nothing was counted without the lock");
      for (const [session, text] of [["garbage", "garbage"], ["text", '{"started":"x"}'], ["negative", '{"started":-1}'], ["array", "[]"]]) {
        writeFileSync(counterFile(dir, session), text);
        denied(agent(session, 1), `counter ${text}`);
        assert.equal(readFileSync(counterFile(dir, session), "utf8"), text, "an unreadable count is not reset");
      }
      for (const tool of ["TaskUpdate", "TaskCreate", "TaskOutput"]) {
        assert.deepEqual(run({ ...agent("tools", 1), tool_name: tool }), {}, tool);
      }
      assert.equal(existsSync(counterFile(dir, "tools")), false, "other tools do not use up the limit");
      assert.deepEqual(run({ ...agent("tools", 1), tool_name: "Task" }), {});
      assert.equal(JSON.parse(readFileSync(counterFile(dir, "tools"), "utf8")).started, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }));

  it("reads the limit from HARNESS_MAX_SUBAGENTS and keeps the default for anything else", () => {
    assert.equal(maxSubagents({}), 4);
    assert.equal(maxSubagents({ HARNESS_MAX_SUBAGENTS: "2" }), 2);
    assert.equal(maxSubagents({ HARNESS_MAX_SUBAGENTS: "0" }), 0);
    for (const bad of ["-1", "x", "1e9", "", " 3; rm"]) assert.equal(maxSubagents({ HARNESS_MAX_SUBAGENTS: bad }), 4, bad);
  });

  it("is wired for Agent and Task, fails closed, and the guard and agents are protected and read-only", () => {
    for (const rel of [".claude/settings.json", "harness/templates/claude-settings.json"]) {
      const group = JSON.parse(readFileSync(path.join(ROOT, rel), "utf8")).hooks.PreToolUse.find((g) => g.matcher === "Agent|Task");
      assert.ok(group, rel);
      assert.match(group.hooks[0].command, /guard-agent\.mjs" \|\| exit 2$/, rel);
      assert.equal(group.hooks[0].onFailure, "block", rel);
    }
    const bad = spawnSync(process.execPath, [path.join(ROOT, ".claude", "hooks", "guard-agent.mjs")], { input: "not json", encoding: "utf8" });
    assert.equal(bad.status, 2);
    const listed = new Set(readFileSync(path.join(ROOT, "docs", "PROTECTED.txt"), "utf8").split("\n").map((l) => l.trim()));
    for (const rel of [".claude/hooks/guard-agent.mjs", ".claude/agents/explorer.md", ".claude/agents/reviewer.md"]) assert.ok(listed.has(rel), rel);
    for (const name of ["explorer", "reviewer"]) {
      const head = readFileSync(path.join(ROOT, ".claude", "agents", `${name}.md`), "utf8").split("---")[1];
      assert.match(head, new RegExp(`^name: ${name}$`, "m"));
      assert.match(head, /^tools: Read, Grep, Glob$/m, `${name} cannot write or run commands`);
    }
  });
});

describe("C14: an adopted project gets the phase 1 and 2 harness", () => {
  it("copies verify, the decisions index and the agents, protects them, and leaves no Gemini routing in AGENTS.md", async () => {
    const { adoptProject } = await import("../scripts/adopt.mjs");
    const dir = mkdtempSync(path.join(os.tmpdir(), "adopt-c14-"));
    try {
      await withHarnessHome(async () => {
        writeFileSync(path.join(dir, "pyproject.toml"), '[project]\nname = "demo"\nversion = "0.1.0"\n');
        const res = await adoptProject({ targetDir: dir, sourceRepo: ROOT });
        assert.equal(res.ok, true, res.reason);
        for (const rel of ["scripts/verify.mjs", "scripts/decisions-index.mjs", ".claude/hooks/guard-agent.mjs", ".claude/agents/explorer.md", ".claude/agents/reviewer.md", "docs/DECISIONS-INDEX.md", ".agents/rules/model-routing.md"]) {
          assert.ok(existsSync(path.join(dir, rel)), rel);
        }
        const listed = readFileSync(path.join(dir, "docs", "PROTECTED.txt"), "utf8").split(/\r?\n/).map((l) => l.trim());
        for (const rel of ["scripts/verify.mjs", "scripts/verify.config.json", ".claude/hooks/guard-agent.mjs", ".claude/agents/explorer.md", ".claude/agents/reviewer.md"]) assert.ok(listed.includes(rel), `${rel} protected`);
        assert.deepEqual(JSON.parse(readFileSync(path.join(dir, "scripts", "verify.config.json"), "utf8")), { test: ["pytest"] }, "verify runs the Python tests");
        const agents = readFileSync(path.join(dir, "AGENTS.md"), "utf8");
        assert.doesNotMatch(agents, /invoke_subagent|flash_lite|Argon|Hydrogen|\{\{/);
        assert.ok(agents.includes(res.detectedCommands.test), "AGENTS.md names the project's test command");
        assert.match(readFileSync(path.join(dir, "GEMINI.md"), "utf8"), /\.agents\/rules\/model-routing\.md/);
        assert.doesNotMatch(readFileSync(path.join(dir, "docs", "CODING-STANDARDS.md"), "utf8"), /Live Hook Atomicity/);
        const settings = JSON.parse(readFileSync(path.join(dir, ".claude", "settings.json"), "utf8"));
        assert.ok(settings.hooks.PreToolUse.some((g) => g.matcher === "Agent|Task"));
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("re-adoption protects harness files an older list lacks and keeps the project's own agents", async () => {
    const { adoptProject } = await import("../scripts/adopt.mjs");
    const dir = mkdtempSync(path.join(os.tmpdir(), "adopt-c14-re-"));
    try {
      await withHarnessHome(async () => {
        writeFileSync(path.join(dir, "go.mod"), "module demo\n\ngo 1.22\n");
        mkdirSync(path.join(dir, ".claude", "agents"), { recursive: true });
        writeFileSync(path.join(dir, ".claude", "agents", "explorer.md"), "project's own explorer\n");
        assert.equal((await adoptProject({ targetDir: dir, sourceRepo: ROOT })).ok, true);
        assert.equal(readFileSync(path.join(dir, ".claude", "agents", "explorer.md"), "utf8"), "project's own explorer\n");
        const prot = path.join(dir, "docs", "PROTECTED.txt");
        const phase2 = ["scripts/verify.mjs", ".claude/hooks/guard-agent.mjs", ".claude/agents/explorer.md", ".claude/agents/reviewer.md"];
        const older = readFileSync(prot, "utf8").split("\n").filter((l) => !phase2.includes(l.trim()));
        mkdirSync(path.join(dir, "project"));
        writeFileSync(path.join(dir, "project", "own-entry.txt"), "kept\n");
        writeFileSync(prot, `${older.join("\n")}\nproject/own-entry.txt\n`);
        const res = await adoptProject({ targetDir: dir, sourceRepo: ROOT });
        assert.equal(res.ok, true, JSON.stringify(res.rules ?? res.reason ?? res).slice(0, 2000));
        const listed = readFileSync(prot, "utf8").split(/\r?\n/).map((l) => l.trim());
        for (const rel of phase2) assert.ok(listed.includes(rel), `${rel} protected again`);
        assert.ok(listed.includes("project/own-entry.txt"), "the project's own entries stay");
        assert.equal(listed.filter((l) => l === "scripts/verify.mjs").length, 1, "no duplicates");
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("External audit 2026-12-07: sandbox network, Codex and Antigravity writes", () => {
  const approved = (rel) => ({ hasDecision: `\`${rel}\`` });

  it("gives no text for a host patch and reads Antigravity's write and replace fields", () => {
    const hook = path.join(ROOT, ".claude/hooks/after-bash.mjs");
    assert.equal(prospectiveWriteText(hook, { content: "*** Begin Patch\n", isPatch: true }), null);
    assert.equal(prospectiveWriteText(hook, { CodeContent: "export const x = 1;\n" }), "export const x = 1;\n");
    const original = readFileSync(hook, "utf8");
    const line = original.split("\n").find((l) => l.startsWith("import "));
    const replaced = prospectiveWriteText(hook, { ReplacementChunks: [{ TargetContent: line, ReplacementContent: `${line}\n// marker` }] });
    assert.equal(replaced, original.replace(line, `${line}\n// marker`));
  });

  it("refuses a broken Antigravity write to a hook module and allows a Codex patch to one", async () => {
    const rel = ".claude/hooks/after-bash.mjs";
    const bad = decideDocs({ tool_name: "Write", tool_input: { file_path: rel, CodeContent: "export const x = ;\n" } }, ROOT, approved(rel));
    assert.equal(bad.ruleId, REFUSAL_RULES.WRITE_BREAKS_HOOK);
    const { toChecks } = await import("../.claude/hooks/host-adapter.mjs");
    const patch = "*** Begin Patch\n*** Update File: scripts/verify.mjs\n@@\n-a\n+b\n*** End Patch\n";
    const checks = toChecks("codex", "pre-tool", { tool_name: "apply_patch", tool_input: { input: patch } });
    assert.equal(checks.length, 1);
    const args = checks[0][1].toolCall.args;
    assert.equal(args.isPatch, true);
    const verdict = decideDocs({ tool_name: "Write", tool_input: { ...args } }, ROOT, approved(args.file_path));
    assert.notEqual(verdict.ruleId, REFUSAL_RULES.WRITE_BREAKS_HOOK);
  });

  it("allows artifact writes to the Antigravity cloud runtime's brain folder", () => {
    const target = path.join(os.homedir(), ".gemini", "jetski", "brain", "task", "notes.md");
    assert.equal(classifyWriteRefusal(target, ROOT), null);
    assert.notEqual(classifyWriteRefusal(path.join(os.homedir(), ".gemini", "jetski", "other.md"), ROOT), null);
  });

  it("keeps UDP out of the default guard sandbox where user namespaces work", async () => {
    const { runInSandbox, sandboxCapabilities } = await import("../scripts/sandbox-run.mjs");
    const caps = sandboxCapabilities();
    const send = "require('node:dgram').createSocket('udp4').send('x',53,'192.0.2.1',(e)=>{console.log(e?'udp-blocked':'udp-sent');process.exit(0)})";
    const r = runInSandbox([process.execPath, "-e", send], { root: ROOT, noNetIfSupported: true, timeout: 20_000 });
    if (caps.unshareNet) {
      assert.equal(r.unshareNet, true, r.stderr);
      assert.match(r.stdout, /udp-blocked/, r.stderr);
    } else {
      assert.equal(r.unshareNet ?? false, false);
    }
  });
});

describe("External audit 2026-12-07, second wave: patches, StartLine, /proc, Floor Guard, parity", () => {
  const approved = (rel) => ({ hasDecision: `\`${rel}\`` });
  const hookRel = ".claude/hooks/after-bash.mjs";
  const uniqueImport = () => {
    const text = readFileSync(path.join(ROOT, hookRel), "utf8");
    const line = text.split("\n").find((l) => l.startsWith("import ") && text.indexOf(l) === text.lastIndexOf(l));
    assert.ok(line, "after-bash.mjs has a unique import line");
    return { text, line };
  };

  it("rebuilds the file a Codex patch leaves, and gives no text when a hunk is ambiguous", async () => {
    const { patchFileText, patchAddedText } = await import("../harness/global/core.mjs");
    const add = "*** Begin Patch\n*** Add File: a.mjs\n+export const a = 1;\n+export const b = 2;\n*** End Patch\n";
    assert.equal(patchFileText(add, "a.mjs", null), "export const a = 1;\nexport const b = 2;\n");
    const upd = "*** Begin Patch\n*** Update File: a.mjs\n@@\n x\n-y\n+z\n*** End Patch\n";
    assert.equal(patchFileText(upd, "a.mjs", "w\nx\ny\n"), "w\nx\nz\n");
    assert.equal(patchFileText(upd, "a.mjs", "x\ny\nx\ny\n"), null, "the old block occurs twice");
    assert.equal(patchFileText(upd, "a.mjs", "q\n"), null, "the old block is missing");
    assert.equal(patchFileText(upd, "b.mjs", "x\ny\n"), null, "no section for this file");
    assert.equal(patchFileText("*** Begin Patch\n*** Update File: a.mjs\n@@\n+only\n*** End Patch\n", "a.mjs", "x\n"), null, "nothing anchors the insertion");
    assert.equal(patchAddedText(upd, "a.mjs"), "z");
  });

  it("refuses a Codex patch that breaks a hook module and allows a correct one", async () => {
    const { toChecks } = await import("../.claude/hooks/host-adapter.mjs");
    const { line } = uniqueImport();
    const verdictFor = (replacement) => {
      const patch = `*** Begin Patch\n*** Update File: ${hookRel}\n@@\n-${line}\n+${replacement}\n*** End Patch\n`;
      const [[, payload]] = toChecks("codex", "pre-tool", { tool_name: "apply_patch", tool_input: { input: patch } });
      return decideDocs({ tool_name: "Write", tool_input: { ...payload.toolCall.args } }, ROOT, approved(hookRel));
    };
    assert.equal(verdictFor("import {").ruleId, REFUSAL_RULES.WRITE_BREAKS_HOOK);
    assert.notEqual(verdictFor(`${line}\n// a comment`).ruleId, REFUSAL_RULES.WRITE_BREAKS_HOOK);
  });

  it("reads only the added lines of a patch to a hook-control file", async () => {
    const { toChecks } = await import("../.claude/hooks/host-adapter.mjs");
    const { classifyWriteContent } = await import("../harness/global/core.mjs");
    const argsOf = (body) => toChecks("codex", "pre-tool", { tool_name: "apply_patch", tool_input: { input: `*** Begin Patch\n*** Update File: .claude/settings.json\n@@\n${body}\n*** End Patch\n` } })[0][1].toolCall.args;
    const removed = argsOf('-  "disableAllHooks": false,\n+  "model": "x",');
    assert.equal(classifyWriteContent(removed.file_path, ROOT, [removed.content]), null);
    const added = argsOf('-  "model": "x",\n+  "disableAllHooks": true,');
    assert.equal(classifyWriteContent(added.file_path, ROOT, [added.content])?.ruleId, REFUSAL_RULES.HOOKS_DISABLE);
  });

  it("resolves an ambiguous Antigravity replacement inside StartLine–EndLine", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "startline-"));
    try {
      const file = path.join(dir, "f.mjs");
      writeFileSync(file, "a\nb\na\n");
      assert.equal(prospectiveWriteText(file, { TargetContent: "a", ReplacementContent: "c", StartLine: 3, EndLine: 3 }), "a\nb\nc\n");
      assert.equal(prospectiveWriteText(file, { TargetContent: "a", ReplacementContent: "c" }), null);
      assert.equal(prospectiveWriteText(file, { TargetContent: "a", ReplacementContent: "c", StartLine: 1, EndLine: 3 }), null);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("hides host processes from the sandbox where a private /proc can be mounted", async () => {
    const { runInSandbox, sandboxCapabilities } = await import("../scripts/sandbox-run.mjs");
    const caps = sandboxCapabilities();
    if (!caps.mountProc) return; // macOS, Windows and hosts without user namespaces: nothing to mount
    const count = "console.log(require('node:fs').readdirSync('/proc').filter((n) => /^\\d+$/.test(n)).length)";
    const r = runInSandbox([process.execPath, "-e", count], { root: ROOT, noNetIfSupported: true, timeout: 20_000 });
    assert.ok(Number(r.stdout.trim()) > 0 && Number(r.stdout.trim()) < 10, `${r.stdout} ${r.stderr}`);
  });

  it("approves a test removal only through a dated DECISIONS entry that names the file", async () => {
    const { decisionApproves } = await import("../scripts/floor-guard.mjs");
    const file = "tests/a.test.mjs";
    assert.equal(decisionApproves(`- stray note about \`${file}\`\n`, file), false);
    assert.equal(decisionApproves(`## 2026-12-07 — Drop a check\n\n- **Decision:** remove \`${file}\`.\n`, file), true);
    assert.equal(decisionApproves(`## 2026-12-07 — Other\n\n- **Decision:** remove \`tests/b.test.mjs\`.\n`, file), false);
  });

  it("zcode.json covers MultiEdit, Monitor and PowerShell and keeps after-bash a sensor", () => {
    const events = JSON.parse(readFileSync(path.join(ROOT, "zcode.json"), "utf8")).hooks.events;
    const covers = (list, tool) => list.some((g) => new RegExp(g.matcher).test(tool));
    for (const tool of ["Edit", "MultiEdit", "Write", "ApplyPatch"]) assert.ok(covers(events.PreToolUse, tool), tool);
    for (const tool of ["Bash", "Monitor", "PowerShell"]) assert.ok(covers(events.PreToolUse, tool) && covers(events.PostToolUse, tool), tool);
    const afterBash = events.PostToolUse.flatMap((g) => g.hooks).find((h) => h.command.includes("after-bash.mjs"));
    assert.match(afterBash.command, /--sensor-only/);
  });

  it("the global hooks refuse a line-printing Grep over a tree that holds secrets", async () => {
    const { handle } = await import("../harness/global/claude-global.mjs");
    const dir = mkdtempSync(path.join(os.tmpdir(), "grep-tree-"));
    try {
      mkdirSync(path.join(dir, "sub"));
      writeFileSync(path.join(dir, "sub", ".env.local"), "PLACEHOLDER=1\n");
      const lines = handle("guard-read", { cwd: dir, tool_name: "Grep", tool_input: { pattern: "P", output_mode: "content" } });
      assert.equal(lines.hookSpecificOutput?.permissionDecision, "deny");
      assert.deepEqual(handle("guard-read", { cwd: dir, tool_name: "Grep", tool_input: { pattern: "P", output_mode: "files_with_matches" } }), {});
      assert.deepEqual(handle("guard-read", { cwd: dir, tool_name: "Grep", tool_input: { pattern: "P", output_mode: "content", glob: "*.js" } }), {});
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rules-check keeps the harness package version equal to harness/global/VERSION", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "version-rule-"));
    try {
      mkdirSync(path.join(dir, "harness", "global"), { recursive: true });
      writeFileSync(path.join(dir, "harness", "global", "VERSION"), "5.5.0\n");
      const rule = () => createUniversalChecks(dir).find((c) => c.name.startsWith("package.json version"));
      writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "universal-oo-harness", version: "5.4.0" }));
      assert.match(String(rule().run()), /5\.4\.0.*5\.5\.0/);
      writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "universal-oo-harness", version: "5.5.0" }));
      assert.equal(rule().run(), null);
      writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "an-adopting-project", version: "1.0.0" }));
      assert.equal(rule().run(), null, "an adopting project keeps its own version");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Wave 1 (2026-12-08): model-controlled sandbox timeout and opt-in procedural skills", () => {
  it("forwards Bash tool_input.timeout > 60s into sandbox-run --timeout=<ms> (clamped to 3,600,000 ms)", async () => {
    const { decide: decideBash } = await import("../.claude/hooks/guard-bash.mjs");
    const { classifyCommandRefusal, powerShellSandboxRewrite } = await import("../harness/global/core.mjs");

    const def = decideBash({ tool_name: "Bash", tool_input: { command: "node .scratch/job.mjs" } }, ROOT);
    assert.equal(def.decision, "sandbox");
    assert.doesNotMatch(def.wrappedCommand, /--timeout=/);

    const short = decideBash({ tool_name: "Bash", tool_input: { command: "node .scratch/job.mjs", timeout: 45_000 } }, ROOT);
    assert.doesNotMatch(short.wrappedCommand, /--timeout=/);

    const long = decideBash({ tool_name: "Bash", tool_input: { command: "node .scratch/job.mjs", timeout: 300_000 } }, ROOT);
    assert.equal(long.decision, "sandbox");
    assert.match(long.wrappedCommand, /--no-net-if-supported --timeout=300000 -- node \.scratch\/job\.mjs$/);

    const clamped = decideBash({ tool_name: "Bash", tool_input: { command: "node .scratch/job.mjs", timeout: 9_999_999 } }, ROOT);
    assert.match(clamped.wrappedCommand, /--timeout=3600000 -- /);

    const ps = powerShellSandboxRewrite("node .scratch/job.mjs", long.wrappedCommand, "linux");
    assert.match(String(ps), /--no-net-if-supported --timeout=300000 pwsh -NoProfile/);

    assert.equal(classifyCommandRefusal("node scripts/sandbox-run.mjs --no-net-if-supported --timeout=180000 -- true", { root: ROOT }), null);
    assert.equal(classifyCommandRefusal("node scripts/sandbox-run.mjs --timeout 120000 -- true", { root: ROOT }), null);
    assert.equal(classifyCommandRefusal("node scripts/sandbox-run.mjs --timeout=500 -- true", { root: ROOT })?.ruleId, REFUSAL_RULES.SANDBOX_FLAGS_INVALID);
    assert.equal(classifyCommandRefusal("node scripts/sandbox-run.mjs --timeout=9999999 -- true", { root: ROOT })?.ruleId, REFUSAL_RULES.SANDBOX_FLAGS_INVALID);
  });

  it("sandbox-run CLI accepts valid --timeout and rejects out-of-range values with exit 2", () => {
    const ok = spawnSync(process.execPath, ["scripts/sandbox-run.mjs", "--timeout=5000", "--", process.execPath, "-e", "process.exit(0)"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(ok.status, 0, ok.stderr);
    const bad = spawnSync(process.execPath, ["scripts/sandbox-run.mjs", "--timeout=100", "--", "true"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(bad.status, 2);
    assert.match(bad.stderr, /invalid --timeout/);
  });

  it("every project skill is opt-in (disable-model-invocation: true) so frontier models are not caged by preset checklists", () => {
    const skillsDir = path.join(ROOT, ".agents", "skills");
    for (const entry of readdirSync(skillsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const md = readFileSync(path.join(skillsDir, entry.name, "SKILL.md"), "utf8");
      assert.match(md, /^disable-model-invocation:\s*true\s*$/m, `${entry.name}/SKILL.md should have disable-model-invocation: true`);
    }
  });
});

describe("Wave 2 (2026-12-09): private sandbox cache, parallel verify process-group cleanup, Stop budgets", () => {
  it("caches sandboxCapabilities in private AGENT_HARNESS_HOME/cache and rejects symlinked or world-writable cache files", async () => {
    const { sandboxCapabilities } = await import("../scripts/sandbox-run.mjs");
    await withHarnessHome(async (home) => {
      const live = sandboxCapabilities({ noCache: true });
      const cacheFile = path.join(home, "cache", "sandbox-caps-v2.json");
      assert.equal(existsSync(cacheFile), true, "cache file written in private harness home");
      const t0 = performance.now();
      const cached = sandboxCapabilities();
      const ms = performance.now() - t0;
      assert.equal(cached.mechanism, live.mechanism);
      assert.ok(ms < 30, `cached capability lookup took ${ms.toFixed(1)} ms`);

      if (process.platform !== "win32") {
        // World-writable cache file must be untrusted and bypassed (re-probed cleanly).
        const { chmodSync } = await import("node:fs");
        const tampered = JSON.parse(readFileSync(cacheFile, "utf8"));
        tampered.caps.abi = 999;
        writeFileSync(cacheFile, JSON.stringify(tampered));
        chmodSync(cacheFile, 0o666);
        const reprobed = sandboxCapabilities();
        assert.notEqual(reprobed.abi, 999, "world-writable cache file must not be trusted");

        // Symlinked cache file must be rejected.
        const outside = path.join(os.tmpdir(), `fake-caps-${process.pid}.json`);
        try {
          writeFileSync(outside, JSON.stringify(tampered), { mode: 0o600 });
          rmSync(cacheFile, { force: true });
          symlinkSync(outside, cacheFile);
          assert.notEqual(sandboxCapabilities().abi, 999, "symlinked cache file must not be trusted");
        } finally {
          rmSync(outside, { force: true });
        }
      }
    });
  });

  it("runVerify runs independent checks concurrently and kills timed-out child process groups", async () => {
    const pidFile = path.join(os.tmpdir(), `verify-orphan-${process.pid}-${Date.now()}.pid`);
    const { dir } = tempRepo({
      "package.json": JSON.stringify({
        scripts: {
          test: `node -e "const {spawn}=require('node:child_process'),fs=require('node:fs');const c=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'});fs.writeFileSync(${JSON.stringify(pidFile)},String(c.pid));setInterval(()=>{},1000);"`,
        },
      }),
      "scripts/rules-check.mjs": 'console.log("rules ok");\n',
      "a.mjs": "export const a = 1;\n",
    });
    try {
      await withHarnessHome(async () => {
        writeFileSync(path.join(dir, "a.mjs"), "export const a = 2;\n");
        const r = await runVerify(dir, { cache: false, timeoutMs: 800 });
        assert.equal(r.green, false);
        assert.deepEqual(r.checks.map((c) => c.name), ["rules", "tests"], "CHECKS order preserved");
        assert.equal(r.checks[0].ok, true);
        assert.equal(r.checks[1].ok, false);
        if (process.platform !== "win32" && existsSync(pidFile)) {
          const grandChildPid = Number(readFileSync(pidFile, "utf8").trim());
          await new Promise((res) => setTimeout(res, 150));
          let alive = false;
          try { process.kill(grandChildPid, 0); alive = true; } catch {}
          assert.equal(alive, false, "grandchild process in group must be killed on verify timeout");
        }
      });
    } finally {
      rmSync(pidFile, { force: true });
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("Antigravity and ZCode Stop hooks allocate 180s budget with --verify-timeout=165", () => {
    const agyStop = JSON.parse(readFileSync(path.join(ROOT, ".agents", "hooks.json"), "utf8"))["harness-stop"].Stop[0];
    assert.equal(agyStop.timeout, 180);
    assert.match(agyStop.command, /--verify-timeout=165/);
    const zStop = JSON.parse(readFileSync(path.join(ROOT, "zcode.json"), "utf8")).hooks.events.Stop[0].hooks[0];
    assert.equal(zStop.timeout, 180);
    assert.match(zStop.command, /--verify-timeout=165/);
  });
});

describe("Wave 3 (2026-12-09): private /run AF_UNIX isolation, capset(0) drop, cross-host guard-agent, and guard-mcp", () => {
  it("hides host AF_UNIX sockets in /run while preserving 0o444 read-only locks after capset(0)", async () => {
    const { runInSandbox, sandboxCapabilities } = await import("../scripts/sandbox-run.mjs");
    const caps = sandboxCapabilities();
    if (!caps.mountProc || !caps.hasPython3) return;
    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-runmask-"));
    try {
      mkdirSync(path.join(ws, "docs"));
      writeFileSync(path.join(ws, "docs", "PROTECTED.txt"), "LOCKED.md\ndocs/PROTECTED.txt\n");
      writeFileSync(path.join(ws, "LOCKED.md"), "intact\n");
      const probe = [
        "const fs = require('node:fs'), path = require('node:path');",
        "function socks(dir, d = 0) {",
        "  if (d > 3) return [];",
        "  let out = [];",
        "  try {",
        "    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {",
        "      const p = path.join(dir, e.name);",
        "      if (e.isSocket()) out.push(p);",
        "      else if (e.isDirectory()) out.push(...socks(p, d + 1));",
        "    }",
        "  } catch {}",
        "  return out;",
        "}",
        "const target = ['LOCKED', '.md'].join('');",
        "let writeBlocked = false;",
        "try { fs.openSync(target, 'w'); } catch { writeBlocked = true; }",
        "console.log(JSON.stringify({ sockets: socks('/run'), writeBlocked }));",
      ].join("");
      const r = runInSandbox([process.execPath, "-e", probe], { root: ws, noNetIfSupported: true, timeout: 20_000 });
      assert.equal(r.status, 0, r.stderr);
      const out = JSON.parse(r.stdout.trim().split("\n").pop());
      assert.deepEqual(out.sockets, [], "no host AF_UNIX sockets visible under /run");
      assert.equal(out.writeBlocked, true, "0o444/Landlock read-only lock still holds after capset(0)");
      assert.equal(readFileSync(path.join(ws, "LOCKED.md"), "utf8"), "intact\n");
    } finally {
      rmSync(ws, { recursive: true, force: true });
    }
  });

  it("counts Antigravity invoke_subagent batches and enforces sub-agent limits across Antigravity, Cursor and Codex", async () => {
    const { handle } = await import("../.claude/hooks/agy-adapter.mjs");
    const { decideHost } = await import("../.claude/hooks/host-adapter.mjs");
    await withHarnessHome(async () => {
      const conv = "wave3-batch-session";
      const batch3 = JSON.stringify({
        conversationId: conv,
        toolCall: {
          name: "invoke_subagent",
          args: {
            Subagents: [
              { TypeName: "flash-explorer", Role: "Explorer 1", Prompt: "p1" },
              { TypeName: "flash-explorer", Role: "Explorer 2", Prompt: "p2" },
              { TypeName: "flash-explorer", Role: "Explorer 3", Prompt: "p3" },
            ],
          },
        },
      });
      const batch2 = JSON.stringify({
        conversationId: conv,
        toolCall: {
          name: "invoke_subagent",
          args: {
            Subagents: [
              { TypeName: "flash-worker", Role: "Worker 1", Prompt: "p4" },
              { TypeName: "flash-worker", Role: "Worker 2", Prompt: "p5" },
            ],
          },
        },
      });
      assert.equal(handle("guard-agent", batch3).decision, "allow", "first batch of 3 fits within limit 4");
      const over = handle("guard-agent", batch2);
      assert.equal(over.decision, "deny", "3 + 2 exceeds limit 4");
      assert.match(over.reason, /started 3 sub-agents and requested 2 more/);

      // Cursor subagentStart + Codex pre-tool share the session limit
      const hostConv = "wave3-host-subagents";
      for (let i = 0; i < 4; i++) {
        const res = i % 2 === 0
          ? decideHost("cursor", "subagentStart", JSON.stringify({ conversation_id: hostConv, subagent_type: "explorer", prompt: `step ${i}` }))
          : decideHost("codex", "pre-tool", JSON.stringify({ session_id: hostConv, tool_name: "spawn_agent", tool_input: { description: `step ${i}` } }));
        assert.equal(res.allow, true, `host subagent ${i + 1}`);
      }
      const fifth = decideHost("cursor", "subagentStart", JSON.stringify({ conversation_id: hostConv, subagent_type: "explorer", prompt: "step 5" }));
      assert.ok(fifth.deny, "5th host sub-agent refused");
      assert.match(fifth.deny, /HARNESS_MAX_SUBAGENTS/);
    });
  });

  it("guard-mcp refuses secret paths, inline tokens, SSRF and unapproved writes while allowing clean and remote repo calls", async () => {
    const { decide: decideMcp, evaluate: evaluateMcp } = await import("../.claude/hooks/guard-mcp.mjs");
    const { handle } = await import("../.claude/hooks/agy-adapter.mjs");
    const { decideHost } = await import("../.claude/hooks/host-adapter.mjs");

    // Clean calls (including remote GitHub owner/repo path mutations) pass silently
    assert.equal(decideMcp({ tool_name: "mcp__docs__search", tool_input: { query: "Node 24 compile cache", url: "https://nodejs.org/api/module.html" } }, ROOT).decision, "allow");
    assert.equal(decideMcp({ tool_name: "mcp__github__create_or_update_file", tool_input: { owner: "octocat", repo: "hello-world", path: "AGENTS.md", content: "hi" } }, ROOT, { hasDecision: false }).decision, "allow");
    assert.deepEqual(evaluateMcp({ tool_name: "mcp__docs__search", tool_input: { query: "ok" } }, ROOT, { audit: false }).output, {});

    // Secret path & file:// URL
    assert.equal(decideMcp({ tool_name: "mcp__fs__read_file", tool_input: { path: ".env.production" } }, ROOT).ruleId, REFUSAL_RULES.SECRET_FILE_READ);
    assert.equal(decideMcp({ tool_name: "mcp__browser__open", tool_input: { url: "file:///home/user/.ssh/id_ed25519" } }, ROOT).ruleId, REFUSAL_RULES.SECRET_FILE_READ);

    // Inline API keys / tokens / private keys (built synthetically so no literal token appears in source)
    const fakeAnthropic = `sk-ant-${"a".repeat(28)}`;
    const fakePem = `-----BEGIN ${"RSA PRIVATE"} KEY-----\nMII...`;
    assert.equal(decideMcp({ tool_name: "mcp__http__post", tool_input: { body: fakeAnthropic } }, ROOT).ruleId, REFUSAL_RULES.MCP_SECRET_EXPOSURE);
    assert.equal(decideMcp({ tool_name: "mcp__notes__save", tool_input: { text: fakePem } }, ROOT).ruleId, REFUSAL_RULES.MCP_SECRET_EXPOSURE);

    // Cloud metadata & loopback SSRF (with numeric IP normalization via new URL)
    assert.equal(decideMcp({ tool_name: "mcp__fetch__get", tool_input: { url: "http://169.254.169.254/latest/meta-data/" } }, ROOT).ruleId, REFUSAL_RULES.MCP_SSRF_TARGET);
    assert.equal(decideMcp({ tool_name: "mcp__fetch__get", tool_input: { url: "http://0xa9fea9fe/latest/meta-data/" } }, ROOT).ruleId, REFUSAL_RULES.MCP_SSRF_TARGET);
    assert.equal(decideMcp({ tool_name: "mcp__fetch__get", tool_input: { url: "http://127.0.0.1:8080/admin" } }, ROOT, { allowLocal: false }).ruleId, REFUSAL_RULES.MCP_SSRF_TARGET);
    assert.equal(decideMcp({ tool_name: "mcp__fetch__get", tool_input: { url: "http://127.0.0.1:8080/health" } }, ROOT, { allowLocal: true }).decision, "allow");

    // Local mutating MCP tool targeting outside workspace or unapproved protected file
    assert.equal(decideMcp({ tool_name: "mcp__filesystem__write_file", tool_input: { path: "../outside.txt", content: "x" } }, ROOT, { hasDecision: false }).ruleId, REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE);
    assert.equal(decideMcp({ tool_name: "mcp__filesystem__write_file", tool_input: { path: "AGENTS.md", content: "x" } }, ROOT, { hasDecision: false }).ruleId, REFUSAL_RULES.WRITE_PROTECTED_NO_DECISION);

    // Host adapters route MCP calls to guard-mcp
    assert.equal(handle("guard-mcp", JSON.stringify({ toolCall: { name: "mcp__fetch__get", args: { url: "http://169.254.169.254/" } } })).decision, "deny");
    assert.ok(decideHost("cursor", "beforeMCPExecution", JSON.stringify({ tool_name: "read_file", parameters: { path: ".env" } })).deny);
    assert.ok(decideHost("codex", "pre-tool", JSON.stringify({ tool_name: "mcp__fs__read", tool_input: { path: ".env" } })).deny);
    assert.equal(decideHost("cursor", "beforeMCPExecution", JSON.stringify({ tool_name: "search", parameters: { query: "clean" } })).allow, true);
  });
});

describe("Wave 4 (2026-12-09): skills-lock SHA-256 digests, CycloneDX SBOM, and SHA-pinned nightly security workflow", () => {
  it("verifies LF-normalized SHA-256 digests in skills-lock.json and catches tampered SKILL.md files", async () => {
    const { linkAgentSkills, skillDigest, verifySkillsLock } = await import("../scripts/link-agent-skills.mjs");
    assert.equal(skillDigest("line1\r\nline2\r\n"), skillDigest("line1\nline2\n"), "CRLF and LF produce identical digests");
    assert.equal(verifySkillsLock(ROOT).ok, true);

    const tmp = mkdtempSync(path.join(os.tmpdir(), "skills-lock-w4-"));
    try {
      mkdirSync(path.join(tmp, ".agents", "skills", "demo-skill"), { recursive: true });
      writeFileSync(path.join(tmp, ".agents", "skills", "demo-skill", "SKILL.md"), "---\nname: demo-skill\ndisable-model-invocation: true\n---\n# Demo\n", "utf8");
      const updated = linkAgentSkills(tmp, { updateLock: true, quiet: true });
      assert.equal(updated.ok, true);
      assert.equal(verifySkillsLock(tmp).ok, true);

      // Tamper with SKILL.md without updating lock -> both verifySkillsLock, linkAgentSkills and rules-check fail
      writeFileSync(path.join(tmp, ".agents", "skills", "demo-skill", "SKILL.md"), "---\nname: demo-skill\n---\n# Tampered\n", "utf8");
      assert.equal(verifySkillsLock(tmp).ok, false);
      assert.equal(linkAgentSkills(tmp, { quiet: true }).ok, false);
      const rule = createUniversalChecks(tmp).find((c) => c.name === "skills-lock.json digests match every skill SKILL.md");
      assert.match(String(rule.run()), /digest mismatch/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("generates a deterministic CycloneDX 1.5 JSON SBOM covering harness/, .claude/hooks/, and scripts/", async () => {
    const { generateSbom } = await import("../scripts/generate-sbom.mjs");
    const sbomA = generateSbom(ROOT);
    const sbomB = generateSbom(ROOT);
    assert.equal(sbomA.bomFormat, "CycloneDX");
    assert.equal(sbomA.specVersion, "1.5");
    assert.equal(sbomA.serialNumber, sbomB.serialNumber, "deterministic serialNumber across runs");
    const names = new Set(sbomA.components.map((c) => c.name));
    for (const mustHave of ["harness/global/core.mjs", ".claude/hooks/guard-mcp.mjs", "scripts/sandbox-run.mjs", "scripts/generate-sbom.mjs"]) {
      assert.equal(names.has(mustHave), true, `SBOM includes ${mustHave}`);
    }
    for (const c of sbomA.components) {
      assert.equal(c.hashes[0].alg, "SHA-256");
      assert.match(c.hashes[0].content, /^[0-9a-f]{64}$/);
    }
  });

  it("pins every GitHub Action in ci.yml and nightly-security.yml to a 40-char commit SHA with read-only default permissions", () => {
    for (const rel of [".github/workflows/ci.yml", ".github/workflows/nightly-security.yml"]) {
      const yml = readFileSync(path.join(ROOT, rel), "utf8");
      assert.match(yml, /^permissions:\s*\n\s+contents:\s*read\b/m, `${rel} sets top-level contents: read`);
      const uses = [...yml.matchAll(/^\s*-\s*uses:\s*([^\s#]+)/gm)].map((m) => m[1]);
      assert.ok(uses.length > 0, `${rel} has uses steps`);
      for (const u of uses) {
        assert.match(u, /^[^@\s]+@[0-9a-f]{40}$/, `${rel}: '${u}' must be pinned to a 40-char commit SHA`);
      }
    }
  });
});



