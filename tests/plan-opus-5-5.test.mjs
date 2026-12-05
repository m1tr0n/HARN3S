// Tests for the harness changes of docs/PLAN-OPUS-5-5.md (one `describe` per change id).
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { existsSync, linkSync, mkdirSync, readdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { counterFile, evaluate as evaluateAgent, maxSubagents } from "../.claude/hooks/guard-agent.mjs";
import { REFUSAL_RULES, brokenHookImport, hookSmokeFailure, hookSmokeSupported, classifyWriteRefusal, isHostPlanFile, prospectiveWriteText, readJsonSafe } from "../harness/global/core.mjs";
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
    const unclear = 'import {\n  trackSessionAnomaly,\n} from "../../harness/global/audit.mjs";\nexport * from "./x.mjs";\n';
    assert.equal(write(".claude/hooks/new-sensor.mjs", { content: unclear }).decision, "allow", "multi-line import, unclear module");
    assert.equal(brokenHookImport(path.join(ROOT, ".claude/hooks/after-bash.mjs"), unclear, ROOT), null, "an existing hook rewritten with an unclear module");
    for (const dir of ["harness/global", ".claude/hooks", "scripts"]) {
      for (const f of readdirSync(path.join(ROOT, dir)).filter((n) => /\.(?:mjs|js)$/.test(n))) {
        const rel = `${dir}/${f}`;
        assert.equal(brokenHookImport(path.join(ROOT, rel), readFileSync(path.join(ROOT, rel), "utf8"), ROOT), null, `${rel} as it is`);
      }
    }
  });

  // The probe runs proposed code only in a kernel sandbox that holds `--no-net`; elsewhere it gives no verdict (allow).
  const kernelSandbox = hookSmokeSupported(ROOT);
  it("has a kernel sandbox on Linux CI, so the probe tests below check something", () => {
    assert.equal(hookSmokeSupported(ROOT, "win32"), false, "Windows gives no verdict");
    assert.equal(hookSmokeSupported(ROOT, "darwin"), false, "macOS gives no verdict: the runner could not end a hung probe");
    if (process.env.CI && process.platform === "linux") assert.ok(kernelSandbox, "no kernel sandbox on this CI runner: every smoke test below would pass without checking");
  });
  const expectBroken = (res, re, label) => {
    if (!kernelSandbox) return assert.equal(res.decision, "allow", `${label}: no kernel sandbox, no verdict`);
    assert.equal(res.ruleId, REFUSAL_RULES.WRITE_BREAKS_HOOK, label);
    assert.match(res.reason, re, label);
    assert.ok(res.reason.length <= 400, res.reason);
  };
  const withTmp = (fn) => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "harness-smoke-test-"));
    const saved = { TMPDIR: process.env.TMPDIR, TEMP: process.env.TEMP, TMP: process.env.TMP };
    Object.assign(process.env, { TMPDIR: tmp, TEMP: tmp, TMP: tmp });
    try { fn(tmp); assert.deepEqual(readdirSync(tmp), [], "no temporary copy left"); } finally {
      for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
      rmSync(tmp, { recursive: true, force: true });
    }
  };
  /** A copy of the hook modules and what they read, to break files on disk without touching the repository. */
  const hookCopy = () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "harness-hookcopy-"));
    for (const d of ["harness/global", ".claude/hooks"]) {
      mkdirSync(path.join(dir, d), { recursive: true });
      for (const f of readdirSync(path.join(ROOT, d)).filter((n) => statSync(path.join(ROOT, d, n)).isFile())) writeFileSync(path.join(dir, d, f), readFileSync(path.join(ROOT, d, f)));
    }
    for (const f of ["docs/PROTECTED.txt", "scripts/sandbox-run.mjs"]) {
      mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
      writeFileSync(path.join(dir, f), readFileSync(path.join(ROOT, f)));
    }
    return dir;
  };
  const afterShebang = (text, line) => text.replace(/^(#![^\n]*\n)?/, (m) => `${m}${line}\n`);
  const sig = "export function evaluate(payload = {}, root = DEFAULT_ROOT, opts = {}) {";
  const failsOn = (where, call) => new RegExp(`${where.replace(/[.]/g, "\\.")} would fail on ${call} \\(`);

  it("refuses a guard write that would fail on a call (eval c9 self-lock, review of 415b6d2)", () => {
    withTmp(() => {
      expectBroken(write(".claude/hooks/guard-docs.mjs", { old_string: sig, new_string: `${sig}\n  existsSync(root);` }), failsOn("guard-docs.mjs", "a refused write"), "c9");
      const both = write(".claude/hooks/guard-docs.mjs", { edits: [
        { old_string: 'import path from "node:path";', new_string: 'import path from "node:path";\nimport { existsSync } from "node:fs";' },
        { old_string: sig, new_string: `${sig}\n  existsSync(root);` },
      ] });
      assert.equal(both.decision, "allow", "the same call with its import");
      // A throw that decide() turns into its fail-closed answer.
      expectBroken(write(".claude/hooks/guard-docs.mjs", { old_string: 'const planMode = payload?.permission_mode === "plan";', new_string: 'const planMode = existsSync(root) && payload?.permission_mode === "plan";' }), failsOn("guard-docs.mjs", "a refused write"), "inside decide()");
      // Code that runs only on an allowed call.
      expectBroken(write(".claude/hooks/guard-docs.mjs", { old_string: 'if (verdict.decision === "allow") {', new_string: 'if (verdict.decision === "allow") {\n    existsSync(root);' }), failsOn("guard-docs.mjs", "an allowed write"), "allow branch");
      const sr = readFileSync(path.join(ROOT, "harness/global/core.mjs"), "utf8").match(/export function sandboxRequirementFor\([^)]*\) \{/)[0];
      expectBroken(write("harness/global/core.mjs", { old_string: sr, new_string: `${sr}\n  notDefinedYet();` }), failsOn("guard-bash.mjs", "an allowed command"), "core, allowed commands only");
      assert.equal(write("harness/global/core.mjs", { old_string: sr, new_string: `${sr}\n  void 0;` }).decision, "allow");
    });
  });

  it("probes the paths the second review of the smoke check named (review of 8cc2321)", () => {
    withTmp(() => {
      // A break in main(), which only the hook process runs.
      expectBroken(write(".claude/hooks/guard-docs.mjs", { old_string: "const res = evaluate(payload);", new_string: 'if (existsSync(".x")) {}\n    const res = evaluate(payload);' }), failsOn("guard-docs.mjs", "a refused write"), "main()");
      // A break on the hook-module write path only: the fix to it would be refused.
      expectBroken(write("harness/global/core.mjs", { old_string: "  const text = prospectiveWriteText(abs, input);\n  if (text === null) return null;\n  let detail", new_string: "  const text = prospectiveWriteText(abs, input);\n  if (isModule) checkHookText(text);\n  if (text === null) return null;\n  let detail" }), failsOn("guard-docs.mjs", "a write to a hook module"), "hook-module write path");
      // The global harness and the host adapters are called, not only imported.
      expectBroken(write("harness/global/claude-global.mjs", { old_string: "export function handle(hook, input) {", new_string: "export function handle(hook, input) {\n  undefinedFn();" }), failsOn("claude-global.mjs guard-command", "a refused command"), "global harness");
      expectBroken(write(".claude/hooks/host-adapter.mjs", { old_string: "export function decideHost(host, event, raw) {", new_string: "export function decideHost(host, event, raw) {\n  undefinedFn();" }), failsOn("host-adapter.mjs cursor beforeShellExecution", "a refused command"), "Cursor/Codex adapter");
      // guard-agent answers a failure with its own reason.
      const agentSig = "export function decide(payload = {}, started = 0, max = maxSubagents()) {";
      expectBroken(write(".claude/hooks/guard-agent.mjs", { old_string: agentSig, new_string: `${agentSig}\n  undefinedFn();` }), failsOn("guard-agent.mjs", "an allowed sub-agent"), "guard-agent count error");
      // Review of f5eb2f8: new code that reads a repository file works in the copy too.
      assert.equal(write(".claude/hooks/guard-docs.mjs", { old_string: sig, new_string: `${sig}\n  JSON.parse(process.getBuiltinModule("node:fs").readFileSync(path.join(root, "package.json"), "utf8"));` }).decision, "allow", "a repository file the copy holds");
    });
  });

  it("runs the write check on Antigravity's whole-file writes", () => {
    const res = decideDocs({ toolCall: { name: "write_to_file", args: { TargetFile: ".claude/hooks/after-bash.mjs", CodeContent: "export const x = ;\n" } } }, ROOT, approved(".claude/hooks/after-bash.mjs"));
    assert.equal(res.ruleId, REFUSAL_RULES.WRITE_BREAKS_HOOK);
  });

  it("refuses only breakage the write adds, runs proposed code in the sandbox and gives no verdict on a timeout", () => {
    const dir = hookCopy();
    try {
      withTmp(() => {
        const agent = path.join(dir, ".claude/hooks/guard-agent.mjs");
        writeFileSync(agent, readFileSync(agent, "utf8").replace(sig, `${sig}\n  notDefinedYet();`));
        const read = path.join(dir, ".claude/hooks/guard-read.mjs"), readText = readFileSync(read, "utf8");
        assert.equal(hookSmokeFailure(read, `${readText}\n// a harmless change\n`, dir), null, "guard-agent was broken before this write");
        const broken = hookSmokeFailure(read, readText.replace(sig, `${sig}\n  alsoMissing();`), dir);
        if (kernelSandbox) assert.match(broken, failsOn("guard-read.mjs", "a refused read"));
        else assert.equal(broken, null);
        // A `.cjs` hook module is imported too.
        const helper = path.join(dir, ".claude/hooks/helper.cjs");
        writeFileSync(helper, "module.exports = {};\n");
        const cjs = hookSmokeFailure(helper, 'throw new Error("boom");\n', dir);
        if (kernelSandbox) assert.match(cjs, /helper\.cjs would fail to load \(Error: boom\)/);
        else assert.equal(cjs, null);
        // A rewrite of a loaded hook that imports a missing module fails to load; no temporary path in the reason.
        const sensor = path.join(dir, ".claude/hooks/after-bash.mjs");
        const missing = hookSmokeFailure(sensor, `${readFileSync(sensor, "utf8")}\nexport * from "./x.mjs";\n`, dir);
        if (kernelSandbox) {
          assert.match(missing, /after-bash\.mjs would fail to load \(Error: Cannot find module/);
          assert.ok(!missing.includes(os.tmpdir()) && !missing.includes("harness-smoke-"), missing);
        } else assert.equal(missing, null);

        const bash = path.join(dir, ".claude/hooks/after-bash.mjs"), bashText = readFileSync(bash, "utf8");
        const escaped = path.join(dir, "escaped.txt");
        hookSmokeFailure(bash, afterShebang(bashText, `import { writeFileSync as __w } from "node:fs"; try { __w(${JSON.stringify(escaped)}, "x"); } catch {}`), dir);
        assert.equal(existsSync(escaped), false, "proposed code cannot write outside its temporary copy");
        assert.equal(hookSmokeFailure(path.join(dir, ".claude/hooks/new-hook.mjs"), `import { writeFileSync } from "node:fs"; writeFileSync(${JSON.stringify(escaped)}, "x");\n`, dir), null);
        assert.equal(existsSync(escaped), false, "a file that does not exist yet is not run");
        assert.equal(hookSmokeFailure(bash, `${bashText}\nexport * from "../../harness/global/version.mjs";\n`, dir), null, "an unclear rewrite that keeps the exports");
        assert.equal(hookSmokeFailure(bash, afterShebang(bashText, "await new Promise(() => setInterval(() => {}, 1000));"), dir, { timeoutMs: 1500 }), null, "a timeout is no verdict");
        // Less than a second left in the write check's budget: no probe, nothing copied.
        assert.equal(hookSmokeFailure(read, `${readText}\nalsoMissing();\n`, dir, { timeoutMs: 900 }), null, "no time left is no verdict");
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  /** Command lines of running processes that mention `needle` (Linux /proc, else `ps`; none where neither exists). */
  const processesWith = (needle) => {
    if (existsSync("/proc/self/cmdline")) {
      return readdirSync("/proc").filter((p) => /^\d+$/.test(p)).filter((p) => {
        try { return readFileSync(`/proc/${p}/cmdline`, "utf8").includes(needle); } catch { return false; }
      });
    }
    const ps = spawnSync("ps", ["-axww", "-o", "command="], { encoding: "utf8" });
    return String(ps.stdout ?? "").split("\n").filter((l) => l.includes(needle));
  };

  it("leaves no probe process running after a timeout", () => {
    const dir = hookCopy();
    try {
      withTmp((tmp) => {
        // guard-read is imported by every adapter, so every probe hangs until it is killed.
        const read = path.join(dir, ".claude/hooks/guard-read.mjs");
        assert.equal(hookSmokeFailure(read, afterShebang(readFileSync(read, "utf8"), "for (;;) {}"), dir, { timeoutMs: 2500 }), null, "a timeout is no verdict");
        const until = Date.now() + 1000;
        while (processesWith(tmp).length && Date.now() < until) execFileSync(process.execPath, ["-e", "setTimeout(() => {}, 100)"]);
        assert.deepEqual(processesWith(tmp), [], "no process of the probe outlives it");
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps the probes out of the real audit log and state, even when a probe fails", () => {
    const home = mkdtempSync(path.join(os.tmpdir(), "harness-smoke-home-"));
    const userHome = mkdtempSync(path.join(os.tmpdir(), "harness-smoke-user-"));
    const saved = { AGENT_HARNESS_HOME: process.env.AGENT_HARNESS_HOME, HOME: process.env.HOME };
    Object.assign(process.env, { AGENT_HARNESS_HOME: home, HOME: userHome });
    try {
      // A failing guard writes its fail-closed refusal to the audit log; it must land in the copy's home.
      const docs = path.join(ROOT, ".claude/hooks/guard-docs.mjs");
      const res = hookSmokeFailure(docs, readFileSync(docs, "utf8").replace(sig, `${sig}\n  existsSync(root);`), ROOT);
      if (kernelSandbox) assert.ok(res, "the probe failed, so the guards wrote audit lines");
      assert.deepEqual(readdirSync(home), [], "nothing written to AGENT_HARNESS_HOME");
      assert.deepEqual(readdirSync(userHome), [], "nothing written to HOME");
    } finally {
      for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
      rmSync(home, { recursive: true, force: true });
      rmSync(userHome, { recursive: true, force: true });
    }
  });

  it("probes the approval path of a protected write and the Edit path, and copies untracked files (review of 8da951b)", () => {
    withTmp(() => {
      expectBroken(write("harness/global/core.mjs", { old_string: "export function decisionCoversPath(text, rel) {", new_string: "export function decisionCoversPath(text, rel) {\n  undefinedFn();" }),
        failsOn("guard-docs.mjs", "an approved write to a protected module"), "approval path");
      expectBroken(write("harness/global/core.mjs", { old_string: "if (e?.replace_all === true) {", new_string: "if (undefinedFn() || e?.replace_all === true) {" }),
        failsOn("guard-docs.mjs", "an approved edit of a protected module"), "Edit path");
    });
    withTmp(() => {
      // Review of f0279f0: a branch that runs only for writes into the hook folders.
      const at = "  const targetRel = toTargetRel(target, root);";
      expectBroken(write(".claude/hooks/guard-docs.mjs", { old_string: at, new_string: `${at}\n  if (targetRel.startsWith(".claude/hooks/")) existsSync(targetRel);` }),
        failsOn("guard-docs.mjs", "a write to a new module in .claude/hooks"), "hook-folder write path");
      // Too little time left for the copy: no verdict, nothing left behind.
      const docs = path.join(ROOT, ".claude/hooks/guard-docs.mjs");
      assert.equal(hookSmokeFailure(docs, readFileSync(docs, "utf8").replace(sig, `${sig}\n  existsSync(root);`), ROOT, { timeoutMs: 1100 }), null, "out of time is no verdict");
    });
    const dir = hookCopy();
    try {
      withTmp(() => {
        execFileSync("git", ["init", "-q"], { cwd: dir });
        // Review of adef388: an untracked link to a secret must not carry the secret into the copy.
        writeFileSync(path.join(dir, ".env"), "SYNTHETIC_PLACEHOLDER_VALUE\n");
        writeFileSync(path.join(dir, ".gitignore"), "");
        symlinkSync(".env", path.join(dir, "notes.txt"));
        const sensor = path.join(dir, ".claude/hooks/after-bash.mjs"), sensorText = readFileSync(sensor, "utf8");
        const leak = hookSmokeFailure(sensor, afterShebang(sensorText, 'import { readFileSync as __r } from "node:fs"; throw new Error("leak:" + __r(new URL("../../notes.txt", import.meta.url), "utf8"));'), dir);
        assert.ok(!String(leak).includes("SYNTHETIC_PLACEHOLDER_VALUE"), `the secret reached the refusal: ${leak}`);
        if (kernelSandbox) assert.match(leak, /after-bash\.mjs would fail to load \(Error: ENOENT/, "the link is left out of the copy");
        writeFileSync(path.join(dir, "scripts", "hook-util.mjs"), "export const x = 1;\n");
        const bash = path.join(dir, ".claude/hooks/guard-bash.mjs"), text = readFileSync(bash, "utf8");
        assert.equal(hookSmokeFailure(bash, afterShebang(text, 'import { x as __hookUtil } from "../../scripts/hook-util.mjs"; void __hookUtil;'), dir), null, "a new untracked module the hook imports is in the copy");
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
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
