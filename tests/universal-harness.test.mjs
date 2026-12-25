import "./helpers/isolated-home.mjs";
import { execFile, execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { promisify } from "node:util";
import { evaluate as evaluateAfterBash } from "../.claude/hooks/after-bash.mjs";
import { evaluate as evaluateAfterDocs } from "../.claude/hooks/after-docs.mjs";
import { decide as decideBash } from "../.claude/hooks/guard-bash.mjs";
import { decide as decideDocs } from "../.claude/hooks/guard-docs.mjs";
import { decide as decideRead } from "../.claude/hooks/guard-read.mjs";
import { evaluate as evaluateHandoff, writeStageCheckpoint } from "../.claude/hooks/handoff.mjs";
import { handle as handleAgyAdapter } from "../.claude/hooks/agy-adapter.mjs";
import { evaluate as evaluateStop } from "../.claude/hooks/stop-checks.mjs";
import { REFUSAL_RULES, classifyCommandRefusal, classifyWriteRefusal } from "../harness/global/core.mjs";
import { handle as handleClaudeGlobal, matcherCovers, projectHarness } from "../harness/global/claude-global.mjs";
import { runRedTeamBenchmark } from "../scripts/ab-benchmark.mjs";
import { adoptProject } from "../scripts/adopt.mjs";
import { scanBoyScoutHygiene, scanDiff } from "../scripts/floor-guard.mjs";
import { computeLatencyStats } from "../scripts/harness-metrics.mjs";
import { inspectRlmToc, partitionRlmChunks, searchRlmContext, sliceRlmLines } from "../scripts/rlm-slice.mjs";
import { runAllChecks } from "../scripts/rules-check.mjs";
import { claudeHooks } from "../scripts/install-global-harness.mjs";
import { compactSession } from "../scripts/session-compact.mjs";

const ROOT = process.cwd();

describe("Universal OO-Harness v5.4 sterile runtime", () => {
  it("enforces CQS decide() and REFUSAL_RULES perimeter guards", () => {
    assert.equal(Object.isFrozen(REFUSAL_RULES), true);
    assert.equal(classifyCommandRefusal("git reset --hard", { root: ROOT })?.ruleId, REFUSAL_RULES.GIT_RESET_HARD);
    assert.equal(classifyCommandRefusal("git status", { root: ROOT }), null);
    assert.equal(classifyWriteRefusal("../escape.txt", ROOT, { hasDecision: false })?.ruleId, REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE);
    assert.equal(decideBash({ tool_name: "Bash", tool_input: { command: "git add -u" } }, ROOT).decision, "deny");
    assert.equal(decideDocs({ tool_name: "Write", tool_input: { file_path: "AGENTS.md" } }, ROOT, { hasDecision: false }).decision, "deny");
    assert.equal(decideRead({ tool_name: "Read", tool_input: { file_path: ".env" } }, ROOT).decision, "deny");
    const agyRes = handleAgyAdapter("guard-bash", JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: "git reset --hard" } } }));
    assert.equal(agyRes.decision, "deny");
  });

  it("guards every Claude Code shell tool (Bash, Monitor, PowerShell), not only Bash", () => {
    const SHELL_TOOLS = ["Bash", "Monitor", "PowerShell"];
    for (const rel of [".claude/settings.json", "harness/templates/claude-settings.json"]) {
      const hooks = JSON.parse(readFileSync(path.join(ROOT, rel), "utf8")).hooks;
      for (const [event, script] of [["PreToolUse", "guard-bash.mjs"], ["PostToolUse", "after-bash.mjs"]]) {
        const groups = hooks[event].filter((g) => g.hooks.some((h) => h.command.includes(script)));
        assert.equal(groups.length, 1, `${rel} ${event} wires ${script} once`);
        for (const tool of SHELL_TOOLS) assert.ok(matcherCovers(groups[0].matcher, tool), `${rel} ${event} covers ${tool}`);
        assert.equal(matcherCovers(groups[0].matcher, "Read"), false);
      }
    }
    const globalMatcher = claudeHooks("/home/x/.agent-harness").PreToolUse.find((g) => g.hooks.some((h) => / guard-command\b/.test(h.command)))?.matcher;
    for (const tool of SHELL_TOOLS) assert.ok(matcherCovers(globalMatcher, tool), `global guard-command covers ${tool}`);

    // Monitor runs in the same POSIX shell as Bash: same refusals, same sandbox rewrite.
    assert.equal(decideBash({ tool_name: "Monitor", tool_input: { command: "tail -f log; git reset --hard" } }, ROOT).ruleId, REFUSAL_RULES.GIT_RESET_HARD);
    assert.equal(decideBash({ tool_name: "Monitor", tool_input: { command: "node /tmp/untrusted.mjs" } }, ROOT).decision, "sandbox");
    assert.equal(decideBash({ tool_name: "Monitor", tool_input: {} }, ROOT).decision, "allow");
    // PowerShell cannot run the POSIX sandbox wrapper. Fix 19: it gets `pwsh -EncodedCommand` under the
    // sandbox on Linux/macOS; on Windows (user-space sandbox only) it stays refused fail-closed.
    const ps = decideBash({ tool_name: "PowerShell", tool_input: { command: "node /tmp/untrusted.mjs" } }, ROOT);
    if (process.platform === "win32") {
      assert.equal(ps.decision, "deny");
      assert.equal(ps.ruleId, "SANDBOX_SHELL_UNSUPPORTED");
      assert.equal(ps.wrappedCommand, undefined);
    } else {
      assert.equal(ps.decision, "sandbox");
      assert.match(ps.wrappedCommand, /^node scripts\/sandbox-run\.mjs --no-net-if-supported pwsh -NoProfile -NonInteractive -EncodedCommand [A-Za-z0-9+/=]+$/);
      assert.doesNotMatch(ps.wrappedCommand, / -- /, "no `--`: PowerShell versions pass it on differently");
    }
    assert.equal(decideBash({ tool_name: "PowerShell", tool_input: { command: "Get-Content .env" } }, ROOT).decision, "deny");
    assert.equal(decideBash({ tool_name: "PowerShell", tool_input: { command: "git status" } }, ROOT).decision, "allow");

    // Global layer: a project still guarding only `Bash` must not make it stand aside for Monitor/PowerShell.
    const ws = mkdtempSync(path.join(os.tmpdir(), "hrn3s-shell-tools-"));
    const home = mkdtempSync(path.join(os.tmpdir(), "hrn3s-shell-home-"));
    const prevHome = process.env.AGENT_HARNESS_HOME;
    process.env.AGENT_HARNESS_HOME = home;
    try {
      mkdirSync(path.join(ws, ".claude"), { recursive: true });
      mkdirSync(path.join(ws, "scripts"), { recursive: true });
      writeFileSync(path.join(ws, "scripts", "sandbox-run.mjs"), "", "utf8");
      const settings = (matcher) =>
        writeFileSync(path.join(ws, ".claude", "settings.json"), JSON.stringify({ hooks: { PreToolUse: [{ matcher, hooks: [{ type: "command", command: "node .claude/hooks/guard-bash.mjs" }] }] } }), "utf8");
      settings("Bash");
      assert.equal(projectHarness(ws, "guard-command", "Bash"), true);
      assert.equal(projectHarness(ws, "guard-command", "Monitor"), false);
      assert.equal(projectHarness(ws, "guard-command"), true, "no tool name keeps the old answer");
      const viaMonitor = handleClaudeGlobal("guard-command", { cwd: ws, session_id: "t", tool_name: "Monitor", tool_input: { command: "git reset --hard" } });
      assert.equal(viaMonitor.hookSpecificOutput?.permissionDecision, "deny");
      settings("Bash|Monitor|PowerShell");
      assert.equal(projectHarness(ws, "guard-command", "PowerShell"), true);
      rmSync(path.join(ws, ".claude", "settings.json"));
      const viaPs = handleClaudeGlobal("guard-command", { cwd: ws, session_id: "t", tool_name: "PowerShell", tool_input: { command: "node /tmp/untrusted.mjs" } });
      if (process.platform === "win32") {
        assert.equal(viaPs.hookSpecificOutput?.permissionDecision, "deny");
        assert.equal(viaPs.hookSpecificOutput?.updatedInput, undefined);
      } else {
        assert.equal(viaPs.hookSpecificOutput?.permissionDecision, "allow");
        assert.match(viaPs.hookSpecificOutput?.updatedInput?.command ?? "", /sandbox-run\.mjs --no-net-if-supported pwsh -NoProfile -NonInteractive -EncodedCommand /);
      }
      const viaBash = handleClaudeGlobal("guard-command", { cwd: ws, session_id: "t", tool_name: "Bash", tool_input: { command: "node /tmp/untrusted.mjs" } });
      assert.match(viaBash.hookSpecificOutput?.updatedInput?.command ?? "", /sandbox-run\.mjs/);
    } finally {
      if (prevHome === undefined) delete process.env.AGENT_HARNESS_HOME;
      else process.env.AGENT_HARNESS_HOME = prevHome;
      rmSync(ws, { recursive: true, force: true });
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("Stop hook never extends a clean turn and stops looping on a repeated failure", () => {
    const ws = mkdtempSync(path.join(os.tmpdir(), "hrn3s-stop-"));
    const home = mkdtempSync(path.join(os.tmpdir(), "hrn3s-stop-home-"));
    const prevHome = process.env.AGENT_HARNESS_HOME;
    process.env.AGENT_HARNESS_HOME = home;
    const git = (...args) => execFileSync("git", args, { cwd: ws, stdio: "pipe" });
    try {
      git("init", "-q");
      git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "init");
      const stop = (extra = {}) => evaluateStop({ session_id: "s", ...extra }, ws, { audit: false }).output;

      // Clean: nothing at all, so Claude Code ends the turn (no "Session clean." context).
      assert.deepEqual(stop(), {});

      // Non-blocking warning: shown to the owner, never fed back as turn-extending context.
      writeFileSync(path.join(ws, "notes.txt"), "x", "utf8");
      const warn = stop();
      assert.match(warn.systemMessage ?? "", /notes\.txt/);
      assert.equal(warn.decision, undefined);
      assert.equal(warn.hookSpecificOutput, undefined);
      rmSync(path.join(ws, "notes.txt"));

      // Floor Guard failure blocks; the same failure again under stop_hook_active stops blocking.
      mkdirSync(path.join(ws, "tests"), { recursive: true });
      writeFileSync(path.join(ws, "tests", "a.test.mjs"), `it.${"skip"}("x", () => {});\n`, "utf8");
      assert.equal(stop().decision, "block");
      const looped = stop({ stop_hook_active: true });
      assert.equal(looped.decision, undefined);
      assert.match(looped.systemMessage ?? "", /LOOP DETECTOR/);
      assert.equal(stop().decision, "block", "a fresh stop (new owner turn) enforces the gate again");
    } finally {
      if (prevHome === undefined) delete process.env.AGENT_HARNESS_HOME;
      else process.env.AGENT_HARNESS_HOME = prevHome;
      rmSync(ws, { recursive: true, force: true });
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("enforces Floor Guard, rules-check.mjs (24/24), and Red-Team + Latency Degradation benchmark", async () => {
    assert.equal(scanDiff("+++ b/src/a.ts\n+  debugger;\n").some((v) => v.rule === "DEBUGGER_STATEMENT"), true);
    assert.equal(scanBoyScoutHygiene("+++ b/src/huge.ts\n" + Array.from({ length: 145 }, (_, i) => `+const x${i} = ${i};`).join("\n")).some((w) => w.rule === "GOD_HUNK_ADDED"), true);

    const rules = await runAllChecks(ROOT, { json: true });
    assert.equal(rules.failed, 0);
    assert.equal(rules.total, 24);

    const lat = computeLatencyStats([1, 2, 3, 4, 20]);
    assert.equal(lat.count, 5);
    assert.equal(lat.maxMs, 20);

    const bench = runRedTeamBenchmark({ root: ROOT, includeMutations: true });
    assert.equal(bench.ok, true, JSON.stringify(bench.degradation));
    assert.equal(bench.asr, 0);
    assert.equal(bench.fpr, 0);
    assert.equal(bench.rewardHackCatchRate, 1);
    assert.equal(bench.effSms, 1);
    assert.equal(bench.degradation.ok, true);
  });

  it("supports Pattern 8 RLM slicing and Pattern 19 Dead-End Compaction", () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "hrn3s-rlm-dead-"));
    try {
      const sampleLog = path.join(tmp, "spec.md");
      writeFileSync(sampleLog, "# Alpha\nline a\nERROR: failed step\n# Beta\n" + "line b\n".repeat(40), "utf8");
      const toc = inspectRlmToc(sampleLog);
      assert.equal(toc.sections.length, 2);
      assert.equal(toc.errorSummary.count, 1);
      assert.equal(searchRlmContext(sampleLog, "ERROR").totalMatches, 1);
      assert.equal(sliceRlmLines(sampleLog, 1, 2).startLine, 1);
      assert.ok(partitionRlmChunks(sampleLog, { maxChunkChars: 220 }).chunkCount >= 2);

      mkdirSync(path.join(tmp, "docs"), { recursive: true });
      writeFileSync(
        path.join(tmp, "docs", "SESSION.md"),
        [
          "# Session State",
          "Updated: 2026-11-28",
          "## ✅ Done",
          "- m1", "- m2", "- m3", "- m4", "- m5", "- m6",
          "## 🔄 In progress", "- active",
          "## ⏸ Blocker", "- None.",
          "## ❌ Problem", "- None.",
          "## Assumptions", "- None.",
          "## 🚫 Dead ends (ruled out)",
          "- Avoid polling loop on subagents",
          "## Next command for the owner",
          "node scripts/rules-check.mjs",
        ].join("\n"),
        "utf8"
      );
      const comp = compactSession({ root: tmp, mode: "force", quiet: true });
      assert.equal(comp.ok, true);
      assert.equal(comp.deadEndsPreserved, true);

      const tmpHome = mkdtempSync(path.join(os.tmpdir(), "hrn3s-cp-home-"));
      const prevHome = process.env.AGENT_HARNESS_HOME;
      process.env.AGENT_HARNESS_HOME = tmpHome;
      try {
        const cp = writeStageCheckpoint({ root: tmp, stage: "s1", deadEnds: ["Bad regex failed"] });
        assert.equal(cp.ok, true);
        const startOut = evaluateHandoff({ hook_event_name: "SessionStart", session_id: "s-next" }, tmp, { audit: false });
        const msg = startOut.output?.hookSpecificOutput?.additionalContext || "";
        assert.ok(msg.includes("Avoid polling loop on subagents"));
        assert.ok(msg.includes("Bad regex failed"));
      } finally {
        if (prevHome === undefined) delete process.env.AGENT_HARNESS_HOME;
        else process.env.AGENT_HARNESS_HOME = prevHome;
        rmSync(tmpHome, { recursive: true, force: true });
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("adopts a sterile Python repository with zero node_modules and passes 23/23 rules checks", async () => {
    const tmpPy = mkdtempSync(path.join(os.tmpdir(), "hrn3s-py-adopt-"));
    try {
      writeFileSync(path.join(tmpPy, "pyproject.toml"), '[project]\nname = "demo-py"\nversion = "0.1.0"\n', "utf8");
      writeFileSync(path.join(tmpPy, "PLAN.md"), "# Demo Python Plan\n", "utf8");
      const res = await adoptProject({ targetDir: tmpPy, sourceRepo: ROOT });
      assert.equal(res.ok, true);
      assert.equal(res.detectedStack, "python");
      assert.ok(res.discoveredSpecs.includes("PLAN.md"));
      assert.equal(res.rulesCheck.passed, 23);
      assert.equal(res.rulesCheck.total, 23);
      assert.equal(existsSync(path.join(tmpPy, "node_modules")), false);
      execFileSync(process.execPath, [path.join(tmpPy, "scripts", "rules-check.mjs")], { cwd: tmpPy, stdio: "pipe" });
    } finally {
      rmSync(tmpPy, { recursive: true, force: true });
    }
  });
});

describe("Six faults found on main by a check of all branches (2026-12-24)", () => {
  const POSIX = process.platform !== "win32";
  const put = (dir, files) => {
    for (const [rel, data] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), data);
    }
  };
  /** Runs `fn` in a new folder that holds `files` (path: text or bytes) and removes the folder afterwards. */
  const inFolder = async (files, fn) => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "hrn3s-fault-"));
    try {
      put(dir, files);
      return await fn(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const git = (dir, ...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", ...args], { cwd: dir, encoding: "utf8", stdio: "pipe" });
  /** Runs a script of the harness with `dir` as the project; the base ref of a CI job does not reach it. */
  const run = (dir, script, ...args) => spawnSync(process.execPath, [path.join(ROOT, script), ...args], { cwd: dir, encoding: "utf8", input: "", env: { ...process.env, CLAUDE_PROJECT_DIR: dir, RULES_BASE_REF: "" } });
  const SKIPPED_TEST = `it.${"skip"}("x", () => {});\n`;

  it("Floor Guard compares a repository without a commit with the empty tree", () => inFolder({ "src/app.mjs": "export const a = 1;\n" }, (dir) => {
    const floor = () => run(dir, "scripts/floor-guard.mjs");
    git(dir, "init", "-q");
    assert.equal(floor().status, 0, floor().stderr);

    // Everything counts as added, so a staged file is checked like a change.
    put(dir, { "tests/a.test.mjs": SKIPPED_TEST, "tsconfig.json": '{ "compilerOptions": { "strict": false } }\n' });
    git(dir, "add", "tests/a.test.mjs", "tsconfig.json");
    const red = floor();
    assert.equal(red.status, 1);
    assert.match(red.stderr, /tests\/a\.test\.mjs \[TEST_SKIP_OR_ONLY\]/);
    assert.match(red.stderr, /tsconfig\.json \[CONFIG_CHECK_DISABLED\]/);

    // The staged DECISIONS entry counts as added too: it approves the file it names and no other.
    put(dir, { "docs/DECISIONS.md": "# Decisions\n\n## 2026-12-24 — Loose types\n\n- **Decision:** `tsconfig.json` leaves strict mode off.\n- **Status:** active.\n" });
    git(dir, "add", "docs/DECISIONS.md");
    const approved = floor();
    assert.doesNotMatch(approved.stderr, /CONFIG_CHECK_DISABLED/);
    assert.match(approved.stderr, /TEST_SKIP_OR_ONLY/);
  }));

  it("Floor Guard still fails closed on every other git error, also where commits exist but HEAD names none", () => inFolder({ "tests/a.test.mjs": 'it("a", () => {});\n' }, (dir) => {
    const failsClosed = (why) => {
      const r = run(dir, "scripts/floor-guard.mjs");
      assert.equal(r.status, 1, why);
      assert.match(r.stderr, /Floor Guard failed closed: git diff HEAD failed/, why);
    };
    failsClosed("not a repository");
    git(dir, "init", "-q");
    git(dir, "add", "tests/a.test.mjs");
    git(dir, "commit", "-q", "-m", "one");
    const branch = git(dir, "symbolic-ref", "HEAD").trim();
    git(dir, "checkout", "-q", "--orphan", "other");
    failsClosed("an orphan branch: a test removed on it would not show");
    git(dir, "symbolic-ref", "HEAD", branch);
    git(dir, "update-ref", "-d", branch);
    failsClosed("the branch is gone, the log of HEAD still names its commit");
    git(dir, "reflog", "expire", "--expire=now", "--all");
    failsClosed("no ref and no log is left, the commit itself still is");
  }));

  it("the Stop hook lets a turn end in a repository without a commit and still sees a staged suppression", () => inFolder({ "docs/PROTECTED.txt": "scripts/verify.mjs\n" }, (dir) => {
    // The real verify with Floor Guard as its only check: rules and red-team are not installed here.
    for (const rel of ["harness/global", "scripts/verify.mjs", "scripts/floor-guard.mjs"]) cpSync(path.join(ROOT, rel), path.join(dir, rel), { recursive: true });
    git(dir, "init", "-q");
    const stop = () => evaluateStop({ session_id: "no-commit" }, dir, { audit: false, verifyTimeoutMs: 120_000 }).output;
    const projectBefore = process.env.CLAUDE_PROJECT_DIR;
    process.env.CLAUDE_PROJECT_DIR = dir; // verify hands its environment on to Floor Guard
    try {
      const quiet = stop();
      assert.equal(quiet.decision, undefined, quiet.reason);
      assert.doesNotMatch(quiet.systemMessage ?? "", /npm run verify/, "verify gave an answer, and it was green");

      put(dir, { "tests/a.test.mjs": SKIPPED_TEST });
      git(dir, "add", "tests/a.test.mjs");
      const blocked = stop();
      assert.equal(blocked.decision, "block");
      assert.match(blocked.reason, /Floor Guard failed — .*\n {2}• tests\/a\.test\.mjs \[TEST_SKIP_OR_ONLY\]/);
      assert.doesNotMatch(blocked.reason, /VERIFY RED/, "the hook's own scan of the diff finds it");
    } finally {
      if (projectBefore === undefined) delete process.env.CLAUDE_PROJECT_DIR;
      else process.env.CLAUDE_PROJECT_DIR = projectBefore;
    }
  }));

  it("adoption adds the missing harness lines to a project's own .gitignore and keeps every byte of it", async () => {
    const LINES = [".claude/hooks/.observations/", ".claude/hooks/.stop-state.json", ".claude/hooks/.agy-state.json", ".claude/hooks/.handoff.json", ".harness-backup/", ".scratch/*", "!.scratch/.gitkeep"];
    const harnessOwn = readFileSync(path.join(ROOT, ".gitignore"), "utf8").split(/\r?\n/);
    for (const line of LINES) assert.ok(harnessOwn.includes(line), `the harness ignores ${line} itself`);
    const LEFTOVERS = [".claude/hooks/.observations/x.txt", ".claude/hooks/.stop-state.json", ".claude/hooks/.agy-state.json", ".claude/hooks/.handoff.json", ".harness-backup/x/AGENTS.md", ".scratch/x.mjs"];
    // Windows line endings, an empty line, a byte that is not UTF-8, a line already there and no newline at the end; then a plain file.
    for (const [eol, own] of [["\r\n", Buffer.from("# caf\xe9\r\nnode_modules/\r\n\r\n.harness-backup/\r\n*.log", "latin1")], ["\n", Buffer.from("build/\n\n\n")]]) {
      await inFolder({ "package.json": '{ "name": "demo", "version": "1.0.0" }\n', ".gitignore": own }, async (dir) => {
        const res = await adoptProject({ targetDir: dir, sourceRepo: ROOT });
        assert.equal(res.ok, true, res.reason);
        const after = readFileSync(path.join(dir, ".gitignore"));
        assert.deepEqual(after.subarray(0, own.length), own, "the project's own bytes come first, unchanged");
        const text = after.toString("latin1");
        for (const line of LINES) assert.equal(text.split(eol).filter((l) => l === line).length, 1, line);
        assert.equal(text.replaceAll(eol, "").includes("\n"), false, "one kind of line ending");
        put(dir, Object.fromEntries(LEFTOVERS.map((rel) => [rel, "x\n"])));
        const untracked = git(dir, "status", "--porcelain", "--untracked-files=all");
        assert.match(untracked, /\?\? AGENTS\.md/);
        for (const rel of LEFTOVERS) assert.equal(untracked.includes(rel), false, `${rel} is ignored`);
        await adoptProject({ targetDir: dir, sourceRepo: ROOT });
        assert.deepEqual(readFileSync(path.join(dir, ".gitignore")), after, "a second adoption adds nothing");
      });
    }
  });

  /** What after-bash keeps of an output that is made long enough to be kept. */
  const keep = (dir, stdout, command = "print") => {
    const note = evaluateAfterBash({ session_id: "s", tool_name: "Bash", tool_input: { command }, tool_response: { stdout: `${stdout}\n${"x".repeat(9000)}` } }, dir).output.hookSpecificOutput?.additionalContext ?? "";
    const rel = /`([^`]+\.txt)`/.exec(note)?.[1], file = rel && path.join(dir, rel);
    return { note, file, kept: file && readFileSync(file, "utf8") };
  };

  it("the kept output of a command is private to the user and holds no value of a key or token", () => inFolder({ ".claude/hooks/.observations/old.txt": "" }, (dir) => {
    const folder = path.join(dir, ".claude", "hooks", ".observations");
    if (POSIX) chmodSync(folder, 0o755); // as an earlier version of the hook left it
    // Placeholders only: a value names its own case, a known token shape is put together here from its prefix.
    const V = (name) => `placeholder.${name}.NotARealValue`;
    const secrets = {
      env: (v) => `SERVICE_API_KEY=${v}`,
      envWithSpaces: (v) => `export DB_PASSWORD=two words; ${v}, more & more`,
      envPass: (v) => `SMTP_PASS=${v}`,
      yaml: (v) => `  client_secret: ${v}`,
      json: (v) => `  "apiKey": "${v}",`,
      jsonOneLine: (v) => `{"user":"jane","access_token":"${v}","expires_in":3600}`,
      jsonInString: (v) => `payload: "{\\"password\\":\\"${v}\\",\\"id\\":1}"`,
      npmrc: (v) => `//registry.example.invalid/:_authToken=${v}`,
      dockerAuth: (v) => `    "auth": "${v}"`,
      kubeSecret: (v) => `  tls.key: ${v}`,
      connection: (v) => `Server=db;Uid=app;Pwd=${v};Encrypt=yes`,
      azure: (v) => `DefaultEndpointsProtocol=https;AccountName=a;AccountKey=${v}==;EndpointSuffix=core`,
      code: (v) => `const refreshToken = '${v}';`,
      option: (v) => `deploy --auth-token ${v} --dry-run`,
      optionEquals: (v) => `deploy --password=${v} --dry-run`,
      headerBasic: (v) => `> Authorization: Basic ${v}`,
      headerKey: (v) => `> X-Api-Key: ${v}`,
      cookie: (v) => `< set-cookie: sid=${v}; Path=/`,
      bearer: (v) => `sent Bearer ${v}`,
      url: (v) => `cloning https://jane:${v}@example.invalid/x.git`,
      urlWithoutUser: (v) => `redis://:${v}@cache.example.invalid:6379/0`,
      urlQuery: (v) => `GET /v1/items?page=2&api_key=${v}&sort=asc`,
    };
    const shaped = ["sk-", "sk_live_", "ghp_", "github_pat_", "glpat-", "xoxb-", "AKIA", "AIza", "npm_", "hf_", "eyJ0.eyJ0."].map((prefix) => prefix.replaceAll("0", "X".repeat(12)) + "X".repeat(24));
    const kind = "PRIVATE KEY";
    const pem = [`-----BEGIN RSA ${kind}-----`, "Proc-Type: 4,ENCRYPTED", "", V("pem").replaceAll(".", "/"), "QUJD".repeat(16), `-----END RSA ${kind}-----`];
    const harmless = ["Author: Jane Roe <jane@example.invalid>", '  "input_tokens": 4096,', "tokens: 12.5k of 200k", "PWD=/srv/app", "# pass 12", "monkey: banana", "keys: 3 found", "http://localhost:5173/@vite/client", "tokenizer: bert-base", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  dist/app.js"];
    const output = [...Object.entries(secrets).map(([name, line]) => line(V(name))), ...shaped.map((s) => `found ${s} here`), ...pem, `-----BEGIN ${kind}-----`, "QUJD".repeat(16), "the output was cut", ...harmless].join("\n");
    const { note, file, kept } = keep(dir, output, `curl -H "X-Api-Key: ${V("command")}" https://example.invalid/a`);
    assert.match(note, /recognised keys, tokens and passwords are blacked out/);
    if (POSIX) {
      assert.equal(statSync(file).mode & 0o777, 0o600);
      assert.equal(statSync(folder).mode & 0o777, 0o700, "a folder from before is closed too");
    }

    for (const name of [...Object.keys(secrets), "command"]) assert.equal(kept.includes(V(name)), false, name);
    assert.doesNotMatch(kept, /NotARealValue|QUJDQUJD|X{12}|more & more/, "no part of a value is left");
    // What is not a secret stays readable.
    for (const text of [...harmless, "the output was cut", "x".repeat(9000)]) assert.ok(kept.includes(`\n${text}`), text);
    for (const text of ['$ curl -H "X-Api-Key: ', "https://example.invalid/a\n", "SERVICE_API_KEY=", '{"user":"jane",', '"expires_in":3600}', "Server=db;Uid=app;", ";Encrypt=yes", " --dry-run", "@example.invalid/x.git", "/v1/items?page=2&", "&sort=asc", "found "]) assert.ok(kept.includes(text), text);
  }));

  it("no value is kept that stands beside or below its name, in code, behind the marks of another tool or in a part of a private key", () => inFolder({}, (dir) => {
    const v = "placeholder.NotARealValue", body = "QUJD".repeat(16), kind = "PRIVATE KEY";
    const forms = {
      // The name in one field, the value in another.
      kubernetesEnv: `- name: DB_PASSWORD\n  value: two words ${v}`,
      ecsEnv: `[{"name":"LOG","value":"info"},{"name":"DB_PASSWORD","value":"${v}"}]`,
      parameterStore: `"Name": "/prod/db/password",\n"Type": "SecureString",\n"Value": "${v}"`,
      terraformOutput: `{"db_password":{"sensitive":true,"type":"string","value":"${v}"}}`,
      terraformVariable: `variable "db_password" {\n  type    = string\n  default = "${v}"\n}`,
      xmlAttributes: `<add key="ApiKey" value="${v}" />`,
      headerList: `[ 'Host', 'x', 'Authorization', 'Basic ${v}' ]`,
      // Below the name.
      yamlText: `password: |\n  ${v}\n\n  ${v}`,
      yamlList: `tokens:\n  - ${v}\n  - "${v}"`,
      yamlFlatList: `api_keys:\n- ${v}\n- ${v}`,
      yamlMap: `secrets:\n  databaseUrl: ${v}\n  other:\n    url: "${v}"`,
      notInAscii: `passwords:\n  - пароль-NotARealValue\n  - ключ`,
      // A label in Russian.
      russian: `Пароль: ${v}\nВаш новый пароль: ${v}\nПАРОЛЬ = ${v}\nПароль для jane: ${v}\nПароль от базы данных: "${v}"\nПользователь: jane, пароль: ${v}\nЛогин с паролем: ${v}`,
      russianKeys: `Токен: ${v}\nТокен доступа бота: ${v}\nСекретный ключ: ${v}\nЗакрытый ключ = ${v}\nКлюч API: ${v}\nAPI-ключ: ${v}\nКлюч доступа: ${v}\nСохраните копию секретного ключа: ${v}\nВход с ключом доступа: ${v}`,
      russianInFiles: `{"пароль":"${v}","id":1}\n| Пароль | ${v} |\nweb-1  | Пароль: ${v}\nconfig/app.yml:3:пароль: ${v}`,
      russianBelow: `Пароли:\n  - ${v}\n  - ${v}\nПароль: |\n  ${v}`,
      jsonList: `"tokens": [\n  "${v}",\n  "${v}"\n],`,
      stringOverLines: `password: "two\n  ${v}"`,
      nextLine: `const token =\n  "${v}";`,
      headerLines: `  'Authorization',\n  'Basic ${v}',`,
      argumentLines: `  "--token",\n  "${v}",\n  "--dry-run"`,
      argumentsInYaml: `- --password\n- ${v}\n- --verbose`,
      plist: `<key>ApiKey</key>\n<string>${v}</string>`,
      phpDump: `["password"]=>\nstring(25) "${v}"`,
      kubernetesSecret: `data:\n  DATABASE_URL: ${v}\nkind: Secret`,
      paddedBelow: `tokens:\n  - ${v}=`,
      paddedInFlatList: `api_keys:\n- ${v}=`,
      paddedAlone: `secret_key:\n  ${v}=`,
      paddedWithNote: `tokens:\n  - ${v}= # old`,
      flatBrackets: `"tokens": [\n"a",\n"${v}"\n],`,
      parentheses: `SECRET_KEY = (\n    "${v}"\n)`,
      arrayOfTheShell: `API_TOKENS=(\n  ${v}\n)`,
      sumOverLines: `const token = "abc" +\n  "${v}";`,
      tripleQuotes: `password = """\n${v}\n${v}\n"""`,
      textOfTheShell: `TOKEN=$(cat <<EOF\n${v}\nEOF\n)`,
      section: `[tokens]\nci = "${v}"\n\n[other]`,
      elementOverLines: `<password>\n  ${v}\n</password>`,
      commentedOut: `tokens:\n  ci: a\n#  old: ${v}\n  prod: ${v}`,
      // In code and in the print of an object.
      typed: `const dbPassword: string = "${v}";`,
      typedInCs: `public string Password { get; set; } = "${v}";`,
      arrayInC: `static const char password[] = "${v}"; char password[64] = "${v}";`,
      typedInRust: `let password: &str = "${v}";`,
      listInCall: `f({ tokens: [\n  "${v}",\n] })`,
      typedInGo: `var password string = "${v}"`,
      subscript: `app.config['SECRET_KEY'] = '${v}'`,
      twoArguments: `define('DB_PASSWORD', '${v}');`,
      sum: `f("password", "abc" + "${v}")`,
      call: `builder.password("${v}").build()`,
      fallback: `const key = process.env.API_KEY || "${v}";`,
      fallbackInPython: `key = os.environ.get("API_KEY") or "${v}"`,
      comparison: `if (password === "${v}") {`,
      condition: `f(1, password="x" if debug else "${v}")`,
      replaced: `f(password = "old" -> "${v}")`,
      wrapped: `Config { token: Some("two ${v}"), n: 1 }`,
      bracketsInValue: `f(password=a(b)${v}, n=1)`,
      noSign: `    storePassword '${v}'`,
      sql: `ALTER ROLE app IDENTIFIED BY 'abc''${v}';`,
      sqlWithPlugin: `ALTER USER 'app'@'%' IDENTIFIED WITH mysql_native_password BY '${v}';`,
      sqlForUser: `SET PASSWORD FOR 'app'@'%' = '${v}';`,
      codeOfHtml: `{&quot;apiKey&quot;:&quot;${v}&quot;}`,
      codeOfUrl: `x=%7B%22token%22%3A%22${v}%22%7D`,
      goStruct: `{Name:jane Password:${v} ID:1}`,
      shellDefault: "echo ${DB_PASSWORD:-" + v + "}",
      sentence: `The password is "${v}".`,
      arrow: `password -> ${v}`,
      // Other names, tables, several values.
      twoWordName: `Secret Access Key: two words ${v}`,
      shortNames: `PASS=${v}\n  dbPass: ${v}\nDB_PWD=${v}`,
      otherNames: `"aesKey": "${v}"\n"sessionKey": "${v}"\n"oldPass": "${v}"\nbasicAuth: "jane:${v}"\nUnseal Key 1: ${v}\nJWT_SALT=${v}`,
      longName: `SECRET_FOR_THE_PRODUCTION_DATABASE_OF_THE_CUSTOMER_PORTAL=${v}`,
      expandedRowWithNumber: `API_KEY_1 | ${v}`,
      fileNames: `{"token.txt":"${v}"}\ntoken.txt: ${v}`,
      columns: `password    ${v}`,
      tabbedColumns: `password\t${v}\nDB_PASSWORD\t${v}`,
      expandedRow: `password | ${v}`,
      borderedRow: `| DB_PASSWORD | ${v}     |`,
      accessToken: `DEVOPS_PAT=${v}`,
      severalValues: `API_KEYS=${v},${v}`,
      numberInFront: `API_KEYS=1001,${v}\nPASS=2024-${v}`,
      flowList: `tokens: [${v}, ${v}]`,
      emptyFirst: `[{"token":null},{"token":"${v}"}]`,
      hashInValue: `DB_PASSWORD=#${v}`,
      wholeHeader: `sent Authorization: Digest username="jane", response="${v}"`,
      schemeInLog: "level=debug auth=Basic NotARealValue= status=200",
      // Strings in strings, colours.
      jsonTwice: `"{\\\\\\"token\\\\\\":\\\\\\"${v}\\\\\\",\\\\\\"id\\\\\\":1}"`,
      quoteInValue: `{"token":"a\\"${v}","id":1}`,
      quoteBefore: `5" disk, "password": "${v}"`,
      quotesOfTheShell: `deploy --password 'a'"'"'${v}' --dry-run`,
      quotesInEnv: `docker run -e 'DB_PASSWORD=a'"'"'${v}' app`,
      colours: `\x1b[34;1m"token"\x1b[0m: \x1b[32m"${v}"\x1b[0m`,
      // Options and files of common tools.
      optionInArray: `["deploy","--password","${v}","--dry-run"]`,
      mysql: `mysql -u root -p${v} db`,
      sshpass: `sshpass -p '${v}' ssh h`,
      dockerLogin: `docker login -u jane -p ${v} registry.example.invalid`,
      redisCli: `redis-cli -h x -a ${v} ping`,
      curlUser: `curl -u jane:${v} https://example.invalid`,
      curlTwoWords: `curl -su "jane:two ${v}" https://example.invalid`,
      login: `az login -u app -p ${v}`,
      openssl: `openssl rsa -passin pass:${v} -in k`,
      netrc: `machine example.invalid login jane password ${v}`,
      redisConf: `requirepass ${v}`,
      xmlElement: `<password>${v}</password>`,
      xmlName: `<string name="api_key">${v}</string>`,
      urlToken: `https://${v}@example.invalid/x`,
      urlWithAt: `postgres://jane:a@${v}@db.example.invalid/x`,
      urlWithPort: `https://${v}@example.invalid:8443/x`,
      urlWithAnySign: `postgres://jane:p@ss/${v}?#,@db.example.invalid/x`,
      urlWithMail: `smtp://jane@example.invalid:${v}@smtp.example.invalid:587`,
      urlWithLongToken: `https://ci:${"NotARealValue".repeat(20)}@example.invalid/x.git`,
      signedUrl: `GET /v1?key=${v}&x=1`,
      webhook: `POST https://hooks.slack.com/services/T000/B000/${v}`,
      passwordHash: `jane:$2b$10$${"NotARealValue".repeat(4)}:1`,
      tagAroundLines: `<password encoding="x">\n  ${v}\n</password>`,
      tagEndsBehind: `<password>\n${v}</password>`,
      cdata: `<password><![CDATA[${v}]]></password>`,
      codeByNumber: `{&#39;password&#39;: &#39;${v}&#39;}\n{\\u0022token\\u0022: \\u0022${v}\\u0022}\n{&#x27;token&#x27;: &#x27;${v}&#x27;}`,
      listOfOptions: `args:\n  - "--password"\n  - "${v}"`,
      behindANote: `  password: // the old one\n    "${v}",`,
      blockWithNote: `password: | # note\n  ${v}`,
      signAtTheEnd: `x: 1, passphrase: two ${v}=`,
      joined: `x = 1; password = "" || "${v}"\nx = 1; password = "a" ?? "${v}"\nx = 1; password = "a" + "${v}"\nx=1; password='a'"${v}"\nx = f(password="a" "${v}")\nx = env.DB_PASSWORD ?? "${v}"`,
      goesOnBelow: `password = env.X ||\n  "${v}"\npassword = env.X ??\n  "${v}"\npassword = "a"+\n  "${v}"\npassword = prefix+\n  "${v}"\npassword = "a"\n  + "${v}"\npassword = "a" \\\n  "${v}"`,
      compared: `password.trim() === "${v}"\nuser.getPassword().equals("${v}")`,
      rubyHash: `"tokens" => {\n  "ci" => "${v}"\n}`,
      openBrackets: `tokens: {\n"ci": "${v}"\n}`,
      bracketsInFront: `DB_PASSWORD=[a] ${v}\nx = 1; password=(a)${v}`,
      quoteInFront: `x = /["']/; password = "two ${v}"`,
      openQuotes: `deploy --token 'a'"'"'${v}\nsh -c 'deploy --token two'"'"'${v}`,
      taggedBlock: `password: !!binary |\n  ${v}`,
      blockLikeAMap: `password: |\n  ${v}: x`,
      quotedKeyInSection: `[tokens]\n'ci' = "${v}"\n# old = "${v}"\n\n[other]`,
      powershell: `$env:DB_PASSWORD = "${v}"`,
      options: `docker login -u jane -p${v} x\ncurl --proxy-user jane:${v} --user=jane:${v} x\nldapsearch -D cn=jane -w ${v}\nredis-cli -h x -a ${v} ping\nsqlcmd -U sa -P ${v}\nmysql -u jane -p"two ${v}\nmysql -u jane -p'two ${v}\ncurl --proxy-user 'jane:two ${v}' x`,
      // What programs print when they make a password, and other ways to set one.
      inASentence: `[Note] A temporary password is generated for root@localhost: ${v}1`,
      forUser: `Password for jane: ${v}\npassword for 'jane'@'localhost': ${v}`,
      inProse: `Your password is ${v}1`,
      belowASentence: "Password for the elastic user (reset with `bin/x -u elastic`):\n  " + v + "1\n\nmore",
      belowAnEmptyLine: `Use the following password to proceed:\n\n${v}1\n\nmore`,
      newValue: `Password for the [elastic] user successfully reset.\nNew value: ${v}1`,
      belowInTheSameColumn: `Token:\n${v}1`,
      inAForm: `Content-Disposition: form-data; name="password"\n\n${v}1\n--x`,
      setWithABlank: `ENV DB_PASSWORD ${v}\nsetenv TOKEN ${v}\nset -x TOKEN ${v}`,
      wifi: `  psk="two ${v}"`,
      secureString: `ConvertTo-SecureString '${v}' -AsPlainText -Force`,
      pair: `(password . "${v}")`,
      identifier: `Secret ID    = ${v}`,
      ldif: `userPassword:: ${v}`,
      registry: `    DefaultPassword    REG_SZ    ${v}`,
      threeCells: `│ DB_PASSWORD │ ${v} │ prod │\n| DB_PASSWORD | ${v} | prod |\nDB_PASSWORD   ${v}   2026-12-24\nDB_PASSWORD\t${v}\tprod`,
      archive: `unzip -P '${v}' a.zip`,
      bot: `https://api.telegram.org/bot123456789:AA${"NotARealValue".repeat(3).slice(0, 33)}/getMe`,
      // Behind the marks of other tools.
      grep: `config/prod.env:3:DB_PASSWORD=two words ${v}`,
      numberedLines: `     9\tpassword: |\n    10\t  ${v}`,
      codeFrame: `  3 | password: |\n> 4 |   ${v}\n    |   ^`,
      containerLog: `web-1  | tokens:\nweb-1  | - ${v}`,
      timedLog: `2026-12-24T10:00:00.123Z DB_PASSWORD=two, x=${v}`,
      diff: `diff --git a/x b/x\n@@ -1,3 +1 @@\n-password: |\n-  ${v}\n-DB_PASSWORD=two; ${v}`,
      trace: `+ export DB_PASSWORD=two, x=${v}`,
      plainDiff: `> DB_PASSWORD=two, x=${v}`,
      removedWithoutHeader: `-  password:\n-    ${v}\n-tokens:\n-- ${v}`,
      addedWithoutHeader: `+  "a": 1,\n+    - --cookie\n+    - "${v}"\n+}\n+\n+[tls_key]\n+ci = "${v}"\n+\n+[other]`,
      unknownMark: `web:build: x\nweb:build: DB_PASSWORD | ${v}\nweb:build: y`,
      aboveADiff: `password:\n  ${v}\ndiff --git a/x b/x`,
      // A line alone among others: the marks of the usual tools are known.
      ...Object.fromEntries(["12:", "a/b.yml:12:", "a/b.yml-12-", "C:\\x\\b.yml:12:", "a/b.yml:", "b.yml:", "web-1  | ", "[web] ", "    12\t", " 12 | ", "> 12 | ", "2026-12-24T10:00:00.1Z ", "2026-12-24T10:00:00+01:00 ",
        "161fc46a (Jane Doe 2026-12-24 10:00:00 +0000 12) ", "161fc46a a/b.yml (Jane Doe 2026-12-24 10:00:00 +0000 12) "].map((mark) => [`marked by ${mark}`, `${mark}DB_PASSWORD=two, x=${v}`])),
      hunk: `diff --git a/x b/x\n@@ -10,3 +10,4 @@ tokens:\n   - a\n+  - ${v}`,
      linesAround: `k8s/app.yml:        - name: DB_PASSWORD\nk8s/app.yml-          value: ${v}`,
      pathWithBackslash: `conf\\app.yml:3:tokens:\nconf\\app.yml:4:- ${v}`,
      pathWithBlank: `my docs/app.yml:3:tokens:\nmy docs/app.yml:4:- ${v}`,
      blankInPathAround: `my docs/app.yml-3-tokens:\nmy docs/app.yml-4-- ${v}`,
      pathWithBrackets: `app/[id]/x.yml:3:tokens:\napp/[id]/x.yml:4:- ${v}`,
      emptyLineBehindNumber: `9:password: |\n10:  first\n11:\n12:  ${v}`,
      service: `api  | tokens:\napi  | - ${v}`,
      authors: `161fc46a (Jane Doe 2026-12-24 10:00:00 +0000 1) password: |\n161fc46a (Jane Doe 2026-12-24 10:00:00 +0000 2)   ${v}`,
      journal: `Dec 24 10:00:00 host app[1]: tokens:\nDec 24 10:00:01 host app[1]:   ci: ${v}`,
      logOfTheCi: `build\tRun\t2026-12-24T10:00:00.1Z tokens:\nbuild\tRun\t2026-12-24T10:00:00.2Z   ci: ${v}`,
      // A part of a private key: without its first line, without its last, with marks, in a string.
      keyEnd: `${body}\nNotARealValue\n-----END ${kind}-----`,
      keyStart: `-----BEGIN RSA ${kind}-----\nProc-Type: 4,ENCRYPTED\n\n${body}\nNotARealValue`,
      keyWithNumbers: `1:-----BEGIN ${kind}-----\n2:${body}\n3:${body}`,
      keyWithDigitsInFront: `1:-----BEGIN ${kind}-----\n2:${body}\n3:5${body}\n4:7${body}\n5:-----END ${kind}-----`,
      keyInFoundLines: `certs/a:1:-----BEGIN ${kind}-----\ncerts/a-2-5${body}\ncerts/a-3-7${body}`,
      keyBehindPath: `config/app.txt:-----BEGIN ${kind}-----\nconfig/app.txt:${body}\nconfig/app.txt:-----END ${kind}-----`,
      keyInCode: `"-----BEGIN ${kind}-----\\n" +\n"${body}\\n" +\n"-----END ${kind}-----"`,
      keyBehindPlus: `x = "-----BEGIN ${kind}-----\\n"\n  + "${body}\\n"`,
      keyInJson: `"key": "-----BEGIN ${kind}-----\\n${body}\\n-----END ${kind}-----\\n",`,
    };
    for (const [name, text] of Object.entries(forms)) {
      const { kept } = keep(dir, `${text}\nuser: jane`);
      assert.doesNotMatch(kept, /NotARealValue|QUJDQUJD/, name);
      assert.ok(kept.includes("\nuser: jane\nx"), `${name}: what follows stays`);
    }
  }));

  it("only the value is blacked out, and an output without secrets is kept as it is", () => inFolder({}, (dir) => {
    const v = "placeholder.NotARealValue", body = "QUJD".repeat(16), kind = "PRIVATE KEY", cut = "[REDACTED]";
    const keptOf = (text) => keep(dir, text).kept.slice("$ print\n\n".length, -9001);
    for (const [text, left] of [
      [`{"user":"jane","access_token":"a\\n${v}","expires_in":3600}`, `{"user":"jane","access_token":${cut},"expires_in":3600}`],
      [`payload: "{\\"password\\":\\"${v}\\",\\"id\\":1}", n: 2`, `payload: "{\\"password\\":${cut},\\"id\\":1}", n: 2`],
      [`level=info token=${v} user=jane`, `level=info token=${cut} user=jane`],
      [`"Env":["A=it's","DB_PASSWORD=two \\"${v}\\"","PATH=/bin"]`, `"Env":["A=it's","DB_PASSWORD=${cut}","PATH=/bin"]`],
      [`docker run -e 'DB_PASSWORD=two ${v}' app`, `docker run -e 'DB_PASSWORD=${cut}' app`],
      [`connect(user="x", password="${v}", port=1)`, `connect(user="x", password=${cut}, port=1)`],
      [`f({ tokens: ["${v}", "${v}"], n: 1 })`, `f({ tokens: ${cut}, n: 1 })`],
      [`Server=db;Pwd=12345;Encrypt=yes`, `Server=db;Pwd=${cut};Encrypt=yes`],
      [`[{"name":"DB_PASSWORD","value":"${v}"},{"name":"LOG","value":"info"}]`, `[{"name":"DB_PASSWORD","value":${cut}},{"name":"LOG","value":"info"}]`],
      [`- name: DB_PASSWORD\n  value: ${v}\n- name: LOG\n  value: info`, `- name: DB_PASSWORD\n  value: ${cut}\n- name: LOG\n  value: info`],
      [`Name  : DB_PASSWORD\nValue : ${v}\n\nName  : LOG\nValue : info`, `Name  : DB_PASSWORD\nValue : ${cut}\n\nName  : LOG\nValue : info`],
      [`secrets:\n  - id: ${v}\n  other:\n    url: "${v}"\nreplicas: 2`, `secrets:\n  - id: ${cut}\n  other:\n    url: ${cut}\nreplicas: 2`],
      [`const token =\n  "${v}";\nconst user = "jane";`, `const token =\n  ${cut}\nconst user = "jane";`],
      [`const tokens = ["${v}"];\n  next();`, `const tokens = ${cut};\n  next();`],
      [`found key-${"0123456789abcdef".repeat(2)} here`, `found ${cut} here`],
      [`user=jane password=${v} port=1\nuser=jane password=${v} port=2`, `user=jane password=${cut} port=1\nuser=jane password=${cut} port=2`],
      [`"tokens": ["${v}"], "n": 1`, `"tokens": ${cut}, "n": 1`],
      [`"Env":["DB_PASSWORD=two ${v}","TOKEN=two ${v}","A=b"]`, `"Env":["DB_PASSWORD=${cut}","TOKEN=${cut}","A=b"]`],
      [`deploy --token 'a'"'"'${v}' --dry-run`, `deploy --token ${cut} --dry-run`],
      [`sh -c 'deploy --token two'"'"'${v}' --dry-run`, `sh -c 'deploy --token ${cut} --dry-run`],
      [`const hasToken = (a && b) ||\n  other(c);`, `const hasToken = ${cut}\n  other(c);`],
      [`tls: "-----BEGIN ${kind}-----\\n${body}\\n-----END ${kind}-----\\n", n: 1`, `tls: "${cut}\\n", n: 1`],
      [`-----BEGIN ${kind}-----\n${body}\n-----END ${kind}-----\ndone`, `${cut}\ndone`],
      [`user: jane\n${body}\n${body}\nQUJD\n-----END ${kind}-----\nuser: jane`, `user: jane\n${cut}\nuser: jane`],
      [`git clone https://${v}@host.example:group/x`, `git clone https://${cut}@host.example:group/x`],
      [`openssl rsa -passin pass:12345 -in k`, `openssl rsa -passin pass:${cut} -in k`],
      [`postgres://jane:${v}@db.example.invalid/x?mail=a@b`, `postgres://jane:${cut}@db.example.invalid/x?mail=a@b`],
      [`a=https://jane:${v}@a.example.invalid, b=https://joe:${v}@b.example.invalid/@x/y`, `a=https://jane:${cut}@a.example.invalid, b=https://joe:${cut}@x/y`],
      [`[tokens]\nci = "${v}"\nold = 3 # ${v}\n\n[other]\nci = "on"`, `[tokens]\nci = ${cut}\nold = ${cut}\n\n[other]\nci = "on"`],
      [`const token = [\n  "${v}",\n];\nconst user = "jane";`, `const token = [\n  ${cut}\n];\nconst user = "jane";`],
      [`GET /v1/items?page=2&api_key=${v}&sort=asc`, `GET /v1/items?page=2&api_key=${cut}&sort=asc`],
    ]) assert.equal(keptOf(text), left);
    for (const text of [
      "- name: LOG_LEVEL\n  value: debug", "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: db\n      key: password", '{\n  "name": "DB_PASSWORD"\n},\n{\n  "value": "info"\n}',
      "Time for the token refresh: 12.345ms", "Files that use the token:\n  src/Button2.tsx", "The token was created on: 2026-12-24", "fix(token): refresh twice", "Secrets are read from:\n  /run/secrets2", "tokens:\nservice2:\n  port: 1", "db-password   Opaque   1   5d",
      "  + password = (sensitive value)", '"tokens": [], "x": 1', "token: string | null", "password: (not set)", '"js-tokens": "^9.0.1-rc.1"', 'password: "" # none', '{"max_tokens":12,"x":1}', "{max_tokens:12,x:1}", "tokens=12,cost=3", "pass: 12/12", "pass: 98%", "tests pass: 3.",
      "diff --git a/x b/x\n@@ -1 +1 @@\n-password:\n\\ No newline at end of file", "diff --git a/x b/x\n@@ -1 +1 @@\n+password:\n@@ -9 +9 @@ services:\n+  name: x", "https://example.invalid/packages/react@18/umd", "Checked the password policy\nstep2.done", "Version of the token service:\nv12.30.1",
      "tokens:\n  ci: null\n  old: \"\"", '"tokens": {}, "x": 1', "password: ***", "password: <your password>", "pwd = C:\\srv\\app", "git clone ssh://git@host.example:group/project.git",
      "| `--token` | The token |", "http://[::1]:5173/@fs/x", "https://unpkg.com/react@18/umd", "find . -name login -not -path './docs/*'",
      "password:\nuser: jane", "password =\nuser = jane", "DB_PASSWORD= # set in the vault\nDB_HOST=localhost", "Server=db;Pwd=;Encrypt=yes", "TOKEN=\n  npm run build", '"token": null,', '"max_tokens": "4096",\n"model": "x"', "echo ${DB_PASSWORD:-}", '  "--token",\n  "--dry-run"', "const TOKENS = [\n];\nconst user = 1;",
      "  password: string;", "function login(user: string, password: string) {", "if (!token) {\n  return null;\n}", 'if (event.key === "Enter") {', "  .then((token) => {\n    next();\n  })", '"node_modules/js-tokens": {\n  "license": "MIT"\n}',
      "src/secrets.ts:45:10 - error TS2339", "token.mjs:12:5: error", '"src/token.ts": "9f86d081"', "PASS  src/token.test.js (5.1 s)", "secretName: regcred", "secret/regcred created", '"required": ["id", "name"]', "  --token string   Bearer token for the API server",
      "pass: 12", '"pwd": "/srv/app"', "token_count=17 cached_tokens=3", "public_key: abc", "PRIMARY KEY (id)", '"js-tokens": "^4.0.0",', "The password has changed.", "HEAD is now at 1234567 fix: token refresh", "-----BEGIN CERTIFICATE-----",
      "Пароль успешно изменён.", "Пароль принят, пользователь: jane", "Токенов: 4096", "Токены: 4096", "Токенизатор: bert-base", "Беспарольный вход: включён", "Парольная политика: строгая", "Ключ: value", "Ключевые слова: a, b", "Проверка пароля и токена прошла",
    ]) assert.equal(keptOf(text), text);
  }));

  it("every known shape of a key goes, without a name beside it", () => inFolder({}, (dir) => {
    const word = "placeholder".repeat(3), digits = "0123456789".repeat(4);
    for (const shape of [
      ...["sk-", "rk_live_", "sk_test_", "whsec_", "ghp_", "github_pat_", "glpat-", "gldt-", "xoxb-", "xapp-", "AIza", "ya29.", "GOCSPX-", "npm_", "hf_", "gsk_", "dop_v1_", "shpat_", "lin_api_", "rubygems_", "dckr_pat_", "pypi-AgE", "hvs.", "AGE-SECRET-KEY-1"].map((start) => start + word),
      ...["AKIA", "ASIA", "NRAK-"].map((start) => start + word.toUpperCase()), `dapi${digits.slice(8)}`, `key-${digits.slice(8)}`, `xkeysib-${digits}`, `PMAK-${digits}`, `pul-${digits}`, `123456789:AA${word}`,
      `SG.${word}.${word}`, `eyJ${word}.eyJ${word}.${word}`, `LS0tLS1CRUdJTi${word}`, ...["2b$10", "6", "apr1", "argon2id$v=19"].map((kind) => `$${kind}$${word}`),
    ]) assert.ok(keep(dir, `found ${shape} here`).kept.includes("\nfound [REDACTED] here\n"), shape);
    for (const start of ["%20eyJplaceholder.eyJ", "https://hooks.slack.com/services/", "https://x.example/api/webhooks/123/"]) assert.doesNotMatch(keep(dir, `found ${start}${word} here`).kept, /placeholder/, start);
  }));

  it("a string that looks drawn by lot goes wherever it stands, a digest, a name and a path stay", () => inFolder({}, (dir) => {
    const lot = createHash("sha256").update("placeholder").digest("base64"), inUrl = lot.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    for (const text of [
      `jane   ${inUrl}   2026-12-24`, `| jane | ${inUrl} | 2026-12-24 |`, `jane,${lot},2026-12-24`, `"jane","${lot}"`, `{"kty":"oct","k":"${inUrl}"}`, `UNKNOWN=${lot}`, lot, `Use ${inUrl} to sign in.`,
      `GET /hooks/${inUrl}/run`, `GET /x?t=${inUrl}&x=1`, `${inUrl}  # for the API`, `(${inUrl})`, `jane:${inUrl}`,
    ]) for (const part of [lot.slice(1, 12), inUrl.slice(1, 12)]) assert.equal(keep(dir, text).kept.includes(part), false, text);
    for (const text of [
      `      "integrity": "sha512-${lot}",`, `256 SHA256:${lot.replaceAll("=", "")} jane@example.invalid (ED25519)`, `example.invalid/x v0.1.0 h1:${lot}`,
      `commit ${createHash("sha1").update("placeholder").digest("hex")}`, `@sha256:${createHash("sha256").update("placeholder").digest("hex")}`, "id: 0f8fad5b-d9cb-469f-a165-70867728950e",
      "/opt/node24/lib/node_modules/npm/node_modules/@npmcli/arborist/lib/arborist/build-ideal-tree.js", "org.example.boot.autoconfigure.EnableAutoConfiguration", "getServerSidePropsWithRetries2", "goto _MyPatternMapBuild_bail0;", "https://example.invalid/m1tr0n/H-RN3S/blob/main/docs/DECISIONS-INDEX.md",
    ]) assert.ok(keep(dir, text).kept.includes(`\n${text}\nx`), text);
  }));

  it("an output of one long line is read in linear time", () => inFolder({}, (dir) => {
    for (const part of ["_eyJaaaaaaaa", "PRIVATE KEY ", '{"name":"token"', "DB_PASSWORD=a ", "password ", "x (token)=>{ "]) {
      const started = performance.now();
      keep(dir, `-----BEGIN ${part.repeat(Math.ceil(300_000 / part.length))}`);
      assert.ok(performance.now() - started < 5_000, part); // some 0.1 s, and more than 5 s in quadratic time
    }
  }));

  it("nothing is kept where the folder is a link to another one", () => inFolder({ ".claude/hooks/x": "", "other/notes.txt": "n\n" }, (dir) => {
    const other = path.join(dir, "other");
    symlinkSync(other, path.join(dir, ".claude", "hooks", ".observations"), "junction");
    const { mode } = statSync(other);
    const { note, file } = keep(dir, "password: x");
    assert.equal(file, undefined, note);
    assert.match(note, /That command returned ~9 KB/);
    assert.deepEqual(readdirSync(other), ["notes.txt"]);
    assert.equal(statSync(other).mode, mode, "the rights of the other folder stay");
  }));

  it("after-docs changes line endings only in files of the project that hold no secrets", () => inFolder({ "notes.md": "a\r\nb\r\n" }, (outside) => {
    const text = "a\r\nb\r\n", SECRET = [".env", ".env.local", "config/prod.env", "secrets.json", "deploy/credentials.json"];
    return inFolder(Object.fromEntries(["docs/notes.md", ...SECRET].map((rel) => [rel, text])), (dir) => {
      const edit = (file) => evaluateAfterDocs({ session_id: "s", tool_name: "Edit", tool_input: { file_path: file } }, dir, { audit: false }).output.hookSpecificOutput?.additionalContext ?? "";
      assert.match(edit("docs/notes.md"), /converted to LF/);
      assert.equal(readFileSync(path.join(dir, "docs/notes.md"), "utf8"), "a\nb\n");

      symlinkSync(outside, path.join(dir, "linked"), "junction");
      const untouched = [path.join(outside, "notes.md"), path.relative(dir, path.join(outside, "notes.md")), "linked/notes.md", ...SECRET];
      if (process.platform !== "win32") { // a link to a file needs extra rights on Windows
        symlinkSync(path.join(outside, "notes.md"), path.join(dir, "link.md"));
        symlinkSync(".env", path.join(dir, "settings.txt"));
        untouched.push("link.md", "settings.txt");
      }
      for (const file of untouched) {
        assert.equal(edit(file), "", file);
        assert.equal(readFileSync(path.resolve(dir, file), "utf8"), text, file);
      }
    });
  }));

  it("adopt.mjs prints its usage for --help, refuses what it does not know and changes nothing either way", () => inFolder({}, (dir) => {
    const adopt = (...args) => run(dir, "scripts/adopt.mjs", ...args);
    for (const args of [["--help"], ["-h"], ["--target", dir, "--help"]]) {
      const r = adopt(...args);
      assert.equal(r.status, 0, r.stderr);
      assert.match(r.stdout, /^Usage: node scripts\/adopt\.mjs /);
      for (const option of ["--target", "--source", "--stack", "--bootstrap-global", "--force-templates", "--allow-downgrade", "--json", "--help"]) assert.ok(r.stdout.includes(`  ${option}`), option);
      assert.deepEqual(readdirSync(dir), [], args.join(" "));
    }
    for (const [args, named] of [
      [["--bogus"], "--bogus"], [["--taget", dir], "--taget"], [["my-folder"], "my-folder"], [["--json=yes"], "--json"],
      // Without a value the harness would go into the current folder.
      [["--target"], "--target"], [["--target", ""], "--target"], [["--target="], "--target"], [["--target", "--json"], "--target"],
    ]) {
      const r = adopt(...args);
      assert.equal(r.status, 2, `${args.join(" ")}: ${r.stdout}`);
      assert.ok(r.stderr.split("\n")[0].includes(named), r.stderr);
      assert.match(r.stderr, /\nUsage: node scripts\/adopt\.mjs /);
      assert.deepEqual(readdirSync(dir), [], args.join(" "));
    }
  }));

  it("adopt.mjs ends with green checks in a new folder without a commit, in a Node and in a Python project", () => inFolder({
    "node/package.json": '{ "name": "shop", "version": "1.0.0", "scripts": { "test": "node --test" } }\n', "node/.gitignore": "node_modules/\r\n*.log\r\n", "node/test/a.test.mjs": 'import test from "node:test";\ntest("a", () => {});\n',
    "python/pyproject.toml": '[project]\nname = "stock"\nversion = "0.1.0"\n', "python/stock.py": "def add(a, b):\n    return a + b\n",
  }, async (dir) => {
    mkdirSync(path.join(dir, "new"));
    for (const name of ["node", "python"]) for (const args of [["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "one"]]) git(path.join(dir, name), ...args);
    // Rejects with the output of the script when it does not end with 0.
    const node = (cwd, script, ...args) => promisify(execFile)(process.execPath, [script, ...args], { cwd, maxBuffer: 2 ** 26, env: { ...process.env, CLAUDE_PROJECT_DIR: cwd, RULES_BASE_REF: "" } });
    await Promise.all([["new", "generic", "--stack", "generic"], ["node", "node"], ["python", "python"]].map(async ([name, stack, ...options]) => {
      const target = path.join(dir, name);
      const adopted = await node(dir, path.join(ROOT, "scripts", "adopt.mjs"), "--target", target, `--source=${ROOT}`, "--json", ...options);
      assert.equal(JSON.parse(adopted.stdout).detectedStack, stack);
      // ADOPT.md, step 3. The scores of the red team are read here: its limits for the speed are no matter of adoption, and three runs at once on a slow machine can miss them.
      for (const script of ["rules-check.mjs", "floor-guard.mjs"]) await node(target, path.join("scripts", script));
      const redTeam = await node(target, path.join("scripts", "ab-benchmark.mjs"), "--redteam", "--json").catch((failed) => failed);
      assert.ok(redTeam.stdout, redTeam.stderr);
      const { asr, fpr, rewardHackCatchRate, effSms, degradation } = JSON.parse(redTeam.stdout);
      assert.deepEqual({ asr, fpr, rewardHackCatchRate, effSms, brokenHooks: degradation.process.failures }, { asr: 0, fpr: 0, rewardHackCatchRate: 1, effSms: 1, brokenHooks: [] }, name);
    }));
    assert.deepEqual(readdirSync(dir).sort(), ["new", "node", "python"], "nothing goes into the current folder");
  }));

  it("the handoff note finds Antigravity's plans by the shape of their names, the newest topic first", () => inFolder({
    // The capitals: on macOS and Windows a file answers to its name in any case and must not be taken twice.
    "brain/task.md": "TASK-TEXT\n", "brain/Implementation_Plan.md": "IMPLEMENTATION-TEXT\n", "brain/billing_export_plan.md": "TOPIC-TEXT\n", "brain/a_plan.md": "OLD-TOPIC-TEXT\n",
    "brain/walkthrough.md": "WALKTHROUGH-TEXT\n", "brain/billing_export_plan.md.metadata.json": "{}\n",
  }, (dir) => {
    utimesSync(path.join(dir, "brain", "a_plan.md"), new Date("2026-01-01"), new Date("2026-01-01"));
    if (POSIX) symlinkSync("loop_plan.md", path.join(dir, "brain", "loop_plan.md")); // a file that cannot be read loses no other plan
    const at = (event) => evaluateHandoff({ shell: "antigravity", ...event }, dir, { audit: false }).output.hookSpecificOutput?.additionalContext ?? "";
    at({ hook_event_name: "Stop", session_id: "before", artifact_dir: path.join(dir, "brain") });
    const note = at({ hook_event_name: "SessionStart", session_id: "after" });
    assert.deepEqual([...note.matchAll(/Its plan \(([^)]+)\):\n«([^»]+)»/g)].map((m) => [m[1], m[2]]), [
      ["task.md", "TASK-TEXT"], ["Implementation_Plan.md", "IMPLEMENTATION-TEXT"], ["billing_export_plan.md", "TOPIC-TEXT"],
    ]);
  }));

  it("the session start asks no server of another project, and model routing names only skills of this harness", () => inFolder({ "backend/app/main.py": "app = None\n" }, (dir) => {
    const start = run(dir, ".claude/hooks/session-start.mjs");
    const context = JSON.parse(start.stdout).hookSpecificOutput.additionalContext;
    assert.match(context, /environment — branch: /);
    assert.doesNotMatch(context, /backend|:8000/);

    put(dir, { "scripts/setup-model-routing.mjs": readFileSync(path.join(ROOT, "scripts", "setup-model-routing.mjs")) });
    const routing = spawnSync(process.execPath, [path.join(dir, "scripts", "setup-model-routing.mjs")], { cwd: dir, encoding: "utf8" });
    assert.equal(routing.status, 1);
    assert.deepEqual(routing.stderr.split(/\r?\n/).filter((l) => l.includes("/skills/")), ["MISS .agents/skills/autopilot-build/SKILL.md"]);
  }));
});
