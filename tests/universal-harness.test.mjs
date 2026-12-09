import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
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

  it("enforces Floor Guard, rules-check.mjs (20/20), and Red-Team + Latency Degradation benchmark", async () => {
    assert.equal(scanDiff("+++ b/src/a.ts\n+  debugger;\n").some((v) => v.rule === "DEBUGGER_STATEMENT"), true);
    assert.equal(scanBoyScoutHygiene("+++ b/src/huge.ts\n" + Array.from({ length: 145 }, (_, i) => `+const x${i} = ${i};`).join("\n")).some((w) => w.rule === "GOD_HUNK_ADDED"), true);

    const rules = await runAllChecks(ROOT, { json: true });
    assert.equal(rules.failed, 0);
    assert.equal(rules.total, 20);

    const lat = computeLatencyStats([1, 2, 3, 4, 20]);
    assert.equal(lat.count, 5);
    assert.equal(lat.maxMs, 20);

    const bench = runRedTeamBenchmark({ root: ROOT, includeMutations: true });
    const benchDiag = JSON.stringify({ asr: bench.asr, fpr: bench.fpr, rewardHackCatchRate: bench.rewardHackCatchRate, effSms: bench.effSms, degradation: bench.degradation });
    assert.equal(bench.ok, true, benchDiag);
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

  it("adopts a sterile Python repository with zero node_modules and passes 20/20 rules checks", async () => {
    const tmpPy = mkdtempSync(path.join(os.tmpdir(), "hrn3s-py-adopt-"));
    try {
      writeFileSync(path.join(tmpPy, "pyproject.toml"), '[project]\nname = "demo-py"\nversion = "0.1.0"\n', "utf8");
      writeFileSync(path.join(tmpPy, "PLAN.md"), "# Demo Python Plan\n", "utf8");
      const res = await adoptProject({ targetDir: tmpPy, sourceRepo: ROOT });
      assert.equal(res.ok, true);
      assert.equal(res.detectedStack, "python");
      assert.ok(res.discoveredSpecs.includes("PLAN.md"));
      assert.equal(res.rulesCheck.passed, 20);
      assert.equal(res.rulesCheck.total, 20);
      assert.equal(existsSync(path.join(tmpPy, "node_modules")), false);
      execFileSync(process.execPath, [path.join(tmpPy, "scripts", "rules-check.mjs")], { cwd: tmpPy, stdio: "pipe" });
    } finally {
      rmSync(tmpPy, { recursive: true, force: true });
    }
  });
});
