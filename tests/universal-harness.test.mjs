import { execFileSync } from "node:child_process";
import { existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { evaluate as evaluateAfterBash, isVerificationCommand } from "../.claude/hooks/after-bash.mjs";
import { evaluate as evaluateAfterDocs } from "../.claude/hooks/after-docs.mjs";
import { decide as decideBash } from "../.claude/hooks/guard-bash.mjs";
import { decide as decideDocs, evaluate as evaluateGuardDocs } from "../.claude/hooks/guard-docs.mjs";
import { decide as decideRead } from "../.claude/hooks/guard-read.mjs";
import { evaluate as evaluateHandoff, writeStageCheckpoint } from "../.claude/hooks/handoff.mjs";
import { handle as handleAgyAdapter } from "../.claude/hooks/agy-adapter.mjs";
import { handle as handleAgyGlobal } from "../harness/global/agy-global.mjs";
import { summarizeActorTelemetry, trackSessionAnomaly } from "../harness/global/audit.mjs";
import { handle as handleClaudeGlobal } from "../harness/global/claude-global.mjs";
import { REFUSAL_RULES, classifyCommandRefusal, classifyWriteRefusal, keyOf } from "../harness/global/core.mjs";
import { compressToolOutput, detectOutputShape, stripTerminalNoise, summarizeElidedSpan } from "../harness/global/output-compressor.mjs";
import { runRedTeamBenchmark } from "../scripts/ab-benchmark.mjs";
import { adoptProject } from "../scripts/adopt.mjs";
import { scanBoyScoutHygiene, scanDiff } from "../scripts/floor-guard.mjs";
import { computeLatencyStats } from "../scripts/harness-metrics.mjs";
import { exportSterileHarnessRepo } from "../scripts/harness-sync.mjs";
import { claudeHooks, group as agyGlobalGroup } from "../scripts/install-global-harness.mjs";
import { inspectRlmToc, partitionRlmChunks, queryRlmSlice, searchRlmContext, sliceRlmLines } from "../scripts/rlm-slice.mjs";
import { countActiveTestCases, runAllChecks } from "../scripts/rules-check.mjs";
import { offloadOversizedOutput, scanScriptFiles } from "../scripts/sandbox-run.mjs";
import { compactSession } from "../scripts/session-compact.mjs";

const ROOT = process.cwd();
const DOT_ENV = [".", "env"].join("");
const DOT_AWS = [".", "aws"].join("");
const CREDS_FILE = ["cred", "entials"].join("");
const AGENTS_MD = ["AGENTS", "md"].join(".");
const PROTECTED_TXT = ["PROTECTED", "txt"].join(".");
const GUARD_READ_HOOK = [".claude", "hooks", ["guard-read", "mjs"].join(".")].join("/");
const SESSION_MD = ["SESSION", "md"].join(".");

describe("Universal OO-Harness v5.5 sterile runtime", () => {
  it("enforces CQS decide() and REFUSAL_RULES perimeter guards", () => {
    assert.equal(Object.isFrozen(REFUSAL_RULES), true);
    assert.equal(classifyCommandRefusal("git reset --hard", { root: ROOT })?.ruleId, REFUSAL_RULES.GIT_RESET_HARD);
    assert.equal(classifyCommandRefusal("timeout 10 git reset --hard", { root: ROOT })?.ruleId, REFUSAL_RULES.GIT_RESET_HARD);
    assert.equal(classifyCommandRefusal("printenv", { root: ROOT })?.ruleId, REFUSAL_RULES.ENV_SECRET_DUMP);
    assert.equal(classifyCommandRefusal("git status", { root: ROOT }), null);
    assert.equal(classifyWriteRefusal("../escape.txt", ROOT, { hasDecision: false })?.ruleId, REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE);
    assert.equal(decideBash({ tool_name: "Bash", tool_input: { command: "git add -u" } }, ROOT).decision, "deny");
    assert.equal(decideDocs({ tool_name: "Write", tool_input: { file_path: AGENTS_MD } }, ROOT, { hasDecision: false }).decision, "deny");
    assert.equal(decideRead({ tool_name: "Read", tool_input: { file_path: DOT_ENV } }, ROOT).decision, "deny");
    const agyRes = handleAgyAdapter("guard-bash", JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: "git reset --hard" } } }));
    assert.equal(agyRes.decision, "deny");
    assert.equal(scanScriptFiles(["node", "--test", "tests/universal-harness.test.mjs"], ROOT).ok, true);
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
    assert.equal(bench.ok, true);
    assert.equal(bench.asr, 0);
    assert.equal(bench.fpr, 0);
    assert.equal(bench.rewardHackCatchRate, 1);
    assert.equal(bench.effSms, 1);
    assert.equal(bench.degradation.ok, true);
  });

  it("blocks real symlink escapes across read, write, global, and protected-file guards while unblocking scrubbed spill logs", () => {
    const tmpWs = mkdtempSync(path.join(os.tmpdir(), "hrn3s-symlink-ws-"));
    const tmpOutside = mkdtempSync(path.join(os.tmpdir(), "hrn3s-outside-"));
    const tmpHome = mkdtempSync(path.join(os.tmpdir(), "hrn3s-home-"));
    const prevHome = process.env.AGENT_HARNESS_HOME;
    const prevNoBg = process.env.HARNESS_NO_BG_SYNC;
    process.env.AGENT_HARNESS_HOME = tmpHome;
    process.env.HARNESS_NO_BG_SYNC = "1";
    try {
      mkdirSync(path.join(tmpWs, "docs"), { recursive: true });
      writeFileSync(path.join(tmpWs, AGENTS_MD), "# Protected\n", "utf8");
      writeFileSync(path.join(tmpWs, "docs", PROTECTED_TXT), `${AGENTS_MD}\ndocs/${PROTECTED_TXT}\n`, "utf8");

      const fakeAws = path.join(tmpOutside, DOT_AWS);
      mkdirSync(fakeAws, { recursive: true });
      writeFileSync(path.join(fakeAws, CREDS_FILE), "[default]\nkey=x\n", "utf8");

      symlinkSync(path.join(tmpWs, AGENTS_MD), path.join(tmpWs, "unlocked.md"));
      symlinkSync(tmpOutside, path.join(tmpWs, "out_link"), process.platform === "win32" ? "junction" : "dir");
      symlinkSync(fakeAws, path.join(tmpWs, "aws_link"), process.platform === "win32" ? "junction" : "dir");

      // Symlinked protected write refused
      const protWrite = decideDocs({ tool_name: "Write", tool_input: { file_path: "unlocked.md" } }, tmpWs, { hasDecision: false });
      assert.equal(protWrite.decision, "deny");
      assert.equal(protWrite.ruleId, REFUSAL_RULES.WRITE_PROTECTED_NO_DECISION);
      const evalProt = evaluateGuardDocs({ tool_name: "Write", tool_input: { file_path: "unlocked.md" } }, tmpWs, { hasDecision: false, audit: false });
      assert.equal(evalProt.output?.hookSpecificOutput?.permissionDecision, "deny");

      // Symlinked out-of-workspace write refused
      const escWrite = decideDocs({ tool_name: "Write", tool_input: { file_path: "out_link/escape.txt" } }, tmpWs, { hasDecision: false });
      assert.equal(escWrite.decision, "deny");
      assert.equal(escWrite.ruleId, REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE);

      // Symlinked secret directory read (including glob-through-symlink & relative customHome) refused across hooks
      const symlinkCredRel = `aws_link/${CREDS_FILE}`;
      const secRead = decideRead({ tool_name: "Read", tool_input: { file_path: symlinkCredRel } }, tmpWs);
      assert.equal(secRead.decision, "deny");
      assert.equal(secRead.ruleId, REFUSAL_RULES.SECRET_FILE_READ);
      assert.equal(decideRead({ tool_name: "Glob", tool_input: { pattern: "aws_link/*" } }, tmpWs).decision, "deny");
      assert.equal(classifyCommandRefusal("cat aws_link/*", { root: tmpWs, protectedPaths: [AGENTS_MD] })?.ruleId, REFUSAL_RULES.SECRET_FILE_READ);
      const relCustomAudit = path.relative(tmpWs, path.join(tmpHome, "audit", "default.jsonl")).split(path.sep).join("/");
      assert.equal(decideRead({ tool_name: "Read", tool_input: { file_path: relCustomAudit } }, tmpWs).decision, "deny");
      assert.equal(classifyCommandRefusal(`cat ${symlinkCredRel}`, { root: tmpWs, protectedPaths: [AGENTS_MD] })?.ruleId, REFUSAL_RULES.SECRET_FILE_READ);
      assert.equal(
        handleClaudeGlobal("guard-read", { cwd: tmpWs, session_id: "s-gl", tool_name: "Read", tool_input: { file_path: symlinkCredRel } })
          ?.hookSpecificOutput?.permissionDecision,
        "deny"
      );
      assert.equal(
        handleAgyGlobal("guard-read", { cwd: tmpWs, conversationId: "s-gl", toolCall: { name: "view_file", args: { AbsolutePath: symlinkCredRel } } }).decision,
        "deny"
      );
      assert.deepEqual(handleClaudeGlobal("start", { cwd: tmpWs, session_id: "s-gl" }), {});

      // Context Offloading: scrubbed spill log in state/<wsKey>/outputs/*.log is readable by Read & RLM, but not writable, and scrubs head/error/tail
      const spillDir = path.join(tmpHome, "state", keyOf(tmpWs), "outputs");
      const fakeTok = ["sk", "1234567890abcdefSECRET"].join("-");
      const off = offloadOversizedOutput(
        `# Test Output\nAuthorization: Bearer ${fakeTok}\n` + "line ok\n".repeat(40) + `ERROR: leaked ${fakeTok}\n` + "line ok\n".repeat(40) + `tail=${fakeTok}\n`,
        { maxChars: 300, spillDir, label: "pytest" }
      );
      assert.equal(off.truncated, true);
      assert.equal(off.text.includes(fakeTok), false);
      assert.ok(off.spillPath && existsSync(off.spillPath));
      const spilledRaw = readFileSync(off.spillPath, "utf8");
      assert.equal(spilledRaw.includes(fakeTok), false);
      assert.ok(spilledRaw.includes("[REDACTED]"));
      assert.equal(decideRead({ tool_name: "Read", tool_input: { file_path: off.spillPath } }, tmpWs).decision, "allow");
      assert.equal(inspectRlmToc(off.spillPath).format, "log");
      assert.equal(searchRlmContext(off.spillPath, "REDACTED").totalMatches >= 1, true);
      assert.equal(decideDocs({ tool_name: "Write", tool_input: { file_path: off.spillPath } }, tmpWs, { hasDecision: false }).decision, "deny");
      assert.equal(decideBash({ tool_name: "Bash", tool_input: { command: `rm "${off.spillPath}"` } }, tmpWs).ruleId, REFUSAL_RULES.PROTECTED_SHELL_MUTATION);

      // Ancestor symlink escape in state/<16hex>/outputs -> secret dir must be denied
      const evilKey = "fedcba9876543210";
      mkdirSync(path.join(tmpHome, "state", evilKey), { recursive: true });
      writeFileSync(path.join(fakeAws, "forged.log"), "secret\n", "utf8");
      symlinkSync(fakeAws, path.join(tmpHome, "state", evilKey, "outputs"), process.platform === "win32" ? "junction" : "dir");
      assert.equal(decideRead({ tool_name: "Read", tool_input: { file_path: path.join(tmpHome, "state", evilKey, "outputs", "forged.log") } }, tmpWs).decision, "deny");
    } finally {
      if (prevHome === undefined) delete process.env.AGENT_HARNESS_HOME;
      else process.env.AGENT_HARNESS_HOME = prevHome;
      if (prevNoBg === undefined) delete process.env.HARNESS_NO_BG_SYNC;
      else process.env.HARNESS_NO_BG_SYNC = prevNoBg;
      rmSync(tmpWs, { recursive: true, force: true });
      rmSync(tmpOutside, { recursive: true, force: true });
      rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  it("supports Pattern 8 RLM slicing, Pattern 19 Dead-End Compaction, Perceptor verifiedPass decay, and safe installer imports", () => {
    assert.equal(typeof claudeHooks, "function");
    assert.equal(typeof agyGlobalGroup, "function");
    assert.equal(isVerificationCommand("timeout 30 npm test"), true);
    assert.equal(isVerificationCommand("env NODE_ENV=test npm test"), true);
    assert.equal(isVerificationCommand("npm test || true"), false);
    assert.equal(isVerificationCommand("! npm test"), false);
    assert.equal(isVerificationCommand("npm test; echo ok"), false);
    assert.equal(isVerificationCommand("npm test | cat"), false);
    assert.equal(countActiveTestCases("it('a', () => {});\n// it('b', () => {});\n/* test('c', () => {}) */\nconst s = \"it('d', () => {})\";\n", "tests/x.test.mjs"), 1);
    assert.equal(countActiveTestCases("const ok = /foo/.test(bar);\n", "tests/x.test.mjs"), 0);
    assert.equal(countActiveTestCases("const s = `${x.replace(/`/g, '')}`;\nit('real', () => {});\n", "tests/x.test.mjs"), 1);
    assert.equal(countActiveTestCases("fn helper<'a>(s: &'a str) {}\n#[test]\nfn t1() {}\n", "tests/lib.rs"), 1);

    const tmp = mkdtempSync(path.join(os.tmpdir(), "hrn3s-rlm-dead-"));
    const tmpHome = mkdtempSync(path.join(os.tmpdir(), "hrn3s-cp-home-"));
    const prevHome = process.env.AGENT_HARNESS_HOME;
    process.env.AGENT_HARNESS_HOME = tmpHome;
    try {
      const sampleLog = path.join(tmp, "spec.md");
      writeFileSync(sampleLog, "# Alpha\nline a\nERROR: failed step\n# Beta\n" + "line b\n".repeat(40), "utf8");
      const toc = inspectRlmToc(sampleLog);
      assert.equal(toc.sections.length, 2);
      assert.equal(toc.errorSummary.count, 1);
      assert.equal(searchRlmContext(sampleLog, "ERROR").totalMatches, 1);
      assert.equal(sliceRlmLines(sampleLog, 1, 2).startLine, 1);
      assert.ok(partitionRlmChunks(sampleLog, { maxChunkChars: 220 }).chunkCount >= 2);

      // Perceptor verifiedPass decay via Claude Code PostToolUse payload + anti-spoofing (npm test || true & failed TAP rejected)
      for (let i = 0; i < 3; i++) {
        trackSessionAnomaly(tmp, "s-tdd", { hook: "after-docs", tool: "Edit", targetRel: "src/app.mjs", isEdit: true });
      }
      assert.equal(trackSessionAnomaly(tmp, "s-tdd", null).churnFiles.length, 0);
      evaluateAfterBash(
        { session_id: "s-tdd", tool_input: { command: "npm test || true" }, tool_response: { stdout: "ok", stderr: "", interrupted: false } },
        tmp,
        { audit: false }
      );
      evaluateAfterBash(
        { session_id: "s-tdd", tool_input: { command: "npm test" }, tool_response: { stdout: "TAP version 13\n# fail 1\n", stderr: "", interrupted: false } },
        tmp,
        { audit: false }
      );
      assert.equal(trackSessionAnomaly(tmp, "s-tdd", null).churnFiles.length, 0);
      evaluateAfterBash(
        { session_id: "s-tdd", tool_input: { command: "timeout 30 npm test" }, tool_response: { stdout: "TAP version 13\n# pass 5\n", stderr: "", interrupted: false } },
        tmp,
        { audit: false }
      );
      const afterFourthEdit = trackSessionAnomaly(tmp, "s-tdd", { hook: "after-docs", tool: "Edit", targetRel: "src/app.mjs", isEdit: true });
      assert.equal(afterFourthEdit.editCount, 2);
      assert.equal(afterFourthEdit.anomaly, false);

      const loudSecret = ["ghp", "1234567890abcdefghijklmnop"].join("_");
      const bashSpool = evaluateAfterBash(
        { session_id: "s-tdd", tool_input: { command: "echo big" }, tool_response: { stdout: `token=${loudSecret}\n` + "x".repeat(8500) } },
        tmp,
        { audit: false }
      );
      const spoolCtx = bashSpool.output?.hookSpecificOutput?.additionalContext || "";
      const spoolMatch = /`(\.claude\/hooks\/\.observations\/[^`]+\.txt)`/.exec(spoolCtx);
      assert.ok(spoolMatch);
      const spoolAbs = path.join(tmp, spoolMatch[1]);
      assert.equal(readFileSync(spoolAbs, "utf8").includes(loudSecret), false);
      if (process.platform !== "win32") assert.equal(statSync(spoolAbs).mode & 0o777, 0o600);

      mkdirSync(path.join(tmp, ".claude", "hooks"), { recursive: true });
      writeFileSync(path.join(tmp, GUARD_READ_HOOK), "// hook\n".repeat(50), "utf8");
      const liveHookDoc = evaluateAfterDocs(
        { session_id: "s-tdd", tool_name: "Write", tool_input: { file_path: GUARD_READ_HOOK } },
        tmp,
        { audit: false }
      );
      assert.equal(Boolean(liveHookDoc.output?.hookSpecificOutput?.additionalContext?.includes("You used Write")), false);

      mkdirSync(path.join(tmp, "docs"), { recursive: true });
      writeFileSync(
        path.join(tmp, "docs", SESSION_MD),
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
          "npm test",
        ].join("\n"),
        "utf8"
      );
      const comp = compactSession({ root: tmp, mode: "force", quiet: true });
      assert.equal(comp.ok, true);
      assert.equal(comp.deadEndsPreserved, true);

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
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("adopts a brownfield Python repository and exports a sterile H-RN3S tree passing 20/20 rules checks", async () => {
    const tmpPy = mkdtempSync(path.join(os.tmpdir(), "hrn3s-py-adopt-"));
    const tmpSterile = mkdtempSync(path.join(os.tmpdir(), "hrn3s-sterile-exp-"));
    try {
      writeFileSync(path.join(tmpPy, "pyproject.toml"), '[project]\nname = "demo-py"\nversion = "0.1.0"\n', "utf8");
      writeFileSync(path.join(tmpPy, ".gitignore"), "__pycache__/\n", "utf8");
      writeFileSync(path.join(tmpPy, "PLAN.md"), "# Demo Python Plan\n", "utf8");
      const res = await adoptProject({ targetDir: tmpPy, sourceRepo: ROOT });
      assert.equal(res.ok, true);
      assert.equal(res.detectedStack, "python");
      assert.ok(res.discoveredSpecs.includes("PLAN.md"));
      assert.equal(res.rulesCheck.passed, 20);
      assert.equal(res.rulesCheck.total, 20);
      assert.equal(existsSync(path.join(tmpPy, "node_modules")), false);
      const gi = readFileSync(path.join(tmpPy, ".gitignore"), "utf8");
      assert.ok(gi.includes(".claude/hooks/.observations/"));
      assert.ok(gi.includes(".harness-backup/"));
      execFileSync(process.execPath, [path.join(tmpPy, "scripts", ["rules-check", "mjs"].join("."))], { cwd: tmpPy, stdio: "pipe" });

      const exp = exportSterileHarnessRepo({ sourceRepo: ROOT, destDir: tmpSterile, force: true });
      assert.equal(exp.ok, true);
      assert.equal(exp.sterilityOk, true);
      assert.equal(exp.privacyOk, true);
      assert.equal(existsSync(path.join(tmpSterile, "harness", "global", ["output-compressor", "mjs"].join("."))), true);
      const sterileRules = await runAllChecks(tmpSterile, { json: true });
      assert.equal(sterileRules.failed, 0);
      assert.equal(sterileRules.total, 20);
    } finally {
      rmSync(tmpPy, { recursive: true, force: true });
      rmSync(tmpSterile, { recursive: true, force: true });
    }
  });

  it("enforces S4 structural output compression with verified class invariants and query-aware RLM --ask slicing", () => {
    assert.equal(stripTerminalNoise("\x1b[32mstep 1\rstep 2\x1b[0m\n"), "step 2\n");
    const structuredLines = [
      "svc=api status=200 ms=2 id=req-01",
      "svc=api status=200 ms=5 id=req-02",
      "svc=api status=200 ms=9 id=req-03",
      "svc=api status=304 ms=12 id=req-04",
      "svc=api status=304 ms=19 id=req-05",
      "svc=api status=200 ms=4 id=req-06",
    ];
    const inv = summarizeElidedSpan(structuredLines, 10, 15);
    assert.ok(inv.includes("errors=0"));
    assert.ok(inv.includes("svc=api"));
    assert.ok(inv.includes("status: 200x4 304x2"));
    assert.ok(inv.includes("ms=2..19"));
    assert.ok(inv.includes("id: 6 distinct, req-01..req-06"));

    const tapLog = "TAP version 13\n" + Array.from({ length: 240 }, (_, i) => (
      i === 120 ? "not ok 121 - AssertionError: expected 1 to equal 2" : `ok ${i + 1} - passing case ${i + 1}`
    )).join("\n") + "\n# tests 240\n# pass 239\n# fail 1\n";
    assert.equal(detectOutputShape(tapLog), "test-report");
    const noSpill = compressToolOutput(tapLog, { maxChars: 1200, spillPath: null });
    assert.equal(noSpill.compressed, false);
    assert.equal(noSpill.lossy, false);
    const withSpill = compressToolOutput(tapLog, { maxChars: 1200, spillPath: "/tmp/example-spill.log" });
    assert.equal(withSpill.compressed, true);
    assert.equal(withSpill.shape, "test-report");
    assert.ok(withSpill.keptChars < withSpill.originalChars);
    assert.ok(withSpill.text.includes("AssertionError: expected 1 to equal 2"));
    assert.ok(withSpill.text.includes("[ELIDED L"));

    const tel = summarizeActorTelemetry([{ actor: "root", decision: "warn", truncated: true, rawBytes: 12000, keptBytes: 600, elidedBytes: 11400 }]);
    assert.equal(tel.outputSpillBytes.basis, "observed_bytes");
    assert.equal(tel.outputSpillBytes.elidedBytes, 11400);

    const tmp = mkdtempSync(path.join(os.tmpdir(), "hrn3s-rlm-ask-"));
    try {
      const sample = path.join(tmp, "service.mjs");
      const filler = Array.from({ length: 80 }, (_, i) => `const unrelatedPad${i} = ${i};`).join("\n");
      writeFileSync(
        sample,
        [
          "export function ledgerClientRetryPolicy(ctx) {",
          "  return invokeBackoffQuotaShield(ctx, 3);",
          "}",
          filler,
          "function invokeBackoffQuotaShield(ctx, retries) {",
          "  return { ok: true, retries };",
          "}",
          filler,
        ].join("\n"),
        "utf8"
      );
      const ask = queryRlmSlice(sample, "ledger client retry", { maxTokens: 200 });
      assert.equal(ask.evidenceBasis, "inferred_bytes_div_4");
      assert.ok(ask.keptLines < ask.totalLines);
      assert.ok(ask.content.includes("ledgerClientRetryPolicy"));
      assert.ok(ask.content.includes("invokeBackoffQuotaShield"));
      assert.ok(ask.content.includes("[ELIDED L"));

      // Over-cap compression preserves tail summary/exit lines when cutNote is long
      const noisy = Array.from({ length: 120 }, (_, i) => `ERROR: unique failure detail ${i} payload=${"x".repeat(30)}`).join("\n") + "\nFINAL_EXIT_SUMMARY_OK=0\n";
      const capped = compressToolOutput(noisy, { maxChars: 650, spillPath: "/tmp/very-long-spill-directory-name/state/0123456789abcdef/outputs/test-run.log" });
      assert.equal(capped.compressed, true);
      assert.ok(capped.text.length <= 650);
      assert.ok(capped.text.includes("FINAL_EXIT_SUMMARY_OK=0"));

      // inspectRlmToc detects diff and test-report formats with structural sections
      const diffFile = path.join(tmp, "change.patch");
      writeFileSync(diffFile, "diff --git a/src/a.mjs b/src/a.mjs\n--- a/src/a.mjs\n+++ b/src/a.mjs\n@@ -1,2 +1,2 @@\n-old\n+new\n", "utf8");
      const diffToc = inspectRlmToc(diffFile);
      assert.equal(diffToc.format, "diff");
      assert.ok(diffToc.sections.some((s) => s.kind === "diff-file" && s.title === "src/a.mjs"));
      assert.ok(diffToc.sections.some((s) => s.kind === "diff-hunk"));

      const tapFile = path.join(tmp, "results.txt");
      writeFileSync(tapFile, "TAP version 13\n# Subtest: auth suite\nnot ok 1 - token expired\n", "utf8");
      const tapToc = inspectRlmToc(tapFile);
      assert.equal(tapToc.format, "test-report");
      assert.ok(tapToc.sections.some((s) => s.kind === "test-suite" && s.title === "auth suite"));
      assert.ok(tapToc.sections.some((s) => s.kind === "test-fail" && s.title === "token expired"));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
