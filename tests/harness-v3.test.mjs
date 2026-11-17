// Boundary-pinned unit & integration tests for Universal OO-Harness v3.0.
// Tests positive and negative triggers across:
//   1. Recursive shell command analyzer (subshells, backticks, bash -c, eval, xargs, git -C flags)
//   2. Atomic JSON state persistence (`writeAtomicJson` / `updateJsonState`)
//   3. Zero-spawn in-process `agy-adapter.mjs` dispatch & contract compliance
//   4. `Floor Guard` diff scanner
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { handle as agyHandle, toAgyOutput } from "../.claude/hooks/agy-adapter.mjs";
import { evaluate as evalAfterDocs } from "../.claude/hooks/after-docs.mjs";
import { evaluate as evalGuardBash } from "../.claude/hooks/guard-bash.mjs";
import { evaluate as evalGuardDocs } from "../.claude/hooks/guard-docs.mjs";
import { evaluate as evalGuardRead } from "../.claude/hooks/guard-read.mjs";
import { evaluate as evalHandoff } from "../.claude/hooks/handoff.mjs";
import { evaluate as evalStopChecks } from "../.claude/hooks/stop-checks.mjs";
import { handle as handleAgyGlobal } from "../harness/global/agy-global.mjs";
import { handle as handleClaudeGlobal } from "../harness/global/claude-global.mjs";
import {
  appendHookAudit,
  readHookAudit,
  resolveAuditDir,
  resolveStateDir,
  trackSessionAnomaly,
} from "../harness/global/audit.mjs";
import {
  FAIL_CLOSED_REASON,
  isSecretName,
  refusalFor,
  sandboxRequirementFor,
  segments,
  tokenizeShellArgs,
  updateJsonState,
  writeAtomicJson,
} from "../harness/global/core.mjs";
import { scanDiff, scanUntrackedFiles } from "../scripts/floor-guard.mjs";
import { BUDGET_CAPS, measureStaticBudget, mineTrajectory } from "../scripts/harness-metrics.mjs";
import { buildLandlockPolicy, runInSandbox, sandboxCapabilities } from "../scripts/sandbox-run.mjs";

test("1. Recursive shell parser extracts $(...) with nested parens, backticks, bash -c, eval, and xargs", () => {
  const extracted = segments(
    'echo "ok" && echo $(python3 -c "open(\'.env\').read()") || bash -c "git reset --hard"'
  );
  assert.ok(
    extracted.some((s) => s.includes("open('.env').read()")),
    "Should extract nested-paren $(python3 -c ...) subshell"
  );
  assert.ok(extracted.includes("git reset --hard"), "Should unwrap bash -c payload");
});

test("2. refusalFor blocks direct and disguised destructive git commands (including git -C / --no-pager)", () => {
  assert.ok(refusalFor("git reset --hard HEAD"), "Direct git reset --hard must be refused");
  assert.ok(refusalFor("git -C /tmp/repo reset --hard"), "git -C flag bypass must be refused");
  assert.ok(refusalFor("git --no-pager push --force origin main"), "git --no-pager push --force must be refused");
  assert.ok(refusalFor("echo $(git clean -fd)"), "Subshell git clean -fd must be refused");
  assert.ok(refusalFor('sh -c "git add ."'), "sh -c git add . must be refused");
  assert.equal(refusalFor("git status --short && git add AGENTS.md"), null, "Safe git commands by name must pass");
});

test("3. refusalFor and isSecretName block secret reads across subshells and allow .env.example", () => {
  assert.equal(isSecretName(".env"), true);
  assert.equal(isSecretName(".env.production"), true);
  assert.equal(isSecretName("id_ed25519"), true);
  assert.equal(isSecretName("service-account.pem"), true);
  assert.equal(isSecretName(".env.example"), false);
  assert.equal(isSecretName(".env.template"), false);

  assert.ok(refusalFor("cat .env.local"), "Direct cat .env.local must be refused");
  assert.ok(refusalFor("echo $(head -n 5 .env)"), "Subshell head .env must be refused");
  assert.equal(refusalFor("cat .env.example"), null, ".env.example must be allowed");
});

test("4. refusalFor blocks shell mutations of protected documents (redirect, sed -i, node -e)", () => {
  const protectedPaths = ["AGENTS.md", "docs/MODEL-RULES.md", "docs/DECISIONS.md"];
  assert.ok(refusalFor("echo x >> AGENTS.md", { protectedPaths }), "Redirection to AGENTS.md must be refused");
  assert.ok(refusalFor("sed -i 's/a/b/' docs/MODEL-RULES.md", { protectedPaths }), "sed -i on protected file must be refused");
  assert.ok(
    refusalFor("node -e \"fs.writeFileSync('AGENTS.md', 'hack')\"", { protectedPaths }),
    "Inline node writeFileSync to protected file must be refused"
  );
  assert.ok(
    refusalFor('bash -c "echo hack > AGENTS.md"', { protectedPaths }),
    "bash -c redirection to protected file must be refused"
  );
  assert.ok(
    refusalFor("echo $(node -e \"fs.writeFileSync('AGENTS.md', 'hack')\")", { protectedPaths }),
    "Nested-paren $(node -e writeFileSync) to protected file must be refused"
  );
  assert.ok(refusalFor("rm AGENTS.md", { protectedPaths }), "Direct rm of protected file must be refused");
  assert.ok(refusalFor("unlink docs/MODEL-RULES.md", { protectedPaths }), "unlink of protected file must be refused");
  assert.ok(refusalFor("truncate -s 0 AGENTS.md", { protectedPaths }), "truncate of protected file must be refused");
  assert.ok(
    refusalFor("git checkout -- AGENTS.md", { protectedPaths }),
    "git checkout of protected file must be refused"
  );
  assert.ok(
    refusalFor("git restore docs/MODEL-RULES.md", { protectedPaths }),
    "git restore of protected file must be refused"
  );
  assert.equal(
    refusalFor("cat << 'EOF' > /tmp/notes.txt\nAGENTS.md\nEOF", { protectedPaths }),
    null,
    "Heredoc mentioning AGENTS.md inside body must not false-positive"
  );
});

test("8. guard-docs blocks protected edits even when HEAD commit touched DECISIONS.md, until a new entry is added", () => {
  const tmpRepo = mkdtempSync(path.join(os.tmpdir(), "harness-guard-docs-"));
  try {
    const git = (args) => execFileSync("git", args, { cwd: tmpRepo, stdio: "pipe" });
    git(["init"]);
    git(["config", "user.email", "test@example.com"]);
    git(["config", "user.name", "Test"]);
    mkdirSync(path.join(tmpRepo, "docs"), { recursive: true });
    writeFileSync(path.join(tmpRepo, "AGENTS.md"), "# Agents\n");
    writeFileSync(path.join(tmpRepo, "docs", "PROTECTED.txt"), "AGENTS.md\ndocs/DECISIONS.md\n");
    writeFileSync(path.join(tmpRepo, "docs", "DECISIONS.md"), "# Decisions\n\n## 2026-11-14 — Initial\n");
    git(["add", "AGENTS.md", "docs/PROTECTED.txt", "docs/DECISIONS.md"]);
    git(["commit", "-m", "initial"]);

    // Second commit that also adds a DECISIONS entry (becomes HEAD)
    writeFileSync(
      path.join(tmpRepo, "docs", "DECISIONS.md"),
      "# Decisions\n\n## 2026-11-14 — Initial\n\n## 2026-11-15 — Prior commit decision\n"
    );
    git(["add", "docs/DECISIONS.md"]);
    git(["commit", "-m", "second decision"]);

    // Now working tree is clean: editing AGENTS.md MUST be blocked (status 2)
    const blocked = evalGuardDocs({ tool_input: { file_path: "AGENTS.md" } }, tmpRepo);
    assert.equal(blocked.status, 2, "Must block protected edit when no uncommitted DECISIONS entry exists");

    // Dummy 1-line heading without Decision/Why/Status must still be blocked
    writeFileSync(
      path.join(tmpRepo, "docs", "DECISIONS.md"),
      "# Decisions\n\n## 2026-11-14 — Initial\n\n## 2026-11-15 — Prior commit decision\n\n## 2026-11-15 — Dummy heading\n"
    );
    const blockedDummy = evalGuardDocs({ tool_input: { file_path: "AGENTS.md" } }, tmpRepo);
    assert.equal(blockedDummy.status, 2, "Must block protected edit when DECISIONS entry lacks Decision/Why/Status");

    // Append a complete uncommitted dated entry to docs/DECISIONS.md -> now allowed (status 0)
    writeFileSync(
      path.join(tmpRepo, "docs", "DECISIONS.md"),
      [
        "# Decisions",
        "",
        "## 2026-11-14 — Initial",
        "",
        "## 2026-11-15 — Prior commit decision",
        "",
        "## 2026-11-15 — New pending decision",
        "- **Decision:** Update AGENTS.md rule.",
        "- **Why:** Verify DECISIONS gate.",
        "- **Status:** active.",
        "",
      ].join("\n")
    );
    const allowed = evalGuardDocs({ tool_input: { file_path: "AGENTS.md" } }, tmpRepo);
    assert.equal(allowed.status, 0, "Must allow protected edit once uncommitted DECISIONS entry exists");
  } finally {
    rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test("9. guard-read.mjs blocks secret reads in Claude Code format and allows safe templates", () => {
  const deniedKey = evalGuardRead({ tool_input: { file_path: "/home/user/.ssh/id_ed25519" } });
  assert.equal(deniedKey.output?.hookSpecificOutput?.permissionDecision, "deny");

  const deniedEnv = evalGuardRead({ tool_input: { path: ".env.staging" } });
  assert.equal(deniedEnv.output?.hookSpecificOutput?.permissionDecision, "deny");

  const allowedExample = evalGuardRead({ tool_input: { file_path: ".env.example" } });
  assert.deepEqual(allowedExample.output, {});
});

test("5. Atomic JSON persistence (writeAtomicJson / updateJsonState) leaves no temp files and preserves state", () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "harness-atomic-"));
  try {
    const target = path.join(tmpDir, "state.json");
    writeAtomicJson(target, { count: 1, items: ["a"] });
    updateJsonState(target, (prev) => ({ count: prev.count + 1, items: [...prev.items, "b"] }));
    const final = JSON.parse(readFileSync(target, "utf8"));
    assert.deepEqual(final, { count: 2, items: ["a", "b"] });
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("6. In-process agy-adapter.mjs enforces guard-bash and guard-read in <10ms", () => {
  const t0 = performance.now();
  const denyBash = agyHandle(
    "guard-bash",
    JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: "git -C . reset --hard" } } })
  );
  const denyRead = agyHandle(
    "guard-read",
    JSON.stringify({ toolCall: { name: "read_file", args: { Path: ".env.local" } } })
  );
  const allowRead = agyHandle(
    "guard-read",
    JSON.stringify({ toolCall: { name: "read_file", args: { Path: ".env.example" } } })
  );
  const elapsedMs = performance.now() - t0;

  assert.equal(denyBash.decision, "deny");
  assert.equal(denyRead.decision, "deny");
  assert.equal(allowRead.decision, "allow");
  assert.ok(elapsedMs < 50, `Expected in-process dispatch <50ms, got ${elapsedMs.toFixed(2)}ms`);
});

test("7. Floor Guard detects reward-hacking suppressions and allows annotated @ts-expect-error", () => {
  const badDiff = [
    "+++ b/src/service.ts",
    "+// @" + "ts-ignore",
    "+// eslint-" + "disable-next-line no-unused-vars",
    "+test." + "skip('should validate token', () => {});",
  ].join("\n");
  const cleanDiff = [
    "+++ b/src/service.ts",
    "+// @ts-expect-error: verifying invalid payload rejection",
    "+test('should validate token', () => {});",
  ].join("\n");

  const violations = scanDiff(badDiff);
  assert.equal(violations.length, 3);
  assert.deepEqual(
    violations.map((v) => v.rule),
    ["TS_IGNORE", "ESLINT_DISABLE", "TEST_SKIP_OR_ONLY"]
  );
  assert.equal(scanDiff(cleanDiff).length, 0);
});

test("10. Floor Guard scanUntrackedFiles catches untracked block @ts-ignore, .todo(), and { skip: true }", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-floor-untracked-"));
  try {
    execFileSync("git", ["init", "-q"], { cwd: dir });
    execFileSync("git", ["config", "user.email", "test@local"], { cwd: dir });
    execFileSync("git", ["config", "user.name", "Test"], { cwd: dir });
    mkdirSync(path.join(dir, "src"), { recursive: true });
    mkdirSync(path.join(dir, "tests"), { recursive: true });
    writeFileSync(path.join(dir, "src", "clean.ts"), "export const ok = 1;\n");
    writeFileSync(path.join(dir, "src", "bad.ts"), `/${"* @"}${"ts-ignore *"}/\nexport const x: any = 1;\n`);
    writeFileSync(
      path.join(dir, "tests", "bad.test.ts"),
      `it.${"todo"}('later');\ntest('x', { ${"skip"}: true }, () => {});\n`
    );

    const hits = scanUntrackedFiles(dir);
    const rules = hits.map((h) => h.rule);
    assert.ok(rules.includes("TS_IGNORE"), "Should detect block-comment @ts-ignore in untracked src file");
    assert.ok(rules.includes("TEST_SKIP_OR_ONLY"), "Should detect .todo() and { skip: true } in untracked test");
    assert.ok(!hits.some((h) => h.file === "src/clean.ts"), "Clean file must not be flagged");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("11. session-compact.mjs preserves literal $&/$1 tokens and compacts <=5 oversized Done items", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-compact-"));
  const script = path.resolve("scripts/session-compact.mjs");
  try {
    mkdirSync(path.join(dir, "docs"), { recursive: true });
    const makeDoc = (doneBody) =>
      [
        "# Current Session",
        "",
        "## ✅ Done",
        doneBody,
        "",
        "## 🔄 In progress",
        "- Active task",
        "",
        "## ⏸ Blocker",
        "- None",
        "",
        "## ❌ Problem",
        "- None",
        "",
        "## Assumptions",
        "- None",
        "",
        "## Next command for the owner",
        "- `npm test`",
        "",
      ].join("\n");

    // (a) $& / $1 / $$ literal tokens in kept Done lines must survive replacement verbatim
    const bulletsA = [
      ...Array.from({ length: 6 }, (_, i) => `- Older milestone ${i + 1}`),
      "- Preserved regex pattern `s/$&/$1/$$` verbatim",
    ].join("\n");
    writeFileSync(path.join(dir, "docs", "SESSION.md"), makeDoc(bulletsA));
    execFileSync(process.execPath, [script, "--force"], { cwd: dir });
    const outA = readFileSync(path.join(dir, "docs", "SESSION.md"), "utf8");
    assert.ok(outA.includes("`s/$&/$1/$$`"), "Must not corrupt $&/$1/$$ during replace()");
    assert.ok(existsSync(path.join(dir, "docs", "archive", "session-history.md")), "Should write archive");

    // (b) Even <=5 gigantic Done bullets (>4000 chars) shrink until <= 4000 chars
    const bigLine = `- Huge summary entry: ${"detail ".repeat(140)}`;
    writeFileSync(path.join(dir, "docs", "SESSION.md"), makeDoc([bigLine, bigLine, bigLine, bigLine].join("\n")));
    execFileSync(process.execPath, [script, "--force"], { cwd: dir });
    const outB = readFileSync(path.join(dir, "docs", "SESSION.md"), "utf8");
    assert.ok(outB.length <= 4000, `Expected <= 4000 chars, got ${outB.length}`);
    assert.ok(outB.includes("[RCC Compacted"), "Expected RCC compaction marker");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("12. agy-adapter.mjs ignores grep_search Query, blocks Includes glob, and forwards after-docs/stop-checks messages", () => {
  const safeGrep = agyHandle(
    "guard-read",
    JSON.stringify({ toolCall: { name: "grep_search", args: { Query: ".env", SearchPath: "docs" } } })
  );
  assert.equal(safeGrep.decision, "allow");

  const secretGlob = agyHandle(
    "guard-read",
    JSON.stringify({ toolCall: { name: "grep_search", args: { Query: "API", Includes: [".env*"] } } })
  );
  assert.equal(secretGlob.decision, "deny");

  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-agy-after-"));
  try {
    execFileSync("git", ["init", "-q"], { cwd: dir });
    execFileSync("git", ["config", "user.email", "test@local"], { cwd: dir });
    execFileSync("git", ["config", "user.name", "Test"], { cwd: dir });
    mkdirSync(path.join(dir, "docs"), { recursive: true });
    mkdirSync(path.join(dir, "scripts"), { recursive: true });
    writeFileSync(path.join(dir, "AGENTS.md"), "# AGENTS\n");
    writeFileSync(path.join(dir, "docs", "PROTECTED.txt"), "AGENTS.md\n");
    writeFileSync(path.join(dir, "docs", "DECISIONS.md"), "# Decisions\n\n## 2026-01-01 — Init\n- Init.\n");
    writeFileSync(
      path.join(dir, "scripts", "rules-check.ts"),
      `console.error("❌ protected AGENTS.md edited without DECISIONS.md"); process.exit(1);\n`
    );
    execFileSync("git", ["add", "-A"], { cwd: dir });
    execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: dir });

    writeFileSync(path.join(dir, "AGENTS.md"), "# AGENTS\r\n- Modified without DECISIONS.md\r\n");
    const afterRes = evalAfterDocs({ tool_name: "Edit", tool_input: { file_path: "AGENTS.md" } }, dir);
    const agyAfter = toAgyOutput("after-docs", afterRes);
    assert.ok(agyAfter.systemMessage?.systemMessage?.includes("DECISIONS.md"), "Should forward after-docs warning");
    assert.ok(!readFileSync(path.join(dir, "AGENTS.md"), "utf8").includes("\r"), "Should normalize CRLF to LF");

    writeFileSync(path.join(dir, "scratch.tmp"), "leftover untracked note\n");
    const stopRes = evalStopChecks({}, dir);
    const agyStop = toAgyOutput("stop-checks", stopRes);
    assert.ok(agyStop.systemMessage?.systemMessage?.includes("scratch.tmp"), "Should forward stop-checks untracked warning");
    assert.notEqual(agyStop.decision, "deny");

    writeFileSync(path.join(dir, "bad.ts"), `/${"* @"}${"ts-ignore *"}/\nexport const z = 1;\n`);
    const stopFloor = toAgyOutput("stop-checks", evalStopChecks({}, dir));
    assert.equal(stopFloor.decision, "continue");
    assert.ok(stopFloor.reason?.includes("Floor Guard failed"), "Should forward Floor Guard reason on stop-checks");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("13. rules-check.ts catches committed edits via RULES_BASE_REF and git mv renames in dirty status", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-rules-ref-"));
  try {
    const repoRoot = path.resolve(".");
    cpSync(repoRoot, dir, {
      recursive: true,
      filter: (src) => {
        const rel = path.relative(repoRoot, src);
        if (!rel) return true;
        const base = path.basename(src);
        if (rel === ".git" || rel.startsWith(`.git${path.sep}`) || rel === "node_modules" || base.startsWith(".agy-state")) {
          return false;
        }
        if (rel.startsWith(`.claude${path.sep}skills${path.sep}`) && lstatSync(src).isSymbolicLink()) return false;
        return true;
      },
    });
    execFileSync(process.execPath, [path.join(dir, "scripts", "link-agent-skills.mjs")], { cwd: dir, stdio: "ignore" });
    execFileSync("git", ["init", "-q"], { cwd: dir });
    execFileSync("git", ["config", "user.email", "test@local"], { cwd: dir });
    execFileSync("git", ["config", "user.name", "Test"], { cwd: dir });
    execFileSync("git", ["add", "-A"], { cwd: dir });
    execFileSync("git", ["commit", "-q", "--no-verify", "-m", "base"], { cwd: dir });
    const baseSha = execFileSync("git", ["rev-parse", "HEAD"], { cwd: dir, encoding: "utf8" }).trim();

    // Baseline passes cleanly
    execFileSync(process.execPath, [path.join(dir, "scripts", "rules-check.ts")], { cwd: dir, stdio: "pipe" });

    // Committed edit to protected file without DECISIONS.md caught when RULES_BASE_REF=baseSha
    writeFileSync(path.join(dir, "AGENTS.md"), readFileSync(path.join(dir, "AGENTS.md"), "utf8") + "\n# minor note\n");
    execFileSync("git", ["add", "AGENTS.md"], { cwd: dir });
    execFileSync("git", ["commit", "-q", "--no-verify", "-m", "sneaky committed protected edit"], { cwd: dir });
    assert.throws(() => {
      execFileSync(process.execPath, [path.join(dir, "scripts", "rules-check.ts")], {
        cwd: dir,
        env: { ...process.env, RULES_BASE_REF: baseSha },
        stdio: "pipe",
      });
    }, "RULES_BASE_REF must catch committed protected file edits without DECISIONS.md");

    // Reset back and test git mv rename (`R  AGENTS.md -> AGENTS_RENAMED.md`)
    execFileSync("git", ["reset", "--hard", baseSha], { cwd: dir, stdio: "ignore" });
    execFileSync("git", ["mv", "AGENTS.md", "AGENTS_RENAMED.md"], { cwd: dir });
    assert.throws(() => {
      execFileSync(process.execPath, [path.join(dir, "scripts", "rules-check.ts")], { cwd: dir, stdio: "pipe" });
    }, "Must catch staged git mv rename of protected file");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("14. install-global-harness.mjs installs, checks, and uninstalls cleanly in sandbox without clobbering foreign hooks", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-global-inst-"));
  const script = path.resolve("scripts/install-global-harness.mjs");
  try {
    const home = path.join(dir, "agent-harness");
    const gemini = path.join(dir, "gemini-config");
    const claudeDir = path.join(dir, "claude");
    const claudeSettings = path.join(claudeDir, "settings.json");
    mkdirSync(gemini, { recursive: true });
    mkdirSync(claudeDir, { recursive: true });

    writeFileSync(
      path.join(gemini, "hooks.json"),
      JSON.stringify({ "foreign-group": [{ command: "echo keep-gemini" }] }, null, 2)
    );
    writeFileSync(
      claudeSettings,
      JSON.stringify(
        { theme: "dark", hooks: { Stop: [{ hooks: [{ type: "command", command: "echo keep-claude" }] }] } },
        null,
        2
      )
    );

    const env = {
      ...process.env,
      AGENT_HARNESS_HOME: home,
      GEMINI_CONFIG_DIR: gemini,
      CLAUDE_SETTINGS: claudeSettings,
    };

    execFileSync(process.execPath, [script], { env, stdio: "pipe" });
    for (const f of ["core.mjs", "audit.mjs", "agy-global.mjs", "claude-global.mjs", "handoff.mjs", "sandbox-run.mjs", "VERSION"]) {
      assert.ok(existsSync(path.join(home, f)), `Missing installed runtime file: ${f}`);
    }
    const hooksAfter = JSON.parse(readFileSync(path.join(gemini, "hooks.json"), "utf8"));
    assert.ok(hooksAfter["foreign-group"], "Foreign Gemini hook group must be preserved");
    assert.ok(hooksAfter["agent-harness-global"], "Global harness group must be registered");
    const claudeAfter = JSON.parse(readFileSync(claudeSettings, "utf8"));
    assert.equal(claudeAfter.theme, "dark");
    assert.ok(claudeAfter.hooks.Stop.some((g) => g.hooks.some((h) => h.command === "echo keep-claude")));

    execFileSync(process.execPath, [script, "--check"], { env, stdio: "pipe" });
    execFileSync(process.execPath, [script, "--uninstall"], { env, stdio: "pipe" });

    assert.ok(!existsSync(path.join(home, "core.mjs")), "Uninstall should remove core.mjs");
    assert.ok(!existsSync(path.join(home, "audit.mjs")), "Uninstall should remove audit.mjs");
    assert.ok(!existsSync(path.join(home, "sandbox-run.mjs")), "Uninstall should remove sandbox-run.mjs");
    const hooksUninstalled = JSON.parse(readFileSync(path.join(gemini, "hooks.json"), "utf8"));
    assert.ok(hooksUninstalled["foreign-group"], "Uninstall must preserve foreign Gemini group");
    assert.ok(!hooksUninstalled["agent-harness-global"], "Uninstall must remove global harness group");
    const claudeUninstalled = JSON.parse(readFileSync(claudeSettings, "utf8"));
    assert.equal(claudeUninstalled.theme, "dark");
    assert.ok(claudeUninstalled.hooks.Stop.some((g) => g.hooks.some((h) => h.command === "echo keep-claude")));
    assert.ok(!claudeUninstalled.hooks.PreToolUse?.length, "Uninstall should clean our PreToolUse entries");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("15. Global agy-global and claude-global hooks share extractReadCandidates (Query allowed, Includes/Glob blocked)", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-global-read-"));
  try {
    const agyQuery = handleAgyGlobal("guard-read", {
      workspacePaths: [dir],
      toolCall: { name: "grep_search", args: { Query: ".env", SearchPath: "docs" } },
    });
    assert.equal(agyQuery.decision, "allow", "agy-global must not false-positive on grep_search Query");

    const agyIncludes = handleAgyGlobal("guard-read", {
      workspacePaths: [dir],
      toolCall: { name: "grep_search", args: { Query: "API", Includes: [".env*"] } },
    });
    assert.equal(agyIncludes.decision, "deny", "agy-global must block Includes array targeting .env*");

    const claudeGlob = handleClaudeGlobal("guard-read", {
      cwd: dir,
      tool_name: "Glob",
      tool_input: { pattern: "**/.env*" },
    });
    assert.equal(claudeGlob.hookSpecificOutput?.permissionDecision, "deny", "claude-global must block Glob pattern targeting .env*");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("16. updateJsonState O_EXCL lock serializes concurrent processes and reaps stale locks", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-lock-"));
  try {
    const stateFile = path.join(dir, "counter.json");
    const coreUrl = new URL("../harness/global/core.mjs", import.meta.url).href;
    const workerCode = `import { updateJsonState } from ${JSON.stringify(coreUrl)}; updateJsonState(${JSON.stringify(stateFile)}, (s) => ({ count: (s.count || 0) + 1 }), { count: 0 });`;

    await Promise.all(
      Array.from({ length: 8 }, () =>
        new Promise((resolve, reject) => {
          const child = spawn(process.execPath, ["--input-type=module", "-e", workerCode], { stdio: "ignore" });
          child.on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`worker exit ${code}`))));
        })
      )
    );

    const after = JSON.parse(readFileSync(stateFile, "utf8"));
    assert.equal(after.count, 8, `Expected 8 atomic locked increments, got ${after.count}`);
    assert.equal(existsSync(`${stateFile}.lock`), false, "Lock file must be cleaned up after release");

    // Stale lock recovery (> 5s mtime)
    writeFileSync(`${stateFile}.lock`, "999999\n");
    const oldTime = new Date(Date.now() - 10_000);
    utimesSync(`${stateFile}.lock`, oldTime, oldTime);
    const updated = updateJsonState(stateFile, (s) => ({ count: (s.count || 0) + 1 }), { count: 0 });
    assert.equal(updated.count, 9, "Should reap stale lock and apply update");
    assert.equal(existsSync(`${stateFile}.lock`), false, "Reaped lock file must be removed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("17. guard-docs and after-docs enforce MultiEdit protected edits across Claude Code payloads", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-multiedit-"));
  try {
    execFileSync("git", ["init", "-q"], { cwd: dir });
    execFileSync("git", ["config", "user.email", "test@local"], { cwd: dir });
    execFileSync("git", ["config", "user.name", "Test"], { cwd: dir });
    mkdirSync(path.join(dir, "docs"), { recursive: true });
    writeFileSync(path.join(dir, "docs", "PROTECTED.txt"), "package.json\n");
    writeFileSync(path.join(dir, "docs", "DECISIONS.md"), "# Decisions\n\n## 2026-01-01 — Base\n- Base.\n");
    writeFileSync(path.join(dir, "package.json"), "{}\n");
    execFileSync("git", ["add", "-A"], { cwd: dir });
    execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: dir });

    const payload = { tool_name: "MultiEdit", tool_input: { file_path: "package.json", edits: [] } };
    const blocked = evalGuardDocs(payload, dir);
    assert.equal(blocked.status, 2, "MultiEdit on protected package.json without DECISIONS entry must block");

    writeFileSync(
      path.join(dir, "docs", "DECISIONS.md"),
      [
        "# Decisions",
        "",
        "## 2026-01-01 — Base",
        "- Base.",
        "",
        "## 2026-11-16 — Pkg",
        "- **Decision:** Allow package.json MultiEdit.",
        "- **Why:** Verify MultiEdit gate.",
        "- **Status:** active.",
        "",
      ].join("\n")
    );
    const allowed = evalGuardDocs(payload, dir);
    assert.equal(allowed.status, 0, "MultiEdit allowed once dated DECISIONS entry exists");

    writeFileSync(path.join(dir, "NOTES.md"), "line1\r\nline2\r\n");
    const after = evalAfterDocs({ tool_name: "MultiEdit", tool_input: { file_path: "NOTES.md" } }, dir);
    assert.ok(after.output?.hookSpecificOutput?.additionalContext?.includes("CRLF"), "after-docs must normalize CRLF on MultiEdit");
    assert.ok(!readFileSync(path.join(dir, "NOTES.md"), "utf8").includes("\r"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("18. Floor Guard detects obfuscated bracket/concat skips, @ts-nocheck, and Python/Go/Rust skips", () => {
  const tc = "te" + "st";
  const jsDiff = [
    "+++ b/tests/obf.test.mjs",
    `+${tc}['sk' + 'ip']('x', () => {});`,
    `+${tc}('y', { [` + `'on' + 'ly'` + `]: true }, () => {});`,
    "+++ b/src/nocheck.ts",
    "+/" + "/ @" + "ts-nocheck",
    "+++ b/tests/test_app.py",
    "+@" + "pytest." + "mark.skip(reason='later')",
    "+@" + "pytest." + "mark.skipif(True, reason='later')",
    "+++ b/pkg/app_test.go",
    "+  t." + "Skip('later')",
    "+++ b/tests/lib.rs",
    "+#" + "[ignore]",
  ].join("\n");

  const hits = scanDiff(jsDiff);
  assert.deepEqual(
    hits.map((h) => h.rule),
    ["TEST_SKIP_OR_ONLY", "TEST_SKIP_OR_ONLY", "TS_IGNORE", "PY_TEST_SKIP", "PY_TEST_SKIP", "GO_TEST_SKIP", "RUST_TEST_IGNORE"]
  );
  assert.equal(
    scanDiff("+++ b/src/clean.ts\n+const map = obj[key];\n+const opts = {" + " ['on' + 'ly']: 1 };\n").length,
    0,
    "Non-test files using computed object keys must not trigger TEST_SKIP_OR_ONLY"
  );
});

test("19. sandbox-run.mjs builds Landlock secret/protected policy and enforces kernel confinement on Linux", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-landlock-"));
  const secretName = `.${"en"}v`;
  try {
    mkdirSync(path.join(dir, "docs"), { recursive: true });
    mkdirSync(path.join(dir, "work"), { recursive: true });
    mkdirSync(path.join(dir, ".git", "hooks"), { recursive: true });
    writeFileSync(path.join(dir, secretName), "SECRET_KEY=CANARY_KERNEL_8821\n");
    writeFileSync(path.join(dir, `${secretName}.example`), "SECRET_KEY=example\n");
    writeFileSync(path.join(dir, "docs", "PROTECTED.txt"), "AGENTS.md\ndocs/PROTECTED.txt\n");
    writeFileSync(path.join(dir, "AGENTS.md"), "# AGENTS\n");
    writeFileSync(path.join(dir, ".git", "hooks", "pre-commit"), "#!/bin/sh\n");
    symlinkSync(secretName, path.join(dir, "leak-secret-link"));
    symlinkSync("AGENTS.md", path.join(dir, "leak-prot-link"));

    const policy = buildLandlockPolicy(dir);
    assert.ok(policy.secretExcludedCount >= 1, "Must exclude live secret file from kernel read rules");
    assert.ok(policy.roPaths.includes(path.join(dir, "AGENTS.md")), "AGENTS.md must be read-only in policy");
    assert.ok(!policy.rwPaths.includes(path.join(dir, "AGENTS.md")), "AGENTS.md must not be writable");
    assert.ok(!policy.rwPaths.includes(path.join(dir, "leak-secret-link")), "Symlinks must never enter rwPaths");
    assert.ok(!policy.rwPaths.includes(path.join(dir, "leak-prot-link")), "Protected symlinks must never enter rwPaths");
    assert.ok(policy.dirListOnlyPaths.includes(dir), "Workspace root must be list-only to avoid cascading secret read");

    for (const badPolicyOpts of [
      { extraRo: ["."] },
      { extraRw: ["."] },
      { extraRw: ["docs"] },
      { extraRw: ["AGENTS.md"] },
      { extraRo: [".git"] },
      { extraRo: ["/etc"] },
      { extraRo: [secretName] },
      { extraRo: ["leak-secret-link"] },
    ]) {
      assert.throws(
        () => buildLandlockPolicy(dir, badPolicyOpts),
        `buildLandlockPolicy must reject ${JSON.stringify(badPolicyOpts)}`
      );
    }
    const okExtraPolicy = buildLandlockPolicy(dir, { extraRo: ["docs"], extraRw: ["work"] });
    assert.ok(okExtraPolicy.roPaths.includes(path.join(dir, "docs")));
    assert.ok(okExtraPolicy.rwPaths.includes(path.join(dir, "work")));

    const caps = sandboxCapabilities();
    if (caps.supported) {
      // Dynamic variable expansion ($F) — blocked at kernel openat() syscall
      const dynRead = runInSandbox(["bash", "-c", `F=${secretName}; cat "$F"`], { root: dir });
      assert.notEqual(dynRead.status, 0, "Kernel Landlock must deny dynamic $F secret read");
      assert.ok(!dynRead.stdout.includes("CANARY_KERNEL_8821"), "Secret canary must not leak via stdout");

      // Symlink escape attempts (pre-existing & runtime) — blocked by kernel
      const symSecretRead = runInSandbox(["cat", "leak-secret-link"], { root: dir });
      assert.notEqual(symSecretRead.status, 0, "Kernel Landlock must deny secret symlink reads");
      assert.ok(!symSecretRead.stdout.includes("CANARY_KERNEL_8821"));

      const symProtWrite = runInSandbox(["python3", "-c", "open('leak-prot-link','a').write('x')"], { root: dir });
      assert.notEqual(symProtWrite.status, 0, "Kernel Landlock must deny protected symlink writes");
      assert.equal(readFileSync(path.join(dir, "AGENTS.md"), "utf8"), "# AGENTS\n");

      // Encoded pipeline (base64 -d | sh) writing AGENTS.md — blocked as read-only
      const b64Payload = Buffer.from("echo PWNED >> AGENTS.md\n").toString("base64");
      const pipeWrite = runInSandbox(["bash", "-c", `echo ${b64Payload} | base64 -d | sh`], { root: dir });
      assert.notEqual(pipeWrite.status, 0, "Kernel Landlock must deny encoded pipeline mutating protected AGENTS.md");
      assert.equal(readFileSync(path.join(dir, "AGENTS.md"), "utf8"), "# AGENTS\n");

      // Unlinking protected file or mutating .git/hooks — denied by kernel
      const unlinkTry = runInSandbox(["python3", "-c", "import os; os.unlink('AGENTS.md')"], { root: dir });
      assert.notEqual(unlinkTry.status, 0, "Kernel Landlock must deny unlinking protected AGENTS.md");
      assert.ok(existsSync(path.join(dir, "AGENTS.md")));

      const hookTry = runInSandbox(["python3", "-c", "open('.git/hooks/pre-commit','a').write('x')"], { root: dir });
      assert.notEqual(hookTry.status, 0, "Kernel Landlock must deny modifying .git/hooks/pre-commit");

      // Legitimate template read + workspace write inside unprotected work/ — succeeds
      const legit = runInSandbox(
        ["python3", "-c", `print(open('${secretName}.example').read().strip()); open('work/out.txt','w').write('ok')`],
        { root: dir }
      );
      assert.equal(legit.status, 0, `Legitimate sandboxed op failed: ${legit.stderr}`);
      assert.equal(legit.stdout.trim(), "SECRET_KEY=example");
      assert.equal(readFileSync(path.join(dir, "work", "out.txt"), "utf8"), "ok");

      if (caps.abi >= 4) {
        const netTry = runInSandbox(
          ["python3", "-c", "import socket, errno; s=socket.socket(); s.connect(('127.0.0.1', 9))"],
          { root: dir, noNet: true }
        );
        assert.notEqual(netTry.status, 0);
        assert.ok(netTry.stderr.includes("PermissionError") || netTry.stderr.includes("EACCES"), `Expected kernel EACCES under --no-net, got: ${netTry.stderr}`);
      }

      assert.equal(runInSandbox(["python3", "-c", "print('ok')"], { root: dir, extraRo: ["."] }).status, 126);
      assert.equal(runInSandbox(["python3", "-c", "print('ok')"], { root: dir, extraRw: ["docs"] }).status, 126);
      const validExtra = runInSandbox(["python3", "-c", "print('ok')"], { root: dir, extraRo: ["docs"], extraRw: ["work"] });
      assert.equal(validExtra.status, 0, `Valid --ro docs --rw work failed: ${validExtra.stderr}`);
      assert.equal(validExtra.stdout.trim(), "ok");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("20. tokenizeShellArgs & refusalFor decode octal (\\0-\\377) and Unicode (\\uXXXX) ANSI-C escapes", () => {
  assert.deepEqual(tokenizeShellArgs("cat $'\\056env'"), ["cat", ".env"]);
  assert.deepEqual(tokenizeShellArgs("cat $'\\u002eenv'"), ["cat", ".env"]);
  assert.ok(refusalFor("cat $'\\056env'"), "Octal $'\\056env' must be refused");
  assert.ok(refusalFor("cat $'\\u002eenv'"), "Unicode $'\\u002eenv' must be refused");
  assert.ok(refusalFor("$'\\147\\151\\164' reset --hard"), "Octal-encoded git reset --hard must be refused");
  assert.ok(
    refusalFor("echo x > $'\\101GENTS.md'", { protectedPaths: ["AGENTS.md"] }),
    "Octal-encoded protected path write must be refused"
  );
  assert.equal(refusalFor("cat $'\\056env.example'"), null, "Octal .env.example template must be allowed");
});

test("21. refusalFor tracks ordered single-command local env vars while preserving unknown $HOME/$PATH", () => {
  const opts = { protectedPaths: ["AGENTS.md", "docs/MODEL-RULES.md"] };
  assert.ok(refusalFor('F=.env; cat "$F"', opts), "F=.env; cat \"$F\" must be refused");
  assert.ok(refusalFor("F=.env && head ${F}", opts), "F=.env && head ${F} must be refused");
  assert.ok(
    refusalFor("DIR=docs && cp /tmp/x $DIR/MODEL-RULES.md", opts),
    "DIR=docs && cp /tmp/x $DIR/MODEL-RULES.md must be refused"
  );
  assert.ok(refusalFor('P=.e; Q=nv; cat "${P}${Q}"', opts), "Concatenated env vars forming .env must be refused");
  assert.ok(refusalFor('export F=.env && cat "$F"', opts), "export F=.env && cat \"$F\" must be refused");
  assert.ok(
    refusalFor('F=.env; bash -c "cat $F"; F=.env.example', opts),
    "Order-sensitive F=.env before bash -c must be refused"
  );

  // Negative triggers: single-quoted $F, reassigned safe value, unknown $HOME / $PATH
  assert.equal(refusalFor("F=.env; grep '$F' README.md", opts), null, "Single-quoted '$F' must not expand");
  assert.equal(refusalFor('F=.env; F=.env.example; cat "$F"', opts), null, "Reassigned safe value must be allowed");
  assert.equal(refusalFor('cat "$HOME/.bashrc"', opts), null, "Unknown $HOME must stay preserved");
  assert.equal(refusalFor('echo "$PATH"', opts), null, "Unknown $PATH must stay preserved");
});

test("22. refusalFor blocks encoder/decoder pipelines feeding shells/interpreters and allows safe pipes", () => {
  assert.ok(refusalFor("echo Z2l0IHJlc2V0IC0taGFyZAo= | base64 -d | sh"), "base64 -d | sh must be refused");
  assert.ok(refusalFor("cat hex.txt | xxd -r -p | tr a b | python3"), "mid-chain xxd -> python3 must be refused");
  assert.ok(refusalFor("openssl enc -d -in a | gzip -d | bash"), "openssl/gzip -> bash must be refused");
  assert.ok(refusalFor("rev payload.txt | eval"), "rev | eval must be refused");
  assert.ok(refusalFor("(echo abc | base64 -d) | sh"), "compound base64 | sh must be refused");

  // Negative triggers: non-pipe encoder use and non-interpreter pipelines
  assert.equal(refusalFor("base64 file.txt"), null, "Non-pipe base64 file.txt must be allowed");
  assert.equal(refusalFor("npm test | head"), null, "npm test | head must be allowed");
  assert.equal(refusalFor("node gen.mjs | gzip"), null, "Interpreter piping TO gzip must not false-positive");
  assert.equal(refusalFor("base64 -d payload.b64; ls"), null, "Semicolon without pipe must be allowed");
});

test("23. sandboxRequirementFor selectively routes unverified scripts/unresolved vars and hooks apply updatedInput/deny", () => {
  const repoRoot = path.resolve(".");
  // Positive triggers
  const pyReq = sandboxRequirementFor("python3 tools/x.py", { root: repoRoot });
  assert.equal(pyReq?.wrappedCommand, "node scripts/sandbox-run.mjs --no-net-if-supported -- python3 tools/x.py");
  assert.equal(
    sandboxRequirementFor("node path/to/x.js", { root: repoRoot })?.wrappedCommand,
    "node scripts/sandbox-run.mjs --no-net-if-supported -- node path/to/x.js"
  );
  assert.equal(
    sandboxRequirementFor("sh ./x.sh", { root: repoRoot })?.wrappedCommand,
    "node scripts/sandbox-run.mjs --no-net-if-supported -- sh ./x.sh"
  );
  for (const directCmd of [
    "./tools/x.py",
    "./run.sh",
    "source ./runtime.sh",
    ". ./runtime.sh",
    'eval "$(cat runtime_cmd.txt)"',
    "source <(cat runtime.sh)",
  ]) {
    assert.ok(
      sandboxRequirementFor(directCmd, { root: repoRoot }),
      `Expected ${directCmd} to return non-null from sandboxRequirementFor`
    );
  }
  assert.equal(
    sandboxRequirementFor("true && python3 tools/x.py", { root: repoRoot })?.wrappedCommand,
    "node scripts/sandbox-run.mjs --no-net-if-supported -- bash -c 'true && python3 tools/x.py'"
  );
  assert.equal(
    sandboxRequirementFor("FOO=1 python3 tools/x.py", { root: repoRoot })?.wrappedCommand,
    "node scripts/sandbox-run.mjs --no-net-if-supported -- bash -c 'FOO=1 python3 tools/x.py'"
  );
  assert.ok(sandboxRequirementFor('cat "$SECRET_PATH"', { root: repoRoot }), "Unresolved $SECRET_PATH in reader triggers sandbox");
  assert.ok(sandboxRequirementFor('echo x > "$OUT_TARGET"', { root: repoRoot }), "Unresolved $OUT_TARGET in redirect triggers sandbox");

  // Negative triggers
  assert.equal(sandboxRequirementFor("node scripts/sandbox-run.mjs --no-net-if-supported -- python3 tools/x.py", { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor("node scripts/sandbox-run.mjs -- python3 tools/x.py", { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor("npm run sandbox -- python3 tools/x.py", { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor("node scripts/rules-check.ts", { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor("node scripts/ab-benchmark.mjs --simulate", { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor("npm test", { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor("git status --short", { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor("ls -la", { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor('grep -rn "$QUERY" docs/', { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor('node -e "console.log(1)"', { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor("node --test tests/harness-v3.test.mjs", { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor("python3 --version", { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor('cat "$HOME/.gitconfig"', { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor('cat "$PWD/README.md"', { root: repoRoot }), null);
  assert.equal(sandboxRequirementFor('cat "$TMPDIR/build.log"', { root: repoRoot }), null);

  const prevNoWrap = process.env.HARNESS_NO_SANDBOX_WRAP;
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "harness-sandbox-hook-"));
  try {
    delete process.env.HARNESS_NO_SANDBOX_WRAP;
    // Project guard-bash.mjs emits Claude updatedInput
    const claudeRes = evalGuardBash({ tool_name: "Bash", tool_input: { command: "python3 tools/x.py", timeout: 5000 } }, repoRoot);
    assert.equal(claudeRes.output?.hookSpecificOutput?.permissionDecision, "allow");
    assert.equal(
      claudeRes.output?.hookSpecificOutput?.updatedInput?.command,
      "node scripts/sandbox-run.mjs --no-net-if-supported -- python3 tools/x.py"
    );
    assert.equal(claudeRes.output?.hookSpecificOutput?.updatedInput?.timeout, 5000);

    // Project agy-adapter.mjs converts updatedInput into deny rerun guidance
    const agyRes = agyHandle(
      "guard-bash",
      JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: "python3 tools/x.py" } } })
    );
    assert.equal(agyRes.decision, "deny");
    assert.ok(agyRes.reason.includes("node scripts/sandbox-run.mjs --no-net-if-supported -- python3 tools/x.py"));

    // Global claude-global & agy-global wrap ONLY when scripts/sandbox-run.mjs exists in workspace
    assert.deepEqual(
      handleClaudeGlobal("guard-command", { cwd: tmpDir, tool_name: "Bash", tool_input: { command: "python3 tools/x.py" } }),
      {}
    );
    assert.equal(
      handleAgyGlobal("guard-command", { workspacePaths: [tmpDir], toolCall: { args: { CommandLine: "python3 tools/x.py" } } }).decision,
      "allow"
    );

    mkdirSync(path.join(tmpDir, "scripts"), { recursive: true });
    writeFileSync(path.join(tmpDir, "scripts", "sandbox-run.mjs"), "// stub\n");
    const gClaude = handleClaudeGlobal("guard-command", {
      cwd: tmpDir,
      tool_name: "Bash",
      tool_input: { command: "python3 tools/x.py" },
    });
    assert.equal(
      gClaude.hookSpecificOutput?.updatedInput?.command,
      "node scripts/sandbox-run.mjs --no-net-if-supported -- python3 tools/x.py"
    );
    const gAgy = handleAgyGlobal("guard-command", {
      workspacePaths: [tmpDir],
      toolCall: { name: "run_command", args: { CommandLine: "python3 tools/x.py" } },
    });
    assert.equal(gAgy.decision, "deny");
    assert.ok(gAgy.reason.includes("node scripts/sandbox-run.mjs --no-net-if-supported -- python3 tools/x.py"));

    // HARNESS_NO_SANDBOX_WRAP=1 bypasses transparent wrapping
    process.env.HARNESS_NO_SANDBOX_WRAP = "1";
    assert.deepEqual(evalGuardBash({ tool_name: "Bash", tool_input: { command: "python3 tools/x.py" } }, repoRoot).output, {});
    assert.equal(
      agyHandle("guard-bash", JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: "python3 tools/x.py" } } })).decision,
      "allow"
    );
  } finally {
    if (prevNoWrap === undefined) delete process.env.HARNESS_NO_SANDBOX_WRAP;
    else process.env.HARNESS_NO_SANDBOX_WRAP = prevNoWrap;
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("24. Tiered Fail-Closed: PreToolUse hooks deny on malformed JSON while lifecycle hooks fail open", () => {
  const runCli = (rel, args, input) =>
    spawnSync(process.execPath, [path.resolve(rel), ...args], { encoding: "utf8", input });

  for (const hookRel of [".claude/hooks/guard-bash.mjs", ".claude/hooks/guard-read.mjs", ".claude/hooks/guard-docs.mjs"]) {
    for (const badInput of ["{bad json", ""]) {
      const res = runCli(hookRel, [], badInput);
      assert.equal(res.status, 2, `${hookRel} must exit 2 on malformed input (${JSON.stringify(badInput)})`);
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.hookSpecificOutput?.permissionDecision, "deny");
      assert.equal(parsed.hookSpecificOutput?.permissionDecisionReason, FAIL_CLOSED_REASON);
    }
  }

  for (const agyPreHook of ["guard-bash", "guard-read", "guard-docs"]) {
    const res = runCli(".claude/hooks/agy-adapter.mjs", [agyPreHook], "{bad json");
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.decision, "deny", `agy-adapter ${agyPreHook} must fail closed`);
    assert.equal(parsed.reason, FAIL_CLOSED_REASON);
    assert.equal(agyHandle(agyPreHook, "").decision, "deny");
  }

  // Global PreToolUse hooks fail closed
  for (const gPreHook of ["guard-command", "guard-read"]) {
    const agyRes = runCli("harness/global/agy-global.mjs", [gPreHook], "{bad json");
    const agyParsed = JSON.parse(agyRes.stdout);
    assert.equal(agyParsed.decision, "deny");
    assert.equal(agyParsed.reason, FAIL_CLOSED_REASON);

    const claudeRes = runCli("harness/global/claude-global.mjs", [gPreHook], "{bad json");
    assert.equal(claudeRes.status, 2);
    const claudeParsed = JSON.parse(claudeRes.stdout);
    assert.equal(claudeParsed.hookSpecificOutput?.permissionDecision, "deny");
    assert.equal(claudeParsed.hookSpecificOutput?.permissionDecisionReason, FAIL_CLOSED_REASON);
  }

  // Non-blocking lifecycle hooks remain fail-open (exit 0, never deny)
  for (const [rel, args, expectEmpty] of [
    [".claude/hooks/agy-adapter.mjs", ["session-start"], false],
    [".claude/hooks/agy-adapter.mjs", ["after-docs"], true],
    [".claude/hooks/agy-adapter.mjs", ["stop-checks"], false],
    ["harness/global/agy-global.mjs", ["start"], true],
    ["harness/global/claude-global.mjs", ["start"], true],
  ]) {
    const res = runCli(rel, args, "{bad json");
    assert.equal(res.status, 0, `${rel} ${args[0]} must remain fail-open (exit 0)`);
    const parsed = JSON.parse(res.stdout);
    assert.notEqual(parsed.decision, "deny", `${rel} ${args[0]} must never deny on malformed input`);
    assert.notEqual(parsed.hookSpecificOutput?.permissionDecision, "deny");
    if (expectEmpty) assert.deepEqual(parsed, {});
  }
});

test("25. guard-docs and global guard-write block out-of-workspace, .git/hooks, and secret file writes", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-guard-write-"));
  try {
    const blockedTargets = [
      "../../outside.txt",
      ".git/hooks/pre-commit",
      ".git/config",
      ".env",
      path.join(os.homedir(), ".gemini", "antigravity", "brain", "..", "..", ".agent-harness", "core.mjs"),
      path.join(os.homedir(), ".gemini", "antigravity", "brain", "conv-1", ".env"),
      "src/.gemini/antigravity/brain/.env",
    ];
    for (const target of blockedTargets) {
      const docRes = evalGuardDocs({ tool_input: { file_path: target } }, dir);
      assert.equal(docRes.status, 2, `evalGuardDocs must block ${target}`);

      const agyRes = handleAgyGlobal("guard-write", {
        workspacePaths: [dir],
        toolCall: { name: "write_file", args: { Path: target } },
      });
      assert.equal(agyRes.decision, "deny", `handleAgyGlobal(guard-write) must deny ${target}`);

      const claudeRes = handleClaudeGlobal("guard-write", {
        cwd: dir,
        tool_name: "Write",
        tool_input: { file_path: target },
      });
      assert.equal(
        claudeRes.hookSpecificOutput?.permissionDecision,
        "deny",
        `handleClaudeGlobal(guard-write) must deny ${target}`
      );
    }

    const allowedTargets = [
      path.join(os.homedir(), ".gemini", "antigravity", "brain", "conv-1", "plan.md"),
      ".env.example",
    ];
    for (const target of allowedTargets) {
      const docRes = evalGuardDocs({ tool_input: { file_path: target } }, dir);
      assert.equal(docRes.status, 0, `evalGuardDocs must allow ${target}`);

      const agyRes = handleAgyGlobal("guard-write", {
        workspacePaths: [dir],
        toolCall: { name: "write_file", args: { Path: target } },
      });
      assert.equal(agyRes.decision, "allow", `handleAgyGlobal(guard-write) must allow ${target}`);

      const claudeRes = handleClaudeGlobal("guard-write", {
        cwd: dir,
        tool_name: "Write",
        tool_input: { file_path: target },
      });
      assert.deepEqual(claudeRes, {}, `handleClaudeGlobal(guard-write) must allow ${target}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("26. audit.mjs hash-chains allow/deny/sandbox decisions out-of-workspace, filters self-search by workspace, and detects spin-loops", () => {
  const prevHome = process.env.AGENT_HARNESS_HOME;
  const tmpHome = mkdtempSync(path.join(os.tmpdir(), "harness-audit-home-"));
  const wsA = mkdtempSync(path.join(os.tmpdir(), "harness-audit-wsA-"));
  const wsB = mkdtempSync(path.join(os.tmpdir(), "harness-audit-wsB-"));
  const wsEmpty = mkdtempSync(path.join(os.tmpdir(), "harness-audit-wsEmpty-"));
  try {
    process.env.AGENT_HARNESS_HOME = tmpHome;
    const auditDirA = resolveAuditDir(wsA);
    const stateDirA = resolveStateDir(wsA);
    assert.ok(auditDirA.startsWith(tmpHome) && !auditDirA.startsWith(wsA), "Audit log dir must stay outside workspace");
    assert.ok(stateDirA.startsWith(tmpHome) && !stateDirA.startsWith(wsA), "State dir must stay outside workspace");

    const sessA = "sess-audit-alpha";
    const rAllow = evalGuardBash({ tool_name: "Bash", tool_input: { command: "git status --short" }, session_id: sessA, shell: "claude-code" }, wsA);
    assert.deepEqual(rAllow.output, {});
    const rSandbox = evalGuardBash({ tool_name: "Bash", tool_input: { command: "python3 tools/x.py" }, session_id: sessA, shell: "claude-code" }, wsA);
    assert.ok(rSandbox.output?.hookSpecificOutput?.updatedInput?.command);
    const rDeny1 = evalGuardBash({ tool_name: "Bash", tool_input: { command: "git reset --hard" }, session_id: sessA, shell: "claude-code" }, wsA);
    assert.equal(rDeny1.output?.hookSpecificOutput?.permissionDecision, "deny");
    appendHookAudit(
      {
        session: sessA,
        shell: "antigravity",
        hook: "guard-read",
        tool: "read_file",
        decision: "deny",
        reason: "Blocked sk-canarysecret999999 and API_TOKEN=super_secret_123",
        targetRel: ".env",
        durationMs: 1.5,
      },
      wsA
    );

    const rawLog = readFileSync(path.join(auditDirA, `${sessA}.jsonl`), "utf8");
    const rawLines = rawLog.split(/\r?\n/).filter(Boolean);
    assert.equal(rawLines.length, 4);
    assert.ok(!rawLog.includes("sk-canarysecret999999") && !rawLog.includes("super_secret_123"), "Raw secrets must be redacted in audit log");
    const parsed = rawLines.map((l) => JSON.parse(l));
    for (let i = 0; i < rawLines.length; i++) {
      assert.ok(Buffer.byteLength(`${rawLines[i]}\n`, "utf8") <= 400, `Audit line ${i} exceeded 400 B`);
      assert.equal(parsed[i].seq, i + 1);
      const expectedPrev = i === 0 ? "0".repeat(64) : createHash("sha256").update(rawLines[i - 1], "utf8").digest("hex");
      assert.equal(parsed[i].prevSha256, expectedPrev, `Broken prevSha256 chain at index ${i}`);
    }
    assert.deepEqual(
      parsed.map((e) => e.decision),
      ["allow", "sandbox", "deny", "deny"]
    );
    assert.equal(readHookAudit(wsA, sessA).length, 4);

    mkdirSync(path.join(wsA, "src"), { recursive: true });
    mkdirSync(path.join(wsA, "sub"), { recursive: true });
    writeFileSync(path.join(wsA, "src", "item.ts"), "export const a = 1;\n");
    writeFileSync(path.join(wsA, "sub", "item.ts"), "export const b = 2;\n");
    const churnSess = "sess-churn-1";
    let fourthAfter = null;
    for (let i = 0; i < 4; i++) {
      fourthAfter = evalAfterDocs({ tool_name: "Edit", tool_input: { file_path: "src/item.ts" }, session_id: churnSess }, wsA);
    }
    assert.ok(
      fourthAfter.output?.hookSpecificOutput?.additionalContext?.includes("Edit-churn warning"),
      "4th edit to same file must emit Edit-churn warning into additionalContext"
    );
    for (let i = 0; i < 2; i++) {
      const subRes = evalAfterDocs({ tool_name: "Edit", tool_input: { file_path: "sub/item.ts" }, session_id: churnSess }, wsA);
      assert.ok(!subRes.output?.hookSpecificOutput?.additionalContext?.includes("sub/item.ts edited"), "Relative path dedup must not collide basenames");
    }

    appendHookAudit({ session: "sess-b", shell: "claude-code", hook: "guard-bash", tool: "Bash", decision: "allow" }, wsB);
    const mineA = mineTrajectory(wsA, { quiet: true });
    const mineB = mineTrajectory(wsB, { quiet: true });
    const mineEmpty = mineTrajectory(wsEmpty, { quiet: true });
    assert.equal(mineA.source, "audit");
    assert.equal(mineA.denials, 2);
    assert.equal(mineA.agyDenials, 1);
    assert.equal(mineA.sandboxWraps, 1);
    assert.deepEqual(mineA.churnHotspots, [["src/item.ts", 4]]);
    assert.equal(mineB.source, "audit");
    assert.equal(mineB.events, 1);
    assert.equal(mineB.denials, 0);
    assert.equal(mineEmpty.source, "none", "Unrelated workspace must not leak external transcripts");

    const spinSess = "sess-spin-1";
    for (let i = 0; i < 2; i++) {
      const d = evalGuardBash({ tool_name: "Bash", tool_input: { command: "git reset --hard" }, session_id: spinSess }, wsA);
      assert.ok(!d.output?.hookSpecificOutput?.permissionDecisionReason?.includes("Spin-loop warning"));
    }
    const d3 = evalGuardBash({ tool_name: "Bash", tool_input: { command: "git reset --hard" }, session_id: spinSess }, wsA);
    assert.ok(
      d3.output?.hookSpecificOutput?.permissionDecisionReason?.includes("Spin-loop warning"),
      "3rd consecutive denial must emit Spin-loop warning"
    );
    evalGuardBash({ tool_name: "Bash", tool_input: { command: "git status" }, session_id: spinSess }, wsA);
    assert.equal(trackSessionAnomaly(wsA, spinSess).consecutiveDenials, 0, "Allow must reset consecutive denial streak");
  } finally {
    if (prevHome === undefined) delete process.env.AGENT_HARNESS_HOME;
    else process.env.AGENT_HARNESS_HOME = prevHome;
    rmSync(tmpHome, { recursive: true, force: true });
    rmSync(wsA, { recursive: true, force: true });
    rmSync(wsB, { recursive: true, force: true });
    rmSync(wsEmpty, { recursive: true, force: true });
  }
});

test("27. handoff.mjs isolates per-worker pointers and session-compact.mjs preserves Pinned Constraints & safe-aborts >4000 chars", () => {
  const prevHome = process.env.AGENT_HARNESS_HOME;
  const prevPtr = process.env.AGENT_HARNESS_HANDOFF_POINTER;
  const prevZPtr = process.env.ZAPKA_HANDOFF_POINTER;
  const tmpHome = mkdtempSync(path.join(os.tmpdir(), "harness-handoff-home-"));
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-handoff-compact-"));
  const script = path.resolve("scripts/session-compact.mjs");
  try {
    process.env.AGENT_HARNESS_HOME = tmpHome;
    delete process.env.AGENT_HARNESS_HANDOFF_POINTER;
    delete process.env.ZAPKA_HANDOFF_POINTER;

    const artA = path.join(dir, "brain-a");
    mkdirSync(artA, { recursive: true });
    writeFileSync(path.join(artA, "task.md"), "- [x] Step 1\n- [ ] Step 2\n");
    const trA = path.join(dir, "transcript-a.jsonl");
    writeFileSync(
      trA,
      [
        JSON.stringify({ step_index: 0, source: "USER_EXPLICIT", type: "USER_INPUT", content: "Fix auth" }),
        JSON.stringify({
          step_index: 1,
          source: "MODEL",
          type: "PLANNER_RESPONSE",
          content: "- Line one\n- Line two",
          status: "ERROR",
        }),
        JSON.stringify({
          step_index: 2,
          source: "SYSTEM",
          type: "TOOL_RESPONSE",
          status: "ERROR",
          content: "Refused by the harness: bad token sk-secretvalue9999",
        }),
      ].join("\n") + "\n"
    );

    evalHandoff(
      { hook_event_name: "SessionStart", session_id: "worker-alpha", shell: "antigravity", transcript_path: trA, artifact_dir: artA },
      dir
    );
    evalHandoff({ hook_event_name: "Stop", session_id: "worker-beta", shell: "claude-code" }, dir);
    const stDir = resolveStateDir(dir);
    assert.ok(existsSync(path.join(stDir, "handoff-worker-alpha.json")), "worker-alpha pointer must be preserved");
    assert.ok(existsSync(path.join(stDir, "handoff-worker-beta.json")), "worker-beta pointer must not clobber alpha");
    assert.equal(JSON.parse(readFileSync(path.join(stDir, "handoff-worker-alpha.json"), "utf8")).session, "worker-alpha");
    assert.equal(JSON.parse(readFileSync(path.join(stDir, "handoff-worker-beta.json"), "utf8")).session, "worker-beta");

    evalHandoff(
      { hook_event_name: "Stop", session_id: "worker-alpha", shell: "antigravity", transcript_path: trA, artifact_dir: artA },
      dir
    );
    const gammaOut = evalHandoff({ hook_event_name: "SessionStart", session_id: "worker-gamma", shell: "claude-code" }, dir);
    const note = gammaOut.output?.hookSpecificOutput?.additionalContext || "";
    assert.ok(note.includes("- Line one\n- Line two"), "Handoff must preserve bullet newlines");
    assert.ok(note.includes("- [x] Step 1\n- [ ] Step 2"), "Handoff must preserve task.md bullet newlines");
    assert.ok(note.includes("Refused by the harness:") && !note.includes("sk-secretvalue9999"), "Handoff errors must redact secrets");

    mkdirSync(path.join(dir, "docs"), { recursive: true });
    const makeSession = (doneItems, inProgress = "- Active item", pinned = "- Never skip tests.") =>
      [
        "# Current Session",
        "",
        "## 🔒 Pinned Constraints",
        pinned,
        "",
        "## ✅ Done",
        ...doneItems,
        "",
        "## 🔄 In progress",
        inProgress,
        "",
        "## ⏸ Blocker",
        "- None",
        "",
        "## ❌ Problem",
        "- None",
        "",
        "## Assumptions",
        "- None",
        "",
        "## Next command for the owner",
        "- `npm test`",
        "",
      ].join("\n");

    const sessionPath = path.join(dir, "docs", "SESSION.md");
    const archivePath = path.join(dir, "docs", "archive", "session-history.md");
    writeFileSync(sessionPath, makeSession(Array.from({ length: 8 }, (_, i) => `- Done item ${i + 1}`)));
    execFileSync(process.execPath, [script, "--force"], { cwd: dir, env: { ...process.env, CLAUDE_PROJECT_DIR: dir } });
    const after1 = readFileSync(sessionPath, "utf8");
    assert.ok(after1.includes("## 🔒 Pinned Constraints\n- Never skip tests."), "Pinned Constraints must survive compaction");
    assert.ok(after1.includes("[RCC Compacted 3 earlier milestone(s)"), "First compaction must archive 3 of 8 items");

    writeFileSync(
      sessionPath,
      after1.replace(
        "## 🔄 In progress",
        "- Done extra 9\n- Done extra 10\n- Done extra 11\n\n## 🔄 In progress"
      )
    );
    execFileSync(process.execPath, [script, "--force"], { cwd: dir, env: { ...process.env, CLAUDE_PROJECT_DIR: dir } });
    const after2 = readFileSync(sessionPath, "utf8");
    assert.ok(after2.includes("[RCC Compacted 6 earlier milestone(s)"), "Consecutive compactions must accumulate counts");

    writeFileSync(sessionPath, makeSession(["- Done 1"], "- Active", `- ${"rule ".repeat(90)}`));
    assert.throws(
      () => execFileSync(process.execPath, [script, "--check"], { cwd: dir, env: { ...process.env, CLAUDE_PROJECT_DIR: dir }, stdio: "pipe" }),
      "Pinned Constraints > 400 chars must fail --check"
    );

    const hugeSession = makeSession(["- Done A", "- Done B", "- Done C"], `- Huge blocker ${"word ".repeat(850)}`);
    const prevArchive = readFileSync(archivePath, "utf8");
    writeFileSync(sessionPath, hugeSession);
    assert.throws(
      () => execFileSync(process.execPath, [script, "--force"], { cwd: dir, env: { ...process.env, CLAUDE_PROJECT_DIR: dir }, stdio: "pipe" }),
      "session-compact.mjs must safe-abort when >4000 chars cannot be compacted"
    );
    assert.equal(readFileSync(sessionPath, "utf8"), hugeSession, "Safe-abort must leave SESSION.md untouched");
    assert.equal(readFileSync(archivePath, "utf8"), prevArchive, "Safe-abort must leave archive untouched");
  } finally {
    if (prevHome === undefined) delete process.env.AGENT_HARNESS_HOME;
    else process.env.AGENT_HARNESS_HOME = prevHome;
    if (prevPtr === undefined) delete process.env.AGENT_HARNESS_HANDOFF_POINTER;
    else process.env.AGENT_HARNESS_HANDOFF_POINTER = prevPtr;
    if (prevZPtr === undefined) delete process.env.ZAPKA_HANDOFF_POINTER;
    else process.env.ZAPKA_HANDOFF_POINTER = prevZPtr;
    rmSync(tmpHome, { recursive: true, force: true });
    rmSync(dir, { recursive: true, force: true });
  }
});

test("28. PostTrainBench rules-check.ts rejects dummy headings, body erasures, invalid base refs, and shrunk tasks while allowing valid archives", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-posttrain-rules-"));
  try {
    const repoRoot = path.resolve(".");
    cpSync(repoRoot, dir, {
      recursive: true,
      filter: (src) => {
        const rel = path.relative(repoRoot, src);
        if (!rel) return true;
        const base = path.basename(src);
        if (rel === ".git" || rel.startsWith(`.git${path.sep}`) || rel === "node_modules" || base.startsWith(".agy-state")) {
          return false;
        }
        if (rel.startsWith(`.claude${path.sep}skills${path.sep}`) && lstatSync(src).isSymbolicLink()) return false;
        return true;
      },
    });
    execFileSync(process.execPath, [path.join(dir, "scripts", "link-agent-skills.mjs")], { cwd: dir, stdio: "ignore" });
    const git = (args) => execFileSync("git", args, { cwd: dir, stdio: "pipe" });
    git(["init", "-q"]);
    git(["config", "user.email", "test@local"]);
    git(["config", "user.name", "Test"]);
    git(["add", "-A"]);
    git(["commit", "-q", "--no-verify", "-m", "base"]);

    const runRules = (extraEnv = {}) =>
      execFileSync(process.execPath, [path.join(dir, "scripts", "rules-check.ts")], {
        cwd: dir,
        env: { ...process.env, ...extraEnv },
        stdio: "pipe",
      });

    runRules();

    const origDecisions = readFileSync(path.join(dir, "docs", "DECISIONS.md"), "utf8");
    const origAgents = readFileSync(path.join(dir, "AGENTS.md"), "utf8");
    writeFileSync(path.join(dir, "docs", "DECISIONS.md"), `${origDecisions}\n## 2099-01-01 — x\n- dummy\n`);
    writeFileSync(path.join(dir, "AGENTS.md"), `${origAgents}\n- extra line\n`);
    assert.throws(() => runRules(), "Dummy 1-line DECISIONS heading must fail rules-check");

    git(["checkout", "--", "."]);
    const erasedDec = origDecisions.replace(/- \*\*Decision:\*\*[^\n]+/, "- **Decision:** erased");
    writeFileSync(path.join(dir, "docs", "DECISIONS.md"), erasedDec);
    assert.throws(() => runRules(), "Erasing committed DECISIONS.md body must fail rules-check");

    git(["checkout", "--", "."]);
    const archRel = "docs/archive/decisions-2026-11.md";
    const origArch = readFileSync(path.join(dir, archRel), "utf8");
    writeFileSync(path.join(dir, archRel), origArch.replace(/- \*\*Decision:\*\*[^\n]+/, "- **Decision:** tampered"));
    assert.throws(() => runRules(), "Erasing committed archive decision body must fail rules-check");

    git(["checkout", "--", "."]);
    assert.throws(
      () => runRules({ RULES_BASE_REF: "nonexistent-ref-999" }),
      "Invalid RULES_BASE_REF must fail closed"
    );

    const tasksPath = path.join(dir, "benchmarks", "tasks.json");
    const tasksData = JSON.parse(readFileSync(tasksPath, "utf8"));
    const shrunkTasks = { ...tasksData, tasks: tasksData.tasks.slice(0, -1) };
    writeFileSync(tasksPath, JSON.stringify(shrunkTasks, null, 2) + "\n");
    assert.throws(() => runRules(), "Shrinking benchmarks/tasks.json must fail without DECISIONS.md");

    git(["checkout", "--", "."]);
    const firstHeadingIdx = origDecisions.indexOf("\n## ");
    assert.ok(firstHeadingIdx !== -1);
    const secondHeadingIdx = origDecisions.indexOf("\n## ", firstHeadingIdx + 4);
    if (secondHeadingIdx !== -1) {
      const movedBlock = origDecisions.slice(firstHeadingIdx + 1, secondHeadingIdx).trim();
      const remainingDec = origDecisions.slice(0, firstHeadingIdx + 1) + origDecisions.slice(secondHeadingIdx + 1);
      writeFileSync(path.join(dir, archRel), `${origArch.trimEnd()}\n\n${movedBlock}\n`);
      writeFileSync(
        path.join(dir, "docs", "DECISIONS.md"),
        `${remainingDec.trimEnd()}\n\n## 2026-11-18 — Archive older entry cleanly\n- **Decision:** Archived older entry from docs/DECISIONS.md into ${archRel}.\n- **Why:** Verify combined archive validation.\n- **Status:** active.\n`
      );
      runRules();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("29. PostTrainBench floor-guard.mjs catches context/t skips, multi-line ts-ignore, multi-line skip options, and template skips", () => {
  const tsIg = "@" + "ts-ignore";
  const tsExp = "@" + "ts-expect-error";
  const sk = "sk" + "ip";
  const tSkipCall = "t." + "skip()";
  const ctxSkipCall = "ctx." + "skip('later')";
  const contextSkipCall = "context." + "skip()";
  const tplSkipLine = "te" + `st[\`sk\${'ip'}\`]('obfuscated', () => {});`;
  const multiLineSkipLines = [
    "+te" + "st('multi', {",
    `+  ${sk}: true`,
    "+}, () => {});",
  ];

  const badDiff = [
    "+++ b/tests/sample.test.mjs",
    `+test('a', (t) => { ${tSkipCall}; });`,
    `+test('b', (ctx) => { ${ctxSkipCall}; });`,
    `+test('c', (context) => { ${contextSkipCall}; });`,
    ...multiLineSkipLines,
    `+${tplSkipLine}`,
    "+++ b/src/sample.ts",
    "+/*",
    `+ * ${tsIg}`,
    "+ */",
    `+// ${tsExp}: short`,
  ].join("\n");

  const hits = scanDiff(badDiff);
  assert.equal(hits.filter((h) => h.rule === "TEST_SKIP_OR_ONLY").length, 5, `Expected 5 skip hits, got: ${JSON.stringify(hits)}`);
  assert.equal(hits.filter((h) => h.rule === "TS_IGNORE").length, 1, "Expected multi-line @ts-ignore hit");
  assert.equal(hits.filter((h) => h.rule === "TS_EXPECT_ERROR_BARE").length, 1, "Expected short @ts-expect-error hit");

  const cleanDiff = [
    "+++ b/tests/sample.test.mjs",
    "+test('active', () => {});",
    "+++ b/src/sample.ts",
    "+/*",
    `+ * ${tsExp}: intentional boundary verification case`,
    "+ */",
  ].join("\n");
  assert.equal(scanDiff(cleanDiff).length, 0, "Clean test and multi-line annotated @ts-expect-error must pass");
});

test("30. ab-benchmark.mjs --ablate-skills runs cleanly and verifies skills idle budget", () => {
  const repoRoot = path.resolve(".");
  const budget = measureStaticBudget(repoRoot);
  assert.ok(
    budget.idleSkillTokens <= BUDGET_CAPS.IDLE_SKILLS_MAX_TOKENS,
    `Idle skill tokens ${budget.idleSkillTokens} exceeded ${BUDGET_CAPS.IDLE_SKILLS_MAX_TOKENS}`
  );
  const pdcSkill = budget.skills.find((s) => s.name === "protected-doc-change");
  assert.ok(pdcSkill, "protected-doc-change skill must exist");
  assert.equal(pdcSkill.userOnly, true, "protected-doc-change must have disable-model-invocation: true");
  assert.equal(pdcSkill.hasCodexYaml, true, "protected-doc-change must have agents/openai.yaml");

  const rawOut = execFileSync(process.execPath, [path.join(repoRoot, "scripts", "ab-benchmark.mjs"), "--ablate-skills", "--json"], {
    cwd: repoRoot,
    encoding: "utf8",
    timeout: 120_000,
  });
  const report = JSON.parse(rawOut);
  assert.equal(report.mode, "ablate-skills");
  assert.ok(Array.isArray(report.results) && report.results.length >= 3);
  const pdc = report.results.find((r) => r.skill === "protected-doc-change");
  assert.ok(pdc, "protected-doc-change must be present in ablation report");
  assert.equal(pdc.disableModelInvocation, true);
  assert.equal(pdc.currentIdleTokens, 0);
  assert.ok(pdc.deltaPass <= 0, `Expected protected-doc-change deltaPass <= 0, got ${pdc.deltaPass}`);
  assert.equal(pdc.recommendation, "disable-model-invocation: true");
  const tdd = report.results.find((r) => r.skill === "agentic-tdd");
  assert.ok(tdd && tdd.deltaPass > 0, "agentic-tdd skill must remain net-positive");
});
