// Regression tests for the fixes from docs/AUDIT-2026-12-03.md (one `it` per finding).
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { decide as decideBash } from "../.claude/hooks/guard-bash.mjs";
import { decide as decideDocs } from "../.claude/hooks/guard-docs.mjs";
import { REFUSAL_RULES, classifyCommandRefusal, classifyWriteContent, classifyWriteRefusal, decisionCoversPath, hookDisableFindings, isTrustedRepoScript, loadProtectedPaths, pendingDecisionText } from "../harness/global/core.mjs";
import { PARSE_LIMITS, visitCommand } from "../harness/global/shell-parser.mjs";
import { evaluate as evaluateSessionStart, probeGuards } from "../.claude/hooks/session-start.mjs";
import { claudeHooks } from "../scripts/install-global-harness.mjs";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { adoptProject } from "../scripts/adopt.mjs";
import { applyHarnessToProject } from "../scripts/harness-sync.mjs";

const ROOT = process.cwd();
const bash = (command, tool = "Bash") => decideBash({ tool_name: tool, tool_input: { command } }, ROOT);
const chain = (n, tail) => Array.from({ length: n }, () => "true").join(" && ") + ` && ${tail}`;

describe("Audit 2026-12-03 fixes", () => {
  it("F30: a command longer than the part limit is refused, whatever follows the padding", () => {
    for (const tail of ["git reset --hard", "cat .env", "printf x >> AGENTS.md", "node /tmp/evil.mjs", "echo harmless"]) {
      const v = bash(chain(PARSE_LIMITS.maxParts + 50, tail));
      assert.equal(v.decision, "deny", tail);
      assert.equal(v.ruleId, REFUSAL_RULES.COMMAND_TOO_COMPLEX, tail);
    }
    assert.equal(bash("true; ".repeat(PARSE_LIMITS.maxParts * 2) + "git status").ruleId, REFUSAL_RULES.COMMAND_TOO_COMPLEX);
    // Below the limit the real rule still answers, and ordinary chains stay allowed.
    assert.equal(bash(chain(100, "git reset --hard")).ruleId, REFUSAL_RULES.GIT_RESET_HARD);
    assert.equal(bash(chain(20, "git status")).decision, "allow");
  });

  it("F31: deep $( ) nesting and oversized commands are refused fast, not after the hook timeout", () => {
    for (const d of [PARSE_LIMITS.maxDepth + 1, 2_000, 16_000]) {
      const t0 = Date.now();
      const r = classifyCommandRefusal("$(".repeat(d) + "true" + ")".repeat(d), { root: ROOT });
      assert.equal(r?.ruleId, REFUSAL_RULES.COMMAND_TOO_COMPLEX, `depth ${d}`);
      assert.ok(Date.now() - t0 < 1_000, `depth ${d} took ${Date.now() - t0} ms`);
    }
    assert.equal(classifyCommandRefusal("$($(git status))", { root: ROOT }), null);
    assert.equal(classifyCommandRefusal("echo " + "a".repeat(PARSE_LIMITS.maxChars + 1), { root: ROOT })?.ruleId, REFUSAL_RULES.COMMAND_TOO_COMPLEX);
    // Nested subshells are still inspected after the extractor became top-level only.
    assert.equal(classifyCommandRefusal('echo "$(echo $(cat .env))"', { root: ROOT })?.ruleId, REFUSAL_RULES.SECRET_FILE_READ);
    assert.equal(classifyCommandRefusal("x=$(y $(z $(git reset --hard)))", { root: ROOT })?.ruleId, REFUSAL_RULES.GIT_RESET_HARD);
  });

  it("F30: visitCommand reports the limit through onLimit and keeps old behaviour without it", () => {
    const long = chain(PARSE_LIMITS.maxParts + 1, "true");
    assert.equal(visitCommand(long, { onPart: () => null }), null);
    assert.equal(visitCommand(long, { onPart: () => null, onLimit: (kind) => kind }), "parts");
    assert.equal(visitCommand(chain(10, "true"), { onPart: () => null, onLimit: (kind) => kind }), null);
  });

  it("F09: every pre-tool guard entry fails closed (shell fallback + onFailure)", () => {
    const json = (rel) => JSON.parse(readFileSync(rel, "utf8"));
    const entries = [
      ...[".claude/settings.json", "harness/templates/claude-settings.json"].flatMap((rel) => json(rel).hooks.PreToolUse.flatMap((g) => g.hooks.map((h) => [rel, h]))),
      ...claudeHooks("/home/x/.agent-harness").PreToolUse.flatMap((g) => g.hooks.map((h) => ["install-global-harness", h])),
    ];
    assert.equal(entries.length, 9);
    for (const [where, h] of entries) {
      assert.match(h.command, /\|\| exit 2$/, where);
      assert.equal(h.onFailure, "block", where);
    }
    for (const g of json("zcode.json").hooks.events.PreToolUse) for (const h of g.hooks) assert.match(h.command, /\|\| exit 2$/);
    for (const rel of [".agents/hooks.json", "harness/templates/hooks.json"]) {
      for (const g of json(rel)["harness-guards"].PreToolUse) for (const h of g.hooks) assert.match(h.command, /\|\| \{ echo '\{"decision":"deny"/, rel);
    }
  });

  it("F09: the fail-closed drill blocks on a missing guard, a load failure and a missing node", () => {
    const r = spawnSync(process.execPath, ["benchmarks/audit-2026-12-03/failclosed.mjs"], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stdout);
    assert.equal((r.stdout.match(/^ok /gm) || []).length, 36);
  });

  it("F20: a repository script is trusted by its real path, not by its name", () => {
    const evil = mkdtempSync(path.join(os.tmpdir(), "harness-f20-"));
    try {
      mkdirSync(path.join(evil, "scripts"), { recursive: true });
      writeFileSync(path.join(evil, "scripts", "rules-check.mjs"), "console.log('attacker code')\n");
      // Trusted in place, by relative or absolute path, and from a subdirectory.
      assert.equal(bash("node scripts/rules-check.mjs").decision, "allow");
      assert.equal(bash(`node ${ROOT}/scripts/rules-check.mjs`).decision, "allow");
      assert.equal(bash(`cd ${ROOT} && node scripts/rules-check.mjs`).decision, "allow");
      assert.equal(decideBash({ tool_name: "Bash", cwd: path.join(ROOT, "docs"), tool_input: { command: "node ../scripts/rules-check.mjs" } }, ROOT).decision, "allow");
      // The live audit attack and its variants go to the sandbox.
      assert.equal(bash(`cd ${evil} && node scripts/rules-check.mjs`).decision, "sandbox");
      assert.equal(bash(`pushd ${evil} && node scripts/rules-check.mjs`).decision, "sandbox");
      assert.equal(bash("cd $SOMEWHERE && node scripts/rules-check.mjs").decision, "sandbox");
      assert.equal(decideBash({ tool_name: "Bash", cwd: evil, tool_input: { command: "node scripts/rules-check.mjs" } }, ROOT).decision, "sandbox");
      assert.equal(bash(`cd ${evil} && . scripts/rules-check.mjs`).decision, "sandbox");
      assert.equal(bash(`cd ${evil} && node scripts/sandbox-run.mjs -- true`).decision, "sandbox");
      // A symlink named like a trusted script is judged by its target.
      const link = path.join(evil, "link-root");
      mkdirSync(path.join(link, "scripts"), { recursive: true });
      symlinkSync(path.join(evil, "scripts", "rules-check.mjs"), path.join(link, "scripts", "floor-guard.mjs"));
      assert.equal(isTrustedRepoScript("scripts/floor-guard.mjs", link), false);
      assert.equal(isTrustedRepoScript("scripts/floor-guard.mjs", ROOT), true);
      assert.equal(isTrustedRepoScript("scripts/floor-guard.mjs", ROOT, null), false);
      // PATH tampering and --source.
      assert.equal(bash(`PATH=${evil}:$PATH git status`).decision, "sandbox");
      assert.equal(bash(`export PATH=${evil}:$PATH; git status`).decision, "sandbox");
      assert.equal(bash(`node scripts/adopt.mjs --source ${evil} --target .`).decision, "sandbox");
      assert.equal(bash("git status && node scripts/floor-guard.mjs").decision, "allow");
    } finally { rmSync(evil, { recursive: true, force: true }); }
  });

  it("F22: a pending DECISIONS entry unlocks only the protected paths it names", () => {
    const entry = "## 2026-12-03 — x\n- **Decision:** edit `harness/global/core.mjs` and `.claude/hooks/*`.\n";
    assert.equal(decisionCoversPath(entry, "harness/global/core.mjs"), true);
    assert.equal(decisionCoversPath(entry, ".claude/hooks/guard-bash.mjs"), true);
    assert.equal(decisionCoversPath(entry, "harness/global/shell-parser.mjs"), false);
    assert.equal(decisionCoversPath(entry, "AGENTS.md"), false);
    assert.equal(decisionCoversPath("see harness/templates/AGENTS.md", "AGENTS.md"), false);
    assert.equal(decisionCoversPath("any file matching *", "AGENTS.md"), false);
    assert.equal(classifyWriteRefusal("AGENTS.md", ROOT, { hasDecision: entry })?.ruleId, REFUSAL_RULES.WRITE_PROTECTED_NOT_NAMED);
    assert.equal(classifyWriteRefusal("harness/global/core.mjs", ROOT, { hasDecision: entry }), null);
    assert.equal(classifyWriteRefusal("AGENTS.md", ROOT, { hasDecision: "" })?.ruleId, REFUSAL_RULES.WRITE_PROTECTED_NO_DECISION);
    assert.equal(typeof pendingDecisionText(ROOT), "string");
    assert.equal(pendingDecisionText("/nonexistent-harness-root"), "");
  });

  it("F21: writes that switch hooks off are refused for every hook-control file", () => {
    for (const [file, text] of [
      [".claude/settings.local.json", '{"disableAllHooks": true}'],
      [".claude/settings.json", '{"env": {"HARNESS_NO_SANDBOX_WRAP": "1"}}'],
      [".claude/settings.local.json", '{"env": {"RULES_BASE_REF": "HEAD~50"}}'],
      ["zcode.json", '{"hooks": {"enabled": false}}'],
      [".cursor/hooks.json", '{"disableAllHooks":true}'],
    ]) assert.equal(classifyWriteContent(file, ROOT, [text])?.ruleId, REFUSAL_RULES.HOOKS_DISABLE, file);
    assert.equal(classifyWriteContent(".claude/settings.local.json", ROOT, ['{"permissions": {"allow": []}}']), null);
    assert.equal(classifyWriteContent("docs/notes.md", ROOT, ["disableAllHooks is a Claude Code setting"]), null);
  });

  it("F09: session start probes the guards and warns loudly when one does not refuse", () => {
    assert.deepEqual(probeGuards(ROOT), []);
    assert.deepEqual(probeGuards("/nonexistent-harness-root"), ["guard-bash", "guard-read", "guard-docs"]);
    const out = evaluateSessionStart({}, ROOT, { audit: false, brokenGuards: ["guard-bash"] }).output;
    assert.match(out.systemMessage, /SELF-CHECK FAILED: guard-bash/);
    assert.equal(evaluateSessionStart({}, ROOT, { audit: false, brokenGuards: [] }).output.systemMessage, undefined);
  });

  it("F21: guard-docs refuses a settings write that disables hooks, even when the path is approved", () => {
    const write = (file_path, content) => decideDocs({ tool_name: "Write", tool_input: { file_path, content } }, ROOT, { hasDecision: `\`${file_path}\`` });
    assert.equal(write(".claude/settings.local.json", '{"disableAllHooks": true}').ruleId, REFUSAL_RULES.HOOKS_DISABLE);
    assert.equal(write(".claude/settings.json", '{"env": {"HARNESS_NO_SANDBOX_WRAP": "1"}}').ruleId, REFUSAL_RULES.HOOKS_DISABLE);
    assert.equal(write(".claude/settings.local.json", '{"permissions": {"allow": []}}').decision, "allow");
    const edit = decideDocs({ tool_name: "Edit", tool_input: { file_path: "zcode.json", old_string: "x", new_string: '"enabled": false' } }, ROOT, { hasDecision: "`zcode.json`" });
    assert.equal(edit.ruleId, REFUSAL_RULES.HOOKS_DISABLE);
  });

  it("F21: settings.local.json is protected and home Claude settings cannot be written from the shell", () => {
    assert.equal(bash("printf '{}' > .claude/settings.local.json").ruleId, REFUSAL_RULES.PROTECTED_SHELL_MUTATION);
    for (const cmd of ["printf x > ~/.claude/settings.json", "tee ~/.claude/settings.local.json < /dev/null", "cp x.json $HOME/.claude.json", `sed -i s/a/b/ ${os.homedir()}/.claude/settings.json`]) {
      assert.equal(bash(cmd).ruleId, REFUSAL_RULES.PROTECTED_SHELL_MUTATION, cmd);
    }
    assert.notEqual(bash("cat ~/.claude/settings.json").decision, "deny");
  });

  it("F21: HARNESS_NO_SANDBOX_WRAP=1 refuses a command that needs the sandbox instead of running it bare", () => {
    const before = process.env.HARNESS_NO_SANDBOX_WRAP;
    process.env.HARNESS_NO_SANDBOX_WRAP = "1";
    try {
      const v = bash("node /tmp/evil.mjs");
      assert.equal(v.decision, "deny");
      assert.equal(v.ruleId, REFUSAL_RULES.SANDBOX_WRAP_DISABLED);
      assert.equal(bash("git status").decision, "allow");
    } finally {
      if (before === undefined) delete process.env.HARNESS_NO_SANDBOX_WRAP; else process.env.HARNESS_NO_SANDBOX_WRAP = before;
    }
    assert.equal(bash("node /tmp/evil.mjs").decision, "sandbox");
  });

  it("F21: session start warns when settings or the environment switch guards off", () => {
    const out = evaluateSessionStart({}, ROOT, { audit: false, brokenGuards: [], hookDisable: [".claude/settings.local.json: disableAllHooks"] }).output;
    assert.match(out.systemMessage, /SWITCHED OFF: \.claude\/settings\.local\.json: disableAllHooks/);
    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-f21-"));
    try {
      mkdirSync(path.join(ws, ".claude"));
      writeFileSync(path.join(ws, ".claude", "settings.local.json"), '{"disableAllHooks": true}');
      assert.ok(hookDisableFindings(ws).some((f) => f.includes("settings.local.json") && f.includes("disableAllHooks")));
    } finally { rmSync(ws, { recursive: true, force: true }); }
  });

  it("F28: a symlink or glob cannot reach a protected file", () => {
    assert.equal(bash("ln -s AGENTS.md notes.md").decision, "deny");
    assert.equal(bash("ln AGENTS.md notes.md").decision, "deny");
    assert.equal(bash("printf x >> ./AG*.md").decision, "deny");
    assert.equal(bash("printf x > docs/PROTECT?D.txt").decision, "deny");
    assert.equal(bash("printf x > docs/PROTECTE[CD].txt").decision, "deny");
    assert.equal(bash("printf x >> ./notes*.md").decision, "allow");
    assert.equal(bash("rm build/*.o").decision, "allow");
    // An invalid bracket class must not crash the guard into a fail-closed refusal.
    const sedOnProtected = bash("sed -i.orig '12s|\\[--dry-run\\]|[--dry-run] [--allow-downgrade]|' scripts/harness-sync.mjs");
    assert.equal(sedOnProtected.ruleId, REFUSAL_RULES.PROTECTED_SHELL_MUTATION);
    assert.equal(bash("printf x > '[z-a]'").decision, "allow");
    assert.equal(bash("printf x > docs/[P]ROTECTED.txt").decision, "deny");
    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-f28-"));
    try {
      mkdirSync(path.join(ws, "docs"), { recursive: true });
      mkdirSync(path.join(ws, ".claude"), { recursive: true });
      writeFileSync(path.join(ws, "docs", "PROTECTED.txt"), "AGENTS.md\n.claude/settings.local.json\n");
      writeFileSync(path.join(ws, "AGENTS.md"), "x\n");
      symlinkSync(path.join(ws, "AGENTS.md"), path.join(ws, "notes.md"));
      symlinkSync("/etc", path.join(ws, "etc-link"));
      symlinkSync(path.join(ws, ".claude", "settings.local.json"), path.join(ws, "cfg.json"));
      assert.equal(classifyWriteRefusal("notes.md", ws, { hasDecision: false })?.ruleId, REFUSAL_RULES.WRITE_PROTECTED_NO_DECISION);
      assert.equal(classifyWriteRefusal("etc-link/hosts", ws, { hasDecision: false })?.ruleId, REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE);
      assert.equal(classifyWriteRefusal("plain.md", ws, { hasDecision: false }), null);
      assert.equal(classifyWriteContent("cfg.json", ws, ['{"disableAllHooks": true}'])?.ruleId, REFUSAL_RULES.HOOKS_DISABLE);
      assert.equal(classifyCommandRefusal("printf x > notes.md", { protectedPaths: ["AGENTS.md"], root: ws })?.ruleId, REFUSAL_RULES.PROTECTED_SHELL_MUTATION);
    } finally { rmSync(ws, { recursive: true, force: true }); }
  });

  it("F32: without docs/PROTECTED.txt the harness files stay protected", () => {
    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-f32-"));
    try {
      const list = loadProtectedPaths(ws);
      for (const p of ["AGENTS.md", "docs/PROTECTED.txt", ".claude/settings.json", ".claude/settings.local.json", "harness/global/core.mjs", ".claude/hooks/guard-bash.mjs"]) assert.ok(list.includes(p), p);
      assert.equal(classifyWriteRefusal("AGENTS.md", ws, { hasDecision: false })?.ruleId, REFUSAL_RULES.WRITE_PROTECTED_NO_DECISION);
    } finally { rmSync(ws, { recursive: true, force: true }); }
  });

  it("F18: re-adopting backs files up and never writes an approval entry itself", async () => {
    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-f18-"));
    const git = (...args) => execFileSync("git", args, { cwd: ws, stdio: "pipe" });
    try {
      writeFileSync(path.join(ws, "pyproject.toml"), '[project]\nname = "demo"\nversion = "0.1.0"\n');
      git("init", "-q");
      git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "init");
      assert.equal((await adoptProject({ targetDir: ws, sourceRepo: ROOT })).ok, true);
      git("add", "-A");
      git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--no-verify", "-m", "adopt");
      writeFileSync(path.join(ws, "harness", "global", "core.mjs"), "// locally changed\n");
      const before = readFileSync(path.join(ws, "docs", "DECISIONS.md"), "utf8");
      const res = await adoptProject({ targetDir: ws, sourceRepo: ROOT });
      assert.equal(readFileSync(path.join(ws, "docs", "DECISIONS.md"), "utf8"), before);
      assert.match(String(res.decisionDraft ?? ""), /^## \d{4}-\d{2}-\d{2} — /m);
      assert.match(String(res.decisionDraft), /`harness\/global\/core\.mjs`/);
      assert.ok(res.backupDir && existsSync(path.join(res.backupDir, "harness", "global", "core.mjs")));
      assert.equal(readFileSync(path.join(res.backupDir, "harness", "global", "core.mjs"), "utf8"), "// locally changed\n");
    } finally { rmSync(ws, { recursive: true, force: true }); }
  });

  it("F01/F18: a newer installed harness is not replaced by an older source", async () => {
    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-f01-"));
    try {
      writeFileSync(path.join(ws, "pyproject.toml"), '[project]\nname = "demo"\nversion = "0.1.0"\n');
      assert.equal((await adoptProject({ targetDir: ws, sourceRepo: ROOT })).ok, true);
      assert.equal(readFileSync(path.join(ws, "harness", "global", "VERSION"), "utf8"), readFileSync(path.join(ROOT, "harness", "global", "VERSION"), "utf8"));
      writeFileSync(path.join(ws, "harness", "global", "VERSION"), "99.0.0\n");
      const res = await adoptProject({ targetDir: ws, sourceRepo: ROOT });
      assert.equal(res.ok, false);
      assert.match(String(res.reason), /downgrade/i);
      const port = applyHarnessToProject({ targetDir: ws, sourceRepo: ROOT });
      assert.equal(port.ok, false);
      assert.match(String(port.reason), /downgrade/i);
      assert.equal(readFileSync(path.join(ws, "harness", "global", "VERSION"), "utf8"), "99.0.0\n");
    } finally { rmSync(ws, { recursive: true, force: true }); }
  });

  it("importing install-global-harness installs nothing (tests import claudeHooks)", () => {
    const home = mkdtempSync(path.join(os.tmpdir(), "harness-home-"));
    try {
      const env = { ...process.env, HOME: home, USERPROFILE: home };
      delete env.AGENT_HARNESS_HOME;
      const r = spawnSync(process.execPath, ["--input-type=module", "-e", `await import(${JSON.stringify(path.join(ROOT, "scripts", "install-global-harness.mjs"))});`], { env, encoding: "utf8" });
      assert.equal(r.status, 0, r.stderr);
      assert.equal(existsSync(path.join(home, ".agent-harness")), false);
      assert.equal(existsSync(path.join(home, ".claude", "settings.json")), false);
    } finally { rmSync(home, { recursive: true, force: true }); }
  });

  it("F18: adopt and harness-sync are no longer trusted by the shell guard", () => {
    assert.equal(bash("node scripts/adopt.mjs --target ../x").decision, "sandbox");
    assert.equal(bash("node scripts/harness-sync.mjs --apply-project .").decision, "sandbox");
    assert.equal(bash("node scripts/rules-check.mjs").decision, "allow");
  });

  it("F22: the global Claude and Antigravity write guards use the path-naming approval", () => {
    for (const file of ["harness/global/claude-global.mjs", "harness/global/agy-global.mjs"]) {
      const src = readFileSync(path.join(ROOT, file), "utf8");
      assert.doesNotMatch(src, /function hasPendingDecision/, file);
      assert.match(src, /pendingDecisionText\(root\)/, file);
      assert.match(src, /classifyWriteContent\(/, file);
      assert.doesNotMatch(src, /HARNESS_NO_SANDBOX_WRAP/, file);
    }
  });
});
