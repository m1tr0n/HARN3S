// Pending tests for audit fix 5 (F28, F32). Not part of `npm test` until the fix lands;
// then they move into tests/audit-fixes.test.mjs.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { decide as decideBash } from "../../.claude/hooks/guard-bash.mjs";
import { REFUSAL_RULES, classifyWriteRefusal, loadProtectedPaths } from "../../harness/global/core.mjs";

const ROOT = process.cwd();
const bash = (command) => decideBash({ tool_name: "Bash", tool_input: { command } }, ROOT);

describe("Audit fix 5 (pending)", () => {
  it("F28: a symlink or glob cannot reach a protected file", () => {
    assert.equal(bash("ln -s AGENTS.md notes.md").decision, "deny");
    assert.equal(bash("ln AGENTS.md notes.md").decision, "deny");
    assert.equal(bash("printf x >> ./AG*.md").decision, "deny");
    assert.equal(bash("printf x > docs/PROTECT?D.txt").decision, "deny");
    assert.equal(bash("printf x >> ./notes*.md").decision, "allow");
    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-f28-"));
    try {
      mkdirSync(path.join(ws, "docs"), { recursive: true });
      writeFileSync(path.join(ws, "docs", "PROTECTED.txt"), "AGENTS.md\n");
      writeFileSync(path.join(ws, "AGENTS.md"), "x\n");
      symlinkSync(path.join(ws, "AGENTS.md"), path.join(ws, "notes.md"));
      symlinkSync("/etc", path.join(ws, "etc-link"));
      assert.equal(classifyWriteRefusal("notes.md", ws, { hasDecision: false })?.ruleId, REFUSAL_RULES.WRITE_PROTECTED_NO_DECISION);
      assert.equal(classifyWriteRefusal("etc-link/hosts", ws, { hasDecision: false })?.ruleId, REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE);
      assert.equal(classifyWriteRefusal("plain.md", ws, { hasDecision: false }), null);
    } finally { rmSync(ws, { recursive: true, force: true }); }
  });

  it("F32: without docs/PROTECTED.txt the harness files stay protected", () => {
    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-f32-"));
    try {
      const list = loadProtectedPaths(ws);
      for (const p of ["AGENTS.md", "docs/PROTECTED.txt", ".claude/settings.json", "harness/global/core.mjs", ".claude/hooks/guard-bash.mjs"]) assert.ok(list.includes(p), p);
      assert.equal(classifyWriteRefusal("AGENTS.md", ws, { hasDecision: false })?.ruleId, REFUSAL_RULES.WRITE_PROTECTED_NO_DECISION);
    } finally { rmSync(ws, { recursive: true, force: true }); }
  });
});
