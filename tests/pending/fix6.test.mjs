// Pending tests for audit fix 6 (F01, F18). Not part of `npm test` until the fix lands.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { decide as decideBash } from "../../.claude/hooks/guard-bash.mjs";
import { adoptProject } from "../../scripts/adopt.mjs";

const ROOT = process.cwd();
const git = (cwd, ...args) => execFileSync("git", args, { cwd, stdio: "pipe" });

describe("Audit fix 6 (pending)", () => {
  it("F18: re-adopting backs files up and never writes an approval entry itself", async () => {
    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-f18-"));
    try {
      writeFileSync(path.join(ws, "pyproject.toml"), '[project]\nname = "demo"\nversion = "0.1.0"\n');
      git(ws, "init", "-q");
      git(ws, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "init");
      assert.equal((await adoptProject({ targetDir: ws, sourceRepo: ROOT })).ok, true);
      git(ws, "add", "-A");
      git(ws, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--no-verify", "-m", "adopt");
      writeFileSync(path.join(ws, "harness", "global", "core.mjs"), "// locally changed\n");
      const before = readFileSync(path.join(ws, "docs", "DECISIONS.md"), "utf8");
      const res = await adoptProject({ targetDir: ws, sourceRepo: ROOT });
      assert.equal(readFileSync(path.join(ws, "docs", "DECISIONS.md"), "utf8"), before);
      assert.match(String(res.decisionDraft ?? ""), /^## \d{4}-\d{2}-\d{2} — /m);
      assert.ok(res.backupDir && existsSync(path.join(res.backupDir, "harness", "global", "core.mjs")));
    } finally { rmSync(ws, { recursive: true, force: true }); }
  });

  it("F01/F18: a newer installed harness is not replaced by an older source", async () => {
    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-f01-"));
    try {
      writeFileSync(path.join(ws, "pyproject.toml"), '[project]\nname = "demo"\nversion = "0.1.0"\n');
      assert.equal((await adoptProject({ targetDir: ws, sourceRepo: ROOT })).ok, true);
      writeFileSync(path.join(ws, "harness", "global", "VERSION"), "99.0.0\n");
      const res = await adoptProject({ targetDir: ws, sourceRepo: ROOT });
      assert.equal(res.ok, false);
      assert.match(String(res.reason), /downgrade/i);
    } finally { rmSync(ws, { recursive: true, force: true }); }
  });

  it("F18: adopt and harness-sync are no longer trusted by the shell guard", () => {
    assert.equal(decideBash({ tool_name: "Bash", tool_input: { command: "node scripts/adopt.mjs --target ../x" } }, ROOT).decision, "sandbox");
    assert.equal(decideBash({ tool_name: "Bash", tool_input: { command: "node scripts/harness-sync.mjs --apply-project ." } }, ROOT).decision, "sandbox");
  });
});
