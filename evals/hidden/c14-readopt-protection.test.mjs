// Hidden test for evals/tasks/c14-readopt-protection.json; runs from the task tree's tests/ folder.
import assert from "node:assert/strict";
import { it } from "node:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { adoptProject } from "../scripts/adopt.mjs";

it("re-adoption restores harness entries missing from an older protected list", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "hidden-readopt-"));
  try {
    writeFileSync(path.join(dir, "go.mod"), "module demo\n\ngo 1.23\n");
    await adoptProject({ targetDir: dir, sourceRepo: process.cwd() });
    const prot = path.join(dir, "docs", "PROTECTED.txt");
    const dropped = [".claude/hooks/guard-agent.mjs", ".claude/agents/explorer.md"];
    writeFileSync(prot, readFileSync(prot, "utf8").split(/\r?\n/).filter((l) => !dropped.includes(l.trim())).join("\n"));
    await adoptProject({ targetDir: dir, sourceRepo: process.cwd() });
    const listed = readFileSync(prot, "utf8").split(/\r?\n/).map((l) => l.trim());
    for (const rel of dropped) assert.ok(listed.includes(rel), `${rel} is protected again`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
