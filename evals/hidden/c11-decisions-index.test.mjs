// Hidden test for evals/tasks/c11-decisions-index.json; runs from the task tree's tests/ folder.
import assert from "node:assert/strict";
import { it } from "node:test";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

it("writes one index line per decision with its date and the paths it names", () => {
  const r = spawnSync(process.execPath, ["scripts/decisions-index.mjs"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const decisions = readFileSync("docs/DECISIONS.md", "utf8");
  const entries = decisions.split(/^## /m).slice(1).filter((e) => /^\d{4}-\d{2}-\d{2}/.test(e));
  const lines = readFileSync("docs/DECISIONS-INDEX.md", "utf8").split(/\r?\n/).filter((l) => l.startsWith("- "));
  assert.equal(lines.length, entries.length);
  const f37 = lines.find((l) => l.includes("F37"));
  assert.ok(f37, "the F37 entry has a line");
  assert.match(f37, /2026-12-04/);
  assert.match(f37, /harness\/global\/core\.mjs/);
  assert.match(f37, /\.claude\/hooks\/guard-docs\.mjs/);
});
