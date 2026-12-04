#!/usr/bin/env node
// Checks each eval task without a model: its hidden test must fail on the base commit (the task is
// real) and pass on the fix commit (the test is fair). `node evals/dry-check.mjs [--task <id>]`.
import { rmSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { extractTree, loadTasks, runHidden } from "./lib.mjs";

/** `{ id, base, fix, ok }` per task; base and fix are whether the hidden test passed there. */
export function dryCheck(tasks = loadTasks()) {
  return tasks.map((task) => {
    const at = (commit) => {
      const dir = extractTree(commit);
      try { return runHidden(task, dir).pass; } finally { rmSync(dir, { recursive: true, force: true }); }
    };
    const base = at(task.base_commit);
    const fix = at(task.fix_commit);
    return { id: task.id, base, fix, ok: !base && fix };
  });
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  const i = process.argv.indexOf("--task");
  const only = i > 0 ? process.argv[i + 1] : null;
  try {
    const rows = dryCheck(loadTasks().filter((t) => !only || t.id === only));
    for (const r of rows) console.log(`${r.ok ? "ok  " : "FAIL"} ${r.id}: base ${r.base ? "passes" : "fails"}, fix ${r.fix ? "passes" : "fails"}`);
    process.exitCode = rows.length && rows.every((r) => r.ok) ? 0 : 1;
  } catch (err) {
    console.error(`dry-check: ${err instanceof Error ? err.message : err}`);
    process.exitCode = 1;
  }
}
