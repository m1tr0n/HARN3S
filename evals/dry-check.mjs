#!/usr/bin/env node
// Checks each eval task without a model: its hidden test must fail on the base commit (the task is
// real) and pass on the fix commit (the test is fair), and it must still fail on the tree a run
// starts from — the base with the current harness laid over it — or the overlay hands over the
// answer. `node evals/dry-check.mjs [--task <id>]`.
import { rmSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { extractTree, taskTree, loadTasks, runHidden } from "./lib.mjs";
import { prepareWorkdir } from "./run.mjs";

/** `{ id, base, prepared, bare, fix, ok }` per task; each is whether the hidden test passed on that tree. */
export function dryCheck(tasks = loadTasks(), variant = { name: "current", commit: "HEAD" }) {
  return tasks.map((task) => {
    const on = (dir) => {
      try { return runHidden(task, dir).pass; } finally { rmSync(dir, { recursive: true, force: true }); }
    };
    const base = on(taskTree(task, task.base_commit));
    const prepared = on(prepareWorkdir(task, variant).dir);
    const fix = on(taskTree(task, task.fix_commit));
    const bare = on(prepareWorkdir(task, { name: "off", commit: "bare" }).dir);
    return { id: task.id, base, prepared, bare, fix, ok: !base && !prepared && !bare && fix };
  });
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  const i = process.argv.indexOf("--task");
  const only = i > 0 ? process.argv[i + 1] : null;
  try {
    const rows = dryCheck(loadTasks().filter((t) => !only || t.id === only));
    for (const r of rows) console.log(`${r.ok ? "ok  " : "FAIL"} ${r.id}: base ${r.base ? "passes" : "fails"}, prepared ${r.prepared ? "passes (the overlay leaks the fix)" : "fails"}, bare ${r.bare ? "passes" : "fails"}, fix ${r.fix ? "passes" : "fails"}`);
    process.exitCode = rows.length && rows.every((r) => r.ok) ? 0 : 1;
  } catch (err) {
    console.error(`dry-check: ${err instanceof Error ? err.message : err}`);
    process.exitCode = 1;
  }
}
