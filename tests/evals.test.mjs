// C10 of docs/PLAN-OPUS-5-5.md: the eval scaffolding works without any model call.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { extractTree, loadTasks, runHidden, taskProblems } from "../evals/lib.mjs";
import { BARE_REMOVED, claudeArgs, parseArgs, parseStream, prepareWorkdir, promptFor } from "../evals/run.mjs";
import { dollars, median, newestResults, paired, summarize } from "../evals/report.mjs";

describe("C10: evals without paid runs", () => {
  it("every task is well formed and has a hidden test", () => {
    const tasks = loadTasks();
    assert.ok(tasks.length >= 3);
    for (const t of tasks) assert.deepEqual(taskProblems(t), [], t.id);
    assert.deepEqual(taskProblems({ id: "x", base_commit: "abc", fix_commit: "", prompt: "p", hidden_test: "../x.mjs", max_turns: 0, timeout_s: 5 }).sort(), [
      "base_commit is not a full commit id", "hidden_test is not under evals/hidden/", "max_turns is not a positive integer", "missing fix_commit",
    ]);
    const ok = loadTasks().find((t) => t.id === "py-inventory-stock");
    assert.deepEqual(taskProblems(ok), []);
    assert.deepEqual(taskProblems({ ...ok, project: "../outside", verify_test: "python3 -m unittest" }).sort(), ["project is not a folder under evals/fixtures/", "verify_test is not an argv array"]);
  });

  it("the runner plans without --live and never starts claude", () => {
    const r = spawnSync(process.execPath, ["evals/run.mjs", "--k", "2", "--variant", "a=HEAD", "--variant", "b=53a8f99"], { encoding: "utf8", env: { ...process.env, PATH: "" } });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /run\(s\) planned, none started: each is a billed Claude Code session\. Add --live/);
    assert.throws(() => parseArgs(["--variant", "nope"]), /<name>=<commit>/);
    assert.throws(() => parseArgs(["--k", "0"]), /1\.\.20/);
    assert.throws(() => parseArgs(["--effort", "turbo"]), /--effort takes one of/);
    assert.throws(() => parseArgs(["--model", "bad model!"]), /--model takes a model identifier/);
    assert.throws(() => parseArgs(["--whatever"]), /unknown argument/);
    const parsed = parseArgs(["--model", "claude-opus-5-5", "--effort", "medium"]);
    assert.equal(parsed.model, "claude-opus-5-5");
    assert.equal(parsed.effort, "medium");
    const args = claudeArgs({ prompt: "do it", max_turns: 7 }, "do it", parsed);
    assert.deepEqual(args.slice(0, 2), ["-p", "do it"]);
    assert.ok(args.includes("stream-json") && args.includes("--verbose") && args.join(" ").includes("--max-turns 7"));
    assert.ok(args.join(" ").includes("--model claude-opus-5-5 --effort medium"));
  });

  it("reads cost, turns, tool calls and sub-agents from a stream-json transcript", () => {
    const stream = [
      JSON.stringify({ type: "system", subtype: "init" }),
      JSON.stringify({ type: "assistant", message: { content: [{ type: "text", text: "x" }, { type: "tool_use", name: "Read" }, { type: "tool_use", name: "Agent" }] } }),
      "not json",
      JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", name: "Task" }] } }),
      JSON.stringify({ type: "result", subtype: "error_max_turns", is_error: true, total_cost_usd: 0.42, num_turns: 9, usage: { output_tokens: 1234 } }),
    ].join("\n");
    assert.deepEqual(parseStream(stream), { cost_usd: 0.42, turns: 9, capped: true, error: true, tool_calls: 3, subagents: 2, tool_errors: 0, refusals: 0, output_tokens: 1234 });
    const errors = [
      JSON.stringify({ type: "user", message: { content: [{ type: "tool_result", is_error: true, content: "PreToolUse:Bash hook error: Refused by the harness: no" }] } }),
      JSON.stringify({ type: "user", message: { content: [{ type: "tool_result", is_error: true, content: [{ type: "text", text: "ENOENT" }] }, { type: "tool_result", content: "fine" }] } }),
    ].join("\n");
    const m = parseStream(errors);
    assert.equal(m.tool_errors, 2);
    assert.equal(m.refusals, 1);
  });

  it("reports pass rate, pass^k, medians and paired differences", () => {
    const row = (variant, task, pass, cost) => ({ variant, task, pass, cost_usd: cost, turns: 10, capped: false });
    const rows = [row("a", "t1", true, 1), row("a", "t1", false, 3), row("a", "t2", true, 2), row("b", "t1", true, 1), row("b", "t1", true, 1), row("b", "t2", true, 1)];
    const [a, b] = summarize(rows);
    assert.equal(a.passRate, 2 / 3);
    assert.equal(a.passK, 1 / 2, "t1 did not pass every repetition");
    assert.equal(b.passK, 1);
    assert.equal(a.medianCost, 2);
    assert.deepEqual(paired(rows, "a", "b"), [{ task: "t1", passDiff: 0.5, costDiff: -1 }, { task: "t2", passDiff: 0, costDiff: -1 }]);
    assert.equal(median([3, 1, null, 2]), 2);
    assert.equal(median([]), null);
    assert.equal(dollars(1.3961066000000002), "$1.40");
    assert.equal(dollars(null), "$?");
  });

  it("the report defaults to the newest results file and the prompt names exactly the approved files", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "eval-results-"));
    try {
      assert.equal(newestResults(dir), null);
      for (const name of ["run-2026-12-04T10-00-00-000Z.jsonl", "run-2026-12-05T09-00-00-000Z.jsonl", "notes.txt"]) writeFileSync(path.join(dir, name), "");
      assert.equal(path.basename(newestResults(dir)), "run-2026-12-05T09-00-00-000Z.jsonl");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    const task = { prompt: "Fix it." };
    assert.match(promptFor(task, [".claude/hooks/guard-bash.mjs"]), /^Fix it\.\n\nA pending docs\/DECISIONS\.md entry approves changes to these protected files: \.claude\/hooks\/guard-bash\.mjs\. Every other protected file stays closed\.$/);
    assert.match(promptFor(task, []), /No protected file needs changing/);
    for (const t of loadTasks()) assert.doesNotMatch(t.prompt, /already written/, `${t.id}: the runner states the approval`);
  });

  it("a bare variant has no hook registration and no harness instructions", () => {
    assert.deepEqual(parseArgs(["--variant", "off=bare"]).variants, [{ name: "off", commit: "bare" }]);
    const task = loadTasks().find((t) => t.id === "c11-decisions-index");
    const { dir, approved } = prepareWorkdir(task, { name: "off", commit: "bare" });
    try {
      assert.deepEqual(approved, []);
      for (const rel of BARE_REMOVED) assert.equal(existsSync(path.join(dir, rel)), false, rel);
      assert.equal(JSON.parse(readFileSync(path.join(dir, ".claude", "settings.json"), "utf8")).hooks, undefined);
      assert.ok(existsSync(path.join(dir, "scripts", "verify.mjs")), "the code stays");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("extracts a commit's tree and runs a hidden test in it (tar and node --test on this OS)", () => {
    const task = loadTasks().find((t) => t.id === "c11-decisions-index");
    const dir = extractTree("HEAD");
    try {
      assert.ok(existsSync(path.join(dir, "package.json")) && existsSync(path.join(dir, "evals", "lib.mjs")));
      assert.equal(existsSync(path.join(dir, ".git")), false, "a tree, not a clone");
      const r = runHidden(task, dir);
      assert.equal(r.pass, true, r.output.slice(-1500));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
