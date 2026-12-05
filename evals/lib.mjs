// Shared helpers for the harness evals (docs/PLAN-OPUS-5-5.md, C10): tasks from this repository's
// history, each with a hidden test that fails on the task's base commit and passes on its fix.
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const TASK_FIELDS = ["id", "base_commit", "fix_commit", "prompt", "hidden_test", "max_turns", "timeout_s"];

/** Problems with one task object; empty when it is well formed. */
export function taskProblems(task, root = ROOT) {
  const problems = [];
  for (const f of TASK_FIELDS) if (task?.[f] === undefined || task[f] === "") problems.push(`missing ${f}`);
  for (const f of ["base_commit", "fix_commit"]) if (task?.[f] && !/^[0-9a-f]{40}$/.test(task[f])) problems.push(`${f} is not a full commit id`);
  for (const f of ["max_turns", "timeout_s"]) if (task?.[f] !== undefined && !(Number.isInteger(task[f]) && task[f] > 0)) problems.push(`${f} is not a positive integer`);
  if (task?.project !== undefined && !/^evals\/fixtures\/[\w.-]+$/.test(task.project)) problems.push("project is not a folder under evals/fixtures/");
  if (task?.verify_test !== undefined && !(Array.isArray(task.verify_test) && task.verify_test.length && task.verify_test.every((a) => typeof a === "string" && a))) problems.push("verify_test is not an argv array");
  if (task?.hidden_test && !/^evals\/hidden\/[\w.-]+\.test\.mjs$/.test(task.hidden_test)) problems.push("hidden_test is not under evals/hidden/");
  else if (task?.hidden_test) {
    try { readFileSync(path.join(root, task.hidden_test)); } catch { problems.push(`${task.hidden_test} does not exist`); }
  }
  return problems;
}

/** Every task in evals/tasks, sorted by id; throws on a malformed one. */
export function loadTasks(root = ROOT) {
  const dir = path.join(root, "evals", "tasks");
  return readdirSync(dir).filter((f) => f.endsWith(".json")).sort().map((f) => {
    const task = JSON.parse(readFileSync(path.join(dir, f), "utf8"));
    const problems = taskProblems(task, root);
    if (task.id !== f.slice(0, -5)) problems.push(`id ${task.id} does not match the file name`);
    if (problems.length) throw new Error(`evals/tasks/${f}: ${problems.join("; ")}`);
    return task;
  });
}

/** A temp directory holding the tracked tree of `commit`, or of its `subdir` (no .git). The caller removes it. */
export function extractTree(commit, root = ROOT, subdir = "") {
  const archive = spawnSync("git", ["archive", "--format=tar", subdir ? `${commit}:${subdir}` : commit], { cwd: root, maxBuffer: 512 * 1024 * 1024 });
  if (archive.status !== 0) throw new Error(`git archive ${commit.slice(0, 7)} failed: ${String(archive.stderr).trim() || "unknown commit (a shallow clone?)"}`);
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-eval-"));
  // Run tar inside `dir` rather than pass it: GNU tar from Git for Windows reads `C:\…` as a remote host.
  const tar = spawnSync("tar", ["-x", "-f", "-"], { cwd: dir, input: archive.stdout, maxBuffer: 64 * 1024 * 1024 });
  if (tar.status !== 0) {
    rmSync(dir, { recursive: true, force: true });
    throw new Error(`tar failed: ${String(tar.stderr).trim()}`);
  }
  return dir;
}

/** The task's tree at `commit`: the whole repository, or the task's own project folder. */
export const taskTree = (task, commit) => extractTree(commit, ROOT, task.project ?? "");

/** Copies the task's hidden test into `dir` and runs it there; `{ pass, output }`. */
export function runHidden(task, dir, root = ROOT, timeoutMs = 120_000) {
  const rel = path.join("tests", "__hidden__.test.mjs");
  mkdirSync(path.join(dir, "tests"), { recursive: true });
  copyFileSync(path.join(root, task.hidden_test), path.join(dir, rel));
  const home = mkdtempSync(path.join(os.tmpdir(), "harness-eval-home-"));
  try {
    const r = spawnSync(process.execPath, ["--test", rel], {
      cwd: dir, encoding: "utf8", timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, AGENT_HARNESS_HOME: home, CLAUDE_PROJECT_DIR: dir },
    });
    return { pass: r.status === 0, output: `${r.stdout ?? ""}${r.stderr ?? ""}` };
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}
