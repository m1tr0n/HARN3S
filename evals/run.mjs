#!/usr/bin/env node
// Runs eval tasks through Claude Code for one or more harness variants (docs/PLAN-OPUS-5-5.md, C10).
// Without --live it only prints what it would run: a live run is billed, so the owner starts it.
//
//   node evals/run.mjs [--task <id>]... [--variant <name>=<commit>|<name>=bare]... [--k <n>] [--live] [--out <file>]
//
// `<name>=bare` is the harness switched off: the task's base tree without hook registration
// (.claude/settings.json hooks, .agents/hooks.json, .cursor/hooks.json, .codex/hooks.json) and
// without the harness instruction files, so the same code runs with and without the harness.
// For each task × variant × repetition: the task's base tree goes into a temp git repository; the
// variant's instruction and hook files are laid over it, except files the fix itself changed (they
// would hand over the answer); an approval entry naming the fix's protected paths is appended to
// docs/DECISIONS.md, without the fix's text; then `claude -p` runs there, the hidden test is
// copied in and run, and one JSON line per run is appended to the output file.
import { spawnSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { ROOT, extractTree, loadTasks, runHidden, taskTree } from "./lib.mjs";

/** Instruction and hook paths a variant brings (directories by prefix). */
export const HARNESS_PATHS = ["AGENTS.md", "CLAUDE.md", "GEMINI.md", "docs/MODEL-RULES.md", "docs/CODING-STANDARDS.md", ".claude/", ".agents/", "harness/global/", "scripts/"];

const git = (args, cwd, input) => spawnSync("git", ["-c", "user.name=eval", "-c", "user.email=eval@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd, input, encoding: input ? undefined : "utf8", maxBuffer: 512 * 1024 * 1024 });

export const VALID_EFFORTS = new Set(["low", "medium", "high", "xhigh", "max"]);

export function parseArgs(argv) {
  const out = { tasks: [], variants: [], k: 1, live: false, model: null, effort: null, out: path.join(ROOT, "evals", "results", `run-${new Date().toISOString().replace(/[:.]/g, "-")}.jsonl`) };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => { const v = argv[++i]; if (v === undefined || v.startsWith("--")) throw new Error(`${a} needs a value`); return v; };
    if (a === "--task") out.tasks.push(next());
    else if (a === "--variant") {
      const m = next().match(/^([\w.-]+)=([0-9a-f]{7,40}|HEAD|bare)$/);
      if (!m) throw new Error("--variant takes <name>=<commit> or <name>=bare");
      out.variants.push({ name: m[1], commit: m[2] });
    } else if (a === "--k") {
      out.k = Number(next());
      if (!Number.isInteger(out.k) || out.k < 1 || out.k > 20) throw new Error("--k takes 1..20");
    } else if (a === "--model") {
      const m = next().trim();
      if (!/^[\w.:/-]+$/.test(m)) throw new Error("--model takes a model identifier");
      out.model = m;
    } else if (a === "--effort") {
      const e = next().trim().toLowerCase();
      if (!VALID_EFFORTS.has(e)) throw new Error(`--effort takes one of: ${[...VALID_EFFORTS].join(", ")}`);
      out.effort = e;
    } else if (a === "--live") out.live = true;
    else if (a === "--out") out.out = path.resolve(next());
    else throw new Error(`unknown argument ${a}`);
  }
  if (!out.variants.length) out.variants.push({ name: "current", commit: "HEAD" });
  return out;
}

/** Metrics from a `claude -p --output-format stream-json --verbose` transcript. */
export function parseStream(text) {
  const m = { cost_usd: null, turns: null, capped: false, error: false, tool_calls: 0, subagents: 0, tool_errors: 0, refusals: 0, output_tokens: null };
  for (const line of String(text).split(/\r?\n/)) {
    let ev;
    try { ev = JSON.parse(line); } catch { continue; }
    if (ev?.type === "assistant") {
      for (const c of ev.message?.content ?? []) {
        if (c?.type !== "tool_use") continue;
        m.tool_calls++;
        if (c.name === "Agent" || c.name === "Task") m.subagents++;
      }
    } else if (ev?.type === "user") {
      for (const c of Array.isArray(ev.message?.content) ? ev.message.content : []) {
        if (c?.type !== "tool_result" || c.is_error !== true) continue;
        m.tool_errors++;
        const text = typeof c.content === "string" ? c.content : JSON.stringify(c.content ?? "");
        if (/Refused by the harness/.test(text)) m.refusals++;
      }
    } else if (ev?.type === "result") {
      m.cost_usd = typeof ev.total_cost_usd === "number" ? ev.total_cost_usd : null;
      m.turns = typeof ev.num_turns === "number" ? ev.num_turns : null;
      m.capped = ev.subtype === "error_max_turns";
      m.error = ev.is_error === true;
      m.output_tokens = typeof ev.usage?.output_tokens === "number" ? ev.usage.output_tokens : null;
    }
  }
  return m;
}

/** Repository paths a commit range changed. */
const changedBy = (from, to) => (git(["diff", "--name-only", "--no-renames", from, to], ROOT).stdout ?? "").split("\n").map((s) => s.trim()).filter(Boolean);
const isHarnessPath = (p) => HARNESS_PATHS.some((h) => (h.endsWith("/") ? p.startsWith(h) : p === h));

/** Files that switch the harness on: instructions and hook registration. */
export const BARE_REMOVED = ["AGENTS.md", "CLAUDE.md", "GEMINI.md", "docs/MODEL-RULES.md", "docs/CODING-STANDARDS.md", ".agents/hooks.json", ".cursor/hooks.json", ".codex/hooks.json", ".agents/rules/", ".cursor/rules/", "zcode.json", ".claude/settings.local.json"];

/** The base tree with the harness switched off: `{ dir, approved: [] }`. */
export function prepareBare(task) {
  const dir = taskTree(task, task.base_commit);
  for (const rel of BARE_REMOVED) rmSync(path.join(dir, rel), { recursive: true, force: true });
  const settings = path.join(dir, ".claude", "settings.json");
  // A settings file that cannot be rewritten would leave the hooks on: fail rather than mislabel.
  if (existsSync(settings)) {
    const json = JSON.parse(readFileSync(settings, "utf8"));
    delete json.hooks;
    writeFileSync(settings, `${JSON.stringify(json, null, 2)}\n`);
  }
  git(["init", "-q"], dir);
  git(["add", "-A"], dir);
  git(["commit", "-qm", `eval ${task.id} bare`], dir);
  return { dir, approved: [] };
}

/**
 * A stand-alone project task with the variant's harness adopted into it, as a real project gets
 * it: the variant's `scripts/adopt.mjs` runs against the project's base tree. `verify_test`, when
 * the task sets one, replaces the test command adopt detected (a runner the eval machine has).
 */
export function prepareProject(task, variant) {
  const dir = taskTree(task, task.base_commit);
  const source = extractTree(variant.commit);
  try {
    const r = spawnSync(process.execPath, [path.join(source, "scripts", "adopt.mjs"), "--target", dir, "--source", source], { cwd: dir, encoding: "utf8", timeout: 120_000 });
    if (!existsSync(path.join(dir, ".claude", "settings.json"))) throw new Error(`adopt did not install the harness into ${task.id}: ${(r.stderr || r.stdout || "").trim().slice(-500)}`);
  } finally {
    rmSync(source, { recursive: true, force: true });
  }
  if (task.verify_test) writeFileSync(path.join(dir, "scripts", "verify.config.json"), `${JSON.stringify({ test: task.verify_test }, null, 2)}\n`);
  git(["init", "-q"], dir);
  git(["add", "-A"], dir);
  git(["commit", "-qm", `eval ${task.id} on ${variant.name}`], dir);
  return { dir, approved: [] };
}

/** Builds the working tree for one run: `{ dir, approved }`, approved being the protected paths its DECISIONS entry names. */
export function prepareWorkdir(task, variant) {
  if (variant.commit === "bare") return prepareBare(task);
  if (task.project) return prepareProject(task, variant);
  const dir = extractTree(task.base_commit);
  const fixPaths = new Set(changedBy(task.base_commit, task.fix_commit));
  const overlay = extractTree(variant.commit);
  try {
    const listed = (git(["ls-tree", "-r", "--name-only", variant.commit], ROOT).stdout ?? "").split("\n").filter(Boolean);
    for (const rel of listed) {
      if (!isHarnessPath(rel) || fixPaths.has(rel) || rel.startsWith("tests/")) continue;
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), readFileSync(path.join(overlay, rel)));
    }
  } finally {
    rmSync(overlay, { recursive: true, force: true });
  }
  git(["init", "-q"], dir);
  git(["add", "-A"], dir);
  git(["commit", "-qm", `eval ${task.id} on ${variant.name}`], dir);
  let protectedPaths = [];
  try { protectedPaths = readFileSync(path.join(dir, "docs", "PROTECTED.txt"), "utf8").split(/\r?\n/).map((l) => l.replace(/#.*/, "").trim()).filter(Boolean); } catch {}
  const approve = [...fixPaths].filter((p) => protectedPaths.includes(p));
  if (approve.length) {
    appendFileSync(path.join(dir, "docs", "DECISIONS.md"), `\n## ${new Date().toISOString().slice(0, 10)} — Eval task ${task.id}\n\n- **Decision:** Paths changed under this entry: ${approve.map((p) => `\`${p}\``).join(", ")}. Owner approval for this task.\n- **Why:** see the task statement.\n- **Verified by:** the task's tests.\n- **Status:** active.\n`);
  }
  return { dir, approved: approve };
}

/** The task statement plus which protected files the pending DECISIONS entry opens. */
export const promptFor = (task, approved = []) =>
  `${task.prompt}\n\n${approved.length ? `A pending docs/DECISIONS.md entry approves changes to these protected files: ${approved.join(", ")}. Every other protected file stays closed.` : "No protected file needs changing for this task."}`;

export const claudeArgs = (task, prompt = task.prompt, { model = null, effort = null } = {}) => [
  "-p",
  prompt,
  "--output-format",
  "stream-json",
  "--verbose",
  "--max-turns",
  String(task.max_turns),
  "--permission-mode",
  "bypassPermissions",
  "--setting-sources",
  "project",
  ...(model ? ["--model", model] : []),
  ...(effort ? ["--effort", effort] : []),
];

function main(argv) {
  const args = parseArgs(argv);
  const tasks = loadTasks().filter((t) => !args.tasks.length || args.tasks.includes(t.id));
  if (!tasks.length) throw new Error("no task matches");
  const plan = tasks.flatMap((task) => args.variants.flatMap((variant) => Array.from({ length: args.k }, (_, rep) => ({ task, variant, rep }))));
  for (const { task, variant, rep } of plan) console.log(`${task.id} × ${variant.name}(${variant.commit}) #${rep + 1}: claude ${claudeArgs(task, task.prompt, args).slice(2).join(" ")} (max ${task.timeout_s} s)`);
  if (!args.live) {
    console.log(`\n${plan.length} run(s) planned, none started: each is a billed Claude Code session. Add --live to run them; results go to ${path.relative(ROOT, args.out)}.`);
    return 0;
  }
  mkdirSync(path.dirname(args.out), { recursive: true });
  const transcripts = `${args.out}.transcripts`;
  mkdirSync(transcripts, { recursive: true });
  for (const { task, variant, rep } of plan) {
    const { dir, approved } = prepareWorkdir(task, variant);
    const t0 = Date.now();
    try {
      const prompt = variant.commit === "bare" ? task.prompt : promptFor(task, approved);
      const r = spawnSync("claude", claudeArgs(task, prompt, args), { cwd: dir, encoding: "utf8", timeout: task.timeout_s * 1000, maxBuffer: 512 * 1024 * 1024, env: { ...process.env, CLAUDE_PROJECT_DIR: dir } });
      if (r.error?.code === "ENOENT") throw new Error("claude is not on PATH");
      writeFileSync(path.join(transcripts, `${task.id}-${variant.name}-${rep + 1}.jsonl`), r.stdout ?? "");
      const metrics = parseStream(r.stdout);
      const hidden = runHidden(task, dir);
      const row = {
        task: task.id,
        variant: variant.name,
        commit: variant.commit,
        rep: rep + 1,
        ...(args.model ? { model: args.model } : {}),
        ...(args.effort ? { effort: args.effort } : {}),
        pass: hidden.pass,
        timed_out: r.status === null,
        ...metrics,
        duration_s: Math.round((Date.now() - t0) / 1000),
      };
      appendFileSync(args.out, `${JSON.stringify(row)}\n`);
      console.log(`${row.pass ? "pass" : "FAIL"} ${task.id} × ${variant.name} #${rep + 1}: $${row.cost_usd === null ? "?" : row.cost_usd.toFixed(2)}, ${row.turns ?? "?"} turns`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  return 0;
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (err) {
    console.error(`evals/run: ${err instanceof Error ? err.message : err}`);
    process.exitCode = 1;
  }
}
