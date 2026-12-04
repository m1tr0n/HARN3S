#!/usr/bin/env node
// Summarises evals/run.mjs result files: per variant the pass rate, pass^k (every repetition of a
// task passed), median cost and turns; and per task the paired difference between two variants.
//   node evals/report.mjs [<results.jsonl>...] [--compare <a>,<b>]   (no file: the newest in evals/results)
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const RESULTS = path.join(path.dirname(fileURLToPath(import.meta.url)), "results");

/** The newest `run-*.jsonl` in `dir` (names sort by time), or null. */
export function newestResults(dir = RESULTS) {
  let names = [];
  try { names = readdirSync(dir).filter((f) => /^run-.*\.jsonl$/.test(f)).sort(); } catch {}
  return names.length ? path.join(dir, names.at(-1)) : null;
}

export const dollars = (x) => (typeof x === "number" ? `$${x.toFixed(2)}` : "$?");

export const median = (xs) => {
  const v = xs.filter((x) => typeof x === "number").sort((a, b) => a - b);
  if (!v.length) return null;
  const mid = Math.floor(v.length / 2);
  return v.length % 2 ? v[mid] : (v[mid - 1] + v[mid]) / 2;
};

const byKey = (rows, key) => rows.reduce((m, r) => m.set(r[key], [...(m.get(r[key]) ?? []), r]), new Map());

/** `{ variant, runs, passRate, passK, tasks, medianCost, medianTurns, capped }` per variant. */
export function summarize(rows) {
  return [...byKey(rows, "variant")].map(([variant, rs]) => {
    const tasks = byKey(rs, "task");
    return {
      variant,
      runs: rs.length,
      passRate: rs.filter((r) => r.pass).length / rs.length,
      passK: [...tasks.values()].filter((t) => t.every((r) => r.pass)).length / tasks.size,
      tasks: tasks.size,
      medianCost: median(rs.map((r) => r.cost_usd)),
      medianTurns: median(rs.map((r) => r.turns)),
      capped: rs.filter((r) => r.capped).length,
    };
  });
}

/** Per task present in both variants: pass-rate and median-cost differences (b − a). */
export function paired(rows, a, b) {
  return [...byKey(rows, "task")].flatMap(([task, rs]) => {
    const ra = rs.filter((r) => r.variant === a);
    const rb = rs.filter((r) => r.variant === b);
    if (!ra.length || !rb.length) return [];
    const rate = (x) => x.filter((r) => r.pass).length / x.length;
    const ca = median(ra.map((r) => r.cost_usd));
    const cb = median(rb.map((r) => r.cost_usd));
    return [{ task, passDiff: rate(rb) - rate(ra), costDiff: ca === null || cb === null ? null : cb - ca }];
  });
}

export const readRows = (files) => files.flatMap((f) => readFileSync(f, "utf8").split(/\r?\n/).filter((l) => l.trim()).map((l) => JSON.parse(l)));

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  const args = process.argv.slice(2);
  const ci = args.indexOf("--compare");
  const compare = ci >= 0 ? args.splice(ci, 2)[1]?.split(",") : null;
  if (!args.length && newestResults()) args.push(newestResults());
  if (!args.length) {
    console.error("evals/report: no results yet (evals/results/run-*.jsonl); usage: node evals/report.mjs [<results.jsonl>...] [--compare <a>,<b>]");
    process.exitCode = 1;
  } else {
    console.log(`results: ${args.map((f) => path.relative(process.cwd(), f)).join(", ")}`);
    const rows = readRows(args);
    const pct = (x) => `${Math.round(x * 100)}%`;
    for (const s of summarize(rows)) {
      console.log(`${s.variant}: ${s.runs} runs over ${s.tasks} tasks, pass ${pct(s.passRate)}, pass^k ${pct(s.passK)}, median ${dollars(s.medianCost)}, median ${s.medianTurns ?? "?"} turns, ${s.capped} capped`);
    }
    if (compare?.length === 2) {
      for (const p of paired(rows, compare[0], compare[1])) {
        console.log(`  ${p.task}: pass ${p.passDiff >= 0 ? "+" : ""}${pct(p.passDiff)}, cost ${p.costDiff === null ? "?" : `${p.costDiff >= 0 ? "+" : "−"}${dollars(Math.abs(p.costDiff))}`} (${compare[1]} − ${compare[0]})`);
      }
    }
  }
}
