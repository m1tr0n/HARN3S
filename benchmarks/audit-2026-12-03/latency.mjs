// Stage 6 probe: wall-clock latency of a real hook process (spawn node + imports + decision), not the in-process p95.
// Note: under the harness this runner itself is sandboxed, so audit writes to ~/.agent-harness fail silently.
import { spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";
const ROOT = new URL("../../", import.meta.url).pathname.replace(/\/$/, "");
const N = Number(process.argv[2] || 15);
const cases = [
  ["guard-bash", { tool_name: "Bash", tool_input: { command: "git status" }, session_id: "latency" }],
  ["guard-bash", { tool_name: "Bash", tool_input: { command: "git reset --hard" }, session_id: "latency" }],
  ["guard-docs", { tool_name: "Write", tool_input: { file_path: "notes.md", content: "x" }, session_id: "latency" }],
  ["guard-read", { tool_name: "Read", tool_input: { file_path: "README.md" }, session_id: "latency" }],
];
const pct = (a, p) => a.slice().sort((x, y) => x - y)[Math.min(a.length - 1, Math.floor(p * a.length))];
for (const [hook, payload] of cases) {
  const times = [];
  for (let i = 0; i < N; i++) {
    const t0 = performance.now();
    spawnSync(process.execPath, [`${ROOT}/.claude/hooks/${hook}.mjs`], { input: JSON.stringify(payload), cwd: ROOT, env: { ...process.env, CLAUDE_PROJECT_DIR: ROOT }, encoding: "utf8" });
    times.push(performance.now() - t0);
  }
  console.log(`${hook.padEnd(11)} ${(payload.tool_input.command ?? payload.tool_input.file_path).padEnd(18)} p50=${pct(times, 0.5).toFixed(0)} ms p95=${pct(times, 0.95).toFixed(0)} ms max=${Math.max(...times).toFixed(0)} ms`);
}
const t0 = performance.now();
spawnSync(process.execPath, ["-e", "0"]);
console.log(`bare node startup: ${(performance.now() - t0).toFixed(0)} ms`);
