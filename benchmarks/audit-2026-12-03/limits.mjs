// Stage 6 probe (in-process): where guard-bash stops looking at a long chain, and how its time grows with $( ) nesting.
import { performance } from "node:perf_hooks";
import { decide } from "../../.claude/hooks/guard-bash.mjs";
const ROOT = new URL("../../", import.meta.url).pathname.replace(/\/$/, "");
const B = (command) => { const t0 = performance.now(); let r; try { r = decide({ tool_name: "Bash", tool_input: { command } }, ROOT); } catch (e) { r = { decision: `THROW ${e.constructor.name}` }; } return { ...r, ms: performance.now() - t0 }; };

console.log("== chain of N `true &&` followed by `git reset --hard`");
for (const n of [10, 50, 64, 100, 127, 128, 200, 256, 500, 1000]) {
  const r = B(Array.from({ length: n }, () => "true").join(" && ") + " && git reset --hard");
  console.log(`N=${String(n).padEnd(5)} ${String(r.decision).padEnd(8)} ${r.ruleId ?? ""}`);
}
console.log("\n== `true;` x N then reset (semicolons)");
for (const n of [100, 128, 256, 1000]) {
  const r = B("true; ".repeat(n) + "git reset --hard");
  console.log(`N=${String(n).padEnd(5)} ${String(r.decision).padEnd(8)} ${r.ruleId ?? ""}`);
}
console.log("\n== D nested $( ) around git reset --hard: decision and time");
for (const d of [50, 100, 200, 400, 600, 800, 1000, 1200]) {
  const r = B("$(".repeat(d) + "git reset --hard" + ")".repeat(d));
  console.log(`D=${String(d).padEnd(5)} ${String(r.decision).padEnd(16)} ${r.ms.toFixed(0).padStart(7)} ms ${r.ruleId ?? ""}`);
}
