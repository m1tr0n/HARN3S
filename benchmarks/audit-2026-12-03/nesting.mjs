// Fix-1 probe: guard time for deep $( ) nesting up to the 64 KiB command limit.
import { performance } from "node:perf_hooks";
import { classifyCommandRefusal } from "../../harness/global/core.mjs";
import * as P from "../../harness/global/shell-parser.mjs";
for (const d of [1000, 2000, 4000, 8000, 16000]) {
  const cmd = "$(".repeat(d) + "git reset --hard" + ")".repeat(d);
  const t = (f) => { const t0 = performance.now(); f(); return (performance.now() - t0).toFixed(0).padStart(6); };
  const part = cmd;
  console.log(`D=${String(d).padEnd(6)} len=${String(cmd.length).padEnd(6)} classify=${t(() => classifyCommandRefusal(cmd, {}))} ms  splitList=${t(() => P.splitTopLevel(cmd, "list"))} ms  subshells=${t(() => P.extractBalancedSubshells(part))} ms  tokenize=${t(() => P.tokenizeShellArgs(part, new Map()))} ms`);
}
