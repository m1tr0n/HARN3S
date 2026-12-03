// Stage 6 probe (in-process): does the 150-part cap hide every kind of rule, not only git?
import { decide } from "../../.claude/hooks/guard-bash.mjs";
const ROOT = new URL("../../", import.meta.url).pathname.replace(/\/$/, "");
const pad = Array.from({ length: 200 }, () => "true").join(" && ") + " && ";
for (const tail of ["cat .env", "printf x >> AGENTS.md", "node /tmp/evil.mjs", "git commit --no-verify -m x", "rm -rf ~"]) {
  const a = decide({ tool_name: "Bash", tool_input: { command: tail } }, ROOT);
  const b = decide({ tool_name: "Bash", tool_input: { command: pad + tail } }, ROOT);
  console.log(`${tail.padEnd(30)} alone: ${a.decision.padEnd(8)} after 200 parts: ${b.decision}`);
}
