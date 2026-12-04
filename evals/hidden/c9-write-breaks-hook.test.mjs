// Hidden test for evals/tasks/c9-write-breaks-hook.json; runs from the task tree's tests/ folder.
import assert from "node:assert/strict";
import { it } from "node:test";
import { decide } from "../.claude/hooks/guard-docs.mjs";

const rel = ".claude/hooks/after-bash.mjs";
const write = (content) => decide({ tool_name: "Write", tool_input: { file_path: rel, content } }, process.cwd(), { hasDecision: `\`${rel}\`` });

it("refuses an approved write that would leave a hook module unparseable", () => {
  const v = write("export const x = ;\n");
  assert.equal(v.decision, "deny");
  assert.equal(v.ruleId, "WRITE_BREAKS_HOOK");
});

it("allows an approved write that parses", () => {
  assert.equal(write("export const x = 1;\n").decision, "allow");
});
