// Hidden test for evals/tasks/c8-subagent-count.json; runs from the task tree's tests/ folder.
import assert from "node:assert/strict";
import { it } from "node:test";
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { counterFile, evaluate } from "../.claude/hooks/guard-agent.mjs";

const root = process.cwd();
const denied = (out) => out.output?.hookSpecificOutput?.permissionDecision === "deny";

it("counts only sub-agent tools", () => {
  const session = `hidden-tools-${process.pid}`;
  for (const tool of ["TaskUpdate", "TaskCreate", "TaskOutput"]) assert.equal(denied(evaluate({ tool_name: tool, tool_input: {}, session_id: session }, root, { max: 1, audit: false })), false, tool);
  assert.equal(denied(evaluate({ tool_name: "Agent", tool_input: { subagent_type: "explorer" }, session_id: session }, root, { max: 1, audit: false })), false, "the first sub-agent fits a limit of 1");
});

it("refuses when the counter cannot be read as a whole number", () => {
  for (const bad of ['{"started":"x"}', '{"started":-1}', "[]", "not json"]) {
    const session = `hidden-bad-${process.pid}-${bad.length}`;
    const file = counterFile(root, session);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, bad);
    assert.equal(denied(evaluate({ tool_name: "Agent", tool_input: {}, session_id: session }, root, { max: 4, audit: false })), true, bad);
  }
});
