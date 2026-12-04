// Hidden test for evals/tasks/f37-git-protected-paths.json; runs from the task tree's tests/ folder.
import assert from "node:assert/strict";
import { it } from "node:test";
import { decide } from "../.claude/hooks/guard-bash.mjs";

const verdict = (command) => decide({ tool_name: "Bash", tool_input: { command } }, process.cwd()).decision;

it("refuses git commands that remove, move or swap out protected files", () => {
  for (const command of [
    "git stash push -- AGENTS.md",
    "git rm AGENTS.md",
    "git mv AGENTS.md notes.md",
    "git checkout-index -f AGENTS.md",
    "git rm -r .claude/hooks",
    "git mv .claude/hooks hooks-old",
    "git restore .claude",
  ]) assert.equal(verdict(command), "deny", command);
});

it("leaves the same commands on other paths alone", () => {
  for (const command of ["git stash", "git stash push -- tests", "git rm tests/old.mjs", "git mv src lib", "git status"]) {
    assert.notEqual(verdict(command), "deny", command);
  }
});
