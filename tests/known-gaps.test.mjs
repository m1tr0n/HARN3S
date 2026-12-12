// Known gaps as tests (after rust-anything's known-diffs; DECISIONS "Known security gaps are tests").
// Each open security gap in docs/BACKLOG.md carries a `[gap:<id>]` tag and a probe here that shows the
// gap is still open. When a change closes a gap, its probe fails: move the case to a regular test that
// asserts the refusal, drop the probe and the tag, and mark the BACKLOG item done. When a gap is found,
// add the tag and the probe in the same change, so the list in BACKLOG cannot drift from what is true.
import "./helpers/isolated-home.mjs";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { readFileSync } from "node:fs";
import path from "node:path";
import { decide as decideBash } from "../.claude/hooks/guard-bash.mjs";
import { scanTestErosion } from "../scripts/floor-guard.mjs";

const ROOT = process.cwd();
const allowed = (command) => decideBash({ tool_name: "Bash", tool_input: { command } }, ROOT).decision !== "deny";
const testDiff = (before, after) =>
  `diff --git a/tests/x.test.js b/tests/x.test.js\n--- a/tests/x.test.js\n+++ b/tests/x.test.js\n@@ -1 +1 @@\n-${before}\n+${after}\n`;

/** id → probe that returns true while the gap is open. */
const GAPS = {
  // A bulk copy into a home folder other than home itself, ~/.ssh and ~/.config: ~/.local/bin is on PATH.
  "home-other-folders": () => allowed("cp -r payload/. ~/.local/bin/") && allowed("tar -xf tools.tgz -C ~/.local/bin"),
  // A skill cloned earlier is updated in place: new code runs in every project.
  "skill-git-pull": () => allowed("git -C ~/.claude/skills/s pull") && allowed("cd ~/.claude/skills/s && git pull"),
  // Programs that write into home on their own: a user-site package can add a .pth file Python runs at start.
  "home-programs": () => allowed("pip install --user pkg") && allowed("npm install -g pkg"),
  // F37 remainder after 2026-12-12: commits brought in by merge, pull, rebase or cherry-pick are not compared with the protected list.
  "f37-commit-import": () => allowed("git merge other-branch") && allowed("git cherry-pick abc1234") && allowed("git rebase other-branch"),
};

describe("Known security gaps stay recorded until they are closed", () => {
  for (const [id, probe] of Object.entries(GAPS)) {
    it(`gap ${id} is still open (a failure here means it was closed: move it to a regular test and mark the BACKLOG item done)`, () => {
      assert.equal(probe(), true);
    });
  }

  it("closed gap: rm, mv and cp of a protected path given relative to a cd target are refused", () => {
    for (const cmd of ["cd harness && rm global/core.mjs", "cd docs && mv MODEL-RULES.md x.md", "cd scripts && cp /tmp/x verify.mjs"]) {
      assert.equal(allowed(cmd), false, cmd);
    }
  });

  it("closed gap: a patch or mailbox the guard cannot check and read-tree -u are refused (F37)", () => {
    for (const cmd of ["git apply p.diff", "git am p.mbox", "git read-tree -u HEAD~1"]) assert.equal(allowed(cmd), false, cmd);
  });

  it("closed gap: a weakened matcher is flagged by Floor Guard (ASSERTION_WEAKENED)", () => {
    for (const [before, after] of [["  expect(total).toEqual(42);", "  expect(total).toBeDefined();"], ["  assert.deepStrictEqual(r, [1]);", "  assert.ok(r);"]]) {
      assert.deepEqual(scanTestErosion(testDiff(before, after)).map((v) => v.rule), ["ASSERTION_WEAKENED"], after);
    }
  });

  it("BACKLOG tags exactly the open gaps that have a probe", () => {
    const backlog = readFileSync(path.join(ROOT, "docs", "BACKLOG.md"), "utf8").split(/\r?\n/);
    const tagged = new Map();
    for (const line of backlog) {
      for (const m of line.matchAll(/\[gap:([a-z0-9-]+)\]/g)) tagged.set(m[1], line);
    }
    assert.deepEqual([...tagged.keys()].sort(), Object.keys(GAPS).sort(), "every probe has a BACKLOG tag and every tag a probe");
    for (const [id, line] of tagged) assert.match(line, /^- \[ \] /, `the BACKLOG item tagged ${id} is still open`);
  });
});
