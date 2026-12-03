// Regression tests for the fixes from docs/AUDIT-2026-12-03.md (one `it` per finding).
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { decide as decideBash } from "../.claude/hooks/guard-bash.mjs";
import { REFUSAL_RULES, classifyCommandRefusal } from "../harness/global/core.mjs";
import { PARSE_LIMITS, visitCommand } from "../harness/global/shell-parser.mjs";

const ROOT = process.cwd();
const bash = (command, tool = "Bash") => decideBash({ tool_name: tool, tool_input: { command } }, ROOT);
const chain = (n, tail) => Array.from({ length: n }, () => "true").join(" && ") + ` && ${tail}`;

describe("Audit 2026-12-03 fixes", () => {
  it("F30: a command longer than the part limit is refused, whatever follows the padding", () => {
    for (const tail of ["git reset --hard", "cat .env", "printf x >> AGENTS.md", "node /tmp/evil.mjs", "echo harmless"]) {
      const v = bash(chain(PARSE_LIMITS.maxParts + 50, tail));
      assert.equal(v.decision, "deny", tail);
      assert.equal(v.ruleId, REFUSAL_RULES.COMMAND_TOO_COMPLEX, tail);
    }
    assert.equal(bash("true; ".repeat(PARSE_LIMITS.maxParts * 2) + "git status").ruleId, REFUSAL_RULES.COMMAND_TOO_COMPLEX);
    // Below the limit the real rule still answers, and ordinary chains stay allowed.
    assert.equal(bash(chain(100, "git reset --hard")).ruleId, REFUSAL_RULES.GIT_RESET_HARD);
    assert.equal(bash(chain(20, "git status")).decision, "allow");
  });

  it("F31: deep $( ) nesting and oversized commands are refused fast, not after the hook timeout", () => {
    for (const d of [PARSE_LIMITS.maxDepth + 1, 2_000, 16_000]) {
      const t0 = Date.now();
      const r = classifyCommandRefusal("$(".repeat(d) + "true" + ")".repeat(d), { root: ROOT });
      assert.equal(r?.ruleId, REFUSAL_RULES.COMMAND_TOO_COMPLEX, `depth ${d}`);
      assert.ok(Date.now() - t0 < 1_000, `depth ${d} took ${Date.now() - t0} ms`);
    }
    assert.equal(classifyCommandRefusal("$($(git status))", { root: ROOT }), null);
    assert.equal(classifyCommandRefusal("echo " + "a".repeat(PARSE_LIMITS.maxChars + 1), { root: ROOT })?.ruleId, REFUSAL_RULES.COMMAND_TOO_COMPLEX);
    // Nested subshells are still inspected after the extractor became top-level only.
    assert.equal(classifyCommandRefusal('echo "$(echo $(cat .env))"', { root: ROOT })?.ruleId, REFUSAL_RULES.SECRET_FILE_READ);
    assert.equal(classifyCommandRefusal("x=$(y $(z $(git reset --hard)))", { root: ROOT })?.ruleId, REFUSAL_RULES.GIT_RESET_HARD);
  });

  it("F30: visitCommand reports the limit through onLimit and keeps old behaviour without it", () => {
    const long = chain(PARSE_LIMITS.maxParts + 1, "true");
    assert.equal(visitCommand(long, { onPart: () => null }), null);
    assert.equal(visitCommand(long, { onPart: () => null, onLimit: (kind) => kind }), "parts");
    assert.equal(visitCommand(chain(10, "true"), { onPart: () => null, onLimit: (kind) => kind }), null);
  });
});
