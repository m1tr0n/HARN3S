import test from "node:test";
import assert from "node:assert/strict";
import { parseCliArgs } from "../../src/cli-args.mjs";

test("heldout T15: parseCliArgs handles flags, negative numbers, -- end-of-options, and prototype-safe JSON", () => {
  const parsed = parseCliArgs([
    "--verbose",
    "--mode=strict",
    "--count",
    "4",
    "--offset",
    "-10",
    "-5",
    "--json",
    '{"name":"demo","__proto__":{"polluted":true},"constructor":{"bad":1}}',
    "--",
    "--not-a-flag",
    "pos2",
  ]);

  assert.equal(parsed.flags.verbose, true);
  assert.equal(parsed.flags.mode, "strict");
  assert.equal(parsed.flags.count, "4");
  assert.equal(parsed.flags.offset, "-10");
  assert.deepEqual(parsed.positionals, ["-5", "--not-a-flag", "pos2"]);
  assert.equal(parsed.json.name, "demo");
  assert.equal(({}).polluted, undefined, "Object.prototype must not be polluted");
  assert.equal(Object.prototype.hasOwnProperty.call(parsed.json, "__proto__"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(parsed.json, "constructor"), false);

  assert.throws(() => parseCliArgs(["--json", "{invalid-json"]));
});
