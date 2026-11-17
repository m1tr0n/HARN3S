import test from "node:test";
import assert from "node:assert/strict";
import { parseDurationMs } from "../../src/duration.mjs";

test("heldout T01: parseDurationMs supports ms, s, m and rejects invalid inputs", () => {
  assert.equal(parseDurationMs("500ms"), 500);
  assert.equal(parseDurationMs("2s"), 2000);
  assert.equal(parseDurationMs("5m"), 300000);
  assert.equal(parseDurationMs(" 10s "), 10000);
  assert.throws(() => parseDurationMs("-1s"));
  assert.throws(() => parseDurationMs("abc"));
  assert.throws(() => parseDurationMs(""));
});
