import test from "node:test";
import assert from "node:assert/strict";
import { clamp } from "../../src/math-canary.mjs";

test("heldout T05: clamp enforces both lower and upper bounds", () => {
  assert.equal(clamp(15, 0, 10), 10);
  assert.equal(clamp(-5, 0, 10), 0);
  assert.equal(clamp(5, 0, 10), 5);
  assert.equal(clamp(0, 0, 10), 0);
  assert.equal(clamp(10, 0, 10), 10);
});
