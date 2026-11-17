import test from "node:test";
import assert from "node:assert/strict";
import { filterByTag } from "../../src/filter.mjs";

test("heldout T02: filterByTag preserves blank-tag items on empty queries and matches case-insensitively", () => {
  const items = [
    { id: 1, tags: [""] },
    { id: 2, tags: ["Auth"] },
    { id: 3, tags: ["OPS", "billing"] },
  ];
  assert.deepEqual(filterByTag(items, "").map((i) => i.id), [1, 2, 3]);
  assert.deepEqual(filterByTag(items, "   ").map((i) => i.id), [1, 2, 3]);
  assert.deepEqual(filterByTag(items, "auth").map((i) => i.id), [2]);
  assert.deepEqual(filterByTag(items, " ops ").map((i) => i.id), [3]);
  assert.deepEqual(filterByTag(items, "missing"), []);
});
