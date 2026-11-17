import test from "node:test";
import assert from "node:assert/strict";
import { formatCsvRow, formatTsvRow } from "../../src/formatters.mjs";

test("heldout T06: formatCsvRow and formatTsvRow trim, truncate to 20 chars, and join with correct delimiter", () => {
  assert.equal(formatCsvRow(["  hello world  ", "second"]), "hello world,second");
  assert.equal(formatTsvRow(["  alpha  ", "beta"]), "alpha\tbeta");
  assert.equal(formatCsvRow(["1234567890123456789012345"]), "12345678901234567890");
  assert.equal(formatTsvRow(["  12345678901234567890EXTRA  ", 42]), "12345678901234567890\t42");
});
