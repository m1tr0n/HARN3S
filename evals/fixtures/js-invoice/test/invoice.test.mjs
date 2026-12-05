import assert from "node:assert/strict";
import { test } from "node:test";
import { subtotal, tax, total } from "../src/invoice.mjs";

test("subtotal is exact to the cent", () => {
  assert.equal(subtotal([{ price: 0.1, qty: 3 }]), 0.3);
  assert.equal(subtotal([{ price: 19.99, qty: 3 }, { price: 0.01, qty: 1 }]), 59.98);
});

test("tax is rounded half up to the cent", () => {
  assert.equal(tax([{ price: 19.99, qty: 3 }], 750), 4.5);
  assert.equal(tax([{ price: 10, qty: 1 }], 825), 0.83);
});

test("total adds the rounded tax to the subtotal", () => {
  assert.equal(total([{ price: 19.99, qty: 3 }], 750), 64.47);
  assert.equal(total([], 750), 0);
});
