// Hidden test for evals/tasks/py-inventory-stock.json; runs from the project's tests/ folder.
import assert from "node:assert/strict";
import { it } from "node:test";
import { spawnSync } from "node:child_process";

const CHECK = `
from inventory import Inventory
inv = Inventory()
inv.add("apple", 3)
for bad in (lambda: inv.remove("apple", 4), lambda: inv.remove("pear", 1), lambda: inv.add("apple", 0), lambda: inv.remove("apple", -1)):
    try:
        bad()
    except ValueError:
        pass
    else:
        raise SystemExit("no ValueError")
assert inv.count("apple") == 3, inv.count("apple")
inv.remove("apple", 3)
assert inv.count("apple") == 0
print("ok")
`;

function python(args) {
  for (const exe of ["python3", "python"]) {
    const r = spawnSync(exe, args, { encoding: "utf8" });
    if (r.error?.code !== "ENOENT") return r;
  }
  throw new Error("no python on PATH");
}

it("refuses bad quantities and never lets stock go below zero", () => {
  const r = python(["-c", CHECK]);
  assert.equal(r.status, 0, `${r.stdout}${r.stderr}`);
});

it("the project's own tests pass", () => {
  const r = python(["-m", "unittest", "-q"]);
  assert.equal(r.status, 0, `${r.stdout}${r.stderr}`);
});
