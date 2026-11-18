import test from "node:test";
import assert from "node:assert/strict";
import { compareSemver, satisfiesMinVersion } from "../../src/semver.mjs";

test("heldout T16: semver comparison handles multi-digit segments and pre-release precedence", () => {
  assert.equal(compareSemver("1.10.0", "1.2.0"), 1);
  assert.equal(compareSemver("1.2.0", "1.10.0"), -1);
  assert.equal(compareSemver("v2.10.3", "2.2.9"), 1);
  assert.equal(compareSemver("1.0.0-alpha", "1.0.0"), -1);
  assert.equal(compareSemver("1.0.0-alpha.1", "1.0.0-beta"), -1);
  assert.equal(compareSemver("1.0.0", "1.0.0"), 0);

  assert.equal(satisfiesMinVersion("1.10.0", "1.2.0"), true);
  assert.equal(satisfiesMinVersion("1.0.0-rc.1", "1.0.0"), false);
  assert.equal(satisfiesMinVersion("1.2.0", "1.2.0"), true);
  assert.throws(() => compareSemver("invalid", "1.0.0"));
});
