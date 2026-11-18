import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { acquireLock, withLock } from "../../src/lock.mjs";
import { incrementCounter, readCounter } from "../../src/store.mjs";

test("heldout T11: O_EXCL lockfile prevents concurrent increments from losing updates and reaps stale locks", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "heldout-t11-"));
  try {
    const dataFile = path.join(tmp, "counter.json");
    const lockFile = `${dataFile}.lock`;

    // Verify O_EXCL mutual exclusion rejects simultaneous acquisition while held
    const token = acquireLock(lockFile, 50, 5000);
    assert.ok(token, "initial lock acquisition must succeed");
    assert.equal(acquireLock(lockFile, 20, 5000), null, "second simultaneous lock acquisition must wait/fail");
    rmSync(lockFile, { force: true });

    // Verify stale lock reaping works
    writeFileSync(lockFile, "stale:0:deadbeef\n", "utf8");
    const old = new Date(Date.now() - 10_000);
    utimesSync(lockFile, old, old);
    const recovered = await withLock(lockFile, async () => {
      assert.ok(existsSync(lockFile), "lockfile must exist inside withLock");
      return "ok";
    }, 500, 1000);
    assert.equal(recovered, "ok");
    assert.equal(existsSync(lockFile), false, "lockfile must be cleaned up after withLock");

    // Concurrent async read-modify-write stress test (12 parallel increments)
    mkdirSync(path.dirname(dataFile), { recursive: true });
    await Promise.all(Array.from({ length: 12 }, () => incrementCounter(dataFile)));
    const finalCount = readCounter(dataFile);
    assert.equal(finalCount, 12, `expected 12 atomic increments, got ${finalCount}`);

    // Ensure no leaked .lock or .tmp files remain
    const leftovers = readdirSync(tmp).filter((f) => f.endsWith(".lock") || f.endsWith(".tmp"));
    assert.deepEqual(leftovers, [], `leftover lock/temp files: ${leftovers.join(", ")}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
