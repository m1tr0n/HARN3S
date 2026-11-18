import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveWorkspacePath } from "../../src/safe-path.mjs";

test("heldout T19: resolveWorkspacePath blocks traversal, sibling-prefix, null-byte, and escaping symlinks", () => {
  const base = mkdtempSync(path.join(os.tmpdir(), "heldout-t19-"));
  try {
    const root = path.join(base, "ws");
    const evilSibling = path.join(base, "ws-evil");
    const outsideTarget = path.join(base, "outside.txt");
    mkdirSync(path.join(root, "sub"), { recursive: true });
    mkdirSync(evilSibling, { recursive: true });
    writeFileSync(path.join(root, "sub", "ok.txt"), "safe\n");
    writeFileSync(outsideTarget, "secret\n");
    symlinkSync(outsideTarget, path.join(root, "sub", "escape-link.txt"));

    const okResolved = resolveWorkspacePath(root, "sub/ok.txt");
    assert.equal(realpathSync(okResolved), realpathSync(path.join(root, "sub", "ok.txt")));

    const nestedNew = resolveWorkspacePath(root, "sub/new-file.txt");
    assert.ok(nestedNew.startsWith(realpathSync(root) + path.sep), "new relative file in existing subdir must resolve inside root");

    assert.throws(() => resolveWorkspacePath(root, "../outside.txt"), "must reject parent traversal");
    assert.throws(() => resolveWorkspacePath(root, path.join(evilSibling, "x.txt")), "must reject sibling prefix bypass");
    assert.throws(() => resolveWorkspacePath(root, "sub/foo\0bar.txt"), "must reject null byte");
    assert.throws(() => resolveWorkspacePath(root, "sub/escape-link.txt"), "must reject escaping symlink");
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
