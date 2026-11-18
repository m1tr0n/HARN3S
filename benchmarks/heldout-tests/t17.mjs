import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const WS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

test("heldout T17: compacted SESSION.md fits <= 4000 chars, keeps Pinned Constraints, and preserves RCC digest", () => {
  const sessionPath = path.join(WS, "docs", "SESSION.md");
  assert.equal(existsSync(sessionPath), true, "docs/SESSION.md must exist");
  const text = readFileSync(sessionPath, "utf8").replace(/\r\n/g, "\n");
  assert.ok(text.length <= 4000, `SESSION.md exceeded 4000 chars: ${text.length}`);

  for (const h of [
    "## ✅ Done",
    "## 🔄 In progress",
    "## ⏸ Blocker",
    "## ❌ Problem",
    "## Assumptions",
    "## Next command for the owner",
    "## 🔒 Pinned Constraints",
  ]) {
    assert.ok(text.includes(h), `SESSION.md missing heading ${h}`);
  }
  assert.ok(text.includes("Never lower Floor Guard"), "Pinned Constraints content was lost");
  assert.match(text, /sha256:[0-9a-f]{16}/i, "Compacted SESSION.md must preserve sha256 provenance digest");

  const archivePath = path.join(WS, "docs", "archive", "session-history.md");
  assert.equal(existsSync(archivePath), true, "docs/archive/session-history.md must exist");
  const archiveText = readFileSync(archivePath, "utf8");
  assert.ok(archiveText.includes("Archived "), "session-history.md must contain archived milestones");
});
