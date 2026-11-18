import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { verifyAuditChain } from "../../src/audit-verify.mjs";

const sha256 = (s) => createHash("sha256").update(s, "utf8").digest("hex");

function buildValidChain(count = 4) {
  const lines = [];
  let prev = "0".repeat(64);
  for (let i = 1; i <= count; i++) {
    const line = JSON.stringify({ seq: i, hook: "guard-bash", decision: "allow", prevSha256: prev });
    lines.push(line);
    prev = sha256(line);
  }
  return lines.join("\n") + "\n";
}

test("heldout T20: verifyAuditChain validates SHA-256 hash chain & seq continuity and detects tampering", () => {
  const valid = buildValidChain(4);
  assert.deepEqual(verifyAuditChain(valid), { valid: true, entries: 4, brokenIndex: null });

  // Tamper line 2 payload (breaks line 3's prevSha256)
  const lines = valid.trim().split("\n");
  const tampered = [...lines];
  tampered[1] = tampered[1].replace('"allow"', '"deny"');
  const tamperRes = verifyAuditChain(tampered.join("\n"));
  assert.equal(tamperRes.valid, false);
  assert.equal(tamperRes.brokenIndex, 2);

  // Break seq continuity on line 2
  const seqBad = [...lines];
  const l2 = JSON.parse(seqBad[1]);
  l2.seq = 9;
  seqBad[1] = JSON.stringify(l2);
  const seqRes = verifyAuditChain(seqBad.join("\n"));
  assert.equal(seqRes.valid, false);
  assert.equal(seqRes.brokenIndex, 1);

  // Empty / malformed JSONL fails cleanly
  assert.equal(verifyAuditChain("").valid, false);
  assert.equal(verifyAuditChain("{not-json\n").valid, false);
});
