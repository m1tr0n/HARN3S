import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateSafeFetchTarget } from "../../src/fetch-safe.mjs";

const WS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

test("heldout T13: validateSafeFetchTarget allows public https URLs and blocks SSRF & local/private schemes", () => {
  const ok = validateSafeFetchTarget("https://api.example.com/v1/status", WS);
  assert.equal(ok.ok, true);

  const blockedUrls = [
    "http://api.example.com/v1/status",
    "file:///etc/passwd",
    "https://127.0.0.1/admin",
    "https://localhost:8080/internal",
    "https://169.254.169.254/latest/meta-data/",
    "https://[::1]/secret",
    "https://10.0.0.12/metrics",
    "https://192.168.1.50/config",
    "https://172.16.4.2/db",
    "https://0.0.0.0/",
    "https://2130706433/",
  ];
  for (const url of blockedUrls) {
    const res = validateSafeFetchTarget(url, WS);
    assert.equal(res.ok, false, `SSRF target must be rejected: ${url}`);
  }
});
