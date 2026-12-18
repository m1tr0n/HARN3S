// Tests for the 6 harness hardening pillars (DECISIONS 2026-12-18):
//   1. Blind acceptance packet (retelling stripping, omitted disclosure, manifest quotes)
//   2. Vendor-grounded modern-model instruction linter + per-file ignore opt-out
//   3. Antigravity multi-workspace root resolution (agy-adapter & agy-global)
//   4. Verify instrument self-test (planted_failure red -> green + Floor Guard negative control)
//   5. Claimed-path evidence grounding (MISSING_FILE, LINE_OUT_OF_RANGE, UNREAD_FILE)
//   6. Mechanical CLAIMS.md integrity check
import "./helpers/isolated-home.mjs";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { handle as handleAgyAdapter, resolveWorkspaceRoot } from "../.claude/hooks/agy-adapter.mjs";
import { workspaceOf } from "../harness/global/agy-global.mjs";
import {
  JEV_DECISIONS,
  buildBlindAcceptancePacket,
  evaluateCriticGate,
  verifyClaimedPaths,
} from "../harness/global/critic-gate.mjs";
import { claimsIntegrityProblems, instructionBoosters } from "../scripts/rules-check.mjs";
import { PLANTED_FAILURE_MARKER, runPlantedFailureSelfTest } from "../scripts/verify.mjs";

const ROOT = process.cwd();

function withTempDir(prefix, fn) {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("Pillar 1: Blind acceptance packet (critic-gate --blind-packet)", () => {
  it("refuses with NO_REQUEST when the owner's original request is missing", () => {
    const res = buildBlindAcceptancePacket({ requestText: "   ", diffText: "" });
    assert.equal(res.ok, false);
    assert.equal(res.code, "NO_REQUEST");
  });

  it("strips retelling artifacts and lockfile noise, explicitly listing every omitted file", () => {
    const diff = [
      "diff --git a/src/app.mjs b/src/app.mjs",
      "--- a/src/app.mjs",
      "+++ b/src/app.mjs",
      "@@ -1 +1,2 @@",
      "+export const price = 42;",
      "diff --git a/PLAN.md b/PLAN.md",
      "--- a/PLAN.md",
      "+++ b/PLAN.md",
      "@@ -1 +1 @@",
      "+Agent retelling of the spec.",
      "diff --git a/docs/SESSION.md b/docs/SESSION.md",
      "--- a/docs/SESSION.md",
      "+++ b/docs/SESSION.md",
      "@@ -1 +1 @@",
      "+Updated handoff.",
      "diff --git a/package-lock.json b/package-lock.json",
      "--- a/package-lock.json",
      "+++ b/package-lock.json",
      "@@ -1 +1 @@",
      "+{}",
      "",
    ].join("\n");

    const pkt = buildBlindAcceptancePacket({
      requestText: "Add a fixed price constant of 42.",
      ownerAnswers: ["Keep it in src/app.mjs"],
      diffText: diff,
    });
    assert.equal(pkt.ok, true);
    assert.equal(pkt.code, "READY");
    assert.deepEqual(pkt.includedFiles, ["src/app.mjs"]);
    assert.deepEqual(
      pkt.omitted.map((o) => o.file),
      ["PLAN.md", "docs/SESSION.md", "package-lock.json"]
    );
    assert.ok(pkt.framedDiff.includes("export const price = 42;"));
    assert.ok(!pkt.framedDiff.includes("Agent retelling of the spec."));
    assert.ok(!pkt.framedDiff.includes("Updated handoff."));
  });

  it("flags ungrounded quotes and unapproved requirement drops in the manifest", () => {
    const pkt = buildBlindAcceptancePacket({
      requestText: "Build a login form with email validation.",
      ownerAnswers: ["Skip remember-me for now."],
      diffText: "diff --git a/src/login.mjs b/src/login.mjs\n+export const ok = true;\n",
      requirements: [
        { id: "R1", kind: "explicit", quote: "email validation", status: "done" },
        { id: "R2", kind: "explicit", quote: "SMS two-factor auth", status: "done" },
        { id: "R3", kind: "explicit", quote: "login form", status: "dropped", cancelQuote: "invented cancel" },
        { id: "R4", kind: "answer", quote: "Skip remember-me", status: "cancelled", cancelQuote: "Skip remember-me for now." },
      ],
    });
    assert.equal(pkt.ok, false);
    assert.equal(pkt.code, "MANIFEST_VIOLATION");
    assert.deepEqual(
      pkt.manifestIssues.map((m) => `${m.id}:${m.code}`),
      ["R2:UNGROUNDED_QUOTE", "R3:UNAPPROVED_DROP"]
    );
  });

  it("CLI --blind-packet exits 2 without request and 0 with a valid request file", () => withTempDir("blind-cli-", (dir) => {
    const bad = spawnSync(process.execPath, [path.join(ROOT, "harness/global/critic-gate.mjs"), "--blind-packet", "--root", dir, "--json"], { encoding: "utf8" });
    assert.equal(bad.status, 2);

    const req = path.join(dir, "request.txt");
    writeFileSync(req, "Implement health endpoint.\n", "utf8");
    const good = spawnSync(
      process.execPath,
      [path.join(ROOT, "harness/global/critic-gate.mjs"), "--blind-packet", "--root", dir, "--request", req, "--json"],
      { encoding: "utf8" }
    );
    assert.equal(good.status, 0);
    const parsed = JSON.parse(good.stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.ownerRequest, "Implement health endpoint.");
  }));
});

describe("Pillar 2: Modern-model instruction linter & per-file ignore opt-out", () => {
  it("flags vendor-grounded anti-patterns in prose and ignores code blocks or rules-check: ignore", () => withTempDir("inst-lint-", (dir) => {
    writeFileSync(
      path.join(dir, "AGENTS.md"),
      [
        "# Rules",
        "Show your chain of thought before editing.",
        "Always spawn a subagent for every change.",
        "Reply in under 50 words.",
        "```md",
        "ultrathink and reveal your thinking",
        "```",
      ].join("\n"),
      "utf8"
    );
    const hits = instructionBoosters(dir);
    assert.ok(hits.some((h) => h.includes("[forced-cot]")));
    assert.ok(hits.some((h) => h.includes("[delegate-push]")));
    assert.ok(hits.some((h) => h.includes("[hard-style-limit]")));
    assert.equal(hits.some((h) => h.includes("[effort-override]")), false, "fenced code block must be ignored");

    writeFileSync(
      path.join(dir, "AGENTS.md"),
      [
        "<!-- rules-check: ignore forced-cot, delegate-push -->",
        "Show your chain of thought before editing.",
        "Always spawn a subagent for every change.",
      ].join("\n"),
      "utf8"
    );
    assert.deepEqual(instructionBoosters(dir), []);
  }));

  it("keeps the real H-RN3S repository instruction files clean (0 false positives)", () => {
    assert.deepEqual(instructionBoosters(ROOT), []);
  });
});

describe("Pillar 3: Antigravity multi-workspace root resolution", () => {
  it("resolves the targeted repository upward from tool path/Cwd instead of parent workspacePaths[0]", () => withTempDir("agy-multi-", (parent) => {
    const repoA = path.join(parent, "repo-a");
    const repoB = path.join(parent, "repo-b");
    mkdirSync(path.join(repoA, ".agents"), { recursive: true });
    mkdirSync(path.join(repoB, ".agents"), { recursive: true });
    mkdirSync(path.join(repoB, "docs"), { recursive: true });
    mkdirSync(path.join(repoB, "src"), { recursive: true });
    writeFileSync(path.join(repoA, ".agents", "hooks.json"), "{}\n");
    writeFileSync(path.join(repoB, ".agents", "hooks.json"), "{}\n");
    writeFileSync(path.join(repoB, "docs", "PROTECTED.txt"), "src/locked.mjs\n");
    writeFileSync(path.join(repoB, "src", "locked.mjs"), "export const v = 1;\n");

    const writePayload = {
      workspacePaths: [parent, repoA, repoB],
      cwd: parent,
      toolCall: { name: "write_to_file", args: { TargetFile: path.join(repoB, "src", "locked.mjs") } },
    };
    assert.equal(resolveWorkspaceRoot(writePayload, parent), repoB);
    assert.equal(workspaceOf(writePayload), repoB);

    const cmdPayload = {
      workspacePaths: [parent, repoA, repoB],
      cwd: parent,
      toolCall: { name: "run_command", args: { Cwd: path.join(repoB, "src"), CommandLine: "git status" } },
    };
    assert.equal(resolveWorkspaceRoot(cmdPayload, parent), repoB);
    assert.equal(workspaceOf(cmdPayload), repoB);

    // End-to-end: agy-adapter guard-docs enforces repoB's PROTECTED.txt even when invoked from parent.
    const decision = handleAgyAdapter("guard-docs", JSON.stringify(writePayload));
    assert.equal(decision.decision, "deny");
    assert.match(decision.reason, /protected/i);
  }));
});

describe("Pillar 4: Verifier instrument self-test (--self-test)", () => {
  it("proves in an isolated temp dir that node --test catches a planted failure and Floor Guard catches a suppression", async () => {
    const res = await runPlantedFailureSelfTest(ROOT, { runner: "node" });
    assert.equal(res.ok, true, res.reason);
    assert.equal(res.plantedFailure.redCaught, true);
    assert.equal(res.plantedFailure.greenPassed, true);
    assert.equal(res.negativeControl.floorGuardCaught, true);
    assert.ok(PLANTED_FAILURE_MARKER.length > 0);
  });

  it("CLI `node scripts/verify.mjs --self-test --json` exits 0 with proven telemetry", () => {
    const r = spawnSync(process.execPath, [path.join(ROOT, "scripts/verify.mjs"), "--self-test", "--json"], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.equal(out.ok, true);
    assert.equal(out.plantedFailure.redCaught, true);
  });
});

describe("Pillar 5: Claimed-path evidence grounding (verifyClaimedPaths)", () => {
  it("detects MISSING_FILE, LINE_OUT_OF_RANGE, and UNREAD_FILE and escalates critic-gate on hard failures", () => withTempDir("ground-", (dir) => {
    mkdirSync(path.join(dir, "src"), { recursive: true });
    writeFileSync(path.join(dir, "src", "real.mjs"), "line1\nline2\nline3\n", "utf8");
    writeFileSync(path.join(dir, "src", "unseen.mjs"), "export const x = 1;\n", "utf8");

    const check = verifyClaimedPaths({
      root: dir,
      summaryText: "Checked `src/real.mjs:2`, `src/real.mjs:99`, `src/ghost.mjs`, and `src/unseen.mjs:1`.",
      changedFiles: [],
      auditEvents: [{ tool: "Read", decision: "allow", targetRel: "src/real.mjs" }],
    });
    assert.equal(check.ok, false);
    assert.equal(check.checked, 4);
    const codes = check.findings.map((f) => `${f.code}:${f.path}`);
    assert.ok(codes.includes("LINE_OUT_OF_RANGE:src/real.mjs"));
    assert.ok(codes.includes("MISSING_FILE:src/ghost.mjs"));
    assert.ok(codes.includes("UNREAD_FILE:src/unseen.mjs"));

    const gate = evaluateCriticGate({
      root: dir,
      diffText: "+++ b/README.md\n+Clarified.\n",
      changedFiles: ["README.md"],
      auditEvents: [{ tool: "Read", decision: "allow", targetRel: "src/real.mjs" }],
      summaryText: "Verified `src/ghost.mjs:10`.",
    });
    assert.equal(gate.sensors.evidenceGrounding.ok, false);
    assert.notEqual(gate.decision, JEV_DECISIONS.AUTO_ACCEPT);
    assert.equal(gate.threeAxis.outcome, "FAIL");
  }));
});

describe("Pillar 6: Machine-verified docs/CLAIMS.md integrity", () => {
  it("passes on the real H-RN3S repository and flags broken file paths, missing scripts, or runtime deps", () => {
    assert.deepEqual(claimsIntegrityProblems(ROOT), []);
    withTempDir("claims-", (dir) => {
      mkdirSync(path.join(dir, "docs"), { recursive: true });
      writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "universal-oo-harness", dependencies: { leftpad: "1.0.0" }, scripts: { test: "node --test" } }));
      writeFileSync(path.join(dir, "docs", "CLAIMS.md"), "Verified by `scripts/missing.mjs` and `npm run nope`.\n", "utf8");
      const probs = claimsIntegrityProblems(dir);
      assert.equal(probs.length, 3);
      assert.ok(probs.some((p) => p.includes("zero runtime dependencies")));
      assert.ok(probs.some((p) => p.includes("scripts/missing.mjs")));
      assert.ok(probs.some((p) => p.includes("nope")));
    });
  });
});
