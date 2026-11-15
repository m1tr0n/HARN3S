// Mechanical checks for the agent harness.
// Verifies SESSION.md structure, DECISIONS.md append-only log, and PROTECTED.txt policy.
//
//   npx tsx scripts/rules-check.ts
import { execFileSync } from "node:child_process";
import { readFileSync, existsSync } from "node:fs";
import path from "node:path";

type Check = { name: string; run: () => string | null };

const ROOT = process.cwd();
const read = (p: string) => readFileSync(path.join(ROOT, p), "utf8");
const exists = (p: string) => existsSync(path.join(ROOT, p));

function git(args: string[]): string {
  try {
    return execFileSync("git", args, { cwd: ROOT, encoding: "utf8" });
  } catch {
    return "";
  }
}

function changedFiles(): string[] {
  const base = process.env.RULES_BASE_REF;
  if (base) {
    return git(["diff", "--name-only", `${base}...HEAD`])
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
  }
  return git(["status", "--porcelain", "--untracked-files=all"])
    .split("\n")
    .map((l) => l.slice(3).trim())
    .filter(Boolean)
    .map((p) => p.replace(/^"|"$/g, ""));
}

function protectedList(): string[] {
  if (!exists("docs/PROTECTED.txt")) return [];
  return read("docs/PROTECTED.txt")
    .split(/\r?\n/)
    .map((l) => l.replace(/#.*/, "").trim())
    .filter(Boolean);
}

const SESSION_HEADINGS = [
  "## ✅ Done",
  "## 🔄 In progress",
  "## ⏸ Blocker",
  "## ❌ Problem",
  "## Assumptions",
  "## Next command for the owner",
];

const checks: Check[] = [
  {
    name: "SESSION.md has every required section and fits <= 4000 chars",
    run: () => {
      if (!exists("docs/SESSION.md")) return "missing docs/SESSION.md";
      const s = read("docs/SESSION.md");
      const missing = SESSION_HEADINGS.filter((h) => !s.includes(h));
      if (missing.length) return `missing sections: ${missing.join(", ")}`;
      if (s.length > 4000) return `SESSION.md is ${s.length} chars (limit 4000; run npm run session:compact)`;
      return null;
    },
  },
  {
    name: "AGENTS.md stays lean (<= 80 lines, <= 24 KB Antigravity cap)",
    run: () => {
      if (!exists("AGENTS.md")) return "missing AGENTS.md";
      const text = read("AGENTS.md");
      const lines = text.split(/\r?\n/).length;
      const bytes = Buffer.byteLength(text, "utf8");
      if (lines > 80) return `AGENTS.md has ${lines} lines (limit 80 to prevent HarnessTax context bloat)`;
      if (bytes > 24_000) return `AGENTS.md is ${bytes} bytes (limit 24,000 bytes)`;
      return null;
    },
  },
  {
    name: "docs/CHANGELOG.md, docs/CODING-STANDARDS.md, docs/GLOSSARY.md, and agents/goldfish-critic.md exist",
    run: () => {
      const req = ["docs/CHANGELOG.md", "docs/CODING-STANDARDS.md", "docs/GLOSSARY.md", "agents/goldfish-critic.md"];
      const missing = req.filter((f) => !exists(f));
      return missing.length ? `missing files: ${missing.join(", ")}` : null;
    },
  },
  {
    name: "docs/PROTECTED.txt lists core self-guarding files",
    run: () => {
      const list = protectedList();
      const needed = [
        "docs/PROTECTED.txt",
        "scripts/rules-check.ts",
        "scripts/floor-guard.mjs",
        "harness/global/core.mjs",
        "docs/DECISIONS.md",
        "AGENTS.md",
        ".agents/hooks.json",
        ".claude/settings.json",
        ".claude/hooks/agy-adapter.mjs",
        ".claude/hooks/guard-bash.mjs",
        ".claude/hooks/guard-docs.mjs",
        ".claude/hooks/stop-checks.mjs",
        ".githooks/pre-commit",
      ];
      const missing = needed.filter((f) => !list.includes(f));
      return missing.length ? `PROTECTED.txt missing: ${missing.join(", ")}` : null;
    },
  },
  {
    name: "every file in docs/PROTECTED.txt exists in the repository",
    run: () => {
      const list = protectedList();
      const missing = list.filter((p) => !exists(p));
      return missing.length ? `protected files not found on disk: ${missing.join(", ")}` : null;
    },
  },
  {
    name: "a change touching a protected file also touches docs/DECISIONS.md",
    run: () => {
      const changed = changedFiles();
      if (!changed.length) return null;
      const protectedFiles = protectedList();
      const touchedProtected = changed.filter((f) => protectedFiles.includes(f));
      if (!touchedProtected.length) return null;

      const decisionsTouched = changed.includes("docs/DECISIONS.md");
      if (!decisionsTouched) {
        return `protected file modified (${touchedProtected.join(", ")}) without an entry in docs/DECISIONS.md`;
      }
      return null;
    },
  },
];

let failed = 0;
for (const check of checks) {
  const err = check.run();
  if (err) {
    console.error(`❌ ${check.name}: ${err}`);
    failed++;
  } else {
    console.log(`✓ ${check.name}`);
  }
}

if (failed > 0) {
  console.error(`\n${failed} rule check(s) failed.`);
  process.exit(1);
} else {
  console.log("\nAll rule checks passed.");
  process.exit(0);
}
