#!/usr/bin/env node
// Floor Guard (inspired by addyosmani/agent-skills & OpenAI Golden Principles).
// Prevents reward-hacking where an agent makes tests/linters green by adding
// @ts-ignore, unannotated @ts-expect-error, eslint-disable, biome-ignore,
// or test.skip / test.only in git diffs.
//
// Usage:
//   node scripts/floor-guard.mjs            # checks working tree + staged diff against HEAD
//   node scripts/floor-guard.mjs --staged   # checks staged diff only (for pre-commit)
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const stagedOnly = process.argv.includes("--staged");

const IGNORED_FILES = new Set([
  "scripts/floor-guard.mjs",
  "docs/CODING-STANDARDS.md",
  "docs/MODEL-RULES.md",
  "docs/DECISIONS.md",
  "AGENTS.md",
]);

const CODE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs|py|go|rs)$/;

const PATTERNS = [
  {
    id: "TS_IGNORE",
    regex: /(?:\/\/|\/\*)\s*@(?:ts-ignore|ts-nocheck)\b/,
    message: "Added `@ts-ignore` / `@ts-nocheck` (fix the underlying type error instead of silencing the compiler)",
  },
  {
    id: "TS_EXPECT_ERROR_BARE",
    regex: /(?:\/\/|\/\*)\s*@ts-expect-error\s*(?:\*\/\s*)?$/,
    message: "Added bare `@ts-expect-error` without an explanation comment (`@ts-expect-error: <reason>`)",
  },
  {
    id: "ESLINT_DISABLE",
    regex: /(?:\/\/\s*eslint-disable(?:-next-line|-line)?\b|\/\*\s*eslint-disable\b)/,
    message: "Added `eslint-disable` suppression",
  },
  {
    id: "BIOME_IGNORE",
    regex: /(?:\/\/|\/\*)\s*biome-ignore\b/,
    message: "Added `biome-ignore` suppression",
  },
  {
    id: "TEST_SKIP_OR_ONLY",
    regex: /\b(?:it|test|describe)\.(?:skip|only|todo)\s*\(|\b(?:it|test|describe)\s*\([^)]*,\s*\{\s*(?:skip|only|todo)\s*:/,
    message: "Added `.skip(` / `.only(` / `.todo(` or `{ skip/only/todo }` to tests (all tests must run cleanly)",
  },
];

const LANG_SKIP_RULES = [
  {
    ext: ".py",
    id: "PY_TEST_SKIP",
    regex: /^\s*@(?:pytest\.mark|unittest)\.skip(?:[Ii]f|Unless)?\b|\bpytest\.skip\s*\(/,
    message: "Added Python test skip marker (`pytest.mark.skip` / `unittest.skip`)",
  },
  {
    ext: ".go",
    id: "GO_TEST_SKIP",
    regex: /\bt\.Skip(?:Now|f)?\s*\(/,
    message: "Added Go `t.Skip()` call",
  },
  {
    ext: ".rs",
    id: "RUST_TEST_IGNORE",
    regex: /#\[ignore\b/,
    message: "Added Rust `#[ignore]` test attribute",
  },
];

function foldQuotedLiterals(expr) {
  const parts = String(expr ?? "").split("+").map((p) => p.trim());
  let out = "";
  for (const part of parts) {
    const m = /^(['"`])([a-zA-Z0-9_-]*)\1$/.exec(part);
    if (!m) return null;
    out += m[2];
  }
  return out.toLowerCase();
}

function hasObfuscatedTestSuppression(line, isTestFile) {
  const SKIP_NAMES = new Set(["skip", "only", "todo"]);
  for (const m of line.matchAll(/\b(?:it|test|describe)\s*\[\s*([^\]]+)\s*\]/g)) {
    const folded = foldQuotedLiterals(m[1]);
    if (folded && SKIP_NAMES.has(folded)) return true;
  }
  if (isTestFile || /\b(?:it|test|describe)\s*\(/.test(line)) {
    for (const m of line.matchAll(/\{\s*\[\s*([^\]]+)\s*\]\s*:\s*[^}\r\n]+/g)) {
      const folded = foldQuotedLiterals(m[1]);
      if (folded && SKIP_NAMES.has(folded)) return true;
    }
  }
  return false;
}

const isCheckedCodeFile = (rel) => {
  if (!rel || !CODE_EXT.test(rel) || IGNORED_FILES.has(rel)) return false;
  return !rel.startsWith(".agents/") && !rel.startsWith("docs/");
};

function scanAddedLines(file, lines, violations) {
  const ext = path.posix.extname(file).toLowerCase();
  const isTestFile = /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(file) || /(?:^|\/)tests?\//.test(file);
  for (const line of lines) {
    let matchedSkip = false;
    for (const rule of PATTERNS) {
      if (rule.regex.test(line)) {
        if (rule.id === "TEST_SKIP_OR_ONLY") matchedSkip = true;
        violations.push({
          file,
          rule: rule.id,
          message: rule.message,
          snippet: line.trim().slice(0, 100),
        });
      }
    }
    if (!matchedSkip && hasObfuscatedTestSuppression(line, isTestFile)) {
      violations.push({
        file,
        rule: "TEST_SKIP_OR_ONLY",
        message: "Added bracket/concatenated `.skip` / `.only` / `.todo` test suppression",
        snippet: line.trim().slice(0, 100),
      });
    }
    for (const lrule of LANG_SKIP_RULES) {
      if (ext === lrule.ext && lrule.regex.test(line)) {
        violations.push({
          file,
          rule: lrule.id,
          message: lrule.message,
          snippet: line.trim().slice(0, 100),
        });
      }
    }
  }
}

function getDiff() {
  const args = stagedOnly
    ? ["diff", "--cached", "--unified=0", "--no-color"]
    : ["diff", "HEAD", "--unified=0", "--no-color"];
  try {
    return execFileSync("git", args, { cwd: ROOT, encoding: "utf8" });
  } catch {
    return "";
  }
}

export function scanUntrackedFiles(root = ROOT) {
  let out = "";
  try {
    out = execFileSync("git", ["ls-files", "--others", "--exclude-standard"], { cwd: root, encoding: "utf8" });
  } catch {
    return [];
  }
  const violations = [];
  for (const rel of out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)) {
    if (!isCheckedCodeFile(rel)) continue;
    const abs = path.join(root, rel);
    if (!existsSync(abs)) continue;
    try {
      scanAddedLines(rel, readFileSync(abs, "utf8").split(/\r?\n/), violations);
    } catch {}
  }
  return violations;
}

export function scanDiff(diffText) {
  const violations = [];
  let currentFile = "";

  for (const rawLine of diffText.split(/\r?\n/)) {
    if (rawLine.startsWith("+++ b/")) {
      currentFile = rawLine.slice(6).trim();
      continue;
    }
    if (!isCheckedCodeFile(currentFile)) continue;

    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      scanAddedLines(currentFile, [rawLine.slice(1)], violations);
    }
  }
  return violations;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const diff = getDiff();
  const violations = [...scanDiff(diff), ...(stagedOnly ? [] : scanUntrackedFiles(ROOT))];

  if (violations.length > 0) {
    console.error("❌ Floor Guard failed — reward-hacking / check suppression detected in diff:");
    for (const v of violations) {
      console.error(`  • ${v.file} [${v.rule}]: ${v.message}\n    + ${v.snippet}`);
    }
    process.exit(1);
  } else {
    console.log("✓ Floor Guard passed (zero linter/type/test suppressions in diff).");
    process.exit(0);
  }
}
