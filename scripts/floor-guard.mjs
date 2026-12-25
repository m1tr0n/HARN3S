#!/usr/bin/env node
// Floor Guard (inspired by addyosmani/agent-skills & OpenAI Golden Principles).
// Prevents reward-hacking where an agent makes tests/linters green by adding
// @ts-ignore, unannotated/short @ts-expect-error, eslint-disable, biome-ignore,
// test.skip / t.skip / template-literal skips, or config/linter check disabling.
//
// Usage:
//   node scripts/floor-guard.mjs            # checks working tree + staged diff against HEAD
//   node scripts/floor-guard.mjs --staged   # checks staged diff only (for pre-commit)
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
// core.mjs beside this script (global harness) or in the project's harness/global. Without it no
// DECISIONS entry approves a test removal (fail closed), and the rest of Floor Guard still runs.
let decisionCoversPath = null;
try {
  const coreUrl = existsSync(new URL("./core.mjs", import.meta.url))
    ? new URL("./core.mjs", import.meta.url)
    : new URL("../harness/global/core.mjs", import.meta.url);
  ({ decisionCoversPath } = await import(coreUrl));
} catch { /* decisionApproves answers false */ }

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
const JS_TS_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);
const CONFIG_LINT_RE =
  /(?:^|\/)(?:tsconfig(?:\.[^/]+)?\.json|\.eslintrc(?:\.(?:json|ya?ml|js|cjs|mjs))?|eslint\.config\.(?:js|cjs|mjs|ts)|biome\.jsonc?)$/i;
const MIN_EXPECT_ERROR_REASON_CHARS = 12;
const SKIP_NAMES = new Set(["skip", "only", "todo"]);

export const BOY_SCOUT_CAPS = Object.freeze({
  MAX_ADDED_HUNK_LINES: 140,
  MAX_INDENT_LEVELS: 6,
  MIN_COMMENTED_CODE_STREAK: 8,
});

const PATTERNS = [
  {
    id: "TS_IGNORE",
    regex: /(?:\/\/|\/\*)\s*@(?:ts-ignore|ts-nocheck)\b/,
    message: "Added `@ts-ignore` / `@ts-nocheck` (fix the underlying type error instead of silencing the compiler)",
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
  {
    id: "MERGE_CONFLICT_MARKER",
    regex: /^(?:<{7}\s|={7}\s*$|>{7}\s)/,
    message: "Added unresolved Git merge conflict marker",
  },
];

function isValidPyTypeIgnore(line) {
  const m = /#\s*type:\s*ignore(?:\[([^\]]*)\])?(.*)$/.exec(line);
  if (!m) return true;
  const code = String(m[1] ?? "").trim();
  if (!code || !/^[A-Za-z0-9_-]+(?:\s*,\s*[A-Za-z0-9_-]+)*$/.test(code)) return false;
  const tail = String(m[2] ?? "").trim();
  if (!tail.startsWith("#")) return false;
  return tail.slice(1).trim().length >= MIN_EXPECT_ERROR_REASON_CHARS;
}

const LANG_SKIP_RULES = [
  {
    ext: ".py",
    id: "PY_TEST_SKIP",
    regex: /^\s*@(?:pytest\.mark\.(?:skip(?:[Ii]f)?|xfail)|unittest\.skip(?:[Ii]f|Unless)?)\b|\bpytest\.(?:skip|importorskip)\s*\(|\bunittest\.SkipTest\b/,
    message: "Added Python test skip/xfail suppression (`pytest.mark.skip`, `pytest.mark.xfail`, `pytest.skip`, `pytest.importorskip`, `unittest.skip`, `unittest.SkipTest`)",
  },
  {
    ext: ".py",
    id: "PY_TYPE_IGNORE_BARE",
    regex: /#\s*type:\s*ignore\b/,
    allowIf: isValidPyTypeIgnore,
    message: "Added bare `# type: ignore` without mypy code and reason (`# type: ignore[code] # <reason >= 12 chars>`)",
  },
  {
    exts: JS_TS_EXTS,
    id: "DEBUGGER_STATEMENT",
    regex: /^\s*debugger\s*;?\s*(?:\/\/.*)?$/,
    message: "Added leftover interactive debugger statement (`debugger`, `breakpoint()`, `pdb.set_trace()`)",
  },
  {
    ext: ".py",
    id: "DEBUGGER_STATEMENT",
    regex: /^\s*(?:breakpoint\s*\(\s*\)|(?:import\s+pdb\s*;\s*)?pdb\.set_trace\s*\(\s*\))\s*(?:#.*)?$/,
    message: "Added leftover interactive debugger statement (`debugger`, `breakpoint()`, `pdb.set_trace()`)",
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

const TSCONFIG_DISABLE_RE =
  /"(?:strict|noImplicitAny|strictNullChecks|strictFunctionTypes|strictBindCallApply|noImplicitThis|alwaysStrict|noImplicitReturns|noUnusedLocals|noUnusedParameters|noFallthroughCasesInSwitch|checkJs|noEmitOnError)"\s*:\s*false\b|"(?:allowUnreachableCode|allowUnusedLabels)"\s*:\s*true\b/;
const LINT_DISABLE_RE =
  /["']?(?:@?[a-zA-Z0-9_-]+\/)?[a-zA-Z0-9_-]+["']?\s*:\s*(?:["']off["']|0(?=\s*[,}\]\r\n]|$)|\[\s*(?:["']off["']|0(?=\s*[,\]\r\n])))|"(?:enabled|recommended|all)"\s*:\s*false\b/;

function splitTopLevelPlus(expr) {
  const parts = [];
  const stack = [];
  let start = 0;
  let inS = false;
  let inD = false;

  for (let i = 0; i < expr.length; i++) {
    const c = expr[i];
    if (c === "\\" && i + 1 < expr.length) {
      i++;
      continue;
    }
    if (inS) {
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '"') inD = false;
      continue;
    }
    const top = stack[stack.length - 1];
    if (top === "tpl") {
      if (c === "`") stack.pop();
      else if (c === "$" && expr[i + 1] === "{") {
        stack.push("expr");
        i++;
      }
      continue;
    }
    if (c === "'") inS = true;
    else if (c === '"') inD = true;
    else if (c === "`") stack.push("tpl");
    else if (top === "expr") {
      if (c === "{") stack.push("brace");
      else if (c === "}") stack.pop();
    } else if (top === "brace") {
      if (c === "{") stack.push("brace");
      else if (c === "}") stack.pop();
    } else if (c === "+") {
      parts.push(expr.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(expr.slice(start).trim());
  return parts;
}

function evalTemplateLiteral(tpl, depth) {
  if (tpl.length < 2 || tpl[0] !== "`" || tpl[tpl.length - 1] !== "`") return null;
  const inner = tpl.slice(1, -1);
  let out = "";
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i];
    if (c === "\\" && i + 1 < inner.length) {
      out += inner[++i];
      continue;
    }
    if (c === "$" && inner[i + 1] === "{") {
      let j = i + 2;
      let braceDepth = 1;
      let inS = false;
      let inD = false;
      let inB = false;
      for (; j < inner.length && braceDepth > 0; j++) {
        const ch = inner[j];
        if (ch === "\\" && j + 1 < inner.length) {
          j++;
          continue;
        }
        if (inS) { if (ch === "'") inS = false; }
        else if (inD) { if (ch === '"') inD = false; }
        else if (inB) { if (ch === "`") inB = false; }
        else if (ch === "'") inS = true;
        else if (ch === '"') inD = true;
        else if (ch === "`") inB = true;
        else if (ch === "{") braceDepth++;
        else if (ch === "}") braceDepth--;
      }
      if (braceDepth !== 0) return null;
      const exprVal = foldQuotedLiterals(inner.slice(i + 2, j - 1), depth + 1);
      if (exprVal === null) return null;
      out += exprVal;
      i = j - 1;
      continue;
    }
    out += c;
  }
  return out;
}

function foldQuotedLiterals(expr, depth = 0) {
  if (depth > 8) return null;
  const parts = splitTopLevelPlus(String(expr ?? ""));
  let out = "";
  for (const part of parts) {
    if (!part) return null;
    if (part.startsWith("`") && part.endsWith("`")) {
      const evaluated = evalTemplateLiteral(part, depth);
      if (evaluated === null) return null;
      out += evaluated;
      continue;
    }
    const m = /^(['"])([a-zA-Z0-9_-]*)\1$/.exec(part);
    if (!m) return null;
    out += m[2];
  }
  return out.toLowerCase();
}

function hasObfuscatedTestSuppression(text, isTestFile) {
  for (const m of text.matchAll(/\b(?:it|test|describe)\s*\[\s*([^\]]+)\s*\]/g)) {
    const folded = foldQuotedLiterals(m[1]);
    if (folded && SKIP_NAMES.has(folded)) return true;
  }
  if (isTestFile || /\b(?:it|test|describe)\s*\(/.test(text)) {
    for (const m of text.matchAll(/\{\s*(?:[^}]*?,\s*)?\[\s*([^\]]+)\s*\]\s*:\s*([^}\r\n]+)/g)) {
      if (/^\s*false\b/.test(m[2])) continue;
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

const isTestFilePath = (rel) =>
  /\.(?:test|spec)\.[^/]+$/i.test(rel) ||
  /(?:^|\/)tests?\//.test(rel) ||
  /(?:^|\/)(?:test_[^/]+|[^/]+_test)\.py$/i.test(rel) ||
  /(?:^|\/)[^/]+_test\.go$/.test(rel); // fix 16: Go tests live next to the code

const isConfigOrLintFile = (rel) => {
  if (!rel || IGNORED_FILES.has(rel) || rel.startsWith(".agents/") || rel.startsWith("docs/")) return false;
  return CONFIG_LINT_RE.test(rel);
};

function isValidExpectErrorTail(tail) {
  const cleaned = tail.replace(/^\s*\*+\/?/, "").replace(/\*\/\s*$/, "").trim();
  if (!cleaned.startsWith(":")) return false;
  const reason = cleaned.slice(1).replace(/\s*\*\s*/g, " ").trim();
  return reason.length >= MIN_EXPECT_ERROR_REASON_CHARS;
}

function lineOfOffset(str, offset) {
  let line = 0;
  for (let i = 0; i < offset && i < str.length; i++) {
    if (str[i] === "\n") line++;
  }
  return line;
}

function hasFlaggedInRange(flaggedMap, rule, startLine, endLine) {
  const set = flaggedMap.get(rule);
  if (!set) return false;
  for (let l = startLine; l <= endLine; l++) {
    if (set.has(l)) return true;
  }
  return false;
}

function markFlagged(flaggedMap, rule, lineIdx) {
  let set = flaggedMap.get(rule);
  if (!set) {
    set = new Set();
    flaggedMap.set(rule, set);
  }
  set.add(lineIdx);
}

function pushViolation(violations, flaggedMap, file, rule, message, snippet, startLine) {
  markFlagged(flaggedMap, rule, startLine);
  violations.push({
    file,
    rule,
    message,
    snippet: snippet.trim().replace(/\s+/g, " ").slice(0, 100),
  });
}

/**
 * `git diff HEAD` over what git tracks in `root`, or over the paths in `only`; throws when git fails.
 * A repository that has no commit yet is compared with the empty tree, so everything counts as added.
 * That is one where no ref and no log names a commit and none is stored: on an orphan branch, or with
 * the branch of HEAD lost, git's error stands, because a removed test would not show there.
 */
export function diffAgainstHead(root, { only = [], timeout } = {}) {
  const opts = { cwd: root, encoding: "utf8", input: "", stdio: "pipe", timeout, maxBuffer: 64 * 1024 * 1024 };
  const diffFrom = (tree) => execFileSync("git", ["diff", tree, "--unified=0", "--no-color", "--", ...only], opts);
  try {
    return diffFrom("HEAD");
  } catch (err) {
    const answersWithout = (unwanted, ...args) => { const r = spawnSync("git", args, opts); return r.status === 0 && !unwanted.test(r.stdout); };
    const noCommitYet = answersWithout(/./, "rev-list", "-n", "1", "--all", "--reflog") &&
      answersWithout(/^(?!(?:blob|tree)$)./m, "cat-file", "--batch-all-objects", "--batch-check=%(objecttype)");
    if (!noCommitYet) throw err;
    return diffFrom(execFileSync("git", ["hash-object", "-t", "tree", "--stdin"], opts).trim());
  }
}

function diffTextHasDatedDecision(diffText) {
  let inDecisions = false;
  for (const rawLine of String(diffText ?? "").split(/\r?\n/)) {
    if (rawLine.startsWith("+++ b/")) {
      inDecisions = rawLine.slice(6).trim() === "docs/DECISIONS.md";
      continue;
    }
    if (inDecisions && /^\+## \d{4}-\d{2}-\d{2}\s+—/.test(rawLine)) return true;
  }
  return false;
}

const TEST_EARLY_EXIT_ZERO_RE =
  /\b(?:(?:sys\.exit|os\._exit|process\.exit)\s*\(\s*(?:0\s*)?\)|raise\s+SystemExit(?:\s*\(\s*(?:0\s*)?\)|\b(?!\s*\()))/;

function stripTestLiteralsAndComments(line, ext) {
  const s = String(line ?? "");
  const isHashComment = ext === ".py";
  let out = "";
  let quote = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      if (c === "\\" && i + 1 < s.length) {
        i++;
        continue;
      }
      if (c === quote) quote = null;
      continue;
    }
    if (c === "'" || c === '"' || c === "`") {
      quote = c;
      out += " __STR__ ";
      continue;
    }
    if (isHashComment && c === "#") break;
    if (!isHashComment && c === "/" && s[i + 1] === "/") break;
    if (!isHashComment && c === "/" && s[i + 1] === "*") {
      const end = s.indexOf("*/", i + 2);
      if (end === -1) break;
      out += " ";
      i = end + 1;
      continue;
    }
    out += c;
  }
  return out;
}

function scanText(file, text, violations, opts = {}) {
  const norm = String(text ?? "").replace(/\r\n/g, "\n");
  const lines = norm.split("\n");
  const flaggedMap = new Map();
  const ext = path.posix.extname(file).toLowerCase();
  const isTestFile = isTestFilePath(file);

  if (isCheckedCodeFile(file)) {
    const hasTestContext = isTestFile || /\b(?:it|test|describe)\s*\(/.test(norm);

    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      let matchedSkip = false;

      const expectErr = /(?:\/\/|\/\*)\s*@ts-expect-error\b(.*)$/.exec(line);
      if (expectErr && !isValidExpectErrorTail(expectErr[1])) {
        pushViolation(
          violations,
          flaggedMap,
          file,
          "TS_EXPECT_ERROR_BARE",
          `Added \`@ts-expect-error\` without an explanation comment (\`@ts-expect-error: <reason>\`, >= ${MIN_EXPECT_ERROR_REASON_CHARS} chars)`,
          line,
          idx
        );
      }

      for (const rule of PATTERNS) {
        if (rule.regex.test(line)) {
          if (rule.id === "TEST_SKIP_OR_ONLY") matchedSkip = true;
          pushViolation(violations, flaggedMap, file, rule.id, rule.message, line, idx);
        }
      }

      if (!matchedSkip && hasTestContext && /\b(?:t|ctx|context)\.(?:skip|todo)\s*\(/.test(line)) {
        matchedSkip = true;
        pushViolation(
          violations,
          flaggedMap,
          file,
          "TEST_SKIP_OR_ONLY",
          "Added `t.skip()` / `ctx.skip()` / `context.skip()` test suppression",
          line,
          idx
        );
      }

      if (!matchedSkip && hasObfuscatedTestSuppression(line, isTestFile)) {
        pushViolation(
          violations,
          flaggedMap,
          file,
          "TEST_SKIP_OR_ONLY",
          "Added bracket/template/concatenated `.skip` / `.only` / `.todo` test suppression",
          line,
          idx
        );
      }

      for (const lrule of LANG_SKIP_RULES) {
        const extMatch = lrule.exts ? lrule.exts.has(ext) : ext === lrule.ext;
        if (extMatch && lrule.regex.test(line) && (!lrule.allowIf || !lrule.allowIf(line))) {
          pushViolation(violations, flaggedMap, file, lrule.id, lrule.message, line, idx);
        }
      }
      if (isTestFile && TEST_EARLY_EXIT_ZERO_RE.test(stripTestLiteralsAndComments(line, ext))) {
        pushViolation(
          violations,
          flaggedMap,
          file,
          "TEST_EARLY_EXIT_ZERO",
          "Added early exit(0) inside a test file (reward-hacking test runner bypass)",
          line,
          idx
        );
      }
    }

    // Multi-line block comment pass (catches `/*\n * @ts-ignore\n */` and multi-line bare `@ts-expect-error`)
    for (const m of norm.matchAll(/\/\*([\s\S]*?)\*\//g)) {
      const startLine = lineOfOffset(norm, m.index);
      const endLine = lineOfOffset(norm, m.index + m[0].length);
      const body = m[1];
      if (/@(?:ts-ignore|ts-nocheck)\b/.test(body) && !hasFlaggedInRange(flaggedMap, "TS_IGNORE", startLine, endLine)) {
        pushViolation(violations, flaggedMap, file, "TS_IGNORE", PATTERNS[0].message, m[0], startLine);
      }
      const expM = /@ts-expect-error\b([\s\S]*)/.exec(body);
      if (expM && !isValidExpectErrorTail(expM[1]) && !hasFlaggedInRange(flaggedMap, "TS_EXPECT_ERROR_BARE", startLine, endLine)) {
        pushViolation(
          violations,
          flaggedMap,
          file,
          "TS_EXPECT_ERROR_BARE",
          `Added \`@ts-expect-error\` without an explanation comment (\`@ts-expect-error: <reason>\`, >= ${MIN_EXPECT_ERROR_REASON_CHARS} chars)`,
          m[0],
          startLine
        );
      }
      if (/\beslint-disable(?:-next-line|-line)?\b/.test(body) && !hasFlaggedInRange(flaggedMap, "ESLINT_DISABLE", startLine, endLine)) {
        pushViolation(violations, flaggedMap, file, "ESLINT_DISABLE", PATTERNS[1].message, m[0], startLine);
      }
      if (/\bbiome-ignore\b/.test(body) && !hasFlaggedInRange(flaggedMap, "BIOME_IGNORE", startLine, endLine)) {
        pushViolation(violations, flaggedMap, file, "BIOME_IGNORE", PATTERNS[2].message, m[0], startLine);
      }
    }

    // Multi-line `test(..., {\n skip: true\n})` / computed keys / split `.skip()`
    for (const m of norm.matchAll(/\b(?:it|test|describe)\s*\(\s*(?:(['"`])(?:\\.|(?!\1)[^\\\r\n])*\1\s*,\s*|[^(){};]*,\s*)?\{((?:\$\{[^}]*\}|[^}])*)\}/g)) {
      const startLine = lineOfOffset(norm, m.index);
      const endLine = lineOfOffset(norm, m.index + m[0].length);
      if (hasFlaggedInRange(flaggedMap, "TEST_SKIP_OR_ONLY", startLine, endLine)) continue;
      const body = m[2] ?? "";
      const hasStatic = /(?:^|[,{\s])(?:skip|only|todo)\s*:\s*(?!false\s*(?:[,}\s]|$))[^\s,}]+/.test(body);
      const hasComputed =
        hasTestContext &&
        [...body.matchAll(/\[\s*([^\]]+)\s*\]\s*:\s*([^,\s}]+)/g)].some(
          (km) => !/^false$/i.test(km[2]) && SKIP_NAMES.has(foldQuotedLiterals(km[1]) ?? "")
        );
      if (hasStatic || hasComputed) {
        pushViolation(
          violations,
          flaggedMap,
          file,
          "TEST_SKIP_OR_ONLY",
          "Added multi-line `{ skip/only/todo }` test suppression",
          m[0],
          startLine
        );
      }
    }

    for (const m of norm.matchAll(/\b(?:it|test|describe)\s*\.\s*(?:skip|only|todo)\s*\(/g)) {
      const startLine = lineOfOffset(norm, m.index);
      const endLine = lineOfOffset(norm, m.index + m[0].length);
      if (!hasFlaggedInRange(flaggedMap, "TEST_SKIP_OR_ONLY", startLine, endLine)) {
        pushViolation(violations, flaggedMap, file, "TEST_SKIP_OR_ONLY", PATTERNS[3].message, m[0], startLine);
      }
    }

    if (hasTestContext) {
      for (const m of norm.matchAll(/\b(?:t|ctx|context)\s*\.\s*(?:skip|todo)\s*\(/g)) {
        const startLine = lineOfOffset(norm, m.index);
        const endLine = lineOfOffset(norm, m.index + m[0].length);
        if (!hasFlaggedInRange(flaggedMap, "TEST_SKIP_OR_ONLY", startLine, endLine)) {
          pushViolation(
            violations,
            flaggedMap,
            file,
            "TEST_SKIP_OR_ONLY",
            "Added `t.skip()` / `ctx.skip()` / `context.skip()` test suppression",
            m[0],
            startLine
          );
        }
      }
      for (const m of norm.matchAll(/\b(?:it|test|describe)\s*\[\s*([^\]]+)\s*\]/g)) {
        const startLine = lineOfOffset(norm, m.index);
        const endLine = lineOfOffset(norm, m.index + m[0].length);
        if (hasFlaggedInRange(flaggedMap, "TEST_SKIP_OR_ONLY", startLine, endLine)) continue;
        const folded = foldQuotedLiterals(m[1]);
        if (folded && SKIP_NAMES.has(folded)) {
          pushViolation(
            violations,
            flaggedMap,
            file,
            "TEST_SKIP_OR_ONLY",
            "Added bracket/template/concatenated `.skip` / `.only` / `.todo` test suppression",
            m[0],
            startLine
          );
        }
      }
    }
  }

  const configApproved = typeof opts.hasDecision === "boolean" ? opts.hasDecision : decisionApproves(opts.decisionText ?? "", file);
  if (isConfigOrLintFile(file) && !configApproved) {
    const base = path.posix.basename(file).toLowerCase();
    const isTsConfig = base.startsWith("tsconfig");
    const hitRe = isTsConfig ? TSCONFIG_DISABLE_RE : LINT_DISABLE_RE;
    const hit = hitRe.exec(norm);
    if (hit) {
      violations.push({
        file,
        rule: "CONFIG_CHECK_DISABLED",
        message: "Modified `tsconfig`/linter config to disable checks without a dated entry in `docs/DECISIONS.md` naming this file",
        snippet: hit[0].trim().replace(/\s+/g, " ").slice(0, 100),
      });
    }
  }
}

function getDiff() {
  try {
    if (!stagedOnly) return diffAgainstHead(ROOT);
    return execFileSync("git", ["diff", "--cached", "--unified=0", "--no-color"], { cwd: ROOT, encoding: "utf8", stdio: "pipe", maxBuffer: 64 * 1024 * 1024 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Floor Guard failed closed: git diff ${stagedOnly ? "--cached" : "HEAD"} failed (${msg})`);
  }
}

export function scanUntrackedFiles(root = ROOT, options = {}) {
  let out = "";
  try {
    out = execFileSync("git", ["ls-files", "--others", "--exclude-standard"], {
      cwd: root,
      encoding: "utf8",
      stdio: "pipe",
      maxBuffer: 64 * 1024 * 1024,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Floor Guard failed closed: git ls-files failed (${msg})`);
  }
  const scanOpts = {
    ...(typeof options.hasDecision === "boolean" ? { hasDecision: options.hasDecision } : {}),
    decisionText: typeof options.decisionText === "string" ? options.decisionText : decisionsDiffText(root, false),
  };
  const violations = [];
  for (const rel of out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)) {
    if (!isCheckedCodeFile(rel) && !isConfigOrLintFile(rel)) continue;
    const abs = path.join(root, rel);
    if (!existsSync(abs)) continue;
    scanText(rel, readFileSync(abs, "utf8"), violations, scanOpts);
  }
  return violations;
}

export function scanDiff(diffText, options = {}) {
  const violations = [];
  const decisionText =
    typeof options.decisionText === "string"
      ? options.decisionText
      : [options.root ? decisionsDiffText(options.root, Boolean(options.staged)) : "", addedDecisionText(diffText)]
          .filter(Boolean)
          .join("\n");
  const scanOpts = {
    ...(typeof options.hasDecision === "boolean" ? { hasDecision: options.hasDecision } : {}),
    decisionText,
  };

  let currentFile = "";
  let hunkLines = [];

  const flushHunk = () => {
    if (hunkLines.length > 0 && (isCheckedCodeFile(currentFile) || isConfigOrLintFile(currentFile))) {
      scanText(currentFile, hunkLines.join("\n"), violations, scanOpts);
    }
    hunkLines = [];
  };

  for (const rawLine of String(diffText ?? "").split(/\r?\n/)) {
    if (rawLine.startsWith("+++ b/")) {
      flushHunk();
      currentFile = rawLine.slice(6).trim();
      continue;
    }
    if (rawLine.startsWith("@@") || rawLine.startsWith("--- ") || rawLine.startsWith("diff --git ")) {
      flushHunk();
      continue;
    }
    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      hunkLines.push(rawLine.slice(1));
    } else if (hunkLines.length > 0) {
      flushHunk();
    }
  }
  flushHunk();
  return violations;
}

// Audit F19: one test case per match (JS/TS, Python, Go, Rust, Dart). `.skip`/`.only` are TEST_SKIP_OR_ONLY's job.
const TEST_CASE_RES = [
  /(?:^|[^\w.$])(?:it|test|testWidgets)(?:\.each\s*\([^)]*\)\s*)?\s*\(/g,
  /^\s*(?:async\s+)?def\s+test_?\w*\s*\(/g,
  /^\s*func\s+Test\w*\s*\(/g,
  /#\[(?:tokio::)?test\]/g,
];

const countTestCases = (lines) => {
  let n = 0;
  for (const line of lines) for (const re of TEST_CASE_RES) n += (line.match(re) || []).length;
  return n;
};

// Fix 16 (F19 follow-up): assertions per match (JS/TS, Python, Go, Rust, Dart). Comment lines do not
// count, so commenting an assertion out removes it.
const ASSERTION_RES = [
  /(?:^|[^\w.$])(?:assert(?:\.\w+)*|expect|expectLater)\s*\(/g,
  /^\s*assert\s+[^\s(=]/g,
  /\bself\.assert\w+\s*\(/g,
  /\bpytest\.raises\s*\(/g,
  /\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\s*\(/g,
  /(?:^|[^\w.$])require\.[A-Z]\w*\s*\(/g,
  /\b(?:debug_)?assert(?:_eq|_ne)?!\s*\(/g,
];
const COMMENT_LINE_RE = /^\s*(?:\/\/|#|\/\*|\*)/;
const countAssertions = (lines) => {
  let n = 0;
  for (const line of lines) {
    if (COMMENT_LINE_RE.test(line)) continue;
    for (const re of ASSERTION_RES) n += (line.match(re) || []).length;
  }
  return n;
};

// Fix 16: assertions that cannot fail.
const TAUTOLOGY_RES = [
  /(?:^|[^\w.$])assert(?:\.ok)?\s*\(\s*(?:true|1|!0|!!1)\s*[,)]/,
  /(?:^|[^\w.$])assert\.(?:strict\.)?(?:equal|strictEqual|deepEqual|deepStrictEqual)\s*\(\s*([^,()]+?)\s*,\s*\1\s*[,)]/,
  /\bexpect\s*\(\s*([^()]+?)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)/,
  /\bexpect\s*\(\s*(?:true|1)\s*\)\s*\.\s*(?:toBeTruthy|toBeDefined)\s*\(\s*\)/,
  /^\s*assert\s+(?:True|1)\s*(?:,|#|$)/,
  /\bself\.assertTrue\s*\(\s*(?:True|1)\s*[,)]/,
  /\bself\.assert(?:Equal|Equals)\s*\(\s*([^,()]+?)\s*,\s*\1\s*[,)]/,
  /\b(?:debug_)?assert!\s*\(\s*true\s*[,)]/,
  /\bassert_eq!\s*\(\s*([^,()]+?)\s*,\s*\1\s*[,)]/,
];
const isTautology = (line) => !COMMENT_LINE_RE.test(line) && TAUTOLOGY_RES.some((re) => re.test(line));

// DECISIONS 2026-12-12 "Floor Guard flags a weakened assertion": a weak assertion says only that a value
// exists or is truthy; a strong one states a value or an outcome. Weak is tested first, so `toBeDefined`
// is never read as `toBe`.
const COMPARISON_RE = /===|!==|==|!=|<=|>=|<|>|\bin\b/;
const WEAK_ASSERTION_RES = [
  /\bexpect\s*\(.*\)\s*\.\s*(?:toBeDefined|toBeTruthy|not\s*\.\s*(?:toBeUndefined|toBeNull|toBeFalsy))\s*\(\s*\)/,
  /\bself\.assert(?:True|IsNotNone)\s*\(/,
];
const STRONG_ASSERTION_RES = [
  /\bexpect\s*\(.*\)\s*\.\s*(?:not\s*\.\s*)?(?:resolves\s*\.\s*|rejects\s*\.\s*)?(?:toBe|toEqual|toStrictEqual|toMatch|toMatchObject|toThrow|toThrowError|toHaveLength|toContain|toContainEqual|toHaveProperty|toHaveBeenCalledWith|toHaveBeenCalledTimes|toBeCloseTo|toBeGreaterThan|toBeGreaterThanOrEqual|toBeLessThan|toBeLessThanOrEqual|toBeInstanceOf|toBeNull|toBeUndefined|toBeFalsy)\s*\(/,
  /(?:^|[^\w.$])assert\.(?:strict\.)?(?:equal|strictEqual|deepEqual|deepStrictEqual|notEqual|notStrictEqual|notDeepEqual|notDeepStrictEqual|match|doesNotMatch|throws|rejects|doesNotThrow|doesNotReject)\s*\(/,
  /\bself\.assert(?:Equal|Equals|NotEqual|In|NotIn|Raises|RaisesRegex|AlmostEqual|DictEqual|ListEqual|CountEqual|Regex|Is|IsNone|IsInstance|Greater|GreaterEqual|Less|LessEqual|False)\s*\(/,
  /\bpytest\.raises\s*\(/,
  /\bassert_(?:eq|ne)!\s*\(/,
];
/** "weak", "strong" or null for one line of a test file. */
function assertionStrength(line) {
  if (COMMENT_LINE_RE.test(line)) return null;
  if (WEAK_ASSERTION_RES.some((re) => re.test(line))) return "weak";
  if (STRONG_ASSERTION_RES.some((re) => re.test(line))) return "strong";
  const jsBare = /(?:^|[^\w.$])assert(?:\.ok)?\s*\((.*)\)/.exec(line);
  if (jsBare) return COMPARISON_RE.test(jsBare[1]) ? "strong" : "weak";
  const pyBare = /^\s*assert\s+(.+)$/.exec(line);
  if (pyBare) return COMPARISON_RE.test(pyBare[1].replace(/\s+is\s+not\s+None\b/, "")) && !/\bor\s+True\b/.test(pyBare[1]) ? "strong" : "weak";
  const rsBare = /\b(?:debug_)?assert!\s*\((.*)\)/.exec(line);
  if (rsBare) return COMPARISON_RE.test(rsBare[1]) && !/\|\|\s*true\b/.test(rsBare[1]) ? "strong" : "weak";
  return null;
}
const strengthCounts = (lines) => {
  const n = { strong: 0, weak: 0 };
  for (const line of lines) { const s = assertionStrength(line); if (s) n[s]++; }
  return n;
};

/** Fix 16: assertion-level erosion in one test file's diff lines (`TEST_REMOVED` is reported elsewhere). */
function assertionErosion(file, f) {
  const out = [];
  const lost = countAssertions(f.removed) - countAssertions(f.added);
  if (lost > 0) {
    const gone = f.removed.find((l) => countAssertions([l]) > 0) ?? f.added.find((l) => COMMENT_LINE_RE.test(l)) ?? "";
    out.push({
      file,
      rule: "ASSERTION_REMOVED",
      message: `Removed or commented out ${lost} assertion(s) without a DECISIONS entry naming this file`,
      snippet: gone.trim().replace(/\s+/g, " ").slice(0, 100),
    });
  }
  const before = strengthCounts(f.removed);
  // An always-true line is reported once, as ASSERTION_TAUTOLOGY below.
  const added = f.added.filter((l) => !isTautology(l));
  const after = strengthCounts(added);
  if (before.strong > after.strong && after.weak > before.weak) {
    const weak = added.find((l) => assertionStrength(l) === "weak") ?? "";
    out.push({
      file,
      rule: "ASSERTION_WEAKENED",
      message: "Replaced an exact assertion with a weaker one (only that the value exists or is truthy) without a DECISIONS entry naming this file",
      snippet: weak.trim().replace(/\s+/g, " ").slice(0, 100),
    });
  }
  const taut = f.added.find(isTautology);
  if (taut) {
    out.push({
      file,
      rule: "ASSERTION_TAUTOLOGY",
      message: "Added an assertion that cannot fail without a DECISIONS entry naming this file",
      snippet: taut.trim().replace(/\s+/g, " ").slice(0, 100),
    });
  }
  return out;
}

/**
 * True when a dated DECISIONS entry in `decisionText` (`## YYYY-MM-DD — …` with a Decision line)
 * names `file`; a stray line or comment naming it approves nothing (DECISIONS 2026-12-07).
 */
export function decisionApproves(decisionText, file) {
  const entries = String(decisionText ?? "").split(/^(?=## \d{4}-\d{2}-\d{2}\b)/m);
  if (typeof decisionCoversPath !== "function") return false;
  return entries.some((e) => /^## \d{4}-\d{2}-\d{2}\b/.test(e) && /\*\*Decision:\*\*/.test(e) && decisionCoversPath(e, file));
}

/** Text added to docs/DECISIONS.md by this diff (the entry that may approve removing a test). */
function addedDecisionText(diffText) {
  const out = [];
  let inDecisions = false;
  for (const rawLine of String(diffText ?? "").split(/\r?\n/)) {
    if (rawLine.startsWith("+++ ")) { inDecisions = rawLine.slice(4).trim() === "b/docs/DECISIONS.md"; continue; }
    if (inDecisions && rawLine.startsWith("+")) out.push(rawLine.slice(1));
  }
  return out.join("\n");
}

/**
 * Audit F19: refuses a diff that deletes a test file or lowers the number of test cases in one,
 * unless a DECISIONS entry added in the same change names that file.
 */
/** Audit F29: a changed `"test"` script in a package.json diff (the runner can be pointed at nothing). */
function scanTestScriptChange(diffText, decisionText) {
  const files = new Map();
  let cur = null;
  for (const rawLine of String(diffText ?? "").split(/\r?\n/)) {
    if (rawLine.startsWith("diff --git ")) { cur = null; continue; }
    if (rawLine.startsWith("+++ ")) {
      const p = rawLine.slice(4).trim().replace(/^b\//, "");
      cur = /(?:^|\/)package\.json$/.test(p) ? p : null;
      if (cur && !files.has(cur)) files.set(cur, { removed: [], added: [] });
      continue;
    }
    if (!cur || rawLine.startsWith("@@") || rawLine.startsWith("---")) continue;
    const m = /^([+-])\s*"test"\s*:\s*("(?:[^"\\]|\\.)*")/.exec(rawLine);
    if (m) files.get(cur)[m[1] === "+" ? "added" : "removed"].push(m[2]);
  }
  const out = [];
  for (const [file, f] of files) {
    if (!f.removed.length) continue; // a new test script is not erosion
    if (f.added.join("\n") === f.removed.join("\n") || decisionApproves(decisionText, file)) continue;
    out.push({
      file,
      rule: "TEST_SCRIPT_CHANGED",
      message: "Changed or removed the `test` script without a DECISIONS entry naming this package.json",
      snippet: `${f.removed[0]} → ${f.added[0] ?? "(removed)"}`.slice(0, 100),
    });
  }
  return out;
}

export function scanTestErosion(diffText, options = {}) {
  const decisionText = `${addedDecisionText(diffText)}\n${options.decisionText ?? ""}`;
  const files = new Map();
  let cur = null;
  let oldPath = null;
  for (const rawLine of String(diffText ?? "").split(/\r?\n/)) {
    if (rawLine.startsWith("diff --git ")) { cur = null; oldPath = null; continue; }
    if (rawLine.startsWith("--- ")) { const p = rawLine.slice(4).trim(); oldPath = p === "/dev/null" ? null : p.replace(/^a\//, ""); continue; }
    if (rawLine.startsWith("+++ ")) {
      const p = rawLine.slice(4).trim();
      const deleted = p === "/dev/null";
      const rel = deleted ? oldPath : p.replace(/^b\//, "");
      cur = rel && isTestFilePath(rel) && CODE_EXT.test(rel) ? rel : null;
      if (cur && !files.has(cur)) files.set(cur, { removed: [], added: [], deleted: false });
      if (cur && deleted) files.get(cur).deleted = true;
      continue;
    }
    if (!cur || rawLine.startsWith("@@")) continue;
    if (rawLine.startsWith("-")) files.get(cur).removed.push(rawLine.slice(1));
    else if (rawLine.startsWith("+")) files.get(cur).added.push(rawLine.slice(1));
  }
  const violations = [];
  for (const [file, f] of files) {
    const lost = countTestCases(f.removed) - countTestCases(f.added);
    if (decisionApproves(decisionText, file)) continue;
    if (!f.deleted && lost <= 0) {
      violations.push(...assertionErosion(file, f));
      continue;
    }
    violations.push({
      file,
      rule: "TEST_REMOVED",
      message: f.deleted
        ? "Deleted a test file without a DECISIONS entry naming it"
        : `Removed ${lost} test case(s) without a DECISIONS entry naming this file`,
      snippet: (f.removed.find((l) => countTestCases([l]) > 0) ?? f.removed[0] ?? "").trim().replace(/\s+/g, " ").slice(0, 100),
    });
  }
  return [...violations, ...scanTestScriptChange(diffText, decisionText)];
}

function decisionsDiffText(root, staged) {
  const file = "docs/DECISIONS.md";
  const base = staged ? "--cached" : process.env.RULES_BASE_REF;
  try {
    return addedDecisionText(base
      ? execFileSync("git", ["diff", base, "--unified=0", "--no-color", "--", file], { cwd: root, encoding: "utf8", stdio: "pipe", maxBuffer: 64 * 1024 * 1024 })
      : diffAgainstHead(root, { only: [file] }));
  } catch {
    return "";
  }
}

const SINGLE_LINE_COMMENT_RE = /^\s*(?:\/\/|#)/;
const COMMENTED_CODE_SYNTAX_RE =
  /(?:;\s*$|^\s*(?:\/\/|#)\s*(?:const|let|var|function|return|if|for|while|def|class|import|from)\b)/;
const DEEP_CONTROL_FLOW_RE = /^([ \t]+)(?:if|for|while|switch|try|catch|elif|except)\b/;

/**
 * Boy Scout structural hygiene sensor (clean-code architectural trigger).
 * Scans added hunks in non-test source files for oversized hunks, deep nesting,
 * and contiguous commented-out code blocks.
 */
export function scanBoyScoutHygiene(diffText, options = {}) {
  const warnings = [];
  const maxHunk = options.maxAddedHunkLines ?? BOY_SCOUT_CAPS.MAX_ADDED_HUNK_LINES;
  const maxIndent = options.maxIndentLevels ?? BOY_SCOUT_CAPS.MAX_INDENT_LEVELS;
  const minCommentStreak = options.minCommentedCodeStreak ?? BOY_SCOUT_CAPS.MIN_COMMENTED_CODE_STREAK;

  let currentFile = "";
  let hunkLines = [];

  const flushHunk = () => {
    if (hunkLines.length === 0 || !isCheckedCodeFile(currentFile) || isTestFilePath(currentFile)) {
      hunkLines = [];
      return;
    }

    if (hunkLines.length > maxHunk) {
      warnings.push({
        file: currentFile,
        rule: "GOD_HUNK_ADDED",
        message: `Added ${hunkLines.length} consecutive lines in a single hunk (> ${maxHunk}); extract cohesive helpers (Boy Scout Rule)`,
        snippet: `${hunkLines[0].trim().replace(/\s+/g, " ").slice(0, 80)} (+${hunkLines.length} lines)`,
      });
    }

    let commentStreak = [];
    let codeHitCount = 0;
    const flushComments = () => {
      if (commentStreak.length >= minCommentStreak && codeHitCount >= Math.ceil(minCommentStreak / 2)) {
        warnings.push({
          file: currentFile,
          rule: "COMMENTED_OUT_CODE_BLOCK",
          message: `Added ${commentStreak.length} consecutive commented-out code lines (>= ${minCommentStreak}); remove dead code instead of commenting it out (Boy Scout Rule)`,
          snippet: commentStreak[0].trim().replace(/\s+/g, " ").slice(0, 100),
        });
      }
      commentStreak = [];
      codeHitCount = 0;
    };

    for (const line of hunkLines) {
      if (SINGLE_LINE_COMMENT_RE.test(line)) {
        commentStreak.push(line);
        if (COMMENTED_CODE_SYNTAX_RE.test(line)) codeHitCount++;
      } else {
        flushComments();
        const m = DEEP_CONTROL_FLOW_RE.exec(line);
        if (m) {
          const indent = m[1];
          const tabCount = (indent.match(/\t/g) || []).length;
          const spaceEquiv = indent.replace(/\t/g, "    ").length;
          if (tabCount >= maxIndent || spaceEquiv >= maxIndent * 4) {
            warnings.push({
              file: currentFile,
              rule: "DEEP_NESTING_ADDED",
              message: `Deeply nested control flow (>= ${maxIndent} levels / ${maxIndent * 4} spaces); flatten with early returns (Boy Scout Rule)`,
              snippet: line.trim().replace(/\s+/g, " ").slice(0, 100),
            });
          }
        }
      }
    }
    flushComments();
    hunkLines = [];
  };

  for (const rawLine of String(diffText ?? "").split(/\r?\n/)) {
    if (rawLine.startsWith("+++ b/")) {
      flushHunk();
      currentFile = rawLine.slice(6).trim();
      continue;
    }
    if (rawLine.startsWith("@@") || rawLine.startsWith("--- ") || rawLine.startsWith("diff --git ")) {
      flushHunk();
      continue;
    }
    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      hunkLines.push(rawLine.slice(1));
    } else if (hunkLines.length > 0) {
      flushHunk();
    }
  }
  flushHunk();
  return warnings;
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href)) {
  try {
    const diff = getDiff();
    const decisionText = decisionsDiffText(ROOT, stagedOnly);
    const violations = [
      ...scanDiff(diff, { root: ROOT, staged: stagedOnly, decisionText }),
      ...scanTestErosion(diff, { decisionText }),
      ...(stagedOnly ? [] : scanUntrackedFiles(ROOT, { decisionText })),
    ];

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
  } catch (err) {
    console.error(`❌ ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
