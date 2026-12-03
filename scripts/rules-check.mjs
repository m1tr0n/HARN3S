#!/usr/bin/env node
// Zero-dependency Universal mechanical checks for Universal OO-Harness v5.5 (OCP/SRP).
// Domain-specific checks live in `scripts/project-rules.mjs` (or `.ts`) and are loaded dynamically if present.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = process.cwd();

const SESSION_HEADINGS = [
  "## ✅ Done",
  "## 🔄 In progress",
  "## ⏸ Blocker",
  "## ❌ Problem",
  "## Assumptions",
  "## Next command for the owner",
];
const SESSION_MAX_CHARS = 4000;

function stripCodeCommentsAndStrings(src, ext = "") {
  const s = String(src ?? "");
  const isPy = ext === ".py";
  const isRs = ext === ".rs";
  let out = "", prevSig = ";";
  const tplBraceStack = [];
  const scanTemplateChunk = (startIdx) => {
    out += '""';
    let j = startIdx;
    for (; j < s.length; j++) {
      if (s[j] === "\\") { j++; continue; }
      if (s[j] === "\n") { out += "\n"; continue; }
      if (s[j] === "`") { prevSig = '"'; return j; }
      if (s[j] === "$" && s[j + 1] === "{") {
        tplBraceStack.push(0);
        out += " ";
        prevSig = "{";
        return j + 1;
      }
    }
    return j;
  };
  for (let i = 0; i < s.length; i++) {
    const c = s[i], n = s[i + 1] ?? "";
    if (isPy) {
      if (c === "#") { while (i < s.length && s[i] !== "\n") i++; out += "\n"; continue; }
      if ((c === "'" || c === '"') && n === c && s[i + 2] === c) {
        const q3 = c.repeat(3); out += '""'; i += 3;
        while (i < s.length && s.slice(i, i + 3) !== q3) { if (s[i] === "\n") out += "\n"; i++; }
        i += 2; continue;
      }
      if (c === "'" || c === '"') { out += '""'; for (i++; i < s.length && s[i] !== c && s[i] !== "\n"; i++) if (s[i] === "\\") i++; continue; }
      out += c; continue;
    }
    if (c === "/" && n === "/") { while (i < s.length && s[i] !== "\n") i++; out += "\n"; continue; }
    if (c === "/" && n === "*") {
      for (i += 2; i < s.length && !(s[i] === "*" && s[i + 1] === "/"); i++) if (s[i] === "\n") out += "\n";
      i++; continue;
    }
    if (c === "`") { i = scanTemplateChunk(i + 1); continue; }
    if (c === "'" && isRs) {
      // Rust lifetimes ('a, 'static, '_) are not strings; only strip char literals ('x', '\n', '\u{...}').
      if (n === "\\") {
        let k = i + 2;
        while (k < s.length && k - i <= 14 && s[k] !== "'" && s[k] !== "\n") k++;
        if (k < s.length && s[k] === "'") { out += '""'; i = k; prevSig = '"'; continue; }
      } else if (n && n !== "\n" && s[i + 2] === "'") {
        out += '""'; i += 2; prevSig = '"'; continue;
      }
      out += c; prevSig = c; continue;
    }
    if (c === "'" || c === '"') {
      out += '""';
      for (i++; i < s.length && s[i] !== c; i++) { if (s[i] === "\\") i++; else if (s[i] === "\n") out += "\n"; }
      prevSig = '"'; continue;
    }
    if (c === "/" && /[=([,:!&|?{};\n]/.test(prevSig)) {
      let inCls = false; out += "/x/";
      for (i++; i < s.length && s[i] !== "\n"; i++) {
        if (s[i] === "\\") { i++; continue; }
        if (s[i] === "[") inCls = true; else if (s[i] === "]") inCls = false; else if (s[i] === "/" && !inCls) break;
      }
      prevSig = "/"; continue;
    }
    if (tplBraceStack.length > 0) {
      if (c === "{") { tplBraceStack[tplBraceStack.length - 1]++; out += c; prevSig = c; continue; }
      if (c === "}") {
        if (tplBraceStack[tplBraceStack.length - 1] === 0) {
          tplBraceStack.pop();
          out += " ";
          i = scanTemplateChunk(i + 1);
          continue;
        }
        tplBraceStack[tplBraceStack.length - 1]--;
        out += c; prevSig = c; continue;
      }
    }
    out += c;
    if (!/\s/.test(c)) prevSig = c;
  }
  return out;
}

export function countActiveTestCases(src, rel) {
  const ext = path.posix.extname(String(rel ?? "")).toLowerCase();
  const clean = stripCodeCommentsAndStrings(src, ext);
  if (ext === ".py") return (clean.match(/^\s*(?:async\s+)?def\s+test_[A-Za-z0-9_]*\s*\(/gm) || []).length;
  if (ext === ".go") return (clean.match(/^\s*func\s+Test[A-Za-z0-9_]*\s*\(/gm) || []).length;
  if (ext === ".rs") return (clean.match(/^\s*#\[(?:tokio::)?test\b/gm) || []).length;
  return (clean.match(/(?:^|[^.$\w])(?:it|test)\s*\(|\bDeno\.test\s*\(/g) || []).length;
}

function walkAgentFilesFallback(root) {
  const base = path.join(root, ".agents");
  if (!existsSync(base)) return [];
  const out = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      const rel = path.relative(root, abs).split(path.sep).join("/");
      if (rel === ".agents/teamwork" || rel.startsWith(".agents/teamwork/")) continue;
      if (entry.isDirectory()) walk(abs);
      else if (rel.endsWith(".json") || rel.endsWith(".md")) out.push(rel);
    }
  };
  walk(base);
  return out.sort();
}

export function createUniversalChecks(root = ROOT) {
  const read = (p) => readFileSync(path.join(root, p), "utf8");
  const exists = (p) => existsSync(path.join(root, p));

  const git = (args) => {
    try {
      return execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    } catch (e) {
      if (process.env.RULES_BASE_REF) throw e;
      return "";
    }
  };

  const changedFiles = () => {
    const base = process.env.RULES_BASE_REF;
    if (base) {
      return git(["diff", "--name-only", `${base}...HEAD`])
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
    }
    return git(["status", "--porcelain", "--untracked-files=all"])
      .split(/\r?\n/)
      .filter((l) => l.length > 3)
      .map((l) => l.slice(3).trim())
      .map((p) => (p.includes(" -> ") ? p.split(" -> ").pop() : p))
      .filter(Boolean)
      .map((p) => p.replace(/^"|"$/g, ""));
  };

  const protectedList = () =>
    read("docs/PROTECTED.txt")
      .split(/\r?\n/)
      .map((l) => l.replace(/#.*/, "").trim())
      .filter(Boolean);

  return [
    {
      name: "SESSION.md has every required section",
      run: () => {
        const s = read("docs/SESSION.md");
        const missing = SESSION_HEADINGS.filter((h) => !s.includes(h));
        return missing.length ? `missing: ${missing.join(", ")}` : null;
      },
    },
    {
      name: "SESSION.md is a state file, not a log",
      run: () => {
        const s = read("docs/SESSION.md");
        return s.length > SESSION_MAX_CHARS
          ? `${s.length} chars > ${SESSION_MAX_CHARS}: move history to docs/CHANGELOG.md`
          : null;
      },
    },
    {
      name: "SESSION.md was updated no earlier than the last commit",
      run: () => {
        const s = read("docs/SESSION.md");
        const stamp = s.match(/^Updated:\s*(\d{4}-\d{2}-\d{2})/m)?.[1];
        if (!stamp) return "no `Updated: YYYY-MM-DD` line";
        const lastCommitIso = git(["log", "-1", "--format=%cI"]).trim();
        const lastCommit = lastCommitIso
          ? new Date(lastCommitIso).toISOString().slice(0, 10)
          : "";
        if (!lastCommit) return null;
        return stamp < lastCommit
          ? `Updated ${stamp} is older than the last commit ${lastCommit}`
          : null;
      },
    },
    {
      name: "docs/CHANGELOG.md exists and holds the history",
      run: () => (exists("docs/CHANGELOG.md") ? null : "missing docs/CHANGELOG.md"),
    },
    {
      name: "committed DECISIONS entries are never rewritten",
      run: () => {
        const base = process.env.RULES_BASE_REF;
        const diff = base
          ? git(["diff", "--unified=0", `${base}...HEAD`, "--", "docs/DECISIONS.md"])
          : git(["diff", "--unified=0", "--", "docs/DECISIONS.md"]);
        const removed = diff
          .split("\n")
          .filter((l) => l.startsWith("-") && !l.startsWith("---"));
        return removed.length
          ? `${removed.length} committed line(s) removed; entries are appended, never edited`
          : null;
      },
    },
    {
      name: "every DECISIONS entry carries decision / why / status",
      run: () => {
        const s = read("docs/DECISIONS.md");
        const entries = s.split(/^## /m).slice(1);
        const bad = [];
        for (const e of entries) {
          const title = e.split("\n")[0].trim();
          for (const [label, re] of [
            ["Decision", /\*\*Decision:?\*\*/],
            ["Why", /\*\*Why:?\*\*/],
            ["Status", /\*\*Status:?\*\*/],
          ]) {
            if (!re.test(e)) bad.push(`${title} → no ${label}`);
          }
        }
        return bad.length ? bad.join("; ") : null;
      },
    },
    {
      name: "decisions from 2026-09-20 on say what verified them",
      run: () => {
        const FROM = "2026-09-20";
        const bad = [];
        for (const entry of read("docs/DECISIONS.md").split(/^## /m).slice(1)) {
          const title = entry.split("\n")[0].trim();
          const date = title.slice(0, 10);
          if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || date < FROM) continue;
          if (!entry.includes("**Verified by:**")) bad.push(`${title} → no **Verified by:**`);
        }
        return bad.length ? bad.join("; ") : null;
      },
    },
    {
      name: "a protected file changed only together with a DECISIONS entry",
      run: () => {
        if (!exists("docs/PROTECTED.txt")) return "missing docs/PROTECTED.txt";
        const protectedPaths = protectedList();
        const changed = changedFiles();
        const touched = protectedPaths.filter((p) => changed.includes(p));
        if (touched.length === 0) return null;
        const decisionsTouched = changed.includes("docs/DECISIONS.md");
        return decisionsTouched
          ? null
          : `protected file(s) changed without a decision: ${touched.join(", ")}`;
      },
    },
    {
      name: "every protected path exists",
      run: () => {
        if (!exists("docs/PROTECTED.txt")) return "missing docs/PROTECTED.txt";
        const missing = protectedList().filter((p) => !exists(p));
        return missing.length ? `listed but absent: ${missing.join(", ")}` : null;
      },
    },
    {
      name: "every numbered specification is on the protected list",
      run: () => {
        if (!exists("docs/PROTECTED.txt")) return "missing docs/PROTECTED.txt";
        const listed = new Set(protectedList());
        const orphans = readdirSync(path.join(root, "docs"))
          .filter((f) => /^\d{2}-.+\.md$/.test(f))
          .map((f) => `docs/${f}`)
          .filter((p) => !listed.has(p));
        return orphans.length
          ? `${orphans.join(", ")} — a new specification joins docs/PROTECTED.txt in the commit that creates it`
          : null;
      },
    },
    {
      name: "MODEL-RULES is still readable in five minutes",
      run: () => {
        const words = read("docs/MODEL-RULES.md").split(/\s+/).filter(Boolean).length;
        return words > 2000 ? `${words} words > 2000` : null;
      },
    },
    {
      name: "documents referenced by the entry points exist",
      run: () => {
        const sources = ["AGENTS.md", "docs/MODEL-RULES.md", "CLAUDE.md"];
        const missing = new Set();
        for (const src of sources) {
          if (!exists(src)) continue;
          for (const ref of read(src).matchAll(/docs\/[A-Za-z0-9._-]+\.md/g)) {
            if (!exists(ref[0])) missing.add(`${src} → ${ref[0]}`);
          }
        }
        return missing.size ? [...missing].join(", ") : null;
      },
    },
    {
      name: "CI still runs the rule checks",
      run: () => {
        const wf = ".github/workflows/ci.yml";
        if (!exists(wf)) return "no CI workflow — the checks below run nowhere";
        const s = read(wf);
        if (!s.includes("rules:check") && !s.includes("rules-check.mjs")) {
          return "the workflow no longer runs rules:check";
        }
        const hasPython = exists("backend/tests") || exists("pyproject.toml") || exists("requirements.txt");
        const hasPkg = exists("package.json");
        let hasPkgTest = false;
        if (hasPkg) {
          try {
            hasPkgTest = Boolean(JSON.parse(read("package.json"))?.scripts?.test);
          } catch {}
        }
        if (hasPkgTest && !s.includes("npm test") && !s.includes("node --test")) {
          return "the workflow no longer runs npm test";
        }
        if (hasPython && !s.includes("pytest")) {
          return "the workflow no longer runs pytest";
        }
        if (!hasPkgTest && !hasPython && !/(?:npm test|node --test|pytest|go test|cargo test|flutter test)/.test(s)) {
          return "the workflow does not run any test suite";
        }
        return null;
      },
    },
    {
      name: "agent instructions do not hold stale line numbers or spelled-out numbers",
      run: () => {
        const raw = exists(".git")
          ? git(["ls-files", "--cached", "--others", "--exclude-standard", ".agents/"])
          : "";
        const files = raw.trim()
          ? raw.trim().split("\n").filter((f) => f.endsWith(".json") || f.endsWith(".md"))
          : walkAgentFilesFallback(root);
        for (const file of files) {
          if (!file || !exists(file)) continue;
          const content = read(file).toLowerCase();
          if (/line \d+/.test(content)) {
            return `${file} contains a hardcoded line number ("line \\d+") - refer to the source file instead`;
          }
          if (/\b(twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety)[-\s]?(one|two|three|four|five|six|seven|eight|nine)\b/.test(content)) {
            return `${file} contains a spelled-out number - facts that change belong in their owner files`;
          }
        }
        return null;
      },
    },
    {
      name: "skills-lock.json is tracked",
      run: () => {
        if (!exists("skills-lock.json")) {
          return "skills-lock.json is missing — the pinning it recorded is gone";
        }
        return null;
      },
    },
    {
      name: "clean-code: core exports REFUSAL_RULES catalog and guard hooks export pure CQS decide()",
      run: () => {
        const corePath = "harness/global/core.mjs";
        if (!exists(corePath)) return `missing ${corePath}`;
        const coreSrc = read(corePath);
        for (const sym of ["REFUSAL_RULES", "classifyCommandRefusal", "classifyWriteRefusal"]) {
          if (!coreSrc.includes(sym)) {
            return `${corePath} must export ${sym}`;
          }
        }
        const floorPath = "scripts/floor-guard.mjs";
        if (!exists(floorPath)) return `missing ${floorPath}`;
        if (!read(floorPath).includes("scanBoyScoutHygiene")) {
          return `${floorPath} must export scanBoyScoutHygiene`;
        }
        for (const hook of [
          ".claude/hooks/guard-bash.mjs",
          ".claude/hooks/guard-docs.mjs",
          ".claude/hooks/guard-read.mjs",
        ]) {
          if (!exists(hook)) return `missing ${hook}`;
          if (!read(hook).includes("export function decide(")) {
            return `${hook} must export pure CQS function decide()`;
          }
        }
        return null;
      },
    },
    {
      name: "drift-guard: skills reference only existing repo scripts and npm commands",
      run: () => {
        const skillsDir = path.join(root, ".agents", "skills");
        if (!existsSync(skillsDir)) return null;
        let pkgScripts = null;
        if (exists("package.json")) {
          try {
            const pkg = JSON.parse(read("package.json"));
            pkgScripts = pkg?.scripts ?? {};
          } catch {
            return "invalid package.json";
          }
        }
        const broken = [];
        const scriptRe = /(?:^|[\s"'`(])(scripts\/[A-Za-z0-9._-]+\.(?:mjs|ts))\b/g;
        const npmRe = /\bnpm run ([a-zA-Z0-9:_-]+)\b/g;
        for (const entry of readdirSync(skillsDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
          if (!entry.isDirectory()) continue;
          const relSkill = `.agents/skills/${entry.name}/SKILL.md`;
          if (!exists(relSkill)) continue;
          const content = read(relSkill);
          for (const m of content.matchAll(scriptRe)) {
            if (!exists(m[1])) broken.push(`${relSkill} → missing ${m[1]}`);
          }
          if (pkgScripts) {
            for (const m of content.matchAll(npmRe)) {
              if (!(m[1] in pkgScripts)) broken.push(`${relSkill} → missing npm script '${m[1]}'`);
            }
          }
        }
        return broken.length > 0 ? broken.join("; ") : null;
      },
    },
    {
      name: "monotonic test floor: test files never lose test cases without a DECISIONS entry",
      run: () => {
        if (!exists(".git")) return null;
        const ref = process.env.RULES_BASE_REF || "HEAD";
        if (!git(["rev-parse", "--verify", "--quiet", ref]).trim()) return null;
        const isTestRel = (rel) =>
          /\.(?:test|spec)\.[A-Za-z0-9]+$/i.test(rel) ||
          /(?:^|\/)tests?\/.+\.(?:m?js|cjs|ts|tsx|jsx|py|go|rs)$/i.test(rel) ||
          /(?:^|\/)(?:test_[^/]+|[^/]+_test)\.py$/i.test(rel);
        const beforeSet = new Set(), afterSet = new Set();
        const nsArgs = process.env.RULES_BASE_REF ? ["diff", "--name-status", `${process.env.RULES_BASE_REF}...HEAD`] : ["diff", "--name-status", "HEAD"];
        for (const line of git(nsArgs).split(/\r?\n/).filter(Boolean)) {
          const parts = line.split("\t").map((s) => s.trim().replace(/^"|"$/g, ""));
          const st = parts[0] || "";
          if ((st.startsWith("R") || st.startsWith("C")) && parts[1] && parts[2]) {
            if (st.startsWith("R") && isTestRel(parts[1])) beforeSet.add(parts[1]);
            if (isTestRel(parts[2])) afterSet.add(parts[2]);
          } else if (parts[1] && isTestRel(parts[1])) {
            if (st !== "A") beforeSet.add(parts[1]);
            if (st !== "D") afterSet.add(parts[1]);
          }
        }
        const changed = changedFiles();
        for (const rel of changed.filter(isTestRel)) if (exists(rel)) afterSet.add(rel);
        const touchedTests = [...new Set([...beforeSet, ...afterSet])];
        if (touchedTests.length === 0) return null;
        if (changed.includes("docs/DECISIONS.md")) {
          const decDiff = process.env.RULES_BASE_REF
            ? git(["diff", "--unified=0", `${process.env.RULES_BASE_REF}...HEAD`, "--", "docs/DECISIONS.md"])
            : git(["diff", "--unified=0", "HEAD", "--", "docs/DECISIONS.md"]);
          if (/^\+## \d{4}-\d{2}-\d{2}\s+—/m.test(decDiff)) return null;
        }
        let beforeTotal = 0, afterTotal = 0;
        for (const rel of beforeSet) {
          try {
            const beforeSrc = execFileSync("git", ["show", `${ref}:${rel}`], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
            beforeTotal += beforeSrc ? countActiveTestCases(beforeSrc, rel) : 0;
          } catch {}
        }
        for (const rel of afterSet) afterTotal += exists(rel) ? countActiveTestCases(read(rel), rel) : 0;
        return afterTotal < beforeTotal
          ? `test case count dropped (${beforeTotal} -> ${afterTotal}) across [${touchedTests.join(", ")}] without a dated DECISIONS entry`
          : null;
      },
    },
    {
      name: "modularity & self-protection: core modules stay within line caps and subagents are protected",
      run: () => {
        const lineCaps = [
          ["harness/global/core.mjs", 950],
          ["harness/global/shell-parser.mjs", 500],
          ["harness/global/path-perimeter.mjs", 220],
          ["harness/global/output-compressor.mjs", 260],
        ];
        for (const [rel, cap] of lineCaps) {
          if (!exists(rel)) continue;
          const lines = read(rel).split(/\r?\n/).length;
          if (lines > cap) return `${rel} is ${lines} lines (> ${cap} modularity ceiling)`;
        }
        if (exists("docs/PROTECTED.txt") && exists(".agents/agents")) {
          const listed = new Set(protectedList().map((p) => p.toLowerCase()));
          const agentFiles = readdirSync(path.join(root, ".agents", "agents")).filter((f) => f.endsWith(".md")).sort();
          const unguarded = agentFiles.map((f) => `.agents/agents/${f}`).filter((rel) => !listed.has(rel.toLowerCase()));
          if (unguarded.length > 0) {
            return `subagent spec(s) missing from docs/PROTECTED.txt: ${unguarded.join(", ")}`;
          }
          const badToolRe = /^\s*-\s*(read_file|edit_file|write_file|grep_search|find_by_name|list_dir|multi_replace_file_content)\s*$/m;
          for (const f of agentFiles) {
            const rel = `.agents/agents/${f}`;
            const fm = /^---\r?\n([\s\S]+?)\r?\n---/.exec(read(rel));
            const bad = fm ? badToolRe.exec(fm[1]) : null;
            if (bad) return `${rel} declares unregistered Antigravity 2.0 tool '${bad[1]}' (use view_file/write_to_file/replace_file_content)`;
          }
        }
        return null;
      },
    },
  ];
}

export const UNIVERSAL_CHECKS = createUniversalChecks(ROOT);

export async function loadProjectChecks(root = ROOT) {
  const candidates = [
    path.join(root, "scripts", "project-rules.mjs"),
    path.join(root, "scripts", "project-rules.ts"),
  ];
  const projectRulesPath = candidates.find((p) => existsSync(p));
  if (!projectRulesPath) return [];
  const mod = await import(pathToFileURL(projectRulesPath).href);
  if (typeof mod.createProjectChecks !== "function") return [];
  return mod.createProjectChecks({
    root,
    read: (p) => readFileSync(path.join(root, p), "utf8"),
    exists: (p) => existsSync(path.join(root, p)),
  });
}

export async function runAllChecks(root = ROOT, { json = false } = {}) {
  const wsRoot = path.resolve(root);
  const universal = wsRoot === path.resolve(ROOT) ? UNIVERSAL_CHECKS : createUniversalChecks(wsRoot);
  const project = await loadProjectChecks(wsRoot);
  const checks = [...universal, ...project];

  let failed = 0;
  const resultsJSON = { status: "success", errors: [] };
  for (const check of checks) {
    let result;
    try {
      result = check.run();
    } catch (e) {
      result = "check could not run: " + String(e).slice(0, 120);
    }
    if (result === null) {
      if (!json) console.log("ok   " + check.name);
    } else {
      failed++;
      if (!json) console.error("FAIL " + check.name + "\n     " + result);
      resultsJSON.errors.push({ name: check.name, error: result });
    }
  }
  if (json) {
    resultsJSON.status = failed > 0 ? "error" : "success";
    console.log(JSON.stringify(resultsJSON, null, 2));
  } else {
    console.log("\n" + (checks.length - failed) + "/" + checks.length + " rule checks passed");
  }
  return { total: checks.length, failed, resultsJSON };
}

const isCliEntry = Boolean(
  process.argv[1] &&
    (process.platform === "win32"
      ? path.resolve(fileURLToPath(import.meta.url)).toLowerCase() === path.resolve(process.argv[1]).toLowerCase()
      : path.resolve(fileURLToPath(import.meta.url)) === path.resolve(process.argv[1]))
);

if (isCliEntry) {
  const argv = process.argv.slice(2);
  const rootIdx = argv.indexOf("--root");
  const cliRoot = rootIdx !== -1 && rootIdx + 1 < argv.length ? path.resolve(argv[rootIdx + 1]) : ROOT;
  const { failed } = await runAllChecks(cliRoot, { json: argv.includes("--json") });
  if (failed > 0) process.exit(1);
}
