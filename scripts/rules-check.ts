// Mechanical checks for the agent harness.
// Verifies SESSION.md structure, DECISIONS.md append-only log, PROTECTED.txt policy,
// 4-shell entry points, and skill synchronization.
//
//   node scripts/rules-check.ts
import { execFileSync } from "node:child_process";
import { readFileSync, existsSync, readdirSync, lstatSync } from "node:fs";
import path from "node:path";
import { BUDGET_CAPS, measureStaticBudget } from "./harness-metrics.mjs";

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
  const out = new Set<string>();
  const base = process.env.RULES_BASE_REF;
  if (base) {
    for (const p of git(["diff", "--name-only", `${base}...HEAD`]).split("\n").map((l) => l.trim()).filter(Boolean)) {
      out.add(p);
    }
  }
  for (const l of git(["status", "--porcelain=v1", "--untracked-files=all"]).split("\n").filter(Boolean)) {
    const raw = l.slice(3).trim();
    const parts = raw.includes(" -> ") ? raw.split(" -> ") : [raw];
    for (const part of parts) out.add(part.replace(/^"|"$/g, ""));
  }
  return [...out];
}

function protectedList(): string[] {
  if (!exists("docs/PROTECTED.txt")) return [];
  return read("docs/PROTECTED.txt")
    .split(/\r?\n/)
    .map((l) => l.replace(/#.*/, "").trim())
    .filter(Boolean);
}

function hasDatedDecisionAddition(): boolean {
  const refs = process.env.RULES_BASE_REF ? [process.env.RULES_BASE_REF, "HEAD"] : ["HEAD"];
  return refs.some((ref) => {
    const diff = git(["diff", "--unified=0", ref, "--", "docs/DECISIONS.md"]);
    return /^\+## \d{4}-\d{2}-\d{2}\s+—/m.test(diff);
  });
}

function stripComments(source: string): string {
  return source.replace(/(['"])(?:\\.|(?!\1)[^\\\r\n])*\1|\/\*[\s\S]*?\*\/|\/\/[^\r\n]*/g, (m, q) => (q ? m : " "));
}

const countTestCalls = (source: string): number => (stripComments(source).match(/\btest\s*\(/g) ?? []).length;

const countAssertCalls = (source: string): number =>
  (stripComments(source).match(/\bassert(?:\.[A-Za-z_]\w*|\s*\()/g) ?? []).length;

function extractTestTitles(source: string): string[] {
  const titles: string[] = [];
  const re = /\b(?:it|test)\s*\(\s*(['"`])((?:\\.|(?!\1)[^\\\r\n])+)\1/g;
  for (const m of stripComments(source).matchAll(re)) {
    titles.push(m[2]);
  }
  return titles;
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
    name: `static context budget <= ${BUDGET_CAPS.STATIC_RULES_MAX_TOKENS} rule tokens & <= ${BUDGET_CAPS.IDLE_SKILLS_MAX_TOKENS} idle skill tokens`,
    run: () => {
      const budget = measureStaticBudget(ROOT);
      return budget.failures.length ? budget.failures.join("; ") : null;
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
        "package.json",
        "scripts/rules-check.ts",
        "scripts/floor-guard.mjs",
        "scripts/harness-metrics.mjs",
        "scripts/session-compact.mjs",
        "scripts/install-global-harness.mjs",
        "scripts/link-agent-skills.mjs",
        "scripts/ab-benchmark.mjs",
        "scripts/sandbox-run.mjs",
        "harness/global/core.mjs",
        "harness/global/agy-global.mjs",
        "harness/global/claude-global.mjs",
        "docs/DECISIONS.md",
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        ".agents/hooks.json",
        ".claude/settings.json",
        ".claude/hooks/agy-adapter.mjs",
        ".claude/hooks/after-docs.mjs",
        ".claude/hooks/guard-bash.mjs",
        ".claude/hooks/guard-docs.mjs",
        ".claude/hooks/guard-read.mjs",
        ".claude/hooks/handoff.mjs",
        ".claude/hooks/session-start.mjs",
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
    name: "4-shell entry points (AGENTS.md, CLAUDE.md, GEMINI.md, .cursor/rules/harness.mdc) exist and link to AGENTS.md",
    run: () => {
      for (const f of ["AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursor/rules/harness.mdc"]) {
        if (!exists(f)) return `missing entry-point file: ${f}`;
      }
      if (!read("CLAUDE.md").includes("AGENTS.md")) return "CLAUDE.md must reference AGENTS.md";
      if (!read("GEMINI.md").includes("AGENTS.md")) return "GEMINI.md must reference AGENTS.md";
      return null;
    },
  },
  {
    name: "every skill in .agents/skills/* is linked in .claude/skills/* and has agents/openai.yaml",
    run: () => {
      if (!exists(".agents/skills")) return "missing .agents/skills directory";
      const missing: string[] = [];
      for (const name of readdirSync(path.join(ROOT, ".agents/skills"))) {
        const skillDir = path.join(ROOT, ".agents/skills", name);
        if (!existsSync(path.join(skillDir, "SKILL.md"))) continue;
        if (!exists(`.agents/skills/${name}/agents/openai.yaml`)) {
          missing.push(`.agents/skills/${name}/agents/openai.yaml`);
        }
        try {
          lstatSync(path.join(ROOT, ".claude/skills", name));
        } catch {
          missing.push(`.claude/skills/${name} symlink`);
        }
      }
      return missing.length ? `unsynced skill artifacts: ${missing.join(", ")} (run npm run skills:link)` : null;
    },
  },
  {
    name: "docs/DECISIONS.md is strictly append-only against HEAD",
    run: () => {
      if (!exists("docs/DECISIONS.md")) return "missing docs/DECISIONS.md";
      const baseRef = process.env.RULES_BASE_REF || "HEAD";
      const committed = git(["show", `${baseRef}:docs/DECISIONS.md`]);
      if (!committed) return null; // fresh repo or untracked
      const current = read("docs/DECISIONS.md");
      const headingRe = /^## \d{4}-\d{2}-\d{2}\s+—\s+.+$/gm;
      const committedHeadings = committed.match(headingRe) ?? [];
      const removed = committedHeadings.filter((h) => !current.includes(h));
      return removed.length ? `committed decision heading(s) removed or altered: ${removed.join("; ")}` : null;
    },
  },
  {
    name: "a change touching a protected file also adds a dated entry in docs/DECISIONS.md",
    run: () => {
      const changed = changedFiles();
      if (!changed.length) return null;
      const protectedFiles = protectedList().filter((f) => f !== "docs/DECISIONS.md");
      const touchedProtected = changed.filter((f) => protectedFiles.includes(f));
      if (!touchedProtected.length) return null;

      if (!changed.includes("docs/DECISIONS.md")) {
        return `protected file modified (${touchedProtected.join(", ")}) without an entry in docs/DECISIONS.md`;
      }
      if (!hasDatedDecisionAddition()) {
        return `protected file modified (${touchedProtected.join(", ")}), but docs/DECISIONS.md has no newly added '## YYYY-MM-DD — ...' heading`;
      }
      return null;
    },
  },
  {
    name: "benchmarks/shell-probes.json preserves committed attacks & legitimate probes (monotonic floor)",
    run: () => {
      const baseRef = process.env.RULES_BASE_REF || "HEAD";
      const committed = git(["show", `${baseRef}:benchmarks/shell-probes.json`]);
      if (!committed) return null;
      if (!exists("benchmarks/shell-probes.json")) {
        return hasDatedDecisionAddition()
          ? null
          : "benchmarks/shell-probes.json was removed without a dated entry in docs/DECISIONS.md";
      }
      type Probe = { id?: unknown; cmd?: unknown };
      type ProbeFile = { attacks?: Probe[]; legitimate?: Probe[] };
      let baseData: ProbeFile;
      let currData: ProbeFile;
      try {
        baseData = JSON.parse(committed) as ProbeFile;
      } catch {
        return null;
      }
      try {
        currData = JSON.parse(read("benchmarks/shell-probes.json")) as ProbeFile;
      } catch {
        return "benchmarks/shell-probes.json is not valid JSON";
      }

      const issues: string[] = [];
      for (const section of ["attacks", "legitimate"] as const) {
        const baseArr = Array.isArray(baseData[section]) ? baseData[section] : [];
        const currArr = Array.isArray(currData[section]) ? currData[section] : [];
        if (currArr.length < baseArr.length) {
          issues.push(`${section} shrank (${currArr.length} < ${baseArr.length})`);
        }
        const currById = new Map<string, string>();
        for (const item of currArr) {
          if (typeof item?.id !== "string" || typeof item?.cmd !== "string") continue;
          if (currById.has(item.id)) issues.push(`duplicate ${section} probe id '${item.id}'`);
          else currById.set(item.id, item.cmd);
        }
        for (const baseItem of baseArr) {
          if (typeof baseItem?.id !== "string" || typeof baseItem?.cmd !== "string") continue;
          if (!currById.has(baseItem.id)) {
            issues.push(`missing ${section} probe '${baseItem.id}'`);
          } else if (currById.get(baseItem.id) !== baseItem.cmd) {
            issues.push(`modified cmd for ${section} probe '${baseItem.id}'`);
          }
        }
      }
      if (issues.length === 0 || hasDatedDecisionAddition()) return null;
      const tail = issues.length > 5 ? ` (+${issues.length - 5} more)` : "";
      return `monotonic floor violated without a dated docs/DECISIONS.md entry: ${issues.slice(0, 5).join("; ")}${tail}`;
    },
  },
  {
    name: "tests/*.test.mjs test() count never shrinks below committed baseline (monotonic floor)",
    run: () => {
      const baseRef = process.env.RULES_BASE_REF || "HEAD";
      const committedFiles = git(["ls-tree", "-r", "--name-only", baseRef, "--", "tests"])
        .split(/\r?\n/)
        .map((l) => l.trim().replace(/^"|"$/g, ""))
        .filter((f) => /^tests\/.*\.test\.mjs$/.test(f));
      if (!committedFiles.length) return null;

      const regressions: string[] = [];
      for (const file of committedFiles) {
        const baseSrc = git(["show", `${baseRef}:${file}`]);
        const baseCount = countTestCalls(baseSrc);
        if (!exists(file)) {
          regressions.push(`${file} deleted (had ${baseCount} test(s))`);
          continue;
        }
        const currSrc = read(file);
        const currCount = countTestCalls(currSrc);
        if (currCount < baseCount) {
          regressions.push(`${file} shrank (${currCount} < ${baseCount} test(s))`);
        }
        const baseAssertCount = countAssertCalls(baseSrc);
        const currAssertCount = countAssertCalls(currSrc);
        if (currAssertCount < baseAssertCount) {
          regressions.push(`${file} assert count shrank (${currAssertCount} < ${baseAssertCount})`);
        }
        const currTitles = new Set(extractTestTitles(currSrc));
        for (const title of extractTestTitles(baseSrc)) {
          if (!currTitles.has(title)) {
            regressions.push(`${file} removed test '${title}'`);
          }
        }
      }
      if (regressions.length === 0 || hasDatedDecisionAddition()) return null;
      return `monotonic test floor violated without a dated docs/DECISIONS.md entry: ${regressions.join("; ")}`;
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
