// Domain-specific verification checks (Open-Closed Principle extension for scripts/rules-check.mjs).
// Zero external dependencies. Tailor `createProjectChecks(ctx)` to your project's approved plan.
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

// Growth budget (DECISIONS "A growth budget for the harness", after the Exact project): a harness source file has at
// most LINE_CAP lines; the files already over it may not grow past their frozen size. Raising a number here is a
// protected edit, so growth gets a DECISIONS entry; shrinking needs nothing.
export const LINE_CAP = 1500;
export const FROZEN_LINES = Object.freeze({
  "harness/global/core.mjs": 2290, // +55 for the F37 remainder (DECISIONS 2026-12-12)
  "scripts/sandbox-run.mjs": 2070,
  "scripts/harness-sync.mjs": 1767,
});
const SOURCE_DIRS = ["harness", "scripts", ".claude/hooks"];
const SOURCE_RE = /\.(?:mjs|js|cjs|ts)$/;

/** Lines in `text`: a final newline does not start another line. */
export const lineCount = (text) => (text === "" ? 0 : text.split("\n").length - (text.endsWith("\n") ? 1 : 0));

/** Harness source files under `root` over their budget, one message each. */
export function growthBudgetProblems(root, frozen = FROZEN_LINES, cap = LINE_CAP) {
  const problems = [];
  const walk = (dir) => {
    let entries = [];
    try { entries = readdirSync(path.join(root, dir), { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const rel = `${dir}/${e.name}`;
      if (e.isDirectory()) { if (e.name !== "node_modules" && !e.name.startsWith(".")) walk(rel); continue; }
      if (!e.isFile() || !SOURCE_RE.test(e.name)) continue;
      const n = lineCount(readFileSync(path.join(root, rel), "utf8"));
      const limit = frozen[rel] ?? cap;
      if (n > limit) {
        problems.push(frozen[rel] === undefined
          ? `${rel} has ${n} lines, over the ${cap}-line cap: split it`
          : `${rel} has ${n} lines, over its frozen ${limit}: remove code or split the file, or raise the number in scripts/project-rules.mjs with a DECISIONS entry`);
      }
    }
  };
  for (const d of SOURCE_DIRS) walk(d);
  return problems;
}

export function createProjectChecks(ctx) {
  const { read, exists } = ctx;
  return [
    {
      name: "project: harness source files stay within the growth budget (1,500 lines; larger files frozen)",
      run: () => {
        const problems = growthBudgetProblems(ctx.root ?? process.cwd());
        return problems.length > 0 ? problems.join("; ") : null;
      },
    },
    {
      name: "project: GLOSSARY/CONSTRAINTS carry YAML frontmatter and subagents enforce Anti-Rationalization",
      run: () => {
        for (const doc of ["docs/GLOSSARY.md", "docs/CONSTRAINTS.md"]) {
          if (!exists(doc)) return `missing ${doc}`;
          const text = read(doc);
          if (!/^---\r?\n[\s\S]+?\r?\n---\r?\n/.test(text)) {
            return `${doc} is missing YAML frontmatter (--- ... ---)`;
          }
          if (!text.includes("status: active")) {
            return `${doc} frontmatter must include status: active`;
          }
        }
        for (const agentPath of [".agents/agents/flash-worker.md", ".agents/agents/argon-critic.md"]) {
          if (!exists(agentPath)) return `missing ${agentPath}`;
          const text = read(agentPath);
          if (!text.includes("Anti-Rationalization")) {
            return `${agentPath} is missing its Anti-Rationalization Table`;
          }
          if (!text.includes("CLAIM -> EXTRACT -> DOUBT -> RECONCILE -> STOP")) {
            return `${agentPath} is missing CLAIM -> EXTRACT -> DOUBT -> RECONCILE -> STOP`;
          }
        }
        return null;
      },
    },
  ];
}
