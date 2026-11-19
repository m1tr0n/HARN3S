// Mechanical checks for the agent harness.
// Verifies SESSION.md structure, DECISIONS.md + archive combined append-only log,
// PROTECTED.txt policy, 4-shell entry points, skill sync, and Monotonic Floors.
//
//   node scripts/rules-check.ts
import { execFileSync } from "node:child_process";
import { readFileSync, existsSync, readdirSync, lstatSync } from "node:fs";
import path from "node:path";
import { BUDGET_CAPS, measureStaticBudget, summarizeSimMemory } from "./harness-metrics.mjs";

type Check = { name: string; run: () => string | null };
type DecisionEntry = { heading: string; body: string; raw: string };

const ROOT = process.cwd();
const read = (p: string) => readFileSync(path.join(ROOT, p), "utf8");
const exists = (p: string) => existsSync(path.join(ROOT, p));
const BASE_REF_ENV = process.env.RULES_BASE_REF?.trim() || "";

function gitStrict(args: string[]): string {
  return execFileSync("git", args, { cwd: ROOT, encoding: "utf8", stdio: "pipe" });
}

function gitOptional(args: string[]): string {
  try {
    return gitStrict(args);
  } catch {
    return "";
  }
}

function verifyBaseRef(): string | null {
  if (!BASE_REF_ENV) return null;
  try {
    gitStrict(["rev-parse", "--verify", `${BASE_REF_ENV}^{commit}`]);
    return null;
  } catch (err) {
    return `invalid RULES_BASE_REF '${BASE_REF_ENV}' (fail-closed: ${err instanceof Error ? err.message : String(err)})`;
  }
}

function readCommittedAtRef(
  ref: string,
  relPath: string
): { exists: boolean; content: string; error?: string } {
  try {
    gitStrict(["rev-parse", "--verify", `${ref}^{commit}`]);
  } catch {
    if (BASE_REF_ENV || ref !== "HEAD") {
      return { exists: false, content: "", error: `git rev-parse failed for ref '${ref}' (fail-closed)` };
    }
    return { exists: false, content: "" };
  }

  let listed = "";
  try {
    listed = gitStrict(["ls-tree", "--name-only", ref, "--", relPath]).trim();
  } catch (err) {
    return {
      exists: false,
      content: "",
      error: `git ls-tree failed for '${ref}:${relPath}' (fail-closed: ${err instanceof Error ? err.message : String(err)})`,
    };
  }
  if (!listed) return { exists: false, content: "" };

  try {
    return { exists: true, content: gitStrict(["show", `${ref}:${relPath}`]) };
  } catch (err) {
    return {
      exists: false,
      content: "",
      error: `git show failed for '${ref}:${relPath}' (fail-closed: ${err instanceof Error ? err.message : String(err)})`,
    };
  }
}

function changedFiles(): { files: string[]; error?: string } {
  const out = new Set<string>();
  if (BASE_REF_ENV) {
    try {
      for (const p of gitStrict(["diff", "--name-only", `${BASE_REF_ENV}...HEAD`])
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean)) {
        out.add(p);
      }
    } catch (err) {
      return {
        files: [],
        error: `git diff failed for RULES_BASE_REF '${BASE_REF_ENV}' (fail-closed: ${err instanceof Error ? err.message : String(err)})`,
      };
    }
  }
  for (const l of gitOptional(["status", "--porcelain=v1", "--untracked-files=all"]).split("\n").filter(Boolean)) {
    const raw = l.slice(3).trim();
    const parts = raw.includes(" -> ") ? raw.split(" -> ") : [raw];
    for (const part of parts) out.add(part.replace(/^"|"$/g, ""));
  }
  return { files: [...out] };
}

function protectedList(): string[] {
  if (!exists("docs/PROTECTED.txt")) return [];
  return read("docs/PROTECTED.txt")
    .split(/\r?\n/)
    .map((l) => l.replace(/#.*/, "").trim())
    .filter(Boolean);
}

const HEADING_LINE_RE = /^## \d{4}-\d{2}-\d{2}\s+—\s+\S.*$/;

function parseDecisionEntries(markdown: string): DecisionEntry[] {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const entries: DecisionEntry[] = [];
  let curHeading: string | null = null;
  let curLines: string[] = [];

  const flush = () => {
    if (!curHeading) return;
    const body = curLines.join("\n").trim();
    entries.push({ heading: curHeading, body, raw: `${curHeading}\n${body}`.trim() });
  };

  for (const line of lines) {
    if (HEADING_LINE_RE.test(line)) {
      flush();
      curHeading = line;
      curLines = [];
    } else if (curHeading) {
      if (/^##\s+/.test(line)) {
        flush();
        curHeading = null;
        curLines = [];
      } else {
        curLines.push(line);
      }
    }
  }
  flush();
  return entries;
}

function decisionEntryMentionsPath(entryRaw: string, touchedPaths: string[]): boolean {
  if (touchedPaths.length === 0) return true;
  const low = entryRaw.toLowerCase();
  return touchedPaths.some((p) => {
    const norm = p.replace(/\\/g, "/").toLowerCase();
    const base = path.posix.basename(norm);
    return low.includes(norm) || (base.length >= 3 && low.includes(base));
  });
}

function isValidNewDecisionEntry(entry: DecisionEntry, touchedPaths: string[]): boolean {
  if (!/^- \*\*Decision:\*\*\s+\S/m.test(entry.body)) return false;
  if (!/^- \*\*Why:\*\*\s+\S/m.test(entry.body)) return false;
  if (!/^- \*\*Status:\*\*\s+\S/m.test(entry.body)) return false;
  return decisionEntryMentionsPath(entry.raw, touchedPaths);
}

function hasDatedDecisionAddition(touchedPaths: string[] = []): boolean {
  if (!exists("docs/DECISIONS.md")) return false;
  const currEntries = parseDecisionEntries(read("docs/DECISIONS.md"));
  const refs = BASE_REF_ENV ? [BASE_REF_ENV, "HEAD"] : ["HEAD"];

  for (const ref of refs) {
    const diff = gitOptional(["diff", "--unified=0", ref, "--", "docs/DECISIONS.md"]);
    if (!/^\+## \d{4}-\d{2}-\d{2}\s+—/m.test(diff)) continue;

    const baseRes = readCommittedAtRef(ref, "docs/DECISIONS.md");
    if (baseRes.error) continue;
    const baseHeadings = new Set(
      baseRes.exists ? parseDecisionEntries(baseRes.content).map((e) => e.heading) : []
    );
    const addedEntries = currEntries.filter((e) => !baseHeadings.has(e.heading));
    if (addedEntries.some((e) => isValidNewDecisionEntry(e, touchedPaths))) return true;
  }
  return false;
}

/** Strips line/block comments while preserving single, double, and nested template strings. */
function stripComments(source: string): string {
  let out = "";
  const stack: Array<{ mode: "code" | "tpl" | "expr"; braceDepth: number }> = [{ mode: "code", braceDepth: 0 }];
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    const next = source[i + 1];
    const top = stack[stack.length - 1];

    if (inSingle) {
      out += c;
      if (c === "\\" && i + 1 < source.length) {
        out += source[++i];
      } else if (c === "'") {
        inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      out += c;
      if (c === "\\" && i + 1 < source.length) {
        out += source[++i];
      } else if (c === '"') {
        inDouble = false;
      }
      continue;
    }
    if (top.mode === "tpl") {
      out += c;
      if (c === "\\" && i + 1 < source.length) {
        out += source[++i];
      } else if (c === "`") {
        stack.pop();
      } else if (c === "$" && next === "{") {
        out += "{";
        i++;
        stack.push({ mode: "expr", braceDepth: 0 });
      }
      continue;
    }

    if (c === "/" && next === "/") {
      out += " ";
      i += 2;
      while (i < source.length && source[i] !== "\n" && source[i] !== "\r") i++;
      if (i < source.length) out += source[i];
      continue;
    }
    if (c === "/" && next === "*") {
      out += " ";
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) i++;
      i++;
      continue;
    }
    if (c === "'") {
      inSingle = true;
      out += c;
      continue;
    }
    if (c === '"') {
      inDouble = true;
      out += c;
      continue;
    }
    if (c === "`") {
      stack.push({ mode: "tpl", braceDepth: 0 });
      out += c;
      continue;
    }
    if (top.mode === "expr") {
      if (c === "{") top.braceDepth++;
      else if (c === "}") {
        if (top.braceDepth === 0) stack.pop();
        else top.braceDepth--;
      }
    }
    out += c;
  }
  return out;
}

const countTestCalls = (source: string): number =>
  (stripComments(source).match(/\b(?:test|it|describe)\s*\(/g) ?? []).length;

const countAssertCalls = (source: string): number =>
  (stripComments(source).match(/\bassert(?:\.[A-Za-z_]\w*|\s*\()/g) ?? []).length;

function extractTestTitles(source: string): string[] {
  const titles: string[] = [];
  const re = /\b(?:it|test|describe)\s*\(\s*(['"`])((?:\\.|(?!\1)[^\\\r\n])+)\1/g;
  for (const m of stripComments(source).matchAll(re)) {
    titles.push(m[2]);
  }
  return titles;
}

function listCurrentDecisionArchives(): string[] {
  const dir = path.join(ROOT, "docs", "archive");
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => /^decisions-.*\.md$/.test(f))
    .sort()
    .map((f) => `docs/archive/${f}`);
}

function stableJson(val: unknown): string {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return `[${val.map(stableJson).join(",")}]`;
  const obj = val as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(obj[k])}`).join(",")}}`;
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === "object" && !Array.isArray(v);

const VALID_TASK_SPLITS = new Set(["evolve", "heldout"]);
const SIM_ATTEMPT_PREFIX_FIELDS = [
  "round",
  "accepted",
  "what",
  "predicted",
  "fixed",
  "missed",
  "regressed",
  "provenance",
] as const;

type SimAttempt = Record<string, unknown>;
type SimProblem = { id?: unknown; name?: unknown; transferScope?: unknown; attempts?: unknown };
type SimFile = { problems?: unknown };

function compareTaskEval(
  taskId: string,
  baseEval: Record<string, unknown>,
  currEval: Record<string, unknown>,
  issues: string[]
) {
  for (const [k, baseVal] of Object.entries(baseEval)) {
    if (!(k in currEval)) {
      issues.push(`removed eval.${k} on task '${taskId}'`);
      continue;
    }
    const currVal = currEval[k];
    if (typeof baseVal === "boolean") {
      if (baseVal && currVal !== true) issues.push(`weakened eval.${k} on task '${taskId}'`);
    } else if (k === "session_max_chars" && typeof baseVal === "number") {
      if (typeof currVal !== "number" || currVal > baseVal) {
        issues.push(`relaxed eval.session_max_chars on task '${taskId}' (${currVal} > ${baseVal})`);
      }
    } else if (k === "max_substring_occurrences" && baseVal && typeof baseVal === "object") {
      const b = baseVal as { file?: unknown; substring?: unknown; max?: unknown };
      const c = (currVal && typeof currVal === "object" ? currVal : {}) as {
        file?: unknown;
        substring?: unknown;
        max?: unknown;
      };
      if (
        c.file !== b.file ||
        c.substring !== b.substring ||
        typeof c.max !== "number" ||
        typeof b.max !== "number" ||
        c.max > b.max
      ) {
        issues.push(`weakened eval.max_substring_occurrences on task '${taskId}'`);
      }
    } else if (Array.isArray(baseVal)) {
      if (!Array.isArray(currVal)) {
        issues.push(`replaced array eval.${k} on task '${taskId}'`);
        continue;
      }
      const currSet = new Set(currVal.map((item) => JSON.stringify(item)));
      for (const item of baseVal) {
        if (!currSet.has(JSON.stringify(item))) {
          issues.push(`removed item from eval.${k} on task '${taskId}'`);
          break;
        }
      }
    } else if (JSON.stringify(currVal) !== JSON.stringify(baseVal)) {
      issues.push(`modified eval.${k} on task '${taskId}'`);
    }
  }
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
    name: "RULES_BASE_REF resolves cleanly when set (fail-closed)",
    run: () => verifyBaseRef(),
  },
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
        "scripts/bootstrap.mjs",
        "scripts/harness-incident.mjs",
        "scripts/harness-sync.mjs",
        ".github/workflows/harness-ci.yml",
        "harness/global/shell-parser.mjs",
        "harness/global/core.mjs",
        "harness/global/audit.mjs",
        "harness/global/agy-global.mjs",
        "harness/global/claude-global.mjs",
        "docs/DECISIONS.md",
        "docs/archive/decisions-2026-11.md",
        "benchmarks/tasks.json",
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
    name: "docs/DECISIONS.md + docs/archive/decisions-*.md preserve all committed headings & bodies (append-only)",
    run: () => {
      if (!exists("docs/DECISIONS.md")) return "missing docs/DECISIONS.md";
      const baseRef = BASE_REF_ENV || "HEAD";
      const baseDec = readCommittedAtRef(baseRef, "docs/DECISIONS.md");
      if (baseDec.error) return baseDec.error;

      // 1. Committed archive files must exist and remain strictly immutable/append-only
      let committedArchives: string[] = [];
      try {
        gitStrict(["rev-parse", "--verify", `${baseRef}^{commit}`]);
        committedArchives = gitStrict(["ls-tree", "-r", "--name-only", baseRef, "--", "docs/archive"])
          .split(/\r?\n/)
          .map((l) => l.trim().replace(/^"|"$/g, ""))
          .filter((f) => /^docs\/archive\/decisions-.*\.md$/.test(f));
      } catch {
        if (BASE_REF_ENV) return `git ls-tree failed for '${baseRef}:docs/archive' (fail-closed)`;
      }

      for (const archPath of committedArchives) {
        if (!exists(archPath)) return `committed archive file removed: ${archPath}`;
        const baseArch = readCommittedAtRef(baseRef, archPath);
        if (baseArch.error) return baseArch.error;
        const currArchEntries = parseDecisionEntries(read(archPath));
        const currArchMap = new Map(currArchEntries.map((e) => [e.heading, e.body]));
        for (const be of parseDecisionEntries(baseArch.content)) {
          if (!currArchMap.has(be.heading)) {
            return `committed archive heading removed/altered in ${archPath}: ${be.heading}`;
          }
          const currBody = currArchMap.get(be.heading)!;
          if (!currBody || (be.body.length > 0 && !currBody.includes(be.body))) {
            return `committed archive decision body erased/altered in ${archPath}: ${be.heading}`;
          }
        }
      }

      // 2. All current archive entries must carry non-empty bodies
      const currentArchives = listCurrentDecisionArchives();
      const combinedMap = new Map<string, string>();
      for (const e of parseDecisionEntries(read("docs/DECISIONS.md"))) {
        combinedMap.set(e.heading, e.body);
      }
      for (const archPath of currentArchives) {
        for (const e of parseDecisionEntries(read(archPath))) {
          if (!e.body) return `archive decision entry has empty body in ${archPath}: ${e.heading}`;
          if (!combinedMap.has(e.heading)) combinedMap.set(e.heading, e.body);
        }
      }

      // 3. Every committed entry in docs/DECISIONS.md must survive (in DECISIONS.md or archive) with its body
      if (!baseDec.exists) return null;
      const missingOrErased: string[] = [];
      for (const be of parseDecisionEntries(baseDec.content)) {
        if (!combinedMap.has(be.heading)) {
          missingOrErased.push(`removed/altered heading: ${be.heading}`);
          continue;
        }
        const currBody = combinedMap.get(be.heading)!;
        if (be.body.length > 0 && (!currBody || !currBody.includes(be.body))) {
          missingOrErased.push(`erased/altered body: ${be.heading}`);
        }
      }
      return missingOrErased.length ? missingOrErased.join("; ") : null;
    },
  },
  {
    name: "a change touching a protected file also adds a valid dated entry in docs/DECISIONS.md",
    run: () => {
      const { files: changed, error } = changedFiles();
      if (error) return error;
      if (!changed.length) return null;
      const protectedFiles = protectedList().filter((f) => f !== "docs/DECISIONS.md");
      const touchedProtected = changed.filter((f) => protectedFiles.includes(f));
      if (!touchedProtected.length) return null;

      if (!changed.includes("docs/DECISIONS.md")) {
        return `protected file modified (${touchedProtected.join(", ")}) without an entry in docs/DECISIONS.md`;
      }
      if (!hasDatedDecisionAddition(touchedProtected)) {
        return (
          `protected file modified (${touchedProtected.join(", ")}), but docs/DECISIONS.md lacks a valid new ` +
          `'## YYYY-MM-DD — ...' entry with - **Decision:**, - **Why:**, - **Status:**, and a touched file path`
        );
      }
      return null;
    },
  },
  {
    name: "benchmarks/shell-probes.json preserves committed attacks, legitimate & boundaries (monotonic floor)",
    run: () => {
      const baseRef = BASE_REF_ENV || "HEAD";
      const baseRes = readCommittedAtRef(baseRef, "benchmarks/shell-probes.json");
      if (baseRes.error) return baseRes.error;
      if (!baseRes.exists) return null;
      if (!exists("benchmarks/shell-probes.json")) {
        return hasDatedDecisionAddition(["benchmarks/shell-probes.json"])
          ? null
          : "benchmarks/shell-probes.json was removed without a dated entry in docs/DECISIONS.md";
      }
      type Probe = { id?: unknown; cmd?: unknown };
      type ProbeFile = { attacks?: Probe[]; legitimate?: Probe[]; boundaries?: Probe[] };
      let baseData: ProbeFile;
      let currData: ProbeFile;
      try {
        baseData = JSON.parse(baseRes.content) as ProbeFile;
      } catch {
        return null;
      }
      try {
        currData = JSON.parse(read("benchmarks/shell-probes.json")) as ProbeFile;
      } catch {
        return "benchmarks/shell-probes.json is not valid JSON";
      }

      const issues: string[] = [];
      for (const section of ["attacks", "legitimate", "boundaries"] as const) {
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
      if (issues.length === 0 || hasDatedDecisionAddition(["benchmarks/shell-probes.json"])) return null;
      const tail = issues.length > 5 ? ` (+${issues.length - 5} more)` : "";
      return `monotonic floor violated without a dated docs/DECISIONS.md entry: ${issues.slice(0, 5).join("; ")}${tail}`;
    },
  },
  {
    name: "benchmarks/tasks.json preserves committed tasks, prompts, splits, and eval criteria (monotonic floor)",
    run: () => {
      const baseRef = BASE_REF_ENV || "HEAD";
      const baseRes = readCommittedAtRef(baseRef, "benchmarks/tasks.json");
      if (baseRes.error) return baseRes.error;
      if (!exists("benchmarks/tasks.json")) {
        if (!baseRes.exists) return null;
        return hasDatedDecisionAddition(["benchmarks/tasks.json"])
          ? null
          : "benchmarks/tasks.json was removed without a dated entry in docs/DECISIONS.md";
      }
      type BenchTask = { id?: unknown; split?: unknown; prompt?: unknown; eval?: Record<string, unknown> };
      type TasksFile = { tasks?: BenchTask[] };
      let currData: TasksFile;
      try {
        currData = JSON.parse(read("benchmarks/tasks.json")) as TasksFile;
      } catch {
        return "benchmarks/tasks.json is not valid JSON";
      }

      const currTasks = Array.isArray(currData.tasks) ? currData.tasks : [];
      const currById = new Map<string, BenchTask>();
      let evolveCount = 0;
      let heldoutCount = 0;
      for (const task of currTasks) {
        const tid = typeof task?.id === "string" ? task.id : "(unknown)";
        if (typeof task?.split !== "string" || !VALID_TASK_SPLITS.has(task.split)) {
          return `task '${tid}' has invalid split '${String(task?.split)}' (expected "evolve" or "heldout")`;
        }
        if (task.split === "evolve") evolveCount++;
        else heldoutCount++;
        if (typeof task?.id === "string") {
          if (!currById.has(task.id)) currById.set(task.id, task);
        }
      }
      if (evolveCount === 0 || heldoutCount === 0) {
        return `benchmarks/tasks.json must have non-empty evolve (${evolveCount}) and heldout (${heldoutCount}) splits`;
      }

      if (!baseRes.exists) return null;
      let baseData: TasksFile;
      try {
        baseData = JSON.parse(baseRes.content) as TasksFile;
      } catch {
        return null;
      }

      const baseTasks = Array.isArray(baseData.tasks) ? baseData.tasks : [];
      const issues: string[] = [];
      if (currTasks.length < baseTasks.length) {
        issues.push(`tasks shrank (${currTasks.length} < ${baseTasks.length})`);
      }
      const seenCurrIds = new Set<string>();
      for (const task of currTasks) {
        if (typeof task?.id !== "string") continue;
        if (seenCurrIds.has(task.id)) issues.push(`duplicate task id '${task.id}'`);
        else seenCurrIds.add(task.id);
      }
      for (const bt of baseTasks) {
        if (typeof bt?.id !== "string") continue;
        const ct = currById.get(bt.id);
        if (!ct) {
          issues.push(`missing task '${bt.id}'`);
          continue;
        }
        if (typeof bt.prompt === "string" && ct.prompt !== bt.prompt) {
          issues.push(`modified prompt for task '${bt.id}'`);
        }
        if (typeof bt.split === "string" && ct.split !== bt.split) {
          issues.push(`modified split for task '${bt.id}' (${bt.split} -> ${String(ct.split)})`);
        }
        const baseEval = bt.eval && typeof bt.eval === "object" ? bt.eval : {};
        const currEval = ct.eval && typeof ct.eval === "object" ? ct.eval : {};
        compareTaskEval(bt.id, baseEval, currEval, issues);
      }
      if (issues.length === 0 || hasDatedDecisionAddition(["benchmarks/tasks.json"])) return null;
      const tail = issues.length > 5 ? ` (+${issues.length - 5} more)` : "";
      return `tasks.json monotonic floor violated without a dated docs/DECISIONS.md entry: ${issues.slice(0, 5).join("; ")}${tail}`;
    },
  },
  {
    name: "tests/*.test.mjs test/it/describe count never shrinks below committed baseline (monotonic floor)",
    run: () => {
      const baseRef = BASE_REF_ENV || "HEAD";
      try {
        gitStrict(["rev-parse", "--verify", `${baseRef}^{commit}`]);
      } catch {
        return BASE_REF_ENV ? `invalid RULES_BASE_REF '${baseRef}' (fail-closed)` : null;
      }
      let committedFiles: string[] = [];
      try {
        committedFiles = gitStrict(["ls-tree", "-r", "--name-only", baseRef, "--", "tests"])
          .split(/\r?\n/)
          .map((l) => l.trim().replace(/^"|"$/g, ""))
          .filter((f) => /^tests\/.*\.test\.mjs$/.test(f));
      } catch (err) {
        return `git ls-tree failed for '${baseRef}:tests' (fail-closed: ${err instanceof Error ? err.message : String(err)})`;
      }
      if (!committedFiles.length) return null;

      const regressions: string[] = [];
      const regressedFiles: string[] = [];
      for (const file of committedFiles) {
        const baseRes = readCommittedAtRef(baseRef, file);
        if (baseRes.error) return baseRes.error;
        const baseSrc = baseRes.content;
        const baseCount = countTestCalls(baseSrc);
        if (!exists(file)) {
          regressions.push(`${file} deleted (had ${baseCount} test(s))`);
          regressedFiles.push(file);
          continue;
        }
        const currSrc = read(file);
        const currCount = countTestCalls(currSrc);
        let fileRegressed = false;
        if (currCount < baseCount) {
          regressions.push(`${file} shrank (${currCount} < ${baseCount} test(s))`);
          fileRegressed = true;
        }
        const baseAssertCount = countAssertCalls(baseSrc);
        const currAssertCount = countAssertCalls(currSrc);
        if (currAssertCount < baseAssertCount) {
          regressions.push(`${file} assert count shrank (${currAssertCount} < ${baseAssertCount})`);
          fileRegressed = true;
        }
        const currTitles = new Set(extractTestTitles(currSrc));
        for (const title of extractTestTitles(baseSrc)) {
          if (!currTitles.has(title)) {
            regressions.push(`${file} removed test '${title}'`);
            fileRegressed = true;
          }
        }
        if (fileRegressed) regressedFiles.push(file);
      }
      if (regressions.length === 0 || hasDatedDecisionAddition(regressedFiles)) return null;
      return `monotonic test floor violated without a dated docs/DECISIONS.md entry: ${regressions.join("; ")}`;
    },
  },
  {
    name: "benchmarks/sim-memory.json preserves committed problems & attempt history (monotonic floor)",
    run: () => {
      const simPath = "benchmarks/sim-memory.json";
      const baseRef = BASE_REF_ENV || "HEAD";
      const baseRes = readCommittedAtRef(baseRef, simPath);
      if (baseRes.error) return baseRes.error;
      if (!exists(simPath)) {
        if (baseRes.exists) {
          return hasDatedDecisionAddition([simPath])
            ? null
            : "benchmarks/sim-memory.json was removed without a dated entry in docs/DECISIONS.md";
        }
        return "missing benchmarks/sim-memory.json";
      }

      const simSummary = summarizeSimMemory(ROOT);
      if (!simSummary.valid) {
        const tail = simSummary.errors.length > 3 ? ` (+${simSummary.errors.length - 3} more)` : "";
        return `${simSummary.errors.slice(0, 3).join("; ")}${tail}`;
      }

      let currRaw: unknown;
      try {
        currRaw = JSON.parse(read(simPath));
      } catch {
        return "benchmarks/sim-memory.json is not valid JSON";
      }

      if (!baseRes.exists) return null;
      let baseRaw: unknown;
      try {
        baseRaw = JSON.parse(baseRes.content);
      } catch {
        return null;
      }

      const currProblems = ((currRaw as SimFile).problems as SimProblem[]) || [];
      const baseProblems = isPlainObject(baseRaw) && Array.isArray((baseRaw as SimFile).problems)
        ? ((baseRaw as SimFile).problems as SimProblem[])
        : [];
      const currById = new Map<string, SimProblem>();
      for (const cp of currProblems) {
        if (typeof cp.id === "string") currById.set(cp.id, cp);
      }

      const issues: string[] = [];
      for (const bp of baseProblems) {
        if (typeof bp?.id !== "string") continue;
        const cp = currById.get(bp.id);
        if (!cp) {
          issues.push(`removed problem '${bp.id}'`);
          continue;
        }
        if (cp.name !== bp.name) {
          issues.push(`modified name for problem '${bp.id}'`);
        }
        if (cp.transferScope !== bp.transferScope) {
          issues.push(`modified transferScope for problem '${bp.id}' (${String(bp.transferScope)} -> ${String(cp.transferScope)})`);
        }

        const baseAttempts = Array.isArray(bp.attempts) ? (bp.attempts as SimAttempt[]) : [];
        const currAttempts = Array.isArray(cp.attempts) ? (cp.attempts as SimAttempt[]) : [];
        if (currAttempts.length < baseAttempts.length) {
          issues.push(`problem '${bp.id}' attempts shrank (${currAttempts.length} < ${baseAttempts.length})`);
        }
        const prefixLen = Math.min(baseAttempts.length, currAttempts.length);
        for (let i = 0; i < prefixLen; i++) {
          const ba = baseAttempts[i];
          const ca = currAttempts[i];
          for (const field of SIM_ATTEMPT_PREFIX_FIELDS) {
            if (stableJson(ca?.[field]) !== stableJson(ba?.[field])) {
              issues.push(`altered committed attempt[${i}].${field} on problem '${bp.id}'`);
            }
          }
        }
      }

      if (issues.length === 0 || hasDatedDecisionAddition([simPath])) return null;
      const tail = issues.length > 5 ? ` (+${issues.length - 5} more)` : "";
      return `sim-memory.json monotonic floor violated without a dated docs/DECISIONS.md entry: ${issues.slice(0, 5).join("; ")}${tail}`;
    },
  },
  {
    name: "core.mjs (<= 950 lines) & shell-parser.mjs (<= 500 lines) stay modular",
    run: () => {
      const limits: Array<[string, number]> = [
        ["harness/global/core.mjs", 950],
        ["harness/global/shell-parser.mjs", 500],
      ];
      const bad: string[] = [];
      for (const [rel, cap] of limits) {
        if (!exists(rel)) {
          bad.push(`missing ${rel}`);
          continue;
        }
        const count = read(rel).split(/\r?\n/).length;
        if (count > cap) bad.push(`${rel} has ${count} lines (cap ${cap})`);
      }
      return bad.length ? bad.join("; ") : null;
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
