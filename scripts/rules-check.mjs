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

// Agent setup checks, after the safe-anything project's agent rules (MIT): what a pull request can change in the
// agent's own configuration. Invisible or bidirectional characters hide text from a reviewer (a BOM at the start
// is allowed; the zero-width joiner is left out because emoji use it).
const INVISIBLE_RE = /[​‌‎‏‪-‮⁠-⁤⁦-⁩\u{E0000}-\u{E007F}]|(?<!^)﻿/u;
const PIPE_TO_SHELL_RE = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/;
const SECRET_KEY_RE = /(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)/i;
const LOCAL_URL_RE = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i;

// Pressure words, generic boosters and vendor-grounded modern-model anti-patterns
// (DECISIONS "Rule check for pressure words..." & 2026-12-18 "Six-pillar harness hardening"):
// text written for older models that makes current ones over-apply rules, fight native thinking/effort,
// or waste quota on unnecessary subagents. Per-file opt-out: `<!-- rules-check: ignore <id> -->`.
const PRESSURE_RE = /\b(?:MUST|NEVER|ALWAYS|CRITICAL|IMPORTANT|MANDATORY)\b/g;
const PRESSURE_LIMIT = 3;
const BOOSTER_RE = /\bdouble-?check(?:ing)? (?:your|all|every)\w*\b|\bre-?verify (?:before|your|everything)\b|\bthink step[- ]by[- ]step\b|\btake a deep breath\b|\b(?:do not|don't) be lazy\b/gi;
const RULES_IGNORE_RE = /rules-check:[^\S\n]*ignore[^\S\n]+([\w.,-]+(?:[^\S\n]*,?[^\S\n]*[\w.-]+)*)/gi;
const MODERN_INSTRUCTION_RULES = [
  ["forced-cot", /\b(?:show your chain of thought|output your reasoning steps|reveal your thinking)\b/i, "conflicts with native thinking models"],
  ["effort-override", /\b(?:think extra hard|ultrathink|think as hard as possible|(?:do not|don't) (?:think too much|overthink))\b/i, "conflicts with host effort controls"],
  ["delegate-push", /\b(?:always spawn a subagent|always delegate to subagents|never do it yourself,?\s*always spawn)\b/i, "burns quota on trivial single-file edits"],
  ["discourage-tools", /\b(?:do not read the codebase|answer without reading files|(?:do not|don't) use tools unless)\b/i, "causes ungrounded code claims"],
  ["hard-style-limit", /\b(?:reply in under \d+ words|strictly under \d+ words|never exceed \d+ sentences)\b/i, "degrades complex debugging answers"],
  ["absolute-anti-pattern", /\b(?:under no circumstances ever|no exceptions whatsoever)\b/i, "causes over-refusal on modern models"],
];

function ignoredRuleIds(text) {
  const ids = new Set();
  for (const m of String(text ?? "").matchAll(RULES_IGNORE_RE)) {
    for (const part of m[1].split(/[,\s]+/)) if (part.trim()) ids.add(part.trim().toLowerCase());
  }
  return ids;
}

/**
 * Agent instruction files under `root` (Markdown an agent loads) that shout, carry a generic booster,
 * or include modern-model anti-patterns, one line each; code blocks and inline code are left out.
 */
export function instructionBoosters(root = ROOT) {
  const files = [];
  const walk = (dir) => {
    let entries = [];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const abs = path.join(dir, e.name);
      if (e.isDirectory()) { if (e.name !== ".observations" && e.name !== "node_modules") walk(abs); } // symlinks are neither
      else if (e.isFile() && /\.(?:md|mdc)$/i.test(e.name)) files.push(abs);
    }
  };
  for (const d of [".claude", ".agents", ".cursor", ".codex"]) walk(path.join(root, d));
  for (const f of ["AGENTS.md", "CLAUDE.md", "GEMINI.md"]) if (existsSync(path.join(root, f))) files.push(path.join(root, f));
  const problems = [];
  for (const abs of files) {
    let text = "";
    try { text = readFileSync(abs, "utf8"); } catch { continue; }
    const ignored = ignoredRuleIds(text);
    const prose = text.replace(/<!--[\s\S]*?-->/g, "").replace(/```[\s\S]*?```/g, "").replace(/`[^`\n]*`/g, "");
    const rel = path.relative(root, abs).split(path.sep).join("/");
    const caps = prose.match(PRESSURE_RE) ?? [];
    if (caps.length >= PRESSURE_LIMIT && !ignored.has("pressure-caps")) {
      problems.push(`${rel} has ${caps.length} all-caps pressure words (${[...new Set(caps)].join(", ")}): state each rule once at normal volume with its reason`);
    }
    if (!ignored.has("legacy-booster")) {
      for (const m of new Set((prose.match(BOOSTER_RE) ?? []).map((s) => s.toLowerCase()))) problems.push(`${rel} says "${m}": name the specific check instead`);
    }
    for (const [id, re, why] of MODERN_INSTRUCTION_RULES) {
      if (ignored.has(id)) continue;
      const hit = re.exec(prose);
      if (hit) problems.push(`${rel} [${id}] says "${hit[0]}": ${why}`);
    }
  }
  return problems;
}

/**
 * Verifies `docs/CLAIMS.md` when present: every cited repo path (`scripts/`, `harness/`, `tests/`,
 * `.claude/hooks/`, `docs/`) exists, every cited `npm run <script>` exists in `package.json`, and
 * the harness package itself keeps zero runtime `dependencies` (DECISIONS 2026-12-18).
 */
export function claimsIntegrityProblems(root = ROOT) {
  const claimsPath = path.join(root, "docs", "CLAIMS.md");
  if (!existsSync(claimsPath)) return [];
  const text = readFileSync(claimsPath, "utf8");
  const problems = [];
  const pkgPath = path.join(root, "package.json");
  let pkg = null;
  if (existsSync(pkgPath)) {
    try { pkg = JSON.parse(readFileSync(pkgPath, "utf8")); } catch { return ["invalid package.json"]; }
  }
  if (pkg?.name === "universal-oo-harness" && pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
    problems.push(`docs/CLAIMS.md claims zero runtime dependencies, but package.json has ${Object.keys(pkg.dependencies).length}`);
  }
  const pathRe = /`((?:scripts|harness|tests|docs|\.claude\/hooks)\/[A-Za-z0-9._/-]+\.(?:mjs|ts|md|txt|json))`/g;
  for (const m of text.matchAll(pathRe)) {
    if (!existsSync(path.join(root, m[1]))) problems.push(`docs/CLAIMS.md cites missing path ${m[1]}`);
  }
  if (pkg?.scripts) {
    const npmRe = /`npm run ([a-zA-Z0-9:_-]+)`/g;
    for (const m of text.matchAll(npmRe)) {
      if (!(m[1] in pkg.scripts)) problems.push(`docs/CLAIMS.md cites missing npm script '${m[1]}'`);
    }
  }
  return [...new Set(problems)];
}

/** Problems in the agent configuration under `root`, one line each; empty when it is clean. */
export function agentConfigProblems(root = ROOT) {
  const problems = [];
  const files = [];
  const rel = (abs) => path.relative(root, abs).split(path.sep).join("/");
  const walk = (dir) => {
    let entries = [];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const abs = path.join(dir, e.name);
      if (e.isDirectory()) { if (e.name !== ".observations" && e.name !== "node_modules") walk(abs); } // symlinks are neither
      else if (e.isFile() && /\.(?:md|mdc|json|toml)$/i.test(e.name)) files.push(abs);
    }
  };
  for (const d of [".claude", ".agents", ".cursor", ".codex"]) walk(path.join(root, d));
  for (const f of ["AGENTS.md", "CLAUDE.md", "GEMINI.md", ".mcp.json"]) if (existsSync(path.join(root, f))) files.push(path.join(root, f));
  for (const abs of files) {
    let text = "";
    try { text = readFileSync(abs, "utf8"); } catch { continue; }
    if (INVISIBLE_RE.test(text)) problems.push(`${rel(abs)} holds an invisible or bidirectional Unicode character`);
    if (/\/skills\/|\/commands\//.test(`/${rel(abs)}`) && PIPE_TO_SHELL_RE.test(text)) problems.push(`${rel(abs)} pipes a download into a shell`);
  }
  const json = (p) => { try { return JSON.parse(readFileSync(path.join(root, p), "utf8")); } catch { return null; } };
  const settings = existsSync(path.join(root, ".claude/settings.json")) ? json(".claude/settings.json") : null;
  if (settings) {
    const perms = settings.permissions ?? {};
    if (perms.defaultMode === "bypassPermissions") problems.push(".claude/settings.json sets permissions.defaultMode to bypassPermissions");
    if ((perms.allow ?? []).some((a) => /^Bash(?:\((?:\*|\*:\*)?\))?$/.test(String(a).trim()))) problems.push(".claude/settings.json allows every Bash command");
    if (settings.enableAllProjectMcpServers === true) problems.push(".claude/settings.json enables every project MCP server without a prompt");
    for (const groups of Object.values(settings.hooks ?? {})) {
      for (const g of Array.isArray(groups) ? groups : []) {
        for (const h of g?.hooks ?? []) if (PIPE_TO_SHELL_RE.test(String(h?.command ?? ""))) problems.push(".claude/settings.json has a hook that pipes a download into a shell");
      }
    }
  }
  const mcp = existsSync(path.join(root, ".mcp.json")) ? json(".mcp.json") : null;
  for (const [name, s] of Object.entries(mcp?.mcpServers ?? {})) {
    const args = (s?.args ?? []).map(String);
    if (/(?:^|[\\/])npx(?:\.cmd)?$/i.test(String(s?.command ?? "")) && args.some((a) => a === "-y" || a === "--yes")) {
      const pkg = args.find((a) => !a.startsWith("-"));
      if (pkg && !/^(?:@[^/]+\/)?[^@/]+@\S+$/.test(pkg)) problems.push(`.mcp.json server ${name} runs \`npx -y ${pkg}\` without a pinned version`);
    }
    for (const [k, v] of Object.entries(s?.env ?? {})) {
      if (SECRET_KEY_RE.test(k) && typeof v === "string" && v && !/^\$\{?[A-Za-z_]/.test(v)) problems.push(`.mcp.json server ${name} holds a plaintext value for ${k}; use \${${k}}`);
    }
    if (typeof s?.url === "string" && /^http:\/\//i.test(s.url) && !LOCAL_URL_RE.test(s.url)) problems.push(`.mcp.json server ${name} uses an unencrypted http:// URL`);
  }
  return problems;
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
      // A commit-time rule: SESSION.md is updated at the end of the work, so `--phase edit` (the
      // after-docs hook) skips it instead of reporting it after every edit (DECISIONS 2026-12-11).
      phase: "commit",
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
      // A commit-time rule: at edit time guard-docs refuses a protected write without a pending
      // entry, so after-docs need not pay for a full `git status` (DECISIONS 2026-12-12).
      phase: "commit",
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
        if (protectedList().length === 0) return "docs/PROTECTED.txt lists no paths (audit F32)";
        // Per-user files are protected when present but need not exist (audit F21).
        const mayBeAbsent = new Set([".claude/settings.local.json", "scripts/project-rules.ts"]);
        const missing = protectedList().filter((p) => !exists(p) && !mayBeAbsent.has(p));
        return missing.length ? `listed but absent: ${missing.join(", ")}` : null;
      },
    },
    {
      // DECISIONS 2026-12-07: CODEOWNERS, where a project keeps one, names every protected path.
      name: "CODEOWNERS names every protected path",
      run: () => {
        const owners = ".github/CODEOWNERS";
        if (!exists(owners) || !exists("docs/PROTECTED.txt")) return null;
        const named = new Set(read(owners).split(/\r?\n/).map((l) => l.replace(/#.*$/, "").trim().split(/\s+/)[0])
          .filter(Boolean).map((p) => p.replace(/^\//, "")));
        const missing = protectedList().filter((p) => !named.has(p));
        return missing.length ? `${owners} misses: ${missing.join(", ")}` : null;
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
        // YAML comments do not run anything, so they do not count (phase 1B review).
        const s = read(wf).split(/\r?\n/).map((l) => l.replace(/(^|\s)#.*$/, "")).join("\n");
        if (!s.includes("rules:check") && !s.includes("rules-check.mjs")) {
          return "the workflow no longer runs rules:check";
        }
        const hasPkg = exists("package.json");
        // Audit F16: a root package.json wins over a lone requirements.txt, as in adopt's stack detection.
        const hasPython = exists("backend/tests") || exists("pyproject.toml") || exists("setup.py") ||
          (exists("requirements.txt") && !hasPkg);
        let hasPkgTest = false;
        if (hasPkg) {
          try {
            hasPkgTest = Boolean(JSON.parse(read("package.json"))?.scripts?.test);
          } catch {}
        }
        // `node scripts/verify.mjs --full` runs the test script among its checks; trusted only when the
        // project protects it. Not `npm run verify`: that runs package.json's unprotected entry.
        const runsVerify = /^\s*(?:-\s*)?run:\s*node\s+scripts\/verify\.mjs(?=\s)[^\n]*\s--full\b/m.test(s) && protectedList().includes("scripts/verify.mjs");
        if (hasPkgTest && !runsVerify && !s.includes("npm test") && !s.includes("node --test")) {
          return "the workflow no longer runs npm test";
        }
        if (hasPython && !s.includes("pytest")) {
          return "the workflow no longer runs pytest";
        }
        // Audit F14: `harness:test-placeholder` is the visible stand-in adopt writes for a project with no suite yet.
        if (!hasPkgTest && !hasPython && !/(?:npm test|node --test|pytest|go test|cargo test|flutter test|harness:test-placeholder)/.test(s)) {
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
      name: "agent setup: no hidden characters, permission bypass, unpinned or plaintext MCP servers, or download-to-shell",
      run: () => {
        const problems = agentConfigProblems(root);
        return problems.length > 0 ? problems.slice(0, 8).join("; ") : null;
      },
    },
    {
      name: "agent instructions: no dense all-caps pressure words or generic boosters",
      run: () => {
        const problems = instructionBoosters(root);
        return problems.length > 0 ? problems.slice(0, 8).join("; ") : null;
      },
    },
    {
      name: "package.json version matches harness/global/VERSION",
      run: () => {
        if (!exists("package.json") || !exists("harness/global/VERSION")) return null;
        let pkg;
        try { pkg = JSON.parse(read("package.json")); } catch { return "package.json does not parse"; }
        // Adopted projects get VERSION too but keep their own package version: check the harness only.
        if (pkg?.name !== "universal-oo-harness" || pkg.version === undefined) return null;
        const pkgVersion = pkg.version;
        const harnessVersion = read("harness/global/VERSION").trim();
        return pkgVersion === harnessVersion ? null : `package.json says ${pkgVersion}, harness/global/VERSION says ${harnessVersion}`;
      },
    },
    {
      name: "CLAIMS.md references only existing files and npm scripts, with zero runtime dependencies",
      run: () => {
        const problems = claimsIntegrityProblems(root);
        return problems.length > 0 ? problems.slice(0, 8).join("; ") : null;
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

/** The universal and project checks for `root`; `phase: "edit"` leaves out the commit-time ones. */
export async function prepareChecks(root = ROOT, { phase = "all" } = {}) {
  const wsRoot = path.resolve(root);
  const universal = wsRoot === path.resolve(ROOT) ? UNIVERSAL_CHECKS : createUniversalChecks(wsRoot);
  const project = await loadProjectChecks(wsRoot);
  return [...universal, ...project].filter((c) => phase !== "edit" || c.phase !== "commit");
}

/** The checks that fail, as `{ name, error }`, without printing anything (the after-docs hook). */
export function failingOf(checks) {
  const failing = [];
  for (const check of checks) {
    let result;
    try {
      result = check.run();
    } catch (e) {
      result = "check could not run: " + String(e).slice(0, 120);
    }
    if (result !== null) failing.push({ name: check.name, error: result });
  }
  return failing;
}

export async function runAllChecks(root = ROOT, { json = false, phase = "all" } = {}) {
  const wsRoot = path.resolve(root);
  const universal = wsRoot === path.resolve(ROOT) ? UNIVERSAL_CHECKS : createUniversalChecks(wsRoot);
  const project = await loadProjectChecks(wsRoot);
  // `phase: "edit"` (after one file edit) leaves out the checks marked `phase: "commit"`.
  const checks = [...universal, ...project].filter((c) => phase !== "edit" || c.phase !== "commit");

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

const isCliEntry = import.meta.main ?? Boolean(
  process.argv[1] &&
    (process.platform === "win32"
      ? path.resolve(fileURLToPath(import.meta.url)).toLowerCase() === path.resolve(process.argv[1]).toLowerCase()
      : path.resolve(fileURLToPath(import.meta.url)) === path.resolve(process.argv[1]))
);

if (isCliEntry) {
  const argv = process.argv.slice(2);
  const rootIdx = argv.indexOf("--root");
  const cliRoot = rootIdx !== -1 && rootIdx + 1 < argv.length ? path.resolve(argv[rootIdx + 1]) : ROOT;
  const phaseIdx = argv.indexOf("--phase");
  const phase = phaseIdx !== -1 && argv[phaseIdx + 1] === "edit" ? "edit" : "all";
  const { failed } = await runAllChecks(cliRoot, { json: argv.includes("--json"), phase });
  if (failed > 0) process.exit(1);
}
