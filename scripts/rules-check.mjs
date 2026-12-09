#!/usr/bin/env node
// Zero-dependency Universal mechanical checks for Universal OO-Harness v5.5 (OCP/SRP).
// Domain-specific checks live in `scripts/project-rules.mjs` (or `.ts`) and are loaded dynamically if present.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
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
          ...(exists(".claude/hooks/guard-mcp.mjs") ? [".claude/hooks/guard-mcp.mjs"] : []),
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
      name: "skills-lock.json digests match every skill SKILL.md",
      run: () => {
        const skillsDir = path.join(root, ".agents", "skills");
        if (!exists("skills-lock.json") || !existsSync(skillsDir)) return null;
        let lock;
        try { lock = JSON.parse(read("skills-lock.json")); } catch { return "skills-lock.json does not parse"; }
        if (!lock?.digests || typeof lock.digests !== "object" || Array.isArray(lock.digests)) {
          return "skills-lock.json is missing the SHA-256 \"digests\" map (run `node scripts/link-agent-skills.mjs --update-lock`)";
        }
        const onDisk = readdirSync(skillsDir)
          .filter((name) => {
            const from = path.join(skillsDir, name);
            return !lstatSync(from).isSymbolicLink() && existsSync(path.join(from, "SKILL.md"));
          })
          .sort();
        const problems = [];
        for (const name of onDisk) {
          const expected = lock.digests[name];
          if (typeof expected !== "string" || !/^[0-9a-f]{64}$/.test(expected)) {
            problems.push(`missing SHA-256 digest for '${name}'`);
            continue;
          }
          const normalized = read(`.agents/skills/${name}/SKILL.md`).replace(/\r\n/g, "\n");
          const actual = createHash("sha256").update(normalized, "utf8").digest("hex");
          if (actual !== expected) {
            problems.push(`.agents/skills/${name}/SKILL.md digest mismatch`);
          }
        }
        for (const locked of Object.keys(lock.digests)) {
          if (!onDisk.includes(locked)) problems.push(`digest listed for missing skill '${locked}'`);
        }
        return problems.length ? problems.join("; ") : null;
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
  const { failed } = await runAllChecks(cliRoot, { json: argv.includes("--json") });
  if (failed > 0) process.exit(1);
}
