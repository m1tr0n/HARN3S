#!/usr/bin/env node
// Zero-Dependency 1-Command Project Onboarding & Stack Detector (Universal OO-Harness v5.5).
//
// Detects project stack (python, node, go, rust, flutter, generic), discovers existing
// plan/spec files, deploys the universal guard/hook/script layer and sterile templates
// without overwriting existing domain docs, merges missing package.json harness scripts,
// verifies hooks & rules, and outputs an Agent Tailoring Manifest JSON.
//
// Usage:
//   node scripts/adopt.mjs [--target <dir>] [--source <repo>] [--bootstrap-global] [--stack auto|python|node|go|rust|flutter|generic] [--force-templates] [--json]
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CORE_URL = existsSync(new URL("./core.mjs", import.meta.url))
  ? new URL("./core.mjs", import.meta.url)
  : new URL("../harness/global/core.mjs", import.meta.url);
const SYNC_URL = new URL("./harness-sync.mjs", import.meta.url);
const { HOME, writeAtomicText } = await import(CORE_URL);
const { PROJECT_SCRIPTS, UNIVERSAL_SKILLS, resolveRepoDir } = await import(SYNC_URL);

const defaultHarnessHome = () => process.env.AGENT_HARNESS_HOME || HOME || path.join(os.homedir(), ".agent-harness");

function resolveSourceRepo(explicitSource = null) {
  if (explicitSource) return path.resolve(explicitSource);
  const parent = path.resolve(HERE, "..");
  if (existsSync(path.join(parent, "harness", "templates"))) return parent;
  const resolved = resolveRepoDir(null, defaultHarnessHome(), { allowCwdFallback: false });
  if (resolved && existsSync(path.join(resolved, "harness", "templates"))) return resolved;
  return parent;
}

export function detectProjectStack(targetDir, overrideStack = "auto") {
  const target = path.resolve(targetDir);
  const exists = (rel) => existsSync(path.join(target, rel));
  const manifests = [];
  for (const m of ["pyproject.toml", "requirements.txt", "setup.py", "Pipfile", "package.json", "go.mod", "Cargo.toml", "pubspec.yaml"]) {
    if (exists(m)) manifests.push(m);
  }

  let stack = String(overrideStack || "auto").toLowerCase();
  if (stack === "auto") {
    if (exists("pyproject.toml") || exists("requirements.txt") || exists("setup.py") || exists("Pipfile")) stack = "python";
    else if (exists("package.json")) stack = "node";
    else if (exists("go.mod")) stack = "go";
    else if (exists("Cargo.toml")) stack = "rust";
    else if (exists("pubspec.yaml")) stack = "flutter";
    else stack = "generic";
  }

  if (stack === "python") {
    return {
      stack,
      manifests,
      stackSummary: "Python (detected via " + (manifests.filter((m) => /py|req|pip/i.test(m)).join(", ") || "python") + ")",
      commands: { test: "pytest", lint: "ruff check .", typecheck: "mypy ." },
    };
  }
  if (stack === "node") {
    let testCmd = "npm test";
    let lintCmd = null;
    try {
      const pkg = JSON.parse(readFileSync(path.join(target, "package.json"), "utf8"));
      if (pkg?.scripts?.lint) lintCmd = "npm run lint";
      if (!pkg?.scripts?.test) testCmd = "node --test";
    } catch {}
    return {
      stack,
      manifests,
      stackSummary: "Node.js / TypeScript (detected via package.json)",
      commands: { test: testCmd, lint: lintCmd, typecheck: exists("tsconfig.json") ? "npx tsc --noEmit" : null },
    };
  }
  if (stack === "go") {
    return {
      stack,
      manifests,
      stackSummary: "Go (detected via go.mod)",
      commands: { test: "go test ./...", lint: "go vet ./...", typecheck: "go build ./..." },
    };
  }
  if (stack === "rust") {
    return {
      stack,
      manifests,
      stackSummary: "Rust (detected via Cargo.toml)",
      commands: { test: "cargo test", lint: "cargo clippy", typecheck: "cargo check" },
    };
  }
  if (stack === "flutter") {
    return {
      stack,
      manifests,
      stackSummary: "Flutter / Dart (detected via pubspec.yaml)",
      commands: { test: "flutter test", lint: "flutter analyze", typecheck: null },
    };
  }
  return {
    stack: "generic",
    manifests,
    stackSummary: "Generic repository (customize stack & verification commands in AGENTS.md)",
    commands: { test: "node scripts/ab-benchmark.mjs --redteam", lint: null, typecheck: null },
  };
}

export function discoverProjectSpecs(targetDir) {
  const target = path.resolve(targetDir);
  const found = [];
  const rootSpecNames = new Set(["plan.md", "spec.md", "readme.md", "architecture.md", "prd.md", "design.md"]);
  try {
    for (const entry of readdirSync(target, { withFileTypes: true })) {
      if (entry.isFile() && rootSpecNames.has(entry.name.toLowerCase())) {
        found.push(entry.name);
      }
    }
  } catch {}
  const docsDir = path.join(target, "docs");
  if (existsSync(docsDir)) {
    try {
      for (const entry of readdirSync(docsDir, { withFileTypes: true })) {
        if (entry.isFile() && entry.name.toLowerCase().endsWith(".md")) {
          found.push(`docs/${entry.name}`);
        }
      }
    } catch {}
  }
  return [...new Set(found)].sort();
}

function buildStackCiWorkflow(stackInfo) {
  const steps = [
    "      - uses: actions/checkout@v4",
    "        with:",
    "          fetch-depth: 0",
    "      - uses: actions/setup-node@v4",
    "        with:",
    "          node-version: 24",
  ];
  if (stackInfo.stack === "python") {
    steps.push(
      "      - uses: actions/setup-python@v5",
      "        with:",
      '          python-version: "3.11"',
      "      - run: node scripts/rules-check.mjs",
      "      - run: node scripts/floor-guard.mjs",
      "      - run: pip install pytest && pytest"
    );
  } else if (stackInfo.stack === "node") {
    steps.push(
      "      - run: if [ -f package-lock.json ]; then npm ci; fi",
      "      - run: npm run rules:check",
      "      - run: node scripts/floor-guard.mjs",
      "      - run: npm test"
    );
  } else if (stackInfo.stack === "go") {
    steps.push(
      "      - uses: actions/setup-go@v5",
      "        with:",
      '          go-version: "1.23"',
      "      - run: node scripts/rules-check.mjs",
      "      - run: node scripts/floor-guard.mjs",
      "      - run: go test ./..."
    );
  } else if (stackInfo.stack === "rust") {
    steps.push(
      "      - run: node scripts/rules-check.mjs",
      "      - run: node scripts/floor-guard.mjs",
      "      - run: cargo test"
    );
  } else if (stackInfo.stack === "flutter") {
    steps.push(
      "      - run: node scripts/rules-check.mjs",
      "      - run: node scripts/floor-guard.mjs",
      "      - run: flutter test"
    );
  } else {
    steps.push(
      "      - run: node scripts/rules-check.mjs",
      "      - run: node scripts/floor-guard.mjs",
      "      - run: node scripts/ab-benchmark.mjs --redteam"
    );
  }
  return [
    "name: CI",
    "",
    "on:",
    "  push:",
    "    branches: [main, master]",
    "  pull_request:",
    "",
    "jobs:",
    "  verify:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    ...steps,
    "",
  ].join("\n");
}

function renderTemplate(raw, vars) {
  let out = raw;
  for (const [key, val] of Object.entries(vars)) {
    out = out.split(`{{${key}}}`).join(String(val ?? ""));
  }
  return out;
}

export async function adoptProject({
  targetDir = process.cwd(),
  sourceRepo = null,
  bootstrapGlobal = false,
  stack = "auto",
  forceTemplates = false,
} = {}) {
  const target = path.resolve(targetDir);
  const srcRoot = resolveSourceRepo(sourceRepo);
  const templatesDir = path.join(srcRoot, "harness", "templates");
  if (!existsSync(templatesDir)) {
    return { ok: false, reason: `harness/templates not found in sourceRepo: ${srcRoot}` };
  }

  mkdirSync(target, { recursive: true });
  const discoveredSpecs = discoverProjectSpecs(target);
  const stackInfo = detectProjectStack(target, stack);
  const today = new Date().toISOString().slice(0, 10);
  const templateVars = {
    DATE: today,
    STACK_SUMMARY: stackInfo.stackSummary,
    TEST_COMMAND: stackInfo.commands.test,
  };

  let bootstrapResult = null;
  if (bootstrapGlobal) {
    const { bootstrapHarness } = await import(pathToFileURL(path.join(srcRoot, "scripts", "bootstrap.mjs")).href);
    bootstrapResult = bootstrapHarness({ localDir: srcRoot });
    if (!bootstrapResult?.ok) {
      return {
        ok: false,
        reason: `bootstrap-global failed: ${bootstrapResult?.reason || "unknown"}`,
        bootstrapResult,
      };
    }
  }

  let gitInitialized = false;
  if (!existsSync(path.join(target, ".git"))) {
    const initRes = spawnSync("git", ["init", "-b", "main"], { cwd: target, encoding: "utf8", stdio: "pipe" });
    if (initRes.status !== 0) {
      execFileSync("git", ["init"], { cwd: target, stdio: "pipe" });
    }
    try {
      execFileSync("git", ["config", "core.hooksPath", ".githooks"], { cwd: target, stdio: "pipe" });
    } catch {}
    gitInitialized = true;
  }

  const copied = [];
  const scaffolded = [];
  const preserved = [];
  const backedUp = [];
  const realTarget = realpathSync.native(target);
  const sameCase = (p) => (process.platform === "win32" ? p.toLowerCase() : p);
  const insideTarget = (p) => {
    const rel = path.relative(sameCase(realTarget), sameCase(p));
    return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
  };
  /** Resolves a target-relative destination, refusing symlinks/junctions on the way and any escape from target. */
  const safeDst = (dstRel) => {
    const segs = String(dstRel).split(/[\\/]+/).filter(Boolean);
    if (segs.some((s) => s === "..")) throw new Error(`adopt: refusing destination outside target: ${dstRel}`);
    let cur = target;
    for (const seg of segs) {
      cur = path.join(cur, seg);
      let st = null;
      try { st = lstatSync(cur); } catch { break; }
      if (st.isSymbolicLink()) throw new Error(`adopt: refusing to write through symlink/junction: ${path.relative(target, cur)}`);
      if (!insideTarget(realpathSync.native(cur))) throw new Error(`adopt: destination escapes target: ${dstRel}`);
    }
    return path.join(target, ...segs);
  };
  /** Keeps a one-time `<file>.pre-harness.bak` of a non-identical, pre-existing file before the harness overwrites it. */
  const backupIfForeign = (dstRel, dstAbs, nextContent) => {
    try {
      const cur = readFileSync(dstAbs);
      if (Buffer.compare(cur, Buffer.from(nextContent)) === 0) return;
      const bakAbs = safeDst(`${dstRel}.pre-harness.bak`);
      if (!existsSync(bakAbs)) {
        copyFileSync(dstAbs, bakAbs);
        backedUp.push(`${dstRel}.pre-harness.bak`);
      }
    } catch (err) {
      if (/^adopt:/.test(String(err?.message))) throw err;
    }
  };

  const listMjs = (relDir) => {
    const dir = path.join(srcRoot, relDir);
    if (!existsSync(dir)) return [];
    return readdirSync(dir)
      .filter((f) => f.endsWith(".mjs"))
      .sort()
      .map((f) => `${relDir}/${f}`);
  };

  const copyFileRel = (srcAbs, dstRel, { overwrite = false, render = false } = {}) => {
    const dstAbs = safeDst(dstRel);
    if (!existsSync(srcAbs)) return;
    if (path.resolve(srcAbs) === path.resolve(dstAbs)) {
      preserved.push(dstRel);
      return;
    }
    if (!overwrite && existsSync(dstAbs)) {
      preserved.push(dstRel);
      return;
    }
    mkdirSync(path.dirname(dstAbs), { recursive: true });
    const content = render ? renderTemplate(readFileSync(srcAbs, "utf8"), templateVars) : readFileSync(srcAbs);
    if (overwrite && existsSync(dstAbs)) backupIfForeign(dstRel, dstAbs, content);
    if (render) {
      writeAtomicText(dstAbs, content, 0o644);
    } else {
      copyFileSync(srcAbs, dstAbs);
    }
    if (overwrite) copied.push(dstRel);
    else scaffolded.push(dstRel);
  };

  // 1. Executable harness layer (ordered: harness/global -> scripts -> .claude/hooks -> routing -> skills)
  for (const rel of listMjs("harness/global")) {
    copyFileRel(path.join(srcRoot, rel), rel, { overwrite: true });
  }
  for (const scriptName of PROJECT_SCRIPTS) {
    const rel = `scripts/${scriptName}`;
    copyFileRel(path.join(srcRoot, rel), rel, { overwrite: true });
  }
  for (const rel of listMjs(".claude/hooks")) {
    copyFileRel(path.join(srcRoot, rel), rel, { overwrite: true });
  }
  copyFileRel(path.join(templatesDir, "rules", "model-routing.md"), ".agents/rules/model-routing.md", {
    overwrite: true,
  });
  copyFileRel(path.join(srcRoot, ".githooks", "pre-commit"), ".githooks/pre-commit", { overwrite: true });

  for (const skill of UNIVERSAL_SKILLS) {
    const rel = `.agents/skills/${skill}`;
    const srcSkill = path.join(srcRoot, rel);
    const dstSkill = safeDst(rel);
    if (!existsSync(srcSkill)) continue;
    if (path.resolve(srcSkill) !== path.resolve(dstSkill)) {
      const srcSkillMd = path.join(srcSkill, "SKILL.md"), dstSkillMd = path.join(dstSkill, "SKILL.md");
      const identical = existsSync(srcSkillMd) && existsSync(dstSkillMd) &&
        Buffer.compare(readFileSync(srcSkillMd), readFileSync(dstSkillMd)) === 0;
      if (existsSync(dstSkill) && !identical) {
        const bakRel = `.harness-backup/${rel}`, bakAbs = safeDst(bakRel);
        if (!existsSync(bakAbs)) {
          mkdirSync(path.dirname(bakAbs), { recursive: true });
          cpSync(dstSkill, bakAbs, { recursive: true, dereference: false });
          backedUp.push(bakRel);
        }
      }
      mkdirSync(path.dirname(dstSkill), { recursive: true });
      cpSync(srcSkill, dstSkill, { recursive: true, dereference: true, force: true });
      copied.push(rel);
    }
  }

  // 2. Sterile governance docs, subagents & shell configs (never overwrite existing project docs unless forceTemplates)
  const templatePairs = [
    [path.join(templatesDir, "AGENTS.md"), "AGENTS.md", true],
    [path.join(templatesDir, "CLAUDE.md"), "CLAUDE.md", false],
    [path.join(templatesDir, "GEMINI.md"), "GEMINI.md", false],
    [path.join(srcRoot, "ADOPT.md"), "ADOPT.md", false],
    [path.join(templatesDir, "harness.mdc"), ".cursor/rules/harness.mdc", false],
    [path.join(templatesDir, "docs", "MODEL-RULES.md"), "docs/MODEL-RULES.md", false],
    [path.join(templatesDir, "docs", "CODING-STANDARDS.md"), "docs/CODING-STANDARDS.md", false],
    [path.join(templatesDir, "docs", "GLOSSARY.md"), "docs/GLOSSARY.md", false],
    [path.join(templatesDir, "docs", "CONSTRAINTS.md"), "docs/CONSTRAINTS.md", false],
    [path.join(templatesDir, "docs", "DECISIONS.md"), "docs/DECISIONS.md", true],
    [path.join(templatesDir, "docs", "SESSION.md"), "docs/SESSION.md", true],
    [path.join(templatesDir, "docs", "CHANGELOG.md"), "docs/CHANGELOG.md", true],
    [path.join(templatesDir, "docs", "BACKLOG.md"), "docs/BACKLOG.md", false],
    [path.join(templatesDir, "docs", "INCIDENTS.md"), "docs/INCIDENTS.md", false],
    [path.join(templatesDir, "docs", "PROTECTED.txt"), "docs/PROTECTED.txt", false],
    [path.join(templatesDir, "agents", "flash-explorer.md"), ".agents/agents/flash-explorer.md", false],
    [path.join(templatesDir, "agents", "flash-worker.md"), ".agents/agents/flash-worker.md", false],
    [path.join(templatesDir, "agents", "argon-critic.md"), ".agents/agents/argon-critic.md", false],
    [path.join(templatesDir, "hooks.json"), ".agents/hooks.json", false],
    [path.join(templatesDir, "claude-settings.json"), ".claude/settings.json", false],
    [path.join(srcRoot, "zcode.json"), "zcode.json", false],
    [path.join(templatesDir, "skills-lock.json"), "skills-lock.json", false],
    [path.join(srcRoot, ".gitignore"), ".gitignore", false],
    [path.join(srcRoot, ".gitattributes"), ".gitattributes", false],
  ];

  for (const [srcAbs, dstRel, render] of templatePairs) {
    copyFileRel(srcAbs, dstRel, { overwrite: forceTemplates, render });
  }

  // Ensure an existing project .gitignore ignores local harness spool, skill junctions, and adoption backups
  if (preserved.includes(".gitignore")) {
    const giAbs = safeDst(".gitignore");
    if (existsSync(giAbs)) {
      const curGi = readFileSync(giAbs, "utf8");
      const existingLines = new Set(curGi.split(/\r?\n/).map((l) => l.trim()));
      const requiredIgnores = [
        ".claude/hooks/.observations/",
        ".claude/skills/*",
        ".harness-backup/",
        "*.pre-harness.bak",
      ].filter((rule) => !existingLines.has(rule));
      if (requiredIgnores.length > 0) {
        const suffix = `${curGi.endsWith("\n") || !curGi ? "" : "\n"}# Universal OO-Harness local artifacts\n${requiredIgnores.join("\n")}\n`;
        writeAtomicText(giAbs, curGi + suffix, 0o644);
      }
    }
  }

  // Only scaffold project-rules.mjs if neither project-rules.mjs nor project-rules.ts exists
  const hasAnyProjectRules =
    existsSync(path.join(target, "scripts", "project-rules.mjs")) ||
    existsSync(path.join(target, "scripts", "project-rules.ts"));
  if (!hasAnyProjectRules || forceTemplates) {
    copyFileRel(path.join(templatesDir, "project-rules.mjs"), "scripts/project-rules.mjs", {
      overwrite: forceTemplates,
      render: false,
    });
  } else {
    preserved.push(existsSync(path.join(target, "scripts", "project-rules.ts")) ? "scripts/project-rules.ts" : "scripts/project-rules.mjs");
  }

  // Scaffold stack-aware CI workflow only if missing
  const ciPath = safeDst(".github/workflows/ci.yml");
  if (!existsSync(ciPath) || forceTemplates) {
    mkdirSync(path.dirname(ciPath), { recursive: true });
    writeAtomicText(ciPath, buildStackCiWorkflow(stackInfo), 0o644);
    scaffolded.push(".github/workflows/ci.yml");
  } else {
    preserved.push(".github/workflows/ci.yml");
  }

  // 3. Safely merge missing harness scripts into an existing package.json
  const updatedPackageScripts = [];
  const pkgPath = safeDst("package.json");
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
      const starter = JSON.parse(readFileSync(path.join(templatesDir, "package.starter.json"), "utf8"));
      const nextScripts = { ...(pkg.scripts || {}) };
      for (const [k, v] of Object.entries(starter.scripts || {})) {
        if (!(k in nextScripts)) {
          nextScripts[k] = v;
          updatedPackageScripts.push(k);
        }
      }
      if (updatedPackageScripts.length > 0) {
        const updatedPkg = { ...pkg, scripts: nextScripts };
        writeAtomicText(pkgPath, JSON.stringify(updatedPkg, null, 2) + "\n", 0o644);
      }
    } catch {}
  }

  // 4. Filter docs/PROTECTED.txt to paths actually present in targetDir
  if (scaffolded.includes("docs/PROTECTED.txt") || forceTemplates) {
    const protPath = safeDst("docs/PROTECTED.txt");
    if (existsSync(protPath)) {
      const filtered = readFileSync(protPath, "utf8")
        .split(/\r?\n/)
        .filter((line) => {
          const entry = line.replace(/#.*/, "").trim();
          return !entry || existsSync(path.join(target, entry));
        });
      writeAtomicText(protPath, filtered.join("\n").replace(/\n*$/, "\n"), 0o644);
    }
  }

  // 5. If target had a committed DECISIONS.md and protected files were touched, append adoption ADR
  const hasHeadCommit = spawnSync("git", ["rev-parse", "--verify", "HEAD"], { cwd: target, stdio: "pipe" }).status === 0;
  if (hasHeadCommit && preserved.includes("docs/DECISIONS.md")) {
    const decDiff = spawnSync("git", ["diff", "--unified=0", "HEAD", "--", "docs/DECISIONS.md"], {
      cwd: target,
      encoding: "utf8",
      stdio: "pipe",
    }).stdout || "";
    if (!/^\+## \d{4}-\d{2}-\d{2}\s+—/m.test(decDiff)) {
      const decAbs = safeDst("docs/DECISIONS.md");
      const existingDec = readFileSync(decAbs, "utf8");
      const adoptionEntry = [
        "",
        `## ${today} — Adopt Universal OO-Harness v5.5`,
        "",
        "- **Decision:** Deployed Universal OO-Harness v5.5 executable guards, hooks, RLM slicer, and verification suite.",
        "- **Why:** Enforce zero-trust command/write/secret guards and mechanical rule checks across shells.",
        "- **Rejected alternatives:** Relying on unguarded prompts without pre-tool hooks or `rules:check`.",
        "- **Verified by:** `node scripts/rules-check.mjs` and `.claude/hooks/agy-adapter.mjs` smoke test.",
        "- **Status:** active.",
        "",
      ].join("\n");
      writeAtomicText(decAbs, existingDec.replace(/\n*$/, "\n") + adoptionEntry, 0o644);
    }
  }

  // 6. Link skills + Codex metadata + .githooks/pre-commit
  let linkOk = true;
  const linkScript = path.join(target, "scripts", "link-agent-skills.mjs");
  if (existsSync(linkScript)) {
    const linkRes = spawnSync(process.execPath, [linkScript], { cwd: target, encoding: "utf8", timeout: 15_000 });
    linkOk = linkRes.status === 0;
  }

  // 7. Refusal smoke test via agy-adapter.mjs
  let smokeOk = false;
  let smokeReason = "";
  const agyAdapter = path.join(target, ".claude", "hooks", "agy-adapter.mjs");
  if (existsSync(agyAdapter)) {
    const smokeRes = spawnSync(process.execPath, [agyAdapter, "guard-bash"], {
      cwd: target,
      input: JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: "git reset --hard" } } }),
      encoding: "utf8",
      timeout: 10_000,
    });
    try {
      const parsed = JSON.parse(smokeRes.stdout || "{}");
      smokeOk = smokeRes.status === 0 && parsed?.decision === "deny";
      smokeReason = parsed?.reason || "";
    } catch {
      smokeOk = false;
    }
  }

  // 8. Run zero-dependency rules-check.mjs
  const { runAllChecks } = await import(pathToFileURL(path.join(srcRoot, "scripts", "rules-check.mjs")).href);
  const origLog = console.log;
  const origErr = console.error;
  let rulesReport;
  try {
    console.log = () => {};
    console.error = () => {};
    rulesReport = await runAllChecks(target, { json: true });
  } finally {
    console.log = origLog;
    console.error = origErr;
  }

  const rulesCheck = {
    ok: rulesReport.failed === 0,
    total: rulesReport.total,
    passed: rulesReport.total - rulesReport.failed,
    failed: rulesReport.failed,
    errors: rulesReport.resultsJSON.errors,
  };

  return {
    ok: linkOk && smokeOk && rulesCheck.ok,
    targetDir: target,
    sourceRepo: srcRoot,
    gitInitialized,
    bootstrapGlobal: Boolean(bootstrapGlobal),
    detectedStack: stackInfo.stack,
    detectedCommands: stackInfo.commands,
    discoveredSpecs,
    copiedCount: copied.length,
    overwritten: copied,
    backedUp,
    scaffolded,
    preserved,
    updatedPackageScripts,
    linkOk,
    smokeOk,
    smokeReason,
    rulesCheck,
    tailoringSteps: [
      {
        file: "AGENTS.md",
        action: "Update stack, build/test/lint commands, and project-specific invariants from discovered specs.",
      },
      {
        file: "docs/GLOSSARY.md",
        action: "Add canonical domain terms, prohibited ambiguities, and owning modules.",
      },
      {
        file: "docs/CONSTRAINTS.md",
        action: "Record non-negotiable quality, privacy, security, and performance thresholds.",
      },
      {
        file: "scripts/project-rules.mjs",
        action: "Add deterministic project-specific checks inside createProjectChecks(ctx).",
      },
      {
        file: ".agents/agents/argon-critic.md",
        action: "Tailor domain review lenses alongside .agents/agents/flash-worker.md while keeping Anti-Rationalization tables.",
      },
    ],
  };
}

const isCliEntry = Boolean(
  process.argv[1] &&
    (process.platform === "win32"
      ? path.resolve(fileURLToPath(import.meta.url)).toLowerCase() === path.resolve(process.argv[1]).toLowerCase()
      : path.resolve(fileURLToPath(import.meta.url)) === path.resolve(process.argv[1]))
);

if (isCliEntry) {
  const argv = process.argv.slice(2);
  const has = (f) => argv.includes(f);
  const val = (f) => {
    const i = argv.indexOf(f);
    return i !== -1 && i + 1 < argv.length ? argv[i + 1] : null;
  };
  adoptProject({
    targetDir: val("--target") || process.cwd(),
    sourceRepo: val("--source") || null,
    bootstrapGlobal: has("--bootstrap-global"),
    stack: val("--stack") || "auto",
    forceTemplates: has("--force-templates"),
  })
    .then((manifest) => {
      console.log(JSON.stringify(manifest, null, 2));
      if (!manifest.ok) process.exit(1);
    })
    .catch((err) => {
      console.error(err?.message || String(err));
      process.exit(1);
    });
}
