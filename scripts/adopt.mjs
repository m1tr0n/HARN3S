#!/usr/bin/env node
// Zero-Dependency 1-Command Project Onboarding & Stack Detector (Universal OO-Harness v5.5).
//
// Detects project stack (python, node, go, rust, flutter, generic), discovers existing
// plan/spec files, deploys the universal guard/hook/script layer and sterile templates
// without overwriting existing domain docs, merges missing package.json harness scripts,
// verifies hooks & rules, and outputs an Agent Tailoring Manifest JSON.
//
// Usage: node scripts/adopt.mjs --help
import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync, copyFileSync, cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { CLAUDE_AGENT_FILES, PROJECT_SCRIPTS, UNIVERSAL_SKILLS, addMissingProtected, resolveRepoDir } from "./harness-sync.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CORE_URL = existsSync(new URL("./core.mjs", import.meta.url))
  ? new URL("./core.mjs", import.meta.url)
  : new URL("../harness/global/core.mjs", import.meta.url);
const VERSION_URL = existsSync(new URL("./version.mjs", import.meta.url))
  ? new URL("./version.mjs", import.meta.url)
  : new URL("../harness/global/version.mjs", import.meta.url);
const { HOME, writeAtomicText } = await import(CORE_URL);
const { VERSION_FILE, backupDirFor, backupIfChanged, downgradeRefusal } = await import(VERSION_URL);

const defaultHarnessHome = () => process.env.AGENT_HARNESS_HOME || HOME || path.join(os.homedir(), ".agent-harness");

// What the harness writes on one machine and nobody commits, as in the harness's own .gitignore.
const HARNESS_IGNORES = [
  ".claude/hooks/.observations/", ".claude/hooks/.stop-state.json", ".claude/hooks/.agy-state.json", ".claude/hooks/.handoff.json",
  ".harness-backup/", ".scratch/*", "!.scratch/.gitkeep",
];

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
    // Audit F16: a root package.json wins over a lone requirements.txt (often tooling next to a JS app).
    if (exists("pyproject.toml") || exists("setup.py") || exists("Pipfile")) stack = "python";
    else if (exists("package.json")) stack = "node";
    else if (exists("requirements.txt")) stack = "python";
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
    // Audit F14: an explicit, visible placeholder instead of a command that tests nothing of the project.
    commands: { test: TEST_PLACEHOLDER_COMMAND, lint: null, typecheck: null },
  };
}

export const TEST_PLACEHOLDER_COMMAND =
  'echo "::warning::harness:test-placeholder - no test suite yet; replace this with the project test command in AGENTS.md and .github/workflows/ci.yml"';

const MANIFEST_STACKS = [
  ["package.json", "node"], ["pyproject.toml", "python"], ["requirements.txt", "python"], ["setup.py", "python"],
  ["go.mod", "go"], ["Cargo.toml", "rust"], ["pubspec.yaml", "flutter"],
];
const SKIP_DIRS = new Set(["node_modules", "vendor", "dist", "build", "target", "out", "coverage", "venv", "__pycache__"]);

/** Audit F16: manifests below the root (workspaces, services/*) that the root CI does not test. */
export function discoverSubprojects(targetDir, maxDepth = 3) {
  const target = path.resolve(targetDir);
  const found = [];
  const walk = (rel, depth) => {
    if (depth > maxDepth) return;
    let entries = [];
    try { entries = readdirSync(path.join(target, rel), { withFileTypes: true }); } catch { return; }
    if (rel) {
      const names = new Set(entries.filter((e) => e.isFile()).map((e) => e.name));
      const hit = MANIFEST_STACKS.find(([m]) => names.has(m));
      if (hit) found.push({ dir: rel.split(path.sep).join("/"), stack: hit[1], manifest: hit[0] });
    }
    for (const e of entries) {
      if (e.isDirectory() && !e.name.startsWith(".") && !SKIP_DIRS.has(e.name)) walk(path.join(rel, e.name), depth + 1);
    }
  };
  walk("", 0);
  return found.sort((a, b) => a.dir.localeCompare(b.dir));
}

/** Audit F17: the install step each stack's tests need on a clean runner. */
function nodeInstallStep(target) {
  const has = (f) => existsSync(path.join(target, f));
  if (has("pnpm-lock.yaml")) return ["      - run: corepack enable && pnpm install --frozen-lockfile"];
  if (has("yarn.lock")) return ["      - run: corepack enable && yarn install"];
  if (has("bun.lockb") || has("bun.lock")) return ["      - uses: oven-sh/setup-bun@0c5077e51419868618aeaa5fe8019c62421857d6 # v2.2.0", "      - run: bun install --frozen-lockfile"];
  if (has("package-lock.json") || has("npm-shrinkwrap.json")) return ["      - run: npm ci"];
  return ["      - run: npm install"];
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

function buildStackCiWorkflow(stackInfo, target) {
  const steps = [
    "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2",
    "        with:",
    "          fetch-depth: 0",
    "          persist-credentials: false",
    "      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0",
    "        with:",
    "          node-version: 24",
  ];
  // Audit F17: install what the tests need; audit F15: run exactly the command AGENTS.md names.
  // Actions are pinned to commit SHAs read with `git ls-remote` from their official repositories
  // (DECISIONS 2026-12-07), never copied from pasted text.
  const has = (f) => existsSync(path.join(target, f));
  if (stackInfo.stack === "python") {
    steps.push("      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0", "        with:", '          python-version: "3.12"');
    if (has("requirements.txt")) steps.push("      - run: pip install -r requirements.txt");
    if (has("pyproject.toml") || has("setup.py")) steps.push("      - run: pip install -e .");
    steps.push("      - run: pip install pytest");
  } else if (stackInfo.stack === "node") {
    steps.push(...nodeInstallStep(target));
  } else if (stackInfo.stack === "go") {
    steps.push("      - uses: actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5.6.0", "        with:", "          go-version-file: go.mod");
  } else if (stackInfo.stack === "rust") {
    steps.push("      - uses: dtolnay/rust-toolchain@39008827e6b4319a349e9a42dfc90579dd25f1ca # stable");
  } else if (stackInfo.stack === "flutter") {
    steps.push("      - uses: subosito/flutter-action@1a449444c387b1966244ae4d4f8c696479add0b2 # v2.23.0", "        with:", "          channel: stable", "      - run: flutter pub get");
  }
  steps.push(
    "      - run: node scripts/rules-check.mjs",
    "      - run: node scripts/floor-guard.mjs",
    `      - run: ${stackInfo.commands.test}`
  );
  return [
    "name: CI",
    "",
    "on:",
    "  push:",
    "    branches: [main, master]",
    "  pull_request:",
    "",
    "permissions:",
    "  contents: read",
    "",
    "concurrency:",
    "  group: ci-${{ github.ref }}",
    "  cancel-in-progress: ${{ github.ref != 'refs/heads/main' && github.ref != 'refs/heads/master' }}",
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
  allowDowngrade = false,
} = {}) {
  const target = path.resolve(targetDir);
  const srcRoot = resolveSourceRepo(sourceRepo);
  const templatesDir = path.join(srcRoot, "harness", "templates");
  if (!existsSync(templatesDir)) {
    return { ok: false, reason: `harness/templates not found in sourceRepo: ${srcRoot}` };
  }
  // Audit F01/F18: never replace a newer installed harness with an older one silently.
  const downgrade = existsSync(target) ? downgradeRefusal(srcRoot, target, { allowDowngrade }) : null;
  if (downgrade) return { ok: false, reason: downgrade, targetDir: target, sourceRepo: srcRoot };
  const backupDir = backupDirFor(target);

  mkdirSync(target, { recursive: true });
  const discoveredSpecs = discoverProjectSpecs(target);
  const stackInfo = detectProjectStack(target, stack);
  const subprojects = discoverSubprojects(target);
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
  /** Copies a pre-existing, different file to `.harness-backup/<timestamp>/` before the harness overwrites it (audit F18). */
  const backupIfForeign = (dstRel, dstAbs, nextContent) => {
    safeDst(path.relative(target, path.join(backupDir, dstRel)));
    if (backupIfChanged(target, dstRel, nextContent, backupDir)) backedUp.push(path.relative(target, path.join(backupDir, dstRel)).split(path.sep).join("/"));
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
  // Plan C8: the Claude Code agents are harness files, protected in the adopted project.
  // A project's own agent of the same name is kept unless --force-templates.
  for (const rel of CLAUDE_AGENT_FILES) copyFileRel(path.join(srcRoot, rel), rel, { overwrite: forceTemplates });
  copyFileRel(path.join(srcRoot, ".githooks", "pre-commit"), ".githooks/pre-commit", { overwrite: true });
  copyFileRel(path.join(srcRoot, VERSION_FILE), VERSION_FILE, { overwrite: true });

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
    // Audit F12: Cursor and Codex run the same guards through host-adapter.mjs.
    [path.join(srcRoot, ".cursor", "hooks.json"), ".cursor/hooks.json", false],
    [path.join(srcRoot, ".codex", "hooks.json"), ".codex/hooks.json", false],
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
  // verify runs a non-Node project's tests from this file (protected through the template list).
  const verifyConfig = safeDst("scripts/verify.config.json");
  if (!["node", "generic"].includes(stackInfo.stack) && stackInfo.commands.test && (forceTemplates || !existsSync(verifyConfig))) {
    mkdirSync(path.dirname(verifyConfig), { recursive: true });
    writeAtomicText(verifyConfig, `${JSON.stringify({ test: stackInfo.commands.test.split(/\s+/).filter(Boolean) }, null, 2)}\n`, 0o644);
    scaffolded.push("scripts/verify.config.json");
  }
  // A scratch folder for one-off scripts: it must exist, since the sandbox opens only existing folders.
  const keep = safeDst(".scratch/.gitkeep");
  if (!existsSync(keep)) {
    mkdirSync(path.dirname(keep), { recursive: true });
    writeAtomicText(keep, "", 0o644);
    scaffolded.push(".scratch/.gitkeep");
  }
  const ignorePath = safeDst(".gitignore");
  const ignoreText = existsSync(ignorePath) ? readFileSync(ignorePath, "utf8") : "";
  const ignoreLines = new Set(ignoreText.split(/\r?\n/).map((l) => l.trim()));
  const missingIgnore = HARNESS_IGNORES.filter((l) => !ignoreLines.has(l));
  const eol = ignoreText.includes("\r\n") ? "\r\n" : "\n";
  // Appended, not rewritten: every byte the project wrote stays.
  if (missingIgnore.length) appendFileSync(ignorePath, `${ignoreText && !ignoreText.endsWith("\n") ? eol : ""}${missingIgnore.join(eol)}${eol}`);
  // AGENTS.md points at the decisions index: build it from the project's DECISIONS.md.
  const indexScript = path.join(target, "scripts", "decisions-index.mjs");
  if (existsSync(indexScript) && (forceTemplates || !existsSync(path.join(target, "docs", "DECISIONS-INDEX.md")))) {
    const built = spawnSync(process.execPath, [indexScript], { cwd: target, encoding: "utf8", timeout: 30_000 });
    if (built.status === 0) scaffolded.push("docs/DECISIONS-INDEX.md");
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
    writeAtomicText(ciPath, buildStackCiWorkflow(stackInfo, target), 0o644);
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
        // Audit F15: the starter `test` runs the harness's own suite, which adoption does not copy.
        if (k === "test") continue;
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
  } else if (addMissingProtected(target, path.join(srcRoot, "harness", "templates", "docs", "PROTECTED.txt")).length) {
    copied.push("docs/PROTECTED.txt");
  }

  // 5. Re-adoption over a committed DECISIONS.md: draft the approval entry for the owner, never write it
  //    (audit F18: a self-written entry would unlock every protected file until the next commit).
  const hasHeadCommit = spawnSync("git", ["rev-parse", "--verify", "HEAD"], { cwd: target, stdio: "pipe" }).status === 0;
  let decisionDraft = null;
  if (hasHeadCommit && preserved.includes("docs/DECISIONS.md")) {
    const version = readFileSync(path.join(srcRoot, VERSION_FILE), "utf8").trim();
    const named = copied.filter((rel) => !rel.startsWith(".agents/skills/")).map((rel) => `\`${rel}\``).join(", ");
    decisionDraft = [
      `## ${today} — Adopt Universal OO-Harness ${version}`,
      "",
      `- **Decision:** Deploy Universal OO-Harness ${version} executable guards, hooks and verification suite. Paths replaced: ${named}.`,
      "- **Why:** Enforce zero-trust command/write/secret guards and mechanical rule checks across shells.",
      "- **Rejected alternatives:** Relying on unguarded prompts without pre-tool hooks or `rules:check`.",
      "- **Verified by:** `node scripts/rules-check.mjs` and `.claude/hooks/agy-adapter.mjs` smoke test.",
      "- **Status:** active.",
    ].join("\n");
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
    if (!smokeOk && !smokeReason) {
      // Name what the guard did instead of answering (audit F35: a silent exit 0 read as allow).
      const stderr = String(smokeRes.stderr || smokeRes.error?.message || "").trim().split("\n")[0].slice(0, 200);
      smokeReason = `exit ${smokeRes.status ?? smokeRes.signal}, stdout ${smokeRes.stdout ? "not a decision" : "empty"}${stderr ? `, stderr: ${stderr}` : ""}`;
    }
  } else {
    smokeReason = "`.claude/hooks/agy-adapter.mjs` was not installed";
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

  // Audit F14: a failed adoption says which checks failed instead of a bare ok:false.
  const failures = [];
  if (!linkOk) failures.push("scripts/link-agent-skills.mjs failed");
  if (!smokeOk) failures.push(`refusal smoke test did not deny \`git reset --hard\`${smokeReason ? ` (${smokeReason})` : ""}`);
  for (const e of rulesCheck.errors || []) failures.push(`rules-check: ${e.name} — ${e.error}`);
  const tailoringSteps = [];
  if (stackInfo.commands.test === TEST_PLACEHOLDER_COMMAND) {
    tailoringSteps.push({
      file: "AGENTS.md",
      action: "Replace the harness:test-placeholder test command (also in .github/workflows/ci.yml) with the project's real test suite.",
    });
  }
  if (subprojects.length) {
    tailoringSteps.push({
      file: ".github/workflows/ci.yml",
      action: `Add test jobs for subprojects the root CI does not run: ${subprojects.map((s) => `${s.dir} (${s.stack})`).join(", ")}.`,
    });
  }

  return {
    ok: failures.length === 0,
    ...(failures.length ? { reason: `adoption checks failed: ${failures.join("; ")}` } : {}),
    targetDir: target,
    sourceRepo: srcRoot,
    gitInitialized,
    bootstrapGlobal: Boolean(bootstrapGlobal),
    detectedStack: stackInfo.stack,
    detectedCommands: stackInfo.commands,
    subprojects,
    discoveredSpecs,
    copiedCount: copied.length,
    overwritten: copied,
    backedUp,
    backupDir: backedUp.length ? backupDir : null,
    decisionDraft,
    scaffolded,
    preserved,
    updatedPackageScripts,
    linkOk,
    smokeOk,
    smokeReason,
    rulesCheck,
    tailoringSteps: [
      ...tailoringSteps,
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

const isCliEntry = import.meta.main ?? Boolean(
  process.argv[1] &&
    (process.platform === "win32"
      ? path.resolve(fileURLToPath(import.meta.url)).toLowerCase() === path.resolve(process.argv[1]).toLowerCase()
      : path.resolve(fileURLToPath(import.meta.url)) === path.resolve(process.argv[1]))
);

const USAGE = `Usage: node scripts/adopt.mjs [options]

Installs the harness into a project, or updates it there, and prints what it did as JSON.

  --target <dir>      the project (default: the current folder)
  --source <repo>     the harness repository to install from (default: the one this script is part of)
  --stack <name>      auto, python, node, go, rust, flutter or generic (default: auto)
  --bootstrap-global  also install the hooks for all projects of this user
  --force-templates   replace files the project may have adapted, such as AGENTS.md, by the templates
  --allow-downgrade   install over a newer version of the harness
  --json              no effect, the output is always JSON
  --help, -h          print this text and change nothing`;

/** The options in `argv`; throws on one that is not in USAGE, on a stray word and on a missing value. */
function parseCli(argv) {
  const text = { type: "string" }, flag = { type: "boolean" };
  const { values } = parseArgs({
    args: argv,
    options: { target: text, source: text, stack: text, "bootstrap-global": flag, "force-templates": flag, "allow-downgrade": flag, json: flag, help: { ...flag, short: "h" } },
  });
  for (const [name, value] of Object.entries(values)) if (value === "") throw new Error(`Option '--${name}' needs a value`);
  return values;
}

if (isCliEntry) {
  let cli = null;
  try {
    cli = parseCli(process.argv.slice(2));
  } catch (err) {
    // Node goes on with a way to pass such a word all the same, which does not work here.
    console.error(`adopt: ${err.message.replace(/\. To specify a positional[\s\S]*/, "")}\n\n${USAGE}`);
    process.exitCode = 2;
  }
  if (cli?.help) console.log(USAGE);
  else if (cli) adoptProject({
    targetDir: cli.target ?? process.cwd(),
    sourceRepo: cli.source ?? null,
    bootstrapGlobal: cli["bootstrap-global"],
    stack: cli.stack ?? "auto",
    forceTemplates: cli["force-templates"],
    allowDowngrade: cli["allow-downgrade"],
  })
    .then((manifest) => {
      console.log(JSON.stringify(manifest, null, 2));
      if (manifest.decisionDraft) {
        console.error(`\nProtected harness files were replaced. Ask the owner to review the diff and append this entry to docs/DECISIONS.md:\n\n${manifest.decisionDraft}\n`);
      }
      if (!manifest.ok) process.exit(1);
    })
    .catch((err) => {
      console.error(err?.message || String(err));
      process.exit(1);
    });
}
