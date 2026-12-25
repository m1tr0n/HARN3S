#!/usr/bin/env node
// PostToolUse on Write|Edit. Two jobs on the file that was just written.
//
// **1. Line endings.** `.gitattributes` pins the whole repository to LF: a
// shell script whose shebang ends in CRLF fails with a confusing "not found".
// Editing tools on Windows write CRLF. Converting at write time removes the
// class. Files outside the project and files that hold secrets stay as they are.
//
// **2. The rule checker.** When the file is `docs/SESSION.md` or one of the
// protected documents, run it and hand the result straight back.
//
// Never blocks. The verdict is injected as context so the next thing the model
// reads is the failure, which is the whole point.
//
//   echo '{"tool_input":{"file_path":"docs/SESSION.md"}}' | node .claude/hooks/after-docs.mjs
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, trackSessionAnomaly, updateSessionRecord } from "../../harness/global/audit.mjs";
import { isSecretPath, loadProtectedPaths, realpathThroughAncestor } from "../../harness/global/core.mjs";

const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };
const safeAnomaly = (root, sessionId, event) => { try { return trackSessionAnomaly(root, sessionId, event); } catch { return null; } };

const TEXT_EXTENSIONS = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".md", ".txt",
  ".yml", ".yaml", ".css", ".html", ".sh", ".sql", ".prisma",
  ".gitignore", ".gitattributes", ".dockerignore", ".template",
]);

/** CRLF to LF, in place, only for text whose real place is in the project and that holds no secrets under either name. */
function normaliseLineEndings(file, rel, root) {
  const ext = path.extname(file) || path.basename(file);
  if (!TEXT_EXTENSIONS.has(ext)) return false;
  try {
    const real = path.relative(realpathThroughAncestor(root), realpathThroughAncestor(file)).split(path.sep).join("/");
    if (real.startsWith("..") || path.isAbsolute(real)) return false;
    if (isSecretPath(`./${rel}`) || isSecretPath(`./${real}`)) return false; // `./`: a name may start with a dash
    if (statSync(file).size > 2_000_000) return false;
    const raw = readFileSync(file);
    if (!raw.includes(13)) return false;
    const fixed = Buffer.from(raw.toString("utf8").replace(/\r\n/g, "\n"), "utf8");
    if (fixed.equals(raw)) return false;
    writeFileSync(file, fixed);
    return true;
  } catch {
    return false;
  }
}

// Resolved from this file, not the working directory: hosts start hooks from different folders.
const ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

function wholeFileRewriteNote(toolName, rel, absolute, root = ROOT) {
  if (toolName !== "Write") return null;
  const git = (args) => {
    try {
      return execFileSync("git", args, { cwd: root, stdio: "pipe", timeout: 10_000 })
        .toString()
        .trim();
    } catch {
      return null;
    }
  };
  if (git(["ls-files", "--error-unmatch", "--", rel]) === null) return null;
  const numstat = git(["diff", "--numstat", "HEAD", "--", rel]);
  if (!numstat) return null;
  const [added, deleted] = numstat.split("\n")[0].split("\t");
  if (added === "-" || deleted === "-") return null;
  let total = 0;
  try {
    total = readFileSync(absolute, "utf8").split("\n").length;
  } catch {
    return null;
  }
  const changed = Math.round((Number(added) + Number(deleted)) / 2);
  if (total < 40) return null;
  const share = changed / total;
  if (share >= 0.3) return null;
  return (
    `You used Write on ${rel}, but only about ${changed} of its ${total} lines ` +
    `(${Math.round(share * 100)}%) differ from HEAD. MODEL-RULES §2: under ~30%, edit in ` +
    `place — a whole-file rewrite bills output tokens for every line that did not change. ` +
    `If the rewrite was genuinely simpler, §2 allows it; say so in one line.`
  );
}

/** Short hash of the file as written, for the return-to-earlier-content sensor; null when unreadable or large. */
function contentDigestOf(file) {
  try {
    if (statSync(file).size > 2_000_000) return null;
    return createHash("sha256").update(readFileSync(file)).digest("hex").slice(0, 16);
  } catch {
    return null;
  }
}

function makeResult(text) {
  return {
    status: 0,
    output: text ? { hookSpecificOutput: { hookEventName: "PostToolUse", additionalContext: text } } : {},
  };
}

/**
 * The failing lines this session has not been told about: a `FAIL <check>` line whose check was not
 * failing at the previous report of the session. Returns "" when every failing check was already
 * reported, and the lines unchanged when no record can be kept or no check is named.
 */
export function newFailingLines(root, sessionId, failing) {
  const lines = String(failing ?? "").split("\n").filter(Boolean);
  const names = lines.map((l) => /^FAIL (.+)$/.exec(l)?.[1]?.trim()).filter(Boolean);
  if (!names.length) return lines.join("\n");
  try {
    const before = updateSessionRecord(root, sessionId, "notes", (prev) => ({ ...prev, docsFailing: names }));
    const seen = new Set(Array.isArray(before?.docsFailing) ? before.docsFailing : []);
    const fresh = lines.filter((l) => { const n = /^FAIL (.+)$/.exec(l)?.[1]?.trim(); return n ? !seen.has(n) : true; });
    return fresh.some((l) => /^FAIL /.test(l)) ? fresh.join("\n") : "";
  } catch {
    return lines.join("\n");
  }
}

/** The failing checks as `{ name, error }`, the way `rules-check.mjs` runs them, printing nothing. */
function failingOf(checks) {
  const failing = [];
  for (const check of checks) {
    let result;
    try { result = check.run(); } catch (e) { result = "check could not run: " + String(e).slice(0, 120); }
    if (result !== null) failing.push({ name: check.name, error: result });
  }
  return failing;
}

/**
 * Repo scripts that after-docs imports or executes outside the sandbox are trusted only when listed in
 * `docs/PROTECTED.txt` (same gate as `.claude/hooks/stop-checks.mjs`, DECISIONS 2026-12-15).
 */
export function isCheckerTrusted(root, checkerRel, { needsTsx = false } = {}) {
  try {
    const protectedSet = new Set(loadProtectedPaths(root).map((p) => p.replace(/^\.\//, "").toLowerCase()));
    if (!protectedSet.has(checkerRel.toLowerCase())) return false;
    const projectRulesMjs = path.join(root, "scripts", "project-rules.mjs");
    if (existsSync(projectRulesMjs) && !protectedSet.has("scripts/project-rules.mjs")) return false;
    const projectRulesTs = path.join(root, "scripts", "project-rules.ts");
    if (existsSync(projectRulesTs) && !protectedSet.has("scripts/project-rules.ts")) return false;
    if (needsTsx) {
      const pkgPath = path.join(root, "package.json");
      if (!existsSync(pkgPath)) return false;
      const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
      const declared = Boolean(pkg?.dependencies?.tsx || pkg?.devDependencies?.tsx || pkg?.optionalDependencies?.tsx);
      if (!declared) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * The project's edit-phase rule checks, loaded into this process when the edit is one after-docs
 * checks and the project runs them from plain `scripts/rules-check.mjs`. Null otherwise, or when
 * the checker is not protected or fails to load: then `evaluate` decides whether to start it.
 */
export async function preloadChecks(parsed = {}, root = ROOT) {
  try {
    const input = parsed?.tool_input ?? parsed?.toolCall?.args ?? {};
    const file = parsed?.tool_response?.filePath || input.file_path || input.TargetFile || input.Path || input.path || "";
    if (!file) return null;
    const rel = path.relative(root, path.resolve(root, file)).split(path.sep).join("/").toLowerCase();
    if (![`docs/session.md`, ...loadProtectedPaths(root).map((p) => p.toLowerCase())].includes(rel)) return null;
    const checker = path.join(root, "scripts", "rules-check.mjs");
    if (!existsSync(checker) || existsSync(path.join(root, "scripts", "project-rules.ts"))) return null;
    if (!isCheckerTrusted(root, "scripts/rules-check.mjs")) return null;
    const mod = await import(pathToFileURL(checker).href);
    if (typeof mod.prepareChecks !== "function") return null;
    const checks = await mod.prepareChecks(root, { phase: "edit" });
    return Array.isArray(checks) ? checks : null;
  } catch {
    return null;
  }
}

/** Records that every rule check passed, so a check that fails again is reported again. */
function clearFailing(root, sessionId) {
  try { updateSessionRecord(root, sessionId, "notes", (prev) => ({ ...prev, docsFailing: [] })); } catch {}
}

export function evaluate(parsed = {}, root = ROOT, opts = {}) {
  const t0 = Number.isFinite(opts?.startedAt) ? opts.startedAt : performance.now();
  const shouldAudit = opts?.audit !== false;
  const sessionId = parsed?.session_id || parsed?.conversationId || "default";
  const shell = parsed?.shell || "claude-code";
  const input = parsed?.tool_input ?? parsed?.toolCall?.args ?? {};
  const file = parsed?.tool_response?.filePath || input.file_path || input.TargetFile || input.Path || input.path || "";
  const toolName = parsed?.tool_name ?? parsed?.toolCall?.name ?? "";
  if (!file) return makeResult(null);

  const absolute = path.resolve(root, file);
  const rel = path.relative(root, absolute).split(path.sep).join("/");

  const converted = normaliseLineEndings(absolute, rel, root);
  const rewriteNote = wholeFileRewriteNote(toolName, rel, absolute, root);
  const anomaly = safeAnomaly(root, sessionId, { hook: "after-docs", tool: toolName || "Write", targetRel: rel, isEdit: true, contentDigest: contentDigestOf(absolute) });
  const withNote = (text) => [rewriteNote, text, anomaly?.warning].filter(Boolean).join("\n\n");
  const emit = (text) => {
    const res = makeResult(withNote(text));
    const ctx = res.output?.hookSpecificOutput?.additionalContext || "";
    if (shouldAudit) {
      safeAudit({
        session: sessionId,
        shell,
        hook: "after-docs",
        tool: toolName || "Write",
        decision: ctx ? "warn" : "allow",
        reason: ctx.slice(0, 120),
        targetRel: rel,
        durationMs: performance.now() - t0,
      }, root);
    }
    return res;
  };

  const watched = ["docs/SESSION.md", ...loadProtectedPaths(root)];

  if (!watched.some((p) => p.toLowerCase() === rel.toLowerCase())) {
    const crlf = converted
      ? `Line endings in ${rel} were CRLF and were converted to LF (.gitattributes pins the repo to LF).`
      : null;
    return emit(crlf);
  }

  const checkerMjs = path.join(root, "scripts", "rules-check.mjs");
  const checkerTs = path.join(root, "scripts", "rules-check.ts");
  const projectRulesTs = path.join(root, "scripts", "project-rules.ts");
  const tsx = path.join(root, "node_modules", "tsx", "dist", "cli.mjs");

  let args = null;
  let checkerRel = null;
  let needsTsx = false;
  if (existsSync(projectRulesTs) && existsSync(tsx)) {
    if (existsSync(checkerTs)) { args = [tsx, checkerTs]; checkerRel = "scripts/rules-check.ts"; needsTsx = true; }
    else if (existsSync(checkerMjs)) { args = [tsx, checkerMjs]; checkerRel = "scripts/rules-check.mjs"; needsTsx = true; }
  } else if (existsSync(checkerMjs)) {
    args = [checkerMjs]; checkerRel = "scripts/rules-check.mjs";
  } else if (existsSync(checkerTs)) {
    needsTsx = existsSync(tsx);
    args = needsTsx ? [tsx, checkerTs] : [checkerTs];
    checkerRel = "scripts/rules-check.ts";
  }
  if (!args || !checkerRel || !isCheckerTrusted(root, checkerRel, { needsTsx })) return emit(null);

  // Checks the hook process loaded itself (preloadChecks): no second `node` start. The lines match
  // the child process's output after its filter, so the report reads the same either way.
  if (Array.isArray(opts?.checks) && args.length === 1 && args[0] === checkerMjs) {
    const failing = failingOf(opts.checks)
      .flatMap((f) => [`FAIL ${f.name}`, ...`     ${f.error}`.split("\n")])
      .filter((l) => /FAIL|❌|chars >/.test(l))
      .join("\n");
    if (!failing) {
      if (shouldAudit) clearFailing(root, sessionId);
      return emit(null);
    }
    const report = shouldAudit ? newFailingLines(root, sessionId, failing) : failing;
    if (!report) return emit(null);
    return emit(`rules:check has failing checks after editing ${rel}; they may predate this edit. Fix them before committing:\n${report}`);
  }

  try {
    // `--phase edit` leaves out commit-time rules (SESSION.md freshness); an older checker ignores it.
    execFileSync(process.execPath, [...args, "--phase", "edit"], {
      cwd: root,
      stdio: "pipe",
      timeout: 15_000,
      env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" },
    });
    if (shouldAudit) clearFailing(root, sessionId);
    return emit(null);
  } catch (e) {
    const out = `${e.stdout ?? ""}${e.stderr ?? ""}`;
    const failing = out
      .split("\n")
      .filter((l) => /FAIL|❌|chars >/.test(l))
      .join("\n");
    if (!failing) {
      return emit(
        `rules:check could NOT RUN after editing ${rel} (no verdict, not a failure). ` +
          `Run \`npm run rules:check\` by hand.${out ? `\n${out.slice(-400)}` : ""}`
      );
    }
    // The checks cover the whole tree, so a failure may predate this edit: do not blame the edited file.
    // A check already reported in this session stays quiet until it has passed again.
    const report = shouldAudit ? newFailingLines(root, sessionId, failing) : failing;
    if (!report) return emit(null);
    return emit(`rules:check has failing checks after editing ${rel}; they may predate this edit. Fix them before committing:\n${report}`);
  }
}

async function main() {
  let payload = "";
  for await (const chunk of process.stdin) payload += chunk;
  let parsed = {};
  try {
    parsed = payload ? JSON.parse(payload) : {};
  } catch {
    safeAudit({ hook: "after-docs", shell: "claude-code", tool: "Write", decision: "warn", reason: "malformed PostToolUse payload (fail-open)" }, ROOT);
    process.stdout.write("{}");
    return;
  }
  const startedAt = performance.now();
  const checks = await preloadChecks(parsed, ROOT);
  const { output } = evaluate(parsed, ROOT, checks ? { checks, startedAt } : { startedAt });
  process.stdout.write(JSON.stringify(output));
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(() => process.stdout.write("{}"));
}
