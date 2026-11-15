#!/usr/bin/env node
// PostToolUse on Write|Edit. Two jobs on the file that was just written.
//
// **1. Line endings.** `.gitattributes` pins the whole repository to LF, and
// says why: `deploy/backup.sh` and `deploy/postfix/entrypoint.sh` are
// bind-mounted straight into Alpine containers, and a shebang ending in CRLF
// makes the container fail with a confusing "not found". Editing tools on
// Windows write CRLF, and this session produced it four times in files as
// varied as a route, a test and DECISIONS.md — each caught by a git warning and
// fixed by hand afterwards. Converting at write time removes the class.
//
// **2. The rule checker.** When the file is `docs/SESSION.md` or one of the
// protected documents, run it and hand the result straight back.
//
// Why: `rules:check` already guards both, and it runs at commit time. That is
// too late to be cheap. `SESSION.md` has a 4000-character cap, and on
// 2026-09-05 it was exceeded three times in one session — each time discovered
// by a separate manual run, each time costing a round trip. A protected file
// edited without a DECISIONS entry has the same shape: correct guard, found at
// the wrong moment.
//
// Never blocks. The verdict is injected as context so the next thing the model
// reads is the failure, which is the whole point.
//
//   echo '{"tool_input":{"file_path":"docs/SESSION.md"}}' | node .claude/hooks/after-docs.mjs
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync, statSync } from "node:fs";
import path from "node:path";

// Text this repository writes. Binary is excluded by extension rather than by
// sniffing: `.gitattributes` already lists the binary types (png, jpg, webp,
// ico, pdf, dump, gz, onnx) as `-text`, and a converter that guesses is a
// converter that will one day corrupt a model file.
const TEXT_EXTENSIONS = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".md", ".txt",
  ".yml", ".yaml", ".css", ".html", ".sh", ".sql", ".prisma", ".env",
  ".gitignore", ".gitattributes", ".dockerignore", ".template",
]);

/** CRLF to LF, in place, only for text this repository owns. */
function normaliseLineEndings(file) {
  const ext = path.extname(file) || path.basename(file);
  if (!TEXT_EXTENSIONS.has(ext)) return false;
  try {
    if (statSync(file).size > 2_000_000) return false; // not worth rewriting
    const raw = readFileSync(file);
    if (!raw.includes(13)) return false; // no CR at all
    const fixed = Buffer.from(raw.toString("utf8").replace(/\r\n/g, "\n"), "utf8");
    if (fixed.equals(raw)) return false;
    writeFileSync(file, fixed);
    return true;
  } catch {
    return false; // a file we cannot rewrite is not this hook's business
  }
}

const ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();

/**
 * Did this `Write` rewrite a file that wanted an edit?
 *
 * `MODEL-RULES §4` says it in prose — "changing less than ~30% of a file, edit
 * in place, do not rewrite the whole file" — and nothing has ever checked it.
 * It is also the single most expensive habit measured in the token-economy
 * review (`docs/DECISIONS.md`, 2026-09-11): output tokens are the dearest ones,
 * and a whole-file rewrite pays for every line that did not change.
 *
 * Measured against HEAD rather than against the previous content, because the
 * previous content is gone by the time a PostToolUse hook runs. That makes the
 * number a cumulative one — this file versus its last commit — which is the
 * honest reading of "how much of this file actually differs". A new or
 * untracked file has nothing to compare against and is never reported.
 *
 * Advisory only. The 30% line is a judgement, and `§4` allows the rewrite when
 * it is genuinely simpler; a hook that blocked here would be enforcing a
 * heuristic against a rule that explicitly has an exception.
 */
function wholeFileRewriteNote(toolName, rel, absolute) {
  if (toolName !== "Write") return null;
  const git = (args) => {
    try {
      return execFileSync("git", args, { cwd: ROOT, stdio: "pipe", timeout: 10_000 })
        .toString()
        .trim();
    } catch {
      return null;
    }
  };
  if (git(["ls-files", "--error-unmatch", "--", rel]) === null) return null; // untracked or new
  const numstat = git(["diff", "--numstat", "HEAD", "--", rel]);
  if (!numstat) return null; // identical to HEAD: nothing was really rewritten
  const [added, deleted] = numstat.split("\n")[0].split("\t");
  if (added === "-" || deleted === "-") return null; // binary
  let total = 0;
  try {
    total = readFileSync(absolute, "utf8").split("\n").length;
  } catch {
    return null;
  }
  // A modification shows up as one added and one deleted line, so half the sum
  // approximates the lines that actually differ.
  const changed = Math.round((Number(added) + Number(deleted)) / 2);
  if (total < 40) return null; // §4: a short file may be rewritten whole
  const share = changed / total;
  if (share >= 0.3) return null;
  return (
    `You used Write on ${rel}, but only about ${changed} of its ${total} lines ` +
    `(${Math.round(share * 100)}%) differ from HEAD. MODEL-RULES §4: under ~30%, edit in ` +
    `place — a whole-file rewrite bills output tokens for every line that did not change. ` +
    `If the rewrite was genuinely simpler, §4 allows it; say so in one line.`
  );
}

// The checker is invoked as `node node_modules/tsx/dist/cli.mjs
// scripts/rules-check.ts` — the same thing `npm run rules:check` does, minus
// npm.
//
// Not `npm`: on Windows npm is `npm.cmd`, and recent Node refuses to spawn a
// `.cmd` without a shell, while spawning WITH a shell prints a deprecation
// warning on every hook run. The first version of this file used npm and threw
// on every invocation, so the hook reported "rules:check is RED" with an empty
// list of failures while the checker was in fact green. A check that cannot run
// must never render a verdict — that is INCIDENTS #49 and #62 in one line — so
// the failure branch below now distinguishes the two.
const TSX = path.join(ROOT, "node_modules", "tsx", "dist", "cli.mjs");
const CHECKER = path.join(ROOT, "scripts", "rules-check.ts");
function say(text) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: { hookEventName: "PostToolUse", additionalContext: text },
    })
  );
}

async function main() {
  let payload = "";
  for await (const chunk of process.stdin) payload += chunk;
  let file = "";
  let toolName = "";
  try {
    const parsed = JSON.parse(payload);
    file = parsed?.tool_response?.filePath || parsed?.tool_input?.file_path || "";
    toolName = parsed?.tool_name ?? "";
  } catch {
    return process.stdout.write("{}");
  }
  if (!file) return process.stdout.write("{}");

  const absolute = path.resolve(ROOT, file);
  const rel = path.relative(ROOT, absolute).split(path.sep).join("/");

  // Line endings first, and for every file rather than only the watched ones:
  // the CRLF this fixes appeared in a route, a test and a document during one
  // session, so narrowing it to documents would leave most of the class open.
  const converted = normaliseLineEndings(absolute);

  // Carried through every exit below, because the rewrite note is about the
  // edit itself and must not be swallowed by a file that happens not to be
  // watched, or by a green rules:check.
  const rewriteNote = wholeFileRewriteNote(toolName, rel, absolute);
  const withNote = (text) => [rewriteNote, text].filter(Boolean).join("\n\n");

  // The protected list is read, not copied. Copying it is how docs/PROTECTED.txt
  // itself records losing three specifications for months.
  let watched = ["docs/SESSION.md"];
  try {
    const list = readFileSync(path.join(ROOT, "docs", "PROTECTED.txt"), "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"));
    watched = watched.concat(list);
  } catch {
    // Absent list: still watch SESSION.md.
  }
  if (!watched.includes(rel)) {
    // Reported rather than done silently: a hook that edits a file the model
    // just wrote and says nothing is a hook that will one day be blamed for a
    // change nobody made.
    const crlf = converted
      ? `Line endings in ${rel} were CRLF and were converted to LF (.gitattributes pins the repo to LF).`
      : null;
    const text = withNote(crlf);
    return text ? say(text) : process.stdout.write("{}");
  }

  if (!existsSync(CHECKER)) {
    const text = withNote(null);
    return text ? say(text) : process.stdout.write("{}");
  }

  try {
    const args = existsSync(TSX) ? [TSX, CHECKER] : [CHECKER];
    execFileSync(process.execPath, args, { cwd: ROOT, stdio: "pipe" });
    // Green as far as the rule checker is concerned; the count note may still
    // have something to say, and dropping it here is how the first version of
    // the rewrite note went missing on every green edit.
    const text = withNote(null);
    return text ? say(text) : process.stdout.write("{}");
  } catch (e) {
    const out = `${e.stdout ?? ""}${e.stderr ?? ""}`;
    const failing = out
      .split("\n")
      .filter((l) => /FAIL|chars >/.test(l))
      .join("\n");
    if (!failing) {
      // The checker did not produce a verdict, so there is no verdict to
      // report. Saying "RED" here would be the guard inventing a failure, which
      // is worse than the guard being absent.
      return say(
        withNote(
          `rules:check could NOT RUN after editing ${rel} (no verdict, not a failure). ` +
            `Run \`npm run rules:check\` by hand.${out ? `\n${out.slice(-400)}` : ""}`
        )
      );
    }
    return say(
      withNote(
        `rules:check is RED after editing ${rel} — fix it now rather than at commit time:\n${failing}`
      )
    );
  }
}

main().catch(() => process.stdout.write("{}"));
