#!/usr/bin/env node
// PreToolUse on Write|Edit. One job: a protected document is not edited before
// its DECISIONS entry exists.
//
// Why a second guard when `rules:check` already checks this. Because of *when*.
// The checker runs at commit time and `after-docs.mjs` runs after the write —
// both correct, both late. MODEL-RULES §14 wants three things before a
// protected file changes: an explicit diff, the owner's yes, and an entry in
// `docs/DECISIONS.md` in the same change. A machine cannot see the owner's yes,
// but it can see the entry, and demanding the entry first reorders the work:
// the reasoning gets written while it is still in front of the model, not
// reconstructed afterwards to satisfy a red check.
//
// The shape is borrowed from ECC's GateGuard (MIT, github.com/affaan-m/ECC):
// deny the first attempt, name the facts that are missing, allow the retry once
// they exist. Their finding is that asking a model "are you sure?" changes
// nothing, while requiring a concrete artefact changes the output. Nothing of
// their code is used — this is ~60 lines against our own PROTECTED.txt.
//
// Blocks only writes to paths listed in docs/PROTECTED.txt, and never blocks
// DECISIONS.md itself. Any failure inside this hook allows the write: a guard
// that breaks the session when git is busy would be worse than the gap.
//
//   echo '{"tool_name":"Edit","tool_input":{"file_path":"docs/01-brief.md"}}' | node .claude/hooks/guard-docs.mjs
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";

const projectDir = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const DECISIONS = "docs/DECISIONS.md";

/** Paths from docs/PROTECTED.txt, comments and blank lines dropped. */
function protectedPaths() {
  const listing = readFileSync(path.join(projectDir, "docs/PROTECTED.txt"), "utf8");
  return listing
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"));
}

/**
 * True when this change adds an ENTRY to the journal — a dated heading, not a
 * touched file.
 *
 * The first version asked `git status --porcelain` whether DECISIONS.md had
 * changed at all, which a single appended space satisfies: the audit of
 * 2026-09-19 pointed out that the cheapest way past the guard was to breathe on
 * the file. What the rule actually asks for is a decision, and a decision has a
 * date and a sentence.
 *
 * «This change» is what `rules:check` reads at the same moment: the working
 * tree locally, the base diff only where `RULES_BASE_REF` is set (CI). The
 * first version compared against `origin/main` everywhere, and on a long branch
 * that is always true — `feat/local-dev` carried 25 entries `main` did not, so
 * every protected write passed (DECISIONS 2026-09-23).
 */
function decisionsEntryAdded() {
  // `HEAD` covers the ordinary case — the entry is written and the document
  // edited in the same sitting. `HEAD~1` covers the entry that went into the
  // previous commit, which is the shape of a two-step edit the owner approved
  // between the halves. A base ref only when one is set on purpose.
  const refs = ["HEAD", "HEAD~1"];
  if (process.env.RULES_BASE_REF) refs.unshift(process.env.RULES_BASE_REF);
  for (const ref of refs) {
    let diff = "";
    try {
      diff = execFileSync("git", ["diff", "--unified=0", ref, "--", DECISIONS], {
        cwd: projectDir,
        encoding: "utf8",
      });
    } catch {
      continue; // unknown ref (a fresh clone has no origin/main): try the next
    }
    // `## 2026-09-19 — …`: the shape every entry in the file carries, and the
    // shape `rules:check` reads when it checks that entries are never rewritten.
    if (/^\+## \d{4}-\d{2}-\d{2}\s+—/m.test(diff)) return true;
  }
  return false;
}

function read(stream) {
  return new Promise((resolve) => {
    let data = "";
    stream.setEncoding("utf8");
    stream.on("data", (chunk) => (data += chunk));
    stream.on("end", () => resolve(data));
  });
}

const raw = await read(process.stdin);
let target;
try {
  target = JSON.parse(raw)?.tool_input?.file_path;
} catch {
  process.exit(0); // unparseable payload: not this hook's business
}
if (!target) process.exit(0);

let relative;
try {
  relative = path.relative(projectDir, path.resolve(projectDir, target)).split(path.sep).join("/");
} catch {
  process.exit(0);
}

if (relative === DECISIONS) process.exit(0);

let blocked;
try {
  blocked = protectedPaths().includes(relative) && !decisionsEntryAdded();
} catch {
  process.exit(0); // no list, no git, no opinion
}

if (!blocked) process.exit(0);

process.stderr.write(
  [
    `Blocked: ${relative} is protected (docs/PROTECTED.txt) and ${DECISIONS} has no pending entry.`,
    "",
    "MODEL-RULES §14 — a protected file changes only with an explicit diff, the",
    "owner's yes, and a DECISIONS entry in the same change. Do these first:",
    "",
    "  1. Read the section you are changing (docs/INDEX.md gives its line).",
    "  2. Check brief §25 and §31 — the question may be closed already.",
    `  3. Append the entry to ${DECISIONS}: decision / why / rejected alternatives / status.`,
    "  4. Show the owner the exact old and new lines, and wait for the yes.",
    "",
    "The write is allowed again as soon as the dated entry exists.",
  ].join("\n"),
);
process.exit(2);
