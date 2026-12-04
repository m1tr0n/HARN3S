#!/usr/bin/env node
// Writes docs/DECISIONS-INDEX.md: one line per docs/DECISIONS.md entry with its date, title,
// status and the repository paths it names, so an agent greps the index instead of reading
// every entry (docs/PLAN-OPUS-5-5.md, C11). `--check` exits 1 when the index is stale.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const INDEX_FILE = "docs/DECISIONS-INDEX.md";
const MAX_TITLE = 110;

// A backticked token that reads as a repository path: has a slash or a file extension, no spaces,
// no URL scheme, no home or absolute prefix.
const PATH_TOKEN = /`([A-Za-z0-9._@-][A-Za-z0-9._@/*-]*)`/g;
const isRepoPath = (t) =>
  !/^[a-z]+:/i.test(t) && !t.startsWith("-") && !t.startsWith("~") && !t.startsWith("/") &&
  (/\//.test(t) || /\.(?:mjs|cjs|js|ts|md|mdc|json|ya?ml|txt|sh|py|toml)$/i.test(t)) && !/^\d/.test(t);

const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1).trimEnd()}…` : s);

/** Index entries of a DECISIONS.md text: `{ date, title, status, paths }`. */
export function parseDecisions(text) {
  // Fenced code is not a heading: a `## ` line inside it does not start an entry.
  const plain = String(text).replace(/\r\n/g, "\n").replace(/^```[\s\S]*?^```/gm, "");
  return plain.split(/^## /m).slice(1).map((entry) => {
    const heading = entry.split("\n")[0].trim();
    const m = heading.match(/^(\d{4}-\d{2}-\d{2})\s*[—-]\s*(.*)$/);
    const date = m ? m[1] : "";
    const title = (m ? m[2] : heading).replace(/`/g, "");
    const status = (entry.match(/\*\*Status:?\*\*\s*([^\n]*)/)?.[1] ?? "").split(/;|\.(?=\s|$)/)[0].replace(/`/g, "").trim() || "—";
    const decision = entry.match(/\*\*Decision:?\*\*([\s\S]*?)(?:\n- \*\*|$)/)?.[1] ?? entry;
    const paths = [...new Set([...decision.matchAll(PATH_TOKEN)].map((x) => x[1].replace(/\/+$/, "")).filter(isRepoPath))].sort();
    return { date, title, status, paths };
  });
}

/** The index document for a DECISIONS.md text. */
export function renderIndex(text) {
  const lines = parseDecisions(text).map(({ date, title, status, paths }) => {
    // Every path, none cut: an agent greps the index for a path and must find each entry naming it.
    const shown = paths.map((p) => `\`${p}\``).join(", ");
    return `- ${date || "undated"} — ${clip(title, MAX_TITLE)} · ${status}${shown ? ` · ${shown}` : ""}`;
  });
  return [
    "# Decisions index",
    "",
    "Generated from `docs/DECISIONS.md` by `npm run decisions:index`; do not edit by hand.",
    "One line per entry: date — title · status · paths the decision names. Grep a path, then read the entry.",
    "",
    ...lines,
    "",
  ].join("\n");
}

/** Whether the index on disk matches `docs/DECISIONS.md` (line endings ignored). */
export function indexIsCurrent(root = ROOT) {
  const decisions = path.join(root, "docs", "DECISIONS.md");
  const index = path.join(root, INDEX_FILE);
  if (!existsSync(decisions)) return true;
  if (!existsSync(index)) return false;
  return readFileSync(index, "utf8").replace(/\r\n/g, "\n") === renderIndex(readFileSync(decisions, "utf8"));
}

function main(argv) {
  const decisions = path.join(ROOT, "docs", "DECISIONS.md");
  if (!existsSync(decisions)) {
    console.error("decisions-index: no docs/DECISIONS.md");
    return 1;
  }
  if (argv.includes("--check")) {
    if (indexIsCurrent(ROOT)) return 0;
    console.error(`decisions-index: ${INDEX_FILE} is stale; run npm run decisions:index`);
    return 1;
  }
  const text = renderIndex(readFileSync(decisions, "utf8"));
  writeFileSync(path.join(ROOT, INDEX_FILE), text);
  console.log(`decisions-index: wrote ${INDEX_FILE} (${text.split("\n").filter((l) => l.startsWith("- ")).length} entries)`);
  return 0;
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  process.exitCode = main(process.argv.slice(2));
}
