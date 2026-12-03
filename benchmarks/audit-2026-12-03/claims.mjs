// Stage 1 probe: extract claims (paths, identifiers, CLI flags, npm scripts) from docs and check them against the repo.
import { readFileSync, existsSync, readdirSync, statSync } from "node:fs";
import path from "node:path";
const ROOT = process.argv[2] || process.cwd();
const DOCS = ["AGENTS.md", "ADOPT.md", "README.md", "docs/DECISIONS.md", "docs/CHANGELOG.md"];
const CODE_DIRS = ["scripts", "harness", ".claude", ".agents", "tests", ".github", ".githooks", ".cursor"];
const CODE_FILES = ["package.json", "zcode.json"];
const walk = (d, out = []) => {
  if (!existsSync(d)) return out;
  for (const e of readdirSync(d)) {
    if (e === "node_modules" || e === ".git" || e === ".observations") continue;
    const p = path.join(d, e);
    const s = statSync(p);
    if (s.isDirectory()) walk(p, out); else out.push(p);
  }
  return out;
};
const codeFiles = [...CODE_DIRS.flatMap((d) => walk(path.join(ROOT, d))), ...CODE_FILES.map((f) => path.join(ROOT, f))].filter((f) => existsSync(f));
const jsFiles = codeFiles.filter((f) => /\.(mjs|js|cjs|json|yml|yaml)$/.test(f) || f.endsWith("pre-commit"));
const jsCorpus = jsFiles.map((f) => readFileSync(f, "utf8")).join("\n");
const pkg = JSON.parse(readFileSync(path.join(ROOT, "package.json"), "utf8"));
const res = { paths: new Map(), ids: new Map(), flags: new Map(), npm: new Map() };
const add = (m, k, where) => { if (!m.has(k)) m.set(k, []); m.get(k).push(where); };
const PATH_RE = /^(?:\.{0,2}\/)?(?:\.?[\w-]+\/)*\.?[\w.-]+\.(?:mjs|js|ts|md|json|ya?ml|txt|mdc|sh|toml)$|^(?:\.claude|\.agents|scripts|harness|docs|tests|benchmarks|\.github|\.githooks|\.cursor)\/[\w./*-]*$/;
for (const doc of DOCS) {
  const text = readFileSync(path.join(ROOT, doc), "utf8");
  text.split("\n").forEach((line, i) => {
    const where = `${doc}:${i + 1}`;
    for (const m of line.matchAll(/npm run ([a-z][\w:-]*)|npm test\b/g)) add(res.npm, m[1] || "test", where);
    for (const m of line.matchAll(/`([^`]+)`/g)) {
      const raw = m[1].trim();
      for (const tok of raw.split(/\s+/)) {
        const t = tok.replace(/[),.;:]+$/, "").replace(/#L\d+(-L?\d+)?$/, "").replace(/^\(/, "");
        if (/^--[a-z][a-z0-9-]+/.test(t)) add(res.flags, t.replace(/=.*$/, ""), where);
        else if (PATH_RE.test(t) && !/[<>{}~$]/.test(t)) add(res.paths, t.replace(/^\.\//, ""), where);
        else if (/^[A-Za-z_][A-Za-z0-9_]{5,}(\(\))?$/.test(t) && (/[a-z][A-Z]/.test(t) || /^[A-Z][A-Z0-9_]+$/.test(t))) add(res.ids, t.replace(/\(\)$/, ""), where);
      }
    }
  });
}
const all = walk(ROOT).map((f) => path.relative(ROOT, f));
const globMatch = (pat) => { const re = new RegExp("^" + pat.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*/g, "\0").replace(/\*/g, "[^/]*").replace(/\0/g, ".*") + "$"); return all.some((f) => re.test(f)); };
const missing = { paths: [], ids: [], flags: [], npm: [] };
const basenames = new Set(all.map((f) => path.basename(f)));
for (const [p, w] of res.paths) {
  const ok = p.includes("*") ? globMatch(p) : p.includes("/") ? existsSync(path.join(ROOT, p)) : existsSync(path.join(ROOT, p)) || basenames.has(p);
  if (!ok) missing.paths.push([p, w]);
}
for (const [id, w] of res.ids) if (!new RegExp(`\\b${id}\\b`).test(jsCorpus)) missing.ids.push([id, w]);
for (const [f, w] of res.flags) if (!jsCorpus.includes(f)) missing.flags.push([f, w]);
for (const [s, w] of res.npm) if (!pkg.scripts?.[s]) missing.npm.push([s, w]);
const fmt = (arr) => arr.map(([k, w]) => `  - ${k}  <- ${[...new Set(w)].slice(0, 3).join(", ")}${w.length > 3 ? ` (+${w.length - 3})` : ""}`).join("\n");
console.log(`checked: paths=${res.paths.size} identifiers=${res.ids.size} flags=${res.flags.size} npm=${res.npm.size}`);
for (const k of ["paths", "ids", "flags", "npm"]) console.log(`\nMISSING ${k} (${missing[k].length}):\n${fmt(missing[k])}`);
