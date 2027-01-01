// What a path names and where it leads, for `core.mjs` and the guards: the names of secret files, links, `..`, second names of a file, and the folder a
// command is in after `cd` or `Set-Location`. A file is judged by that place, however its path is written (DECISIONS 2027-01-01). Nothing here imports `core.mjs`.
import { lstatSync, readdirSync, readlinkSync } from "node:fs";
import os from "node:os";
import path from "node:path";

export const setOf = (words) => new Set(words.split(" "));

// --- 1. Names of secret files -------------------------------------------------

const SAFE_ENV_SUFFIX = /\.(example|sample|template|dist|defaults?|schema|test)$/i;
// For text in small letters: under the flag `i` a class like `[^/]` makes V8 pair all letters of Unicode, and every hook is a new process.
const SECRET_PATH_RE = /(?:^|\/)(?:\.aws\/(?:credentials|config|\*)|\.docker\/config\.json|\.kube\/config|\.azure\/msal_token_cache\.json|\.config\/gh\/hosts\.yml|\.claude\/\.credentials\.json|\.agent-harness(?:\/.*)?|\.(?:git-credentials|pgpass|my\.cnf|yarnrc\.yml|pnpmrc|credentials\.json)|credentials\.json|service-account[^/]*\.json|[^/]+\.tfvars(?:\.json)?|\.cargo\/credentials(?:\.toml)?|\.terraform\.d\/credentials\.tfrc\.json|\.config\/gcloud\/(?:application_default_credentials\.json|credentials\.db|access_tokens\.db)|proc\/[^/]+(?:\/task\/[^/]+)?\/environ)$/;
/** `p` with the home folder for `~` and, beside it, that of the user `name` for `~name`. */
export const expandHomePath = (p) => String(p ?? "").replace(/^~([a-z_][\w.-]*)?(?=\/|$)/i, (_, name) => { const home = os.homedir().replace(/\\/g, "/"); return name ? path.posix.join(path.posix.dirname(home), name) : home; });
/** `p` without what PowerShell, Windows and an address may write in front of a path, and with `.` for the folder the shell itself is in, as a name counts from each folder it has been in also for `~-` and `~1`; that of another process the disk tells. */
function bare(p) {
  const text = String(p ?? "").replace(/^(?:(?:[\w.]+[\\/])?FileSystem::|[\\/]{2}[?.][\\/](?=[a-z]:)|file:\/\/(?:localhost)?(?=[/.]))/i, "").replace(/^(?:%CD%|~(?:[-+]\d*|\d+))(?=[\\/]|$)/i, ".");
  if (!/^[/.]*\/proc\//.test(text)) return text;
  return text.replace(/\/(?:\.?\/)+/g, "/").replace(/^\/proc\/(?:(?:thread-)?self|\$(?:\$|\{?(?:BASHPID|PPID)\}?))(?:\/task\/[^/]+)?(?=\/)/, "/proc/self").replace(/^\/proc\/self\/cwd(?=\/|$)/, ".");
}
// On Windows Git Bash writes `/c/x` for `C:\x`.
const withDrive = process.platform === "win32" ? (p) => p.replace(/^\/([a-z])(?:\/|$)/i, "$1:/") : (p) => p;
/** `p` with `/` between its parts, and the home folder for `~`, `$HOME` and the names PowerShell and cmd have for it. */
export const homePath = (p) => withDrive(expandHomePath(bare(p).replace(/\\/g, "/"))).replace(/\$\{?(?:env:)?(?:HOME|USERPROFILE)(?:\}|(?!\w))|%(?:HOME|USERPROFILE)%/gi, () => expandHomePath("~"));

/** Strips Windows NTFS Alternate Data Stream suffixes (`::$DATA`, `:stream`) and trailing dots/spaces on every path segment while preserving drive letters and `.`/`..`. */
export function stripNtfsArtifacts(raw) {
  const s = String(raw ?? "").trim();
  if (!s) return "";
  const driveMatch = /^([A-Za-z]:)(.*)$/.exec(s);
  const drive = driveMatch ? driveMatch[1] : "";
  const rest = driveMatch ? driveMatch[2] : s;
  const parts = rest.split(/([/\\]+)/);
  for (let i = 0; i < parts.length; i += 2) {
    let seg = parts[i];
    if (!seg || seg === "." || seg === "..") continue;
    seg = seg.replace(/:.*$/, "");
    if (seg && seg !== "." && seg !== "..") { seg = seg.replace(/[. ]+$/, ""); }
    parts[i] = seg;
  }
  return `${drive}${parts.join("")}`;
}

/** Strips PowerShell single-character backtick escapes (e.g. ``.`e`nv`` -> `.env`). */
export const deobfuscatePsToken = (tok) => String(tok ?? "").replace(/`([^`\s])/g, "$1");

const SHORT_NAME_RE = /^([^~\\/]{1,8})~\d{1,6}(?:\.([^.\\/~]{1,3}))?$/;
// Secret file names whose 8.3 abbreviation is refused like the name itself (audit F33).
const SECRET_SHORT_PROBES = [".env", ".envrc", ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".pgpass", ".vault-token",
  "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials.json", "secrets.yaml", "secrets.yml", "secrets.json"];

/**
 * Audit F33: can the Windows 8.3 short name `seg` (`AGENTS~1.MD`, `ENV~1`, `.en~1`) stand for `longName`?
 * Short names drop leading dots and spaces, keep up to six leading characters and three of the extension.
 */
export function shortNameMatches(seg, longName) {
  const m = SHORT_NAME_RE.exec(String(seg ?? ""));
  if (!m) return false;
  const long = String(longName ?? "").replace(/^\.+/, "").replace(/\s+/g, "");
  const dot = long.lastIndexOf(".");
  const base = (dot > 0 ? long.slice(0, dot) : long).replace(/\./g, "").toUpperCase();
  const ext = dot > 0 ? long.slice(dot + 1).toUpperCase() : "";
  const prefix = m[1].replace(/^\.+/, "").toUpperCase();
  if (!prefix || !base.startsWith(prefix)) return false;
  return m[2] ? ext.startsWith(m[2].toUpperCase()) : true;
}

const isShortNameSeg = (seg) => SHORT_NAME_RE.test(String(seg ?? ""));

// Fix 15: `.env.production` → `ENV~1.PRO`, `.env.local` → `ENV~1.LOC`. The extension keeps three
// letters of the suffix, so only a safe suffix it abbreviates (`ENV~1.EXA`) is let through.
// `env.json` → `ENV~1.JSO` looks the same and is refused under its short name only.
const SAFE_ENV_WORDS = ["example", "sample", "template", "dist", "default", "defaults", "schema", "test"];
function isEnvFamilyShortName(seg) {
  const m = SHORT_NAME_RE.exec(String(seg ?? ""));
  if (!m || !m[2] || m[1].replace(/^\.+/, "").toUpperCase() !== "ENV") return false;
  const ext = m[2].toLowerCase();
  return !(ext.length === 3 ? SAFE_ENV_WORDS.some((w) => w.startsWith(ext)) : SAFE_ENV_WORDS.includes(ext));
}

/** Protected repository paths a path with 8.3 short-name segments can stand for (audit F33). */
export function expandShortRel(rel, candidates) {
  const segs = String(rel).split("/");
  if (!segs.some(isShortNameSeg)) return [];
  return candidates.filter((c) => { const cs = c.split("/"); return cs.length === segs.length && cs.every((p, i) => p.toLowerCase() === segs[i].toLowerCase() || shortNameMatches(segs[i], p)); });
}

/** True when a path, filename, or glob targets live credentials or private keys. */
export function isSecretName(name) {
  const cleaned = stripNtfsArtifacts(String(name ?? "").trim().replace(/^["']|["']$/g, ""));
  if (!cleaned || cleaned.startsWith("-")) return false;
  const base = path.posix.basename(cleaned.replace(/\\/g, "/"));
  if (!base) return false;
  // Audit F33: a short name that abbreviates a known secret name.
  if (isShortNameSeg(base) && SECRET_SHORT_PROBES.some((p) => shortNameMatches(base, p))) return true;
  if (isEnvFamilyShortName(base)) return true;
  if (/^\*?\.env\b/i.test(base) || /^\.env\*/i.test(base)) return !SAFE_ENV_SUFFIX.test(base);
  if (/^id_(?:\*|(?:rsa|dsa|ecdsa|ed25519)(?:\*|\..*)?)$/i.test(base) && !/\.pub$/i.test(base)) return true;
  return /^\.(npmrc|pypirc|netrc|envrc|vault-token)$/i.test(base) || /\.(pem|p12|pfx|key|keystore|jks)$/i.test(base) ||
    /^secrets?\.(?:ya?ml|json|toml)$/i.test(base); // audit F25
}

const GLOB_META_RE = /[*?[\]]/;
// Probe names a shell/PowerShell glob could expand to. kind: s = strong basename, g = generic
// extension (glob basename must start with a literal), d = needs a directory part in the glob.
export const SECRET_GLOB_PROBES = [
  ...[".env", ".env.local", ".env.production", ".env.development", ".env.prod", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    "server.pem", "server.key", "cert.p12", "cert.pfx", "app.keystore", "app.jks", ".npmrc", ".pypirc", ".netrc",
    ".git-credentials", ".pgpass", ".pnpmrc", "prod.tfvars"].map((p) => [p, "s"]),
  ...["credentials.json", "service-account.json", ".yarnrc.yml", ".my.cnf"].map((p) => [p, "g"]),
  ...[".aws/credentials", ".aws/config", ".docker/config.json", ".kube/config", ".config/gh/hosts.yml",
    ".claude/.credentials.json", ".agent-harness/state.json"].map((p) => [p, "d"]),
];

/** Regex source for a shell glob. What stands between two stars is taken where it fits first and for good (groups `g<at>_…`): with twenty stars, trying the other places would take minutes. */
export const globSource = (glob, at = 0, any = "[^/]") => glob.replace(/\[([\s\S][^\]]*)\]|\*+|[?.+^${}()|\\/[\]]/g, (c, set) =>
  (set ? `[${set.replace(/^!/, "^").replace(/[\\\]]/g, "\\$&")}]` : { "*": "\0", "?": any }[c[0]] ?? `\\${c}`)).split("\0")
  .map((part, i, all) => (i === 0 ? part : i === all.length - 1 ? `${any}*${part}` : `(?=(?<g${at}_${i}>${any}*?${part}))\\k<g${at}_${i}>`)).join("");
/** Regex source for glob path segments; a `**` segment spans directories. */
const globSegmentsToRegex = (segs) => segs.map((seg, i) => (seg === "**" ? ".*" : globSource(seg, i))).join("/");

/** Case-insensitive RegExp for a whole shell glob, in which a part `**` stands for any number of folders; an invalid class such as `[z-a]` matches literally, as in the shell. */
export const globToRegExp = (glob) => {
  const parts = glob.replace(/(?:(?<=^|\/)\*\*\/)+/g, "**/").split("/"), last = parts.length - 1;
  try { return new RegExp(`^${parts.map((part, i) => (part === "**" ? `(?:[^/]+/)*${i === last ? "[^/]*" : ""}` : `${globSource(part, i)}${i === last ? "" : "/"}`)).join("")}$`, "i"); } catch { return new RegExp(`^${glob.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}$`, "i"); }
};

/** True when a glob argument (`.en*`, `.e?v`, `*.pe?`, `.aws/cred*`) could expand to a secret file. */
export function globMayMatchSecret(raw) {
  const norm = String(raw ?? "").trim().replace(/^["']|["']$/g, "").replace(/\\/g, "/").replace(/^[a-z]:(?=\/)|\/+$/gi, "");
  if (!norm || norm.startsWith("-") || !GLOB_META_RE.test(norm) || norm.length > 512) return false;
  const gsegs = norm.split("/").filter((s) => s && s !== ".");
  if (!gsegs.length) return false;
  // `/proc/<any>/environ`, the environment of a program, and that of a part of it.
  const environ = norm[0] === "/" ? { 3: ["proc", "", "environ"], 5: ["proc", "", "task", "", "environ"] }[gsegs.length] : null;
  if (environ?.every((name, i) => !name || globToRegExp(gsegs[i]).test(name))) return true;
  const hasDir = gsegs.length > 1, base = gsegs[gsegs.length - 1], literalStart = !/^[*?[]/.test(base);
  const baseHasLiteral = Boolean(base.replace(/[*?[\]!]/g, ""));
  for (const [probe, kind] of SECRET_GLOB_PROBES) {
    if (kind === "d") { if (!hasDir) continue; } else { if (!baseHasLiteral) continue; if (kind === "g" && !literalStart) continue; }
    const psegs = probe.split("/"), n = Math.min(psegs.length, gsegs.length);
    if (kind === "d" && n < psegs.length) continue;
    const tailG = gsegs.slice(-n);
    if (kind === "d" && !tailG.slice(0, -1).every((s) => s !== "**" && Boolean(s.replace(/[*?[\]!]/g, "")))) continue;
    try { if (new RegExp(`^${globSegmentsToRegex(tailG)}$`, "i").test(psegs.slice(-n).join("/"))) return true; } catch { /* malformed glob: ignore */ }
  }
  return false;
}

/** True when a path or glob targets known secret files, cloud/CLI credentials, or harness audit/state. */
export function isSecretPath(raw) {
  const cleaned = stripNtfsArtifacts(String(raw ?? "").trim().replace(/^["']|["']$/g, ""));
  if (!cleaned || cleaned.startsWith("-")) return false;
  if (isSecretName(cleaned)) return true;
  if (GLOB_META_RE.test(cleaned) && globMayMatchSecret(cleaned)) return true;
  const norm = path.posix.normalize(expandHomePath(cleaned.replace(/\\/g, "/"))).replace(/\/+$/, "");
  const customHome = process.env.AGENT_HARNESS_HOME ? path.resolve(process.env.AGENT_HARNESS_HOME).replace(/\\/g, "/") : "";
  if (customHome.length > 4 && (cleaned.startsWith("~") || path.posix.isAbsolute(norm))) {
    const abs = path.resolve(norm).replace(/\\/g, "/");
    if (abs === customHome || abs.startsWith(`${customHome}/`)) return true;
  }
  const base = path.posix.basename(norm);
  if (/\.json$/i.test(base) && SAFE_ENV_SUFFIX.test(base.slice(0, -5))) return false;
  return SECRET_PATH_RE.test(norm.toLowerCase());
}

// --- 2. Where a name leads ----------------------------------------------------

/** What the disk has said in this decision. A test or an adapter makes several decisions in one process, and files change between them. */
let known = null;
/**
 * Notes that the command makes a link `name` to `to`, or that what stood at `to` has this name now: from here on the name, in large or small letters, leads there as
 * well, whatever stands on the disk. Of a `copy` only the links do: its files are files of their own.
 */
export function noteLink(name, to, copy = false) {
  const links = known?.get(noteLink) ?? new Map(), key = name.toLowerCase();
  known?.set(noteLink, links.set(key, new Map(links.get(key)).set(to, copy)));
  known?.delete(placesOf);
}
/** The links the command has made so far; `useLinks` counts with these from here on, or with none. */
export const linksSoFar = () => new Map(known?.get(noteLink));
export function useLinks(links = new Map()) { if (links.size > 0 || linksSoFar().size > 0) known?.delete(placesOf); known?.set(noteLink, links); }
/** `judge` as one decision: however many rules look at a name, the disk is asked about it once. */
export const oneDecision = (judge) => (...args) => {
  if (known) return judge(...args);
  known = new Map();
  try { return judge(...args); } finally { known = null; }
};
/** What `ask` finds out about `name`, or null where the disk does not say. */
function once(ask, name) {
  const answers = known?.get(ask) ?? new Map();
  known?.set(ask, answers);
  if (!answers.has(name)) { let answer = null; try { answer = ask(name) ?? null; } catch {} answers.set(name, answer); }
  return answers.get(name);
}
/** What stands at `name`: `{ to }` for a link, else whether it is a folder and how many names the file has. */
const look = (name) => { const st = lstatSync(name, { throwIfNoEntry: false }); return st && (st.isSymbolicLink() ? { to: readlinkSync(name) } : { dir: st.isDirectory(), names: st.isFile() ? st.nlink : 1 }); };
/** The names in the folder `dir`, each with 0 for a link, 1 for a folder or 2 for a file, in this order. */
const namesIn = (dir) => readdirSync(dir, { withFileTypes: true }).map((entry) => [entry.name, entry.isSymbolicLink() ? 0 : entry.isDirectory() ? 1 : 2]).sort(([, a], [, b]) => a - b);
/** The links in the folder `dir` that the command makes. */
const notedIn = (dir) => [...(known?.get(noteLink)?.keys() ?? [])].filter((name) => path.dirname(name) === dir.toLowerCase()).map((name) => [path.basename(name), 0]);
const numberOf = (name) => { const { dev, ino } = lstatSync(name, { bigint: true }); return `${dev}:${ino}`; };
const listOf = (dir) => namesIn(dir).flatMap(([name, kind]) => (kind === 1 ? filesUnder(path.join(dir, name)) : path.join(dir, name)));
/** Every file in the folder `dir`, and nothing when there is no such folder. A link in it counts as a file: links may lead in a circle. */
export const filesUnder = (dir) => once(listOf, dir) ?? [];

export const GLOB_CHARS_RE = /[*?[]/;
/** The parts of a path, the first one last. */
const partsOf = (text) => text.split(path.sep === "/" ? "/" : /[\\/]/).filter((part) => part && part !== ".").reverse();
/** The way on behind a link to `to` in the folder `at`. */
const behind = (at, to, rest, links) => { const { root } = path.parse(to); rest.push(...partsOf(to.slice(root.length))); return { at: root ? path.resolve(at, root) : at, rest, links }; };
/**
 * The places `word` leads to from the folder `from`, as the system finds them: every link on the way is followed, also one to a name that does not exist
 * yet, and `..` leaves the folder behind the link. What does not exist stays as it is written. The first place is that of the word itself; a pattern adds
 * what the names it finds do not tell: where a link leads, and files with a second name. A name that is secret itself is left to the rules for patterns, so
 * `cat *` is the same beside a `.env` and beside a link of this name. With `last` false a link at the end is meant itself, as for `rm`.
 */
function leadsTo(from, word = "", last = true) {
  const full = path.isAbsolute(word) ? word : `${from}/${word}`, top = path.parse(full).root, places = [];
  const queue = [], seen = new Set(), add = (way) => { const key = [way.found, way.at, ...way.rest].join("\0"); if (!seen.has(key)) { seen.add(key); queue.push(way); } };
  let noted = 0, looked = 0;
  add({ at: path.resolve(from, top), rest: partsOf(full.slice(top.length)), links: 0 });
  for (let { at, rest, links, found } of queue) {
    let gone = "";
    while (rest.length > 0) {
      const name = rest.pop();
      if (name === "..") { at = path.dirname(at); if (at.length < gone.length) gone = ""; continue; }
      const next = path.join(at, name), entry = gone ? null : once(look, next), follow = (last || rest.length > 0) && links < 64; // Linux gives up after 40, Windows after 63
      for (const [to, copy] of (follow && known?.get(noteLink)?.get(next.toLowerCase())) || []) {
        // The links of one command can double the ways at every step: `within` ends the decision here like one that takes too long.
        if (++noted > 1000) throw Object.assign(new Error("too many links"), { code: "ERR_SCRIPT_EXECUTION_TIMEOUT" });
        add({ ...behind(at, to, [...rest], links + 1), found: copy ? "copy" : undefined });
      }
      if (entry?.to !== undefined && follow) {
        ({ at, rest, links, found } = behind(at, entry.to, rest, links + 1));
        continue;
      }
      if (!entry && !gone) {
        gone = next;
        const fits = GLOB_CHARS_RE.test(name) ? globToRegExp(name) : null;
        // `**` may also stand for no folder at all.
        if (name === "**" && rest.length > 0) add({ at, rest: [...rest], links, found: found ?? true });
        // Each name costs a look at the disk, so a pattern gets no more than a thousand.
        for (const [own, kind] of fits ? [...notedIn(at), ...(once(namesIn, at) ?? [])] : []) if (fits.test(own) && (kind === 0 ? !isSecretPath(path.join(at, own)) : (kind === 1) === rest.length > 0) && ++looked <= 1000) add({ at, rest: [...rest, own], links, found: found ?? true });
      }
      at = next;
    }
    if (!found || (found === true && once(look, at)?.names > 1 && !isSecretPath(at))) places.push(at);
  }
  return places;
}
/** The real path of `abs`; what does not exist yet stays as it is written. */
export const realpathThroughAncestor = (abs) => leadsTo(path.resolve(abs))[0];

/** The absolute places a word of a command or a tool may mean from each of the folders `cwds` (null: unknown): as it is written, and where that leads. `last` as for `leadsTo`; a slash at the end follows a link there too. */
export function placesOf(word, cwds, last = true) {
  const asked = known?.get(placesOf) ?? new Map(), key = [word, last, ...cwds].join("\0");
  if (asked.has(key)) return asked.get(key);
  const places = new Set(), home = os.homedir(), realHome = realpathThroughAncestor(home), end = last || /[\\/]\.?$/.test(word);
  // A home folder that is a link itself: the rules know its files by the name of the link.
  const add = (place) => { places.add(place); if (realHome !== home && `${place}${path.sep}`.startsWith(`${realHome}${path.sep}`)) places.add(path.join(home, place.slice(realHome.length))); };
  // On Windows `\x` lies on the drive of the folder the command is in, not on that of the hook.
  const starts = [...cwds].filter(Boolean), tops = new Set([...starts, "/"].map((dir) => path.parse(path.resolve(dir)).root));
  // But for Windows `\` is a sign like any other in a name.
  for (const text of new Set([...[word, stripNtfsArtifacts(word)].map(homePath), ...(path.sep === "/" && word.includes("\\") ? [expandHomePath(bare(word))] : [])])) {
    for (const from of path.isAbsolute(text) ? tops : starts) {
      const written = path.resolve(from, text), share = /^[\\/]{2}/.test(written) ? path.parse(written).root : "";
      places.add(written);
      // No system opens a path as long as that, and a server that does not answer would hold the hook up.
      if (written.length > 4096 || (share && ![...cwds, home].some((dir) => dir && path.parse(dir).root === share))) continue;
      leadsTo(written, "", end).forEach(add);
      // Behind a link `..` is another folder for the system than in the text.
      if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(text)) leadsTo(from, text, end).forEach(add);
    }
  }
  known?.set(placesOf, asked.set(key, [...places]));
  return [...places];
}

/** `token` read from the working directory `cwd` when it is a relative path; other tokens, or no `cwd`, unchanged. */
export function atCwd(token, cwd) {
  const t = bare(token);
  if (!cwd || !t || t.startsWith("-") || /^(?:~[\w.-]*|\$\{?(?:env:)?(?:HOME|USERPROFILE)\}?|%(?:HOME|USERPROFILE)%)(?=[\\/]|$)/i.test(t)) return t;
  const slashed = t.replace(/\\/g, "/");
  // Not resolved: behind a link `..` is another folder than in the text.
  return path.isAbsolute(t) || path.posix.isAbsolute(slashed) || /^[a-zA-Z]:\//.test(slashed) ? t : `${cwd}/${t}`;
}

/** Whether `name`, seen from one of the folders `cwds`, may lead further than to one plain file: a link, a folder, a file with a second name or what is not there yet. */
export const leadsOn = (name, cwds) => placesOf(name, cwds, false).some((place) => { const at = once(look, place); return !at || at.to !== undefined || at.dir || at.names > 1; });

/** The files among `list()` that `place` is another name of (hard links). A file with one name needs no comparison. */
export const namesakes = (place, list) => (once(look, place)?.names > 1 ? once(list, "").filter((file) => file !== place && once(look, file)?.names > 1 && once(numberOf, file) === once(numberOf, place)) : []);

// --- 3. The folder a command is in ----------------------------------------------

/** Commands that change the folder: of the shells, of cmd and of PowerShell. */
export const MOVE_BINS = setOf("cd chdir pushd popd set-location sl push-location pop-location");
/** The options of `Set-Location` and its like whose value is no path, also shortened. */
const MOVE_VALUE_RE = /^-(?:st|e[arv]|in|iv|o[buv]|pi|pv|pr|w[av])[a-z]*$/i;
const folderAt = (name) => Boolean(once(look, realpathThroughAncestor(name))?.dir);
export const isFolder = (name) => once(folderAt, name) === true, isLink = (name) => once(look, name)?.to !== undefined;
/** Commands of PowerShell that give a path for a path, and the one that puts a path together. */
const SAME_PATH_RE = /^(?:resolve-path|rvpa|convert-path|cvpa|get-item|gi|join-path)$/i;
/** `cd -`, `cd +1` and `cd ~-` go to a folder the shell has been in. */
const PASSED_RE = /^(?:[-+]\d*$|~[-+\d])/;
/** The folders a command may be in, before it changes them. `now` is where the shell stands (null: nobody can tell). As a change may fail or never run (`false && cd /tmp`), `all` keeps every folder on the way. `lost`: one of them is any folder at all. */
export const foldersFrom = (start) => ({ now: start, all: new Set([start]), words: [], lost: false });
/** Follows the command in `folders` and says whether it changes the folder. A relative name counts from each of `all`. */
export function followFolder(folders, { bin, rawBin = "", args, argOffset }, unresolvedList = null, mode = "sh") {
  // cmd reads `cd..`, `cd\`, `cd..\docs` and `cd/d docs`, and PowerShell the first two.
  const attached = /^(?:cd|chdir)(?=[.~\\/])([^]+)$/i.exec(rawBin)?.[1], moves = MOVE_BINS.has(bin), passed = [...folders.all].filter(Boolean);
  if (!moves && !attached) { folders.words.push(rawBin, ...args); return false; }
  const words = [...(attached ? [[attached, argOffset - 1]] : []), ...args.map((arg, i) => [arg, argOffset + i])];
  // The command itself may have made the last ones that are not there yet.
  const from = [...passed.filter(isFolder), ...passed.filter((dir) => !isFolder(dir)).slice(-5)];
  // Any word that names a folder may be the one: behind an option nobody knows here, or as a part of a value that is known only at run time.
  const maybe = (word) => { const dirs = word ? placesOf(word, from).filter((dir) => isFolder(dir) || GLOB_CHARS_RE.test(dir)) : []; dirs.forEach((dir) => folders.all.add(dir)); return dirs.length > 0; };
  const named = [];
  for (const [k, [arg, at]] of words.entries()) {
    const [, option, value] = /^(-[-a-z@]+)(?::([^]*))?$/i.exec(arg) ?? [], word = option ? value : arg;
    if (!word || (/^\/d$/i.test(word) && words.length > 1)) continue;
    const text = homePath(word), unknown = PASSED_RE.test(word) || /[$`]/.test(text) || [...(unresolvedList?.[at] ?? [])].some((name) => !/^(?:HOME|USERPROFILE)$/i.test(name));
    if (moves && !MOVE_VALUE_RE.test(option ?? words[k - 1]?.[0] ?? "")) named.push(unknown ? null : text);
    maybe(word);
    if (unknown) for (const part of text.split(/[\s()'"`;|&,]+|\$\{?[\w:]+\}?/)) { maybe(part); maybe(part.replace(/^\/+/, "")); }
  }
  // `(Join-Path a b)` is `a/b`, `(Resolve-Path a).Path` is `a`; of other words that stand together nobody can tell what they give.
  if (SAME_PATH_RE.test(named[0])) {
    const [name] = named.splice(0, 1);
    if (/^\.(?:(?:provider)?path|fullname)$/i.test(named.at(-1))) named.pop();
    if (/^j/i.test(name) && !named.includes(null)) named.splice(0, named.length, named.join("/"));
  }
  let target = named.length > 1 || /^(?:get|read|select|find|new|invoke)-\w+$/i.test(named[0]) ? null : named[0];
  // Git tells the top folder of the project, and the folder of `mktemp` is empty.
  if (target === null && !args.every((arg) => arg === "--" || PASSED_RE.test(arg)) && !/--show-toplevel|\bmktemp\b/.test(args.join(" "))) folders.lost = true;
  // PowerShell takes the folder from the pipeline as well: `'docs' | Set-Location`. What another command puts there nobody can tell.
  if (target === undefined && !/^pop/.test(bin) && folders.words.splice(0).filter((word) => word[0] !== "-" && !SAME_PATH_RE.test(word)).map((word) => maybe(homePath(word))).includes(false) && mode === "ps") folders.lost = true;
  if (!moves || (target === undefined && bin === "push-location")) return moves;
  // Without a word `cd` goes home, and `pushd` to a folder of its stack.
  if (target === undefined && !/^p(?:ush|op)/.test(bin)) target = os.homedir();
  folders.now = target == null || !(folders.now || path.isAbsolute(target)) ? null : path.resolve(folders.now ?? "", target);
  folders.all.add(folders.now);
  return true;
}

// --- 4. What is secret there ----------------------------------------------------

/** Folders of keys and logins, folders that hold such ones among others, and files with logins, in the home folder. */
export const SECRET_FILES = [...setOf(".ssh/id_rsa .ssh/id_ed25519 .aws/credentials .aws/config .docker/config.json .kube/config .azure/msal_token_cache.json .config/gh/hosts.yml .config/gcloud/application_default_credentials.json "
  + ".config/gcloud/credentials.db .config/gcloud/access_tokens.db .terraform.d/credentials.tfrc.json .cargo/credentials .cargo/credentials.toml .claude/.credentials.json .netrc .npmrc .pnpmrc .yarnrc.yml .pypirc .git-credentials .pgpass .my.cnf .vault-token")];
const SECRET_FOLDERS = [".ssh", ".gnupg", ".aws", ".kube", ".docker", ".azure", ".config/gh", ".config/gcloud", ".terraform.d"], MIXED_FOLDERS = [".config", ".claude", ".cargo"];
/**
 * What the name of a folder or a file pattern, seen from `cwds` (null: unknown), tells of its files: "secrets", "some" secrets among them, or null.
 * `folder`: the files of a folder are read as well; `written`: the shell looks for a pattern, not `find`; `last` as for `placesOf`. Only links are looked up, so the answer is the same on every machine.
 */
export function secretsNamed(word, cwds, folder, written, last = true) {
  // Git Bash writes `C:/` as `/c/`.
  const slim = (p) => p.replace(/\\/g, "/").replace(/\/+$/, "").replace(/^\/([a-z])(?=\/|$)/i, "$1:").toLowerCase(), home = slim(os.homedir()), up = home.split("/"), text = homePath(deobfuscatePsToken(word).replace(/^~[a-z_][\w-]*(?=[\\/]|$)/i, "~"));
  if (path.posix.normalize(text).length > 4096) return null;
  const from = (name) => [path.posix.normalize(name), ...placesOf(name, cwds, last)].map(slim);
  // A pattern that finds one of these files counts for it, as in `~/.config/*/hosts.yml`; a star finds no name that begins with a dot. In `~/.ssh` a key may have any name.
  const finds = (glob, file) => { const own = glob.split("/"), names = file.split("/"); return own.length === names.length && own.every((part, i) => (names[i][0] !== "." || part[0] === ".") && globToRegExp(part).test(names[i])); };
  if (GLOB_CHARS_RE.test(text) && from(text).some((p) => GLOB_CHARS_RE.test(p) && (/(?:^|\/)\.(?:ssh|gnupg)\/(?!conf|know|auth|[^/]*\.pub$)[^/]*[*?[][^/]*$/.test(p) || (written && SECRET_FILES.some((file) => finds(p, `${home}/${file}`.toLowerCase())))))) return "secrets";
  if (!folder) return null;
  // `dir/*` are the files of `dir`.
  const seen = from(text.replace(/(^|\/)[*?]+(?:\/[*?]+)*\/?$/, "$1."));
  if (seen.some((p) => /(?:^|\/)(?:\.ssh|\.gnupg|private-keys-v1\.d)$/.test(p))) return "secrets";
  const tests = seen.map((p) => (GLOB_CHARS_RE.test(p) ? globToRegExp(p) : { test: (dir) => dir === p })), named = (dirs) => dirs.some((dir) => tests.some((t) => t.test(dir)));
  if (named(SECRET_FOLDERS.map((dir) => `${home}/${dir}`))) return "secrets";
  return named(["", ...up.map((_, i) => up.slice(0, i + 1).join("/")), ...MIXED_FOLDERS.map((dir) => `${home}/${dir}`)]) ? "some" : null;
}

/** Whether the file at the absolute `place` is secret. In a project that lies in a folder counted as secret as a whole, such as that of the harness, its own names decide. */
function isSecretPlace(place, root) {
  if (!isSecretPath(place)) return false;
  const rel = root ? path.relative(root, place) : "..";
  return rel !== "" && (/^\.\.(?:[\\/]|$)/.test(rel) || path.isAbsolute(rel) || isSecretPath(rel) || !isSecretPath(path.join(root, "x")));
}

const TREE_SKIP_DIRS = setOf(".git node_modules .venv venv __pycache__ target dist build");
/** The files with secret names in the tree `dir`, with `links` also its links to secrets and what stands behind the others, the upper folders first; null at the end of a walk cut off after `folders` folders or `names` names (audit F25). */
function* secretsIn(dir, links, folders = Infinity, names = 5000, fits = null) {
  // Links may lead in a circle: each folder behind one counts once, and `dir` itself once more when only the names that fit are looked at there.
  const queue = [[dir, 4]], seen = new Set(fits ? [] : [realpathThroughAncestor(dir)]), isNew = (name) => { const real = realpathThroughAncestor(name); return isFolder(name) && !seen.has(real) && seen.add(real); };
  for (const [at, depth] of queue) {
    let entries = [];
    try { entries = readdirSync(at, { withFileTypes: true }); } catch {}
    if (--folders < 0) return yield null;
    for (const entry of entries) {
      const name = () => path.join(at, entry.name), link = links && entry.isSymbolicLink();
      if (fits && at === dir && !fits.test(entry.name)) continue;
      if (--names < 0) return yield null;
      if (isSecretName(entry.name) || (link && (secretsNamed(name(), [dir], true) || leadsToSecret(name(), [dir])))) yield name();
      if (depth > 0 && !TREE_SKIP_DIRS.has(entry.name) && (entry.isDirectory() || (link && isNew(name())))) queue.push([name(), depth - 1]);
    }
  }
}
/** Whether a tree holds a secret file, or with `links` a link to one; a tree too large to be walked may hold one. */
export const treeHasSecret = (dir, links = false) => !secretsIn(dir, links).next().done;
/** Whether the tree `dir` holds a link to a secret under a name that does not tell it: a copy of what stands there keeps only this name. Of `dir` itself only the names that the simple pattern `part` finds count. */
export const linksToSecrets = (dir, part = "") => secretsIn(dir, true, Infinity, 5000, /^[\w.*?-]+$/.test(part) ?globToRegExp(part) : null).some((name) => name !== null && !isSecretName(path.basename(name)));

/** The secret files of the home folder and of the upper folders of the project. */
const listSecrets = (root) => [...SECRET_FILES.map((file) => path.join(os.homedir(), file)), ...[".ssh", ".gnupg/private-keys-v1.d"].flatMap((dir) => filesUnder(path.join(os.homedir(), dir))).filter((file) => !/[\\/](?:conf|know|auth)[^\\/]*$|\.pub$/.test(file)), ...(root ? secretsIn(root, false, 64) : [])].filter(Boolean);

export const secretFiles = (root) => once(listSecrets, root) ?? [];

/** Whether `word`, seen from one of the folders `cwds` (null: unknown), stands for a secret file although its text may not say so: in that folder, behind a link or under a second name. With `last` false only the name itself is meant, as for `rm` and `ls`, with null a link itself or what is in a file, as for `git add`. */
export function leadsToSecret(word, cwds, root = "", last = true) {
  const list = () => secretFiles(root);
  return placesOf(word, cwds, last).some((place) => isSecretPlace(place, root) || (last !== false && namesakes(place, list).length > 0));
}
/** The first of the `paths` given to a read tool that leads to a secret file or a folder of such files, or null. */
export const secretAmong = oneDecision((paths, cwds, root) => paths.find((name) => leadsToSecret(name, cwds, root) || secretsNamed(name, cwds, true) === "secrets") ?? null);

// --- 5. Paths that PowerShell puts together -------------------------------------

/** A string, a sign between two pieces, or a word of an expression in PowerShell. */
const PS_PIECE_RE = /\s*(?:('(?:[^']|'')*'|"(?:[^"`]|`[^])*")|([+,])|([\w$~.:\\/*?{}-]+))\s*/y;
/** The path that the expression `text` gives, or null: `Join-Path a b`, `Resolve-Path a`, `Split-Path a/b`, `'a' + 'b'`, `'{0}b' -f 'a'`; behind a `method` of `[IO.Path]` what that one makes of the values. */
function pathOf(text, method) {
  const words = [], signs = [];
  for (PS_PIECE_RE.lastIndex = 0; PS_PIECE_RE.lastIndex < text.length;) {
    const [, string, sign, word] = PS_PIECE_RE.exec(text) ?? [];
    if (sign) signs.push(sign);
    else if (string || word) words.push([string ? string.slice(1, -1).replace(/''/g, "'") : word.replace(/^\$\{?((?:\w+:)?\w+)\}?(?:\.(?:(?:provider)?path|fullname))?(?=[\\/]|$)/i, "$${$1}"), !string]);
    else return null;
  }
  const all = words.map(([word]) => word), [first = "", second = ""] = all, name = words[0]?.[1] ? first : "";
  const args = words.slice(1).filter(([word, plain]) => !plain || !/^-[a-z]+:?$/i.test(word)).map(([word, plain]) => (plain ? word.replace(/^-[a-z]+:/i, "") : word)), [arg = ""] = args;
  if (method) return /^(?:combine|join)$/i.test(method) ? all.join("/") : /^getfullpath$/i.test(method) ? first : null;
  if (/^join-path$/i.test(name)) return args.join("/");
  if (/^split-path$/i.test(name)) return path.posix[/\s-l/i.test(text) ? "basename" : "dirname"](arg.replace(/\\/g, "/"));
  if (SAME_PATH_RE.test(name)) return args.length === 1 ? arg : null;
  if (/^(?:get-location|gl|pwd)$/i.test(name)) return ".";
  if (/^-f$/i.test(second)) return first.replace(/\{(\d+)[^{}]*\}/g, (_, n) => all[Number(n) + 2] ?? "");
  return words.every(([word, plain]) => !plain || word[0] === "$") && !signs.includes(",") && words.length === signs.length + 1 ? all.join("") : null;
}
/** The command `text` of PowerShell with the paths it puts together written out: `(Join-Path a b)` becomes `'a/b'`. `nodesOf` finds the strings and groups of a text. */
export function foldPaths(text, nodesOf) {
  if (!text.includes("(")) return text;
  const nodes = nodesOf(text), fold = (from, to) => {
    let out = "";
    for (let i = from; i < to;) {
      const g = nodes.get(i), start = i;
      i = Math.max(g?.end ?? 0, i + 1);
      if (g?.kind !== '"' && g?.kind !== "(" && g?.kind !== "$(") { out += text.slice(start, i); continue; }
      const inner = g.text === undefined ? fold(g.from, g.to) : foldPaths(g.text, nodesOf), method = /\[(?:system\.)?io\.path\]::(\w+)\s*$/i.exec(out), value = g.kind === '"' ? null : pathOf(inner, method?.[1]);
      if (value === null) { out += text.slice(start, g.from) + inner + text.slice(g.to, i); continue; }
      if (method) out = out.slice(0, method.index);
      i += /^\.(?:(?:provider)?path|fullname)(?![\w.(])/i.exec(text.slice(i, i + 20))?.[0].length ?? 0;
      // In the place of a command, as in `(Get-Item a).Length`, a path alone would count as a program that runs.
      if (g.kind === "(" && /(?:^|[(;|{\n]|&&)\s*$/.test(out) && !/[\w\])]\($/.test(out)) out += "Write-Output ";
      const told = g.kind === "$(" ? value : value.includes("$") ? `"${value}"` : `'${value.replace(/'/g, "''")}'`;
      // The values of another method stay in its parentheses.
      out += g.kind === "(" && /[\w\])]$/.test(out) ? `(${told})` : told;
    }
    return out;
  };
  return fold(0, text.length);
}
