#!/usr/bin/env node
// PostToolUse on Bash. Feeds the command sensor (the same command printing the same output three
// times in a row, `harness/global/audit.mjs`) and, unless started with `--sensor-only`, keeps a
// spool of large outputs on disk for hosts that do not keep them: for the user alone, with the keys,
// tokens and passwords it recognises blacked out. Claude Code saves large output itself, so
// `.claude/settings.json` passes `--sensor-only` (docs/PLAN-OPUS-5-5.md, C5).
// Exports `evaluate(payload, root, opts)` for zero-spawn in-process execution.
import { createHash } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { trackSessionAnomaly } from "../../harness/global/audit.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");
const LOUD_CHARS = 8_000;
const KEEP = 40;

const safeAnomaly = (root, sessionId, event) => { try { return trackSessionAnomaly(root, sessionId, event); } catch { return null; } };

function textOf(response) {
  if (typeof response === "string") return response;
  if (!response || typeof response !== "object") return "";
  const parts = [];
  for (const key of ["stdout", "stderr", "output", "content", "text"]) {
    const v = response[key];
    if (typeof v === "string") parts.push(v);
  }
  return parts.join("");
}

// What is blacked out before an output is kept. Two nets lie side by side. One reads the lines: what a name such as `SERVICE_API_KEY`,
// `"refreshToken"` or `--password` gives goes, on its line, below it or in the field beside it. The other one looks at the text alone: what has
// the shape of a known key or looks drawn by lot goes wherever it stands. In doubt both cut too much. An output can be one line of megabytes,
// so every look back or ahead that may be repeated is bounded.
const CUT = "[REDACTED]";
// The same in Russian: `Пароль для jane: …`, `Токен доступа: …`, `Секретный ключ = …`, `API-ключ: …`; up to three words before the sign.
const RUSSIAN_NAME = String.raw`(?<![а-яё])(?:парол(?:ь|я|е|ем|и)|токены?|(?:(?:секретн|приватн|закрыт)[а-яё]{2,3} |api[ -]?)ключ(?:а|ом|и)?|ключ(?:а|ом|и)? (?:api|доступа))(?![а-яё])(?:(?: [^\s:=,;"'()]{1,40}){1,3}(?=["']?[ \t]?[:=]))?`;
const SECRET_NAME = String.raw`(?:${RUSSIAN_NAME}|(?:(?:access|account|admin|aes|api|app|auth|client|consumer|crypto|decryption|encryption|hmac|jwt|license|master|preshared|private|recovery|rsa|secret|service|session|shared|signing|ssh|ssl|storage|stripe|symmetric|tls|unseal|vault|webhook)[ ._-]?(?:key|salt)` +
  String.raw`|[._-](?:keys?|pat|salt)(?![a-z])|secret|secure-?string|credential|passphrase|passw(?:or)?d|token(?!iz)|authorization|cookie|mnemonic|(?:basic|http|proxy)[._-]?auth|identified (?:by|(?:with|via) \S{1,60} (?:by|as|using)))[\w.-]{0,80}(?: \d{1,2}(?=:))?` +
  String.raw`|(?<![a-z])(?:auth|dsn|jwt|psk)|(?<!by|com|sur|tres|over|under)pass\d{0,2}|(?<!old)(?:pwd|pw)\d{0,2})(?![\w.-])`;
const ABOUT_A_SECRET = /(?:ref|name|path|file|type)s?$|(?:primary|foreign|public|cache|sort|partition)[._-]?keys?$/i;
const FILE_NAME = /\.(?:[cm]?[jt]sx?|json|ya?ml|toml|py|go|rs|rb|java|kts?|cs|php|md|txt|sh|html?|s?css|sql|lock|snap|vue|swift|cc?|cpp|hh?|tf|xml|conf|cfg|ini|log)$/i;
// Two fields side by side: `- name: DB_PASSWORD` and `value: …`.
const NAME_FIELD = /["']?(?<![\w.-])(?:[\w.-]{0,40}(?:name|key|id|label|field|variable)|type|purpose)\\{0,3}["']?[ \t]{0,9}[:=][ \t]{0,9}\\{0,3}["']?(?:[\w.-]{0,80}\/){0,9}$/i;
const VALUE_FIELD = String.raw`(?<![\w.-])[\w.-]{0,40}(?:values?|plaintext|default|content)(?![\w.-])`;
// A line that only says what the next ones hold: `"--password",`, `"Authorization",`, `<key>ApiKey</key>`; `variable "db_password" {`; `[tokens]`.
const SECTION = new RegExp(String.raw`^\[{1,2}[\w ."'-]{0,80}?${SECRET_NAME}["']?[ \t]*\]{1,2}[ \t]*$`, "i");
const LONE_NAME = new RegExp(String.raw`^(?:(?:- )?(?:["'](?:-[\w.-]{0,80}${SECRET_NAME}|[\w-]{0,40}(?:authorization|cookie|api-key|token))["'],?|<key>[^<>]{0,80}${SECRET_NAME}</key>)|- -[\w.-]{0,80}${SECRET_NAME})[ \t]*$`, "i");
const TERRAFORM_BLOCK = new RegExp(String.raw`^(?:variable|output)[ \t]+"[\w-]{0,80}${SECRET_NAME}"[ \t]*\{[ \t]*$`, "i");

// What stands between a name and its value. A quote can be written in the code of HTML, of a URL or of JSON.
const CODED = String.raw`&(?:quot|apos|#3[49]|#x2[27]);|%2[27]|\\u002[27]`, CODED_QUOTE = new RegExp(CODED, "iy");
const GIVES = new RegExp(String.raw`(?:\\{0,3}["']|${CODED}|${"`"}(?=[ \t]*=))?(?:\[\w{0,9}\]|\(\)|[\])])?[?!]?(?: for \S{1,99}?(?=[ \t]?[:=])| (?:id|value|string)(?=[ \t]{0,40}[:=]))?` +
  String.raw`[ \t]{0,40}(?:=>|(?<=\w[ \t]{1,9})->(?=[ \t])|:-|\|\||\?\?|or(?= ["'])|[:!=+?|]{0,2}=|:(?::(?=[ \t])|(?!:))|%3[ad])[ \t]{0,40}`, "iy");
const TYPED = /[ \t]{1,9}(?:[\w.*&<>[\]]{1,40}|\{[^{}\r\n]{0,40}\}) = (?=["'`])/y; // Go: `var password string = "…"`
const NEXT_WORD = /["']?[ \t](?=[^\s-])(?!\S{1,40}[ \t]{2,}\S)/y; // `--password …`, but not the text of a help page
const SETS = /\b(?:set(?: -\w{1,3})?|setx|setenv|ENV)[ \t]+$/; // `ENV DB_PASSWORD …`: the next word too
const NEXT_STRING = /(?:\\{0,3}["'])?(?: is| was| values| \.|\(\)\.\w{1,20})?[ \t]{0,40}(?:[,(][ \t]{0,40}|(?<=[ \t]))(?=[bfru]{0,2}\\{0,3}["'][^"'\r\n]{3})/iy; // `define('DB_PASSWORD', '…')`
// The next cell of a table: when it is the last one, or a word with more than letters.
const NEXT_COLUMN = /(?:[ \t]{2,40}|\t|[ \t]{0,40}[|│][ \t]{0,40})(?=[^\s|│]+[ \t]*[|│]?[ \t]*$|[^\s|│]{0,99}[^\sA-Za-z|│][^\s|│]{0,99}(?:[ \t]*[|│]|\t|[ \t]{2}))/y;
const SCHEME = /(?:basic|bearer|digest|negotiate|ntlm|token|api-?key|bot|ssws|sso-key|key)[ \t]+(?=[^\s=])/iy; // `Authorization: Basic …`

// Values that tell nothing: none, a type, a placeholder, a version; a number behind a name that counts; test results, folders.
const NOTHING = new RegExp(String.raw`(?:(?:true|false|null|none|nil|undefined|string|str|number|boolean|\{\}|\[\]|""|''|\*{3,}|<[\w .|-]{1,40}>|\((?:none|null|empty|unset|not set|optional|required|hidden|sensitive(?: value)?|known after apply)\))(?=[ \t]*(?:[,;)}\]\\#]|$)|[ \t]\|[ \t])` +
  String.raw`|["']?[\^~>=<v]{0,2}\d{1,5}\.\d{1,5}\.\d{1,5}(?:[-+.]?[a-z]{1,8}[.-]?\d{0,8})?["']?(?=[\s,;)}\]]|$))`, "iy");
const COUNTED = /(?:tokens|keys|cookies|secrets|credentials|токены|пароли)$|(?:count|limit|usage|used|total|budget|size|length|ttl|timeout)$/i;
const NUMBER = /["']?[\d.,]{1,16}(?:[kmb%]|ms|s)?["']?(?=[\s;)}\]|/]|,(?:\s|$|["'][\w.-]{1,80}["'][ \t]*:|(?<=:[\d.,]{1,16},)[\w-]{1,80}:|(?<==[\d.,]{1,16},)[\w-]{1,80}=[^\s=])|$)/iy;
const NO_PASSWORD = /["']?(?:\d{1,5}(?:\/\d{1,5}|%|\.)?(?=["']?(?:[\s,;:)\]}|]|$))|[~.]?\/|[A-Z]:\\)/iy;

// `A temporary password is generated for root@localhost: …`, or the value alone on the next line: a word with a digit and a letter, but no number, version or path.
const IN_A_SENTENCE = String.raw`(?!v?[\d.,:+-]+[a-z%]{0,3}(?:\s|$))["']?(?=[^\s\d]{0,99}\d)(?=[^\sa-z]{0,99}[a-z])[^\s/(){}<>"'${"`"}]{5,}[^\s/(){}<>"'${"`"}:]["']?(?!\S)`;
const BELOW_A_SENTENCE = new RegExp(String.raw`^(?:(?:new )?value:[ \t]*)?${IN_A_SENTENCE}[ \t]*$`, "i");
const NO_VALUE = /[ \t]*(?:(?<=[ \t])(?:#|\/\/)[ \t]|$)/y;
const BLOCK_TEXT = /(?:[!&]\S{1,60}[ \t]{1,9})?[|>][+-]?\d?[+-]?[ \t]{0,40}(?:#.{0,200})?$/y; // YAML: `password: |`
const HEREDOC = /<<[-~]?\\?["']?(\w{1,40})/;
const NEXT_FIELD = /[ \t]{1,9}(?:--?[a-z]|[\w.-]{1,80}=(?![=>\s]|$))|[,;&][ \t]{0,9}["']?[\w.%-]{1,80}["']?[ \t]{0,9}[:=](?![=:])/iy;
const GOES_ON = /[ \t]{0,40}(?:->|\+|\|\||\?\?|(?:or|if)[ \t]|["'`])|[^\s,;:)\]}>&|/\\#?]/y; // `"old" -> "new"`, `"a" + "b"`
const GOES_ON_BELOW = /(?:[ \t](?:[+.]|\|\||\?\?|or)|\+)[ \t]*$/;
const MAP_KEY = /^(?:"[^"]{0,200}"|'[^']{0,200}'|[\w./-]{1,200})[ \t]{0,40}(?::(?:[ \t]+|(?=["'[{]|$))|=>?[ \t]*(?=[^\s#=>]))/;

// What tools put in front of a line: a time, a container, the place in a file (`grep -n`, `cat -n`, `git blame`, the lines around an error).
const MARKS = new RegExp(String.raw`^(?:\^?[0-9a-f]{7,40} (?:\S{1,200} )?\([^()\n]{1,100} \d{4}-\d\d-\d\d [\d:]{8} [+-]\d{4} +\d{1,7}\) |\d{4}-\d\d-\d\dT[\d:.]{5,20}(?:Z|[+-]\d\d:?\d\d) | ?[\w.-]{1,60} {1,20}\| |\[[\w./:-]{1,80}\] |(?:(?:[A-Z]:)?[^:\n]{1,200}:)?\d{1,7}[:-]|[^\s:]{1,200}?-\d{1,7}-` +
  String.raw`|(?:[^\s:=]{0,200}/[^\s:=]{0,200}|[\w.-]{1,100}\.[A-Za-z]\w{0,9}):(?! \S)| {0,9}\d{1,7}\t|>? {0,9}\d{1,7} {1,9}[|│] ?)`);
// What may stand in front of the first name of a line.
const FRONT = /^[\s"'`[{(<>|│$#*+/-]*(?:(?:export|set(?: -\w{1,3})?|setx|setenv|declare -x|ENV|ARG)[ \t]+)?["']?$/i;

const PRIVATE_KEY = String.raw`[A-Z0-9 ]{0,40}PRIVATE KEY[A-Z ]{0,20}-----`;
const KEY_BLOCK = new RegExp(String.raw`-----BEGIN ${PRIVATE_KEY}(?:(?:(?!-----(?:BEGIN|END) ).)*-----END ${PRIVATE_KEY}|[^"'${"`"}]*)`, "g");
const KEY_END = new RegExp(`^.*?-----END ${PRIVATE_KEY}`);
const keyLine = (body) => new RegExp(String.raw`^[\s>|"'-]{0,60}(?:\+[ \t]{0,9}["'])?(?:${body})(?:\\[nr]|[\s"',+\\]){0,20}$`);
const KEY_LINE = keyLine(String.raw`[\w+/=]{16,}|(?:Proc-Type|DEK-Info|Version|Comment|Charset|Hash): .*|`), LAST_KEY_LINE = keyLine(String.raw`[\w+/=]{1,80}`);

const SHAPES = [
  // A key block in base64, but no certificate; a password hash; the last part of a webhook.
  String.raw`LS0tLS1CRUdJTi(?!BDRVJU)[\w+/=]+|\$(?:2[abxy]|[156y]|apr1|argon2\w{0,2}|scrypt)\$[\w./$,=+-]{20,}|(?<=hooks\.slack\.com/\w{1,20}/|/api/webhooks/\d{1,30}/)[^\s"'<>]+`,
  String.raw`sk-[\w-]{8,}|[rs]k_(?:live|test)_\w{8,}|whsec_\w{8,}|gh[oprsu]_\w{8,}|github_pat_\w{8,}|gl(?:pat|ptt|dt|rt|cbt|soat)-[\w-]{8,}`,
  String.raw`xox[a-z]-[\w-]{8,}|xapp-[\w-]{8,}|A[KS]IA[0-9A-Z]{8,}|AIza[\w-]{8,}|ya29\.[\w-]{8,}|GOCSPX-[\w-]{8,}|SG\.[\w-]{8,99}\.[\w-]{8,}`,
  String.raw`(?:npm|hf|gsk|dop_v1|sh(?:pat|pss|pca|ppa)|lin_api|rubygems)_[A-Za-z0-9]{16,}|dckr_pat_[\w-]{8,}|pypi-AgE[\w-]{8,}|hvs\.[\w-]{8,}|AGE-SECRET-KEY-1\w{8,}|\d{8,10}:AA[\w-]{33}`,
  String.raw`dapi[0-9a-f]{32}|xkeysib-[0-9a-f]{20,}|PMAK-[0-9a-f-]{24,}|key-[0-9a-f]{32}|pul-[0-9a-f]{40}|NRAK-[0-9A-Z]{20,}`,
  String.raw`(?:(?<![\w-])|(?<=%[0-9A-F]{2}))eyJ[\w-]{8,}\.eyJ[\w-]{8,}(?:\.[\w-]*)?`,
].join("|");
const IN_A_TAG = new RegExp(String.raw`^[\w.:-]{0,80}${SECRET_NAME}|\b(?:name|key|id)=["'][\w./:-]{0,80}${SECRET_NAME}["']`, "i");
const WORD = String.raw`(?:"[^"\n]*(?:"|$)|'[^'\n]*(?:'|$)|[^\s"'])+`; // of a command line
const BY_SHAPE = [
  [/\b(bearer)[ \t]+[\w.~+/=-]{8,}/gi, `$1 ${CUT}`],
  [/(\s(?:-[a-zA-Z]{0,8}[uU] ?|--(?:proxy-)?user[ =])(["'])[^\s:"']{1,100}:)(?:(?!\2)[^\n])+(?=\2)/g, `$1${CUT}`], // curl
  [/(\s(?:-[a-zA-Z]{0,8}[uU] ?|--(?:proxy-)?user[ =]|-pass(?:in|out)? ?(?=pass:))["']?[^\s:"']{1,100}:)[^\s"']+/g, `$1${CUT}`], // also openssl
  [new RegExp(String.raw`(?<=\b(?:mysql|mariadb)\w{0,9}\b[^\n|;&]{0,200}\s-p)(?![\s-])${WORD}|(?<=\b(?:(?:mongo\w{0,9}|login)\b[^\n|;&]{0,200}\s-p[ =]|(?:sshpass|docker login\b[^\n|;&]{0,200})\s-p ?))(?![\s=-])${WORD}|(?<=\b(?:redis-cli\b[^\n|;&]{0,200}\s-a|(?:sqlcmd|(?:un)?zip)\b[^\n|;&]{0,200}\s-P|ldap\w{1,9}\b[^\n|;&]{0,200}\s-w) ?)(?![\s-])${WORD}`, "gm"), CUT],
  [/(?<=\blogin[ \t]{1,9}\S{1,100}\s{1,40}password[ \t]{1,9})\S+|(?<=^[ \t]{0,20}(?:password|requirepass|masterauth)[ \t]{1,9})(?=[^\s=:]\S{0,99}[^a-z\s])\S+(?=[ \t]*$)/gim, CUT], // .netrc, redis.conf
  [new RegExp(String.raw`(?<=\b(?:password|passphrase|passcode|secret|token|(?:api|access|secret) key)(?:[ \t][^:\n]{1,120}:| is| was)[ \t]{1,4})${IN_A_SENTENCE}`, "gi"), CUT],
  [/(?<=[?&](?:key|sig|signature|x-amz-signature)=)[^\s&"'<>#]+/gi, CUT],
  [/(?<=:\/\/)[^\s"'<>`]+/g, withoutLogin],
  [/<([^<>\n]{1,200})>((?:<!\[CDATA\[(?:(?!\]\]>)[^]){0,500}\]\]>|[^<])+)(?=<\/)/g, (all, tag, value) => (IN_A_TAG.test(tag) ? `<${tag}>${value.replace(/\S(?:[^]*\S)?/, CUT)}` : all)], // `<password>…</password>`
  [new RegExp(`(?:(?<![A-Za-z0-9])|(?<=%[0-9A-F]{2}|/bot))(?:${SHAPES})`, "g"), CUT],
  [/(?<![\w+/-]|sha\d{1,3}:|\bh1:)(?!sha\d{1,3}-)[\w+/-]{24,}={0,2}/gi, (run) => (looksRandom(run) ? CUT : run)], // no digest
];

/** What stands behind `://`, without the password of each login in it. In doubt, a login ends at the last `@` in front of a query. */
function withoutLogin(run) {
  return run.split("://").map((url) => {
    const first = url.indexOf("@"), way = url.search(/[/?#]/), colon = url.search(/:(?!\d{0,5}(?:[/?#,]|$))/) + 1; // the colon of a port does not count
    if (first < 0 || url[0] === "[" || (way >= 0 && way < first && !(colon > 0 && colon <= way))) return url; // no login: `localhost:5173/@vite/client`
    const query = url.slice(first).search(/\?[\w.%[\]-]{1,60}=/), at = url.lastIndexOf("@", query < 0 ? url.length : first + query);
    const left = colon > 0 && colon < at ? url.slice(0, colon) + CUT + url.slice(at) : url;
    return first >= 20 && !(colon > 0 && colon < first) ? CUT + left.slice(first) : left; // a token in the place of the name
  }).join("://");
}

/** Whether letters and digits look drawn by lot: small, capital and digit take turns at two of five signs or more. In names made of words they do so less often. */
function looksRandom(run) {
  let seen = 0, last = 0, turns = 0, signs = 0;
  for (let i = 0; i < run.length; i += 1) {
    const c = run[i], kind = c >= "a" && c <= "z" ? 1 : c >= "A" && c <= "Z" ? 2 : c >= "0" && c <= "9" ? 4 : 0;
    if (!kind) continue;
    if (last && kind !== last) turns += 1;
    seen |= kind; last = kind; signs += 1;
  }
  return seen === 7 && turns >= 0.4 * (signs - 1);
}

/** Where the match of a sticky expression at `i` ends, or -1. */
const matchAt = (re, s, i) => { re.lastIndex = i; const m = re.exec(s); return m ? i + m[0].length : -1; };
const isBlank = (c) => c === " " || c === "\t";
const MARK_NUMBER = /[ >]{0,9}\d{1,9}/y, MARK_END = /(?:[:|│\]\t<>+#-]|(?:^|\s)(?:\/\/|\*)|\d\d:\d\d:\d\d[\d.,]{0,10}(?:Z|[+-]\d\d:?\d\d)?)$/;
const isFront = (line, from, to) => to >= from && to - from < 90 && FRONT.test(line.slice(from, to));

/**
 * Where the own text of two lines begins, behind what a tool has put in front of both (`a.yml:9:` and `a.yml-10-`, a time, a container): there they are the
 * same but for numbers and for `:` and `-`. Blanks behind it and the dash of a list belong to the text. In `a` the text begins at `limit` at the latest.
 */
function marksOf(a, b, limit, diff) {
  const start = diff && /^[ +-]/.test(a) && /^[ +-]/.test(b) ? 1 : 0;
  let end = [start, start], i = start, j = start;
  while (i < limit && j < b.length) {
    const x = a[i], y = b[j], before = a[i - 1] ?? " ";
    if (isBlank(x) && isBlank(y) && !isBlank(before)) end = [i, j];
    if (/[ \d>]/.test(x) && /[ \d>]/.test(y)) { // numbers of different length may end in the same column (`cat -n`)
      const n = matchAt(MARK_NUMBER, a, i), k = matchAt(MARK_NUMBER, b, j);
      if (n > 0 && k > 0) { i = n; j = k; continue; }
    }
    if ((x !== y && !(/[:-]/.test(x) && /[:-]/.test(y))) || (x === "-" && !/[\w)\]]/.test(before) && (i > 0 || /^- \S/.test(a)))) break;
    i += 1;
    j += 1;
    if (":|│]\t".includes(x) || (x === "-" && (x !== y || i === 1 || /(?:\d|\.\w{1,9})$/.test(a.slice(Math.max(0, i - 11), i - 1)))) || ("+#".includes(x) && isBlank(before))) end = [i, j];
  }
  const known = [a, b].map((line) => MARKS.exec(line)?.[0].length);
  return known[1] && known[0] > end[0] && known[0] <= limit ? known : end;
}

/** The first sign of `line` behind `from` and the first one behind list dashes and brackets: the columns of both and the place of the second. */
function leadOf(line, from) {
  let i = from;
  const skip = (n) => { for (i += n; isBlank(line[i]) && i - from < 1000;) i += 1; };
  skip(0);
  const start = i - from;
  while (/^(?:[-|│][ \t]|[[{(])/.test(line.slice(i, i + 2)) && i - from < 1000) skip(1);
  return { start, column: i - from, at: i };
}

/** The end of the string that opens at `i`, or -1. Its quotes may have backslashes in front of them (JSON in a string). */
function endOfString(line, i) {
  let level = 0, slashes = 0;
  while (line[i] === "\\") { level += 1; i += 1; }
  for (let k = i + 1; k < line.length; k += 1) {
    if (line[k] === "\\") { slashes += 1; continue; }
    if (line[k] === line[i]) {
      if (slashes < level) return k - slashes; // the string around it ends here
      if (level ? slashes === level : slashes % 2 === 0) return k + 1;
    }
    slashes = 0;
  }
  return -1;
}

/** The end of a value without quotes: at the quote or bracket around it or at the next field; with `whole`, at the end of the line. */
function endOfBare(line, i, open, whole, limit = line.length) {
  const closing = { "[": "]", "{": "}", "(": ")" }[line[i]]; // a list, an object, a sum: up to its own bracket
  let depth = 0;
  for (let k = i; k < line.length && k < limit; k += 1) {
    const c = line[k];
    if (c === open) return { to: k };
    if (c === "\\") k += 1;
    else if (open || whole) continue;
    else if (c === '"' || c === "'" || c === "`") { k = endOfString(line, k) - 1; if (k < 0) break; }
    else if (closing ? c === line[i] : "([{".includes(c)) depth += 1;
    else if (closing ? c === closing : ")]}".includes(c)) { depth -= 1; if (depth <= 0 && (closing || depth < 0)) return { to: closing ? k + 1 : k }; }
    else if (depth === 0 && " \t,;&".includes(c) && (k > i || c !== "&") && matchAt(NEXT_FIELD, line, k) > 0) return { to: k };
  }
  return { to: line.length, unclosed: depth > 0 };
}

/** The end of a word of the shell: at the first blank outside of quotes. */
function endOfWord(line, i) {
  let k = i;
  while (k < line.length && !isBlank(line[k])) {
    k = /["'`]/.test(line[k]) ? endOfString(line, k) : k + (line[k] === "\\" ? 2 : 1);
    if (k < 0) return line.length;
  }
  return Math.min(k, line.length);
}

/** The quote that is open at `to`, when `open` is the one open at `from`. */
function quoteAt(line, from, to, open) {
  for (let k = from; k < to; k += 1) {
    const c = line[k];
    if (c === "\\") k += 1;
    else if (open) { if (c === open) open = ""; }
    else if (c === '"' || c === "`" || (c === "'" && !/\w/.test(line[k - 1] ?? ""))) open = c;
  }
  return open;
}

/** The end of the object or tag that holds the place `i`, as far as 500 signs ahead. */
function endOfObject(line, i) {
  let k = i;
  for (let depth = 0; k < line.length && k - i < 500; k += 1) {
    if ("{(".includes(line[k])) depth += 1;
    else if ("})>".includes(line[k]) && (depth -= 1) < 0) break;
  }
  return k;
}

/** The marks in front of line `i`: known ones, or those it shares with the line above or below. The text begins at `limit` at the latest. */
function marksIn({ lines, diff }, line, i, limit) {
  let marks = MARKS.exec(line)?.[0].length ?? (diff && /^[ +-]/.test(line) ? 1 : 0);
  for (const other of [lines[i - 1], lines[i + 1]]) {
    const [a] = other ? marksOf(line, other, limit, diff) : [0];
    if (a > marks && MARK_END.test(line.slice(Math.max(0, a - 40), a))) marks = a;
  }
  return marks;
}

/** The next line, 100 ahead at most, in which `test` finds something; or 0. */
function findBelow({ lines }, i, test) {
  for (let k = i + 1; k < lines.length && k <= i + 100; k += 1) if (test(lines[k])) return k;
  return 0;
}

/** `line` without what belongs to the name above it, or null when nothing does. */
function cutBelow(doc, line, i) {
  const { below, diff } = doc;
  if (!below) return null;
  const { from, at, kind } = below, [a, b] = marksOf(from, line, at, diff), own = leadOf(line, b);
  if (own.at >= line.length) return line; // an empty line behind its marks
  const cut = () => line.slice(0, own.at) + CUT, rest = line.slice(own.at, own.at + 500), none = () => { doc.below = null; return null; };
  if (kind === "until") return i < below.end ? cut() : none();
  if (kind === "sentence") return BELOW_A_SENTENCE.test(rest) && (below.any || /^\w{0,4} ?value:/i.test(rest)) ? cut() : none();

  const first = leadOf(from, a).start, isList = own.column > own.start, closes = /^[\])}]/.test(rest);
  if (kind === "next" || kind === "more") {
    const given = kind === "next" ? (below.any || own.start > first) && !/^["']?-/.test(rest)
      : below.open || (/^(?:[+.|?&]{1,2}[ \t]*)?[bfru]{0,2}["'`]/i.test(rest) && !/^["'][^"']{0,200}["'][ \t]*:/.test(rest));
    if (!given) return none();
    doc.below = /[;,)][ \t]*$/.test(line.slice(-20)) ? null : { from, at, kind: "more", open: GOES_ON_BELOW.test(line.slice(-20)) };
    return cut();
  }

  let isInside;
  if (kind === "section") isInside = MAP_KEY.test(rest);
  else if (kind === "inside") {
    // The first line below tells whether what is in the brackets is indented.
    below.flat ??= own.start <= first && findBelow(doc, i, (l) => /^[\])}]/.test(l.slice(leadOf(l, marksOf(from, l, at, diff)[1]).at))) > 0;
    isInside = own.start > first || (below.flat && !closes);
  } else isInside = isFront(from, a, at) && (own.start > at - a || (kind === "map" && isList && own.start === at - a));

  const note = /^(?:#+|\/\/)/.exec(rest)?.[0].length;
  if (!isInside && note) { // a line commented out does not end what is around it
    if (own.column + note + leadOf(line, own.at + note).start > (kind === "inside" ? first : at - a)) return cut();
    return cutLine(doc, line, i);
  }
  if (!isInside) return kind === "map" && BELOW_A_SENTENCE.test(rest) ? cut() : none();
  if (kind === "text") return cut();
  const mapKey = MAP_KEY.exec(rest)?.[0] ?? "", end = own.at + (isList && /=>?[ \t]*$/.test(mapKey) ? 0 : mapKey.length);
  return !/[\p{L}\p{N}]/u.test(line.slice(end)) || matchAt(NOTHING, line, end) > 0 ? line : line.slice(0, end) + CUT;
}

/** Where the value ends that begins at `from`, or -1 when it is none. What goes on in the next lines is noted in `doc.below`. */
function endOfValue(doc, i, { line, name, after, s, from, at, how, separator, first, open, isString, isBracket }) {
  const rest = line.slice(from, from + 60), coded = matchAt(CODED_QUOTE, line, from), heredoc = HEREDOC.exec(rest);
  if (coded > 0) {
    const to = line.indexOf(line.slice(from, coded), coded);
    return to < 0 ? line.length : to + coded - from;
  }
  if (heredoc) {
    doc.below = { from: line, at, kind: "until", end: findBelow(doc, i, (l) => l.trimEnd().endsWith(heredoc[1])) };
    return line.length;
  }
  if (isString) {
    const quote = /^(?:"""|'''|```)/.exec(rest)?.[0] ?? (/^["'`]/.test(rest) ? rest[0] : "");
    const to = quote.length > 1 ? line.indexOf(quote, from + 3) + 3 : endOfString(line, from);
    if (to < (quote.length > 1 ? 3 : 0)) { // the string ends further down
      const end = quote ? findBelow(doc, i, (l) => l.includes(quote)) : 0;
      doc.below = end ? { from: line, at, kind: "until", end, quote } : { from: line, at, kind: "text" };
      return line.length;
    }
    if (how === NEXT_STRING && /^[ \t]*(?:=>|:(?!:))/.test(line.slice(to, to + 20))) return -1; // the next name of a list
    return matchAt(GOES_ON, line, to) > 0 ? endOfBare(line, to, "", first).to : to;
  }
  if (isBracket) {
    if (line[s - 1] === "/") return -1; // `"node_modules/js-tokens": {`
    const isArrow = separator.endsWith("=>") && rest[0] !== "[" && !/^\\{0,3}["'\]]/.test(after);
    const { to, unclosed } = endOfBare(line, from, open, false, isArrow ? from + 500 : line.length);
    if (unclosed && isArrow) return -1; // a function: `(token) => {`
    if (unclosed) doc.below = { from: line, at, kind: "inside" };
    if (unclosed) return line.slice(from + 1).trim() ? to : -1;
    return (first && line[from - 1] === "=") || matchAt(GOES_ON, line, to) > 0 ? endOfBare(line, to, open, first).to : to; // `DB_PASSWORD=[a] b`
  }
  const { to } = endOfBare(line, Math.max(from, matchAt(SCHEME, line, from)), open, first || /authorization|cookie/i.test(name));
  return open && line[to] === open && /["'\\\w$]/.test(line[to + 1] ?? "") ? endOfWord(line, to + 1) : to; // the shell: 'a'"'"'b'
}

/** `line` without its secret values. */
function cutLine(doc, line, i) {
  let valueAt = -1; // the first field of the line, when it stands in the column of a name field above
  if (doc.beside) {
    const { from, at } = doc.beside, [a, b] = marksOf(from, line, at, doc.diff), own = leadOf(line, b);
    if (own.start < at - a) doc.beside = null;
    else if (own.column === at - a) valueAt = own.at;
  }

  const { names } = doc;
  names.lastIndex = 0;
  let m = names.exec(line);
  if (!m) return line;
  const marks = marksIn(doc, line, i, m.index), lead = leadOf(line, marks), head = line.slice(lead.at, lead.at + 300);
  if (LONE_NAME.test(lead.column > lead.start ? `- ${head}` : head)) doc.below = { from: line, at: lead.at, kind: "next", any: true };
  if (TERRAFORM_BLOCK.test(head)) { doc.below = { from: line, at: lead.at, kind: "inside" }; return line; }
  if (SECTION.test(line.slice(marks, marks + 300).trimStart())) { doc.below = { from: line, at: marks + lead.start, kind: "section" }; return line; }

  let result = "", done = 0, seen = 0, open = "", objectEnd = 0, told = false;
  for (; m; m = names.exec(line)) {
    const e = m.index + m[0].length, begin = Math.max(done, m.index < marks ? Number(doc.diff) : marks);
    let s = m.index;
    while (s > begin && m.index - s < 200 && /[\w.$-]/.test(line[s - 1])) s -= 1;
    const name = line.slice(s, e), after = line.slice(e, e + 60), before = line.slice(Math.max(0, s - 120), s);
    // Behind the first name of a line the value is the rest of it: `DB_PASSWORD=two words`.
    const first = !name.startsWith("--") && (isFront(line, 0, s) || isFront(line, marks, s));
    if (m.groups.value !== undefined) {
      if (m.index >= objectEnd && !(valueAt >= 0 && m.index <= valueAt + 1)) { names.lastIndex = m.index + 1; continue; }
      doc.beside = null;
    } else {
      if (ABOUT_A_SECRET.test(name) || (/\w\($/.test(before) && /^\)!?:/.test(after)) || (/^\.keys?$/i.test(m[0]) && !first && !/["'/:=] ?$/.test(before))) continue; // `fix(token): …`; code: `event.key === "Enter"`
      if (FILE_NAME.test(name) && (line[s - 1] === "/" || !/^(?:\\{0,3}["'][ \t]*:|[ \t]*=)/.test(after)) && !(first && /^:[ \t]/.test(after))) continue;
      const field = /^\\{0,3}["']?(?:[ \t]*(?:[,;}\])<>/]|$)|(?<=["'])[ \t])/.test(after) && NAME_FIELD.exec(before);
      if (field) {
        if (e > objectEnd) objectEnd = endOfObject(line, e);
        doc.beside = { from: line, at: s - field[0].length };
      }
    }

    const short = /^\$?(?:pass|pwd)$/i.test(name); // also a verb, a test result, a folder
    let from = -1, how;
    for (how of short ? [GIVES] : [GIVES, TYPED, (name[0] === "-" || (first && SETS.test(before))) && NEXT_WORD, NEXT_STRING, first && NEXT_COLUMN]) if (how && (from = matchAt(how, line, e)) > 0) break;
    told ||= from < 0;
    if (from < 0 || matchAt(NOTHING, line, from) > 0 || (COUNTED.test(name) && matchAt(NUMBER, line, from) > 0)) continue;
    if (short && line[s - 1] !== ";" && matchAt(NO_PASSWORD, line, from) > 0) continue;

    const separator = how === GIVES ? line.slice(e, from).trimEnd() : "", at = s - /[\\"'`]*$/.exec(before)[0].length;
    if (matchAt(NO_VALUE, line, from) > 0) { // the value begins below the name
      const kind = separator.endsWith("=>") || /[ \t]=$/.test(separator) ? "next" : separator.endsWith(":") && "map";
      if (kind) doc.below = { from: line, at, kind, any: separator.endsWith("=>") };
      continue;
    }
    if (separator.endsWith(":") && matchAt(BLOCK_TEXT, line, from) > 0) { doc.below = { from: line, at, kind: "text" }; continue; }
    open = quoteAt(line, seen, from, open);
    seen = from;
    const rest = line.slice(from, from + 20), isBracket = /^[[{(]/.test(rest), isString = /^\\{0,8}["'`]/.test(rest) && !(rest[0] === open && /^.(?:[\s,;:)\]}]|$)/.test(rest));
    const to = endOfValue(doc, i, { line, name, after, s, from, at, how, separator, first, open, isString, isBracket });
    if (to <= from) continue;
    const goesOn = to === line.length && !isBracket && GOES_ON_BELOW.test(line.slice(-20));
    if (!doc.below && (goesOn || (isString && /^[ \t]*\\?$/.test(line.slice(to, to + 20))))) doc.below = { from: line, at, kind: "more", open: goesOn };
    result += line.slice(done, from) + CUT;
    done = names.lastIndex = to;
  }
  if (told && !doc.below) doc.below = { from: line, at: lead.at, kind: "sentence", any: /:[ \t]*$|\bform-data;/.test(line.slice(-300)) };
  return done ? result + line.slice(done) : line;
}

/** Line `i` without the private key in it, or null when nothing else is left to read. The lines above go too when the text begins inside a key. */
function cutKey(doc, i) {
  const { lines, out, diff, key } = doc;
  let line = lines[i], shown = "";
  if (!line.includes("PRIVATE KEY")) {
    const own = key && line.slice(marksOf(key.from, line, key.at, diff)[1]);
    if (key && (KEY_LINE.test(own) || LAST_KEY_LINE.test(own))) return (out[i] = null);
    doc.key = null;
    return line;
  }
  const end = line.includes("-----BEGIN ") ? null : KEY_END.exec(line);
  if (end) {
    const at = end[0].lastIndexOf("-----END "), isKey = (k, re) => k >= 0 && out[k] !== null && re.test(lines[k].slice(marksOf(line, lines[k], at, diff)[1]));
    let k = i - 1;
    if (isKey(k, LAST_KEY_LINE)) { out[k] = null; k -= 1; }
    for (; isKey(k, KEY_LINE); k -= 1) out[k] = null;
    if (!key) shown = CUT;
    doc.key = null;
    line = line.slice(end[0].length);
    if (!/\w/.test(line)) { out[i] = shown || null; return null; }
  }
  return shown + line.replace(KEY_BLOCK, (all, at) => { doc.key = all.includes("-----END ") ? null : { from: lines[i], at }; return CUT; });
}

/**
 * `text` without the values of the keys, tokens and passwords it shows. A line can say something about the ones below it, each time with `from`, that line, and
 * `at`, the place in it: `key`, a private key begins there; `beside`, a field with a name, and the field with its value may follow; `below`, a name, and its value
 * follows: `kind` "map" (what is indented below), "text" (the same, but no keys of a map in it), "inside" (up to the closing bracket), "section" (up to the next
 * `[name]`), "until" (up to the line `end`), "next" (the next line), "more" (the next line, if the value goes on there), "sentence" (a word alone on the next line).
 */
function redactSecrets(text) {
  const plain = String(text ?? "").replace(/\x1b\[[\d;:?]*[ -/]*[@-~]/g, ""); // colours would stand between a name and its value
  const kube = /\bkind\\{0,3}["']?:[ \t]{0,9}\\{0,3}["']?Secret(?!\w)/.test(plain) ? String.raw`|(?<![\w.-])(?:stringData|data)(?![\w.-])` : "";
  const names = new RegExp(`${SECRET_NAME}${kube}|(?<value>${VALUE_FIELD})`, "gi"), lines = plain.split(/\r?\n/), out = lines.slice();
  const doc = { lines, out, names, diff: /^(?:diff --git |@@ -\d)/m.test(plain), below: null, beside: null, key: null };
  for (let i = 0; i < lines.length; i += 1) {
    let line = cutKey(doc, i), shown = "";
    if (line === null) continue;
    const { below } = doc;
    if (below?.quote && i === below.end) { shown = CUT; line = line.slice(line.indexOf(below.quote) + below.quote.length); } // the string from above ends
    const hunk = doc.diff ? /^@@ [^@\n]{1,60}@@ /.exec(line)?.[0] : ""; // behind it stands a line from further up in the file
    if (hunk) {
      doc.below = doc.beside = null;
      line = hunk + cutLine(doc, ` ${line.slice(hunk.length)}`, i).slice(1);
    } else if (line.trim()) line = cutBelow(doc, line, i) ?? cutLine(doc, line, i);
    out[i] = shown + line;
  }
  return BY_SHAPE.reduce((s, [what, by]) => s.replace(what, by), out.filter((line) => line !== null).join("\n"));
}

function prune(spoolDir) {
  try {
    const files = readdirSync(spoolDir)
      .filter((f) => f.endsWith(".txt"))
      .map((f) => ({ f, t: statSync(path.join(spoolDir, f)).mtimeMs }))
      .sort((a, b) => b.t - a.t);
    for (const { f } of files.slice(KEEP)) rmSync(path.join(spoolDir, f), { force: true });
  } catch {
    /* ignore */
  }
}

function spool(command, text, root = DEFAULT_ROOT) {
  try {
    const spoolDir = path.join(root, ".claude", "hooks", ".observations");
    mkdirSync(spoolDir, { recursive: true });
    if (!lstatSync(spoolDir).isDirectory()) return null; // a link: the next line would change the rights of another folder
    chmodSync(spoolDir, 0o700); // for the user alone, also a folder that is there already
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..+$/, "");
    let h = 0;
    for (const ch of `${stamp}|${command}|${text.length}`) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
    const file = path.join(spoolDir, `${stamp}-${h.toString(36)}.txt`);
    writeFileSync(file, redactSecrets(`$ ${command}\n\n${text}`), { mode: 0o600 });
    prune(spoolDir);
    return path.relative(root, file).split(path.sep).join("/");
  } catch {
    return null;
  }
}

export function evaluate(parsed = {}, root = DEFAULT_ROOT, opts = {}) {
  const command = String(parsed?.tool_input?.command ?? "");
  const text = textOf(parsed?.tool_response);
  const notes = [];

  if (command.trim()) {
    const sessionId = parsed?.session_id || parsed?.conversationId || "default";
    const outputDigest = createHash("sha256").update(text, "utf8").digest("hex").slice(0, 16);
    const anomaly = safeAnomaly(root, sessionId, { hook: "after-bash", tool: String(parsed?.tool_name ?? "Bash"), command, outputDigest });
    if (anomaly?.warning) notes.push(anomaly.warning);
  }

  if (opts?.sensorOnly !== true && text.length >= LOUD_CHARS) {
    const kb = Math.round(text.length / 1000);
    const tokens = Math.round(text.length / 4);
    const saved = spool(command, text, root);
    notes.push(`That command returned ~${kb} KB (~${tokens} tokens).` +
      (saved ? ` The output is kept at \`${saved}\` (recognised keys, tokens and passwords are blacked out) — slice it instead of re-running.` : ""));
  }

  return {
    status: 0,
    output: notes.length > 0 ? { hookSpecificOutput: { hookEventName: "PostToolUse", additionalContext: notes.join("\n") } } : {},
  };
}

async function main() {
  let payload = "";
  for await (const chunk of process.stdin) payload += chunk;

  let parsed = {};
  try {
    parsed = JSON.parse(payload);
  } catch {
    return process.stdout.write("{}");
  }

  const { output } = evaluate(parsed, DEFAULT_ROOT, { sensorOnly: process.argv.includes("--sensor-only") });
  process.stdout.write(JSON.stringify(output));
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(() => process.stdout.write("{}"));
}
