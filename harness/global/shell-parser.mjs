// Quote-Aware Shell Tokenizer, Heredoc Stripper & Recursive Command Unwrapper.
// Extracted from harness/global/core.mjs (v4.3 ARCH-01) and synced globally to ~/.agent-harness/.
import path from "node:path";

export const PIPE_CODEC_BINS = new Set(["base64", "xxd", "openssl", "rev", "gzip"]);
export const NET_FETCH_BINS = new Set(["curl", "wget"]);
export const SHELL_BINS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
export const ENV_DECL_BINS = new Set(["export", "local", "declare", "readonly", "typeset"]);
export const PIPE_INTERPRETER_BINS = new Set([...SHELL_BINS, "python", "python3", "node", "perl", "ruby", "eval"]);
export const JS_EVAL_BINS = new Set(["node", "nodejs", "bun", "deno", "perl", "ruby", "tsx"]);
export const SCRIPT_INTERPRETER_BINS = new Set([...SHELL_BINS, "python", "python3", ...JS_EVAL_BINS, "pwsh", "powershell", "cmd"]);
export const WRAPPER_BINS = new Set(["sudo", "command", "env", "nohup", "time", "exec", "nice", "timeout", "stdbuf", "setsid", "ionice"]);
export const WRAPPER_VALUE_FLAGS = new Set([
  "sudo:-u", "sudo:-g", "sudo:-p", "sudo:-C", "sudo:-D", "sudo:-h", "sudo:-r", "sudo:-t", "sudo:-T", "sudo:-U", "sudo:-R",
  "sudo:--user", "sudo:--group", "sudo:--prompt", "sudo:--close-from", "sudo:--chdir", "sudo:--host", "sudo:--role",
  "sudo:--type", "sudo:--command-timeout", "sudo:--other-user", "sudo:--chroot",
  "env:-u", "env:-C", "env:-P", "env:--unset", "env:--chdir",
  "nice:-n", "nice:--adjustment", "exec:-a",
  "timeout:-s", "timeout:--signal", "timeout:-k", "timeout:--kill-after",
  "ionice:-c", "ionice:-n", "ionice:-p", "ionice:-P", "ionice:-u", "ionice:--class", "ionice:--classdata", "ionice:--pid", "ionice:--pgid", "ionice:--uid",
  "stdbuf:-i", "stdbuf:-o", "stdbuf:-e", "stdbuf:--input", "stdbuf:--output", "stdbuf:--error",
  "time:-f", "time:-o", "time:--format", "time:--output",
]);
/** Wrapper flags known to take no value. Any other flag is ambiguous: the parser reads the command both ways. */
export const WRAPPER_BOOL_FLAGS = new Set([
  "sudo:-A", "sudo:-b", "sudo:-B", "sudo:-E", "sudo:-e", "sudo:-H", "sudo:-i", "sudo:-K", "sudo:-k", "sudo:-l", "sudo:-n",
  "sudo:-P", "sudo:-S", "sudo:-s", "sudo:-V", "sudo:-v", "sudo:--askpass", "sudo:--background", "sudo:--bell",
  "sudo:--preserve-env", "sudo:--set-home", "sudo:--login", "sudo:--non-interactive", "sudo:--stdin", "sudo:--shell",
  "env:-", "env:-i", "env:-0", "env:-v", "env:--ignore-environment", "env:--null", "env:--debug",
  "command:-p", "command:-v", "command:-V", "exec:-c", "exec:-l",
  "time:-p", "time:-v", "time:-a", "time:-q", "time:--portability", "time:--verbose", "time:--append", "time:--quiet",
  "timeout:--preserve-status", "timeout:--foreground", "timeout:-v", "timeout:--verbose",
  "setsid:-c", "setsid:-f", "setsid:-w", "setsid:--ctty", "setsid:--fork", "setsid:--wait",
  "ionice:-t", "ionice:--ignore",
]);
/** Every program a segment's tokens may run: the plain reading and, after an unknown wrapper flag, the other one. */
export const commandBins = (tokens) => {
  const u = unwrapCommandTokens(tokens);
  return u.alt ? [u.bin, u.alt.bin] : [u.bin];
};
// Shell control constructs (DECISIONS 2026-12-14, option "б"): the guard does not read loops, conditionals,
// functions or blocks, so a unit that holds one is refused instead of guessed at. Such logic goes in a script.
const CONTROL_WORDS = new Set(["if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "select", "function", "coproc", "!", "{", "}"]);
const GIT_REFLOG_BRACE_RE = /^\{[\w.+-]*\}/;

// PowerShell also takes typographic quotes as quotes, and any quote of a family closes a string of that family.
const PS_DQ = "\"“”„", PS_SQ = "'‘’‚‛";

/** Index just past the quoted string opened at `i`. `ps`: PowerShell quoting, where `\` escapes nothing. */
function skipQuoted(s, i, ps, ansiC) {
  const qc = s[i], closers = ps ? (PS_DQ.includes(qc) ? PS_DQ : PS_SQ) : qc;
  for (let j = i + 1; j < s.length; j++) {
    if (s[j] === "\\" && !ps && (qc === '"' || ansiC)) { j++; continue; }
    if (closers.includes(s[j])) return j + 1;
  }
  return s.length;
}

/** The first control construct in `s` under one quoting reading (bash, or PowerShell when `ps`), or null. */
function findControl(s, ps) {
  let cmdPos = true, afterTime = false;
  for (let i = 0; i < s.length;) {
    const c = s[i];
    if ("\n\r;&|(".includes(c) || (!ps && c === "`")) { cmdPos = true; afterTime = false; i++; continue; }
    if (c === ")") { cmdPos = false; i++; continue; }
    if (c === "<" || c === ">" || /\s/.test(c)) { i++; continue; }
    const start = i;
    let plain = true;
    while (i < s.length && !/[\s;&|()<>]/.test(s[i]) && (ps || s[i] !== "`")) {
      const d = s[i];
      if (d === "'" || d === '"' || (ps && (PS_DQ.includes(d) || PS_SQ.includes(d)))) { plain = false; i = skipQuoted(s, i, ps, false); continue; }
      if (!ps && d === "$" && s[i + 1] === "'") { plain = false; i = skipQuoted(s, i + 1, ps, true); continue; }
      if ((!ps && d === "\\") || (ps && d === "`")) { plain = false; i += 2; continue; }
      // `${…}`, `{}` (find -exec) and git's `@{u}` / `stash@{0}` are words; any other `{` opens a block.
      if (d === "{" && s[i - 1] !== "$" && s[i + 1] !== "}" && !(s[i - 1] === "@" && GIT_REFLOG_BRACE_RE.test(s.slice(i, i + 64)))) return "{";
      if (d === "$") plain = false;
      i++;
    }
    if (!cmdPos) continue;
    const word = s.slice(start, i), rest = s.slice(i, i + 64);
    if (plain && CONTROL_WORDS.has(word)) return word;
    if (plain && word === "time" && /^\s*(?:-p\s+)?\(/.test(rest)) return "time (";
    if (plain && !word.endsWith("=") && /^[ \t]*\(\s*\)/.test(rest)) return `${word}()`;
    // bash's `time` / `time -p` prefix a pipeline: the word after them is still in command position.
    afterTime = plain && (word === "time" || (afterTime && (word === "-p" || word === "--")));
    cmdPos = afterTime || /^[A-Za-z_][A-Za-z0-9_]*=/.test(word);
  }
  return null;
}

/**
 * A shell control construct in `unit` (heredoc bodies already removed), or null: a reserved word in command
 * position, `name()`, `time (`, or an unquoted `{` other than `${`, `{}` and `@{…}`. Read with bash quoting and
 * again with PowerShell quoting, where `\"` does not escape the quote (DECISIONS 2026-12-14).
 */
export function shellControlConstruct(unit) {
  const s = String(unit ?? "");
  // bash 5.3 `${ cmd; }` / `${| cmd; }` run commands, even inside double quotes; a parameter name never starts so.
  if (/\$\{[\s|]/.test(s)) return "${ … }";
  return findControl(s, false) ?? findControl(s, true);
}

/** Adds to `out` the inner text of each top-level `( … )` group of `s` under one quoting reading. One pass. */
function collectParenGroups(s, ps, out) {
  const open = [];
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "'" || c === '"' || (ps && (PS_DQ.includes(c) || PS_SQ.includes(c)))) { i = skipQuoted(s, i, ps, false) - 1; continue; }
    if (!ps && c === "$" && s[i + 1] === "'") { i = skipQuoted(s, i + 1, ps, true) - 1; continue; }
    if ((!ps && c === "\\") || (ps && c === "`")) { i++; continue; }
    if (c === "(") open.push(i);
    else if (c === ")" && open.length > 0) {
      const at = open.pop();
      const inner = open.length === 0 ? s.slice(at + 1, i).trim() : "";
      if (inner) out.add(inner);
    }
  }
}

/**
 * Inner text of every unquoted top-level `( … )` group in a segment, read with bash quoting and again with
 * PowerShell quoting. PowerShell runs a group anywhere in a command (`Write-Output (…)`, `@(…)`, `$x = (…)`),
 * so `visitCommand` walks each one as a command (DECISIONS 2026-12-14).
 */
export function extractParenGroups(text) {
  const s = String(text ?? ""), out = new Set();
  collectParenGroups(s, false, out);
  collectParenGroups(s, true, out);
  return [...out];
}

const HEX_LITERAL_RE = /\b0[xX][0-9a-fA-F]+\b/g;
const PURE_ARITH_RE = /^[\d\s+\-*/%()<>!=&|^~?:,]*$/;
const PURE_INT_RE = /^\s*[+-]?\d+\s*$/;
const ARITH_TEST_OPS = new Set(["-eq", "-ne", "-lt", "-le", "-gt", "-ge"]);
const READ_VALUE_FLAGS = new Set(["-a", "-d", "-i", "-n", "-N", "-p", "-t", "-u"]);

const isPureNumericArith = (expr) => PURE_ARITH_RE.test(String(expr ?? "").replace(HEX_LITERAL_RE, "0"));
const isSafeSubscript = (sub, allowWildcard = true) => {
  const s = String(sub ?? "").trim();
  return (allowWildcard && (s === "@" || s === "*")) || PURE_INT_RE.test(s);
};

function scanDoubleParenClose(str, startIdx) {
  const q = { single: false, double: false, ansiC: false };
  let depth = 0;
  for (let j = startIdx; j < str.length; j++) {
    const step = consumeQuoteOrEscape(str, j, q);
    if (step > 0) { j += step - 1; continue; }
    if (q.double) continue;
    if (str[j] === "(") depth++;
    else if (str[j] === ")") {
      if (depth > 0) depth--;
      else if (str[j + 1] === ")") return j;
    }
  }
  return -1;
}

function scanBalancedClose(str, startIdx, openCh, closeCh) {
  const q = { single: false, double: false, ansiC: false };
  let depth = 1;
  for (let j = startIdx; j < str.length; j++) {
    const step = consumeQuoteOrEscape(str, j, q);
    if (step > 0) { j += step - 1; continue; }
    if (q.double) continue;
    if (str[j] === openCh) depth++;
    else if (str[j] === closeCh && --depth === 0) return j;
  }
  return -1;
}

function splitTopLevelColons(s) {
  const parts = [], q = { single: false, double: false, ansiC: false };
  let start = 0, depth = 0;
  for (let i = 0; i < s.length; i++) {
    const step = consumeQuoteOrEscape(s, i, q);
    if (step > 0) { i += step - 1; continue; }
    if (q.double) continue;
    const c = s[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if ((c === ")" || c === "]" || c === "}") && depth > 0) depth--;
    else if (c === ":" && depth === 0) { parts.push(s.slice(start, i)); start = i + 1; }
  }
  parts.push(s.slice(start));
  return parts;
}

function checkParamExpansionArith(body) {
  // Indirect expansion reads a name from a value, subscript included; only name lists and keys pass.
  if (body[0] === "!") return /^!(?:[A-Za-z_][A-Za-z0-9_]*(?:[*@]|\[[*@]\])|#)$/.test(body) ? null : "${!name}";
  const m = /^#?([A-Za-z_][A-Za-z0-9_]*|[@*])/.exec(body);
  if (!m) return null;
  let pos = m[0].length;
  if (body[pos] === "[") {
    const closeBr = scanBalancedClose(body, pos + 1, "[", "]");
    if (closeBr < 0 || !isSafeSubscript(body.slice(pos + 1, closeBr), true)) return "${var[…]}";
    pos = closeBr + 1;
  }
  if (body.startsWith("@P", pos)) return "${var@P}";
  if (body[pos] === ":") {
    const next = body[pos + 1];
    if (next !== undefined && !"-=+?".includes(next)) {
      const parts = splitTopLevelColons(body.slice(pos + 1));
      if (parts.length === 0 || parts.some((p) => !isPureNumericArith(p))) return "${var:offset}";
    }
  }
  return null;
}

/**
 * Detects non-literal bash arithmetic expansions (`$((…))`, `$[…]`, `${arr[…]}`, `${var:offset}`) and
 * leading `((…))` arithmetic commands where bash recursively evaluates variable values as commands
 * (DECISIONS 2026-12-15). Pure numeric literals (`$((1+2))`, `${arr[0]}`, `${arr[@]}`) return null.
 */
export function findDynamicArithmeticInText(text, { allowCmdArith = false, heredocBody = false } = {}) {
  const str = String(text ?? "");
  const firstNonWs = str.search(/\S/);
  const q = { single: false, double: false, ansiC: false };
  for (let i = 0; i < str.length; i++) {
    if (heredocBody) {
      if (str[i] === "\\" && i + 1 < str.length) { i++; continue; }
    } else {
      if (q.single || q.ansiC) {
        const step = consumeQuoteOrEscape(str, i, q);
        if (step > 0) i += step - 1;
        continue;
      }
      if (str[i] === "\\" && i + 1 < str.length) { i++; continue; }
      if (!q.double && str[i] === "$" && str[i + 1] === "'") { q.ansiC = true; i++; continue; }
      if (!q.double && str[i] === "'") { q.single = true; continue; }
      if (str[i] === '"') { q.double = !q.double; continue; }
    }
    if (str[i] === "$" && str[i + 1] === "(" && str[i + 2] === "(") {
      const close = scanDoubleParenClose(str, i + 3);
      if (close < 0 || !isPureNumericArith(str.slice(i + 3, close))) return "$(( … ))";
      i = close + 1;
      continue;
    }
    if (str[i] === "$" && str[i + 1] === "[") {
      const close = scanBalancedClose(str, i + 2, "[", "]");
      if (close < 0 || !isPureNumericArith(str.slice(i + 2, close))) return "$[ … ]";
      i = close;
      continue;
    }
    if (str[i] === "$" && str[i + 1] === "{") {
      const close = scanBalancedClose(str, i + 2, "{", "}");
      if (close >= 0) {
        const body = str.slice(i + 2, close);
        // The word of `${x:-…}` is expanded too; it is read with quotes ignored, failing closed.
        const hit = checkParamExpansionArith(body) ?? (/[$`]/.test(body) ? findDynamicArithmeticInText(body, { heredocBody: true }) : null);
        if (hit) return hit;
        i = close;
        continue;
      }
    }
    if (allowCmdArith && !heredocBody && !q.double && i === firstNonWs && str[i] === "(" && str[i + 1] === "(") {
      const close = scanDoubleParenClose(str, i + 2);
      if (close < 0 || !isPureNumericArith(str.slice(i + 2, close))) return "(( … ))";
      i = close + 1;
      continue;
    }
  }
  return null;
}

const CODE_VARS_RE = /^(?:PS[0-4]|PROMPT_COMMAND|IFS)$/;

/**
 * Detects bash arithmetic-evaluation constructs in a parsed command segment: `$((…))`, `$[…]`, `((…))`,
 * `let`, `[[ … -eq/-ne/-lt/-le/-gt/-ge … ]]`, `[[ -v arr[…] ]]`, `declare`/`typeset`/`local`/`readonly -i`,
 * and non-integer array subscripts in assignments, `${arr[…]}`, `unset`, `printf -v`, and `read`.
 */
export function findDynamicArithmetic({ part, tokens, unwrapped }) {
  const textHit = findDynamicArithmeticInText(part, { allowCmdArith: true });
  if (textHit) return textHit;
  const { bin, args, argOffset, rawBin } = unwrapped;
  // A command name still held in a variable the command did not set runs whatever the value is.
  // A PowerShell scoped name (`$env:PATH`) as a statement only prints the value.
  for (const vm of String(rawBin ?? "").matchAll(/\$\{?([A-Za-z_][A-Za-z0-9_]*(?![\w:])|[0-9@*#?!$-])/g)) {
    if (!SAFE_RUNTIME_VARS.has(vm[1])) return "$variable as the command";
  }
  if (bin === "let" && args.some((a) => a !== "--" && !isPureNumericArith(a))) return "let";
  if (bin === "enable" && args.some((a) => /^-[a-zA-Z]*f/.test(a))) return "enable -f";
  if (ENV_DECL_BINS.has(bin) && args.some((a) => /^-[a-zA-Z]*i/.test(a))) return `${bin} -i`;
  if (ENV_DECL_BINS.has(bin) && bin !== "export" && args.some((a) => /^-[a-zA-Z]*n/.test(a))) {
    for (const a of args) {
      const nm = /^[A-Za-z_][A-Za-z0-9_]*=([\s\S]*)$/.exec(a);
      if (nm && !/^[A-Za-z_][A-Za-z0-9_]*(?:\[(?:[0-9]+|[@*])\])?$/.test(nm[1])) return `${bin} -n`;
    }
  }
  for (const cm of part.matchAll(/(?:^|[\s;&|])[A-Za-z_][A-Za-z0-9_]*\+?=\(([^)]*)\)/g)) {
    for (const sm of cm[1].matchAll(/\[([^\]]*)\]\+?=/g)) if (!isSafeSubscript(sm[1], false)) return "array=([…]=…)";
  }
  const assignTokens = [];
  for (let i = 0; i < tokens.length; i++) {
    if (/^[A-Za-z_][A-Za-z0-9_]*(?:\[[\s\S]+\])?\+?=/.test(tokens[i])) assignTokens.push(tokens[i]);
    else if (i >= Math.max(0, argOffset - 1)) break;
  }
  if (ENV_DECL_BINS.has(bin)) {
    for (const a of args) if (!a.startsWith("-")) assignTokens.push(a);
  }
  for (const tok of assignTokens) {
    const am = /^[A-Za-z_][A-Za-z0-9_]*\[([\s\S]+)\]\+?=/.exec(tok);
    if (am && !isSafeSubscript(am[1], false)) return "array[…]=";
    // Prompt strings run `$( )` when expanded (`set -x` expands PS4); IFS decides how values split.
    const pm = /^(PS[0-4]|PROMPT_COMMAND|IFS)\+?=([\s\S]*)$/.exec(tok);
    if (pm && (pm[1] === "PROMPT_COMMAND" ? pm[2] !== "" : /[$`]/.test(pm[2]))) return `${pm[1]}=…`;
  }
  if (bin === "[[" || bin === "[" || bin === "test") {
    for (let i = 0; i < args.length; i++) {
      if (bin === "[[" && ARITH_TEST_OPS.has(args[i])) {
        if (!PURE_INT_RE.test(args[i - 1] ?? "") || !PURE_INT_RE.test(args[i + 1] ?? "")) {
          return `[[ … ${args[i]} … ]]`;
        }
      } else if (args[i] === "-v" && args[i + 1]) {
        const vm = /^[A-Za-z_][A-Za-z0-9_]*\[([\s\S]+)\]$/.exec(args[i + 1]);
        if (vm && !isSafeSubscript(vm[1], true)) return `${bin} -v array[…]`;
      }
    }
  }
  if (bin === "unset") {
    for (const a of args) {
      if (a.startsWith("-")) continue;
      const um = /^[A-Za-z_][A-Za-z0-9_]*\[([\s\S]+)\]$/.exec(a);
      if (um && !isSafeSubscript(um[1], true)) return "unset array[…]";
    }
  }
  if (bin === "printf") {
    for (let i = 0; i < args.length; i++) {
      if (args[i] === "--") break;
      let target = null;
      if (args[i] === "-v") target = args[++i];
      else if (args[i].startsWith("-v") && args[i].length > 2) target = args[i].slice(2);
      if (target) {
        if (CODE_VARS_RE.test(target)) return `printf -v ${target}`;
        const pm = /^[A-Za-z_][A-Za-z0-9_]*\[([\s\S]+)\]$/.exec(target);
        if (pm && !isSafeSubscript(pm[1], false)) return "printf -v array[…]";
      }
    }
  }
  if (bin === "read") {
    let afterOpts = false;
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (!afterOpts && a === "--") { afterOpts = true; continue; }
      if (!afterOpts && READ_VALUE_FLAGS.has(a)) { i++; continue; }
      if (!afterOpts && a.startsWith("-")) continue;
      if (CODE_VARS_RE.test(a)) return `read ${a}`;
      const rm = /^[A-Za-z_][A-Za-z0-9_]*\[([\s\S]+)\]$/.exec(a);
      if (rm && !isSafeSubscript(rm[1], false)) return "read array[…]";
    }
  }
  return null;
}

/** Removes backslash-newline line continuations outside single quotes, as the shell does before reading words. */
export function joinLineContinuations(text) {
  const s = String(text ?? "");
  if (!/\\\r?\n/.test(s)) return s;
  const q = { single: false, double: false, ansiC: false };
  let out = "";
  for (let i = 0; i < s.length; i++) {
    if (!q.single && !q.ansiC && s[i] === "\\") {
      if (s[i + 1] === "\n") { i += 1; continue; }
      if (s[i + 1] === "\r" && s[i + 2] === "\n") { i += 2; continue; }
    }
    const step = consumeQuoteOrEscape(s, i, q);
    if (step > 0) { out += s.slice(i, i + step); i += step - 1; continue; }
    out += s[i];
  }
  return out;
}

export const DANGEROUS_ENV_VARS = new Set([
  "HARNESS_FORCE_USERSPACE_SANDBOX", "NODE_OPTIONS", "BASH_ENV", "ENV",
  "PYTHONPATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "GIT_SSH_COMMAND", "GIT_ASKPASS",
]);
export const TRUSTED_REPO_SCRIPTS = new Set([
  "scripts/rules-check.ts", "scripts/rules-check.mjs", "scripts/floor-guard.mjs",
  "scripts/harness-metrics.mjs", "scripts/session-compact.mjs", "scripts/ab-benchmark.mjs",
  "scripts/link-agent-skills.mjs", "scripts/install-global-harness.mjs", "scripts/sandbox-run.mjs",
  "harness/global/critic-gate.mjs", "scripts/bootstrap.mjs",
  "scripts/harness-incident.mjs", "scripts/docs-index.ts", "scripts/setup-model-routing.mjs",
  "scripts/rlm-slice.mjs",
  // scripts/adopt.mjs and scripts/harness-sync.mjs overwrite harness files: sandboxed for agents (audit F18).
]);
export const SAFE_RUNTIME_VARS = new Set(["HOME", "PWD", "TMPDIR"]);
export const XARGS_VALUE_FLAGS = new Set(["-I", "-i", "-n", "-P", "-L", "-l", "-d", "-E", "-s", "-a"]);
export const COPY_VALUE_FLAGS = new Set(["-t", "--target-directory", "-S", "--suffix"]);
export const READER_MUTATOR_BINS = new Set([
  "cat", "head", "tail", "less", "more", "sed", "awk", "cut", "dd", "base64", "xxd", "od",
  "strings", "curl", "wget", "gc", "get-content", "bat", "tac", "nl", "fold", "rev", "cp",
  "mv", "rm", "unlink", "shred", "truncate", "install", "ln", "tee", "chmod", "chown", "touch",
  "mkdir", "rmdir", "remove-item", "ri", "del", "rd", "tar", "unzip", "zip",
]);
export const GIT_FLAGS = {
  global: new Set(["-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"]),
  commit: new Set(["-m", "-F", "-C", "-c", "-t", "--message", "--file", "--reuse-message", "--reedit-message", "--template", "--author", "--date", "--cleanup", "--fixup", "--squash", "--pathspec-from-file"]),
  checkout: new Set(["-U", "--unified", "--conflict", "--recurse-submodules", "--pathspec-from-file"]),
  switch: new Set(["--conflict", "--recurse-submodules"]),
};

export function consumeQuoteOrEscape(str, i, q) {
  const c = str[i];
  if (q.ansiC) { if (c === "\\" && i + 1 < str.length) return 2; if (c === "'") q.ansiC = false; return 1; }
  if (q.single) { if (c === "'") q.single = false; return 1; }
  if (c === "\\" && i + 1 < str.length) return 2;
  if (q.double) { if (c === '"') { q.double = false; return 1; } return 0; }
  if (c === "$" && str[i + 1] === "'") { q.ansiC = true; return 2; }
  if (c === "'") { q.single = true; return 1; }
  if (c === '"') { q.double = true; return 1; }
  return 0;
}

function assignHeredocOwners(kept, lineHeredocs) {
  const listRanges = [];
  splitTopLevel(kept, "list", listRanges);
  for (const hd of lineHeredocs) {
    const lr = listRanges.find(([s, e]) => hd.keptPos >= s && hd.keptPos <= e) ?? [0, kept.length];
    const rawPipe = kept.slice(lr[0], lr[1]), pipeRanges = [];
    hd.pipeText = rawPipe.trim();
    splitTopLevel(rawPipe, "pipe", pipeRanges);
    const sr = pipeRanges.find(([s, e]) => hd.keptPos - lr[0] >= s && hd.keptPos - lr[0] <= e);
    hd.stageText = sr ? rawPipe.slice(sr[0], sr[1]).trim() : hd.pipeText;
  }
}

/** Strip terminated unquoted heredoc bodies (`<< EOF ... EOF`) tracking quotes across lines, optionally recording bodies. */
export function stripHeredocs(command, heredocsOut = null) {
  const lines = String(command ?? "").split(/\r?\n/), out = [], pending = [], q = { single: false, double: false, ansiC: false };
  let heldBody = [];
  for (const line of lines) {
    if (pending.length > 0) {
      heldBody.push(line);
      const cur = pending[0];
      if ((cur.stripTabs ? line.replace(/^\t+/, "") : line) === cur.tag) {
        if (heredocsOut) heredocsOut.push({ tag: cur.tag, quoted: cur.quoted, body: cur.bodyLines.join("\n"), pipeText: cur.pipeText, stageText: cur.stageText });
        pending.shift();
        if (pending.length === 0) heldBody = [];
      } else cur.bodyLines.push(line);
      continue;
    }
    let kept = "";
    const lineHeredocs = [];
    for (let i = 0; i < line.length; i++) {
      const step = consumeQuoteOrEscape(line, i, q);
      if (step > 0) { kept += line.slice(i, i + step); i += step - 1; continue; }
      if (!q.double && line[i] === "#") { kept += line.slice(i); break; }
      if (!q.double && line[i] === "<" && line[i + 1] === "<" && line[i + 2] !== "<") {
        const m = /^<<(-?)\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/.exec(line.slice(i));
        // Fail closed (DECISIONS 2026-12-14): a delimiter that goes on past the tag read here (`<<EOF"x"`,
        // `<<'EO'F`) or a `<<` inside open `((` arithmetic is not a heredoc we can match to bash's, so the
        // lines after it stay in the text and are inspected as commands.
        const tagEnds = m && /^$|^[\s;&|<>)]/.test(line.slice(i + m[0].length, i + m[0].length + 1));
        const inArith = (kept.match(/\(\(/g)?.length ?? 0) > (kept.match(/\)\)/g)?.length ?? 0);
        if (m && tagEnds && !inArith) { const hd = { tag: m[3], stripTabs: m[1] === "-", quoted: Boolean(m[2]), bodyLines: [], keptPos: kept.length, pipeText: "", stageText: "" }; pending.push(hd); lineHeredocs.push(hd); i += m[0].length - 1; continue; }
      }
      kept += line[i];
    }
    if (heredocsOut && lineHeredocs.length > 0) assignHeredocOwners(kept, lineHeredocs);
    out.push(kept);
  }
  if (pending.length > 0 && heldBody.length > 0) out.push(...heldBody);
  return out.join("\n");
}

/** Extracts all balanced `$(...)`, `<(...)`, and `>(...)` subshell expressions outside single/`$'...'` quotes. */
export function extractBalancedSubshells(text) {
  const results = [], str = String(text ?? ""), q = { single: false, double: false, ansiC: false };
  for (let i = 0; i < str.length - 2; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }
    if ((str[i] === "$" || (!q.double && (str[i] === "<" || str[i] === ">"))) && str[i + 1] === "(") {
      const iq = { single: false, double: false, ansiC: false };
      let depth = 1, j = i + 2;
      for (; j < str.length && depth > 0; j++) {
        const s = consumeQuoteOrEscape(str, j, iq);
        if (s > 0) { j += s - 1; continue; }
        if (!iq.double) { if (str[j] === "(") depth++; else if (str[j] === ")") depth--; }
      }
      // Top-level only: nested subshells are reached by walking `inner`, which keeps the cost
      // linear in nesting depth and lets `visitCommand` enforce PARSE_LIMITS.maxDepth (audit F31).
      if (depth === 0) { const inner = str.slice(i + 2, j - 1).trim(); if (inner) results.push(inner); i = j - 1; }
    }
  }
  return results;
}

const PS_SEGMENT_RE = /^\s*(?:[A-Za-z]+-[A-Za-z]+|(?:gc|sc|ac|ri|cpi|mi|rni|clc|ni|pwsh|powershell)(?:\.exe)?)\b/i;

export function extractBackticks(text) {
  const results = [], str = String(text ?? ""), q = { single: false, double: false, ansiC: false };
  const isPs = PS_SEGMENT_RE.test(str);
  for (let i = 0; i < str.length; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }
    if (str[i] !== "`") continue;
    let j = i + 1, buf = "";
    for (; j < str.length; j++) {
      if (str[j] === "\\" && j + 1 < str.length) { buf += (str[j + 1] === "`" || str[j + 1] === "\\" || str[j + 1] === "$") ? str[++j] : str[j]; continue; }
      if (str[j] === "`") break;
      buf += str[j];
    }
    if (j < str.length && buf.trim()) {
      if (!(isPs && buf.length === 1 && !/\s/.test(buf))) results.push(buf.trim());
    }
    i = j;
  }
  return results;
}

export function splitTopLevel(text, mode = "all", rangesOut = null) {
  const str = String(text ?? ""), parts = [], q = { single: false, double: false, ansiC: false };
  let start = 0, parenDepth = 0, braceDepth = 0;
  const splitList = mode !== "pipe", splitPipe = mode !== "list";
  const pushSlice = (end) => { const seg = str.slice(start, end).trim(); if (seg) { parts.push(seg); if (rangesOut) rangesOut.push([start, end]); } };
  for (let i = 0; i < str.length; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }
    if (q.double) continue;
    const c = str[i];
    if (c === "(") { parenDepth++; continue; }
    if (c === ")" && parenDepth > 0) { parenDepth--; continue; }
    if (c === "{" && (i === 0 || /[\s;|&(\n]/.test(str[i - 1])) && /[\s\n]/.test(str[i + 1] ?? "")) { braceDepth++; continue; }
    if (c === "}" && braceDepth > 0 && /[\s;\n]/.test(str[i - 1] ?? "")) { braceDepth--; continue; }
    if (parenDepth > 0 || braceDepth > 0) continue;
    let sepWidth = 0;
    if (splitList && (c === ";" || c === "\n" || c === "\r")) sepWidth = 1;
    else if (splitList && ((c === "&" && str[i + 1] === "&") || (c === "|" && str[i + 1] === "|"))) sepWidth = 2;
    else if (splitPipe && c === "|" && str[i + 1] !== "|" && str[i - 1] !== "|" && str[i - 1] !== ">") sepWidth = str[i + 1] === "&" ? 2 : 1;
    else if (splitList && c === "&" && str[i - 1] !== ">" && str[i - 1] !== "<" && str[i - 1] !== "|" && str[i + 1] !== ">") sepWidth = 1;
    if (sepWidth > 0) { pushSlice(i); i += sepWidth - 1; start = i + 1; }
  }
  pushSlice(str.length);
  return parts;
}

/** Splits a shell string by top-level `;`, `\n`, `&`, `&&`, `||`, `|` outside quotes and compound groups. */
export const splitShellPipeline = (text) => splitTopLevel(text, "all");

const ANSI_ESC = { n: "\n", t: "\t", r: "\r" };

/** Tokenizes a shell segment into unquoted words, decoding ANSI-C `$'...'` escapes and substituting `envMap`. */
export function tokenizeShellArgs(segment, envMap = null, unresolvedOut = null, envUnresolved = null) {
  const str = String(segment ?? ""), tokens = [];
  let cur = "", hasToken = false, inSingle = false, inDouble = false, curUnresolved = new Set();
  const flush = () => { if (!hasToken) return; tokens.push(cur); if (unresolvedOut) unresolvedOut.push(curUnresolved); cur = ""; curUnresolved = new Set(); hasToken = false; };
  const consumeVarAt = (idx, quoted = false) => {
    if (str[idx] !== "$") return 0;
    const m = /^\{([A-Za-z_][A-Za-z0-9_]*)([^}]*)\}|^([A-Za-z_][A-Za-z0-9_]*)/.exec(str.slice(idx + 1));
    if (!m) return 0;
    const name = m[1] || m[3], mod = m[2] ?? "";
    if (envMap?.has(name) && (!mod || (/^:?[-=]/.test(mod) && Boolean(envMap.get(name))))) {
      // An unquoted value is split into words by IFS, as bash does (DECISIONS 2026-12-18).
      const val = envMap.get(name), ifs = envMap.has("IFS") ? envMap.get("IFS") : " \t\n";
      const pieces = quoted || !ifs ? [val] : val.split(new RegExp(`[${ifs.replace(/[\]\\^-]/g, "\\$&")}]+`));
      if (pieces.length === 1) { cur += val; hasToken = true; }
      else pieces.forEach((p, k) => { if (k > 0) flush(); cur += p; if (p) hasToken = true; });
      if (envUnresolved?.has(name)) for (const u of envUnresolved.get(name)) curUnresolved.add(u);
    } else { cur += `$${m[0]}`; curUnresolved.add(name); hasToken = true; }
    return m[0].length;
  };
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    if (inSingle) { if (c === "'") inSingle = false; else cur += c; hasToken = true; continue; }
    if (inDouble) {
      if (c === "\\" && i + 1 < str.length && /["\\$`\n]/.test(str[i + 1])) cur += str[++i];
      else if (c === '"') inDouble = false;
      else { const adv = consumeVarAt(i, true); if (adv > 0) i += adv; else cur += c; }
      hasToken = true; continue;
    }
    if (c === "\\" && i + 1 < str.length) { cur += str[++i]; hasToken = true; continue; }
    if (c === "$" && str[i + 1] === "'") {
      hasToken = true;
      for (i += 2; i < str.length && str[i] !== "'"; i++) {
        if (str[i] === "\\" && i + 1 < str.length) {
          const esc = str[++i];
          if (ANSI_ESC[esc]) cur += ANSI_ESC[esc];
          else if (esc === "x" && /^[0-9a-fA-F]{2}/.test(str.slice(i + 1, i + 3))) { cur += String.fromCharCode(parseInt(str.slice(i + 1, i + 3), 16)); i += 2; }
          else if (esc === "u" && /^[0-9a-fA-F]{4}/.test(str.slice(i + 1, i + 5))) { cur += String.fromCodePoint(parseInt(str.slice(i + 1, i + 5), 16)); i += 4; }
          else if (/^[0-7]/.test(esc)) { const oct = /^[0-7]{1,3}/.exec(str.slice(i, i + 3))[0]; cur += String.fromCharCode(parseInt(oct, 8) & 0xff); i += oct.length - 1; }
          else cur += esc;
        } else cur += str[i];
      }
      continue;
    }
    if (c === "'") { inSingle = true; hasToken = true; continue; }
    if (c === '"') { inDouble = true; hasToken = true; continue; }
    if (/\s/.test(c)) { flush(); continue; }
    if (c === ">" || c === "<") {
      const extra = c === ">" && (str[i + 1] === ">" || str[i + 1] === "|") ? str[++i] : "";
      if (hasToken && /^[012&]$/.test(cur)) { cur += c + extra; flush(); }
      else { flush(); tokens.push(c + extra); if (unresolvedOut) unresolvedOut.push(new Set()); }
      continue;
    }
    const adv = consumeVarAt(i);
    if (adv > 0) { i += adv; continue; }
    cur += c; hasToken = true;
  }
  flush();
  return tokens;
}

export const baseBin = (tok) =>
  path.posix.basename(String(tok ?? "").replace(/\\/g, "/")).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, "");

/**
 * Skips assignments, `!` and wrapper programs (`sudo`, `env`, …) with their flags to find the program that runs.
 * A wrapper flag in neither WRAPPER_VALUE_FLAGS nor WRAPPER_BOOL_FLAGS may or may not take a value, so the result
 * then carries `alt`: the reading where the first such flag takes one (DECISIONS 2026-12-14, fail closed).
 */
export function unwrapCommandTokens(tokens, forceValueAt = -1) {
  let idx = 0, envSplitCmd = null, ambiguousAt = -1, ambiguousCount = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (tok === "!" || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) { idx++; continue; }
    const base = baseBin(tok);
    if (!WRAPPER_BINS.has(base)) break;
    idx++;
    while (idx < tokens.length && tokens[idx].startsWith("-")) {
      const fl = tokens[idx], key = `${base}:${fl}`;
      if (fl === "--") { idx++; break; }
      if (base === "env" && (fl === "-S" || fl === "--split-string") && tokens[idx + 1]) { envSplitCmd = tokens[idx + 1]; idx += 2; continue; }
      if (WRAPPER_VALUE_FLAGS.has(key) || idx === forceValueAt) { idx += 2; continue; }
      // getopt: a short value flag with its value attached (`stdbuf -oL`, `sudo -uroot`) is one token.
      const attached = /^-[^-]./.test(fl) && WRAPPER_VALUE_FLAGS.has(`${base}:${fl.slice(0, 2)}`);
      const known = attached || WRAPPER_BOOL_FLAGS.has(key) || fl.includes("=") || (base === "nice" && /^-\d+$/.test(fl)) || (base === "env" && (fl === "-S" || fl === "--split-string"));
      if (!known) { ambiguousCount++; if (ambiguousAt < 0) ambiguousAt = idx; }
      idx++;
    }
    // `timeout [flags] DURATION cmd …` (audit F23): skip the duration operand too.
    if (base === "timeout" && idx < tokens.length && /^\d/.test(tokens[idx])) idx++;
  }
  const res = idx >= tokens.length
    ? { bin: "", rawBin: "", args: [], all: [], argOffset: tokens.length, envSplitCmd }
    : { bin: baseBin(tokens[idx]), rawBin: tokens[idx], args: tokens.slice(idx + 1), all: tokens.slice(idx), argOffset: idx + 1, envSplitCmd };
  if (forceValueAt < 0 && ambiguousAt >= 0) res.alt = unwrapCommandTokens(tokens, ambiguousAt);
  // Two or more unknown flags, in either reading, give 2^n readings; `visitCommand` refuses instead of guessing.
  if (ambiguousCount >= (forceValueAt < 0 ? 2 : 1) || res.alt?.tooAmbiguous) res.tooAmbiguous = true;
  return res;
}

function extractCompoundBody(part) {
  const opener = part[0], closer = opener === "(" ? ")" : opener === "{" && /^\{\s/.test(part) ? "}" : null;
  if (!closer || part.startsWith("((")) return null;
  let depth = 0, inS = false, inD = false;
  for (let i = 0; i < part.length; i++) {
    const c = part[i];
    if (c === "\\" && !inS) { i++; continue; }
    if (c === "'" && !inD) inS = !inS;
    else if (c === '"' && !inS) inD = !inD;
    else if (!inS && !inD) {
      if (c === opener) depth++;
      else if (c === closer && --depth === 0) {
        const rest = part.slice(i + 1).trim();
        return !rest || /^[012&]?[><]/.test(rest) ? { inner: part.slice(1, i).trim(), rest } : null;
      }
    }
  }
  return null;
}

export const PS_NO_VAL_FLAGS = new Set([
  "-nop", "-noprofile", "-noni", "-noninteractive", "-nol", "-nologo",
  "-sta", "-mta", "-b", "-bypass", "-sshs", "-login", "-l", "-v",
  "-noe", "-noexit",
]);
export const PS_VAL_FLAGS = new Set([
  "-ep", "-executionpolicy", "-w", "-windowstyle", "-inputformat", "-if",
  "-outputformat", "-of", "-configurationname", "-version",
  "-wd", "-workingdirectory", "-settingsfile", "-custompipename", "-configurationfile",
]);
export const PS_ENCODED_FLAG_RE = /^-(?:e|ec|enc|encoded|encodedcommand)(?:[:=](.*))?$/i;
export const PS_COMMAND_FLAG_RE = /^-(?:c|command)(?:[:=](.*))?$/i;
export const PS_FILE_FLAG_RE = /^-(?:f|file)(?:[:=](.*))?$/i;
export const CMD_NO_VAL_FLAGS = new Set([
  "/d", "/q", "/v:on", "/v:off", "/e:on", "/e:off", "/f:on", "/f:off", "/s", "/u", "/a",
]);
export const CMD_SWITCH_RE = /^\/-?[a-z](?::[^\s/\\]*)?$/i;

/** Tokenizes a Windows/PowerShell command segment while preserving literal backslashes. */
export function rawWinTokens(part) {
  const str = String(part ?? ""), out = [];
  let cur = "", inS = false, inD = false, has = false;
  const flush = () => { if (!has) return; out.push(cur); cur = ""; has = false; };
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    if (inS) { if (c === "'") inS = false; else cur += c; has = true; continue; }
    if (inD) { if (c === '"') inD = false; else cur += c; has = true; continue; }
    if (c === "'") { inS = true; has = true; continue; }
    if (c === '"') { inD = true; has = true; continue; }
    if (/\s/.test(c)) { flush(); continue; }
    if (c === ">" || c === "<") {
      const extra = c === ">" && (str[i + 1] === ">" || str[i + 1] === "|") ? str[++i] : "";
      if (has && /^[012&]$/.test(cur)) { cur += c + extra; flush(); }
      else { flush(); out.push(c + extra); }
      continue;
    }
    cur += c; has = true;
  }
  flush();
  return out;
}

/** Parses PowerShell (`powershell`/`pwsh`) CLI flags into `{ kind: 'command'|'encoded'|'file'|'positional'|'none', ... }`. */
export function parsePowerShellCli(args) {
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i] ?? "");
    if (a === "--") {
      const next = args[i + 1];
      if (!next) return { kind: "none" };
      if (/\.ps1$/i.test(next)) return { kind: "file", file: next };
      return { kind: "positional", command: args.slice(i + 1).join(" ") };
    }
    const sep = a.search(/[:=]/);
    const flag = (sep === -1 ? a : a.slice(0, sep)).toLowerCase();
    const hasAttached = sep !== -1;
    if (PS_NO_VAL_FLAGS.has(flag)) continue;
    if (PS_VAL_FLAGS.has(flag)) { if (!hasAttached) i++; continue; }
    const encMatch = PS_ENCODED_FLAG_RE.exec(a);
    if (encMatch) return { kind: "encoded", payload: encMatch[1] !== undefined ? encMatch[1] : args[i + 1] };
    const cmdMatch = PS_COMMAND_FLAG_RE.exec(a);
    if (cmdMatch) {
      const head = cmdMatch[1] !== undefined ? (cmdMatch[1] ? [cmdMatch[1]] : []) : [];
      return { kind: "command", command: [...head, ...args.slice(i + 1)].join(" ") };
    }
    const fileMatch = PS_FILE_FLAG_RE.exec(a);
    if (fileMatch) return { kind: "file", file: fileMatch[1] !== undefined ? fileMatch[1] : (args[i + 1] ?? "") };
    if (!a.startsWith("-")) {
      return /\.ps1$/i.test(a) ? { kind: "file", file: a } : { kind: "positional", command: args.slice(i).join(" ") };
    }
  }
  return { kind: "none" };
}

/** Parses `cmd` CLI switches into `{ kind: 'command'|'file'|'none', ... }`. */
export function parseCmdCli(args) {
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i] ?? ""), low = a.toLowerCase();
    if (CMD_NO_VAL_FLAGS.has(low)) continue;
    if (/^\/[ck]$/i.test(a)) return { kind: "command", command: args.slice(i + 1).join(" ") };
    const m = /^\/[ck](.+)$/i.exec(a);
    if (m) return { kind: "command", command: [m[1], ...args.slice(i + 1)].join(" ") };
    if (a === "--") {
      const next = args[i + 1];
      return next && next !== "-" ? { kind: "file", file: next } : { kind: "none" };
    }
    if (!a.startsWith("-") && !CMD_SWITCH_RE.test(a)) return a === "-" ? { kind: "none" } : { kind: "file", file: a };
  }
  return { kind: "none" };
}

function decodePsUtf16Le(b64) {
  if (!b64 || b64.length < 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return null;
  const decoded = Buffer.from(b64, "base64").toString("utf16le").replace(/^\uFEFF/, "").replace(/\0/g, "").trim();
  return decoded || null;
}

function extractPsOrCmdNested(bin, args) {
  if (bin === "powershell" || bin === "pwsh") {
    const parsed = parsePowerShellCli(args);
    if ((parsed.kind === "command" || parsed.kind === "positional") && parsed.command) return parsed.command;
    if (parsed.kind === "encoded") return decodePsUtf16Le(parsed.payload);
  } else if (bin === "cmd") {
    const parsed = parseCmdCli(args);
    if (parsed.kind === "command" && parsed.command) return parsed.command;
  }
  return null;
}

export function extractNestedCommands({ bin, args, envSplitCmd, rawPart = null }) {
  const nested = envSplitCmd ? [envSplitCmd] : [];
  if (SHELL_BINS.has(bin)) {
    for (let i = 0; i < args.length; i++) {
      const a = args[i], att = /^-[a-zA-Z]*c(.+)$/.exec(a);
      if (/^-[a-zA-Z]*c$/.test(a)) { const cmdArg = args[i + 1] === "--" ? args[i + 2] : args[i + 1]; if (cmdArg) nested.push(cmdArg); break; }
      if (att) { nested.push(att[1]); break; }
    }
  } else if (bin === "powershell" || bin === "pwsh" || bin === "cmd") {
    const posixChild = extractPsOrCmdNested(bin, args);
    let winChild = null;
    if (rawPart && rawPart.includes("\\")) {
      const winUnwrapped = unwrapCommandTokens(rawWinTokens(rawPart));
      if (winUnwrapped.bin === bin) winChild = extractPsOrCmdNested(winUnwrapped.bin, winUnwrapped.args);
    }
    if (winChild) {
      nested.push(winChild);
      if (posixChild && posixChild !== winChild && (rawPart.includes("$") || rawPart.includes('\\"') || rawPart.includes("$'"))) {
        nested.push(posixChild);
      }
    } else if (posixChild) {
      nested.push(posixChild);
    }
  } else if (bin === "eval" && args.length > 0) nested.push(args.join(" "));
  else if (bin === "trap") {
    // bash runs the action string of `trap ACTION SIGNAL…` as code (DECISIONS 2026-12-18).
    const rest = args[0] === "--" ? args.slice(1) : args;
    if (rest.length >= 2 && rest[0] !== "" && !rest[0].startsWith("-")) nested.push(rest[0]);
  }
  else if (bin === "xargs" && args.length > 0) {
    let i = 0;
    while (i < args.length && args[i].startsWith("-")) i += XARGS_VALUE_FLAGS.has(args[i]) ? 2 : 1;
    if (i < args.length) nested.push(args.slice(i).join(" "));
  } else if (bin === "find") {
    const ex = args.findIndex((a) => a === "-exec" || a === "-execdir");
    if (ex !== -1) {
      const end = args.findIndex((a, idx) => idx > ex && (a === ";" || a === "+"));
      const slice = args.slice(ex + 1, end === -1 ? undefined : end);
      if (slice.length > 0) nested.push(slice.join(" "));
    }
  }
  return nested;
}

function recordLocalEnv(tokens, { bin, args, argOffset }, unresolvedList, envMap, envUnresolved) {
  const setVar = (tok, tokIdx) => {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(tok);
    if (!m) return;
    envMap.set(m[1], m[2]);
    const u = unresolvedList?.[tokIdx];
    if (u?.size > 0) envUnresolved.set(m[1], new Set(u)); else envUnresolved.delete(m[1]);
  };
  if (!bin) tokens.forEach((tok, idx) => setVar(tok, idx));
  else if (ENV_DECL_BINS.has(bin)) args.forEach((a, i) => { if (!a.startsWith("-")) setVar(a, argOffset + i); });
  else if (bin === "unset") args.forEach((a) => { if (!a.startsWith("-")) { envMap.delete(a); envUnresolved.delete(a); } });
  else if (SHELL_BINS.has(bin) || bin === "eval" || bin === "env") for (let i = 0; i < argOffset - 1; i++) setVar(tokens[i], i);
}

/**
 * Inspection limits for `visitCommand`. When a limit would leave part of the command unread,
 * `onLimit(kind)` decides the outcome: a guard must refuse rather than allow on a partial read
 * (audit F30: 200 × `true &&` hid any command; F31: deep `$( )` nesting outran the hook timeout).
 */
export const PARSE_LIMITS = Object.freeze({ maxParts: 150, maxDepth: 32, maxChars: 65536, maxMs: 2000 });

export function visitCommand(command, { envMap = null, envUnresolved = null, onPipeline = null, onPart = null, onHeredoc = null, onLimit = null } = {}) {
  const visiting = new Set(), t0 = Date.now();
  let count = 0, depth = 0, stopped = null, exhausted = null;
  const exhaust = (kind) => {
    if (exhausted === null) { exhausted = kind; if (stopped === null && onLimit) stopped = onLimit(kind) ?? null; }
    return true;
  };
  const over = () => exhausted !== null ||
    (count >= PARSE_LIMITS.maxParts && exhaust("parts")) ||
    (Date.now() - t0 > PARSE_LIMITS.maxMs && exhaust("time"));
  if (String(command ?? "").length > PARSE_LIMITS.maxChars) { exhaust("length"); return stopped; }
  function walkUnit(unit) {
    if (!unit || stopped !== null || visiting.has(unit) || over()) return;
    if (depth >= PARSE_LIMITS.maxDepth) { exhaust("depth"); return; }
    visiting.add(unit);
    depth++;
    try {
      const heredocs = [];
      const clean = joinLineContinuations(unit.includes("<<") ? stripHeredocs(unit, heredocs) : unit);
      // Fail closed (DECISIONS 2026-12-14): loops, conditionals, functions and blocks are not read, so refused.
      if (shellControlConstruct(clean)) { exhaust("grammar"); return; }
      for (const pipeline of splitTopLevel(clean, "list")) {
        if (stopped !== null || over()) return;
        const stages = splitTopLevel(pipeline, "pipe");
        if (onPipeline && stages.length >= 2) { const hit = onPipeline(stages); if (hit) { stopped = hit; return; } }
        for (const part of stages) {
          if (stopped !== null || over()) return;
          const compound = extractCompoundBody(part);
          if (compound) { walkUnit(compound.inner); if (stopped === null && compound.rest) walkUnit(`: ${compound.rest}`); continue; }
          const subshells = extractBalancedSubshells(part);
          for (const inner of subshells) walkUnit(inner);
          for (const inner of extractBackticks(part)) walkUnit(inner);
          // PowerShell runs a `( … )` group anywhere in a command (DECISIONS 2026-12-14).
          for (const inner of extractParenGroups(part)) if (!subshells.includes(inner)) walkUnit(inner);
          if (stopped !== null) return;
          count++;
          const unresolvedList = envMap ? [] : null, tokens = tokenizeShellArgs(part, envMap, unresolvedList, envUnresolved);
          const unwrapped = unwrapCommandTokens(tokens);
          // Fail closed (DECISIONS 2026-12-14): several unknown wrapper flags give too many readings.
          if (unwrapped.tooAmbiguous) { exhaust("wrapper-flags"); return; }
          if (envMap) recordLocalEnv(tokens, unwrapped, unresolvedList, envMap, envUnresolved);
          // An unknown wrapper flag gives two readings of the same tokens; the caller checks both.
          for (const reading of unwrapped.alt ? [unwrapped, unwrapped.alt] : [unwrapped]) {
            let skipChildren = false;
            if (onPart) {
              const res = onPart({ part, tokens, unwrapped: reading, unresolvedList });
              if (res?.stopSubtree) skipChildren = true;
              else if (res?.result !== undefined && res?.result !== null) { stopped = res.result; return; }
            }
            if (!skipChildren) for (const child of extractNestedCommands({ ...reading, rawPart: part })) walkUnit(child);
            if (stopped !== null) return;
          }
        }
      }
      // An unquoted heredoc body expands `$( )`, backticks and bash 5.3 `${ …; }` (DECISIONS 2026-12-14).
      for (const hd of heredocs) {
        if (stopped !== null) return;
        if (hd.quoted) continue;
        if (/\$\{[\s|]/.test(hd.body)) { exhaust("grammar"); return; }
        for (const inner of [...extractBalancedSubshells(hd.body), ...extractBackticks(hd.body)]) walkUnit(inner);
      }
      if (stopped === null && onHeredoc && heredocs.length) {
        const binsOf = (txt) => segments(txt).flatMap((s) => commandBins(tokenizeShellArgs(s, envMap))).filter(Boolean);
        for (const hd of heredocs) {
          if (stopped !== null) return;
          const hit = onHeredoc(hd, { stageBins: binsOf(hd.stageText), pipeBins: splitTopLevel(hd.pipeText, "pipe").flatMap(binsOf), walk: walkUnit });
          if (hit) { stopped = hit; return; }
        }
      }
    } finally { visiting.delete(unit); depth--; }
  }
  walkUnit(command);
  return stopped;
}

/**
 * Recursively extracts all executable command segments, including nested `$(...)` subshells,
 * backticks `` `...` ``, process substitutions, and dynamic evaluators (`bash -c`, `eval`, `xargs`, `find -exec`).
 */
export function segments(command) {
  const result = [];
  visitCommand(command, { onPart: ({ part }) => { result.push(part); } });
  return result;
}

/** Regex source for glob path segments; a `**` segment spans directories. */
export function globSegmentsToRegex(segs) {
  let out = "";
  segs.forEach((seg, idx) => {
    if (idx) out += "/";
    if (seg === "**") { out += ".*"; return; }
    for (let i = 0; i < seg.length; i++) {
      const c = seg[i];
      if (c === "*") out += "[^/]*";
      else if (c === "?") out += "[^/]";
      else if (c === "[") {
        const end = seg.indexOf("]", i + 2);
        if (end === -1) { out += "\\["; continue; }
        let body = seg.slice(i + 1, end);
        if (body.startsWith("!")) body = `^${body.slice(1)}`;
        out += `[${body.replace(/\\/g, "\\\\")}]`;
        i = end;
      } else out += c.replace(/[.+^${}()|\\\]]/g, "\\$&");
    }
  });
  return out;
}

/** Case-insensitive RegExp for a whole shell glob; an invalid class matches literally. */
export function globToRegExp(glob) {
  let out = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") out += "[^/]*";
    else if (c === "?") out += "[^/]";
    else if (c === "[") {
      const end = glob.indexOf("]", i + 2);
      if (end < 0) { out += "\\["; continue; }
      let cls = glob.slice(i + 1, end);
      if (cls.startsWith("!")) cls = `^${cls.slice(1)}`;
      out += `[${cls.replace(/\\/g, "\\\\")}]`;
      i = end;
    } else out += c.replace(/[.+^${}()|\\/\]]/g, "\\$&");
  }
  try {
    return new RegExp(`^${out}$`, "i");
  } catch {
    // An invalid class such as `[z-a]` is not a glob to the shell either: match it literally.
    return new RegExp(`^${glob.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}$`, "i");
  }
}
