// Reads a command line the way its shell does and walks every command in it (v4.3 ARCH-01; synced to ~/.agent-harness/).
import path from "node:path";
import vm from "node:vm";
import { foldPaths, setOf } from "./paths.mjs";

export const SHELL_BINS = setOf("sh bash zsh dash ksh");
export const ENV_DECL_BINS = setOf("export local declare readonly typeset");
export const JS_EVAL_BINS = setOf("node nodejs bun deno perl ruby tsx");
export const SCRIPT_INTERPRETER_BINS = new Set([...SHELL_BINS, "python", "python3", ...JS_EVAL_BINS, "pwsh", "powershell", "cmd"]);
// `-`, `noglob` and `nocorrect` stand in front of a command in zsh; WRAPPER_OPERANDS match a word between the flags and the command.
export const WRAPPER_BINS = setOf("sudo doas command builtin noglob nocorrect - env nohup time exec nice timeout stdbuf setsid ionice unshare nsenter chroot flock taskset chrt busybox caffeinate");
const WRAPPER_OPERANDS = { timeout: /^(?:[\s+.,]*\d|\+?(?:inf|nan))/i, chroot: /^/, flock: /^/, taskset: /^/, chrt: /^[\s+]*\d/ };
/** The option of a wrapper for the folder it goes to first, and of `time` for the file it writes: the rest is read behind `cd` or a redirection. */
const WRAPPER_LEADS = { __proto__: null, env: /^(?:-[iv0]*C|--c[a-z]*(?:=|$))([\s\S]*)$/, sudo: /^(?:-[AbBEeHiKklnPSsVv]*D|--chd[a-z]*(?:=|$))([\s\S]*)$/, unshare: /^(?:-[muinpUCTfrc]*w|--wd(?:=|$))([\s\S]*)$/, time: /^(?:-[pvaq]*o|--o[a-z]*(?:=|$))([\s\S]*)$/ };
/** The flags of each wrapper as `wrapper:flag`. */
const flagSet = (flags) => new Set(Object.entries(flags).flatMap(([bin, list]) => list.split(" ").map((flag) => `${bin}:${flag}`)));
export const WRAPPER_VALUE_FLAGS = flagSet({
  sudo: "-u -g -p -C -D -h -r -t -T -U -R --user --group --prompt --close-from --chdir --host --role --type --command-timeout --other-user --chroot",
  env: "-u -C -P --unset --chdir", nice: "-n --adjustment", exec: "-a", timeout: "-s --signal -k --kill-after", time: "-f -o --format --output",
  ionice: "-c -n -p -P -u --class --classdata --pid --pgid --uid", stdbuf: "-i -o -e --input --output --error", doas: "-a -C -u", caffeinate: "-t -w",
  unshare: "-R -w -S -G -l --map-user --map-group --map-users --map-groups --propagation --setgroups --root --wd --setuid --setgid --monotonic --boottime --load-interp --owner",
  nsenter: "-t -S -G --target --setuid --setgid", chroot: "-u -g -G --groups --userspec", flock: "-w -E --timeout --wait --conflict-exit-code", chrt: "-T -P -D --sched-runtime --sched-period --sched-deadline",
});
/** Wrapper flags known to take no value. Any other flag is ambiguous: the parser reads the command both ways. */
export const WRAPPER_BOOL_FLAGS = flagSet({
  sudo: "-A -b -B -E -e -H -i -K -k -l -n -P -S -s -V -v --askpass --background --bell --preserve-env --set-home --login --non-interactive --stdin --shell",
  env: "- -i -0 -v --ignore-environment --null --debug", command: "-p -v -V", exec: "-c -l", timeout: "--preserve-status --foreground -v --verbose",
  time: "-p -v -a -q --portability --verbose --append --quiet", setsid: "-c -f -w --ctty --fork --wait", ionice: "-t --ignore", doas: "-L -n -s -S", caffeinate: "-d -i -m -s -u",
  unshare: "-m -u -i -n -p -U -C -T -f -r -c --mount --uts --ipc --net --pid --user --cgroup --time --fork --map-root-user --map-current-user --map-auto --mount-proc --mount-binfmt --keep-caps --kill-child",
  nsenter: "-a -m -u -i -n -p -C -U -T -r -w -W -F -Z -e --all --mount --uts --ipc --net --pid --cgroup --user --time --root --wd --wdns --no-fork --follow-context --env --preserve-credentials --keep-caps",
  chroot: "--skip-chdir", flock: "-s -x -e -n -u -o -F --shared --exclusive --nonblock --nonblocking --nb --unlock --close --no-fork --verbose", taskset: "-a -c -p --all-tasks --cpu-list --pid",
  chrt: "-f -r -o -b -i -d -R -p -a -m -v --fifo --rr --other --batch --idle --deadline --reset-on-fork --pid --all-tasks --max --verbose", busybox: "--list --list-full --help --install -s",
});

// --- Reading a text the way its shell does (DECISIONS 2026-12-22) ---------------------------------------------
// One pass finds where every quoted string, substitution, group, comment and heredoc ends; the functions below follow no quotes on their
// own. The rules are those of bash 5.2 (`parse.y`). Where bash, zsh and dash disagree the reading is `unsure`, and the command is refused.

// After these words the shell still expects a command or a reserved word: `[[` and `((` are syntax there. Behind the end of a construct only the latter may follow.
const COMMAND_FOLLOWS = setOf("if then else elif while until do for coproc { ! time"), CONSTRUCT_ENDS = setOf("fi done esac }");
const ARRAY_BUILTINS = new Set([...ENV_DECL_BINS, "alias", "eval", "let"]);
/** A word that sets a variable: `x=1`, `x+=1`, `a[0]=1`, `a=(…)`, and in zsh `1=x`. */
export const ASSIGNMENT_RE = /^\w+(?:\[[\s\S]*\])?\+?=/;
const SUBSTITUTIONS = new Set(["$(", "<(", ">(", "=("]), GROUPS = new Set(["(", "@("]);
// zsh runs code named in the qualifiers of a file pattern (`*(e:'…':)`, `*(+name)`), has comments inside one and reads `<1-9>` as one; bash starts a new word after `>&-`.
const ZSH_QUALIFIER_RE = /[\s'"$`\\#;&<>]|e[^\w|*?.)-]|e.*\/|\+[A-Za-z_]/, ODD_REDIRECTION_RE = /<\d*-\d*>|[<>]&-[^\s;&|<>()]/y;
// PowerShell also takes typographic quotes as quotes, and any quote of a family closes a string of that family.
const PS_DQ = "\"“”„", PS_SQ = "'‘’‚‛", PS_BLANK_RE = /[\s\u0085]/, PS_DOUBLED_RE = /["“”„`](["“”„])/g;
// More open quotes, substitutions and groups than this are never read to the end.
const MAX_FRAMES = 100;

/**
 * Reads `text` for a POSIX shell: bash and zsh ("sh"), "dash", "old" (bash 3.2), or the "body" of an unquoted heredoc. Returns
 * - `nodes`: start index → `{ kind, from, to, end }` of each construct, its text at `from`–`to` and `end` just past it,
 *   with `sub`: inside another substitution, `inner`: inside another group, `dq`: in double quotes, `open`: never closed;
 * - `conds`: start index → end of each `[[ … ]]`; `open`: where the text of a construct that never closes begins, or -1;
 * - `cuts`: comments, heredocs and joined line ends that do not stand in a substitution; `comments`; `heredocs`;
 * - `unsure`: the shells disagree about this text; `glob`: zsh may read a file pattern in it as code; `deep`: MAX_FRAMES; `lists`: `a=( … )` holds a `{`.
 */
function readShell(text, mode) {
  const n = text.length, body = mode === "body", dash = mode === "dash";
  const nodes = new Map(), conds = new Map(), cuts = [], comments = [], heredocs = [], stack = [];
  let f = null, i = 0, open = -1, unsure = false, glob = false, lists = false;
  // A backslash before a newline joins the lines, inside an operator as well.
  const skip = (j) => { while (text[j] === "\\" && text[j + 1] === "\n") j += 2; return j; };
  const inQuotes = () => Boolean(f.body || f.dq || f.close === '"');
  const note = (g, to, end, up = f, never = false) => nodes.set(g.start, {
    kind: g.kind, from: g.from, to, end, sub: Boolean(up.sub), inner: Boolean(up.sub || up.group), dq: Boolean(up.body || up.dq || up.close === '"'), open: never,
  });
  const goTo = (to) => { i = to; return true; };
  /** Goes on at `to`, behind an operator; joined lines inside it are cut like all others. */
  const moveTo = (to) => { for (; i < to; i++) if (text[i] === "\\" && !f.sub) cuts.push([i, i + 2, ""]); return true; };
  const push = (kind, from, props) => {
    const start = i;
    moveTo(from);
    stack.push(f = { kind, start, from, close: ")", count: "", depth: 1, word: -1, condAt: -1, pos: true, first: true, sub: f?.sub, group: f?.group, pattern: f?.pattern, ...props });
    if (stack.length > MAX_FRAMES) i = n;
    return true;
  };
  const pop = (to) => { const g = stack.pop(); f = stack[stack.length - 1]; note(g, to, ++i); return g; };
  const leaf = (kind, from, to) => { if (to < 0) { push(kind, from); return goTo(n); } note({ kind, start: i, from }, to, to + 1); moveTo(from); return goTo(to + 1); };
  const escapedUntil = (quote, j) => { for (; j < n; j++) { if (text[j] === "\\") j++; else if (text[j] === quote) return j; } return -1; };
  /** The end of the `$(` or `${` whose text begins at `from` for bash 3.2, which counts brackets of that `kind` and quotes and knows no heredocs. */
  const matched = (from, comments, kind = "(") => {
    const inside = [{ kind, close: kind === "(" ? ")" : "}", count: 1, comments }];
    for (let j = from, last = "\n", dollar = false; j < n && inside.length <= MAX_FRAMES; last = text[j++]) {
      const g = inside[inside.length - 1], group = g.kind !== g.close, was = dollar;
      if (g.kind !== "'") j = skip(j);
      const c = text[j]; dollar = c === "$";
      // A backslash before the newline joins the lines of a comment as well.
      if (c === "#" && g.comments && /[ \t\n]/.test(last)) { do j = text.indexOf("\n", j + 1); while (j > 0 && text[j - 1] === "\\"); if (j < 0) return -1; }
      else if (c === "\\" && (g.kind !== "'" || g.escapes)) j++;
      else if (c === g.close) { if (--g.count === 0) { inside.pop(); if (inside.length === 0) return j; } }
      else if (group ? /['"`]/.test(c) : g.kind === '"' && (c === "`" || (was && /[({[]/.test(c)))) inside.push({ kind: c, close: { "(": ")", "{": "}", "[": "]" }[c] ?? c, count: 1, escapes: was });
      else if (group && c === g.kind && (c !== "{" || was)) g.count++;
    }
    return -1;
  };
  /** `$( … )`, `<( … )` and the like, whose text starts at `from`. */
  const substitution = (kind, from, quoted) => (mode === "old" ? leaf(kind, from, matched(from, !quoted))
    : push(kind, from, { cmd: true, sub: { joins: false }, group: false, pending: [] }));

  const wordSoFar = () => text.slice(f.word, i).replaceAll("\\\n", "");
  /** Ends the word at `i`: a heredoc delimiter, or a word that decides whether a command word may follow. */
  const endWord = () => {
    const at = f.word, hd = f.heredoc, word = at < 0 || !(hd || f.pos || f.cond) ? "" : wordSoFar();
    if (at < 0) return;
    f.word = -1;
    if (f.redirect) { f.redirect = f.first = false; return; }
    if (f.array || !word) return;
    if (hd) {
      Object.assign(f, { heredoc: null, first: false }); Object.assign(hd, { tag: tokenizeShellArgs(word)[0] ?? "", quoted: /['"\\]/.test(word) });
      // dash does not know `$'…'`, zsh drops the tabs in front of a `<<-` delimiter, and bash 5.1 knows one heredoc a line in a substitution.
      if (/[$`]/.test(word) || /^\t|\n/.test(hd.tag) || (f.sub && f.pending.length > 0)) unsure = true;
      // A redirection stays in its place, for a command that has one may behave otherwise.
      if (!f.sub) cuts.push([hd.at, i, "<&- ", hd]);
      f.pending.push(hd);
    } else if (f.cond) {
      f.regex = word === "=~"; f.pos = word === "!";
      if (word === "]]" && f.condAt >= 0) { conds.set(f.condAt, i); f.cond = false; f.pos = f.first = !dash; }
    } else {
      // After an assignment or a redirection `[[` is the name of a program. `do` may follow the variable of a `for` loop at once.
      const more = (f.timed && (word === "-p" || word === "--")) || f.loops || (f.first && CONSTRUCT_ENDS.has(word));
      f.cond = word === "[[" && f.first && (!dash || onlyAnds(text, at));
      if (f.cond) f.condAt = at;
      f.declares = ARRAY_BUILTINS.has(word); f.timed = word === "time" || (f.timed && word === "-p"); f.loops = f.first && word === "for";
      f.behind = !(f.first = more || COMMAND_FOLLOWS.has(word)) && f.behind; f.pos = f.cond || f.first || ASSIGNMENT_RE.test(word);
    }
  };
  const nextCommand = () => { f.pos = f.first = true; f.declares = f.timed = f.behind = false; };
  /** Reads the body of `hd` from `i` up to its end word, or to the end of the text. */
  const readBody = (hd) => {
    const start = i, lineRe = hd.quoted ? /[^\n]*/y : /(?:[^\\\n]+|\\[\s\S]?)*/y;
    let to = n, end = n, early = -1;
    for (let at = start, eol; at < n; at = eol + 1) {
      const raw = execAt(lineRe, text, at)[0], joined = hd.quoted ? raw : raw.replaceAll("\\\n", "");
      const tabs = hd.strip ? /^\t*/.exec(joined)[0].length : 0, line = joined.slice(tabs);
      eol = at + raw.length;
      if (line === hd.tag) { to = at; end = Math.min(eol + 1, n); break; }
      // bash ends the heredoc of a substitution at `EOF)` as well, and the code goes on right after the word.
      if (f.sub && early < 0 && line.startsWith(hd.tag) && line.includes(")", hd.tag.length)) {
        early = at + tabs + hd.tag.length; to = at;
        if (!hd.tag || text.slice(at + tabs, early) !== hd.tag || !SUBSTITUTIONS.has(f.kind) || !/^[ \t]*\)/.test(text.slice(early, eol))) unsure = true;
      }
    }
    // zsh and dash go on to a line that is the end word alone.
    if (early >= 0) { if (end < n || to !== text.lastIndexOf("\n", early - 1) + 1) unsure = true; end = early; } else if (to === n && stack.length === 1) open = start;
    Object.assign(hd, { body: text.slice(start, to).replace(/\n$/, ""), from: start, to, end });
    if (f.sub) f.sub.joins = true; else { cuts.push([start, end, ""]); heredocs.push(hd); }
    i = end;
  };
  const newline = () => {
    endWord(); Object.assign(f, { heredoc: null, redirect: false });
    if (f.sub && !f.first) f.sub.joins = false;
    i++; while (f.pending.length > 0) readBody(f.pending.shift());
    if (!f.cond && !f.array) nextCommand();
    return true;
  };
  const separator = (c) => {
    const j = skip(i + 1);
    // zsh ends a command at `&!` as well.
    if (f.array || (c === "&" && text[j] === "!" && /\S/.test(text[j + 1] ?? " "))) unsure = true;
    endWord(); Object.assign(f, { heredoc: null, regex: false, redirect: c === "&" && text[j] === ">" && !dash });
    if (f.redirect) { const k = skip(j + 1); return moveTo(text[k] === ">" ? k + 1 : k); }
    // In a substitution bash 5.2 loses the first `;` behind a heredoc: `a ; b` runs as `a b`.
    if (f.sub) { unsure ||= c === ";" && f.sub.joins; f.sub.joins ||= f.pending.length > 0; }
    nextCommand(); return goTo(i + 1);
  };
  const redirect = (c) => {
    const j = skip(i + 1), d = text[j];
    if (d === "(") { if (f.word < 0) f.word = i; return substitution(`${c}(`, j + 1); }
    if (f.array || execAt(ODD_REDIRECTION_RE, text, i)) unsure = true;
    const numbered = f.word >= 0 && /^\d+$/.test(wordSoFar()), at = numbered ? f.word : i; if (numbered) f.word = -1; else endWord();
    if (f.cond) return goTo(i + 1);
    f.redirect = true;
    let to = j;
    if (c === "<" && d === "<") {
      const k = skip(j + 1);
      if (text[k] === "<") to = k + 1;
      // zsh reads `<<(` as `<` and `<( … )`.
      else if (text[k] !== "(") { f.redirect = false; f.heredoc = { at, strip: text[k] === "-" }; to = text[k] === "-" ? k + 1 : k; }
    } else if (d === ">" || d === "&" || (c === ">" && d === "|")) to = j + 1;
    return moveTo(to);
  };
  const paren = () => {
    const k = skip(i + 1);
    let j = k;
    // At an operator in `a=( … )` bash gives up the assignment and goes on to run what follows.
    if (f.array) unsure = true;
    while (text[j] === " " || text[j] === "\t") j = skip(j + 1);
    const empty = text[j] === ")";
    if (f.word >= 0 && !f.regex) {
      const word = wordSoFar(), set = (f.pos || f.declares) && !f.cond && !f.array && ASSIGNMENT_RE.exec(word)?.[0].length;
      // zsh runs the commands in `=( … )`, a word or a value, and puts the name of a file with their output there; bash gives up a value.
      if (word.slice(set || 0) === "=") { unsure ||= set > 0; return substitution("=(", i + 1); }
      if (set && set === word.length) return push("a=(", i + 1, { cmd: true, array: true, pos: false, group: true, pending: f.pending });
      // `if(…)` and `name()`: bash ends the word here.
      if ((f.pos && COMMAND_FOLLOWS.has(word)) || empty) endWord();
    }
    if (f.word < 0 && !f.regex && (f.pos || empty)) {
      if (!f.cond && !dash && text[k] === "(") return push("((", k + 1, { count: "(", depth: 2 });
      return push(f.cond ? "=~(" : "(", i + 1, { cmd: true, cond: f.cond, whole: true, group: true, pending: f.pending });
    }
    // Anywhere else it is a pattern in `[[ … ]]`; in a command it is an error in bash and a file pattern in zsh, but not in a word behind a group.
    if (f.word < 0) f.word = i;
    else if (f.pos && !f.behind && !f.cond && !f.redirect && !ASSIGNMENT_RE.test(wordSoFar())) glob = true;
    return push(f.cond ? "=~(" : "@(", i + 1, { count: "(", group: true, pattern: true, glob: !f.cond && !f.behind });
  };
  const closeParen = () => {
    endWord();
    // Between backticks dash runs what stands in front of a stray `)`.
    if (stack.length === 1) { cuts.push([i, i + 1, "\n"]); nextCommand(); return goTo(i + 1); }
    const g = pop(i);
    // A heredoc still without a body, or a character right after an array: bash goes on in another place than zsh.
    if (g.array ? /[^\s;&|<>)]/.test(text[skip(i)] ?? " ") : SUBSTITUTIONS.has(g.kind) && g.pending.length > 0) unsure = true;
    if (g.whole) Object.assign(f, { word: -1, pos: !f.cond, behind: /\S/.test(text.slice(g.from, i - 1)) });
    return true;
  };
  /** Quotes and `$` constructs, which read alike in a command, in arithmetic and in a pattern. */
  const construct = (c) => {
    if (c === "`") return leaf("`", i + 1, escapedUntil("`", i + 1)); if (c === "'") return leaf("'", i + 1, text.indexOf("'", i + 1));
    if (c === '"') return push('"', i + 1, { close: '"' }); if (c !== "$") return false;
    const j = skip(i + 1), d = text[j], dq = inQuotes();
    if (d === "(") {
      const k = skip(j + 1); return text[k] === "(" ? push("$((", k + 1, { count: "(", depth: 2, dq }) : substitution("$(", j + 1, dq);
    }
    if (d === "{") return push("${", j + 1, { close: "}", dq, here: Boolean(f.body || f.here), ends: mode === "old" ? matched(j + 1, false, d) : undefined });
    if (d === "[" && !dash) return push("$[", j + 1, { count: "[", close: "]", dq });
    if (d === "'" && !dq && !dash) {
      const to = escapedUntil("'", j + 1);
      // A zero byte ends the string in bash and the whole word in zsh.
      if (to > 0 && /[^\s;&|<>()]/.test(text[to + 1] ?? " ") && ansiC(text.slice(j + 1, to)).includes("\0")) unsure = true;
      return leaf("$'", j + 1, to);
    }
    // bash 3.2 looks at the second `$` of `$${` again while it searches for a closing quote.
    return d === "$" && goTo(mode === "old" && !f.cmd ? j : j + 1);
  };
  const command = (c) => {
    if (c === " " || c === "\t") { endWord(); return goTo(i + 1); }
    if (c === "\n") return newline();
    if (c === "#" && f.word < 0) {
      const eol = text.indexOf("\n", i), end = eol < 0 ? n : eol;
      // In a substitution bash 3.2 joins the next line to a comment, and bash 5.1 takes a comment right under another one for text.
      if (f.pattern || (f.sub && (text[end - 1] === "\\" || (skip(f.noted + 1) === i && /['"`$()\\<]/.test(text.slice(i, end)))))) unsure = true;
      f.noted = end;
      if (!f.sub) { comments.push(text.slice(i + 1, end)); cuts.push([i, end, ""]); }
      return goTo(end);
    }
    if (c === ";" || c === "&" || (c === "|" && !f.regex)) return separator(c); if (c === "<" || c === ">") return redirect(c);
    if (c === "(") return paren(); if (c === ")") return closeParen();
    // The subscript of an assignment is one piece, whatever it holds.
    if (c === "[" && !dash && !f.cond && (f.array ? f.word < 0 : f.pos && f.word >= 0 && /^[A-Za-z_]\w*$/.test(wordSoFar()))) {
      if (f.word < 0) f.word = i;
      return push("[", i + 1, { count: "[", close: "]" });
    }
    lists ||= c === "{" && f.array && !f.sub && (f.word >= 0 || text[i + 1] !== "}");
    if (f.word < 0) f.word = i;
    // zsh loses a `}` that ends a word in front of a joined line; the `}` of a brace list stays.
    else if (c === "}" && text.startsWith("\\\n", i + 1) && !/^[^{}'"\\$`]*\{[^{}'"\\$`]*$/.test(wordSoFar())) unsure = true;
    return construct(c);
  };
  const pair = (c) => {
    if (c === f.close) {
      if (--f.depth > 0) { if (f.depth === 1) f.last = i; return goTo(i + 1); }
      const arithmetic = f.kind === "((" || f.kind === "$((";
      // `$((a) | b)` is a substitution that starts with a group; the shells look for its end in different ways.
      // `${x:}` does not end here in dash, and bash 3.2 ends `${x-$(…)}` at a `}` in the substitution.
      if (arithmetic ? skip(f.last + 1) !== i : f.kind === "${" && ((f.ends ?? i) !== i || /^(?:\w+|\W):$/.test(text.slice(f.from, i).replaceAll("\\\n", "")))) unsure = true;
      const g = pop(arithmetic ? f.last : i);
      if (g.kind === "((") { f.word = -1; f.pos = true; }
      if (g.glob && ZSH_QUALIFIER_RE.test(text.slice(g.from, i - 1))) glob = true;
      return true;
    }
    if (c === f.count) { if (f.depth++ === 1 && f.kind.endsWith("((")) unsure = true; return false; } // `$((a); (b))` starts with a group as well
    if (f.body || f.close === '"') return c === "$" || c === "`" ? construct(c) : false;
    // zsh counts the braces in `${ … }` and runs `=( … )` there; the shells end an odd subscript, and a pattern with ` #` in it, in different places.
    if (f.kind === "${" ? c === "{" || (c === "=" && !f.dq && text[skip(i + 1)] === "(") : f.kind === "[" ? /[\s;&|<>()#]/.test(c) : f.pattern && !f.glob && c === "#" && /\s/.test(text[i - 1])) unsure = true;
    if ((c === "<" || c === ">") && (f.kind === "${" || f.kind === "[") && text[skip(i + 1)] === "(") {
      if (f.dq) unsure = true;
      return substitution(`${c}(`, skip(i + 1) + 1, f.dq);
    }
    if (f.dq && (c === "'" || (c === '"' && f.here))) {
      // In `"${x:-'…'}"` bash looks for the closing quote; zsh and dash take the quote as text. Most texts between them read alike.
      if (f.literal !== c) { const to = text.indexOf(c, i + 1); if (to < 0 || !/^(?:[^"'`}\\$]|\\[^"'`}]|\$(?![({[]))*$/.test(text.slice(i + 1, to))) unsure = true; }
      f.literal = f.literal === c ? "" : c; return false;
    }
    return construct(c);
  };

  push("", 0, { cmd: !body, body, close: "", pending: [] });
  while (i < n) {
    const c = text[i];
    if (c === "\\") {
      if (text[i + 1] !== "\n") { if (f.cmd && f.word < 0) f.word = i; } else if (!f.sub) cuts.push([i, i + 2, ""]);
      i += 2;
    } else if (!(f.cmd ? command(c) : pair(c))) i++;
  }
  i = n; if (f.cmd) endWord();
  if (stack.length > 1) open = stack[1].from;
  // In dash and zsh an open heredoc delimiter or file pattern ends before the text does.
  unsure ||= stack.some((g) => g.heredoc || g.ends > 0); glob ||= stack.some((g) => g.glob);
  for (let k = 1; k < stack.length; k++) note(stack[k], n, n, stack[k - 1], true);
  return { nodes, conds, cuts, comments, heredocs, open, unsure, lists, glob: glob && !dash, deep: stack.length > MAX_FRAMES };
}

const PS_KEYWORD_RE = /(?:return|throw|exit)(?=[\s\u0085&(),;{|}]|$)/iy, PS_HERE_RE = /^@["“”„'‘’‚‛][^\S\r\n]*(?:\r\n?|\n)/, PS_REDIRECTION_RE = /[1-6*]>&[12]|[1-6*]?>>?/y;
// Built on first use: only PowerShell text needs them, and `\p{L}` costs time. A statement that begins as PS_EXPRESSION_RE is an expression, any other a command.
const late = (source, flags) => { let re; return () => (re ??= new RegExp(source, flags)); };
const PS_EXPRESSION_RE = late(String.raw`[@([,${PS_DQ}${PS_SQ}]|\$[\p{L}\p{Nd}_?:$^({]|!(?![\p{L}_\d.])|\+(?![=\d.])|[-\u2013-\u2015](?:(?![\p{L}_?=\d.])|(?:b?not|join|[ci]?split)(?![\p{L}_]))`
  + String.raw`|[!+\-\u2013-\u2015]?(?:0x[\da-f]*|0b[01]+|(?:\d+(?:\.(?!\.)\d*|(?!\.(?!\.)))|\.\d+)(?:e[+-]?\d+)?)(?:u?[slyn]|[ud])?(?:[kmgtp]b)?(?=[\s\u0085!#%&()*+,\-./;<=>\]{|}]|$)`, "iuy");
const PS_MEMBER_RE = /\??[.[]|::/y, PS_CALLED_RE = new RegExp(`[\\s$({${PS_DQ}${PS_SQ}]`), PS_NAME_RE = late(String.raw`[\p{L}\p{Nd}_?:]`, "u"), PS_AT_RE = late(String.raw`[({$^\p{L}\p{Nd}_?:]`, "u");
const PS_PARAMETER_RE = late(String.raw`[-\u2013-\u2015][\p{L}_?]`, "uy"), PS_LABEL_RE = late(String.raw`:[\p{L}_][\p{L}\p{Nd}_]*[^\s\u0085&(),;{|}]?`, "uy");

// Reads `text` for PowerShell: its own quotes and escape character, block comments, here-strings, no heredocs. `invalid`: what it does not
// accept, so that none of it runs: `<` at the start of a word, an `@` without a name, `|` or `&&` behind nothing, a string that never closes.
function readPowerShell(text) {
  const n = text.length, nodes = new Map(), cuts = [], stack = [];
  let i = 0, word = -1, sub = 0, invalid = false, unsure = false;
  // `args`: a command reads its arguments, where `#`, `>` and `@'` in a word are characters. In an expression they are not.
  // `begin`: what may start here: a "statement", its "value" after `return`, a "pipeline" (after `(` and `&&`), a "command"
  // (after `|`) or "", nothing; `called`: the name of the command follows `&` or a dot; `comma`: the last word was one;
  // `idle`: the statement has no word yet.
  let args = false, begin = "statement", called = false, comma = false, idle = true;
  // What the word at hand is: a "parameter" (`-name`), a "variable" (`$x`), a "member" (`$x.y`, `(…).y`, `"…"[0]`) or "".
  // `after`: where the string or group before it ended.
  let shape = "", after = -1;
  const note = (kind, start, from, to, end) => nodes.set(start, { kind, from, to, end, sub: sub > 0, inner: stack.some((g) => g.kind !== "{"), dq: false, open: to >= n });
  const cut = (to, put) => { if (sub === 0) cuts.push([i, to, put]); i = to; };
  // `$( … )` in a string or a word ends at the matching parenthesis, whatever quotes stand there, and is a `text` of its
  // own. Outside here-strings two double quotes in it count as one, and a backtick in front of one is dropped.
  const subexpression = (at, here = false) => {
    let depth = 1, j = at + 2; for (; j < n && depth > 0; j++) if (text[j] === "(") depth++; else if (text[j] === ")") depth--;
    const to = depth > 0 ? n : j - 1, raw = text.slice(at + 2, to), inner = here ? raw : raw.replace(PS_DOUBLED_RE, "$1");
    // PowerShell 7 gets the words wrong where that happens twice.
    if (inner !== raw && inner.includes("$(") && inner.replace(PS_DOUBLED_RE, "$1") !== inner) unsure = true;
    note("$(", at, at + 2, to, j); nodes.get(at).text = inner; return j;
  };
  /** `${name}`: any character but `}` may stand in the name. */
  const braced = (at) => {
    let j = at + 2; while (j < n && text[j] !== "}") j += text[j] === "`" ? 2 : 1;
    note("${", at, at + 2, Math.min(j, n), Math.min(j + 1, n)); return Math.min(j + 1, n);
  };
  while (i < n) {
    const c = text[i], d = text[i + 1], start = i, starts = word < 0 || !args;
    if (c === "`" && starts && PS_BLANK_RE.test(d ?? "")) { word = -1; cut(i + (d === "\r" && text[i + 2] === "\n" ? 3 : 2), " "); continue; }
    if (c === "{" || (c === "}" && stack[stack.length - 1]?.kind === "{")) {
      if (c === "{") stack.push({ kind: "{", args });
      args = c === "}" && stack.pop().args; begin = c === "{" ? "statement" : ""; idle = false; word = -1; i = after = stack.length > MAX_FRAMES ? n : i + 1; continue;
    }
    if (/[\s\u0085;|&,}]/.test(c)) {
      const stops = /[^\S\r\n]/.test(c) && word >= 0 && text.slice(word, i) === "--%";
      word = -1; i++;
      if (/[\r\n]/.test(c)) {
        // A line end after a comma, a pipe or an open parenthesis ends nothing.
        if (!comma && begin !== "pipeline" && begin !== "command") { args = called = false; begin = "statement"; }
      } else if (/[;|&}]/.test(c)) {
        // `&` in front of a command calls it; behind one it runs it in the background.
        const twice = c !== ";" && d === c;
        if (idle && (twice || c === "|")) invalid = true;
        idle = true; args = called = Boolean(begin) && c === "&" && !twice; begin = args ? "" : twice ? "pipeline" : c === "|" ? "command" : "statement";
        if (twice) i++;
      } else if (c === "," && begin) begin = "";
      if (/\S/.test(c)) comma = c === ","; if (!stops) continue;
      // After `--%` the rest of the line, up to a pipe or `&&`, goes to the program as it stands.
      for (let quoted = false; i < n && !/[\r\n]/.test(text[i]) && (quoted || (text[i] !== "|" && !(text[i] === "&" && text[i + 1] === "&"))); i++) if (PS_DQ.includes(text[i])) quoted = !quoted;
      note("--%", start, start + 1, i, i); continue;
    }
    const comment = c === "#" || (c === "<" && d === "#"), here = c === "@" && PS_HERE_RE.test(text.slice(i, i + 200));
    if (starts && comment) {
      if (c === "<") { const to = text.indexOf("#>", i + 2); cut(to < 0 ? n : to + 2, " "); continue; }
      const eol = text.slice(i).search(/[\r\n]/); cut(eol < 0 ? n : i + eol, ""); continue;
    }
    // Behind a member they may start something new even here.
    if (!starts && shape === "member" && (comment || here || c === ">" || (c === "$" && d === "(") || (c === "`" && /[\r\n]/.test(d ?? "")))) unsure = true;
    comma = idle = false;
    if (c === "@" && starts && !here && !PS_AT_RE().test(d ?? "")) invalid = true;
    const heads = Boolean(begin) || called; called = false;
    if (begin) {
      const keyword = begin === "statement" ? execAt(PS_KEYWORD_RE, text, i)?.[0] : null;
      if (keyword) { i += keyword.length; begin = "value"; continue; }
      args = begin === "command" || !execAt(PS_EXPRESSION_RE(), text, i); begin = "";
    } else if (c === "=" && !args) { begin = "statement"; word = -1; i++; continue; }
    // Words of their own: `]`, `@$` before a bracket, `<` as the name of a command, and the dot of `. $x` and `."x"`,
    // which runs what the next word names.
    if (args && word < 0 && (c === "]" || (c === "<" && heads) || (c === "@" && d === "$" && /[({]/.test(text[i + 2] ?? "")) || (c === "." && PS_CALLED_RE.test(d ?? "")))) {
      called = heads && c === "."; i += c === "@" ? 2 : 1; continue;
    }
    // The character after `:name` is only a character, even a quote.
    const label = args && word < 0 && c === ":" ? execAt(PS_LABEL_RE(), text, i)?.[0] : null;
    if (label) { word = i; shape = ""; i += label.length; continue; }
    const redirection = starts ? execAt(PS_REDIRECTION_RE, text, i)?.[0] : null;
    // The name of the file is read as an argument is, behind an expression as well.
    if (redirection) { i += redirection.length; note(">", start, start, i, i); word = -1; args ||= !redirection.includes("&"); continue; }
    if (c === "<" && word < 0 && /[\s\u0085;|&({,]/.test(text[i - 1] ?? " ")) invalid = true;
    if ((here && starts) || PS_DQ.includes(c) || PS_SQ.includes(c)) {
      const at = c === "@" ? i + 1 : i, family = PS_DQ.includes(text[at]) ? PS_DQ : PS_SQ;
      let j = at + 1, end = -1;
      for (; j < n && end < 0; j++) {
        if (family === PS_DQ && text[j] === "`") j++;
        else if (family === PS_DQ && text[j] === "$" && /[({$?^]/.test(text[j + 1] ?? "")) j = (text[j + 1] === "(" ? subexpression(j, at !== i) : text[j + 1] === "{" ? braced(j) : j + 2) - 1;
        else if (family.includes(text[j]) && (at === i || (/[\r\n]/.test(text[j - 1]) && text[j + 1] === "@"))) end = at === i ? j + 1 : j + 2;
      }
      // Typographic quotes in the text leave a doubt about what somebody meant to run.
      if (end < 0 && !/[“”„‘’‚‛]/.test(text)) invalid = true;
      note(family === PS_DQ ? '"' : "'", start, at + 1, end < 0 ? n : end - (at === i ? 1 : 2), end < 0 ? n : end); i = after = end < 0 ? n : end;
      if (shape !== "member") shape = "";
      continue;
    }
    // `$( … )` in a word; the name of a parameter ends at the parenthesis.
    if (c === "$" && d === "(" && !starts && shape !== "parameter") { i = subexpression(i); if (shape !== "member") shape = ""; continue; }
    if (c === "(" || ((c === "$" || c === "@") && d === "(")) {
      stack.push({ kind: c === "(" ? "(" : `${c}(`, start, from: c === "(" ? i + 1 : i + 2, args }); if (c === "$") sub++;
      args = false; begin = c === "(" ? "pipeline" : "statement"; word = -1; i = stack.length > MAX_FRAMES ? n : stack[stack.length - 1].from; continue;
    }
    if (c === ")") {
      while (stack[stack.length - 1]?.kind === "{") stack.pop();
      const g = stack.pop(); if (g?.kind === "$(") sub--;
      after = ++i; if (g) note(g.kind, g.start, g.from, i - 1, i); args = Boolean(g?.args); begin = ""; word = -1; continue;
    }
    if (word < 0) {
      word = i;
      shape = after === i && execAt(PS_MEMBER_RE, text, i) ? "member" : args && execAt(PS_PARAMETER_RE(), text, i) ? "parameter" : c === "$" || c === "@" ? "variable" : "";
    } else if (shape === "parameter") {
      // The value of `-name:value` is a word of its own; `-name.x` and `-name[x` are two words.
      if (/[:.[]/.test(c)) { word = -1; if (c === ":") i++; continue; }
    } else if (shape === "variable") shape = execAt(PS_MEMBER_RE, text, i) ? "member" : PS_NAME_RE().test(c) ? shape : "";
    // In the name of a parameter a backtick and `$` are characters like any other; `$$`, `$^` and `$?` are variables.
    if (shape === "parameter") i++;
    else if (c === "$" && d === "{") i = braced(i);
    else i += c === "`" || (c === "$" && /[$^?]/.test(d ?? "")) ? 2 : 1;
  }
  const deep = stack.length > MAX_FRAMES;
  while (stack.length > 0) { const g = stack.pop(); if (g.kind === "$(") sub--; if (g.kind !== "{") note(g.kind, g.start, g.from, n, n); }
  return { nodes, conds: new Map(), cuts, comments: [], heredocs: [], open: -1, unsure, glob: false, deep, invalid: invalid && !unsure };
}

const TEXTS_KEPT = 200, readings = new Map();
/** The reading of `text` as `mode`: "sh", "dash", "old" (bash 3.2), "body" (an unquoted heredoc body) or "ps" (PowerShell). */
export function read(text, mode = "sh") {
  let kept = readings.get(text);
  if (!kept) { if (readings.size >= TEXTS_KEPT) readings.clear(); readings.set(text, (kept = {})); }
  return (kept[mode] ??= mode === "ps" ? readPowerShell(text) : readShell(text, mode));
}

/** Whether `&&` is the only operator of the `[[ … ]]` that starts at `at` for bash: dash has no `[[`, so it runs nothing behind that. */
function onlyAnds(text, at) {
  const { nodes, conds } = read(text), end = conds.get(at) ?? 0; let plain = "";
  for (let i = at; i < end; i = nodes.get(i)?.end ?? i + 1) if (!nodes.has(i)) plain += text[i];
  return end > at && !/[|;&\n<>\\]/.test(plain.replaceAll("&&", ""));
}

/** `text` without `cuts`; each heredoc learns where it stood in the result. */
export function cutText(text, cuts) {
  let out = "", pos = 0;
  for (const [from, to, put, hd] of cuts.sort((a, b) => a[0] - b[0])) { if (from < pos) continue; out += text.slice(pos, from) + put; pos = to; if (hd) hd.cut = out.length; }
  return out + text.slice(pos);
}

// The walk reads no loops, conditions, functions, blocks or brace lists (DECISIONS 2026-12-14): `onConstruct` writes them otherwise, or they are refused.
const CONTROL_WORDS = setOf("if then else elif fi for while until do done case esac select function coproc ! { }"), ZSH_CONTROL_WORDS = setOf("foreach repeat");
const PS_WORD_BRACE_RE = /^\{[\w.+-]*\}/, WORD_BRACE_RE = /^\{[^\s,}]{0,200}[\s}]/;

/** The match of the sticky `re` at `i` of `text`, or null. */
const execAt = (re, text, i) => { re.lastIndex = i; return re.exec(text); };
const REDIRECTION_RE = /(?:&>>?|>>?&?|<>)[|!]?|<<<|<<-?|<&?/y;
/** The redirection operator at `i` of `text`, or "". dash has no `&>`; zsh adds `!` and `|` for "overwrite"; those of PowerShell are nodes. */
export function redirectionAt(text, i, mode) {
  const c = text[i];
  return mode !== "ps" && (c === "<" || c === ">" || (c === "&" && text[i + 1] === ">" && mode !== "dash")) ? execAt(REDIRECTION_RE, text, i)[0] : "";
}

/** bash 5.3 `${ cmd; }` and `${| cmd; }` run commands, even inside double quotes; a parameter name never starts so. */
const hasBraceCommand = (text, mode) => [...read(text, mode).nodes.values()].some((g) => g.kind === "${" && !g.sub && /[\s|]/.test(text[g.from] ?? ""));

// A control construct in `text` (without its comments and heredocs), or null: a reserved word in command position, a function, `time (`, or an
// unquoted `{` other than `${`, `{}` and `@{…}`. `posix`: surely no PowerShell, where `$x.Name()` and `(…).Name()` call a method.
function controlConstruct(text, mode, posix) {
  const { nodes, conds, lists } = read(text, mode), ps = mode === "ps", escape = ps ? "`" : "\\", stop = ps ? /[\s;&|]/ : /[\s;&|<>]/;
  if (lists || (!ps && hasBraceCommand(text, mode))) return "{";
  let first = true, timed = false, target = false, last = null, named = false;
  for (let i = 0; i < text.length;) {
    const c = text[i], g = nodes.get(i);
    if (g?.kind === "(" || g?.kind === "((") {
      if (first && timed) return "time (";
      // An empty group makes the words before it functions; zsh runs one without a name at once.
      if (!ps && !text.slice(g.from, g.to).trim() && (posix || (last ? named : first))) return `${last ?? ""}()`;
      first = timed = false; i = g.end; continue;
    }
    const operator = g ? (g.kind === ">" ? text.slice(i, g.end) : "") : redirectionAt(text, i, mode);
    if (operator) { target = !/&\d/.test(operator); i += operator.length; continue; }
    if (!g && /[\n\r;&|]/.test(c)) { first = true; timed = target = false; last = null; i++; continue; }
    if (!g && /\s/.test(c)) { i++; continue; }
    const start = i;
    let plain = true, level = -1, split = false;
    while (i < text.length && (nodes.has(i) || !stop.test(text[i]))) {
      const d = text[i], inner = nodes.get(i), end = inner?.end ?? conds.get(i) ?? 0;
      if (inner && ["(", "((", ">"].includes(inner.kind)) break;
      if (end > i || d === escape) { plain = false; i = end > i ? end : i + 2; continue; }
      // `${…}`, `\${x:-1}`, `{}` (find -exec) and git's `@{u}` / `stash@{0}` are words; any other `{` opens a block or a list of words.
      if (d === "{" && text[i + 1] !== "}" && !((ps ? /@/ : /[@$]/).test(text[i - 1] ?? "") && (ps ? PS_WORD_BRACE_RE : WORD_BRACE_RE).test(text.slice(i, i + 256)))) return "{";
      // But `x{},y}` and `@{u},y}` are lists too: behind a comma or `..` the next `}` ends them.
      if (!ps && d === "{" && i > start) level++;
      else if (d === "}" && (level > 0 || split)) { if (level === 0) return "{"; level--; }
      else if (level === 0) split ||= d === "," || (text.startsWith("..", i) && text[i + 2] !== "}");
      if (d === "$") plain = false;
      i++;
    }
    if (target) { target = false; continue; }
    last = text.slice(start, i); named = first && !/[$(]/.test(last);
    // dash reads `[[ a && ! -f b ]]` as two commands.
    if (first && plain && (CONTROL_WORDS.has(last) || (!ps && ZSH_CONTROL_WORDS.has(last))) && !(mode === "dash" && last === "!")) return last;
    // `time` and `time -p` prefix a pipeline: the word after them is still in command position.
    timed = first && plain && (last === "time" || (timed && (last === "-p" || last === "--"))); first = first && (timed || ASSIGNMENT_RE.test(last));
  }
  return null;
}

/** The texts of the constructs of `kinds` in `text` that are not inside another one (`within`). In a heredoc body bash 5.1 runs one that never closes. */
const textsOf = (text, kinds, within, mode) => [...read(text, mode).nodes]
  .filter(([, g]) => kinds.has(g.kind) && !g[within] && (!g.open || mode === "ps" || mode === "body"))
  .sort(([a], [b]) => a - b).map(([, g]) => (g.text ?? text.slice(g.from, g.to)).trim()).filter(Boolean);

/** The commands of every `$( … )`, `<( … )` and `>( … )` the shell runs; one inside another is found when that one is walked. */
export const extractBalancedSubshells = (text, mode = "sh") => textsOf(String(text ?? ""), SUBSTITUTIONS, "sub", mode);

/** Whether `text` has a process substitution: `<( … )`, `>( … )` or `=( … )` of zsh. */
export const hasProcessSubstitution = (text) => [...read(String(text ?? "")).nodes.values()].some((g) => g.kind !== "$(" && SUBSTITUTIONS.has(g.kind));

/** `text` as it is and without its joined lines: some shells join them first, even in a comment, where they have no meaning later. */
const joinedOrNot = (text) => [...new Set([text, text.replace(/\\([\\\n])/g, (pair) => (pair === "\\\n" ? "" : pair))])];

/** The commands between backticks. */
export function extractBackticks(text, mode = "sh") {
  const str = String(text ?? ""), out = new Set();
  for (const [, g] of read(str, mode).nodes) {
    if (g.kind !== "`" || g.sub || g.open) continue;
    for (const raw of joinedOrNot(str.slice(g.from, g.to))) {
      // In double quotes `\"` is a quote; in a heredoc body only dash reads it so.
      if (!g.dq || mode === "body") out.add(raw.replace(/\\([`\\$])/g, "$1").trim());
      if (g.dq) out.add(raw.replace(/\\([`\\$"])/g, "$1").trim());
    }
  }
  return [...out].filter(Boolean);
}

const PS_INNER = new Set(["$(", "(", "@("]), SH_GROUPS = new Set(["("]);
/** The texts in a command that run as commands of their own. PowerShell runs a group wherever it stands (DECISIONS 2026-12-14). */
const innerTexts = (part, mode) => (mode === "ps" ? textsOf(part, PS_INNER, "inner", mode)
  : [...extractBalancedSubshells(part, mode), ...extractBackticks(part, mode), ...textsOf(part, SH_GROUPS, "inner", mode)]);

/** `text` with every single-quoted string emptied. */
export const withoutSingleQuoted = (text, mode = "sh") =>
  cutText(text, [...read(text, mode).nodes.values()].filter((g) => g.kind === "'" && !g.open).map((g) => [g.from, g.to, ""]));

const HEX_LITERAL_RE = /\b0[xX][0-9a-fA-F]+\b/g, PURE_ARITH_RE = /^[\d\s+\-*/%()<>!=&|^~?:,]*$/, PURE_INT_RE = /^\s*[+-]?\d+\s*$/;
const ARITH_TEST_OPS = setOf("-eq -ne -lt -le -gt -ge");

/** Whether an arithmetic expression holds only numbers and operators. */
export const isPureNumericArith = (expr) => PURE_ARITH_RE.test(String(expr ?? "").replace(HEX_LITERAL_RE, "0"));
const isSafeSubscript = (sub, allowWildcard) => PURE_INT_RE.test(sub ?? "") || (allowWildcard && /^\s*[@*]\s*$/.test(sub ?? ""));
/** Whether `word` names an array element whose subscript bash evaluates. */
const evaluatesSubscript = (word, allowWildcard = false) => { const m = /^[A-Za-z_]\w*\[([\s\S]+)\]$/.exec(word); return m !== null && !isSafeSubscript(m[1], allowWildcard); };

const CODE_VARS_RE = /^(?:PS[0-4]|PROMPT_COMMAND|IFS)$/, RUN_VALUE_RE = /`|\$[([]|[<>=]\(/;
// A PowerShell statement that begins with a variable, and neither sets it nor calls a method, prints a value or is no command: `$x foo` does not run what `$x` names.
const PS_VALUE_RE = /^\$\w+(?:\.\w+|\[-?\d+\])*(?![\w.:[])[^(){}=]*$/;
/** Whether `part` is what dash makes of the end of `[[ … || … ]]`: surely written for bash, so it is confined, not refused. */
export const endsTest = (part, mode) => mode === "dash" && part.endsWith("]]");

// What makes a shell run a value as code in the words of one command, or null: `let`, `[[ … -eq … ]]`, `declare -i`, computed subscripts,
// prompt strings, a command name in a variable. PowerShell (`mode` "ps") has only the last. Arithmetic in the text: `findDynamicArithmeticInText`.
export function findDynamicArithmetic({ part, tokens, unwrapped, unresolvedList = null, mode = "sh", confined = false }) {
  const { bin, args, argOffset } = unwrapped, rawBin = String(unwrapped.rawBin ?? ""), ps = mode === "ps";
  // A command name still in a variable the command did not set runs whatever the value is; `$env:PATH` alone only prints it in PowerShell.
  const unknown = rawBin && [...(unresolvedList?.[argOffset - 1] ?? [])].some((name) => !SAFE_RUNTIME_VARS.has(name));
  if ((unknown || /\$\{\w*[^\w}]|\$[0-9@*#?!$-]/.test(rawBin)) && !/^\$\{?[A-Za-z_]\w*::?[A-Za-z_]/.test(rawBin) && !(ps && PS_VALUE_RE.test(part)) && !endsTest(part, mode)) return "$variable as the command";
  // A git command that is computed, or in PowerShell taken from a group, may be any of them.
  if (bin === "git" && (/^\S*[$`]/.test(gitCommandOf(args) ?? "") || (ps && /\bgit(?:\.exe)?['"]?\s+(?:-\S+\s+)*[$@]?\(/i.test(part)))) return "git $…";
  if (ps) return null;
  // The shell replaces a pattern in the command name with a file it finds; `[int]::…` and `(…)[0]` are PowerShell.
  const name = rawBin.replace(/^\[[\w.]+\]::|^\(.*|^\?$/s, ""), at = name.indexOf("[");
  if (/[*?]/.test(name) || (at >= 0 && name.indexOf("]", at + 2) > 0)) return "a file pattern as the command";
  if (!confined && bin === "let" && args.some((a) => a !== "--" && !isPureNumericArith(a))) return "let";
  if (bin === "enable" && args.some((a) => /^-[a-zA-Z]*f/.test(a))) return "enable -f";
  // With these options bash takes words such as `x=1` out of later commands, or puts words of earlier commands into them.
  const options = SHELL_BINS.has(bin) ? args.slice(0, operandAt(args)) : bin === "set" ? args : [];
  if (options.some((a, i) => /^-[a-zA-Z]*[kH]/.test(a) || (/^(?:keyword|history|histexpand)$/.test(a) && !/^\+\w*o$/.test(options[i - 1])))) return "set -k or -H";
  // With this option zsh runs the `$( )` in a text that is printed as a prompt; the names of options ignore `_` and case.
  if (args.some((a) => /^promptsubst$/i.test(a.replaceAll("_", ""))) && /^(?:setopt|set|emulate|zsh)$/.test(bin)) return "setopt promptsubst";
  if (!confined && ENV_DECL_BINS.has(bin) && args.some((a) => /^-[a-zA-Z]*i/.test(a))) return `${bin} -i`;
  if (ENV_DECL_BINS.has(bin) && bin !== "export" && args.some((a) => /^-[a-zA-Z]*n/.test(a))
    && args.some((a) => /^[A-Za-z_]\w*=(?![A-Za-z_]\w*(?:\[(?:[0-9]+|[@*])\])?$)/.test(a))) return `${bin} -n`;
  for (const g of confined ? [] : read(part).nodes.values()) if (g.kind === "[" && !g.sub && g.inner
    && /^\+?=/.test(part.slice(g.end, g.end + 2)) && !isSafeSubscript(part.slice(g.from, g.to), false)) return "array=([…]=…)";
  for (const [i, tok] of [...tokens.slice(0, argOffset), ...(ENV_DECL_BINS.has(bin) ? args : [])].entries()) {
    const am = /^[A-Za-z_][A-Za-z0-9_]*\[([\s\S]+)\]\+?=/.exec(tok), pm = /^(PS[0-4]|PROMPT_COMMAND|IFS)\+?=([\s\S]*)$/.exec(tok);
    if (am && ((!confined && !isSafeSubscript(am[1], false)) || /^(?:BASH_(?:ALIASES|CMDS)|[gs]?aliases)\[/.test(tok))) return "array[…]=";
    // Prompt strings run `$( )` when expanded (`set -x` expands PS4), in bash after it has read codes such as `\044`; IFS decides how values split.
    if (pm && (pm[1] === "PROMPT_COMMAND" ? pm[2] !== "" : pm[1] === "IFS" ? (unresolvedList?.[i]?.size ?? pm[2].includes("$")) || RUN_VALUE_RE.test(pm[2])
      : (mode === "dash" ? /`|\$[\w({@*#?!$-]/ : /[$`]|\\(?:[04]?44|[15]40)/).test(pm[2]))) return `${pm[1]}=…`;
  }
  if (!confined && /^(?:\[\[?|test)$/.test(bin)) for (const [i, a] of args.entries()) {
    if (bin === "[[" && ARITH_TEST_OPS.has(a) && !(PURE_INT_RE.test(args[i - 1] ?? "") && PURE_INT_RE.test(args[i + 1] ?? ""))) return `[[ … ${a} … ]]`;
    if (a === "-v" && evaluatesSubscript(args[i + 1], true)) return `${bin} -v array[…]`;
  }
  if (!confined && bin === "unset" && args.some((a) => evaluatesSubscript(a, true))) return "unset array[…]";
  // `printf -v name` and `read name` may set a variable whose value is code, and evaluate the subscript of an element.
  const ends = args.includes("--") ? args.indexOf("--") : args.length, targets = bin === "read" ? args.filter((a, i) => i > ends || !a.startsWith("-"))
    : bin === "printf" ? args.slice(0, ends).map((a, i) => (args[i - 1] === "-v" ? a : /^-v(.+)$/s.exec(a)?.[1] ?? "")) : [];
  const target = targets.find((t) => CODE_VARS_RE.test(t) || (!confined && evaluatesSubscript(t)));
  return target ? `${bin === "read" ? bin : "printf -v"} ${CODE_VARS_RE.test(target) ? target : "array[…]"}` : null;
}

export const SAFE_RUNTIME_VARS = setOf("HOME PWD TMPDIR");
/** The options of git itself that take the next word. */
export const GIT_VALUE_FLAGS = setOf("-c -C --git-dir --work-tree --namespace --config-env --attr-source");
const gitCommandAt = (args) => { let i = 0; while (args[i]?.startsWith("-")) i += GIT_VALUE_FLAGS.has(args[i]) ? 2 : 1; return i; };
/** The subcommand in the arguments of git, or undefined. */
export const gitCommandOf = (args) => args[gitCommandAt(args)];
// The options of git that take a command: these by any beginning of their name, some by a letter behind switches.
const GIT_RUN_OPTIONS = ["exec", "extcmd", "upload-pack", "receive-pack", "open-files-in-pager"];
const GIT_RUN_LETTERS = { __proto__: null, rebase: /^-[ivqnfkmpr]*x([\s\S]*)$/, difftool: /^-[ydg]*x([\s\S]*)$/, clone: /^-[lnqsv]*u([\s\S]*)$/, grep: /^-[^-ABCefm]*?O([\s\S]+)$/ };
/** The command lines git starts on its own; `quoted(words, from)` writes words of `args` as one. */
function gitRuns(args, quoted) {
  const at = gitCommandAt(args), sub = args[at], runs = sub === "bisect" ? "run" : /^submodule(?:--helper)?$/.test(sub) ? "foreach" : null, from = runs ? args.indexOf(runs, at) + 1 : 0, out = [];
  // Both take words; `foreach` reads the first of them as shell text, as git does with the value of an option.
  const first = from > 0 ? args.findIndex((a, i) => i >= from && !a.startsWith("-")) : -1;
  if (first > 0) return [sub === "bisect" ? quoted(args.slice(first), first) : `${args[first]} ${quoted(args.slice(first + 1), first + 1)}`];
  for (let i = at + 1; i < args.length && args[i] !== "--"; i++) {
    const letter = GIT_RUN_LETTERS[sub]?.exec(args[i]), [, name, value] = /^--([a-z][a-z-]+)(?:=([\s\S]*))?$/.exec(args[i]) ?? [];
    if (letter) out.push(letter[1] || args[i + 1]);
    else if (name && (GIT_RUN_OPTIONS.some((option) => option.startsWith(name)) || /^(?:setup|(?!subdirectory)[a-z-]+-(?:filter|cmd))$/.test(name))) out.push(value ?? (name[0] === "o" ? "" : args[i + 1]));
  }
  return out;
}

/** `text` without the blanks around it. Other white space, such as a carriage return, is a character like any other for a POSIX shell. */
const trimBlanks = (text) => /^[ \t\n]*((?:[\s\S]*[^ \t\n])?)/.exec(text)[1];
const SEPARATOR_RE = /&&|\|\||\|&|[;&|\n]/y;
// Splits `text` outside quotes, substitutions, groups and `[[ … ]]`: "list" at `;`, line ends, `&`, `&&` and `||`,
// "pipe" at `|` and `|&`, "all" at both. `rangesOut` receives `[start, end, separator]` of each part.
export function splitTopLevel(text, what = "all", rangesOut = null, mode = "sh") {
  const str = String(text ?? ""), { nodes, conds } = read(str, mode), ps = mode === "ps", parts = [];
  let start = 0, blank = true;
  const take = (end, separator) => {
    const part = ps ? str.slice(start, end).trim() : trimBlanks(str.slice(start, end));
    if (/[^\r]/.test(part)) { parts.push(part); rangesOut?.push([start, end, separator]); }
  };
  for (let i = 0; i < str.length;) {
    const c = str[i], past = nodes.get(i)?.end ?? conds.get(i) ?? 0;
    if (past > i || c === (ps ? "`" : "\\")) { i = past > i ? past : i + 2; blank = false; continue; }
    const operator = redirectionAt(str, i, mode);
    if (operator) { i += operator.length; continue; }
    const separator = ps && c === "\r" ? c : execAt(SEPARATOR_RE, str, i)?.[0];
    // `&` in front of a PowerShell command is the call operator, and a line that starts with `|` goes on with the pipeline.
    if (!separator || (ps && ((separator === "&" && blank) || (/\s/.test(c) && /^\s*\|/.test(str.slice(i, i + 200)))))) { blank &&= /\s/.test(c); i++; continue; }
    const pipe = separator === "|" || separator === "|&";
    let next = i + separator.length;
    // The command after `|`, `&&` or `||` may stand on a later line.
    if (pipe || separator.length === 2) while (/\s/.test(str[next] ?? "")) next++;
    if (what === "all" || (what === "pipe") === pipe) { take(i, separator); start = next; }
    blank = true; i = next;
  }
  take(str.length, ""); return parts;
}

/** The group `( … )` a command consists of, with the redirections after it, or null. */
function groupOf(part, mode) {
  const { nodes } = read(part, mode), g = nodes.get(0);
  if (g?.kind !== "(" || g.open) return null;
  const rest = part.slice(g.end).trimStart(), redirected = nodes.get(part.length - rest.length)?.kind === ">" || redirectionAt(rest, /^\d*/.exec(rest)[0].length, mode);
  return !rest || redirected ? { inner: part.slice(g.from, g.to).trim(), rest } : null;
}

const ANSI_ESCAPES = { a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v" };
const ANSI_ESCAPE_RE = /\\(?:x\{([\da-fA-F]*)\}?|x([\da-fA-F]{1,2})|u([\da-fA-F]{1,4})|U([\da-fA-F]{1,8})|([0-7]{1,3})|c([\s\S])|([\s\S]))/g;
/** The text of a `$'…'` string. A zero byte in it ends the string in bash and the whole word in zsh. */
const ansiC = (raw) => raw.replace(ANSI_ESCAPE_RE, (_, braced, hex, short, long, octal, control, other) => {
  if (other !== undefined) return ANSI_ESCAPES[other] ?? other;
  const wide = short ?? long, byte = octal === undefined ? parseInt((braced ?? hex) || "0", 16) : parseInt(octal, 8);
  return String.fromCodePoint(wide !== undefined ? Math.min(parseInt(wide, 16), 0x10ffff) : control !== undefined ? control.charCodeAt(0) & 31 : byte & 255);
});

// Collects the words of a command and, apart from them, its redirections; `names`: the variables in a word nobody can tell; `prefix`: only assignments so far;
// `assigns`: the word at hand is one of them, `assigned` their number, `own` what they give; `split`: zsh reads other words; `bare`: what may form a file pattern,
// which goes where no file fits. `~+` is `$PWD`.
class WordList {
  words = []; redirections = []; text = ""; bare = ""; names = new Set(); open = false; operator = ""; both = false; prefix = true; assigns = false; assigned = 0; own = new Map(); split = false;
  /** What an assignment sees: what those in front of it set, then `known`. The words behind them do not see that. */
  lookup = (name) => { const key = name === "*" ? "@" : name; return (this.assigns && this.own.get(key)) || this.known?.(key); };
  constructor(known = null) { this.known = known; }
  add(text, plain = false) { this.bare += plain ? text : "\0"; this.text += text; this.open = true; }
  drop() { this.text = this.bare = ""; this.names = new Set(); this.open = false; }
  flush() {
    if (this.open && (!GLOB_RE.test(this.bare) || this.operator)) {
      const word = [this.text.replace(/^~\+(?=\/|$)/, (text) => this.known?.("PWD")?.value ?? text), this.names], set = this.assigns && !this.operator && assignmentOf(...word, this.lookup);
      if (!this.operator || this.both) this.words.push(word);
      if (this.operator) this.redirections.push([this.operator, new Set()], word); else if (this.assigns) this.assigned++;
      if (set) this.own.set(...set);
      Object.assign(this, { operator: "", both: false });
    }
    this.drop();
  }
  /** The words, then the operator and the target of each redirection; `words` on the result counts the words. */
  result(namesOut) {
    this.flush();
    if (this.operator) this.redirections.push([this.operator, new Set()], ["", new Set()]);
    const all = [...this.words, ...this.redirections], { words, assigned, own, split } = this;
    if (namesOut) for (const [, names] of all) namesOut.push(names);
    return Object.defineProperties(all.map(([text]) => text), { words: { value: words.length }, assigned: { value: assigned }, own: { value: own }, split: { value: split } });
  }
}

/** Notes in `list` the redirection `operator` of a POSIX shell found at `i` of `str`; returns where its target begins. */
function redirect(list, str, i, operator) {
  const fd = /(?:^|[\s;&|<>()])(\d+)$/.exec(str.slice(Math.max(0, i - 12), i))?.[1] ?? "", kind = operator.replace(/[!|]$/, "");
  const numbered = fd !== "" && list.open && list.text === fd && !kind.startsWith("&");
  if (numbered) list.drop(); else list.flush();
  let j = i + operator.length; while (str[j] === " " || str[j] === "\t") j++;
  // `2>&1` points at another descriptor; `>&word` writes both streams to a file.
  const copies = kind.endsWith("&") && (kind[0] === "<" || /^(?:\d+-?|-)(?![^\s;&|<>()])/.test(str.slice(j, j + 24)));
  list.operator = kind.endsWith("&") && !copies ? "&>" : (numbered ? fd : "") + (copies ? kind.slice(0, -1) : kind);
  // `>! word` writes to `word` in zsh; for bash `!` is the file and `word` an argument.
  Object.assign(list, { both: operator.endsWith("!") && j > i + operator.length, assigns: false });
  if (copies) list.add("&");
  return j;
}

/** The redirections in the words of a command: `{ op, target, at }`, `at` being the index of the target. */
export const redirectionsOf = (tokens) => tokens.flatMap((op, i) => (i >= (tokens.words ?? tokens.length) && (i - tokens.words) % 2 === 0 ? [{ op, target: tokens[i + 1], at: i + 1 }] : []));
/** The texts a command gets from here-strings. */
export const hereStringsOf = (tokens) => redirectionsOf(tokens).filter(({ op }) => op.endsWith("<<<")).map(({ target }) => target);

// In zsh `=`, `~` and `^` in front of a name are options (`$=x` splits the value) and give nothing without one; `${:-word}` is the word.
const PLAIN_RE = /[^\s\\$'"`<>&|;([]+/y, VARIABLE_RE = /\$(?:[=~^]{0,2}([A-Za-z_]\w*)|[0-9@*#?!$-]|[=~^]{1,2})/y, NAME_RE = /\$\{?[#!=~^]*([A-Za-z_]\w*)/y;
const PARAMETER_RE = /^[=~^]{0,2}([A-Za-z_]\w*|\d+|[@*#?!$-]|(?=:-))(?:\[([@*]|-?\d+)\])?(?:(?<=[@*]\]?):(\d+|\s+-\d+)(?::(\d+))?)?(?:(:?)([-=+?])([\s\S]*))?$/;
const NAME_HEAD_RE = /\w+/y, ASSIGN_RE = /\+?=/y, NO_WORD_RE = /[\s<>&|;]|\d+[<>]/y, GLOB_RE = /[*?(#^]|\[.*\]|.~/s;
// In a value: a blank in the text of a substitution, where nothing is split, and the start of each element of an array.
const SOLID = "\ufdd0", ELEMENT = "\ufdd1";
/** Stands for one word that `xargs` or `find` puts into the command it starts. No typed command holds these characters (`classifyCommandRefusal`). */
export const INPUT = "$(input\ufdd2)";
/** The command that gives its first word, the variable of a `for` loop, each of the others as a value (`flattenControl` of guard-bash writes it). */
export const EACH = "each\ufdd2";
// What these give is known only when the command runs.
const RUNTIME_VALUES = new Set(["`", "$(", "<(", ">(", "=(", "${", "$((", "$["]);
// Among the unknown names of a value: its text does not show the unknown part, as in `x=${y:-a}`. A plain word is one word in every shell.
const HIDDEN = "…", isPlainWord = (word) => /^[\w\s./:=@%+,-]*$/.test(word.replaceAll(INPUT, ""));

// The words of a command, without quotes and with the values of variables, then its redirections (`redirectionsOf`). A substitution stays in its
// word as written. `known(name)` gives `{ value, unknown }` of a variable or nothing; `names` receives for each word the variables whose value nobody
// can tell. `empty`: read those and substitutions as empty, which they often are. `whole`: as zsh does, which splits no value and counts the elements
// of an array from 1. `elements`: the text of an array, where nothing is an assignment. No shell splits the value of an assignment.
export function tokenizeShellArgs(segment, { known = null, names = null, mode = "sh", empty = false, whole = false, elements = false } = {}) {
  const str = String(segment ?? ""), { nodes, conds } = read(str, mode), list = Object.assign(new WordList(known), { prefix: !elements }), { lookup } = list;
  let condEnd = 0;
  const assignsAt = (i) => {
    const end = i + (execAt(NAME_HEAD_RE, str, i)?.[0].length ?? 0);
    return end > i && execAt(ASSIGN_RE, str, str[end] === "[" ? nodes.get(end)?.end ?? end : end) !== null;
  };
  /** Adds the value of a variable, as several words where the shell splits it (DECISIONS 2026-12-18), or else its name. */
  const parameter = (name, source, quoted, index = "", from = "", length = "", found = lookup(name)) => {
    const every = /[@*]/.test(name + index);
    // `"$@"` and `"${a[@]}"` without elements are no word, not an empty one.
    const none = () => { if (quoted && !list.text && /@/.test(name + index)) list.open = false; };
    if (!found) {
      if (empty) none(); else list.add(source);
      // `$?`, `$$`, `$#`, `$!` and `$-` never hold text of somebody else.
      if (!empty && !/^[?$#!-]$/.test(name)) list.names.add(name);
      return;
    }
    const { value, unknown } = found, array = value.includes(ELEMENT), ifs = lookup("IFS")?.value ?? " \t\n", place = /\d/.test(index) ? +index : from ? +from : null;
    let items = value.split(ELEMENT), all = found.partial || unknown.has(HIDDEN);
    if (array && !items[0]) items.shift();
    // Behind a word that may be several words or none an element may be any of them.
    const lost = place !== null && (array ? !items.slice(0, place < 0 ? undefined : place + 1).every(isPlainWord) : unknown.size > 0);
    if (empty && unknown.size > 0) items = items.map((item) => (/[$`]/.test(item) ? tokenizeShellArgs(item, { mode, empty }).join(" ") : ""));
    // `$x` is the first element of an array in bash and all of them in zsh; the place of an element may be unknown.
    if (/\d/.test(index) && !found.partial) items = [items[index < 0 ? items.length + +index : index - whole] ?? ""];
    else if (from) items = (index ? items : ["$0", ...items]).slice(from).slice(0, length || undefined);
    else if (array && !every && !whole && !found.partial) items.length = 1;
    if (lost && !empty && !items.some(Boolean)) items = [source];
    if (items.length === 0 || (items[0] === "" && !array)) none();
    if (list.assigns || (quoted && (!every || /\*/.test(name + index)))) items = [items.join(ifs[0] ?? "")];
    else if (!quoted && (!whole || !name) && ifs) items = items.flatMap((item) => item.split(new RegExp(`[${ifs.replace(/[\]\\^-]/g, "\\$&")}]+`)));
    if (array || items.length > 1) list.split = true; else if (empty && !quoted) list.bare += value;
    items.forEach((item, k) => {
      if (k > 0) list.flush(); if (!item) return;
      list.add(item.replaceAll(SOLID, " "), empty && !quoted);
      // Only the last word of `x="a $y"; $x` is unknown, and of an array those from the first on that is not plain.
      all ||= lost || (array && !isPlainWord(item));
      for (const part of lost ? [name, ...unknown] : unknown) if (all || RUN_VALUE_RE.test(item) || (item.includes("$") && item.includes(part))) list.names.add(part);
    });
  };
  /** Keeps a construct as it is written; its variables count as unresolved unless the command set them. */
  const keep = (i, g) => {
    if (empty && RUNTIME_VALUES.has(g.kind)) return;
    list.add(list.assigns || elements || list.words[0]?.[0] === EACH ? str.slice(i, g.end).replace(/\s/g, SOLID) : str.slice(i, g.end));
    for (let j = i; j < g.end; j++) {
      const inner = nodes.get(j), name = str[j] === "$" ? execAt(NAME_RE, str, j)?.[1] : null;
      if (inner?.kind === "'" || inner?.kind === "$'") j = inner.end - 1;
      else if (name) for (const part of lookup(name)?.unknown ?? [name]) list.names.add(part);
    }
  };
  /** What `$(echo …)` gives when its words are known, `.` for `$(pwd)`, or null; a program named this way stays unread, and so refused. */
  const echoed = (g) => {
    const inner = str.slice(g.from, g.to), names = [], named = list.assigns || elements || list.operator || list.words.length > list.assigned;
    if (!named || g.open || !/^(?:\$\(|`)$/.test(g.kind)) return null;
    if (/^\s*pwd(?:\s+-[LP]+)?\s*$/.test(inner)) return ".";
    if (!/^\s*echo\s[^\\#]*$/.test(inner) || splitTopLevel(inner, "all", null, mode).length > 1) return null;
    const all = tokenizeShellArgs(inner, { known: lookup, names, mode, whole }), words = all.slice(1, all.words).join(" ");
    return /[$`]/.test(words) || names.some((set) => set.size > 0) || redirectionsOf(all).some(({ op }) => op[0] !== "2") ? null : words.replace(/^(?:-[neE]+(?: |$))+/, "");
  };
  /** `${name}` and its forms with a default value; what the other forms give is unknown. */
  const expansion = (i, g, quoted) => {
    const m = g.open ? null : PARAMETER_RE.exec(str.slice(g.from, g.to));
    if (!m) { keep(i, g); if (!empty) list.names.add(/\w+|$/.exec(str.slice(g.from, g.from + 200))[0] || "unknown"); return; }
    const [, name, index, from, length, colon, operator, word] = m, found = lookup(name), sure = found?.unknown.size === 0, isSet = sure && (found.value !== "" || !colon);
    if (!operator || operator === "?" || (isSet && operator !== "+")) { parameter(name, str.slice(i, g.end), quoted, index, from, length); return; }
    if (operator === "+" && (sure ? !isSet : empty)) return;
    if (!sure && !empty) list.names.add(name).add(SAFE_RUNTIME_VARS.has(name) ? name : HIDDEN);
    scan(g.to - word.length, g.to, quoted, true);
  };
  const construct = (i, g, quoted) => {
    if (g.kind === "'") list.add(str.slice(g.from, g.to));
    else if (g.kind === "$'") list.add(ansiC(str.slice(g.from, g.to)).replace(/\0[\s\S]*$/, ""));
    else if (g.kind === "${") expansion(i, g, quoted);
    else if (g.kind === "a=(") {
      const inner = [];
      for (const word of tokenizeShellArgs(str.slice(g.from, g.to), { known: lookup, names: inner, mode, empty, elements: true })) list.add(ELEMENT + word);
      for (const name of inner.flatMap((set) => [...set])) list.names.add(name);
    } else if (g.kind === '"') { list.add(""); scan(g.from, g.to, true, false); }
    else if (GROUPS.has(g.kind)) { list.add("(", empty); scan(g.from, g.to, false, false); if (!g.open) list.add(")"); }
    // bash puts nothing in the place of `<()`.
    else if (!/^[<>]\($/.test(g.kind) || g.to > g.from) {
      const value = echoed(g);
      if (value === null) keep(i, g); else parameter("", "", quoted, "", "", "", { value, unknown: new Set() });
    }
  };
  /** Reads `from`–`to`; `plain`: the text of a default value, where operators are characters. */
  const scan = (from, to, quoted, plain) => {
    for (let i = from; i < to;) {
      const run = execAt(PLAIN_RE, str, i)?.[0].length ?? 0, g = nodes.get(i), c = str[i];
      if (!list.open && !quoted && !plain && !list.operator && !execAt(NO_WORD_RE, str, i)) list.prefix = list.assigns = list.prefix && assignsAt(i);
      if (run > 0) { const next = Math.min(i + run, to); list.add(str.slice(i, next), empty && !quoted); i = next; continue; }
      if (g) { construct(i, g, quoted); i = g.end; continue; }
      if (conds.has(i)) condEnd = conds.get(i);
      if (c === "\\") {
        // At the very end of the text zsh and bash 3.2 drop a backslash.
        const d = i + 1 < to ? str[i + 1] : "\n", literal = quoted && !/["\\$`\n]/.test(d);
        if (literal) list.add(c); else if (d !== "\n") list.add(d);
        i += literal ? 1 : 2; continue;
      }
      if (c === "$") {
        const m = execAt(VARIABLE_RE, str, i);
        if (m) parameter(m[1] ?? m[0][1], m[0], quoted);
        // The `$` of `$"…"` asks bash and zsh for a translation.
        else if (quoted || mode === "dash" || nodes.get(i + 1)?.kind !== '"') list.add(c);
        i += m ? m[0].length : 1; continue;
      }
      if (!quoted && (c === " " || c === "\t" || c === "\n")) {
        i++;
        if (plain && (whole || list.assigns)) list.add(c); else { list.split ||= plain; list.flush(); }
        continue;
      }
      if (!quoted && i < condEnd && /[<>&|;]/.test(c)) {
        const operator = /^[<>&|;]+/.exec(str.slice(i, condEnd))[0];
        list.flush(); list.add(operator); list.flush(); i += operator.length; continue;
      }
      const operator = quoted || plain ? "" : redirectionAt(str, i, mode);
      if (operator) { i = redirect(list, str, i, operator); continue; }
      list.add(c, empty && !quoted); i++;
    }
  };
  scan(0, str.length, false, false); return list.result(names);
}

const PS_VARIABLE_RE = /\$(?:(?:\w+:)?(\w+)|[$?^])/y, PS_CODEPOINT_RE = /`u\{([\da-fA-F]{1,6})\}/y, PS_PWD_RE = /^\s*(?:pwd|gl|Get-Location)\s*$/i;
// The folder PowerShell is in: `$PWD.Path`, `(Get-Location).Path`.
const PS_CWD_RE = /(?:\$pwd|\$\{pwd\}|\$?\(\s*(?:pwd|gl|get-location)\s*\))\.(?:provider)?path\b/gi;
// A `$( … )` in a string is read again at each level; the walk refuses such nesting far earlier.
const MAX_WORD_DEPTH = 40;
const PS_LEAD_RE = new RegExp(String.raw`^\s*(?:(?:&|\.(?=${PS_CALLED_RE.source})|${PS_KEYWORD_RE.source})\s*)*`, "i");
// The words of a PowerShell command, listed as `tokenizeShellArgs` does. Call operators and `return` are left out, commas
// separate words, and `( … )`, `@( … )` and `$( … )` are read in place: `git ('reset', '--hard')` runs `git reset --hard`.
function powerShellWords(part, unresolvedOut = null, empty = false, level = 0) {
  // What a word such as `x=1` sets for a POSIX shell is decided in the reading for that shell.
  const list = Object.assign(new WordList(), { assigned: Infinity }), text = String(part ?? "").replace(PS_CWD_RE, "$$PWD");
  const variable = (source, name) => {
    if (/^\$null$/i.test(source)) { if (list.operator) list.add(""); return; }
    if (/^pwd$/i.test(name)) { list.add("."); return; }
    if (empty) return;
    list.add(source); if (!/^\$(?:true|false|[$?^])$/i.test(source)) list.names.add(name);
  };
  const construct = (str, nodes, i, quoted, depth) => {
    const g = nodes.get(i), starts = !list.open && !quoted;
    if (depth > MAX_WORD_DEPTH) list.add(str.slice(i, g.end));
    else if (g.kind === "${") variable(str.slice(i, g.end), str.slice(g.from, g.to).replace(/^\w+:/, ""));
    else if (g.kind === "--%") {
      for (const word of str.slice(g.from, g.to).match(/(?:"[^"]*"?|[^\s"])+/g) ?? []) { list.flush(); list.add(word.replace(empty ? /"|%\w+%/g : /"/g, "")); }
    } else if (g.kind === ">") {
      const [, operator, stream] = /^(.*?)(&\d)?$/.exec(str.slice(i, g.end));
      list.flush(); list.operator = operator;
      if (stream) { list.add(stream); list.flush(); }
    } else if (GROUPS.has(g.kind)) { list.flush(); scan(str, nodes, g.from, g.to, false, depth + 1); list.flush(); }
    else if (g.text !== undefined) {
      const names = [];
      list.add(PS_PWD_RE.test(g.text) ? "." : powerShellWords(g.text.trim(), names, empty, depth + 1).join(" "));
      for (const name of names.flatMap((set) => [...set])) list.names.add(name);
    } else if (g.kind === "$(") {
      const inner = str.slice(g.from, g.to).trim(), from = str.indexOf(inner, g.from);
      if (PS_PWD_RE.test(inner)) list.add("."); else scan(str, nodes, from, from + inner.length, false, depth + 1);
      if (starts) list.flush();
    } else {
      // Two strings side by side are one string with a quote in it; a word that starts with a string ends with it.
      for (let s = g; s;) {
        list.add("");
        if (s.kind === "'") list.add(str.slice(s.from, s.to)); else scan(str, nodes, s.from, s.to, true, depth + 1);
        i = s.end; const next = str[i] === "@" ? null : nodes.get(i); s = next?.kind === s.kind ? next : null;
        if (s) list.add(str[i]);
      }
      if (starts) list.flush();
      return i;
    }
    return g.end;
  };
  const scan = (str, nodes, from, to, quoted, depth) => {
    for (let i = from; i < to;) {
      const c = str[i];
      if (nodes.has(i)) { i = construct(str, nodes, i, quoted, depth); continue; }
      if (c === "`" && i + 1 < to) {
        const m = execAt(PS_CODEPOINT_RE, str, i);
        list.add(m ? String.fromCodePoint(Math.min(parseInt(m[1], 16), 0x10ffff)) : str[i + 1]); i += m ? m[0].length : 2; continue;
      }
      const m = c === "$" ? execAt(PS_VARIABLE_RE, str, i) : null;
      if (m) { variable(m[0], m[1] ?? ""); i += m[0].length; continue; }
      if (!quoted && (PS_BLANK_RE.test(c) || ",;|&{}".includes(c))) { list.flush(); i++; continue; }
      // `a>b` is one word; it counts as a write to `b` as well.
      const target = c === ">" && !quoted ? /^>+([^\s;|&(){},'"]+)/.exec(str.slice(i, i + 300))?.[1] : null;
      if (target) list.redirections.push([c, new Set()], [target, new Set()]);
      list.add(!quoted && !list.open && /[\u2013-\u2015]/.test(c) ? "-" : c); i++;
    }
  };
  scan(text, read(text, "ps").nodes, level > 0 ? 0 : PS_LEAD_RE.exec(text)[0].length, text.length, false, level); return list.result(unresolvedOut);
}

/** The program a word names; zsh replaces `=git` with the path of `git`, and on macOS the names of the GNU tools begin with `g`. */
export const baseBin = (tok) => path.posix.basename(String(tok ?? "").replace(/^=(?=.)/, "").replace(/\\/g, "/")).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, "")
  .replace(/^g(?=(?:env|time|nice|nohup|stdbuf|timeout|chroot|xargs|find|grep|cat|sed|awk|tar|cp|mv|ln|rm|patch)$)/, "");

// Skips assignments, `!` and wrapper programs (`sudo`, `env`, …) with their flags to find the program that runs. `alt`: the reading where the
// first wrapper flag in neither WRAPPER_VALUE_FLAGS nor WRAPPER_BOOL_FLAGS takes a value (DECISIONS 2026-12-14, fail closed). `dumpsEnv`: `env` with no program.
export function unwrapCommandTokens(tokens, forceValueAt = -1) {
  const end = tokens.words ?? tokens.length;
  let idx = 0, envSplitCmd = null, env = false, shell = false, ambiguousAt = -1, ambiguousCount = 0, assignment = ASSIGNMENT_RE;
  while (idx < end) {
    const tok = tokens[idx];
    if (tok === "!" || assignment.test(tok)) { idx++; continue; }
    const base = baseBin(tok);
    // `command -v` only tells where a program is.
    if (!WRAPPER_BINS.has(base) || (base === "command" && /^(?:-p )*-p*[vV]/.test(tokens.slice(idx + 1, idx + 4).join(" ")))) break;
    // `env` and `sudo` take any word with `=` for a variable, whatever its name.
    if (base === "env" || base === "sudo") assignment = /=/;
    env ||= base === "env"; shell = /^(?:unshare|chroot|nsenter)$/.test(base); idx++;
    while (idx < end && tokens[idx].startsWith("-")) {
      const fl = tokens[idx], key = `${base}:${fl}`, lead = WRAPPER_LEADS[base]?.exec(fl);
      if (fl === "--") { idx++; break; }
      if (lead) {
        const value = quoteWord(lead[1] || (tokens[++idx] ?? "")), rest = [tok, ...tokens.slice(idx + 1, end)].map((word) => quoteWord(word)).join(" ");
        envSplitCmd = base === "time" ? `: >${value}; ${rest}` : `cd ${value} && ${rest}`; idx = end; break;
      }
      shell ||= /^(?:sudo|doas)$/.test(base) && /^(?:-[AbBEeHiKklnPSsVv]*[si]|--(?:she|logi))/.test(fl);
      // `env -S` splits its value into more words for itself; one with other characters than these is not read.
      const split = base === "env" ? /^(?:-[iv0]*S|--s[a-z-]*(?:=|$))([\s\S]*)$/.exec(fl) : null;
      if (split) {
        const value = split[1] || (tokens[++idx] ?? "");
        envSplitCmd = ["env", value, ...tokens.slice(idx + 1, end).map((word) => quoteWord(word))].join(" ");
        if (/[^\w@%+=:,./"' -]/.test(value)) ambiguousCount = 2;
        idx = end; break;
      }
      if (WRAPPER_VALUE_FLAGS.has(key) || idx === forceValueAt) { idx += 2; continue; }
      // getopt: switches may share a token, the last flag with its value attached (`stdbuf -oL`, `sudo -nuroot`); with the value in the next token it is read both ways.
      const at = /^-[^-]/.test(fl) ? fl.split("").findIndex((c, i) => i > 0 && !WRAPPER_BOOL_FLAGS.has(`${base}:-${c}`)) : 0;
      const known = at < 0 || (at > 0 && at < fl.length - 1 && WRAPPER_VALUE_FLAGS.has(`${base}:-${fl[at]}`)) || WRAPPER_BOOL_FLAGS.has(key) || fl.includes("=") || (base === "nice" && /^-\d+$/.test(fl));
      if (!known) { ambiguousCount++; if (ambiguousAt < 0) ambiguousAt = idx; }
      idx++;
    }
    // `timeout [flags] DURATION cmd …` (audit F23) and the like: skip the operand too. `flock [flags] FILE -c TEXT` hands a shell the text.
    if (idx < end && WRAPPER_OPERANDS[base]?.test(tokens[idx])) idx++;
    if (base === "flock" && /^(?:-c|--command)$/.test(tokens[idx] ?? "")) { envSplitCmd = tokens[idx + 1] ?? ""; idx = end; }
  }
  // Some wrappers start a shell when no command follows.
  const all = shell && idx >= end && !envSplitCmd && !/^-(?:h|V|-help|-version)$/.test(tokens[end - 1]) ? ["sh"] : tokens.slice(idx, end), res = { bin: baseBin(all[0]), rawBin: all[0] ?? "", args: all.slice(1), all, argOffset: Math.min(idx + 1, Math.max(end, all.length)), envSplitCmd, dumpsEnv: env && idx >= end && !envSplitCmd };
  if (forceValueAt < 0 && ambiguousAt >= 0) res.alt = unwrapCommandTokens(tokens, ambiguousAt);
  // Two or more unknown flags, in either reading, give 2^n readings; `visitCommand` refuses instead of guessing.
  if (ambiguousCount >= (forceValueAt < 0 ? 2 : 1) || res.alt?.tooAmbiguous) res.tooAmbiguous = true;
  return res;
}

/** The options of PowerShell that take the next word. PowerShell reads the beginning of an option like the whole, and `/c` and `--c` like `-c`. */
const PS_CLI_VALUE_RE = /^-(?:v|ep|ex|w|if|inp|o|config|cus|settings|ea|encodeda)[a-z]*$/;
/** Its other options. A word that looks like one and is none of them is for PowerShell the name of a script: `pwsh -x` runs the file `-x`. */
const PS_CLI_PLAIN = "-login -noexit -nologo -noninteractive -noprofile -noprofileloadtime -interactive -mta -sta -help -? -servermode -socketservermode -sshservermode -namedpipeservermode -removeworkingdirectorytrailingcharacter".split(" ");
const CMD_NO_VAL_FLAGS = setOf("/d /q /v:on /v:off /e:on /e:off /f:on /f:off /s /u /a");
export const CMD_SWITCH_RE = /^\/-?[a-z](?::[^\s/\\]*)?$/i;

/** Parses PowerShell (`powershell`/`pwsh`) CLI flags into `{ kind: 'command'|'encoded'|'file'|'positional'|'none', ... }`; `dir` is the folder of `-WorkingDirectory`. */
export function parsePowerShellCli(args) {
  let dir;
  const operand = (list) => (/\.ps1$/i.test(list[0]) ? { kind: "file", file: list[0], dir } : { kind: "positional", command: list.join(" "), dir });
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i] ?? "").replace(/^(?:\/|[-\u2013-\u2015]{1,2})(?=[a-z]+(?:[:=]|$))/i, "-"), [, name, attached] = /^([^:=]*)(?:[:=]([\s\S]*))?$/.exec(a), flag = name.toLowerCase(), rest = args.slice(i + 1), is = (option) => flag.length > 1 && option.startsWith(flag);
    if (a === "--") return rest[0] ? operand(rest) : { kind: "none", dir };
    if (PS_CLI_VALUE_RE.test(flag)) { const value = attached ?? args[++i]; if (/^-w(?:d$|o)/.test(flag)) dir = value; continue; }
    if (flag === "-ec" || is("-encodedcommand")) return { kind: "encoded", payload: attached ?? rest[0], dir };
    if (is("-command")) return { kind: "command", command: (attached ? [attached, ...rest] : rest).join(" "), dir };
    if (is("-file")) return { kind: "file", file: attached ?? rest[0] ?? "", dir };
    if (!a.startsWith("-")) return operand(args.slice(i));
    if (!PS_CLI_PLAIN.some((option) => option.startsWith(flag))) return { kind: "file", file: args[i], dir };
  }
  return { kind: "none", dir };
}

/** Parses `cmd` CLI switches into `{ kind: 'command'|'file'|'none', ... }`. */
export function parseCmdCli(args) {
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i] ?? ""), low = a.toLowerCase();
    if (CMD_NO_VAL_FLAGS.has(low)) continue;
    const m = /^\/[ck](.*)$/i.exec(a);
    if (m) return { kind: "command", command: [...(m[1] ? [m[1]] : []), ...args.slice(i + 1)].join(" ") };
    if (a === "--") return args[i + 1] && args[i + 1] !== "-" ? { kind: "file", file: args[i + 1] } : { kind: "none" };
    if (!a.startsWith("-") && !CMD_SWITCH_RE.test(a)) return { kind: "file", file: a };
  }
  return { kind: "none" };
}

/** The command in the `payload` of `pwsh -EncodedCommand`, or "". */
const decodePsUtf16Le = (payload) => (/^(?=.{4})[A-Za-z0-9+/]+={0,2}$/.test(payload ?? "") ? Buffer.from(payload, "base64").toString("utf16le").replace(/^\uFEFF|\0/g, "").trim() : "");

// Where the options of a shell end: at the script, or at the code after `-c`. Each `o` takes an option name from the next
// word in bash; in zsh (`attached`) the name may be the rest of the word.
export function operandAt(args, from = 0, attached = false) {
  let i = from;
  for (; /^[-+]/.test(args[i] ?? ""); i++) {
    const a = args[i];
    if (a === "-" || a === "--") return i + 1;
    if (a.startsWith("--")) { if (/^--(?:rcfile|init-file|emulate)$/.test(a)) i++; continue; }
    i += attached ? Number(/o$/.test(a)) : (a.match(/o/gi) ?? []).length;
  }
  return i;
}

/** `word` as one word of a command line. Where it holds something unknown, its variables and substitutions stay what they are, else it is text. */
const quoteWord = (word, unknown = true) => (/^[\w@%+=:,./-]+$/.test(word) ? word
  : unknown || RUN_VALUE_RE.test(word.replaceAll(INPUT, "")) ? `"${word.replace(/["\\]/g, "\\$&")}"` : word.split(INPUT).map((text) => `'${text.replaceAll("'", "'\\''")}'`).join(INPUT));
/** `word` with INPUT in the place of its unknown parts (`names`). */
const told = (word, names) => (names?.size > 0 || RUN_VALUE_RE.test(word)
  ? word.replace(/\$\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)|`(?:[^`\\]|\\[\s\S])*`|\$\{(?!(?:HOME|PWD|TMPDIR)\})[^}]*\}|\$(?!(?:HOME|PWD|TMPDIR)\b)[\w@*#?!$-]+/g, INPUT)
    .replace(/\$\((?!input\ufdd2)[\s\S]*\)|`[\s\S]*`/, INPUT) : word);

const XARGS_LONG = { "arg-file": "a", delimiter: "d", eof: "e", "max-args": "n", "max-chars": "s", "max-lines": "l", "max-procs": "P", null: "0", "process-slot-var": "S", replace: "i" };
/** The options of xargs by their letters, and `at`, where its command begins; `-i`, `-l` and `-e` take only what is attached to them. */
function xargsOptions(args) {
  const set = { at: 0 };
  for (; args[set.at]?.startsWith("-"); set.at++) {
    const [, name, value] = /^--(\w[\w-]*)(?:=([\s\S]*))?$/.exec(args[set.at]) ?? [], long = name && Object.keys(XARGS_LONG).find((option) => option.startsWith(name));
    const [, switches, letter, attached] = name ? ["", "", XARGS_LONG[long] ?? "", value] : /^-([0oprtx]*)([\s\S]?)([\s\S]*)$/.exec(args[set.at]);
    if (switches.includes("0")) set[0] = "";
    if (letter) set[letter] = attached || (/[adEILnPsJRS]/.test(letter) ? args[++set.at] ?? "" : "");
  }
  return set;
}
/** The body of a heredoc with the values of its variables. */
const bodyOf = ({ quoted, body }, known, mode, names = []) => (quoted ? body : told(tokenizeShellArgs(quoteWord(body), { known, names, mode })[0] ?? "", names[0]));
/** What xargs reads in `text`: the parts in front of each `apart` (`-0`, `-d`), or else words, or whole lines (`-I`), without their quotes. */
const xargsItems = (text, apart, lines) => (apart ? text.split(apart).filter(Boolean)
  : (text.match(lines ? /\S[^\n]*/g : /(?:"[^"\n]*"|'[^'\n]*'|\\[\s\S]|[^\s"'\\])+/g) ?? []).map((item) => item.replace(/"([^"\n]*)"|'([^'\n]*)'|\\([\s\S])/g, "$1$2$3")));

/** The text `echo -e`, or the format of `printf`, stands for. */
const escaped = (text) => ansiC(text.replace(/\\0(?=[0-7])/g, "\\"));
/** What `printf` prints: its format as often as it takes to use up `values`, or null where that is too much. */
function printfText([format = "", ...values]) {
  let out = "", at = 0;
  for (let from = -1; from < 0 || (from < at && at < values.length);) {
    from = at;
    out += escaped(format).replace(/%(?:%|[-+ 0#']*\d*(?:\.(\d*))?([\s\S]?))/g, (all, size, kind) => {
      if (!kind) return "%";
      const value = values[at++] ?? "";
      return kind === "c" ? value.slice(0, 1) : !/[bdiqsu]/.test(kind) ? INPUT : (kind === "b" ? escaped(value) : value).slice(0, size === undefined ? undefined : +size);
    });
    if (out.length > PARSE_LIMITS.maxChars) return null;
  }
  return out;
}

/** What `find` finds in each of its folders, which stand in front of its tests: a file of any name and, unless it leaves some out, those it looks for. The option `found` of `visitCommand` tells more. */
function foundBy(args) {
  const tests = args.findIndex((a) => /^(?:-[a-z]{2}|[(!])/.test(a)), folders = args.slice(0, tests < 0 ? undefined : tests).filter((a) => !a.startsWith("-"));
  const files = args.some((a) => /^(?:!|-not|-prune)$/.test(a)) ? [] : args.filter((_, i) => /^-i?name$/.test(args[i - 1]));
  return (folders.length > 0 ? folders : ["."]).flatMap((folder) => [INPUT, ...files].map((file) => `${folder}/${file}`)).slice(0, PARSE_LIMITS.maxParts + 1);
}
/** `file` as a shell gets it: what a pattern finds, not the pattern. */
const matched = (file, at = file.lastIndexOf("/") + 1) => (/[*?[]/.test(file.slice(at)) ? file.slice(0, at) + INPUT : file);

/** Programs for which the order of the files they are given does not matter. */
const ANY_ORDER_BINS = setOf("rm unlink rmdir mkdir touch chmod chown ls stat file du wc cat head tail echo");
/** The command lines a command hands to a shell, to `eval` or to the program it starts; `names`: what nobody can tell in each argument, `input`: what it reads. */
export function extractNestedCommands({ bin, args, envSplitCmd }, names = null, input = "", found = foundBy) {
  const nested = envSplitCmd ? [envSplitCmd] : [], rest = args[0] === "--" ? args.slice(1) : args;
  const quoted = (words, from) => words.map((word, i) => quoteWord(word, !names || names[from + i]?.size > 0)).join(" ");
  if (SHELL_BINS.has(bin) || bin === "emulate") {
    const at = args.findIndex((a) => /^-[a-zA-Z]*c/.test(a)), attached = at < 0 ? "" : args[at].slice(args[at].indexOf("c") + 1);
    if (/[^a-zA-Z]/.test(attached)) nested.push(attached);
    if (at >= 0) nested.push(args[operandAt(args, at)], args[operandAt(args, at, true)]);
    return [...new Set(nested.filter(Boolean))];
  }
  if (bin === "powershell" || bin === "pwsh" || bin === "cmd") {
    const cli = bin === "cmd" ? parseCmdCli(args) : parsePowerShellCli(args), child = cli.kind === "encoded" ? decodePsUtf16Le(cli.payload) : cli.command;
    // Without a command it reads its commands from its input.
    const move = cli.dir ? `Set-Location '${cli.dir.replace(/'/g, "''")}'; ` : "", runs = [child, cli.kind === "none" || child === "-" ? input : ""].filter(Boolean);
    nested.push(...runs.map((text) => move + text));
  } else if (bin === "eval") nested.push(rest.join(" "));
  else if (bin === "git") nested.push(...gitRuns(args, quoted));
  // bash runs the action string of `trap ACTION SIGNAL…` as code (DECISIONS 2026-12-18).
  else if (bin === "trap" && rest.length >= 2 && /^[^-]/.test(rest[0])) nested.push(rest[0]);
  // These two start a program with the words as they stand, so a word keeps its blanks (DECISIONS 2026-12-22).
  else if (bin === "xargs") {
    const set = xargsOptions(args), mark = set.I ?? set.J ?? (set.i === "" ? "{}" : set.i) ?? "", own = args.slice(set.at), apart = set[0] === "" ? "\0" : ansiC(set.d ?? ""), text = set.a === undefined ? input : "";
    const filled = (put) => (mark ? own.map((word) => word.replaceAll(mark, () => put)) : own), line = (put, more = []) => [quoted(filled(put), set.at), ...more.map((word) => quoteWord(word, false))].join(" ");
    // What the command line tells of the input goes in the place of the mark, or to the end: all of it, `-n` words at a time and a line at a time.
    const run = unwrapCommandTokens(filled(INPUT)), itemsOf = (part) => xargsItems(part, apart, mark).map((item) => (SHELL_BINS.has(run.bin) ? matched(item) : item));
    const items = itemsOf(text), some = set.n > 0 ? items.map((_, k) => (k % set.n ? [] : items.slice(k, k + +set.n))) : [], lines = (set.L ?? set.l) === undefined ? [] : text.split("\n").map((part) => itemsOf(part));
    // For a program that takes files in any order all of them stand in one line.
    const known = ANY_ORDER_BINS.has(run.bin) ? (items.length > 0 ? [mark ? own.flatMap((word) => (word.includes(mark) ? items.map((item) => quoteWord(word.replaceAll(mark, () => item), false)) : [quoteWord(word)])).join(" ") : line("", items)] : [])
      : mark ? items.map((item) => line(item)) : [items, ...some, ...lines].filter((list) => list.length > 0).map((list) => line("", list));
    // Before that comes the command as if nothing were known: INPUT for the mark, or several words behind git, a shell and a command that lacks its program or script.
    const lacks = run.bin === "git" ? !mark || gitCommandOf(run.args) === undefined
      : (!mark && SHELL_BINS.has(run.bin)) || ((!run.bin || run.bin === bin || SCRIPT_INTERPRETER_BINS.has(run.bin)) && run.args.every((a) => a.startsWith("-")));
    if (own.length > 0) nested.push(line(INPUT, lacks ? [INPUT, INPUT] : []), ...[...new Set(known)].slice(0, PARSE_LIMITS.maxParts + 1));
  } else if (bin === "find") {
    for (let i = 0, from = -1; i <= args.length; i++) {
      const ends = i === args.length || args[i] === ";" || (args[i] === "+" && args[i - 1] === "{}");
      if (from >= 0 && ends) {
        // Behind the code of a shell `{}` is a word of that shell. A program that gets the files is read with each folder they come from as well.
        const words = args.slice(from, i), run = unwrapCommandTokens(words), code = SHELL_BINS.has(run.bin) ? words.indexOf(extractNestedCommands(run)[0]) : -1;
        nested.push(quoted(words.map((word, k) => (code >= 0 && k > code ? word.replaceAll("{}", INPUT) : word)), from));
        if (!run.rawBin?.includes("{}") && words.some((word) => word.includes("{}"))) nested.push(...found(args.map((a, k) => told(a, names?.[k])), from - 1).map((file) => quoted(words.map((word) => word.replaceAll("{}", () => (code < 0 ? file : matched(file)))), from)));
        from = -1;
      } else if (from < 0 && /^-(?:exec|ok)(?:dir)?$/.test(args[i] ?? "")) from = i + 1;
    }
  }
  return nested.filter(Boolean);
}

// Builtins that put a value in the variables they name, or in one of the defaults; the shell sets those of SHELL_SET_RE on its own.
const SETTER_BINS = setOf("read printf print mapfile readarray getopts set vared wait zparseopts strftime");
const SETTER_DEFAULTS = setOf("REPLY reply MAPFILE OPTARG"), SHELL_SET_RE = /^(?:_|BASH_REMATCH|MATCH|match)$/;
// What the assignment `word` gives a variable, as `[name, { value, unknown, partial }]`, or null; `names`: what nobody can
// tell in the word. `partial`: nobody can tell the order of elements set one by one, or what the shell puts there itself.
function assignmentOf(word, names, known) {
  const [, name, subscript, append, text] = /^(\w+|@)(\[[\s\S]*?\])?(\+?)=([\s\S]*)$/.exec(word) ?? [];
  if (!name) return null;
  const mark = SAFE_RUNTIME_VARS.has(name) ? "unknown" : name, old = append || subscript ? known(name) ?? { value: `$${mark}`, unknown: [mark] } : { value: "", unknown: [] };
  const value = text.replace(/\ufdd1\[[^\]]*\]\+?=/g, ELEMENT), partial = Boolean(subscript) || value !== text || SHELL_SET_RE.test(name);
  // What a substitution gives, and whether `$((1/0))` gives anything, is known only when the command runs; nobody else writes what `mktemp` prints.
  const unknown = new Set([...names, ...old.unknown, ...(partial || RUN_VALUE_RE.test(value.replace(/\$\((?:mktemp|input\ufdd2)\)|`mktemp`/g, "")) ? [mark] : [])]);
  return [name, { value: old.value + (subscript ? ELEMENT : "") + value, unknown, partial }];
}
/** Whether a builtin or an assignment surely takes effect in the shell itself: no redirection that may fail, no other program in front. */
const runsHere = (tokens, { bin, rawBin, argOffset }) => tokens.assigned === Infinity
  || (tokens.length === tokens.words && bin === rawBin && tokens.assigned === argOffset - (bin ? 1 : 0));

// What is known about the variables while a command is read. `last` holds for each the `{ value, unknown }` it got last,
// `unknown` being the names in it whose value nobody can tell. That assignment may have failed, as one of a read-only
// variable does, or not have run, so a command is read with every value its variables were `given` so far. `$PWD` is `.`.
class Variables {
  last = new Map(); given = new Map(); exported = new Set(); loose = new Set();
  get = (name) => this.last.get(name) ?? (name === "PWD" ? { value: ".", unknown: new Set() } : undefined);
  /** The variables for another process, whose changes stay there. */
  copy() { return Object.assign(new Variables(), { last: new Map(this.last), given: this.given, loose: this.loose, exported: new Set(this.exported) }); }
  /** Notes a value that a variable may have, or each element of an array set one by one; more than can be tried are refused where they are used. */
  add(name, entry) {
    const list = this.given.get(name) ?? [], same = list.find((e) => e.value === entry.value && e.unknown.size === entry.unknown.size && !e.partial === !entry.partial);
    if (!same && list.length <= PARSE_LIMITS.maxParts) this.given.set(name, (list.push(entry), list));
    if (!same && entry.partial) for (const value of entry.value.split(ELEMENT).slice(1)) this.add(name, { value, unknown: /[$`]/.test(value) ? entry.unknown : new Set(), partial: true });
    return same ?? entry;
  }
  set(name, entry) { this.last.set(name, this.add(name, entry)); if (entry.partial) this.forget(name); }
  hidden = (name, none) => { const mark = SAFE_RUNTIME_VARS.has(name) ? "unknown" : name; return { value: `$${mark}`, unknown: new Set([mark]), none }; };
  /** Nobody can tell the value the variable got; `clear`: it may have none here, until it is set again. */
  forget(name) { this.set(name, this.hidden(name, false)); }
  clear(name) { this.last.set(name, this.hidden(name, true)); }
  /** What changed since `before` may not have; a variable that had no value then may have none. */
  settle(before) { for (const [name, entry] of before ? this.last : []) if (before.get(name) !== entry) { this.loose.add(name); if (before.get(name)?.none ?? !before.has(name)) this.clear(name); } }
  /** Runs `fn`, whose changes may not last. */
  joined(fn) { const before = new Map(this.last); fn(); this.settle(before); }
  /** Reads one assignment word; returns the name it sets. */
  assign(word, names) { const [name, entry] = assignmentOf(word, names, this.get) ?? []; if (name) this.set(name, entry); return name; }
  /** Sets `$1`, `$2`, … and `$@`. A number may name anything from the first word on that may be several words or none (`placed`: false for all), and behind the last. */
  assignWords(words, names, placed = true) {
    const odd = words.findIndex((word, i) => names[i]?.size > 0 || !isPlainWord(word)), known = placed ? (odd < 0 ? words.length : odd) : 0;
    for (const [i, word] of words.entries()) this.assign(`${i + 1}=${word}`, names[i] ?? []);
    for (const name of this.last.keys()) if (/^[1-9]/.test(name) && name > known) this.forget(name);
    // `xargs` and `find … {} +` put any number of words at the end.
    if (known === words.length && words.at(-1) === INPUT) for (let n = known + 1; n < 10; n++) this.assign(`${n}=${INPUT}`, []);
    this.assign(`@=${words.map((word) => ELEMENT + word).join("")}`, names.flatMap((set) => [...set]));
    if (!placed) this.forget("@");
  }
  /** Notes what the words of a command may set, in a reading where its variables have the values in `chosen`. */
  give(tokens, names, chosen) {
    const sets = tokens.slice(tokens.assigned).map((word, i) => assignmentOf(word, names[tokens.assigned + i], (name) => chosen.get(name) ?? this.get(name)));
    // `x="$x y"` read with every value of x would double their number each time.
    for (const [name, entry] of [...tokens.own, ...sets.filter(Boolean)]) if (!chosen.has(name) || chosen.get(name) === this.get(name) || this.loose.has(name)) this.add(name, entry);
    if (tokens[0] === EACH) for (const [i, word] of tokens.slice(2, tokens.words).entries()) this.assign(`${tokens[1]}=${word}`, names[i + 2]);
  }
  /** Follows what the command itself does to the variables of its shell. */
  record(tokens, reading, names) {
    const { bin, args, argOffset } = reading, sure = runsHere(tokens, reading), before = sure || bin ? null : new Map(this.last);
    if (!bin) for (const [name, entry] of tokens.own) this.set(name, entry);
    this.settle(before);
    const operand = operandAt(args), words = this.get("@"), declares = ENV_DECL_BINS.has(bin) || bin === "unset", computed = (a) => /^[^=]*[$`]/.test(a);
    if (bin === "set" && (operand < args.length || args.includes("--"))) this.assignWords(args.slice(operand), names.slice(argOffset + operand, tokens.words));
    if (bin === "shift" && words) {
      const by = Number(args[0] ?? 1), [head, ...list] = words.value.split(ELEMENT), rest = list.slice(by || 0);
      this.assignWords(rest, rest.map((word) => (isPlainWord(word) ? [] : words.unknown)), !head && by >= 0 && !words.unknown.has(HIDDEN) && list.slice(0, by).every(isPlainWord));
    }
    if (declares && sure && !/^(?:declare|local|typeset)$/.test(bin) && !args.some((a) => computed(a) || /^[-+](?!-$)./.test(a))) {
      for (const [i, a] of args.entries()) {
        const name = this.assign(bin === "unset" ? `${a}=` : a, names[argOffset + i]) ?? a;
        if (bin === "export") this.exported.add(name);
      }
    } else if (declares || (SETTER_BINS.has(bin) && (bin !== "set" || args.some((a) => /^[-+]\w*A/.test(a))))) {
      // dash knows no `declare`, an option may fail or tie two names together, and a computed name may be any of them.
      const named = args.filter((a, i) => !bin.startsWith("print") || /^-v./.test(a) || args[i - 1] === "-v"), text = named.join(" "), any = named.some(computed);
      for (const name of [...this.last.keys(), ...SAFE_RUNTIME_VARS]) if (any || text.includes(name) || SETTER_DEFAULTS.has(name)) this.forget(name);
      if (declares) for (const [name] of text.matchAll(/(?<![-+\w])[A-Za-z_]\w*/g)) this.forget(name);
      // `read x <<< a` and `printf -v x a` give a word of the command.
      else for (const value of [...new Set(tokens.slice(argOffset))].slice(0, PARSE_LIMITS.maxParts + 1)) { const entry = { value, unknown: new Set() }; for (const name of named) this.add(name, entry); }
    }
  }
}

/** `text` as cmd reads it: `'` and `#` mean nothing there, `^` escapes the next character and `\` stands in paths. */
const cmdText = (text) => text.replace(/\^\r?\n?/g, "").replace(/['#]/g, " ").replace(/\\/g, "/");

// Where dash reads a text otherwise than bash does.
const DASH_RE = /\$['"[]|\[\[|&>|\(\(/;
/** Whether bash 3.2 ends a string or a substitution of `text` elsewhere: it only counts brackets and quotes in one. */
function differsInOldBash(text) {
  if (!/[$<>](?:\\\n)*\(|\$(?:\\\n)*\$/.test(text)) return false;
  const { nodes, unsure } = read(text, "old");
  return unsure || [...read(text).nodes].some(([start, g]) => !g.sub && nodes.get(start)?.to !== g.to);
}
const PS_TARGET = String.raw`(?:\[[^\]]*\]\s*)*(?:\$\{[^}]*\}|\$|(?<=\])::)[^\s'"=(;|&,]*`;
const PS_ASSIGN_RE = new RegExp(String.raw`^\s*${PS_TARGET}(?:\s*,\s*${PS_TARGET})*\s*(?:[-+*/%]|\?\?)?=(?!=)\s*`);

// Inspection limits for `visitCommand`. Where one would leave part of the command unread, `onLimit(kind)` decides: a guard must refuse rather
// than allow on a partial read (audit F30: 200 × `true &&` hid any command; F31: deep `$( )` nesting outran the hook timeout).
export const PARSE_LIMITS = Object.freeze({ maxParts: 150, maxDepth: 32, maxChars: 65536, maxMs: 2000 });
const LIMITED = Symbol.for("agent-harness.limited"), callLimited = new vm.Script("globalThis[Symbol.for('agent-harness.limited')]()");
/** What `fn` returns, or `late()` when that takes more than `ms`: it is stopped wherever it is then, inside a regular expression too. Inside another call the outer limit counts alone. */
export function within(ms, fn, late) {
  if (globalThis[LIMITED]) return fn();
  globalThis[LIMITED] = fn;
  try { return callLimited.runInThisContext({ timeout: ms }); } catch (err) {
    if (err?.code !== "ERR_SCRIPT_EXECUTION_TIMEOUT") throw err;
  } finally { delete globalThis[LIMITED]; }
  return late();
}

// Walks every command that `command` runs. `ps`: false for text a POSIX shell gets, "only" for PowerShell, true when either may get it: then both
// readings count. A text that dash reads otherwise than bash is read both ways as well.
// - `onPart({ part, tokens, unwrapped, unresolvedList, mode, emptied })`: a simple command; `emptied()` unwraps it with every unknown part read as
//   empty. `{ result }` stops the walk, `{ stopSubtree }` skips the commands it starts;
// - `onPipeline(stages, binsOf)`: a pipeline; `binsOf(k)` lists the programs of stage `k`;
// - `onHeredoc(hd, { bins, walk })`: a heredoc, the programs that may read it, and `walk()` to read it as shell code;
// - `onConstruct(text, mode)`: the text to walk in the place of one with loops, conditions, blocks or brace lists, or null for the limit "grammar";
// - `found(words, place)`: the files `find` with these words hands to the command behind `words[place]`, or prints.
export const visitCommand = (command, options = {}) => within(2 * PARSE_LIMITS.maxMs, () => visit(command, options), () => options.onLimit?.("time") ?? null);

function visit(command, { variables = new Variables(), onPipeline = null, onPart = null, onHeredoc = null, onLimit = null, onConstruct = null, found = foundBy, ps = true, t0 = Date.now() }) {
  const visiting = new Set(), aliases = new Map(), expanding = new Set();
  // `input()`: the text the command at hand reads as far as the command line tells it, or "".
  let vars = variables, actions = null, count = 0, depth = 0, stopped = null, exhausted = null, input = () => "";
  const exhaust = (kind) => { if (exhausted === null) { exhausted = kind; stopped ??= onLimit?.(kind) ?? null; } return true; };
  const over = () => exhausted !== null || (count >= PARSE_LIMITS.maxParts && exhaust("parts")) || (Date.now() - t0 > PARSE_LIMITS.maxMs && exhaust("time"));
  if (String(command ?? "").length > PARSE_LIMITS.maxChars) { exhaust("length"); return stopped; }
  /** The programs `text` runs, those in its groups, substitutions and nested shells included. Without a complete list this walk is not complete either. */
  const programsIn = (text, as, bins = []) => {
    visit(text, { variables: vars.copy(), ps: as, onConstruct, found, t0, onLimit: exhaust, onPart: ({ unwrapped }) => { if (unwrapped.bin) bins.push(unwrapped.bin); } });
    return bins;
  };
  /** Reads the text of one shell, and at its end the actions of its traps again, which run with the values the variables have then. */
  const walkShell = (text, as) => { const outer = actions; actions = new Map([[text, as]]); for (const [unit, to] of actions) walkUnit(unit, to); actions = outer; };
  const walkApart = (texts, as) => { for (const text of texts) vars.joined(() => walkShell(text, as)); };
  /** What a command reads: its here-strings and what `fed()` gives. bash takes the last of them, zsh all. */
  const readBy = (tokens, names, fed) => [...redirectionsOf(tokens).map(({ op, target, at }) => op.endsWith("<<<") && told(target, names[at])), fed()].filter(Boolean).join("\n");
  /** What the commands `text` print as far as their words tell it; `get` gives the variables and `fed()` what they read; `some`: behind a filter, which may take out any of it. */
  const printed = (text, mode, get, fed, some) => splitTopLevel(text, "list", null, mode).map((line) => splitTopLevel(line, "pipe", null, mode).reduce((read, part) => (some) => {
    const group = groupOf(part, mode), names = [], tokens = group ? [] : tokenizeShellArgs(part, { known: get, names, mode }), { bin, args, argOffset } = unwrapCommandTokens(tokens);
    if (group) return printed(group.inner, mode, get, read, some);
    const words = args.map((word, i) => told(word, names[argOffset + i]));
    if (bin === "printf") return printfText(words[0] === "--" ? words.slice(1) : words) ?? (exhaust("length"), "");
    if (bin === "find") return (some ? foundBy : found)(words).join(words.includes("-print0") ? "\0" : "\n");
    if (/^(?:ls|readlink|realpath)$/.test(bin)) return words.filter((word) => /^(?!-)(?:[\s\S]*[*?]|[\s\S]*\w$)/.test(word)).join("\n");
    if (bin !== "echo") return /^(?:cat|tee|sort|uniq|head|tail|tac|grep)$/.test(bin) ? readBy(tokens, names, () => read(some || /^(?:head|tail|grep)$/.test(bin))) : "";
    const line = words.slice(words.findIndex((word) => !/^-[neE]+$/.test(word))).join(" ");
    return line.includes("\\") ? `${line}\n${escaped(line)}` : line;
  }, fed)(some)).join("\n");

  /** Reads `unit` in every way its shell may read it; `as` is `ps` for this text. */
  function walkUnit(unit, as) {
    const key = `${as} ${unit}`;
    if (!unit || stopped !== null || visiting.has(key) || over()) return;
    if (depth >= PARSE_LIMITS.maxDepth) { exhaust("depth"); return; }
    visiting.add(key); depth++;
    const readings = [], seen = new Set();
    // Some shells drop the carriage returns of a text with Windows line ends, others keep them in the words.
    if (as !== "only") for (const text of new Set([unit, unit.replace(/\r(?=\n|$)/g, "")])) {
      readings.push([text, "sh"]); if (DASH_RE.test(text.replaceAll("\\\n", ""))) readings.push([text, "dash"]);
      if (differsInOldBash(text)) readings.push([text, "old"]);
    }
    // PowerShell runs nothing of a text it cannot parse, and where a POSIX shell may get it that reading is there already.
    if (as === "only" || (as && !read(unit, "ps").invalid)) for (const text of new Set([unit, foldPaths(unit, (own) => read(own, "ps").nodes)])) readings.push([text, "ps"]);
    try {
      readings.forEach(([text, mode], k) => {
        let repeats = k > 0;
        // A later reading skips what an earlier one has walked, up to the first difference between them.
        const again = (...what) => { const at = readings.length > 1 && JSON.stringify(what); if (at) { repeats &&= seen.has(at); seen.add(at); } return at && repeats; };
        if (k === 0) walkText(text, mode, as, again); else vars.joined(() => walkText(text, mode, as, again));
      });
    } finally { visiting.delete(key); depth--; }
  }

  function walkText(text, mode, as, again, flat = false) {
    const { cuts, comments, heredocs, open, unsure, glob, deep } = read(text, mode), clean = cutText(text, cuts), ranges = [], waiting = new Set(heredocs);
    if (deep || heredocs.length > PARSE_LIMITS.maxParts) { exhaust(deep ? "depth" : "parts"); return; }
    // The text is read once more without its cuts, which must not change what is unclear in it.
    if (unsure || (glob && as === false) || read(clean, mode).unsure) { exhaust("ambiguous"); return; }
    // Fail closed (DECISIONS 2026-12-14): loops, conditionals, functions and blocks are refused, but for those `onConstruct` writes without them.
    if (controlConstruct(clean, mode, as === false)) {
      const plain = flat || mode === "ps" ? null : onConstruct?.(text, mode);
      if (typeof plain === "string") walkText(plain, mode, as, again, true); else exhaust("grammar");
      return;
    }
    let before = "", maybe = null, either = false;
    for (const [k, pipeline] of splitTopLevel(clean, "list", ranges, mode).entries()) {
      const [start, to, after] = ranges[k], from = clean.indexOf(pipeline, start), { get } = vars, outer = input, spots = [], texts = [];
      // After `&&` and `||` a command may not run: what it sets is certain only for the rest of an `&&` list.
      if (before !== "&&" && before !== "||") { vars.settle(maybe); maybe = null; either = false; }
      else { either ||= before === "||"; if (either) vars.settle(maybe); maybe ??= new Map(vars.last); }
      before = after;
      const own = [...waiting].filter((hd) => hd.cut >= start && hd.cut <= to), stages = splitTopLevel(pipeline, "pipe", spots, mode);
      const placeOf = (hd) => spots.findIndex(([s, e]) => hd.cut - from > s && hd.cut - from - 1 <= e);
      for (const hd of own) { waiting.delete(hd); walkHeredoc(hd, pipeline, spots[placeOf(hd)] ?? [0, pipeline.length], mode, as, again); }
      /** What stage `n` reads: its heredoc, or what the stage in front of it prints. */
      const fed = (n, some = false, hd = own.findLast((h) => placeOf(h) === n)) => (texts[some ? n + stages.length : n] ??= hd ? bodyOf(hd, get, mode) : n > 0 ? printed(stages[n - 1], mode, get, (less) => fed(n - 1, less), some) : outer(some));
      if (stopped !== null || over()) return;
      if (onPipeline && stages.length > 1 && !again("|", pipeline)) {
        const bins = [], hit = onPipeline(stages, (n) => (bins[n] ??= programsIn(stages[n], as)));
        if (hit) { stopped = hit; return; }
      }
      for (const [n, part] of stages.entries()) {
        if (stopped !== null || over()) return;
        input = (some) => fed(n, some);
        // A stage of a pipeline and a background command run in a process of their own; in zsh a pipeline may end with `|`.
        if (stages.length > 1 || after === "&" || /\|&?\s*$/.test(pipeline)) vars.joined(() => walkPart(part, mode, as, again)); else walkPart(part, mode, as, again);
      }
      input = outer;
    }
    vars.settle(maybe);
    for (const hd of waiting) walkHeredoc(hd, "", [0, 0], mode, as, again);
    if (mode === "ps" || mode === "old" || stopped !== null) return;
    // Nothing runs behind a quote that never closes, unless the reading for bash is wrong. PowerShell reads such text by itself.
    if (open >= 0 && ((!as && mode !== "dash") || heredocs.length > 0) && !again("open", text.slice(open))) walkApart([text.slice(open)], as);
    // cmd knows no comments and runs what stands behind `&` or `|` in one.
    if (as) walkApart(comments.filter((c) => !again("#", c)).map((c) => `: ${cmdText(c.replace(/["`$(){};]/g, " "))}`), false);
  }

  function walkPart(part, mode, as, again) {
    // PowerShell reads what stands inside its own text.
    const inside = mode === "ps" ? "only" : as, group = groupOf(part, mode);
    if (group) { walkApart([group.inner, group.rest && `: ${group.rest}`], inside); return; }
    walkApart(innerTexts(part, mode).filter((text) => !again("inner", text)), inside);
    // The right side of a PowerShell assignment is a command as well.
    const assigned = mode === "ps" ? PS_ASSIGN_RE.exec(part)?.[0].length ?? 0 : 0;
    if (assigned > 0) walkApart([part.slice(assigned)], inside);
    if (walkWords(part, mode, as, again, false) && stopped === null) vars.joined(() => walkWords(part, mode, as, again, true));
  }

  /** Walks a command as the words of one reading (`whole`: no value is split); returns whether the other gives more. */
  function walkWords(part, mode, as, again, whole) {
    // The words with the last values of the variables come first, then those with the others they were given; the same words count once.
    const ways = new Map(), queue = [new Map()];
    for (const chosen of queue) {
      const known = (name) => {
        const last = vars.get(name), own = chosen.get("=")?.get(name);
        if (!own && !chosen.has(name)) for (const other of vars.given.get(name) ?? []) if (other !== last) queue.push(new Map(chosen).set(name, other));
        return own ?? (chosen.has(name) ? chosen.get(name) : chosen.set(name, last) && last);
      };
      const words = (names, empty) => (mode === "ps" ? powerShellWords(part, names, empty) : tokenizeShellArgs(part, { known, names, mode, empty, whole }));
      const names = [], tokens = words(names, false), key = tokens.join("\0");
      // Without a program bash opens the files of redirections after the assignments, dash and zsh before them.
      if (tokens.own.size > 0 && tokens.assigned === tokens.words && tokens.length > tokens.words && !chosen.has("=")) queue.push(new Map(chosen).set("=", tokens.own));
      if ((key.length > PARSE_LIMITS.maxChars && exhaust("length")) || (queue.length > PARSE_LIMITS.maxParts && exhaust("parts")) || over()) return false;
      const emptied = () => { const list = words(null, true); return unwrapCommandTokens(list.slice(0, list.words).filter(Boolean)); };
      if (!ways.has(key)) ways.set(key, { tokens, names, chosen, emptied, unwrapped: unwrapCommandTokens(tokens) });
    }
    const all = [...ways.values()], [{ tokens, unwrapped, names }] = all, split = all.some((way) => way.tokens.split), repeated = again(part, [...ways.keys()]);
    if (as !== "only") {
      for (const way of all) if (!way.chosen.has("=")) vars.give(way.tokens, way.names, way.chosen);
      vars.record(tokens, unwrapped, names);
      // `D=x; ls $D` is text for a POSIX shell, whatever else may read it.
      if (mode === "ps") for (const set of names) for (const name of set) if (vars.get(name)?.unknown.size === 0) set.delete(name);
      // `${x:=1}` sets x, and so do `${x::=1}` and `${#x:=1}` in zsh.
      for (const g of read(part, mode).nodes.values()) if (g.kind === "${" && !g.sub) for (const m of part.slice(g.from, g.to).matchAll(/([A-Za-z_]\w*)(?:\[[^\]]*\])?:{0,2}=/g)) {
        vars.forget(m[1]); vars.add(m[1], { value: tokenizeShellArgs(m.input.slice(m.index + m[0].length), { known: vars.get }).join(" "), unknown: new Set() });
      }
    }
    if (repeated) return split;
    count++;
    for (const way of all) {
      // Fail closed (DECISIONS 2026-12-14): several unknown wrapper flags give too many readings.
      if (way.unwrapped.tooAmbiguous) { exhaust("wrapper-flags"); return false; }
      // An unknown wrapper flag gives two readings of the same tokens; the caller checks both.
      for (const reading of way.unwrapped.alt ? [way.unwrapped, way.unwrapped.alt] : [way.unwrapped]) {
        // zsh takes the whole value in `x="a b"; $x` for a name, and there is no such program.
        if (whole && /\s/.test(reading.rawBin ?? "")) continue;
        const res = onPart?.({ part, tokens: way.tokens, unwrapped: reading, unresolvedList: way.names, mode, emptied: way.emptied });
        if (res?.stopSubtree) continue;
        if (res?.result !== undefined && res?.result !== null) { stopped = res.result; return false; }
        walkChildren(reading, way.tokens, way.names, as);
        if (stopped !== null) return false;
      }
    }
    return split;
  }

  /** Walks the command lines a command hands on, with the variables they see. */
  function walkChildren(reading, tokens, names, as) {
    const { bin, rawBin, args, argOffset } = reading, inShell = as === "only" ? false : as;
    if (bin === "alias" || bin === "hash") {
      // zsh replaces a global or suffix alias in any place of a command; a backslash at the end of a line in one joins the next line; `[[` is no name.
      if (bin === "alias" && args.some((a) => /^-\w*[gs]|\\(?:\n|$)|^\[\[=/.test(a))) { exhaust("grammar"); return; }
      for (const a of bin === "hash" && args[0] === "-p" ? args.slice(2).map((name) => `${name}=${args[1]}`) : args) {
        const m = /^([^-=][^=]*)=([\s\S]+)$/.exec(a);
        if (m) { aliases.set(m[1], m[2]); walkApart([m[2]], inShell); }
      }
    } else if (aliases.has(rawBin) && !expanding.has(rawBin)) {
      expanding.add(rawBin); walkApart([[aliases.get(rawBin), ...args.map((word) => quoteWord(word))].join(" ")], inShell); expanding.delete(rawBin);
    }
    // git and other programs start the editor, the pager and the browser these variables name; one that the environment names is the owner's choice.
    const exports = bin === "export" || (ENV_DECL_BINS.has(bin) && args.some((a) => /^-\w*x/.test(a))), started = tokens.slice(0, exports ? tokens.words : argOffset - (bin ? 1 : 0)).flatMap((word, i) => {
      const value = /^(?:\w*(?:EDITOR|PAGER)|VISUAL|BROWSER)=([\s\S]+)$/.exec(word)?.[1];
      return !value ? [] : [...names[i]].some((name) => vars.given.has(name)) ? [value] : [value.replace(/^(?:\$\{\w+:?[-=])+([^{}]*)\}+/, "$1").replace(/^\$(?!\{?(?:HOME|PWD|TMPDIR)\b)(?:\w+|\{\w+\})(?=\s|$)/, ":")];
    });
    const children = [...extractNestedCommands(reading, names.slice(argOffset), /^(?:xargs|cmd|pwsh|powershell)$/.test(bin) ? readBy(tokens, names, input) : "", found), ...started], outer = vars, before = new Map(vars.last), here = bin === "eval" || bin === "trap";
    if (children.length === 0) return;
    if (!here) vars = outer.copy(); else if (tokens.assigned > 0) walkApart(children, inShell); // `x=1 trap "$x" EXIT` reads x before it is set
    const prefix = tokens.slice(0, argOffset - 1).map((word, i) => vars.assign(word, names[i])).filter(Boolean);
    if (here) {
      for (const child of children) { if (bin === "trap") actions.set(child, inShell); walkUnit(child, inShell); }
      if (bin === "trap" || prefix.length > 0 || !runsHere(tokens, reading)) vars.settle(before);
      return;
    }
    // Another program sees only the variables that were exported to it, less behind `env -i`, and changes none here.
    for (const name of [...vars.last.keys()]) if (tokens.assigned < argOffset - 1 || (!vars.exported.has(name) && !prefix.includes(name))) vars.clear(name);
    for (const child of children) {
      // The word behind the code of a shell is `$0` there, then come `$1` and the others.
      const zero = SHELL_BINS.has(bin) ? args.indexOf(child) + 1 : 0;
      if (zero > 0) {
        const name = args[zero] ?? bin;
        if (isPlainWord(name)) vars.assign(`0=${name}`, []); else vars.forget("0");
        vars.assignWords(args.slice(zero + 1), names.slice(argOffset + zero + 1, tokens.words), isPlainWord(name));
      }
      walkShell(child, bin === "pwsh" || bin === "powershell" ? "only" : false); if (bin === "cmd") walkUnit(cmdText(child), false);
    }
    vars = outer;
  }

  /** `pipeline`: the text of the pipeline the heredoc belongs to, which had it in the stage from `from` to `to`. */
  function walkHeredoc(hd, pipeline, [from, to], mode, as, again) {
    if (stopped !== null || over() || again("<<", hd.body, pipeline)) return;
    // The shell expands `$( )`, backticks and bash 5.3 `${ …; }` in an unquoted body (DECISIONS 2026-12-14).
    for (const body of hd.quoted ? [] : joinedOrNot(hd.body)) {
      const { unsure, deep } = read(body, "body"), limit = deep ? "depth" : unsure ? "ambiguous" : hasBraceCommand(body, "body") ? "grammar" : "";
      if (limit) { exhaust(limit); return; }
      walkApart([...extractBalancedSubshells(body, "body"), ...extractBackticks(body, "body")], as);
    }
    if (stopped !== null || !onHeredoc) return;
    hd.stage = unwrapCommandTokens(tokenizeShellArgs(pipeline.slice(from, to).trim(), { known: vars.get }));
    const code = hd.quoted ? hd.body : hd.body.replace(/\\([\\$`]|\n)/g, (_, c) => c.trim());
    stopped = onHeredoc(hd, { bins: programsIn(pipeline, as), walk: () => walkApart([code], false) }) || stopped;
  }

  walkShell(String(command ?? ""), ps); return stopped;
}

/** The text of every simple command that `command` runs, nested ones included. */
export const segments = (command) => { const parts = []; visitCommand(command, { onPart: ({ part }) => { parts.push(part); } }); return parts; };
