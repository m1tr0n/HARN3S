// One hook event schema for the hosts the harness supports (DECISIONS "One hook event schema for other agents",
// after coucou). For Claude Code, Antigravity, Cursor and Codex: the hook config file, each host event the harness
// uses and the Claude Code event it stands for, and the tool names of each kind. `host-adapter.mjs` classifies
// tools from here; tests check the config files against this table and `docs/HOOK-EVENTS.md` against hostCoverage().
import { readFileSync } from "node:fs";
import path from "node:path";

/** Harness hooks: the Claude Code event each runs on and the kind of tool it guards or follows. */
export const HARNESS_HOOKS = Object.freeze({
  "session-start": { event: "SessionStart" },
  "guard-bash": { event: "PreToolUse", kind: "shell" },
  "guard-docs": { event: "PreToolUse", kind: "write" },
  "guard-read": { event: "PreToolUse", kind: "read" },
  "guard-agent": { event: "PreToolUse", kind: "agent" },
  "after-docs": { event: "PostToolUse", kind: "write" },
  "after-bash": { event: "PostToolUse", kind: "shell" },
  "stop-checks": { event: "Stop" },
  handoff: { event: "SessionStart, Stop" },
});

// Cursor and Codex share one list: the adapter sees either host's tool names through the same code path.
const OTHER_TOOLS = Object.freeze({
  shell: ["bash", "shell", "terminal", "run_terminal_cmd", "run_command", "exec_command", "local_shell", "container.exec"],
  read: ["read", "read_file", "view_file", "grep", "glob", "search", "grep_search", "file_search", "codebase_search"],
  write: ["write", "edit", "multiedit", "delete", "edit_file", "write_file", "delete_file", "search_replace", "create_file", "str_replace"],
  patch: ["apply_patch"],
});

/**
 * Per host: its hook config file, whether tool names match case-insensitively, the tool names of each kind, and
 * each host event the harness uses with the Claude Code event it stands for. For Cursor and Codex, which reach the
 * guards through host-adapter, `hooks` names the harness hooks an event runs.
 */
export const HOSTS = Object.freeze({
  claude: {
    file: ".claude/settings.json",
    ignoreCase: false,
    tools: { shell: ["Bash", "Monitor", "PowerShell"], write: ["Write", "Edit", "MultiEdit"], read: ["Read", "Grep", "Glob"], agent: ["Agent", "Task"] },
    events: { SessionStart: { claude: "SessionStart" }, PreToolUse: { claude: "PreToolUse" }, PostToolUse: { claude: "PostToolUse" }, Stop: { claude: "Stop" } },
  },
  antigravity: {
    file: ".agents/hooks.json",
    ignoreCase: false,
    tools: {
      shell: ["run_command"],
      write: ["write_to_file", "replace_file_content", "multi_replace_file_content", "write_file", "edit_file"],
      read: ["view_file", "grep_search", "read_file", "find_by_name", "list_dir"],
    },
    events: { PreInvocation: { claude: "SessionStart" }, PreToolUse: { claude: "PreToolUse" }, PostToolUse: { claude: "PostToolUse" }, Stop: { claude: "Stop" } },
  },
  cursor: {
    file: ".cursor/hooks.json",
    ignoreCase: true,
    tools: OTHER_TOOLS,
    events: {
      beforeShellExecution: { claude: "PreToolUse", hooks: ["guard-bash"] },
      beforeReadFile: { claude: "PreToolUse", hooks: ["guard-read"] },
      preToolUse: { claude: "PreToolUse", hooks: ["guard-bash", "guard-read", "guard-docs"] },
    },
  },
  codex: {
    file: ".codex/hooks.json",
    ignoreCase: true,
    tools: OTHER_TOOLS,
    events: { PreToolUse: { claude: "PreToolUse", hooks: ["guard-bash", "guard-read", "guard-docs"] } },
  },
});

/** The kind of a host's tool (`shell`, `read`, `write`, `patch`, `agent`), or null for a tool the harness does not guard. */
export function toolKind(host, name) {
  const spec = HOSTS[host];
  if (!spec || typeof name !== "string") return null;
  const want = spec.ignoreCase ? name.toLowerCase() : name;
  for (const [kind, names] of Object.entries(spec.tools)) {
    if (names.some((n) => (spec.ignoreCase ? n.toLowerCase() : n) === want)) return kind;
  }
  return null;
}

/** The config's hook entries as `{ event, matcher, command }`, whatever the host's nesting. */
export function configEntries(host, config) {
  const out = [];
  const push = (event, matcher, entry) => {
    if (entry && typeof entry.command === "string") out.push({ event, matcher: matcher ?? null, command: entry.command });
    for (const h of Array.isArray(entry?.hooks) ? entry.hooks : []) push(event, entry.matcher ?? matcher, h);
  };
  const byEvent = (events) => {
    for (const [event, list] of Object.entries(events ?? {})) for (const entry of Array.isArray(list) ? list : []) push(event, null, entry);
  };
  if (host === "antigravity") for (const group of Object.values(config ?? {})) byEvent(group);
  else byEvent(config?.hooks);
  return out;
}

/** The harness hooks one config command runs. */
export function hooksOfCommand(host, command) {
  if (host === "claude") {
    const m = /\.claude\/hooks\/([a-z-]+)\.mjs/.exec(command);
    return m ? [m[1] === "guard-docs-entry" ? "guard-docs" : m[1]] : [];
  }
  if (host === "antigravity") {
    const m = /agy-adapter\.mjs\s+([a-z-]+)/.exec(command);
    return m ? [m[1]] : [];
  }
  const m = /host-adapter\.mjs\s+(cursor|codex)\s+(\S+)/.exec(command);
  if (!m || m[1] !== host) return [];
  // host-adapter names Codex's PreToolUse `pre-tool`.
  const event = host === "codex" && m[2] === "pre-tool" ? "PreToolUse" : m[2];
  return [...(HOSTS[host].events[event]?.hooks ?? [])];
}

/**
 * For each host, the harness hooks its config runs and any entry the table does not describe: an unknown event,
 * a command naming no harness hook, or a matcher whose names differ from the table's list for that hook's kind.
 */
export function hostCoverage(root) {
  const result = {};
  for (const [host, spec] of Object.entries(HOSTS)) {
    const hooks = new Set();
    const problems = [];
    let config;
    try {
      config = JSON.parse(readFileSync(path.join(root, spec.file), "utf8"));
    } catch (err) {
      result[host] = { hooks: [], problems: [`${spec.file}: ${err.code ?? "unreadable"}`] };
      continue;
    }
    for (const { event, matcher, command } of configEntries(host, config)) {
      if (!spec.events[event]) problems.push(`${spec.file}: event ${event} is not in the table`);
      const named = hooksOfCommand(host, command);
      if (named.length === 0) problems.push(`${spec.file}: ${event} runs no harness hook (${command.slice(0, 60)})`);
      for (const h of named) {
        hooks.add(h);
        const kind = HARNESS_HOOKS[h]?.kind;
        if (!kind || matcher === null || matcher === ".*") continue;
        const listed = [...(spec.tools[kind] ?? [])].sort().join("|");
        const given = matcher.split("|").sort().join("|");
        if (listed !== given) problems.push(`${spec.file}: ${event} matcher for ${h} is ${matcher}, the table lists ${(spec.tools[kind] ?? []).join("|")}`);
      }
    }
    result[host] = { hooks: Object.keys(HARNESS_HOOKS).filter((h) => hooks.has(h)), problems };
  }
  return result;
}

/** The markdown matrix of harness hooks by host, as `docs/HOOK-EVENTS.md` holds it. */
export function coverageMatrix(coverage) {
  const hosts = Object.keys(HOSTS);
  const lines = [`| Harness hook | Claude Code event | ${hosts.join(" | ")} |`, `|---|---|${hosts.map(() => "---|").join("")}`];
  for (const [hook, { event }] of Object.entries(HARNESS_HOOKS)) {
    lines.push(`| \`${hook}\` | ${event} | ${hosts.map((h) => (coverage[h]?.hooks.includes(hook) ? "yes" : "—")).join(" | ")} |`);
  }
  return lines.join("\n");
}
