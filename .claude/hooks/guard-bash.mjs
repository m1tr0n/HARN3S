#!/usr/bin/env node
// PreToolUse guard for Bash. Enforces safety invariants:
// - No `git add .` or `git add -A` (stage files by name)
// - No reading secrets (.env files)
// - No redirection overwriting protected documents (docs/PROTECTED.txt)
// - No destructive commands without explicit review: git reset --hard, git push --force
//
// Exit code is always 0; verdict is JSON on stdout.
import { readFileSync } from "node:fs";
import path from "node:path";

const ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();

function allow() {
  process.stdout.write("{}");
}

function deny(reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: reason,
      },
    })
  );
}

function stripHeredocs(command) {
  const opener = /<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1/;
  let kept = "";
  let rest = command;
  for (let i = 0; i < 20; i++) {
    const found = opener.exec(rest);
    if (!found) break;
    kept += rest.slice(0, found.index) + "\n";
    const body = rest.slice(found.index + found[0].length);
    const terminator = new RegExp("\n[ \t]*" + found[2] + "[ \t]*(?:\n|$)");
    const end = terminator.exec(body);
    if (!end) return kept;
    rest = body.slice(end.index + end[0].length);
  }
  return kept + rest;
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  if (!raw.trim()) return allow();

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return allow();
  }

  const command = payload?.tool_input?.command ?? "";
  if (!command) return allow();

  const executable = stripHeredocs(command);

  // 1. git add . / -A
  if (/\bgit\s+add\s+(-A\b|--all\b|\.(\s|$))/.test(executable)) {
    return deny(
      "Refused: MODEL-RULES forbids `git add .` / `-A` — secrets, dumps and stray files get staged that way. Stage the files by name."
    );
  }

  // 2. The secrets file (.env)
  if (/(^|[\s"'=/])\.env(?!\.example)(\.[A-Za-z0-9_-]+)?(?=$|[\s"';|&)])/.test(executable)) {
    return deny(
      "Refused: `.env` holds live secrets, and reading it from the shell is denied. `.env.example` is the template and is readable."
    );
  }

  // 3. Writing to a protected document from the shell
  const protectedPaths = (() => {
    try {
      return readFileSync(path.join(ROOT, "docs/PROTECTED.txt"), "utf8")
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith("#"));
    } catch {
      return [];
    }
  })();
  for (const target of protectedPaths) {
    if (target === "docs/DECISIONS.md") continue;
    const name = target.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const redirectHit = new RegExp(`(>>?|\\btee\\b(\\s+-a)?)\\s+["']?(\\./)?${name}`).test(executable);
    const inPlaceOrCopyHit = new RegExp(`\\b(sed\\s+-i|perl\\s+-i|cp\\b.*\\s|mv\\b.*\\s)[^;|&\\n]*["']?(\\./)?${name}\\b`).test(executable);
    const inlineScriptWriteHit =
      /\b(node|python3?|ruby|perl)\s+(-e|-c)\b/.test(executable) &&
      /\b(writeFileSync|writeFile|appendFileSync|open\s*\(|unlinkSync|rmSync)\b/.test(executable) &&
      new RegExp(`["'](\\./)?${name}["']`).test(executable);
    if (redirectHit || inPlaceOrCopyHit || inlineScriptWriteHit) {
      return deny(
        `Refused: ${target} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard. Edit it with the file editor after writing a DECISIONS entry.`
      );
    }
  }

  // 4. Irreversible git commands
  if (/\bgit\s+reset\s+--hard\b/.test(executable)) {
    return deny("Refused: `git reset --hard` destroys uncommitted work. The harness refuses irreversible operations.");
  }
  if (/\bgit\s+push\s+.*(-f\b|--force\b)/.test(executable)) {
    return deny("Refused: force-push can overwrite shared remote history.");
  }

  // 5. Destructive DB commands (if psql / mysql used directly)
  if (/\b(psql|mysql)\b/.test(executable)) {
    const write = executable.match(
      /\b(DROP|TRUNCATE|DELETE\s+FROM)\s+(?:TABLE|DATABASE|SCHEMA|[\\"'`]*[A-Za-z_])/i
    );
    if (write) {
      return deny(`Refused: destructive database command detected (\`${write[1].toUpperCase()}\`).`);
    }
  }

  return allow();
}

main().catch(() => allow());
