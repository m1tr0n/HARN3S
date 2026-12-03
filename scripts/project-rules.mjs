// Domain-specific verification checks (Open-Closed Principle extension for scripts/rules-check.mjs).
// Zero external dependencies. Tailor `createProjectChecks(ctx)` to your project's approved plan.
export function createProjectChecks(ctx) {
  const { read, exists } = ctx;
  return [
    {
      name: "project: GLOSSARY/CONSTRAINTS carry YAML frontmatter and subagents enforce Anti-Rationalization",
      run: () => {
        for (const doc of ["docs/GLOSSARY.md", "docs/CONSTRAINTS.md"]) {
          if (!exists(doc)) return `missing ${doc}`;
          const text = read(doc);
          if (!/^---\r?\n[\s\S]+?\r?\n---\r?\n/.test(text)) {
            return `${doc} is missing YAML frontmatter (--- ... ---)`;
          }
          if (!text.includes("status: active")) {
            return `${doc} frontmatter must include status: active`;
          }
        }
        for (const agentPath of [".agents/agents/flash-worker.md", ".agents/agents/argon-critic.md"]) {
          if (!exists(agentPath)) return `missing ${agentPath}`;
          const text = read(agentPath);
          if (!text.includes("Anti-Rationalization")) {
            return `${agentPath} is missing its Anti-Rationalization Table`;
          }
          if (!text.includes("CLAIM -> EXTRACT -> DOUBT -> RECONCILE -> STOP")) {
            return `${agentPath} is missing CLAIM -> EXTRACT -> DOUBT -> RECONCILE -> STOP`;
          }
        }
        if (exists("harness/templates/hooks.json")) {
          const parityPairs = [
            ["harness/templates/hooks.json", ".agents/hooks.json"],
            ["harness/templates/claude-settings.json", ".claude/settings.json"],
            ["harness/templates/harness.mdc", ".cursor/rules/harness.mdc"],
            ["harness/templates/ci.yml", ".github/workflows/ci.yml"],
            ["harness/templates/rules/model-routing.md", ".agents/rules/model-routing.md"],
            ["harness/templates/agents/argon-critic.md", ".agents/agents/argon-critic.md"],
            ["harness/templates/agents/flash-explorer.md", ".agents/agents/flash-explorer.md"],
            ["harness/templates/agents/flash-worker.md", ".agents/agents/flash-worker.md"],
            ["harness/templates/docs/MODEL-RULES.md", "docs/MODEL-RULES.md"],
            ["harness/templates/docs/CODING-STANDARDS.md", "docs/CODING-STANDARDS.md"],
          ];
          for (const [tpl, live] of parityPairs) {
            if (!exists(tpl) || !exists(live)) return `missing parity pair: ${tpl} <-> ${live}`;
            if (read(tpl) !== read(live)) return `template drift: ${tpl} differs from ${live}`;
          }
          const legacyTokenRe = new RegExp([["legaltech", "kz"].join("_"), ["zan", "build"].join("-"), "localhost:8000/api/healthz"].join("|"), "i");
          for (const f of [".claude/hooks/session-start.mjs", ".claude/hooks/handoff.mjs", "scripts/setup-model-routing.mjs"]) {
            if (exists(f) && legacyTokenRe.test(read(f))) return `${f} contains legacy domain residue`;
          }
        }
        return null;
      },
    },
  ];
}
