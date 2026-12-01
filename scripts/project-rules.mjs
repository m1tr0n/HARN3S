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
        return null;
      },
    },
  ];
}
