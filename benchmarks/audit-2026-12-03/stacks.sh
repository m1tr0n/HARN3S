#!/bin/sh
# Stage 4 probe: adopt H-RN3S into clean fixture projects of every supported stack and run the checks.
# Run from a normal terminal at the H-RN3S root: sh benchmarks/audit-2026-12-03/stacks.sh [/tmp/audit-stacks]
# (Under the harness itself this script is sandboxed and cannot write to /tmp.)
set -u
HARNESS=$(pwd)
B=${1:-/tmp/audit-stacks}
mkdir -p "$B" && cd "$B" || exit 1
mkdir -p python/src python/tests node/test go rust/src flutter/lib flutter/test generic nogit \
  monorepo/packages/web monorepo/services/api monorepo/tools/ml
printf '[project]\nname = "app"\nversion = "0.1.0"\n[tool.pytest.ini_options]\npythonpath = ["src"]\n' > python/pyproject.toml
printf 'def add(a, b):\n    return a + b\n' > python/src/app.py
printf 'from app import add\n\ndef test_add():\n    assert add(1, 2) == 3\n' > python/tests/test_app.py
printf '{\n  "name": "app",\n  "version": "0.1.0",\n  "type": "module",\n  "scripts": { "test": "node --test" }\n}\n' > node/package.json
printf 'import test from "node:test";\nimport assert from "node:assert";\ntest("add", () => assert.equal(1 + 2, 3));\n' > node/test/app.test.mjs
printf 'module example.com/app\n\ngo 1.22\n' > go/go.mod
printf 'package app\n\nfunc Add(a, b int) int { return a + b }\n' > go/app.go
printf 'package app\n\nimport "testing"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 {\n\t\tt.Fatal("bad")\n\t}\n}\n' > go/app_test.go
printf '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n' > rust/Cargo.toml
printf 'pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() { assert_eq!(super::add(1, 2), 3); }\n}\n' > rust/src/lib.rs
printf 'name: app\nenvironment:\n  sdk: ">=3.0.0 <4.0.0"\ndependencies:\n  flutter:\n    sdk: flutter\n' > flutter/pubspec.yaml
printf 'void main() {}\n' > flutter/lib/main.dart
printf '# Generic project\n' > generic/README.md
printf '# No-git project\n' > nogit/README.md
printf '{\n  "name": "mono",\n  "private": true,\n  "workspaces": ["packages/*"]\n}\n' > monorepo/package.json
printf 'packages:\n  - "packages/*"\n' > monorepo/pnpm-workspace.yaml
printf '{\n  "name": "web",\n  "version": "0.1.0",\n  "scripts": { "test": "node --test" }\n}\n' > monorepo/packages/web/package.json
printf 'module example.com/api\n\ngo 1.22\n' > monorepo/services/api/go.mod
printf '[project]\nname = "ml"\nversion = "0.1.0"\n' > monorepo/tools/ml/pyproject.toml

for d in python node go rust flutter generic monorepo; do
  (cd "$d" && git init -q -b main && git config user.name audit && git config user.email audit@example.invalid \
    && git add -- $(ls -A | grep -v '^\.git$') && git commit -q -m init)
done

for d in python node go rust flutter generic monorepo nogit; do
  (cd "$HARNESS" && node scripts/adopt.mjs --target "$B/$d" --json > "$B/adopt-$d.json" 2>&1)
  printf '%-9s adopt ok=%s stack=%s rules=%s/%s hooksPath=%s\n' "$d" \
    "$(jq -r .ok "$B/adopt-$d.json")" "$(jq -r .detectedStack "$B/adopt-$d.json")" \
    "$(jq -r .rulesCheck.passed "$B/adopt-$d.json")" "$(jq -r .rulesCheck.total "$B/adopt-$d.json")" \
    "$(git -C "$B/$d" config --get core.hooksPath)"
done

(cd python && python3 -m pytest -q | tail -1)
(cd node && npm test 2>&1 | grep -E '^# (pass|fail)')
(cd go && go test ./... | tail -1)
(cd rust && cargo test -q --offline 2>&1 | grep 'test result' | head -1)
(cd monorepo && echo "monorepo scripts.test: $(jq -r .scripts.test package.json)" && npm test 2>&1 | tail -1)

# Pre-commit on an adopted project: skip is blocked, a weakened assert and a deleted test are not.
cd python
git add -- .agents .claude .cursor .gitattributes .githooks .github .gitignore ADOPT.md AGENTS.md CLAUDE.md GEMINI.md docs harness scripts skills-lock.json zcode.json
git commit -q -m "adopt harness" >/dev/null 2>&1; echo "adopt commit exit=$?"
printf 'import pytest\nfrom app import add\n\n@pytest.mark.skip(reason="later")\ndef test_add():\n    assert add(1, 2) == 4\n' > tests/test_app.py
git add -- tests/test_app.py; git commit -q -m skip >/dev/null 2>&1; echo "skip commit exit=$? (expected 1)"
printf 'from app import add\n\ndef test_add():\n    assert True\n' > tests/test_app.py
git add -- tests/test_app.py; git commit -q -m weaken >/dev/null 2>&1; echo "weakened assert commit exit=$? (0 = not caught)"
git rm -q tests/test_app.py; git commit -q -m delete >/dev/null 2>&1; echo "deleted test commit exit=$? (0 = not caught)"

# Re-adopt appends a dated DECISIONS entry, which unlocks every protected file until it is committed.
(cd "$HARNESS" && node scripts/adopt.mjs --target "$B/python" --json > "$B/readopt-python.json" 2>&1)
echo "re-adopt overwritten files: $(jq '.overwritten | length' "$B/readopt-python.json")"
git diff -U0 -- docs/DECISIONS.md | grep '^+## '
