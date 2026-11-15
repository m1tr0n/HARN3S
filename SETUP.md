# Инструкция по развертыванию и работе с Universal OO-Harness v3.0 (Linux / Windows)

Эта папка содержит универсальную модульную обвязку для AI-агентов (**Google Antigravity 2.0 / Gemini CLI**, **Claude Code**, **OpenAI Codex CLI**, **Cursor**), адаптированную под **Ubuntu 24.04 LTS (Linux)** и совместимую с Windows.

---

## 1. Архитектура и ключевые возможности (v3.0)

1. **Поддержка 4 агентных сред без дублирования кода (Zero-Duplication)**:
   - **Каноническая точка входа**: [`AGENTS.md`](AGENTS.md) ($\le 80$ строк) + [`CLAUDE.md`](CLAUDE.md), [`GEMINI.md`](GEMINI.md), [`.cursor/rules/harness.mdc`](.cursor/rules/harness.mdc) и [`docs/MODEL-RULES.md`](docs/MODEL-RULES.md) (суммарный статический бюджет жёстко ограничен порогом $\le 1100$ токенов через `rules:check`).
   - **Единое системное ядро**: [`harness/global/core.mjs`](harness/global/core.mjs) реализует атомарную запись JSON (`writeAtomicJson` через `tmp + fsync + POSIX rename`), рекурсивный парсер shell-команд (`$(...)`, backticks, `bash -c`, `eval`, `xargs`, `find -exec`, POSIX-склейка кавычек `.e""nv`) и позиционную проверку аргументов `cp`/`install`/`ln` (не блокирует `cp AGENTS.md /tmp/...`, блокирует перезапись защищённых файлов). Динамические векторы (`$VAR`, `base64 -d | sh`, непрозрачные скрипты) документированы как граница OS-sandbox и Antigravity `Request Review`.
   - **Zero-Spawn In-Process диспетчеризация**: адаптер [`.claude/hooks/agy-adapter.mjs`](.claude/hooks/agy-adapter.mjs) вызывает все 7 хуков (`guard-bash`, `guard-docs`, `guard-read`, `session-start`, `handoff`, `after-docs`, `stop-checks`) напрямую в памяти одного процесса (`< 5 мс` вместо каскадного спавна подпроцессов).
   - **Универсальный рубеж коммита**: [`.githooks/pre-commit`](.githooks/pre-commit) автоматически запускает `rules-check.ts` и `floor-guard.mjs --staged` даже в тех средах, где нет `PreToolUse`-хуков (Codex CLI, Cursor, ручной `git commit`).
2. **Разделение контекстного давления и паттерн `Elephant-Goldfish`**:
   - Правила для основного агента-кодера в [`docs/MODEL-RULES.md`](docs/MODEL-RULES.md) предельно компактны.
   - Детальная рубрика качества кода и архитектуры вынесена в [`docs/CODING-STANDARDS.md`](docs/CODING-STANDARDS.md) и проверяется субагентом со свежим контекстом [`agents/goldfish-critic.md`](agents/goldfish-critic.md) (через навык `maker-checker`).
   - Единый словарь домена ведётся в [`docs/GLOSSARY.md`](docs/GLOSSARY.md) (через навык `/domain-grill`).
3. **Защита от читерства агента (`Floor Guard` и `Closed Perimeter`)**:
   - Скрипт [`scripts/floor-guard.mjs`](scripts/floor-guard.mjs) блокирует попытки пройти проверки за счёт добавления `@ts-ignore`, пустого `@ts-expect-error`, `eslint-disable`, `biome-ignore`, `.skip(` или `.only(`.
   - Весь исполняемый периметр (`core.mjs`, все `guard-*.mjs`, `agy-adapter.mjs`, `.claude/settings.json`, `.agents/hooks.json`, `.githooks/pre-commit`) защищён в [`docs/PROTECTED.txt`](docs/PROTECTED.txt).

---

## 2. Основные команды (Zero-Dependency Node.js v24)

| Команда | Назначение |
| :--- | :--- |
| `npm test` | Запуск unit-, интеграционных и red-team тестов ([`tests/harness-v3.test.mjs`](tests/harness-v3.test.mjs), [`tests/redteam.test.mjs`](tests/redteam.test.mjs)) |
| `npm run bench:ab` | 3-плечевой A/B-бенчмарк (`no-harness` vs `v1` vs `current`) и раннер 10 задач ([`benchmarks/tasks.json`](benchmarks/tasks.json)) |
| `npm run rules:check` | Детерминированная проверка `SESSION.md`, бюджета $\le 1100$ токенов, append-only `DECISIONS.md`, `PROTECTED.txt` и синхронизации скиллов |
| `npm run floor:check` | Проверка `git diff` на отсутствие подавлений линтера/типов/тестов (`Floor Guard`) |
| `npm run self-search` | Профайлер контекстного бюджета (`HarnessTax` / лимит 24 КБ) и майнер JSONL-транскриптов сессий |
| `npm run session:check` | Проверка размера ($\le 4000$ символов), структуры и `sha256`-дайджеста [`docs/SESSION.md`](docs/SESSION.md) |
| `npm run session:compact` | Архивация старых выполненных пунктов из `docs/SESSION.md` в `docs/archive/session-history.md` |
| `npm run skills:link` | Линковка `.claude/skills/* -> .agents/skills/*`, генерация `agents/openai.yaml` для Codex и привязка `.githooks` |
| `npm run harness:global` | Установка/обновление глобального слоя в `~/.agent-harness`, `~/.gemini/config/hooks.json` и `~/.claude/settings.json` |

Проверка статуса глобального слоя:
```bash
node scripts/install-global-harness.mjs --check
```

---

## 3. Доступные навыки (`.agents/skills/`)

- **Автоматически доступные модели (`Model-invoked`, суммарный вес в простое ~72 токена)**:
  - `agentic-tdd` — вертикальный Red-Green-Refactor цикл с защитой `Floor Guard`.
  - `maker-checker` — верификация кода и спецификаций через `agents/goldfish-critic.md` в чистом контексте (`Disprove-First`, `No Glazing`).
  - `protected-doc-change` — протокол изменения защищённых файлов через `docs/DECISIONS.md`.
- **Вызываемые вручную (`User-invoked`, `disable-model-invocation: true`, 0 токенов в простое)**:
  - `/domain-grill` — стресс-тестирование идеи по 1 вопросу за шаг с обновлением `docs/GLOSSARY.md` и `docs/DECISIONS.md`.
  - `/drift-report` — Brownfield-картография существующего проекта и поиск расхождений между `docs/` и кодом.
  - `/harness-optimizer` — анализ телеметрии сессии (`npm run self-search`) и извлечение правил $\le 180$ символов.
  - `/rcc-compaction` — сжатие `docs/SESSION.md` с сохранением криптографического дайджеста `sha256`.
  - `/port-harness` — перенос и проверка обвязки в новом проекте или новой агентной оболочке.

---

## 4. Настройка редактора (Google Antigravity)

В Antigravity откройте меню настроек (**Settings** / `Ctrl + ,`):
1. **Agent -> Terminal Command Auto Execution**: выберите **Request Review**.
2. **Agent -> Non-Workspace File Access**: установите **Off**.
3. **Agent Mode**: выберите **Planning**.
