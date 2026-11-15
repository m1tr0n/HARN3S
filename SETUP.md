# Инструкция по развертыванию и работе с обвязкой (Ubuntu Linux / Windows)

Эта папка содержит универсальную обвязку для AI-агентов (Google Antigravity 2.0, Claude Code), адаптированную под **Ubuntu 24.04 LTS (Linux)** (а также совместимую с Windows).

---

## 1. Что адаптировано под этот ноутбук (Ubuntu 24.04 + Antigravity 2.0)

1. **Автономный рантайм Node.js v24 (`~/.config/Antigravity/bin` и `~/.local/bin`)**:
   - Используется встроенный в Antigravity рантайм Node v24.22.0 (`/snap/antigravity/current/opt/antigravity/antigravity` через `ELECTRON_RUN_AS_NODE=1`), а также легковесные обёртки `npm` и `npx`.
   - Благодаря нативной поддержке TypeScript в Node v24 проверка `npm run rules:check` (`node scripts/rules-check.ts`) работает мгновенно и без необходимости скачивать `node_modules` из интернета.
2. **Поддержка инструментов Antigravity 2.0**:
   - В `.agents/hooks.json`, `scripts/install-global-harness.mjs` и `.claude/hooks/agy-adapter.mjs` добавлены имена инструментов Antigravity 2.0 (`read_file`, `write_file`, `edit_file` с аргументом `Path`) наряду со старыми именами (`view_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`).
3. **Linux-окружение**:
   - Все скрипты и `.githooks/pre-commit` переведены на `LF` (закреплено в `.gitattributes`) и помечены исполняемыми (`chmod +x`).
   - Навыки в `.claude/skills/` слинкованы через POSIX-симлинки на `.agents/skills/`.

---

## 2. Пошаговые команды в терминале (Bash на Linux)

### Шаг 1. Проверка глобальной защиты
Глобальный слой установлен в `~/.agent-harness`, `~/.gemini/config/hooks.json` и `~/.claude/settings.json`:
```bash
node scripts/install-global-harness.mjs --check
```
*Ожидаемый вывод*:
```text
Antigravity hooks group wired: true
Claude Code hooks wired: true
scripts match this checkout: true
/port-harness in both shells, current: true
```
*(Для переустановки после правок глобальных хуков: `npm run harness:global`)*

### Шаг 2. Привязка Git-хуков и навыков (для новой папки проекта)
```bash
git init
git config core.hooksPath .githooks
npm run skills:link
```

### Шаг 3. Проверка работоспособности правил
```bash
npm run rules:check
```
*Ожидаемый вывод*:
```text
✓ SESSION.md has every required section
✓ docs/CHANGELOG.md exists
✓ docs/PROTECTED.txt lists itself and scripts/rules-check.ts
✓ every file in docs/PROTECTED.txt exists in the repository
✓ a change touching a protected file also touches docs/DECISIONS.md

All rule checks passed.
```

---

## 3. Настройка редактора (Google Antigravity)

В Antigravity откройте меню настроек (**Settings** / `Ctrl + ,`):
1. **Agent -> Terminal Command Auto Execution**: выберите **Request Review** (чтобы агент запрашивал подтверждение на запуск команд).
2. **Agent -> Non-Workspace File Access**: установите **Off** (чтобы агент не выходил за пределы папки проекта).
3. **Agent Mode**: выберите **Planning** (короткий план перед действием).

---

## 4. Как начать разработку нового проекта

1. **Если стек проекта не на Node.js (например, Python, Go, Kotlin/Android, Rust)**:
   - Создавайте проект на вашем основном языке прямо в этой папке.
   - Служебный `package.json` и папка `scripts/` используются локально для хуков агента и проверки `rules:check`.
   - Впишите реальные команды запуска тестов и линтеров в [`AGENTS.md`](AGENTS.md) и [`docs/MODEL-RULES.md`](docs/MODEL-RULES.md) (раздел `Done means run`).
2. **Работа с защищенными файлами (`docs/PROTECTED.txt`)**:
   - Любое изменение файлов из `docs/PROTECTED.txt` (`AGENTS.md`, `docs/MODEL-RULES.md`, `.agents/hooks.json` и др.) требует предварительной записи с датой и причиной в [`docs/DECISIONS.md`](docs/DECISIONS.md).
3. **Сдача работы**:
   - Агент обновляет статус в [`docs/SESSION.md`](docs/SESSION.md) (что сделано, текущие блокеры, следующая команда для вас).
