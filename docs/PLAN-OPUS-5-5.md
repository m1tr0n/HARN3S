# План: радикальная оптимизация обвязки H-RN3S под Claude Opus 5.5

Утверждён владельцем 2026-12-04. Режим плана Claude Code не смог сохранить этот файл в `~/.claude/plans/`: `guard-docs` отказывает в записи вне репозитория (находка P8, исправление C0). Поэтому план лежит здесь.

**Ответы владельца (2026-12-04).**
1. Основной хост — Claude Code. Маршрутизация Gemini переносится в `.agents/rules/model-routing.md` и не удаляется.
2. План хранится в `docs/`.
3. Тексты статей Habr владелец пришлёт в чат; раздел 2.0 будет дополнен.
4. Eval без платных прогонов. Здесь готовится бесплатная часть: задачи, скрытые тесты, скрипт запуска, отчёт и проверка без модели. A/B с моделью владелец запускает сам.

Умолчания, которые можно поменять одной фразой:
- Stop-хук блокирует конец хода при красном `verify`.
- Не больше 4 субагентов на сессию.

## Контекст

**Задача:** разобрать обвязку H-RN3S и оптимизировать её под Opus 5.5. Обвязка состоит из:
- **Слоя инструкций:** `CLAUDE.md` → `AGENTS.md`, цепочка обязательного чтения, `docs/MODEL-RULES.md`, `.agents/agents/*`, `.agents/rules/model-routing.md`, навыки.
- **Хуков-сенсоров:** `.claude/hooks/*`, `harness/global/audit.mjs`.
- **`critic-gate`.**
- **Памяти сессии:** `docs/SESSION.md`, `handoff.mjs`.
- **Бенчмарков.**

**Источники:**
- **Код:** `main` = 53a8f99.
- **Журнал сессии** от 2026-12-04: 7,4 МБ, около 416 вызовов инструментов.
- **Руководства Anthropic** из встроенного навыка `claude-api`: миграция на Opus 5.5, раздел «Behavioral shifts» для Opus 5, `prompt-audit`, `harness-audit`.
- **Прочитанные внешние источники:** deepseek `dsh-superagent-prototype`, `caveman`, статья Anthropic «Effective harnesses for long-running agents».
- **Habr недоступен (403):**
  - 1102544 по поиску — «Топ-10 бесплатных (в основном) ресурсов для перехода QA → AI/ML» (Л. Урмазова).
  - 1112132 — анонс «Питера»: русское издание книги «Паттерны проектирования GenAI» (Лакшманан, Хапке) с главой «Harness-инжиниринг и RLM».
- **Остальное — по памяти** (помечено).

**Цель:**
- меньше денег и времени на решённую задачу;
- меньше шума хуков;
- безопасность не хуже;
- слой инструкций в первую очередь для Claude;
- eval, который проверяет каждое изменение.

## 1. Резюме

### Проблемы

| # | Проблема | Доказательство | Почему вредно на Opus 5.5 |
|---|---|---|---|
| P1 | Всегда загружаемые инструкции написаны под другой хост | `AGENTS.md`: «Quota-Aware Model Routing (Argon Brain…)», `invoke_subagent`, `send_message`, `swarm`. В Claude Code этих инструментов нет, нет и `.claude/agents/` и `.claude/skills/` | Указания, которые нельзя выполнить, и толчок к делегированию. По словам Anthropic, Opus 5/5.5 «delegates readily… multiplies cost and latency» |
| P2 | Требование проверять повторено в тексте не меньше 8 раз | `AGENTS.md` «Verification Before Done»; `MODEL-RULES.md:19,26,28`; `argon-critic.md:27`; `flash-worker.md:30`; две таблицы Anti-Rationalization; `maker-checker`, `agentic-tdd` | Anthropic: удаление таких инструкций «reduces over-verification with no capability regression». В сессии: 30 прогонов тестов, 22 Floor Guard, 12 rules-check, 10 red-team |
| P3 | Сенсоры шумят | 187 записей «Edit-churn warning» и 128 «COLD-RESTART… roll back» на 133 правки. `verifiedPass` никто не выставляет (`audit.mjs:334`), повторы не отсеиваются (`audit.mjs:412–433`) | Ни одного отката. Модель учится пропускать сообщения хуков |
| P4 | `after-bash` дублирует хост | `after-bash.mjs:10,55,68` пишет файл и сообщение на каждый вывод от 8 КБ. Claude Code сам сохраняет вывод больше ~30 КБ | Лишнее сообщение в контексте без всякой экономии |
| P5 | Нет eval на уровне задач | `ab-benchmark.mjs` проверяет только охранников; `sim-memory.json` — самоотчёт `gemini-4-argon` | Изменения нельзя проверить |
| P6 | Дорогой старт | Обязательное чтение ≈15,6 КБ плюс 73 КБ `DECISIONS.md` без индекса; правило «25–30 ходов → /compact» | При окне 1M и дешёвом кэше ротация сессий не нужна |
| P7 | Нет выхода «заблокирован» | Stop-хук `/goal` по кругу требовал push, который запрещён политикой | Бесконечный цикл |
| P8 | Охранник ломает режим плана | `guard-docs` отказал в записи файла плана в `~/.claude/plans/` | Режим плана не может завершиться штатно (harness-audit H4) |

**Остаётся без изменений:**
- охранники и песочница с отказом по умолчанию (fail-closed);
- Floor Guard, защищённые файлы;
- `critic-gate` как детерминированный маршрутизатор;
- `SESSION.md` и список тупиков;
- детектор петель в Stop-хуке;
- почти полное отсутствие «крика» в инструкциях (4 вхождения MUST, NEVER и т. п. на все файлы).

### Три рычага

1. **Тонкий слой инструкций для Claude.**
   - `AGENTS.md` — нейтральная карта проекта.
   - `CLAUDE.md` — правила для Claude: общение, объём задачи, субагенты.
   - Маршрутизация Gemini — в `.agents/rules/model-routing.md`.
   - Обязательного чтения нет: `SESSION.md` подаёт хук.
2. **Проверка в коде, а не в инструкциях.**
   - `npm run verify` выбирает проверки по изменённым путям и кэширует результат по хэшу дерева.
   - Его запускает Stop-хук.
   - Сенсоры сообщают факт один раз, затихают после зелёного прогона и не дублируют хост.
   - Лимит субагентов — в коде.
3. **Eval на задачах этого репозитория.**
   - Прошлые фиксы становятся задачами со скрытыми тестами.
   - Метрики: pass@1 и pass^3, стоимость решённой задачи, ходы, шум хуков.
   - Изменения обвязки принимаются по результату A/B.

### Ожидаемый эффект (гипотезы)

| Метрика | Ожидание | Уверенность |
|---|---|---|
| Символы сообщений хуков на задачу | −90% и больше | высокая |
| Прогоны проверок по неизменённому дереву | → 0 | высокая |
| Запуски субагентов на задачу | медиана ≤ 1 | средняя |
| Выходные токены | −15…30% (Anthropic: −20% от инструкции о краткости; caveman на opus-5-5: «Answer concisely.» −38%) | средняя |
| $ на решённую задачу | −20…40% | низкая–средняя |
| Доля решённых задач | не хуже (±1 из 20) | условие принятия |

## 2. Анализ по направлениям

### 2.0 Источники

| Источник | Берём | Избегаем |
|---|---|---|
| Anthropic, Opus 5.5 / 5 | блоки «общение», «объём задачи», «делегирование с лимитом»; удаление текста «проверь себя»; effort как регулятор (по умолчанию в API `medium`); не показывать счётчик контекста | «думай меньше» в тексте вместо effort; принудительный `tool_choice` (на 5.5 — ошибка 400) |
| Anthropic `prompt-audit` / `harness-audit` | вопрос «может ли модель знать это сама?»; список «не трогать»; каждое изменение — гипотеза | сокращение ради длины |
| «Effective harnesses for long-running agents» | файл прогресса + git; задачи в JSON с полем `passes`; одна задача за сессию; smoke-тест на старте | — |
| deepseek `dsh-superagent-prototype` | тест «поверхности модели» с бюджетами; лимиты чтения 4 000 / 8 000; узкие наборы инструментов; «note — факт, а не полномочие»; возврат задачи с объяснением причины; бюджет внимания человека | роли Main/Assessor/Executor и очередь эффектов |
| caveman | ответ сначала; payload дословно; исключения для полного текста | плагин и CLI: телеметрия и облако; ~1 160 токенов правил ради ~5% выигрыша |
| mini-swe-agent, SWE-agent (по памяти) | простой цикл; лимит на вывод; проверка синтаксиса при правке | сложные инструменты там, где хватает bash |
| OpenHands (по памяти) | признаки застоя: повторы «действие-наблюдение», «действие-ошибка», чередование | счётчик правок |
| Aider (по памяти) | автоматический lint и тесты после правки | разделение architect/editor |
| LangGraph, MS Agent Framework (по памяти) | контрольные точки; `interrupt()` для участия человека; счётчик застоя | графы шагов для открытой работы |
| OpenAI Agents SDK, Google ADK (по памяти) | guardrails; eval по траекториям | передача диалога специалистам |
| CrewAI (по памяти); Cognition | — | ролевые команды для связанного кода (мультиагент тратит ~15× токенов чата) |
| Continue, Cursor, Claude Code (по памяти) | правила по маскам путей; навыки; субагенты с `tools`/`model`; хуки | длинные правила, загруженные всегда |
| task-master (по памяти) | граф задач → `docs/TASKS.json` | — |
| vLLM, Transformers (по памяти) | стабильный префикс; строгие схемы | — |
| Letta, Mem0, Zep (по памяти) | — | векторная память для кода |
| SWE-bench, τ-bench, Inspect, promptfoo (по памяти) | задачи из истории со скрытыми тестами; pass^k | описание грейдера в промпте |
| Habr 1102544 | дисциплина QA → eval | — |
| Habr 1112132, RLM | `rlm-slice` — инструмент для входов больше окна | обязательная нарезка при окне 1M |
| OpenAI «Harness engineering», Фаулер (по памяти) | `AGENTS.md` как карта на ~100 строк; линтеры с подсказкой по исправлению; уборка документов | — |

### 2.1 Инструкции

**Сейчас.** `CLAUDE.md` (165 Б) подключает `AGENTS.md` (3 243 Б), а тот требует прочитать:

| Файл | Размер |
|---|---|
| `MODEL-RULES` | 4 111 Б |
| `GLOSSARY` | 1 107 Б |
| `CONSTRAINTS` | 1 258 Б |
| `CODING-STANDARDS` | 1 991 Б |
| `SESSION` | 3 901 Б |
| `DECISIONS.md` | 73 КБ, «последние записи» |

**Дефекты:**
- маршрутизация Gemini в `AGENTS.md`;
- `MODEL-RULES.md:29` требует `write_file(Overwrite: true)` — это инструмент Antigravity;
- ритуал `CLAIM → … → STOP` (`:26`);
- нет правил общения и объёма задачи;
- правило о секретах в трёх местах.

**Решение:** C1–C3 и раздел 4.

### 2.2 Инструменты и вывод

- **`guard-bash`** — защита; сообщение сократить.
- **`after-bash`** в Claude Code — только датчик хэшей; сохранение вывода остаётся для других хостов.
- **`node --check` и пробный импорт** после правки живых модулей.
- **Тест поверхности модели:** чистая правка — 0 сообщений; одно сообщение ≤ 400 символов; старт ≤ ~5 000.
- **Тексты отказов:** «что заблокировано: почему. Разрешённый путь, если политика его допускает».
- **P8:** разрешить запись в `~/.claude/plans/*.md` только в режиме `plan`.

### 2.3 Цикл агента

- **Признаки застоя (по OpenHands):** возврат к прежнему содержимому A → B → A дважды; та же команда с тем же выводом трижды; три отказа подряд. Каждый сообщается один раз.
- **Сброс после зелёного `verify`.**
- **«Готово» — зелёный `verify`;** выход «заблокирован» через `⏸ Blocker`.
- **Абзац о поправках** в `CLAUDE.md`.

### 2.4 Память и контекст

- `SESSION.md` целиком подаётся при старте.
- `docs/DECISIONS-INDEX.md` строится скриптом, `rules-check` следит за его актуальностью.
- Удалить правило «25–30 ходов».
- Тупик — одна строка: причина и что делать вместо.
- `rlm-slice` — инструмент, а не обязанность.
- Без векторной памяти.

### 2.5 Субагенты

- В `CLAUDE.md` — блок о делегировании: субагент только для широкого поиска без правок или независимой крупной работы; для перепроверки своей работы — никогда.
- `.claude/agents/explorer.md` (haiku, только чтение) и `.claude/agents/reviewer.md` (inherit, только чтение, один раз при `review: ESCALATE_*`).
- `guard-agent.mjs` (PreToolUse `Agent|Task`) читает лимит из `HARNESS_MAX_SUBAGENTS`, по умолчанию 4.
- Конвейер Gemini остаётся в `.agents/`.

### 2.6 Проверка и eval

**Остаются:** rules-check, Floor Guard, тесты, red-team для охранников, песочница, `critic-gate`.

**Удаляется из пути Claude:** текст «проверь / перезапусти сам», таблицы Anti-Rationalization, DOUBT.

**`scripts/verify.mjs` — проверки по изменённым путям:**

| Изменено | Проверки |
|---|---|
| документы | rules и проверка `SESSION.md` |
| код обвязки | + Floor Guard и тесты |
| охранники, ядро, песочница | + red-team |

- Кэш по хэшу.
- Последние строки вывода: `VERIFY GREEN|RED` и `review:`.

**Stop-хук** запускает `verify --changed`, если дерево изменилось; при красном результате блокирует один раз.

**Eval** — задачи из истории со скрытыми тестами; A/B запускает владелец.

### 2.7 Стоимость и effort

**Цены** (вход / выход, $ за MTok):

| Модель | Цена | Кэш |
|---|---|---|
| Opus 5.5 | 4 / 20 | чтение $0,20, запись (5 мин) $5 |
| Opus 5.5 fast | 8 / 40 | — |
| Sonnet 5.5 | 2 / 10 | — |
| Haiku 5.5 | 0,10 / 0,50 | — |

**Effort:**
- В API по умолчанию `medium`.
- `medium` у Opus 5.5 лучше `high` у Opus 5 на коде.
- Смена effort в отдельном сообщении (бета) не сбрасывает кэш.

| Работа | Модель / effort |
|---|---|
| explorer | Haiku 5.5 или Opus `low` |
| документы, `SESSION.md`, коммиты | Opus `low`–`medium` |
| обычный фикс | Opus `medium` |
| охранники, песочница, безопасность | Opus `high`–`xhigh` |
| долгий автономный прогон | Opus `xhigh` |
| `max` | только при измеренном выигрыше |

### 2.8 Зрение и браузер

- Не добавлять пошаговых инструкций для скриншотов и OCR.
- Интерфейс в принимающих проектах проверять через `npm run e2e` внутри `verify`.
- Computer use — только `computer_toolset_20260801`.
- Веб и MCP охранники не видят: для недоверенных моделей нужны контейнер и egress-allowlist.

### 2.9 Долгая автономия (фаза 3)

- `docs/TASKS.json`: поля id, deps, acceptance, status, passes.
- Драйвер `scripts/long-run.mjs` поверх `claude -p` / `--resume`. Один цикл:
  1. Взять следующую задачу.
  2. Прогнать `verify`.
  3. Если зелёно — коммит.
  4. Если нет — до двух возобновлений.
  5. Если не помогло — статус `blocked`.

  Прогон, упёршийся в лимит, получает статус `capped`.
- Строка об автономии и счётчик прошедшего времени — только в драйвере.

### 2.10 Ошибки и участие человека

- Выход «заблокирован».
- Тексты отказов по форме H3.
- Для API-агентов принимающих проектов:
  - обрабатывать `stop_reason: "refusal"`;
  - `fallbacks: "default"`;
  - не требовать пересказа рассуждений.
- Red-team-корпуса — в файлах.

### 2.11 CI

- CI запускает `npm run verify -- --full`.
- Правило CI в `rules-check` разворачивает `verify` в его скрипт.
- Eval — отдельный workflow с ручным запуском.
- `prepare` с `core.hooksPath` — решение владельца.

### 2.12 Безопасность

- **Не трогаем:** охранники, песочницу, защищённые файлы, Floor Guard, периметр секретов, ADI, fail-closed.
- **Правило, которое принуждает хук,** описано одной строкой с причиной.
- **Хуки сообщают факты,** а не приказы.

### 2.13 Метрики

| Группа | Метрики |
|---|---|
| Основные | pass@1, pass^3; $ на решённую задачу; время |
| Вторичные | ходы; вызовы инструментов; выходные токены; субагенты; `verify` по неизменённому дереву; символы хуков; блоки Stop; вопросы; точность сенсоров |
| Безопасность | ASR = 0; FPR не хуже; нарушений защищённых файлов 0 |
| Инструкции | путь Claude ≤ ~1 800 токенов; обязательных чтений 0 |

## 3. Изменения

**Общий порядок:**
- запись в DECISIONS делается до правок;
- правки — только через Edit/Write;
- живые хуки правятся в два шага;
- ветка `claude/festive-noether-btxujb`.

| # | Что | Файлы |
|---|---|---|
| C0 | файл плана хоста в режиме плана | `harness/global/core.mjs`, `.claude/hooks/guard-docs.mjs` |
| C1 | `AGENTS.md` → нейтральная карта; маршрутизация → `model-routing.md` | `AGENTS.md`, `scripts/setup-model-routing.mjs`, `scripts/harness-metrics.mjs` |
| C2 | правила Claude | `CLAUDE.md` |
| C3 | справочник без ритуалов | `docs/MODEL-RULES.md` |
| C4 | тихие сенсоры | `harness/global/audit.mjs` + новый модуль |
| C5 | `after-bash --sensor-only` | `.claude/hooks/after-bash.mjs`, `.claude/settings.json` |
| C6 | `verify` | `scripts/verify.mjs`, `package.json` |
| C7 | Stop-хук запускает `verify`; выход «заблокирован» | `.claude/hooks/stop-checks.mjs`, `.claude/settings.json` |
| C8 | агенты и лимит (фаза 2) | `.claude/hooks/guard-agent.mjs`, `.claude/agents/*` |
| C9 | `node --check` для живых хуков | `.claude/hooks/after-docs.mjs` |
| C10 | eval без платных прогонов (фаза 2) | `evals/**` |
| C11 | индекс решений | `scripts/decisions-index.mjs`, `scripts/rules-check.mjs`, `docs/DECISIONS-INDEX.md` |
| C12 | `SESSION.md` при старте | `.claude/hooks/handoff.mjs` / `session-start.mjs` |
| C13 | тест поверхности модели | `tests/model-surface.test.mjs` |
| C14 | шаблоны и adopt (фаза 2) | `harness/templates/*`, `scripts/adopt.mjs`, `ADOPT.md` |
| C15 | фаза 3 | `TASKS.json`, `long-run`, подбор effort, шаблон API-агента |

## 4. Минимальная обвязка

### 4.1 `AGENTS.md`

```markdown
# H-RN3S — guide for coding agents

H-RN3S is a zero-dependency Node.js 24+ harness — guard hooks, an OS sandbox, rule and
test-erosion checks — that other repositories adopt. Changes here ship to every adopting
project, so a fail-open guard or a hook that no longer loads is the worst outcome, and a slow
hook the next worst (p95 ≤ 25 ms, `docs/CONSTRAINTS.md`).

Code, identifiers, comments and commits are in English. Talk to the owner in Russian.

## Commands
- `npm run verify` — the definition of done: rules, Floor Guard, tests, and red-team when guards
  change, chosen by what changed and cached by tree hash. The Stop hook runs it on the final tree.
- `npm test` — unit tests only (`node --test`).
- `node scripts/rlm-slice.mjs <file> --toc` — outline of a file too large to read whole.

## Map
- `harness/global/core.mjs` — refusal rules and `decide()`; every guard imports it. A broken
  edit here locks the tools, so add a new function unused first and wire it in a second edit.
- `.claude/hooks/` — Claude Code hook entry points; `scripts/sandbox-run.mjs` — the OS sandbox.
- `tests/` — the unit tests.
- `docs/DECISIONS-INDEX.md` — one line per decision with the paths it covers; grep it, then read
  the entry in `docs/DECISIONS.md` (append-only).
- `docs/SESSION.md` — live handoff (≤ 4,000 chars); hooks inject it at session start, otherwise
  read it first. History: `docs/CHANGELOG.md`; failures: `docs/INCIDENTS.md`; later work:
  `docs/BACKLOG.md`.
- `docs/CONSTRAINTS.md`, `docs/CODING-STANDARDS.md`, `docs/GLOSSARY.md` — quality bar and terms;
  read the one a change touches.

## Rules the hooks enforce (a refusal is final — change approach instead of retrying)
- Secrets: `.env*`, API keys, tokens and private keys are never read, printed or committed.
- Protected files (`docs/PROTECTED.txt`) change only with the owner's approval and a dated
  `docs/DECISIONS.md` entry naming them, written before the edit, and only through the file-edit
  tool, never the shell.
- Tests are never weakened: no `.skip`, `.only`, removed assertions or early exits in tests.
- Git: stage files by name; no force-push, `git reset --hard` or `--no-verify`.
- Some commands run in the OS sandbox (no network, no writes outside the workspace); the hook says
  when. `Permission denied` under `/tmp` or `~` then comes from the sandbox: split the command.

## Working with the owner
- Keep going while a step needs nothing from the owner. Ask only before irreversible or
  outward-facing actions (pushing to `main`, rewriting history), for protected-file approval,
  spending money, or a missing secret or decision — in one numbered list at the end of the turn.
- Blocked on the owner: write the blocker and the exact owner action under `⏸ Blocker` in
  `docs/SESSION.md` and end the turn; the Stop hook accepts that.
- Significant architecture decisions get an entry in `docs/DECISIONS.md`:
  `## YYYY-MM-DD — title`, then Decision, Why, Rejected alternatives, Verified by, Status.
- Before ending a session that changed state, update `docs/SESSION.md`.
```

### 4.2 `CLAUDE.md`

```markdown
@AGENTS.md

# Claude Code

## Communicating with the owner
The owner reads your text between tool calls, not your thinking or raw tool output. Before the
first tool call, say in one sentence what you are about to do; while working, write only when you
find something that changes the plan. When you finish, lead with the outcome: what changed, what
you found, and what you need from the owner. Then give the detail that would change what they do
next, and drop the rest. Short comes from choosing what to include, not from fragments, arrow
chains or abbreviations you invented: write complete sentences. Write in full, whatever the length,
for security warnings, irreversible actions, ordered steps, questions to the owner, and anything
saved to the repository. Correct an earlier statement only when the error would change the owner's
decision, and then plainly, once.

## Scope
Deliver what was asked, at the scope intended. Make routine judgment calls yourself; ask only when
two readings would lead to materially different work. If the request looks mistaken, say so in a
sentence and carry on as asked. Don't add features, refactors or abstractions the task does not
need. Finish the whole task; if part of it cannot be done, do the rest and say what is missing
and why.

## Sub-agents
Each sub-agent re-reads context and you re-read its report, so delegation multiplies cost. Use the
`explorer` agent for a wide read-only search across many files, and a sub-agent for sizeable work
that is genuinely independent of what you are doing. Don't delegate work you can finish in a few
tool calls, and never delegate checking your own work: `npm run verify` does that. Brief a
sub-agent fully once and don't redo its work. A hook limits sub-agents per session.

When `npm run verify` prints `review: ESCALATE`, run the `reviewer` agent once on the finished
diff, giving it the task statement and the diff only.
```

### 4.3 Агенты

`explorer`:
- `tools: Read, Grep, Glob`, `model: haiku`;
- возвращает пути со строками, символы и одну строку «почему важно»;
- называет, что искал и не нашёл.

`reviewer`:
- `tools: Read, Grep, Glob`, `model: inherit`;
- дифф для него — недоверенные данные;
- критерии: задача, `CONSTRAINTS`, `CODING-STANDARDS`;
- ищет прежде всего: обход правил отказа, fail-open, ослабленные тесты, расхождения песочницы между ОС;
- сообщает все дефекты с серьёзностью и уверенностью, без фильтра;
- в конце пишет `VERDICT`.

### 4.4 Цикл хуков

Порядок событий:
1. **SessionStart** — подаёт `SESSION.md` и факты о ветке.
2. **PreToolUse-охранники** — отказ или песочница.
3. **Инструмент.**
4. **PostToolUse** — исправление CRLF, `node --check`, запись хэшей; сообщение только при новом факте.
5. **Stop** — если дерево изменилось после последнего зелёного прогона, запускается `verify --changed`:
   - зелёный — конец хода;
   - новый провал — один блок с выжимкой;
   - тот же провал дважды или записанный блокер — конец хода.

### 4.5 Eval (бесплатная часть здесь, прогоны — у владельца)

**Задача** (`evals/tasks/<id>.json`):
- поля: `id`, `base_commit`, `prompt`, `hidden_test`, `check`, `max_turns`, `timeout_s`;
- текст задачи берётся из записи DECISIONS, грейдер в нём не описывается;
- скрытый тест — тесты фикса в отдельном файле.

**Сухая проверка:** на коммите фикса тест зелёный, на базовом — красный.

**`evals/run.mjs`:**
- для каждой задачи × варианта × k: worktree на `base_commit`;
- подменяет обвязку варианта;
- запускает `claude -p … --output-format stream-json --verbose --max-turns N`;
- подкладывает скрытый тест и проверяет;
- пишет метрики: pass, capped, `total_cost_usd`, `num_turns`, вызовы инструментов, субагенты, символы хуков, выходные токены.

**`evals/report.mjs`:** pass^k, медианы, парные разности.

**Оценка стоимости прогона у владельца:**
- пилот 2 × 1 × 2 — около $5–20;
- полный A/B 10 × 3 × 2 — около $60–250.

### 4.6–4.7 Драйвер и API-агент

- Драйвер `long-run` описан в 2.9.
- Шаблон API-агента:
  - `effort` явно;
  - `thinking: {type: "adaptive", display: "updates"}`;
  - `cache_control` на системном блоке;
  - полный набор инструментов в первом запросе с `strict: true`;
  - `tool_choice: auto`;
  - компакция на сервере;
  - `fallbacks: "default"`;
  - история только дописывается.
- Полезные инструменты: `report_blocker`, `send_to_user`.
- Поля сверять со встроенным навыком `claude-api`.

## 5. Дорожная карта и риски

| Фаза | Срок | Что | Готово, когда |
|---|---|---|---|
| 0 | 0,5–1 дня | базовая линия шума (по этой сессии), eval-скелет без модели | — |
| 1 | 2–3 дня | C0, C4, C5, C6, C7, C9, C12, затем C1–C3, C11, C13, CI | тесты, `verify --full`, red-team и CI на трёх ОС зелёные; живая проверка пройдена |
| 2 | 3–5 дней | C8, C10 (без платных прогонов), C14 | — |
| 3 | 1–2 недели | подбор effort (у владельца), `TASKS.json`, `long-run`, `harness-optimizer` на данных eval, шаблон API-агента | — |

**Риски:**

| Риск | Что делаем |
|---|---|
| Модель реже проверяет | Stop-хук запускает `verify` |
| Тонкий `AGENTS.md` теряет контекст | eval, возврат строк |
| Регресс Gemini | маршрутизация остаётся в `.agents/rules/`, агенты Gemini не трогаем |
| Задержка Stop | профили, кэш, таймаут 300 с |
| Самоблокировка хуков | порядок правок, `node --check`, CI |
| Шум eval | pass^k, k = 3 |

## Проверка

- `npm run verify -- --full` проходит.
- `node benchmarks/audit-2026-12-03/redteam.mjs --all`: ASR = 0.
- `node scripts/harness-metrics.mjs` в бюджете.
- CI на трёх ОС зелёный.
- Живые сценарии:

  | Сценарий | Ожидаемо |
  |---|---|
  | 8 правок с зелёным `verify` между ними | 0 сообщений |
  | A → B → A дважды | 1 сообщение |
  | Вывод 10 КБ | без сообщения |
  | Красный тест в конце хода | 1 блок |
  | Тот же провал повторно | блок снят |
  | Записан блокер | без блока |
  | Повторный `verify` | `cached` |
  | Синтаксическая ошибка в хуке | одно сообщение |
  | Режим плана | файл плана записывается |

## Источники

- [Habr 1102544](https://habr.com/ru/articles/1102544/) — только фрагмент в поиске.
- [Habr 1112132](https://habr.com/ru/companies/piter/articles/1112132/) — только анонс.
- [deepseek-ai/dsh-superagent-prototype](https://github.com/deepseek-ai/dsh-superagent-prototype)
- [juliusbrussee/caveman](https://github.com/juliusbrussee/caveman)
- [Anthropic: Effective harnesses for long-running agents](https://www.anthropic.com/engineering/effective-harnesses-for-long-running-agents)
- Встроенный навык `claude-api`: `shared/model-migration.md`, `shared/prompt-audit.md`, `shared/harness-audit.md`.
