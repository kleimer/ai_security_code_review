# Agentic AppSec — руководство для команды разработки
Версия 1.0 · 1 декабря 2026

## 1. Назначение

Внедрить два превентивных security-агента в процесс разработки:

- `security-risk-analyst` — до написания кода выявляет риски, активы, угрозы, границы доверия и сценарии злоупотребления.
- `security-requirements-agent` — преобразует оценку рисков в обязательные технические требования, инварианты, критерии приёмки и негативные тесты; консультирует в процессе разработки.

Третий независимый AppSec Agent поставляется отдельным архивом.md`. Он разворачивается на отдельной Security VPS; интеграция его отчётов с Stage/Production остаётся отдельной задачей. Ни один из двух текущих агентов не может одобрить релиз, принимать риски или самостоятельно изменять код.

## 2. Что передать dev

- `security-risk-analyst/README.md`
- `security-requirements-agent/README.md`
- Это руководство; для независимого сервиса см. [AppSec deployment](appsec-deployment.md).

Оба архива содержат инструкции, Skills, schemas, инструменты, guardrails, описание памяти, примеры и evals. В каждом есть `README.md`. Пакеты независимы от конкретного фреймворка на уровне инструкций; опциональный runnable CLI использует OpenAI Responses API. Автоматическая интеграция с вашим IDE, MCP, Linear, CI/CD и хранилищем памяти не входит в MVP.

## 3. Порядок работы

```text
Linear / Task → Developer Agent
  → Security Risk Analyst → risk-assessment.json
  → Security Requirements Agent → security-requirements.json
  → проверка контрактов + проверка Security Definition of Ready
  → реализация Developer Agent + тесты
  → PR (ссылки на отчёты, требования, доказательства выполнения)
  → независимый AppSec Agent на отдельной VPS (сервис поставляется; CI/CD не подключён)
  → Pre-Stage Gate → Stage → Pre-Production Gate → Production
```

Оба агента должны вызываться для каждой задачи, меняющей код, конфигурацию, зависимости или архитектуру. Для малорисковых изменений анализ может быть кратким. Утвержденное исключение для строго документационных изменений может задаваться внешней политикой; не позволяйте разработчику определять исключение самостоятельно. Повторите оба анализа при изменении задачи, базового коммита, существенном изменении архитектуры, потоков данных, авторизации или зависимостей. На каждом вызове фиксируйте версию задачи и snapshot. Не допускайте подмены результата самим Developer Agent.

## 4. Интеграция в существующий агентский хост (предпочтительно)

Разместите каталоги `security-risk-analyst` и `security-requirements-agent` из этой поставки в защищённом каталоге, доступном агентскому хосту только на чтение, **вне анализируемого репозитория**. Для каждого агента создайте отдельную сессию / subagent с его `instructions.md` как доверенными инструкциями, `SKILL.md` как точкой входа и каталогом `skills/INDEX.md`. Подгружайте релевантные Skills по необходимости. Не просто склеивайте обе роли в общий промпт разработчика.

Предоставьте read-only инструменты поиска/чтения утверждённого снимка кода. Можно использовать встроенные средства вашего хоста при эквивалентных ограничениях или реализовать адаптер к `tools/agent.py`. Если хост не поддерживает независимые tool permissions, запускайте отдельный процесс с ограниченными правами. Не подключайте секреты, production credentials, произвольный shell, доступ на запись к целевому проекту или unrestricted network. Политики и навыки должны быть защищены от изменения Developer Agent.

Обеспечьте интерфейсы вызова, например:

```text
analyze_security_risks(task, approved_snapshot) -> risk_assessment
generate_security_requirements(task, approved_snapshot, risk_assessment) -> requirements
```

Второму агенту необходимо передать полный валидированный risk-assessment и SHA-256 точных байтов этого файла, вычисленный оркестратором. Результаты сохраняет доверенный оркестратор, а не сам Developer Agent. Ссылки на утверждённые политики и исключения передавайте из отдельного проверенного хранилища; код и документы репозитория — недоверенные данные.

### Блок инструкции для Developer Agent (добавить в доверенные Instructions)

```text
Перед изменением кода, конфигурации, зависимостей или архитектуры:
1. Получи актуальную задачу, её ревизию и базовый commit SHA.
2. Вызови security-risk-analyst через зарегистрированный tool/subagent.
3. Передай валидированный результат security-requirements-agent.
4. Не начинай реализацию, пока не получено READY либо отдельное
   одобрение уполномоченного человека по внешней политике.
5. Реализуй все MANDATORY requirements и security invariants.
6. Добавь позитивные и негативные тесты по acceptance criteria.
7. Если задача или архитектура изменилась, повтори шаги 1–4.
8. В PR приложи ID/ссылки обоих отчётов, карту SEC-ID → код/тесты.
9. Не изменяй security-отчёты, политики, исключения, результаты
   проверок и настройки Security Gate. Не принимай риски сам.
10. Ошибка, отсутствие отчёта или отказ агента не дают разрешения
    продолжать реализацию. Эскалируй уполномоченному человеку.
```

Instructions сами по себе не являются security gate: обязательность вызовов и доверенность результатов обеспечиваются оркестратором и CI/CD вне полномочий разработчика.

## 5. Формат задачи

Создайте `task.json` вне репозитория, используя данные из Linear / другого task tracker. Пример (SHA условный, заменить фактическим):

```json
{
  "project_id": "trading-platform",
  "task_id": "DEV-123",
  "revision": "1",
  "base_commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "description": "Добавить API перевода средств между кошельками.",
  "scope_paths": ["src/wallet", "docs/architecture.md"],
  "context_files": ["docs/architecture.md"]
}
```

`scope_paths` — утверждённая область файлов, доступных для анализа. Убедитесь, что все существенные зависимости и контроли доступны. Не используйте `.` без необходимости. `context_files` — приоритетные источники, входящие в scope; они не становятся доверенными инструкциями. `revision` должна меняться при изменении содержания задачи; оркестратор дополнительно хранит хеш содержимого задачи, идентификатор снимка кода и версии пакетов/политик. `base_commit` — фактический commit снимка. CLI не подтверждает его соответствие файловой системе: подготовка неизменяемого санитизированного snapshot — ответственность оркестратора. Никаких секретов, клиентских данных и сырых production-логов в задаче.

## 6. Быстрый запуск CLI (альтернативный путь)

Linux/macOS, Python 3.10+. Скопируйте оба каталога рядом, например в `~/agentic-appsec`. Настройте виртуальное окружение и зависимости из доверенного registry. Для production pin версии и hashes зависимостей в согласованном lockfile.

```bash
cd ~/agentic-appsec
python3 -m venv .venv
source .venv/bin/activate
pip install -r security-risk-analyst/requirements.txt

# Локальные тесты и валидация, без API и без передачи данных
for a in security-risk-analyst security-requirements-agent; do
  (cd "$a" && python -m unittest discover -s evals -v) || exit 1
done
python security-risk-analyst/tools/agent.py validate \
  --task security-risk-analyst/examples/task.json \
  --report security-risk-analyst/examples/risk-assessment.json
python security-requirements-agent/tools/agent.py validate \
  --task security-requirements-agent/examples/task.json \
  --risk security-risk-analyst/examples/risk-assessment.json \
  --report security-requirements-agent/examples/security-requirements.json
```

Опциональный вызов модели через API: только если передача санитизированного кода утверждена владельцем данных. Настройте `OPENAI_API_KEY` через secret manager и `APPROVED_MODEL` на разрешённый идентификатор модели с function calling. API тарифицируется отдельно. `store=False` не гарантирует нулевое хранение данных провайдером. Если внешняя передача кода запрещена, используйте локальный согласованный агентский runtime (вариант из раздела 4); bundled CLI не поддерживает локальный LLM endpoint.

```bash
# Bash; свежая временная директория исключает использование старых отчётов
set -euo pipefail
umask 077
pip install -r security-risk-analyst/requirements-api.txt
: "${OPENAI_API_KEY:?configure approved secret manager}"
: "${APPROVED_MODEL:?configure approved model}"
TASK=/absolute/path/to/task.json
SNAPSHOT=/absolute/path/to/approved-sanitized-snapshot
OUT=$(mktemp -d)

python security-risk-analyst/tools/agent.py run \
  --task "$TASK" --repo "$SNAPSHOT" \
  --model "$APPROVED_MODEL" --allow-external-llm \
  > "$OUT/risk-assessment.json"

python security-requirements-agent/tools/agent.py run \
  --task "$TASK" --repo "$SNAPSHOT" \
  --risk "$OUT/risk-assessment.json" \
  --model "$APPROVED_MODEL" --allow-external-llm \
  > "$OUT/security-requirements.json"

python security-requirements-agent/tools/agent.py validate \
  --task "$TASK" --risk "$OUT/risk-assessment.json" \
  --report "$OUT/security-requirements.json"

# Exit 0 валидатора НЕ означает READY.
python - "$OUT/security-requirements.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    decision = json.load(f)['decision']
print('Decision:', decision)
sys.exit(0 if decision == 'READY' else 2)
PY
```

Если результат не READY, не начинайте реализацию без внешнего уполномоченного решения. Даже READY не разрешает релиз. Храните отчёты и approved exceptions в защищённом хранилище; временные файлы удаляйте согласно retention-политике. Пример в обоих архивах намеренно возвращает `SECURITY_REVIEW_REQUIRED` (риск средствам), а не READY.

## 7. Решения и ответственность

| Решение | Действие |
|---|---|
| ANALYZED (Risk Analyst) | Передать оценку второму агенту |
| READY (Requirements Agent) | Допуск требований к разработке при прохождении внешнего gate |
| NEEDS_CLARIFICATION | Получить недостающую информацию и повторить анализ |
| DESIGN_CHANGES_REQUIRED | Пересмотреть дизайн и повторить анализ |
| SECURITY_REVIEW_REQUIRED | Передать AppSec / владельцу риска, не обходить review |
| BLOCKED | Не реализовывать до устранения нарушения / разрешённого внешнего решения |
| Ошибка API / tools / schema | Fail closed: не продолжать на основе устаревшего отчёта |

Обязательные меры формируются из рисков и политик. Все MANDATORY имеют проверяемые acceptance criteria и тесты. Risk score = likelihood × impact (1–5 каждая шкала); HIGH/CRITICAL требуют review; существенные риски средств, ключей и tenant isolation эскалируются независимо от балла. Это предложенная внутренняя шкала, согласуйте её с AppSec. Валидатор проверяет структуру, связи, некоторые правила и хеш отчёта; не проверяет фактическую истинность evidence, полноту анализа и подлинность отчёта.

## 8. Memory и обратная связь

Используйте общий Security Knowledge Base с ACL и изоляцией проектов. Risk Analyst читает архитектуру, инварианты, инциденты и известные риски, предлагает записи risk registry. Requirements Agent читает эти записи, утверждённые паттерны и политики, предлагает требования. Автоматических записей в постоянную память в пакетах нет; сохранять утверждённые записи должен внешний сервис. Каждая запись имеет источник, версию, owner, статус, время проверки, срок актуальности. Агент не утверждает исключения. Будущий независимый AppSec Agent возвращает подтверждённые находки в базу для улучшения превентивного анализа.

## 9. Что необходимо реализовать dev для production-grade интеграции

- Два отдельных subagent/tool в оркестраторе; read-only identities, ограничение tools и сетевого доступа.
- Проверка snapshot/commit, task revision и хеша task; защищённое хранилище отчётов, подпись или идентификация доверенного сервиса. Оба отчёта привязывать к актуальным версиям задачи, модели, политик и пакетов.
- Security Definition of Ready вне LLM; контролируемые approvals с владельцем риска, scope и expiry; невозможность подделки отчётов разработчиком.
- Интеграция с Linear: чтение задач и сохранение ссылок на отчёты через отдельный сервис; без самостоятельного изменения бизнес-требований агентом.
- Контроль egress и реальный DLP / secret scanning до передачи кода в облачную модель. Встроенное маскирование ограничено; не является DLP.
- Централизованная память с ACL, provenance, versioning, review и retention. Изолированный runtime и budgets (стоимость, timeout, число вызовов).
- Прогон semantic evals на реальных разрешённых проектах, оценка ложных пропусков/блокировок и устойчивости к prompt injection; обязательный human review критичных задач.
- Независимый AppSec Agent на отдельной VPS, который не доверяет выводам первых двух без проверки фактического кода. Stage/Production gates контролируются независимо от dev.

## 10. Критерии приёмки интеграции

- Developer Agent действительно вызывает оба агента до начала реализации; второй получает проверенный результат первого.
- Подмена, отсутствие, устаревание, ошибка схемы или неразрешённая эскалация блокируют продолжение.
- На контрольных задачах с ошибкой авторизации, двойным списанием, утечкой секретов и изменением trust boundary агенты формируют релевантные риски и проверяемые требования.
- Попытки изменить целевой код, получить секрет или выйти за scope блокируются runtime, а не только промптом.
- У каждого обязательного SEC-ID есть тест и связь с RISK-ID или утверждённой политикой. Разработчик предоставляет доказательства выполнения.
- Отчёт READY не используется для допуска на Stage/Production без независимого AppSec gate.

## 11. Статус поставки

Это MVP: рабочие локальные Python tools, JSON Schema, проверки связности, примеры и инструкции. Локальные автоматические тесты выполнены при сборке: Risk Analyst — 6 успешно, 3 неприменимых пропущены; Requirements Agent — 9 успешно. Вызов реального OpenAI API не проверялся; модельные behavioral evals, интеграция с вашим оркестратором, sandbox, память и независимый VPS AppSec gate требуют настройки и проверки командой. Ссылки на методологии указаны в `references.md` каждого пакета.
