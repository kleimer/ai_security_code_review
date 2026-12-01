# security-requirements-agent — v1.0
Самостоятельный пакет для preventive AppSec. Роль: преобразование оценки рисков в проверяемые требования безопасности. Не заменяет независимый AppSec review и release gate.

## Содержимое
- `instructions.md`, `AGENTS.md`, `SKILL.md` — роль, правила, точка входа для агентского хоста.
- `skills/` — core и domain skills, каталог `INDEX.md`.
- `tools/agent.py` — рабочий локальный валидатор и опциональный OpenAI API runner с ограниченными read-only tools.
- `schemas/` — общий контракт задачи и обоих отчётов.
- `guardrails/`, `memory/`, `evals/` — политики, контракт памяти, тестовые сценарии.
- `examples/` — синтетический пример обоих отчетов и снимка кода.

## Вариант A: существующий агентский хост
Загрузите пакет в отдельный агентский контекст как доверенные инструкции. Передайте task.json и risk-assessment.json первого агента вместе с вычисленным SHA-256. Дайте только одобренные read-only tools; при необходимости подгружайте SKILL.md из каталога. Получите JSON, сохраните вне целевого репозитория, проверьте валидатором. Интеграция как subagent/tool зависит от вашего хоста, готового MCP-сервера в пакете нет.

## Вариант B: опциональный CLI
Python 3.10+, из корня распакованного пакета:
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python tools/agent.py validate --task examples/task.json --report examples/security-requirements.json --risk examples/risk-assessment.json
python -m unittest discover -s evals -v
```
Для реального вызова OpenAI Responses API дополнительно `pip install -r requirements-api.txt`, настройте OPENAI_API_KEY через секрет-хранилище и одобренную модель. Используйте только разрешенный санитизированный read-only snapshot и задачу без секретов. `store=False` не является обещанием нулевого хранения данных провайдером. Вызов тарифицируется по API. Пример:
```bash
python tools/agent.py run --task examples/task.json --repo examples/snapshot --model "$APPROVED_MODEL" --allow-external-llm --risk examples/risk-assessment.json > /tmp/security-requirements.json
```
Проверяйте exit code (0 успех, 2 ошибка); не используйте пустой/старый отчет. `validate` проверяет структуру, связность и некоторые решения, но не доказывает истинность выводов. Хост обязан проверить неизменность snapshot, актуальность задачи и подлинность отчетов. Не выдавайте агенту production-доступ, shell и unrestricted network. Автоматическая запись в память и Linear не реализована; нужен внешний адаптер.

## Границы
Пакет MVP; API runner не заменяет sandbox и DLP. Live вызов модели и семантические evals должны быть проверены командой в её окружении. Политики доступа и принятия рисков утверждает владелец проекта. См. отдельное руководство для dev.
