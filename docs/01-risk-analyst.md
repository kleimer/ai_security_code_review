# 01 — Security Risk Analyst

**Назначение:** оценивать риски новой функциональности до реализации. Вызывается разработчиком или доверенным оркестратором. Не пишет код, не принимает риск.

| Компонент | Файл |
|---|---|
| Instructions | `security-risk-analyst/instructions.md` |
| Skills (21) | `security-risk-analyst/skills/INDEX.md` |
| Tools | `security-risk-analyst/tools/README.md` |
| Guardrails | `security-risk-analyst/guardrails/policy.json` |
| Memory | `security-risk-analyst/memory/README.md` |
| Evals | `security-risk-analyst/evals/scenarios.md` |

Вход: задача и утверждённый read-only snapshot, архитектурные данные, одобренные политики. Выход: структурированный risk assessment с активами, trust boundaries, сценариями угроз, имеющимися контролями, оценками likelihood × impact, confidence, неизвестными факторами, escalation и decision. Шкала 1–5 для каждого множителя; критические активы требуют дополнительной эскалации независимо от оценки.

Используйте в агентском хосте как отдельного subagent с собственными инструкциями. CLI — альтернативный OpenAI Responses API runner; локальный endpoint этим runner не поддерживается. Встроенный read-only инструментарий: list_files, read_file, search_code, load_skill, calculate_risk. Не подключайте shell, production или произвольный network.

## Локальная проверка

Из каталога `security-risk-analyst`:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python tools/agent.py validate --task examples/task.json --report examples/risk-assessment.json
python -m unittest discover -s evals -v
```

Пример критического риска — конкурентное списание средств; пример намеренно требует `SECURITY_REVIEW_REQUIRED`, а не разрешает разработку. Результат передайте Requirements Agent целиком, сохранив точные байты. Подробности вызова модели и интеграции: [developer guide](developer-integration.md), `security-risk-analyst/README.md`.
