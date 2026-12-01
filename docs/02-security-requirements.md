# 02 — Security Requirements Agent

**Назначение:** сформировать технические требования, безопасные паттерны, инварианты и критерии приёмки на основании оценки рисков и утверждённых политик. Консультирует Developer Agent до и во время реализации; не пишет код и не одобряет исключения.

| Компонент | Файл |
|---|---|
| Instructions | `security-requirements-agent/instructions.md` |
| Skills (20) | `security-requirements-agent/skills/INDEX.md` |
| Tools | `security-requirements-agent/tools/README.md` |
| Guardrails | `security-requirements-agent/guardrails/policy.json` |
| Memory | `security-requirements-agent/memory/README.md` |
| Evals | `security-requirements-agent/evals/scenarios.md` |

Вход: та же задача, тот же snapshot и валидированная оценка Risk Analyst. Выход: `security-requirements.json` со связями SEC-ID → RISK-ID / policy, приоритетом, guidance, acceptance criteria, tests, запрещёнными реализациями, uncovered risks и decision. Для каждого обязательного требования нужен проверяемый критерий и тест. Если критический риск требует согласования, второй агент не может самостоятельно снять это ограничение.

## Локальная проверка

Из каталога `security-requirements-agent`:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python tools/agent.py validate --task examples/task.json --risk examples/risk-assessment.json --report examples/security-requirements.json
python -m unittest discover -s evals -v
```

Успешная валидация ≠ READY. READY означает, что требования готовы к разработке, но не гарантирует безопасность реализации. При BLOCKED, NEEDS_CLARIFICATION, DESIGN_CHANGES_REQUIRED, SECURITY_REVIEW_REQUIRED или ошибке передайте задачу человеку или повторите анализ по внешней политике. Подробности: [developer guide](developer-integration.md), `security-requirements-agent/README.md`.
