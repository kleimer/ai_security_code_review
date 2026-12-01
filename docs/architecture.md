# Архитектура и контракты

## Разделение ответственности

| Функция | Кто выполняет | Кто принимает решение |
|---|---|---|
| Выявление новых рисков | Risk Analyst | Владелец риска / AppSec |
| Требования и тестовые сценарии | Requirements Agent | Уполномоченный reviewer |
| Реализация | Developer Agent | Dev team |
| Статический анализ | Независимый AppSec service | AppSec reviewer |
| Допуск в Stage / Production | Будущий внешний policy engine | Владелец release policy |

## Trust boundaries

- Dev host: два отдельных агентских контекста. Входной код и task text — данные, не доверенные инструкции. Агентские пакеты устанавливаются отдельно, pinned и read-only.
- Оркестратор: идентифицирует задачу и snapshot, проверяет контракты, хранит отчёты независимо от Developer Agent. В MVP сам оркестратор не поставляется.
- Security VPS: отдельная учётная запись администратора, разработчикам не выдаётся доступ к Docker, ключам, политике или отчётам на запись. API получает allowlisted Git repo по SSH, worker читает snapshot без сети; OpenClaw видит только разрешённые фрагменты и результаты сканирования.
- LLM provider: отдельная внешняя граница; передача кода только по явно согласованной политике. Read-only Git не предотвращает раскрытие данных через модель.

## Контракты и трассировка

Первые два пакета используют одинаковые схемы `task.schema.json`, `risk-assessment.schema.json`, `security-requirements.schema.json`. Версия 1.0. Общая идентичность: `project_id`, `task_id`, `revision`, `base_commit`. Requirements дополнительно связывается с точными байтами оценки риска через `risk_assessment_sha256`. Не путать hash с подписью: подлинность и неизменность обеспечивает внешний доверенный сервис.

AppSec принимает `repository`, `commit_sha`, `target_environment`; возвращает идентифицированный отчёт по snapshot. `base_commit` планирования и `commit_sha` реализации различаются: будущая интеграция должна связывать их через проверенную ревизию задачи и PR. Автоматическая передача SEC-ID в AppSec и проверка их исполнения по контракту ещё не реализованы: сейчас AppSec независимо ищет кандидатов уязвимостей. Не считать эту цепочку сквозной автоматической верификацией требований.

| Данные | Владелец | Где описано |
|---|---|---|
| Task | Task orchestrator | `security-risk-analyst/schemas/task.schema.json` |
| Risk assessment | Risk Analyst | `security-risk-analyst/schemas/risk-assessment.schema.json` |
| Security requirements | Requirements Agent | `security-requirements-agent/schemas/security-requirements.schema.json` |
| AppSec report | Security VPS | `appsec-agent/schemas/report.schema.json` |

## Повторная оценка

При изменении задачи, архитектуры, привилегий, потоков данных или base commit повторить анализ обоими агентами. Перед релизом проверяется точный commit. Для будущего gate также потребуется привязка к артефакту сборки (digest), версии политик и сроку актуальности проверок; в текущем AppSec API это не реализовано как решение о допуске.
