# Agentic AppSec — AI Security Code Review

Версия поставки: MVP 1.1 · расширение Financial Security (FIN-01–12).

Три специализированных агента для превентивной безопасности разработки и независимого статического анализа кода. Первые два вызываются Developer Agent до написания кода и при изменении дизайна. Третий разворачивается на выделенной Security VPS (Docker Compose + OpenClaw) и вызывается по HTTP API для проверки конкретного Git commit SHA.

> **Статус:** это исходные пакеты MVP, а не установленный production-сервис. Автоматическое подключение к Developer Agent, Linear, CI/CD, release gate, полноценная DLP и централизованная память не реализованы. Реальный LLM-вызов и Docker end-to-end необходимо проверить в целевой среде. Отчёт не является разрешением релиза.

## Агенты

| Агент | Роль | Окружение | Вход → выход |
|---|---|---|---|
| [Security Risk Analyst](docs/01-risk-analyst.md) | Выявляет риски, активы, угрозы, границы доверия | Dev, отдельный контекст | task.json → risk-assessment.json |
| [Security Requirements Agent](docs/02-security-requirements.md) | Преобразует риски в проверяемые требования и тесты | Dev, отдельный контекст | task.json + risk-assessment.json → security-requirements.json |
| [Independent AppSec Agent](docs/03-appsec-agent.md) | Независимый статический анализ фактического кода | Отдельная VPS | repository + commit SHA → report.json |

## Документация

- [Financial Security Benchmark: синтетические fixtures и оценка агентов](benchmarks/financial-security/README.md)

- [Financial Business Logic Security: каталог FIN-01–12 и сценарии приёмки](docs/financial-security.md)

- [Архитектура, границы доверия и контракты](docs/architecture.md)
- [Интеграция первых двух агентов с Developer Agent](docs/developer-integration.md)
- [Развёртывание AppSec на VPS: OpenClaw + Docker Compose](docs/appsec-deployment.md)
- [Политика безопасности, память и эксплуатация](docs/security-and-operations.md)
- [Приёмка и ограничения MVP](docs/acceptance.md)

## Процесс

```mermaid
flowchart TD
  T[Task / Linear] --> R[Risk Analyst]
  R --> Q[Security Requirements Agent]
  Q --> D{External readiness check}
  D -->|READY or authorized approval| DEV[Developer Agent]
  D -->|Clarify or review| T
  DEV --> PR[PR / exact commit SHA]
  PR --> API[AppSec API on Security VPS]
  API --> SC[Offline OSS scanners]
  SC --> AI[OpenClaw contextual review if approved]
  AI --> REPORT[Independent JSON report]
  REPORT -. future external gate .-> STAGE[Stage]
  STAGE -. future external gate .-> PROD[Production]
```

Пунктиром обозначены будущие интеграции. Сам AppSec-сервис не меняет код, не запускает приложение, не принимает риски и не развёртывает релиз.

## Быстрый старт

1. Прочитайте [developer-integration](docs/developer-integration.md). Установите пакеты Risk Analyst и Requirements вне анализируемого репозитория; передайте им read-only snapshot и версию задачи. Локальная проверка JSON и тесты работают без LLM API.
2. Разверните AppSec отдельно по [инструкции](docs/appsec-deployment.md). Подключите deploy keys только на чтение, проверенные правила Semgrep, базы Trivy и разрешённый LLM endpoint. По умолчанию передача исходников модели выключена.
3. Пройдите [приёмку](docs/acceptance.md) перед передачей сервиса dev. До реализации внешнего gate результаты анализов рассматриваются специалистом.

## Структура

```text
agentic-appsec/
  README.md
  docs/
  security-risk-analyst/
  security-requirements-agent/
  appsec-agent/
```

В каждом пакете есть Instructions, Skills, Tools, Guardrails, Memory specification, схемы и тесты. Точные пути и команды приведены в документации агента. Исходные пакеты v1.0 находятся непосредственно в этом репозитории: [Risk Analyst](security-risk-analyst/), [Security Requirements](security-requirements-agent/) и [AppSec](appsec-agent/). Для установки клонируйте репозиторий и следуйте инструкциям соответствующего пакета.

Не коммитьте `.env`, SSH keys, реальные отчёты, snapshots, базы данных и session transcripts. Публичность репозитория и права доступа необходимо проверить до публикации. Примеры — синтетические, включая намеренно небезопасные тестовые fixtures; не разворачивать их как приложение.
