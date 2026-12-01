# 03 — Independent AppSec Agent

**Назначение:** по запросу независимо выполнить статический анализ снимка Git-репозитория на выделенной VPS. Сервис не изменяет код, не запускает приложение и не имеет доступа к production.

| Компонент | Файл |
|---|---|
| Instructions | `appsec-agent/workspace/AGENTS.md`, `appsec-agent/workspace/SOUL.md` |
| Skills (16) | `appsec-agent/workspace/skills/` |
| Tools | `appsec-agent/app/` |
| Guardrails | `appsec-agent/guardrails/policy.json` |
| Memory | `appsec-agent/memory/` |
| Evals | `appsec-agent/tests/`, `appsec-agent/TEST_RESULTS.md` |
| Docker | `appsec-agent/compose.yaml` |

## Сканеры и покрытие

- Semgrep CE — SAST, локальные одобренные rules.
- Bandit — Python SAST.
- Gitleaks — поиск секретов в snapshot, не в истории Git.
- Trivy — SCA и IaC, актуальная локальная CVE DB.
- OpenClaw — контекстный LLM review ограниченных фрагментов и cross-file проход. Требует разрешения на передачу исходников модели; по умолчанию выключен.

Это анализ всего доступного snapshot с ограничениями по файлам, языкам, правилам, времени и контексту. Нет CodeQL, DAST, полноценного interprocedural data flow или анализа image artifact. Кандидаты не равны подтверждённым уязвимостям.

## API

Все рабочие endpoints требуют AppSec bearer token. Gateway token клиентам не выдаётся. API по умолчанию доступен на loopback, для удалённых вызовов используйте защищённый туннель или утверждённый private ingress.

| Метод | Путь | Результат |
|---|---|---|
| GET | `/healthz` | Liveness API |
| POST | `/v1/scans` | 202 + job_id |
| GET | `/v1/scans/{job_id}` | Статус |
| GET | `/v1/scans/{job_id}/report` | JSON отчёт после завершения |

```bash
# APPSEC_API_TOKEN из защищённого хранилища, SHA — реальный commit
curl -fsS -X POST http://127.0.0.1:8080/v1/scans \
  -H "Authorization: Bearer $APPSEC_API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"repository\":\"my-service\",\"commit_sha\":\"$SHA\",\"target_environment\":\"stage\"}"
```

Конечные статусы `completed`, `partial`, `failed`. Даже `completed` не означает безопасный релиз: `recommendation=REVIEW_REQUIRED` всегда. `target_environment` — метка, а не отдельный профиль анализа. Сервис не реализует автоматический release gate или проверку всех SEC-ID из первых двух агентов.

Установка, ключи, правила, Docker, модель, smoke test, обновления: [подробная инструкция](appsec-deployment.md).
