# Приёмка и статус MVP

## Что уже поставляется

| Агент | Результаты локальной проверки исходных пакетов | Не подтверждено |
|---|---|---|
| Risk Analyst | 6 passed, 3 неприменимых skipped | Реальная модель, semantic evals, dev orchestration |
| Requirements Agent | 9 passed | Реальная модель, semantic evals, dev orchestration |
| AppSec Agent | 13 pytest passed; синтаксис Python, shell, YAML/JSON | Docker build/run, реальные CLI сканеров, SSH и OpenClaw/provider |

При подготовке репозиторной поставки локальные тесты повторены: 28 успешно, 3 неприменимых пропущены (6 + 9 + 13). Это не свидетельство production readiness. См. `appsec-agent/TEST_RESULTS.md`.

## Чек-лист команды

- [ ] Прогнать тесты первых двух пакетов и валидировать синтетическую цепочку task → risk → requirements.
- [ ] Проверить rejection устаревшего отчёта, подменённого digest, неразрешённого scope и эскалации.
- [ ] Проверить реальную модель на разрешённом синтетическом проекте и качество требований на бизнес-логике.
- [ ] Установить Docker на Security VPS, утвердить версии образов, CVE DB и rules, выполнить smoke test.
- [ ] Проверить SSH deploy key read-only, невозможность произвольного remote и несоответствующего commit.
- [ ] Проверить API auth, очередь и статусы ошибок; проверить Semgrep, Bandit, Gitleaks и Trivy на fixture.
- [ ] Подтвердить отсутствие доступа worker к сети и секретам; проверить отсутствие инструментов у модели, секреты не должны утекать в вывод.
- [ ] Проверить `allow_model_source=false` (partial без AI) и отдельно разрешённый LLM review.
- [ ] Проверить ограничения покрытия и корректность candidate counts, поведение устаревшей базы и failed scanner.
- [ ] Утвердить политику хранения, мониторинг, обновления, бюджет и контроль доступа.

## Не входит в текущую поставку

Автоматические Developer Agent/MCP/Linear адаптеры, централизованная память, принудительный CI/CD gate, подпись релизов, привязка к артефактам сборки, полноценная проверка SEC-ID независимым сервисом, DAST, CodeQL, production deployment, нагрузочная и сквозная валидация. Не блокировать или разрешать реальные релизы автоматически на основании неподтверждённого MVP.

Детальные процедуры: [developer integration](developer-integration.md), [AppSec deployment acceptance test](appsec-deployment.md).
