# План развития GRoute

В [тестовой сборке 0.1.8](docs/release-notes/groute-portable-0.1.8.md) — [резервная копия перед повторной настройкой](openspec/changes/offer-backup-before-setup/tasks.md) и [подготовка баз выбранных правил при завершении мастера](openspec/changes/prepare-wizard-rule-databases/tasks.md).

В тестовой сборке 0.1.7 — [проверки DPI вне VPN, Kill Switch и результаты диагностики серверов](openspec/changes/fix-checks-and-enable-kill-switch/tasks.md).

Последняя [сверка с HyRoute v1.3.35](docs/upstream-review-2026-11-18.md) выполнена 18 ноября 2026 года.

На проверке в Windows — [установка из ZIP, выбор стратегий обхода DPI и подключение расширения браузера](openspec/changes/install-groute-from-zip/tasks.md).

На проверке в портативной версии — [отдельное ядро AmneziaWG для Windows](openspec/changes/prototype-amneziawg-outbounds/tasks.md).

В `dev` для проверки — [прямой маршрут для торрентов и редактирование правил из статистики](openspec/changes/route-torrents-and-edit-live-rules/tasks.md).

## На будущее

- Следующим этапом рассмотреть привязку правил расширения к конкретному браузеру и выбор браузера при импорте SwitchyOmega/ZeroOmega. Пользователь отложил реализацию. Предлагаемый переход сохраняет область действия старых правил, автоматическая привязка всех доменных правил к Chrome не согласована.

- Добавить проверку скорости загрузки и отдачи через выбранный VPN-сервер с помощью Speedtest и Яндекс Интернетометра. Способ интеграции согласовать отдельно.
