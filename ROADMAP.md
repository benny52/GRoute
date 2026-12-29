# План развития GRoute

Текущая версия исходного кода — [0.1.9](docs/release-notes/groute-portable-0.1.9.md). [История версий](CHANGELOG.md) и [опубликованные выпуски](https://github.com/benny52/GRoute/releases) ведутся отдельно.

Главная проверка — [обновление установленного клиента](openspec/changes/update-groute-stable/tasks.md) с 0.1.9 после выхода следующего стабильного выпуска из `main`. Проверить подтверждение Windows, перезапуск, сохранение настроек и восстановление VPN.

В [тестовой сборке 0.1.8](docs/release-notes/groute-portable-0.1.8.md) — [резервная копия перед повторной настройкой](openspec/changes/offer-backup-before-setup/tasks.md) и [подготовка баз выбранных правил при завершении мастера](openspec/changes/prepare-wizard-rule-databases/tasks.md).

В тестовой сборке 0.1.7 — [проверки DPI вне VPN, Kill Switch и результаты диагностики серверов](openspec/changes/fix-checks-and-enable-kill-switch/tasks.md).

По итогам [сверки с HyRoute v1.3.43](docs/upstream-review-2026-12-13.md) в `dev` перенесены [импорт TCP fragment для VLESS и исключение серверов из групп подписок](openspec/changes/port-subscription-fragment-and-exclusions/tasks.md).

В `dev` подготовлен [прототип Windows TUN по примеру Throne](openspec/changes/add-windows-tun-mode/tasks.md). Приёмка с драйвером, OpenVPN и Kill Switch требует отдельной Windows. Также обновлены формат резервных копий и индикатор загрузки геобаз в мастере.

На проверке в Windows — [установка из ZIP, выбор стратегий обхода DPI и подключение расширения браузера](openspec/changes/install-groute-from-zip/tasks.md).

На проверке в портативной версии — [отдельное ядро AmneziaWG для Windows](openspec/changes/prototype-amneziawg-outbounds/tasks.md).

В `dev` для проверки — [прямой маршрут для торрентов и редактирование правил из статистики](openspec/changes/route-torrents-and-edit-live-rules/tasks.md).

## На будущее

- Завершить [переименование в GRoute по пункту 9 ТЗ](docs/PROJECT_SPEC.md). Проверить остальные имена файлов, каталогов и системные идентификаторы. В README и «О программе» оставить согласованную строку «GRoute — форк HyRoute», сохранить лицензию и авторство.

- Следующим этапом рассмотреть привязку правил расширения к конкретному браузеру и выбор браузера при импорте SwitchyOmega/ZeroOmega. Пользователь отложил реализацию. Предлагаемый переход сохраняет область действия старых правил, автоматическая привязка всех доменных правил к Chrome не согласована.

- Добавить проверку скорости загрузки и отдачи через выбранный VPN-сервер с помощью Speedtest и Яндекс Интернетометра. Способ интеграции согласовать отдельно.
