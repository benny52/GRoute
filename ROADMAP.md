# План развития GRoute

[Стабильный выпуск GRoute 0.1.12 для Windows](https://github.com/benny52/GRoute/releases/tag/portable-0.1.12) · [Что изменилось](docs/release-notes/groute-portable-0.1.12.md) · [История версий](CHANGELOG.md).

В `dev` после 0.1.12 подготовлены [график трафика на главной](openspec/changes/add-home-traffic-chart/tasks.md), [проверки скорости и доступности сервисов](openspec/changes/add-server-diagnostics/tasks.md) и [выбор бета-версий](openspec/changes/add-groute-beta-channel/tasks.md). Проверки на работающем VPN и установка опубликованной беты остаются отдельным этапом.

В 0.1.12 исправлен [порядок цифровых эмодзи и флагов в трее](openspec/changes/render-tray-country-flags/tasks.md).

В 0.1.11 исправлена [установка обновления из окна GRoute](openspec/changes/update-groute-stable/tasks.md) и добавлены [флаги в системном меню Windows](openspec/changes/render-tray-country-flags/tasks.md). Для 0.1.9 и 0.1.10 нужен [однократный переход из ZIP](docs/GUIDE.md#обновление-groute). Переход с установленной 0.1.11 на 0.1.12 проверен после восстановления прав файлов. В `dev` предусмотрено [подтверждение восстановления во время обновления](openspec/changes/update-groute-stable/tasks.md) и [выравнивание галочек в трее](openspec/changes/render-tray-country-flags/tasks.md).

В [тестовой сборке 0.1.8](docs/release-notes/groute-portable-0.1.8.md) — [резервная копия перед повторной настройкой](openspec/changes/offer-backup-before-setup/tasks.md) и [подготовка баз выбранных правил при завершении мастера](openspec/changes/prepare-wizard-rule-databases/tasks.md).

В тестовой сборке 0.1.7 — [проверки DPI вне VPN, Kill Switch и результаты диагностики серверов](openspec/changes/fix-checks-and-enable-kill-switch/tasks.md).

По итогам [сверки с HyRoute v1.3.43](docs/upstream-review-2026-12-13.md) в `dev` перенесены [импорт TCP fragment для VLESS и исключение серверов из групп подписок](openspec/changes/port-subscription-fragment-and-exclusions/tasks.md).

В `dev` подготовлен [прототип Windows TUN по примеру Throne](openspec/changes/add-windows-tun-mode/tasks.md). Приёмка с драйвером, OpenVPN и Kill Switch требует отдельной Windows. Также обновлены формат резервных копий и индикатор загрузки геобаз в мастере.

На проверке в Windows — [установка из ZIP, выбор стратегий обхода DPI и подключение расширения браузера](openspec/changes/install-groute-from-zip/tasks.md).

На проверке в портативной версии — [отдельное ядро AmneziaWG для Windows](openspec/changes/prototype-amneziawg-outbounds/tasks.md).

В `dev` для проверки — [прямой маршрут для торрентов и редактирование правил из статистики](openspec/changes/route-torrents-and-edit-live-rules/tasks.md).

## На будущее

- Разобрать оставшиеся ограничения общей сборки. Сейчас и в установленной копии при запуске пропускаются фоновые обновления подписок и геобаз, правила сети и подключение при запуске. Проверить каждую функцию отдельно с учётом выбора пользователя и необходимых прав Windows.

- Кандидаты для следующего этапа — общий DNS через VPN для правил программ и импорт Xray leastLoad. Прежде чем выбирать поведение по умолчанию, проверить совместимость с TUN, локальными подсетями и OpenVPN.

- Завершить [переименование в GRoute по пункту 9 ТЗ](docs/PROJECT_SPEC.md). Проверить оставшиеся имена файлов, каталогов и системные идентификаторы, а также имя клиента в заголовках HTTP при обычной и повторной загрузке подписок. Сохранить распознавание настроек, старых резервных копий и идентификатора устройства у провайдера. В README и «О программе» оставить согласованную строку «GRoute — форк HyRoute», сохранить лицензию и авторство.

- Следующим этапом рассмотреть привязку правил расширения к конкретному браузеру и выбор браузера при импорте SwitchyOmega/ZeroOmega. Пользователь отложил реализацию. Предлагаемый переход сохраняет область действия старых правил, автоматическая привязка всех доменных правил к Chrome не согласована.
