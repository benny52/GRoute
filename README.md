<p align="center">
  <img src="build/windows/icon.png" width="96" alt="">
</p>

<h1 align="center">GRoute</h1>

[GRoute — форк HyRoute](https://github.com/lardan099/HyRoute). Распакуйте портативный ZIP для Windows и запустите `GRoute.exe`. Настройки и профиль WebView2 создаются в папке `Data` рядом с программой. [Руководство GRoute](docs/GUIDE.md).

<p align="center">
  <img src="docs/screenshots/home.png" width="860" alt="Главная GRoute с основным сервером, скоростью VPN и работающими серверами">
</p>

[Скачать GRoute 0.1.12 для Windows x64](https://github.com/benny52/GRoute/releases/tag/portable-0.1.12) · [Что изменилось](CHANGELOG.md) · [План развития](ROADMAP.md)

GRoute направляет трафик программ и сайтов через выбранные серверы, напрямую или в блокировку. Для каждого VPN-правила можно выбрать сервер с главной, конкретный сервер или группу и задать порядок запасных. Поддерживаются VLESS, Hysteria 2 и AmneziaWG. Подписки и профили правил можно менять независимо друг от друга.

## Установка

1. Распакуйте весь архив `GRoute-portable-windows-amd64.zip` в отдельную папку с правом записи. Запустите `GRoute.exe`.
2. В мастере добавьте подписку или сервер, выберите правила и локальные сети. Мастер предложит загрузить нужные базы. Перед повторной настройкой можно сохранить резервную копию.
3. Для установки в Program Files нажмите **«Установить GRoute»** на главной. При первой установке программа перенесёт настройки, при повторной сохранит действующий профиль. Можно продолжать пользоваться портативной копией.
4. Для подключения подтвердите запрос Windows на повышение прав. Не включайте одновременно два клиента, перехватывающих одни и те же соединения.

По умолчанию [обновления GRoute](docs/GUIDE.md#обновление-groute) приходят из стабильных выпусков `main`. В ветке `dev` после 0.1.12 можно дополнительно включить опубликованные бета-версии. Начиная с 0.1.11 следующие версии можно установить через «Настройки → Обновления». Если у вас версия 0.1.10 или более ранняя, один раз обновитесь из ZIP. В 0.1.9 и 0.1.10 кнопка находит выпуск, но установка через неё завершается ошибкой.

## Возможности

- В режиме **«Только выбранное»** через VPN идут программы и сайты из правил. Режим **«Весь трафик»** отправляет через VPN и оставшийся трафик. В обоих режимах учитываются явные исключения.
- **«Правила»** поддерживают групповое назначение серверов, шаблоны, списки доменов, процессы и подсети. **«Проверить адрес»** объясняет выбор маршрута.
- **«Соединения»** показывают карту, таблицу и наблюдаемый выход, когда он известен. Правой кнопкой мыши можно открыть правило или создать новое. **«Статистика»** показывает расход трафика за период.
- **«Серверы»** позволяют проверить один сервер или несколько сразу. Ядра Xray, Hysteria и AmneziaWG обновляются отдельно в настройках.
- **«Обход DPI»**, расширение Chromium и Kill Switch включаются по выбору пользователя. Перед включением Kill Switch прочитайте [как снять блокировку](docs/GUIDE.md#kill-switch).
- Основной способ перехвата в Windows — WinDivert. Экспериментальный **TUN** использует Wintun. Работа с реальными маршрутами OpenVPN, локальной сетью и Kill Switch ещё требует проверки.

## Интерфейс

На снимках GRoute 0.1.6 с демонстрационными данными. Раскройте нужный раздел.

<details>
<summary>Мастер GRoute предлагает выбрать, какой трафик пускать через VPN</summary>

<img src="docs/screenshots/setup.png" width="700" alt="Мастер GRoute предлагает выбрать, какой трафик пускать через VPN">

</details>

<details>
<summary>Правила GRoute для локальных сетей, YouTube, Telegram и рабочих сайтов</summary>

<img src="docs/screenshots/rules.png" alt="Правила GRoute для локальных сетей, YouTube, Telegram и рабочих сайтов">

</details>

<details>
<summary>Условия и назначение маршрута в редакторе правила YouTube</summary>

<img src="docs/screenshots/editor.png" alt="Условия и назначение маршрута в редакторе правила YouTube">

</details>

<details>
<summary>Текстовый редактор правил с доменами, программами и назначениями</summary>

<img src="docs/screenshots/text.png" alt="Текстовый редактор правил с доменами, программами и назначениями">

</details>

<details>
<summary>Сопоставление выходов SwitchyOmega с маршрутами GRoute при импорте правил</summary>

<img src="docs/screenshots/import.png" alt="Сопоставление выходов SwitchyOmega с маршрутами GRoute при импорте правил">

</details>

<details>
<summary>Три сервера GRoute с результатами общей проверки и временем отклика</summary>

<img src="docs/screenshots/servers.png" alt="Три сервера GRoute с результатами общей проверки и временем отклика">

</details>

<details>
<summary>Подписка с раскрытым списком профилей VLESS, Hysteria 2 и AmneziaWG</summary>

<img src="docs/screenshots/subs.png" alt="Подписка с раскрытым списком профилей VLESS, Hysteria 2 и AmneziaWG">

</details>

<details>
<summary>Локальные прокси GRoute, их порты и серверы выхода</summary>

<img src="docs/screenshots/proxies.png" alt="Локальные прокси GRoute, их порты и серверы выхода">

</details>

<details>
<summary>Поиск адреса в готовых списках маршрутизации GRoute</summary>

<img src="docs/screenshots/lists.png" alt="Поиск адреса в готовых списках маршрутизации GRoute">

</details>

<details>
<summary>Карта соединений GRoute от приложения через сработавшее правило к прямому выходу или VPN-серверу</summary>

<img src="docs/screenshots/connections.png" alt="Карта соединений GRoute от приложения через сработавшее правило к прямому выходу или VPN-серверу">

</details>

<details>
<summary>Расширение GRoute с адресами открытой вкладки и выбором маршрута</summary>

<img src="docs/screenshots/extension.png" width="400" alt="Расширение GRoute с адресами открытой вкладки и выбором маршрута">

</details>

<details>
<summary>Статистика трафика GRoute за выбранный период</summary>

<img src="docs/screenshots/stats.png" alt="Статистика трафика GRoute за выбранный период">

</details>

<details>
<summary>Главная GRoute при срабатывании kill switch с кнопкой восстановления доступа в интернет</summary>

<img src="docs/screenshots/killswitch.png" alt="Главная GRoute при срабатывании kill switch с кнопкой восстановления доступа в интернет">

</details>

<details>
<summary>Настройки GRoute в режиме «Для опытных» с выбором темы, резервным копированием и проверкой обновлений ядер</summary>

<img src="docs/screenshots/settings.png" alt="Настройки GRoute в режиме «Для опытных» с выбором темы, резервным копированием и проверкой обновлений ядер">

</details>

## Сборка для Windows

Понадобятся PowerShell, Go версии из [go.mod](go.mod), Node.js и npm. Из корня репозитория подготовьте зависимости, проверьте интерфейс и соберите клиент.

```powershell
npm.cmd --prefix frontend ci
npm.cmd --prefix frontend run check -- --threshold warning
npm.cmd --prefix frontend run build
.\scripts\fetch-deps.ps1
.\scripts\package-portable.ps1
```

Проверенные файлы движков и драйверов можно передать параметром `-RuntimeDir` упаковщика. Имена и контрольные суммы указаны в [build/deps.json](build/deps.json). Результат сборки — ZIP и `SHA256SUMS` в `dist`. При штатной упаковке увеличивается третье число версии. Публикация выполняется отдельно.

## Документация

[Руководство](docs/GUIDE.md) · [Техническое задание](docs/PROJECT_SPEC.md) · [Архитектура](docs/ARCHITECTURE.md) · [Обновления](docs/architecture/updates.md) · [Сообщить о проблеме безопасности](SECURITY.md)

## Лицензия

[MIT](LICENSE). Сторонние компоненты и их лицензии перечислены в [`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt).
