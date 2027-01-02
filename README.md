# Просвет 1.2.10 — исходники и сборка

**Скачать:** [Prosvet 1.2.10 (Releases)](https://github.com/Flow-Labs-Team/Prosvet/releases) — `Prosvet-Setup-1.2.10.exe`, `Prosvet-1.2.10.zip`, `SHA256SUMS.txt`.

Рабочее приложение (M1): Rust + egui/eframe, два движка обхода — native (Rust+WinDivert,
разбирает стратегии Flowseal `general*.bat` в собственные профили: fake/split/multisplit/
multidisorder/hostfakesplit/fakedsplit, IPv4/IPv6, QUIC, DoT/DoQ, Telegram MTProto) и compat
(winws2.exe + Lua), с автопилотом по всем 24 стратегиям и авто-откатом native→compat, Щит
совместимости, встроенный DoH + локальный DoH-прокси 127.0.0.1:53, встроенный Telegram-прокси
(tg-ws-proxy-rs: MTProto → WebSocket через Cloudflare, обход IP-блока Telegram; «Сервисы» → карточка
«Telegram через WebSocket-прокси»), проверка сервисов, health-мониторинг, обновление списков, автообновление.

## Структура

```
prosvet/
├─ Cargo.toml                 workspace-пакет prosvet (lib + prosvet + prosvet-cli)
├─ src/
│  ├─ lib.rs                  модули
│  ├─ main.rs                 GUI (eframe)
│  ├─ bin/prosvet-cli.rs      CLI: parse|args|try|stats|update|add|shields|procs|probe|doh|hosts|tg-check|diag|appupdate|warp-reg|sniff|intercept|autostart
│  ├─ config.rs               конфиг (%APPDATA%\Prosvet\config.json), пути runtime
│  ├─ strategies.rs           разбор general*.bat Flowseal → argv для winws2.exe (+ тесты)
│  ├─ native_strategy.rs      разбор general*.bat → native-дескриптор (fake/split/hostfakesplit/…)
│  ├─ native.rs / desync.rs   native-движок: разбор пакетов, checksums IPv4/IPv6, desync-примитивы
│  ├─ native_engine.rs        WinDivert-цикл native-режима (intercept/sniff, autottl, статистика)
│  ├─ planner.rs              планировщик native: домены/IP матчеры, стратегии, профили
│  ├─ dns_proxy.rs            локальный DoH-прокси 127.0.0.1:53 (UDP/TCP, кэш, fallback)
│  ├─ doh.rs                  DoH-резолвер, системная настройка DNS / локального прокси
│  ├─ tg_proxy.rs             встроенный Telegram MTProto→WebSocket прокси (менеджер tg-ws-proxy-rs)
│  ├─ backend.rs              контроллер: движок, щит/автопауза, автопилот, health, история, списки, Telegram-прокси
│  ├─ shield.rs               база игр/лаунчеров, определение защищённых процессов
│  ├─ procs.rs                процессы Win32, права, перезапуск с UAC
│  ├─ probe.rs                TLS-проба сервисов (native-tls/SChannel)
│  ├─ lists.rs                статистика/обновление списков, свои домены
│  ├─ theme.rs                палитры тёмной/светлой темы
│  ├─ util.rs                 время, автозапуск (schtasks), служба zapret
│  └─ ui/                     mod.rs (App, сайдбар, топбар, модалки), widgets.rs, screens.rs
├─ assets/icons/*.svg         иконки сервисов (simple-icons, встроены в exe)
├─ dist/Prosvet/              ГОТОВЫЙ ДИСТРИБУТИВ: Prosvet.exe, Prosvet-cli.exe, runtime/, README.txt
├─ mockups/index.html         HTML-макет (v0.2)
├─ docs/PLAN.md               план продукта и создания (+ §14 статус M1)
├─ scripts/build.ps1          тесты + release-сборка + копирование в dist
├─ scripts/ci.ps1             локальный CI: тесты + сборка (флаг -Release)
├─ scripts/make_update_manifest.ps1  генерация dist\latest.json (автообновление)
├─ scripts/sign_release.ps1   подпись exe/установщика (signtool, сертификат/PFX)
├─ scripts/shoot.ps1          скриншоты окна для проверки UI (dev)
├─ vendor/flowseal/           исходный бандл Flowseal (источник runtime)
└─ vendor/tg-ws-proxy-rs/     ядро Telegram-прокси (MIT, valnesfjord/tg-ws-proxy-rs — порт Flowseal/tg-ws-proxy)
```

Стабильность WhatsApp/Instagram/Facebook: Meta ротирует A-записи между доступными (`57.144.x`) и
заблокированными (`31.13.x`, `157.240.x`) IP, поэтому сервисы «то работают, то нет». Локальный DNS-прокси
`127.0.0.1:53` (включён по умолчанию, `doh_proxy=true`) для доменов Meta перебирает ответы doh.sb и отдаёт
системе только IP, прошедший TLS-рукопожатие с нужным SNI (проба на rustls; TTL 300, кэш 180 с, фоновый
прогрев частых хостов); встроенный DoH-резолвер проверки делает то же. При выходе/падении Prosvet сторож
(`--dns-watchdog`) возвращает системный DNS на удалённые DoH-серверы, а сокет порта 53 не наследуется
дочерними процессами — после перезапуска новый экземпляр снова поднимает локальный DNS.

Проверка и «Обзор» учитывают встроенный прокси: при работающем прокси Telegram показывается как доступный
(«через встроенный прокси», в журнале проверки — `[ok] telegram.org через встроенный прокси (127.0.0.1:1444)`
вместо TCP timeout, итог 19/19), плитка Telegram на «Обзоре» — «Через встроенный прокси».

Автопилот оценивает 5 целей (Discord, YouTube, Instagram, X, SoundCloud): Telegram исключён, так как
работает через встроенный прокси. В карточке Telegram есть кнопка «Проверить прокси» (end-to-end MTProto-тест
`req_pq_multi → resPQ` через локальный прокси и Cloudflare, CLI: `Prosvet-cli.exe tg-check <addr> <secret>`).

Telegram-прокси: локальный MTProto-прокси на `127.0.0.1:1444` (если порт занят — следующий свободный),
секрет и настройки — в `config.json` (`tg_proxy*`), лог — `logs\tg_proxy.log`. В карточке «Сервисы →
Telegram через WebSocket-прокси»: тумблер, «Подключить Telegram» / «Скопировать ссылку», свои домены
Cloudflare/Worker, публичный пул доменов, HTTP/2 и режим без TLS (`ws://:80`, аналог `no_secure` в
TG WS Proxy — нужен, если провайдер режет TLS к CF-доменам).

## Сборка

Нужен Rust (stable, GNU или MSVC) и сеть для crates.io. Из-за кириллицы в пути проекта
GNU-линкер не умеет писать в `target` внутри проекта, поэтому target вынесен на ASCII-путь:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
```

Скрипт запускает `cargo test --lib`, собирает release и копирует `Prosvet.exe` и
`Prosvet-cli.exe` в `dist\Prosvet`. Переменные, которые он использует:
`CARGO_TARGET_DIR=C:\prosvet-build`, `PATH += %USERPROFILE%\.cargo\bin`.

## Запуск для разработки

```powershell
# GUI (debug, без прав администратора — для просмотра UI; включение обхода запросит UAC)
$env:PROSVET_RUNTIME="<путь к prosvet>\dist\Prosvet\runtime"
$env:PROSVET_DATA="$env:TEMP\prosvet-test-data"
C:\prosvet-build\debug\prosvet.exe
```

Полезные переменные: `PROSVET_TAB=services|compat|strategies|check|lists|settings`,
`PROSVET_THEME=dark|light|system`, `PROSVET_AUTO=check|update`.

## Что реализовано в M1

- 24 стратегии Flowseal разбираются из `general*.bat` (как в `service.bat`), подставляются
  `%BIN% %LISTS% %LUA% %GameFilter% %YoutubeWSOptions% %YoutubeWSProfile%`.
- Запуск/остановка `winws2.exe` без консоли, лог в `%APPDATA%\Prosvet\logs\engine.log`,
  контроль завершения, автоперезапуск при смене стратегии / Game Filter.
- Щит совместимости: 9 встроенных лаунчеров + эвристика по папкам игр + ручные
  приложения; при запущенной игре compat-обход встаёт на паузу и возобновляется после выхода.
  Лаунчеры в трее (Steam, Epic…) паузу не вызывают.
- Обнаружение и автостоп старой службы `zapret` (Flowseal) + осиротевших `winws2.exe`.
- Автопилот: последовательный замер всех стратегий (5 целей, TLS), выбор лучшей, прогресс.
- Проверка: 19 сервисов (TLS-рукопожатие, общий дедлайн), чек-лист, журнал.
- Списки: статистика, обновление из Flowseal (5 файлов), пользовательские файлы, свои домены.
- Telegram-прокси: встроенное ядро `tg-ws-proxy-rs` (MIT), MTProto → WebSocket через Cloudflare; свой домен
  Cloudflare (`kws1`–`kws5`) или Worker; ссылка `tg://proxy?...` и кнопка «Подключить Telegram».
- UI: 7 экранов, тёмная/светлая/системная тема, компактный режим, модалки, тосты.
- CLI `Prosvet-cli.exe`: parse/args/try/stats/update/add/shields/procs/probe/doh/hosts/tg-check/diag/appupdate/warp-reg/sniff/intercept/autostart.

## Дальше (M2+)

native-движок на Rust + WinDivert (маршрутизация по процессам/сервисам, мультистратегия,
исключение игр без паузы), DoH, трей, Mica, установщик, автообновление приложения.
