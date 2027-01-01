ПРОСВЕТ 1.0.14 — обход DPI-блокировок и IP-блокировок для Windows 10/11
=======================================================================

Что это
-------
Нативное приложение на Rust (egui/eframe): обход DPI-блокировок (Discord, YouTube,
Instagram, X, Twitch, SoundCloud, Facebook, WhatsApp, LinkedIn, TikTok, Threads,
медиа-сайты, RuTracker и др.), встроенный Telegram-прокси для обхода IP-блока,
локальный DNS-фильтр Meta (WhatsApp/Instagram/Facebook), Щит совместимости,
DoH, автопилот стратегий, обновление списков и автообновление.

ВАЖНО: для обычных сайтов это не VPN и не прокси — трафик идёт напрямую через
ваш интернет, Просвет лишь обходит DPI (и не скрывает IP). Отдельно для Telegram
используется встроенный MTProto→WebSocket прокси через Cloudflare (см. ниже).


Установка (рекомендуется)
-------------------------
Запустите Prosvet-Setup-1.0.14.exe или install.ps1 из корня архива (правый клик →
«Выполнить с помощью PowerShell»). Удаление — uninstall.ps1 (или «Приложения
Windows»); uninstall.ps1 -Purge удаляет и настройки. При удалении Просвет
возвращает системный DNS и очищает hosts-блок.

Запуск без установки
--------------------
Запустите Prosvet.exe из папки целиком (runtime рядом с exe не переносите).
Нажмите кнопку питания на «Обзоре» — появится UAC (нужен для WinDivert и
системных настроек). После согласия приложение перезапустится с правами
администратора и включит обход.

Без прав администратора приложение работает как просмотрщик (проверка, списки,
настройки, Telegram-прокси); для обхода и локального DNS-фильтра нужен UAC.


Что реализовано
----------------
* Два движка обхода:
  - native (по умолчанию) — Rust + WinDivert: разбирает стратегии Flowseal
    general*.bat в собственные профили (fake/split/multisplit/multidisorder/
    hostfakesplit/fakedsplit, IPv4/IPv6, QUIC, DoT/DoQ, Domain/IP TLS, YouTube/
    Googlevideo, Telegram MTProto, Discord Voice/Media), autottl -1,4-8;
  - compat — winws2.exe + Lua Flowseal (24 стратегии), мультистратегия по
    сервисам (google/discord/general/telegram/dot/voice).
  При ошибке native автоматически откатывается на compat.
* Автопилот: перебор стратегий/профилей по 5 целям (Discord, YouTube,
  Instagram, X, SoundCloud), выбор лучшей, авто-переключение при деградации
  (health-check). Telegram исключён из целей автопилота — он работает через
  встроенный прокси.
* Щит совместимости: 9 лаунчеров (Steam, Epic Games, Battle.net, EA App,
  Ubisoft Connect, GOG Galaxy, Rockstar, Riot Client, Xbox) + ручное добавление
  приложений по exe. В compat обход встаёт на паузу, пока запущена защищённая
  игра/приложение (в native трафик защищённого процесса пропускается без
  изменений). Голос Discord (native) проверен реальным звонком — работает.
* Telegram через WebSocket-прокси (обход IP-блока): встроенное ядро
  tg-ws-proxy-rs (MIT, порт Flowseal/tg-ws-proxy) поднимает локальный
  MTProto-прокси 127.0.0.1:1444 (если порт занят — следующий свободный) и
  туннелирует Telegram Desktop через Cloudflare (kwsN.<домен> / Worker).
  «Сервисы → карточка Telegram через WebSocket-прокси»: статус, тумблер,
  «Подключить Telegram» (открывает tg://proxy... — подтвердите в Telegram),
  «Скопировать ссылку», «Проверить прокси» (end-to-end тест: req_pq_multi →
  resPQ через Cloudflare), свои домены Cloudflare (kws1–kws5 → IP Telegram,
  SSL/TLS = Flexible) и Worker (*.workers.dev), тумблеры публичного пула
  доменов (20 доменов Flowseal с GitHub), HTTP/2 для медиа и «Cloudflare без
  TLS (ws:// порт 80)» (аналог no_secure — нужен, если провайдер режет TLS к
  CF-доменам). Прокси не зависит от DPI-обхода и не требует админа.
  Лог: %APPDATA%\Prosvet\logs\tg_proxy.log. MTProto остаётся зашифрован.
  Метод работает с Telegram Desktop; Telegram Web его не использует.
* DNS через HTTPS + локальный DNS-фильтр Meta:
  - системный DNS переключается на локальный прокси 127.0.0.1:53
    (DoH-шлюз doh.sb → NextDNS → dns.google → cloudflare);
  - для WhatsApp/Instagram/Facebook/Threads (пул Meta) прокси перебирает
    A-записи doh.sb и отдаёт только IP, прошедший TLS-рукопожатие с нужным
    SNI: Meta чередует рабочие (57.144.x) и заблокированные (31.13.x,
    157.240.x) адреса, иначе сервисы «то работают, то нет». Проверенный
    edge-IP общий по CNAME-цели (mmx-ds.cdn.whatsapp.net и т.п.), кэшируется
    на 10 минут, сохраняется в meta_edges.json между запусками, частые хосты
    прогреваются в фоне — повторные ответы мгновенные (0 мс);
  - сторож (Prosvet.exe --dns-watchdog) при выходе/падении приложения
    возвращает рабочий DNS: если DoH включён в конфиге — удалённые DoH-серверы
    (45.11.45.11 / 217.146.2.63), иначе исходные DNS из doh_backup.json, чтобы
    интернет не остался без DNS; сокет порта 53 не наследуется движком;
  - транспорт Telegram-прокси подбирается автоматически: проверяются TLS (443)
    и plain HTTP (80) до Cloudflare-доменов; TLS используется с авто-фолбэком
    на порт 80 при таймауте (старый tg_proxy_cf_plain остался ручным override
    при tg_proxy_auto_transport=false);
  - тумблеры «DNS через HTTPS (встроенный DoH)» и «Локальный DNS-прокси
    (DoH-шлюз)» в Настройках; выключение возвращает исходные DNS из
    doh_backup.json. Если порт 53 занят — в событиях будет понятная ошибка.
* Проверка: 20 сервисов (TLS-рукопожатие через обход/напрямую), чек-лист
  системы и журнал; при работающем Telegram-прокси telegram.org показывается
  как «через встроенный прокси», итог считается как 20/20; на «Обзоре» плитка
  Telegram — «Через встроенный прокси», в «Скорости доступа» — отдельной
  строкой. Интерфейс русский/английский (включая журнал проверки).
* Списки: Flowseal (list-general, list-google, list-exclude, ipset) +
  Re:filter (domains_all ~81 тыс., ooni, community, ipsum ~62 тыс. IP и др.);
  обновление при запуске (если прошло > 6 ч) и по кнопке; свои домены/исключения;
  hosts-блок для Telegram/Discord (по желанию).
* Диагностика для тестеров: «Настройки → О программе → Собрать диагностику» —
  zip в %APPDATA%\Prosvet\diagnostics (версия, ОС, ipconfig/proxy, процессы,
  hosts-блок, конфиг без секрета Telegram, хвосты логов engine.log/tg_proxy.log,
  meta_edges.json, doh_backup.json, история, события, последний отчёт проверки).
  CLI: Prosvet-cli.exe diag.
* Тема тёмная/светлая/системная, компактный режим, Mica (Windows 11), трей
  (пауза на 1 час, выход), горячая клавиша Ctrl+Alt+P, автозапуск задачей
  планировщика с наивысшими правами, установщик Inno Setup, автообновление
  с GitHub-манифеста latest.json (ссылка вшита в приложение и не редактируется).


Где лежат данные
----------------
* Настройки: %APPDATA%\Prosvet\config.json
* Лог движка: %APPDATA%\Prosvet\logs\engine.log
* Лог Telegram-прокси: %APPDATA%\Prosvet\logs\tg_proxy.log
* Кэш рабочих edge-IP Meta: %APPDATA%\Prosvet\meta_edges.json
* Бэкап DNS для отката: %APPDATA%\Prosvet\doh_backup.json
* История переключений: %APPDATA%\Prosvet\switch_history.json
* Списки и стратегии: runtime\ рядом с Prosvet.exe


Если что-то не работает
-----------------------
* Ошибка WinDivert / «Не удалось запустить движок»: запустите от администратора,
  проверьте, что антивирус не удалил runtime\bin\WinDivert64.sys и WinDivert.dll.
* WhatsApp/Instagram/Facebook «через раз»: проверьте в Настройках, что включены
  «DNS через HTTPS» и «Локальный DNS-прокси (DoH-шлюз)»; в «Проверке» строка
  DoH должна быть «включён · локальный DoH-прокси 127.0.0.1 (фильтр Meta)».
  Если порт 53 занят другим приложением — событие сообщит об этом.
* Просвет закрыт, а интернет «без DNS»: сторож обычно возвращает удалённые
  DoH-серверы через 2–4 с; если процесс был убит вместе со сторожем — запустите
  Просвет снова или выключите «Локальный DNS-прокси» в Настройках.
* Telegram не подключается: «Сервисы → Подключить Telegram» (прокси 1444;
  старый отдельный TG WS Proxy на 1443 больше не нужен). Если медиа не
  грузится — проверьте тумблер «HTTP/2 для медиа» / укажите свой домен
  Cloudflare или Worker; нажмите «Проверить прокси».
* Голос Discord: работает в native-профиле (проверено звонком); если пропал —
  перезапустите обход/Discord, проверьте, что профиль Discord Voice включён в
  стратегии.
* Игра конфликтует: «Совместимость → Не работает приложение?» — добавьте exe.
* Обновление списков не проходит: проверьте доступ к raw.githubusercontent.com
  и github.com; старые списки продолжат работать.


Компоненты и лицензии
---------------------
* Движок zapret2 / winws2, Lua-скрипты, списки и стратегии: bol-van/zapret,
  Flowseal/zapret-discord-youtube (MIT).
* WinDivert (WinDivert.dll, WinDivert64.sys): basil00/WinDivert (LGPL).
* Встроенный Telegram-прокси: tg-ws-proxy-rs (MIT, valnesfjord/tg-ws-proxy-rs —
  порт Flowseal/tg-ws-proxy), исходники в vendor/tg-ws-proxy-rs.
* Оболочка «Просвет»: Rust, egui/eframe (MIT/Apache-2.0), rustls (Apache-2.0/
  MIT/ISC), MIT.
* Списки Re:filter: 1andrevich/Re-filter-lists.
* Телеметрии нет. Логи и кэш локальные.
