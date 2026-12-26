<div align="center">
  <img src="frontend/assets/icon.png" alt="FOCSQ Logo" width="128" height="128">

  # FOCSQ `v2.1.2`

  <p><strong>Кроссплатформенный клиент многопоточного QUIC/TURN-туннеля с анонимным режимом VK Teams</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Version-2.1.2-10B981?style=for-the-badge" alt="Version 2.1.2">
    <img src="https://img.shields.io/badge/Core-csqtt--core%202.1.9-F97316?style=for-the-badge&logo=rust&logoColor=white" alt="Core 2.1.9">
    <img src="https://img.shields.io/badge/Flutter-3.44.9-02569B?style=for-the-badge&logo=flutter&logoColor=white" alt="Flutter">
    <img src="https://img.shields.io/badge/Windows-0078D6?style=for-the-badge" alt="Windows">
    <img src="https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black" alt="Linux">
    <img src="https://img.shields.io/badge/Android-3DDC84?style=for-the-badge&logo=android&logoColor=black" alt="Android">
  </p>

  <p>
    <img src="https://img.shields.io/badge/VK%20Teams-Без%20аккаунта%20и%20ссылки-2563EB?style=flat-square" alt="VK Teams">
    <img src="https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-64748B?style=flat-square" alt="License">
  </p>
</div>

---

## О проекте

Форк оригинального **FOCSQ `2.0.0`** (`luminescq/focsq`), дополненный анонимным режимом подключения **VK Teams**, перенесённым из **`qWDTT 1.5.1`** (`SpaceNeuroX/proxy-turn-vk-android`).

Режим работает полностью на стороне клиента: **ничего не нужно деплоить или обновлять на сервере**, не требуются ни аккаунт ВКонтакте, ни ручные ссылки на звонки.

---

## Что нового в `v2.1.2`

- **Перекрытие утечки IPv6 работает даже при выключенном Windows Firewall**: вместо одного правила брандмауэра добавлен маршрут `2000::/3` (`store=active`, `metric=1`, `publish=no`) в адаптер `csqtt` (локальные `::1`, `fe80::/10`, `fc00::/7` и `ff00::/8` не затрагиваются), а IPv6-пакеты отбрасываются локально в ядре на Windows — трафик не утекает мимо туннеля и не нагружает сервер. Маршрут привязан к `csqtt` и исчезает автоматически даже при аварийном завершении.
- **Мгновенный приоритет IPv4 над IPv6 (`store=active`)**: на время сессии поднимается приоритет `::ffff:0:0/96` (`46` вместо `35`, выше `::/0` = `40`), поэтому браузеры и клиенты сразу используют IPv4 без паузы Happy Eyeballs; при отключении (и перезагрузке) возвращается значение по умолчанию (`35`).
- Правило Windows Firewall `FOCSQ-Block-IPv6` остаётся дополнительным ускорителем отказа для систем с включённым брандмауэром.

---

## Что нового в `v2.1.1`

- **Перекрытие утечки IPv6 на Windows**: на время VPN-сессии добавляется временное правило Windows Firewall `FOCSQ-Block-IPv6` для глобального IPv6 (`2000::/3`, локальные `::1`, `fe80::/10`, `fc00::/7` и `ff00::/8` не затрагиваются) — браузеры и клиенты мгновенно переходят на IPv4-туннель вместо утечки к провайдеру. При отключении правило снимается автоматически.
- **Исправлена утечка DNS мимо туннеля (Windows и Linux)**: подсеть `77.88.0.0/18` убрана из `VK_EXCLUDE_CIDRS` и перенесена в список очистки устаревших маршрутов `LEGACY_DNS_EXCLUDE_CIDRS`, чтобы DNS сервера (`77.88.8.8`/`77.88.8.1`) шёл внутрь туннеля.
- **Защита резервных DNS**: адреса `1.1.1.1` и `8.8.8.8` больше не исключаются `/32`-маршрутом наружу, даже если совпадают с системным DNS адаптера (например, PdaNet); старые `/32`-маршруты очищаются при подключении.
- **Стабильная проверка DNS и сброс кэша**: в `probe_dns` добавлены повторы (2 попытки по 1,5 с с паузой 150 мс) для устойчивости при одновременном старте 100 воркеров; добавлен сброс кэша DNS (`ipconfig /flushdns`) при подключении, смене резолвера и отключении.
- **Ускорен холодный старт VK Teams**: HTTP-таймаут запросов регистрации гостя снижен с 20 до 10 секунд.

---

## Что нового в `v2.1.0`

- **Анонимный режим VK Teams**: клиент самостоятельно регистрирует гостя, открывает сессию, получает токен платформы звонков OK Calls, создаёт звонок и забирает стандартные TURN-реквизиты (`turn:IP:19302`).
- **Надёжный дисковый кэш кредов**: полученные креды сохраняются в `teams_creds.json` (права `0600` на Linux) и переиспользуются при переподключениях; срок действия рассчитывается по серверному заголовку `Date`, поэтому сбитые часы системы не ломают кэш.
- **Автоматическая самодиагностика кэша**: если на сохранённых кредах не поднялась ни одна TURN-аллокация, при следующем запуске они сбрасываются; при ошибках авторизации (`401`/`438`/`441`), квоты (`486`) и несовпадения аллокации (`437`/`400 ChannelBind`) креды ротируются автоматически.
- **Защита от блокировок**: запросы сериализованы, выдерживаются паузы между попытками, при rate limit включается пауза на 60 секунд, действует лимит 20 регистраций за 10 минут.
- **Защита маршрутов**: домены `u.myteam.vmailru.net` и `calls.okcdn.ru` исключены из туннеля, чтобы обновление кредов работало стабильно при активном VPN.
- **Обновлённые настройки и локализация**: в выпадающем списке режимов работы добавлен пункт **VK Teams** с подсказкой; блок хешей скрывается без потери ранее сохранённых значений; добавлен перевод всех строк ядра `[VK Teams]` на русский и английский языки.
- **Безопасность логов**: токены, `aimsid`, `session_key` и пароли не попадают в журнал и тексты ошибок.

---

## Возможности FOCSQ

- Многопоточный туннель поверх TURN с поддержкой протокола `csqtt 2.5.x` и DTLS/direct relay.
- Подписки по URL: импорт, автообновление, группы серверов и лимиты потоков.
- Импорт зашифрованных ссылок `csqtt://` из браузера и Telegram.
- Маршрутизация по доменам и IP (чёрный/белый список, пресет РФ).
- Системный трей, автозапуск, RU/EN переключение языка на лету, включая журнал ядра.

---

## Как включить режим VK Teams

1. Откройте **Настройки** → **Режим работы**.
2. Выберите **`VK Teams`**.
3. Авторизация ВКонтакте и ручные хеши звонков не нужны — выберите сервер и нажмите **Подключиться**.

> Каждый блок из 10 потоков использует собственную гостевую пару кредов.

---

## Установка

### Windows (10 / 11)
1. Скачайте релиз на странице [Releases](https://github.com/Ars-hu/focsq/releases/latest):
   - **`FOCSQ-Setup.exe`** — установщик с регистрацией протокола `csqtt://` и ярлыками.
   - **`focsq-windows-x64.zip`** — портативная сборка (распаковать и запустить `focsq.exe`).
2. Запускайте приложение от имени администратора (требуется для создания адаптера Wintun).

### Linux (Ubuntu, Debian, Fedora, Arch и др.)
1. Распакуйте `focsq-linux-x64.tar.gz`.
2. Выдайте права и запустите лаунчер:
   ```bash
   chmod +x focsq.sh focsq
   ./focsq.sh
   ```
   Скрипт проверит зависимости, выдаст право `cap_net_admin` на обёртку `focsq-tun` и создаст ярлык в меню приложений.

### Android
- Режим VK Teams добавлен в десктопный клиент (Windows / Linux); дерево `mobile/` оставлено без изменений и в релизе `v2.1.2` не собирается. Запуск Android-сборки в Actions доступен вручную через `workflow_dispatch`.

---

## Сборка из исходников

### Требования
- **Flutter SDK**: `3.44.9` (Dart `3.12.x`)
- **Rust**: `1.97.1`
- **Git**

```bash
git clone https://github.com/Ars-hu/focsq.git
cd focsq/frontend
```

### Windows
Необходимы компоненты «Разработка классических приложений на C++» из Visual Studio 2022:
```cmd
flutter pub get
flutter build windows --release
```
Готовая сборка появится в `frontend/build/windows/x64/runner/Release/`.

### Linux
```bash
# Ubuntu / Debian / Mint
sudo apt update
sudo apt install -y clang cmake ninja-build pkg-config \
  libgtk-3-dev libsecret-1-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev

flutter pub get
flutter build linux --release
```
Готовый бандл появится в `frontend/build/linux/x64/release/bundle/`.

---

## Структура репозитория

```text
focsq/
├── backend/                  # Ядро csqtt-core на Rust (2.1.9)
│   ├── vk_teams.rs           # Анонимный режим VK Teams (гость, звонок, кэш, лимиты)
│   ├── auth.rs               # Авторизация VK Calls / Auto JS / Legacy / VK Teams
│   ├── worker.rs             # Когорты воркеров, подтверждение и ротация кредов
│   ├── tun_win.rs            # Драйвер Wintun, IP Helper API, NRPT (Windows)
│   ├── tun_linux.rs          # Драйвер Linux TUN, Netlink, systemd-resolved
│   └── direct_relay.rs       # Direct relay и маршрутизация по доменам/IP
├── frontend/                 # Десктопный клиент на Flutter (2.1.2)
│   ├── lib/                  # Экраны, сервисы, подписки, локализация RU/EN
│   ├── rust/                 # Мост flutter_rust_bridge
│   ├── shaders/              # GPU-шейдер фона
│   ├── tools/                # Скрипт установщика Inno Setup
│   ├── windows/              # Платформа Windows
│   └── linux/                # Платформа Linux и лаунчер focsq.sh
├── mobile/                   # Мобильный клиент и серверная часть (оригинал)
└── .github/workflows/        # Автоматическая сборка Windows, Linux, Android и релизы
```

---

## Авторские права и лицензия

Исходный код распространяется на условиях лицензии **PolyForm Noncommercial 1.0.0**:

- **Ядро сетевого протокола (`csqtt-core`)**: © 2026 **amurcanov**
- **Оригинальный десктоп-клиент, UI/UX и архитектура `FOCSQ 2.0.0`**: © 2026 **luminescq** ([luminescq/focsq](https://github.com/luminescq/focsq))
- **Алгоритм анонимного входа VK Teams (`qWDTT 1.5.1`)**: © 2026 **SpaceNeuroX** ([SpaceNeuroX/proxy-turn-vk-android](https://github.com/SpaceNeuroX/proxy-turn-vk-android))
- **Автор форка и интеграции режима VK Teams (`v2.1.2`)**: © 2026 **Ars-hu** ([Ars-hu/focsq](https://github.com/Ars-hu/focsq))

Все права на визуальное оформление, логотип, иконки и название оригинального **FOCSQ** принадлежат **luminescq**.
