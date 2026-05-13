# Amnezia Decky

Плагин для [Decky Loader](https://github.com/SteamDeckHomebrew/decky-loader), который позволяет управлять экспортированными профилями Amnezia VPN прямо из Game Mode на Steam Deck.

## Что умеет сейчас

- сохранять конфиги `.conf` и `.ovpn` в самом плагине;
- импортировать `vpn://` и файлы `.vpn` в формате Amnezia;
- импортировать профиль по абсолютному пути к файлу на Steam Deck;
- подключать и отключать профили без перехода в Desktop Mode;
- показывать активный профиль, доступные зависимости и последние сообщения команд;
- хранить backend-логи отдельно от пользовательских настроек.

## Что важно понимать

Этот проект делает упор на практичный MVP:

- поддерживаются экспортированные конфиги:
  - `AmneziaWG` через `awg-quick`;
  - `WireGuard` через `wg-quick`;
  - `OpenVPN` через `openvpn`;
- поддерживаются ключи `vpn://`, если после декодирования или cloud-resolve они дают готовый клиентский `AmneziaWG`, `WireGuard` или `OpenVPN` конфиг;
- `cloud/subscription key` импортируется через `api_endpoint` из ключа и сохраняется как локальный нативный профиль;
- `full-access` ключи, которым нужен полный flow официального клиента Amnezia с управлением сервером, в этой версии не поддержаны;
- `XRay`, `IKEv2`, GUI-специфичные фичи клиента Amnezia и split tunneling из официального приложения в этой версии не реализованы.
- формат `vpn://` реализован по поведению open-source клиента Amnezia; перед публичной дистрибуцией проверьте совместимость лицензирования с upstream `GPL-3.0`.

## Зависимости на Steam Deck

Установите только те инструменты, которые нужны под ваш тип профиля:

- `amneziawg-tools` и рабочий backend AmneziaWG для `AmneziaWG`;
- `wireguard-tools` для `WireGuard`;
- `openvpn` для `.ovpn`.

Плагин запускается с флагом `_root`, потому что поднимает и опускает VPN-интерфейсы на уровне системы.

## Разработка

Шаблон фронтенда основан на актуальном decky-plugin-template.

### Сборка фронтенда

```bash
npm install
npm run build
```

Если предпочитаете `pnpm`, структура проекта совместима и с ним:

```bash
pnpm i
pnpm run build
```

Если `npm` в вашей среде не может писать в глобальный cache, используйте локальный:

```bash
npm install --cache .npm-cache
npm run build --cache .npm-cache
```

### Сборка zip для Decky

В проект добавлен PowerShell-скрипт, который собирает фронтенд и упаковывает готовый Decky zip:

```powershell
.\package.ps1
```

Готовый архив появится в:

```text
.\release\AmneziaDecky.zip
```

Если фронтенд уже собран и нужно только переупаковать архив:

```powershell
.\package.ps1 -SkipBuild
```

### Локальная проверка Python-части

```bash
py -m unittest discover -s tests
```

## Архитектура

- [main.py](/D:/project_win/steam_plugin_amnesia/main.py) — точка входа Decky и async-обёртка над Python backend.
- [py_modules/amnezia_decky/core.py](/D:/project_win/steam_plugin_amnesia/py_modules/amnezia_decky/core.py) — хранение профилей, проверка зависимостей и запуск VPN-команд.
- [src/index.tsx](/D:/project_win/steam_plugin_amnesia/src/index.tsx) — интерфейс Decky для импорта профиля и управления подключением.

## Потенциальные следующие шаги

- добавить редактирование существующего профиля;
- расширить поддержку `vpn://` для full-access сценариев и дополнительных протоколов Amnezia;
- добавить tail системных логов и расширенную диагностику маршрутов/DNS;
- упаковать проект под публикацию в decky-plugin-database.
