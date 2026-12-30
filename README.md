# Amnezia Decky

Плагин [Decky Loader](https://github.com/SteamDeckHomebrew/decky-loader) для управления VLESS, WireGuard и OpenVPN на Steam Deck.

## VLESS на Steam Deck

1. Перед обновлением отключите старый туннель. Профили AmneziaWG остаются в списке как Unsupported, их можно удалить. Импорт `vpn://` и `.vpn` отключён.
2. Установите ZIP плагина через Decky. В Environment проверьте Xray, TUN и resolvectl. Для системного DNS нужны работающий systemd-resolved и его использование системой.
3. В Import Profile вставьте одну ссылку `vless://` или укажите путь к текстовому файлу с этой ссылкой. Имя берётся из фрагмента ссылки. Поддерживаются TLS и REALITY, TCP с опциональным Vision, базовые WS, gRPC и XHTTP. Подписки и расширенные параметры XHTTP не поддерживаются.
4. Нажмите Connect либо выберите Make primary для быстрого переключения. TUN active означает, что запущен процесс и появился интерфейс. Проверьте внешний IP, DNS, IPv6 и UDP в игре. После отключения и сна проверьте восстановление сети.

Плагин запускается от root. Используйте только доверенные конфиги. Профили хранятся на диске без шифрования, новые файлы создаются с правами 0600. Имя сервера разрешается до запуска туннеля системным DNS. Затем Xray направляет DNS через Cloudflare DoH. Более специфичные маршруты, включая локальную сеть, могут обходить туннель. Kill switch отсутствует. Выгрузка плагина останавливает Xray.

## Зависимости

В ZIP включён Linux amd64 [Xray-core 26.12.22](https://github.com/XTLS/Xray-core/tree/v26.12.22) с лицензией MPL-2.0. Сборщик загружает официальный архив и проверяет SHA-256. При обновлении движка обновите хеш архива в `package.ps1` и самого файла в `xray.py`. Для WireGuard и OpenVPN по-прежнему нужны системные `wireguard-tools` и `openvpn` соответственно.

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
