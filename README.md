# OwlTun

**English** | [Русский](README.ru.md)

VPN client for Steam Deck Game Mode. OwlTun is a [Decky Loader](https://github.com/SteamDeckHomebrew/decky-loader) plugin that connects to VLESS, WireGuard and OpenVPN servers from the Quick Access menu.

## Features

- Connect, disconnect and switch locations without leaving Game Mode
- VLESS over TLS or REALITY, powered by the bundled Xray-core
- VLESS subscriptions with automatic updates
- WireGuard `.conf` and OpenVPN `.ovpn` profiles
- Full-screen settings page and diagnostics

## Requirements

- Steam Deck with [Decky Loader](https://github.com/SteamDeckHomebrew/decky-loader)
- VLESS: `/dev/net/tun` and an active `systemd-resolved` that handles system DNS
- WireGuard: `wireguard-tools`
- OpenVPN: `openvpn`

Xray-core is included in the plugin ZIP. The WireGuard and OpenVPN tools are not.

## Installation

1. Download `OwlTun-<version>.zip` from [Releases](../../releases). Do not use the `-source.zip` file.
2. Install the ZIP through Decky Loader.
3. Open OwlTun and press the gear button in its header. Check your system under **Diagnostics**.

### Updating

Open **Updates** in settings and press **Update to …**. OwlTun checks the latest stable release on GitHub, and Decky asks for confirmation, verifies the SHA-256 and installs it. Updating disconnects the VPN. Profiles and subscriptions are kept. Pre-releases are not offered.

You can also install a newer ZIP manually. Disconnect the active tunnel first.

## Usage

1. In settings, open **Add** and paste a `vless://`, `hysteria2://`, `hy2://` or HTTPS subscription URL. You can also import a `.vless`, `.hy2`, `.conf` or `.ovpn` file.

2. In the plugin panel, choose a **Source** and a **Location**. Source appears only when there are several.
3. Press **Connect**.

Choosing another location does not interrupt the current connection. Press **Switch to …** to apply it.

For VLESS and Hysteria 2, **TUN active** means that Xray is running and the network interface exists. Check your external IP, DNS, IPv6 and in-game UDP after the first connection.

### Subscriptions

OwlTun accepts mixed lists of supported proxy links in plain text or Base64. In **Add**, choose **HTTPS subscription** for a subscription URL or **Proxy profile** for an individual proxy link, including an HTTPS proxy.

The refresh interval can be 1 to 720 hours. If it is blank, OwlTun uses the provider's `profile-update-interval`, or 24 hours if there is none. Updates run in the background while Decky is running. After a failed update, the last list is kept and OwlTun retries in 15 minutes.

If the provider removes the location you are using, it stays connected until you disconnect.

## Supported formats

| Protocol | Supported |
|---|---|
| VLESS security | TLS, REALITY |
| VLESS transport | TCP (optional Vision), WebSocket, gRPC, XHTTP (basic options) |
| Hysteria 2 | TLS, password, optional SNI and one UDP port. The network must allow outbound UDP. |
| Trojan | `trojan://`, TLS or REALITY, TCP, WebSocket, gRPC and basic XHTTP |
| Shadowsocks | `ss://`, SIP002 and legacy Base64, AEAD and Shadowsocks 2022 ciphers. External plugins are unsupported. |
| VMess | `vmess://` Base64 JSON, AEAD with `alterId=0`, TCP, WebSocket, gRPC and basic XHTTP |
| SOCKS5 | `socks5://host:port`, optional username and password. UDP requires server support. |
| HTTP(S) | `http://host:port` or `https://host:port`, optional username and password. TCP only. |
| WireGuard | `.conf` |
| OpenVPN | `.ovpn` |

AmneziaWG, `vpn://` keys and `.vpn` files are not supported.

## Security and limitations

- The plugin runs as root. Import only configs you trust.
- Profiles and subscriptions are stored on the device without encryption. Config and subscription files are readable only by their owner.
- There is no kill switch. If the tunnel stops, traffic goes through the regular connection.
- More specific routes, including the local network, may bypass the VLESS tunnel.
- The VLESS server name is resolved through system DNS before the tunnel starts. After that, Xray sends DNS queries to Cloudflare over HTTPS.
- Unloading the plugin stops Xray.

## Development

You need Node.js 24, Python 3.11 and PowerShell.

Build the frontend:

```bash
npm ci
npm run build
```

Run the checks:

```bash
npm exec -- tsc --noEmit
python -m unittest discover -s tests
```

Build the plugin ZIP:

```powershell
.\package.ps1
```

The result is saved to `release/OwlTun.zip`. Add `-SkipBuild` to package an existing frontend build. The script downloads Xray-core and verifies its SHA-256.

To update Xray-core, change its version and archive hash in `package.ps1`, and the binary hash in `py_modules/owltun/xray.py`.

## License

[MIT](LICENSE). The plugin ZIP includes [Xray-core 26.12.22](https://github.com/XTLS/Xray-core/tree/v26.12.22), licensed under MPL-2.0.
