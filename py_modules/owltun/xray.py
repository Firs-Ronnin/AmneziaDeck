from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

BINARY = Path(__file__).resolve().parents[2] / "bin/linux-x86_64/xray"
SHA256 = "1c5640ac2686869b34620ced0677c46482279bd371fb290dc4bade4a5fec7fcd"
LINK_KINDS = {
    "vless": "vless", "hysteria2": "hysteria2", "hy2": "hysteria2",
    "trojan": "trojan", "ss": "shadowsocks", "vmess": "vmess",
    "socks5": "socks5", "http": "http", "https": "https",
}
XRAY_KINDS = frozenset(LINK_KINDS.values())
SS_AEAD = {"aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305",
           "xchacha20-poly1305", "xchacha20-ietf-poly1305"}
SS_2022 = {"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32,
           "2022-blake3-chacha20-poly1305": 32}


def link_kind(link: str) -> str | None:
    scheme, separator, _ = link.partition("://")
    return LINK_KINDS.get(scheme.lower()) if separator else None


def parse_link(link: str) -> tuple[str, dict]:
    if len(link) > 16384 or any(c.isspace() or ord(c) < 32 for c in link):
        raise ValueError("Invalid proxy link.")
    kind = link_kind(link)
    if kind in ("socks5", "http", "https"):
        return parse_basic_proxy_link(link, kind)
    parser = {
        "vless": parse_vless_link, "hysteria2": parse_hysteria2_link,
        "trojan": parse_trojan_link, "shadowsocks": parse_shadowsocks_link, "vmess": parse_vmess_link,
    }.get(kind)
    if parser is None:
        raise ValueError("Unsupported proxy link scheme.")
    return parser(link)


def parse_basic_proxy_link(link: str, kind: str) -> tuple[str, dict]:
    try:
        url = urlsplit(link)
        default_port = {"socks5": 1080, "http": 80, "https": 443}[kind]
        settings = endpoint_settings(url.hostname, default_port if url.port is None else url.port)
        if url.path not in ("", "/") or url.query:
            raise ValueError
        if url.username is not None:
            user = unquote(url.username, errors="strict")
            password = unquote(url.password or "", errors="strict")
            if not user or not password or any(ord(char) < 32 or ord(char) == 127 for char in user + password):
                raise ValueError
            settings.update(user=user, **{"pass": password})
    except ValueError:
        raise ValueError("Invalid proxy URL. Use a host and port with optional username and password.") from None
    outbound = {"protocol": "socks" if kind == "socks5" else "http", "tag": "proxy", "settings": settings}
    if kind == "https":
        outbound["streamSettings"] = {
            "network": "tcp", "security": "tls",
            "tlsSettings": {"serverName": settings["address"]},
        }
    return unquote(url.fragment).strip() or settings["address"], outbound


def decode_base64(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def endpoint_settings(host: str | None, port: int | None) -> dict:
    if not host or not re.fullmatch(r"[a-zA-Z0-9._:-]+", host) or not port or not 1 <= port <= 65535:
        raise ValueError
    return {"address": host, "port": port}


def parse_trojan_link(link: str) -> tuple[str, dict]:
    try:
        url = urlsplit(link)
        settings = endpoint_settings(url.hostname, url.port)
        userinfo, separator, _ = url.netloc.rpartition("@")
        password = unquote(userinfo, errors="strict")
        pairs = parse_qsl(url.query, keep_blank_values=True, strict_parsing=True)
        query = dict(pairs)
        if not separator or not password or url.path not in ("", "/") or len(query) != len(pairs):
            raise ValueError
    except ValueError:
        raise ValueError("Invalid Trojan link, password or server address.") from None
    query.setdefault("security", "tls")
    stream = stream_settings(query, settings["address"], "Trojan", {"headerType"})
    return unquote(url.fragment).strip() or settings["address"], {
        "protocol": "trojan", "tag": "proxy", "streamSettings": stream,
        "settings": {**settings, "password": password},
    }


def parse_shadowsocks_link(link: str) -> tuple[str, dict]:
    body, _, fragment = link.split("://", 1)[1].partition("#")
    address, _, query_text = body.partition("?")
    try:
        query = parse_qsl(query_text, keep_blank_values=True, strict_parsing=True)
        legacy = "@" not in address
        if legacy:
            address = decode_base64(address).decode()
        userinfo, separator, endpoint = address.rpartition("@")
        if not separator:
            raise ValueError
        url = urlsplit("//" + endpoint)
        if url.path not in ("", "/") or url.query or url.fragment or url.username is not None:
            raise ValueError
        settings = endpoint_settings(url.hostname, url.port)
        if legacy:
            method, _, password = userinfo.partition(":")
        else:
            method, colon, password = userinfo.partition(":")
            if colon:
                method = unquote(method, errors="strict")
                password = unquote(password, errors="strict")
            else:
                decoded = decode_base64(unquote(userinfo, errors="strict")).decode()
                method, _, password = decoded.partition(":")
        if not password:
            raise ValueError
    except ValueError:
        raise ValueError("Invalid Shadowsocks link, credentials or server address.") from None
    if any(key == "plugin" and value for key, value in query):
        raise ValueError("External Shadowsocks plugins are not supported.")
    if method not in SS_AEAD and method not in SS_2022:
        raise ValueError("Unsupported Shadowsocks cipher. Use AEAD or Shadowsocks 2022.")
    if method in SS_2022:
        try:
            if any(len(decode_base64(key)) != SS_2022[method] for key in password.split(":")):
                raise ValueError
        except ValueError:
            raise ValueError("Invalid Shadowsocks 2022 key length or encoding.") from None
    return unquote(fragment).strip() or settings["address"], {
        "protocol": "shadowsocks", "tag": "proxy",
        "settings": {**settings, "method": method, "password": password},
    }


def parse_vmess_link(link: str) -> tuple[str, dict]:
    try:
        data = json.loads(decode_base64(link.split("://", 1)[1]))
        if not isinstance(data, dict):
            raise ValueError
        host, port = data["add"], data["port"]
        if not isinstance(host, str) or not re.fullmatch(r"[0-9]{1,5}", str(port)):
            raise ValueError
        settings = endpoint_settings(host, int(port))
        user = str(uuid.UUID(str(data["id"])))
    except (KeyError, ValueError):
        raise ValueError("Invalid VMess Base64 JSON link, UUID or server address.") from None
    if str(data.get("aid", 0)) != "0":
        raise ValueError("VMess requires alterId 0.")
    cipher = data.get("scy") or "auto"
    if cipher not in ("auto", "aes-128-gcm", "chacha20-poly1305"):
        raise ValueError("Unsupported VMess cipher.")
    if any(data.get(key) for key in ("vcn", "pcs", "ech")):
        raise ValueError("Unsupported VMess TLS parameters.")
    query = {
        "type": str(data.get("net") or "tcp"),
        "security": str(data.get("tls") or "none"),
        "headerType": str(data.get("type") or "none"),
    }
    for key in ("sni", "fp", "alpn", "insecure", "allowInsecure"):
        if data.get(key):
            query[key] = str(data[key]).lower() if isinstance(data[key], bool) else str(data[key])
    for key in ("host", "path"):
        if data.get(key):
            target = "serviceName" if key == "path" and query["type"] == "grpc" else key
            query[target] = str(data[key])
    if query["type"] == "grpc" and data.get("serviceName"):
        query["serviceName"] = str(data["serviceName"])
    if query["type"] == "grpc" and query["headerType"] in ("gun", "multi"):
        query["mode"] = query.pop("headerType")
    if data.get("mode"):
        query["mode"] = str(data["mode"])
    stream = stream_settings(query, host, "VMess", {"headerType"}, allow_plain=True)
    return str(data.get("ps") or "").strip() or host, {
        "protocol": "vmess", "tag": "proxy", "streamSettings": stream,
        "settings": {**settings, "id": user, "security": cipher},
    }


def parse_hysteria2_link(link: str) -> tuple[str, dict]:
    try:
        if len(link) > 16384 or any(c.isspace() or ord(c) < 32 for c in link):
            raise ValueError
        url = urlsplit(link)
        host = url.hostname
        credentials, separator, endpoint = url.netloc.rpartition("@")
        endpoint_port = endpoint.rpartition("]:")[2] if endpoint.startswith("[") else endpoint.partition(":")[2]
    except ValueError:
        raise ValueError("Invalid Hysteria 2 link or server address.") from None
    if "," in endpoint_port or "-" in endpoint_port:
        raise ValueError("Hysteria 2 port ranges are not supported.")
    try:
        port = url.port if url.port is not None else 443
        auth = unquote(credentials, errors="strict")
        if (not host or not re.fullmatch(r"[a-zA-Z0-9._:-]+", host) or not port
                or not separator or not auth or any(ord(c) < 32 for c in auth)
                or url.path not in ("", "/")):
            raise ValueError
        pairs = parse_qsl(url.query, keep_blank_values=True, strict_parsing=True)
        query = dict(pairs)
        if len(query) != len(pairs):
            raise ValueError
    except ValueError:
        raise ValueError("Invalid Hysteria 2 link, password or server address.") from None

    if query.get("insecure", "0") not in ("0", "false"):
        raise ValueError("Disabling TLS verification is not supported.")
    if any(key not in ("sni", "insecure") for key in query):
        raise ValueError("Unsupported Hysteria 2 parameters. Use TLS with a single port and no obfuscation.")
    return unquote(url.fragment).strip() or host, {
        "protocol": "hysteria",
        "tag": "proxy",
        "settings": {"version": 2, "address": host, "port": port},
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": {"serverName": query.get("sni") or host},
            "hysteriaSettings": {"version": 2, "auth": auth},
        },
    }


def parse_vless_link(link: str) -> tuple[str, dict]:
    try:
        if len(link) > 16384 or any(c.isspace() for c in link):
            raise ValueError
        url = urlsplit(link)
        host, port = url.hostname, url.port
        user = str(uuid.UUID(url.username or ""))
        if (url.scheme != "vless" or not host or not port or url.password is not None
                or url.path not in ("", "/") or not re.fullmatch(r"[a-zA-Z0-9._:-]+", host)):
            raise ValueError
        pairs = parse_qsl(url.query, keep_blank_values=True, strict_parsing=True)
        q = dict(pairs)
        if len(pairs) != len(q):
            raise ValueError
    except ValueError:
        raise ValueError("Invalid VLESS link, UUID or server address.") from None

    flow = q.get("flow", "")
    if q.get("encryption", "none") != "none":
        raise ValueError("Unsupported VLESS encryption.")
    if flow and (flow != "xtls-rprx-vision" or q.get("type", "tcp") not in ("tcp", "raw")):
        raise ValueError("Vision requires TCP.")
    stream = stream_settings(q, host, "VLESS", {"flow", "encryption", "headerType"})
    name = unquote(url.fragment).strip() or host
    return name, {
        "protocol": "vless", "tag": "proxy", "streamSettings": stream,
        "settings": {"address": host, "port": port, "id": user, "encryption": "none", "flow": flow},
    }


def stream_settings(q: dict[str, str], host: str, protocol: str, extra: set[str],
                    allow_plain: bool = False) -> dict:
    net = q.get("type", "tcp")
    security = q.get("security", "none")
    if net not in ("tcp", "raw", "ws", "grpc", "xhttp"):
        raise ValueError(f"Unsupported {protocol} transport.")
    if security not in ("tls", "reality") and not (allow_plain and security == "none"):
        raise ValueError(f"Unsupported {protocol} transport security.")
    if q.get("headerType", "none") != "none":
        raise ValueError(f"Unsupported {protocol} transport header.")
    allowed = {"type", "security", "sni", "fp", "alpn", "allowInsecure", "insecure"} | extra
    stream = {"network": net, "security": security}
    tls = {"serverName": q.get("sni") or host}
    if any(q.get(k, "0") not in ("0", "false") for k in ("allowInsecure", "insecure")):
        raise ValueError("Disabling TLS verification is not supported.")
    if q.get("fp"):
        tls["fingerprint"] = q["fp"]
    if security == "reality":
        allowed.update(("pbk", "sid", "spx"))
        if not q.get("sni") or not re.fullmatch(r"[\w-]{43}", q.get("pbk", ""), re.ASCII):
            raise ValueError("REALITY requires SNI and a valid public key.")
        if not re.fullmatch(r"(?:[a-fA-F0-9]{2}){0,8}", q.get("sid", "")):
            raise ValueError("Invalid REALITY short ID.")
        tls.setdefault("fingerprint", "chrome")
        tls.update(password=q["pbk"], shortId=q.get("sid", ""), spiderX=q.get("spx") or "/")
    elif security == "tls":
        if q.get("alpn"):
            tls["alpn"] = q["alpn"].split(",")
    if security != "none":
        stream[security + "Settings"] = tls
    if net in ("ws", "xhttp"):
        allowed.update(("host", "path"))
        settings = {"path": q.get("path") or "/", "host": q.get("host") or tls["serverName"]}
        if net == "xhttp":
            allowed.add("mode")
            settings["mode"] = q.get("mode") or "auto"
        stream[net + "Settings"] = settings
    elif net == "grpc":
        allowed.update(("serviceName", "authority", "mode"))
        if q.get("mode", "") not in ("", "gun", "multi"):
            raise ValueError("Unsupported gRPC mode.")
        stream["grpcSettings"] = {"serviceName": q.get("serviceName", ""),
                                  "authority": q.get("authority", ""), "multiMode": q.get("mode") == "multi"}
    if any(k not in allowed and v for k, v in q.items()):
        raise ValueError(f"Unsupported {protocol} link parameters.")
    return stream


def configuration(link: str, interface: str, resolve: bool = True) -> bytes:
    _, outbound = parse_link(link)
    # Resolve before taking over DNS to avoid a bootstrap loop.
    server = outbound["settings"]
    if resolve:
        socket_type = socket.SOCK_DGRAM if outbound["protocol"] == "hysteria" else socket.SOCK_STREAM
        server["address"] = socket.getaddrinfo(server["address"], server["port"],
                                               type=socket_type)[0][4][0]
    outbounds = [outbound, {"protocol": "dns", "tag": "dns"}]
    rules = [{"type": "field", "inboundTag": ["tun"], "port": 53, "outboundTag": "dns"}]
    if outbound["protocol"] == "http":
        outbounds.append({"protocol": "blackhole", "tag": "block-udp"})
        rules.append({"type": "field", "inboundTag": ["tun"], "network": "udp", "outboundTag": "block-udp"})
    return json.dumps({
        "log": {"loglevel": "none"},
        "dns": {"servers": ["https://1.1.1.1/dns-query"]},
        "inbounds": [{"tag": "tun", "protocol": "tun", "port": 0, "settings": {
            "name": interface, "mtu": 1400, "gateway": ["198.18.0.1/30", "fd42:deca::1/126"],
            "autoSystemRoutingTable": ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"],
            "autoOutboundsInterface": "auto", "autoSystemDnsToGateway": True,
        }}],
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }).encode()


class Xray:
    def __init__(self):
        self.process: subprocess.Popen | None = None
        self.interface = ""

    def active(self, interface: str) -> bool:
        return (self.interface == interface and self.process is not None
                and self.process.poll() is None and Path("/sys/class/net", interface).exists())

    def stop(self):
        proc = self.process
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        self.process = None
        self.interface = ""

    def start(self, path: str, interface: str, env: dict) -> str:
        return self.start_link(Path(path).read_text(encoding="utf-8").strip(), interface, env)

    def start_link(self, link: str, interface: str, env: dict) -> str:
        if not BINARY.is_file() or hashlib.sha256(BINARY.read_bytes()).hexdigest() != SHA256:
            raise RuntimeError("Missing or damaged Xray. Install the complete Decky ZIP.")
        if not os.access("/dev/net/tun", os.R_OK | os.W_OK):
            raise RuntimeError("TUN unavailable. Check /dev/net/tun and Decky root access.")
        if not shutil.which("resolvectl", path=env["PATH"]):
            raise RuntimeError("Xray DNS requires systemd-resolved and resolvectl.")
        if not os.access(BINARY, os.X_OK):
            BINARY.chmod(0o755)
        data = configuration(link, interface)
        command = [str(BINARY), "run", "-format", "json", "-c", "stdin:"]
        # Never pass credentials on the command line or return core output to Decky.
        options = dict(env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if subprocess.run(command + ["-test"], input=data, timeout=10, **options).returncode:
            raise RuntimeError("Xray rejected the profile configuration.")
        self.stop()
        if Path("/sys/class/net", interface).exists():
            raise RuntimeError("TUN name already in use. Check for an existing Xray process.")
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, **options)
        self.interface = interface
        try:
            with self.process.stdin as pipe:
                pipe.write(data)
            for _ in range(60):
                if self.process.poll() is not None:
                    break
                if self.active(interface):
                    time.sleep(0.5)
                    if self.active(interface):
                        return "Xray TUN is up. Remote connectivity is not verified."
                time.sleep(0.1)
            raise RuntimeError("Xray startup failed. Check systemd-resolved, TUN and conflicting routes.")
        except Exception:
            self.stop()
            raise
