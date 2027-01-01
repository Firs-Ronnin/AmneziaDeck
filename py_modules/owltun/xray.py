from __future__ import annotations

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
LINK_KINDS = {"vless": "vless", "hysteria2": "hysteria2", "hy2": "hysteria2"}
XRAY_KINDS = frozenset(LINK_KINDS.values())


def link_kind(link: str) -> str | None:
    scheme, separator, _ = link.partition("://")
    return LINK_KINDS.get(scheme.lower()) if separator else None


def parse_link(link: str) -> tuple[str, dict]:
    if link_kind(link) == "hysteria2":
        return parse_hysteria2_link(link)
    return parse_vless_link(link)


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

    net = q.get("type", "tcp")
    security = q.get("security", "none")
    flow = q.get("flow", "")
    if net not in ("tcp", "raw", "ws", "grpc", "xhttp"):
        raise ValueError("Unsupported VLESS transport.")
    if security not in ("tls", "reality"):
        raise ValueError("VLESS requires TLS or REALITY.")
    if q.get("encryption", "none") != "none" or q.get("headerType", "none") != "none":
        raise ValueError("Unsupported VLESS encryption or TCP header.")
    if flow and (flow != "xtls-rprx-vision" or net not in ("tcp", "raw")):
        raise ValueError("Vision requires TCP.")
    allowed = {"type", "security", "flow", "encryption", "headerType", "sni", "fp"}
    stream = {"network": net, "security": security}
    tls = {"serverName": q.get("sni") or host}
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
    else:
        allowed.update(("alpn", "allowInsecure", "insecure"))
        if any(q.get(k, "0") not in ("0", "false") for k in ("allowInsecure", "insecure")):
            raise ValueError("Disabling TLS verification is not supported.")
        if q.get("alpn"):
            tls["alpn"] = q["alpn"].split(",")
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
    if any(k not in allowed and v for k, v in pairs):
        raise ValueError("Unsupported VLESS link parameters.")
    name = unquote(url.fragment).strip() or host
    return name, {
        "protocol": "vless", "tag": "proxy", "streamSettings": stream,
        "settings": {"address": host, "port": port, "id": user, "encryption": "none", "flow": flow},
    }


def configuration(link: str, interface: str, resolve: bool = True) -> bytes:
    _, outbound = parse_link(link)
    # Resolve before taking over DNS to avoid a bootstrap loop.
    server = outbound["settings"]
    if resolve:
        socket_type = socket.SOCK_DGRAM if outbound["protocol"] == "hysteria" else socket.SOCK_STREAM
        server["address"] = socket.getaddrinfo(server["address"], server["port"],
                                               type=socket_type)[0][4][0]
    return json.dumps({
        "log": {"loglevel": "none"},
        "dns": {"servers": ["https://1.1.1.1/dns-query"]},
        "inbounds": [{"tag": "tun", "protocol": "tun", "port": 0, "settings": {
            "name": interface, "mtu": 1400, "gateway": ["198.18.0.1/30", "fd42:deca::1/126"],
            "autoSystemRoutingTable": ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"],
            "autoOutboundsInterface": "auto", "autoSystemDnsToGateway": True,
        }}],
        "outbounds": [outbound, {"protocol": "dns", "tag": "dns"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["tun"], "port": 53,
                               "outboundTag": "dns"}]},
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
