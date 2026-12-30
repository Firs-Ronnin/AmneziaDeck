from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SYSTEM_COMMAND_PATH = "/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin"

AMNEZIA_MARKERS = re.compile(
    r"^\s*(jc|jmin|jmax|s1|s2|h1|h2|h3|h4)\s*=",
    re.IGNORECASE | re.MULTILINE,
)

AMNEZIA_SUPPORTED_PROTOCOLS = {
    "awg": "amneziawg",
    "wireguard": "wireguard",
    "openvpn": "openvpn",
}

AMNEZIA_JSON_HINTS = frozenset(
    {
        "api_endpoint",
        "api_key",
        "config_version",
        "containers",
        "defaultContainer",
        "hostName",
        "protocol",
    }
)

AMNEZIA_AWG_FIELDS = (
    "Jc",
    "Jmin",
    "Jmax",
    "S1",
    "S2",
    "H1",
    "H2",
    "H3",
    "H4",
)

CloudConfigFetcher = Callable[[Mapping[str, Any]], str | Mapping[str, Any]]


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def normalize_text(value: str) -> str:
    normalized = value.replace("\r\n", "\n").replace("\r", "\n").strip()
    return f"{normalized}\n"


def is_amnezia_vpn_key(value: str) -> bool:
    return value.strip().lower().startswith("vpn://")


def parse_json_object(value: str) -> dict[str, Any] | None:
    try:
        payload = json.loads(value)
    except json.JSONDecodeError:
        return None

    if isinstance(payload, dict):
        return payload

    return None


def is_amnezia_payload(payload: Mapping[str, Any]) -> bool:
    return any(key in payload for key in AMNEZIA_JSON_HINTS)


def _base64url_decode(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("utf-8"))


def _qt_uncompress_maybe(value: bytes) -> bytes:
    # Qt qCompress prefixes zlib data with the original size in big-endian order.
    if len(value) < 5:
        return value

    try:
        expected_size = struct.unpack(">I", value[:4])[0]
        decompressed = zlib.decompress(value[4:])
    except (struct.error, zlib.error):
        return value

    if expected_size and len(decompressed) != expected_size:
        return value

    return decompressed or value


def decode_amnezia_vpn_key(key_text: str) -> dict[str, Any]:
    payload = key_text.strip()
    if payload.lower().startswith("vpn://"):
        payload = payload[6:]

    if not payload:
        raise ValueError("Ключ vpn:// пустой.")

    try:
        decoded = _base64url_decode(payload)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("Не удалось декодировать ключ vpn://.") from exc

    decoded = _qt_uncompress_maybe(decoded)

    try:
        config = json.loads(decoded.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Ключ vpn:// не содержит корректный JSON конфиг.") from exc

    if not isinstance(config, dict):
        raise ValueError("Ключ vpn:// декодирован, но конфиг имеет неожиданный формат.")

    return config


def _request_cloud_config(endpoint: str, access_token: str) -> str:
    request_body = json.dumps(
        {
            "public_key": "",
            "certificate": "",
        }
    ).encode("utf-8")

    parsed = urllib.parse.urlparse(endpoint)
    if not parsed.scheme:
        endpoint = f"https://{endpoint}"
        parsed = urllib.parse.urlparse(endpoint)

    candidate_endpoints = [endpoint]
    if parsed.scheme == "https":
        candidate_endpoints.append(urllib.parse.urlunparse(parsed._replace(scheme="http")))

    last_error: Exception | None = None

    for candidate in candidate_endpoints:
        request = urllib.request.Request(
            candidate,
            data=request_body,
            headers={
                "Authorization": f"Api-Key {access_token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                response_payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            details = exc.read().decode("utf-8", errors="replace").strip()
            suffix = f": {details}" if details else ""
            raise RuntimeError(
                f"Сервер Amnezia вернул HTTP {exc.code}{suffix}"
            ) from exc
        except (TimeoutError, OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
            last_error = exc
            continue

        config_text = response_payload.get("config")
        if isinstance(config_text, str) and config_text.strip():
            return config_text

        raise RuntimeError("Сервер Amnezia ответил без поля config.")

    if last_error is None:
        raise RuntimeError("Не удалось получить cloud-конфиг Amnezia.")

    raise RuntimeError(f"Не удалось получить cloud-конфиг Amnezia: {last_error}")


def resolve_amnezia_payload(
    payload: Mapping[str, Any],
    cloud_config_fetcher: CloudConfigFetcher | None = None,
) -> dict[str, Any]:
    containers = payload.get("containers")
    if payload.get("config_version") and not containers:
        endpoint = str(payload.get("api_endpoint") or "").strip()
        access_token = str(payload.get("api_key") or "").strip()
        if not endpoint or not access_token:
            raise ValueError(
                "Ключ vpn:// похож на cloud/subscription key, но не содержит api_endpoint/api_key."
            )

        if cloud_config_fetcher is None:
            fetched: str | Mapping[str, Any] = _request_cloud_config(endpoint, access_token)
        else:
            fetched = cloud_config_fetcher(payload)

        if isinstance(fetched, Mapping):
            cloud_payload = dict(fetched)
        else:
            cloud_payload = decode_amnezia_vpn_key(str(fetched))

        merged = dict(payload)
        for key in ("containers", "defaultContainer", "description", "dns1", "dns2", "hostName"):
            if key in cloud_payload:
                merged[key] = cloud_payload[key]
        merged["cloudConfig"] = cloud_payload
        return merged

    return dict(payload)


def _extract_inline_config_text(last_config: str) -> str | None:
    parsed = parse_json_object(last_config)
    if parsed is not None:
        config_text = parsed.get("config")
        if isinstance(config_text, str) and config_text.strip():
            return normalize_text(config_text)

    stripped = last_config.strip()
    if stripped and (
        stripped.startswith("[Interface]")
        or stripped.startswith("client")
        or "<ca>" in stripped
        or "remote " in stripped
    ):
        return normalize_text(last_config)

    return None


def _build_wireguard_config(
    protocol_name: str,
    protocol_payload: Mapping[str, Any],
    payload: Mapping[str, Any],
) -> str:
    host_name = str(payload.get("hostName") or protocol_payload.get("hostName") or "").strip()
    private_key = str(protocol_payload.get("client_priv_key") or "").strip()
    client_ip = str(protocol_payload.get("client_ip") or "").strip()
    server_public_key = str(protocol_payload.get("server_pub_key") or "").strip()
    port_value = protocol_payload.get("port") or payload.get("port")
    port = str(port_value).strip() if port_value is not None else ""

    if not host_name or not private_key or not client_ip or not server_public_key or not port:
        raise ValueError(
            "Ключ vpn:// не содержит готовый клиентский "
            f"{'AmneziaWG' if protocol_name == 'awg' else 'WireGuard'}-конфиг. "
            "Похоже, это full-access ключ или неподдерживаемый формат."
        )

    if "/" not in client_ip:
        client_ip = f"{client_ip}/32"

    lines = [
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {client_ip}",
    ]

    dns_values = [
        str(payload.get("dns1") or "").strip(),
        str(payload.get("dns2") or "").strip(),
    ]
    dns_values = [value for value in dns_values if value]
    if dns_values:
        lines.append(f"DNS = {', '.join(dns_values)}")

    if protocol_name == "awg":
        for key in AMNEZIA_AWG_FIELDS:
            field_value = str(protocol_payload.get(key) or "").strip()
            if field_value:
                lines.append(f"{key} = {field_value}")

    lines.extend(
        [
            "",
            "[Peer]",
            f"PublicKey = {server_public_key}",
        ]
    )

    preshared_key = str(protocol_payload.get("psk_key") or "").strip()
    if preshared_key:
        lines.append(f"PresharedKey = {preshared_key}")

    allowed_ips = protocol_payload.get("allowed_ips")
    if isinstance(allowed_ips, list):
        allowed_ips_string = ", ".join(str(item).strip() for item in allowed_ips if str(item).strip())
    else:
        allowed_ips_string = str(allowed_ips or "").strip()
    if not allowed_ips_string:
        allowed_ips_string = "0.0.0.0/0, ::/0"

    lines.extend(
        [
            f"AllowedIPs = {allowed_ips_string}",
            f"Endpoint = {host_name}:{port}",
        ]
    )

    return normalize_text("\n".join(lines))


def _extract_native_config_text_from_payload(
    protocol_name: str,
    protocol_payload: Mapping[str, Any],
    payload: Mapping[str, Any],
) -> str:
    last_config = protocol_payload.get("last_config")
    if isinstance(last_config, str):
        inline_config = _extract_inline_config_text(last_config)
        if inline_config is not None:
            return inline_config

    direct_config = protocol_payload.get("config")
    if isinstance(direct_config, str) and direct_config.strip():
        return normalize_text(direct_config)

    if protocol_name in {"awg", "wireguard"}:
        return _build_wireguard_config(protocol_name, protocol_payload, payload)

    raise ValueError(
        "Ключ vpn:// не содержит готовый OpenVPN-клиентский конфиг. "
        "Скорее всего это full-access ключ, которому нужен официальный клиент Amnezia."
    )


def extract_native_profile_from_amnezia_payload(
    payload: Mapping[str, Any],
) -> dict[str, str]:
    containers = payload.get("containers")
    if not isinstance(containers, list) or not containers:
        raise ValueError("Ключ vpn:// не содержит контейнеров с клиентской конфигурацией.")

    default_container = str(payload.get("defaultContainer") or "").strip()
    ordered_containers = []
    if default_container:
        ordered_containers.extend(
            item
            for item in containers
            if isinstance(item, Mapping) and item.get("container") == default_container
        )
    ordered_containers.extend(item for item in containers if item not in ordered_containers)

    for container in ordered_containers:
        if not isinstance(container, Mapping):
            continue

        for protocol_name, native_kind in AMNEZIA_SUPPORTED_PROTOCOLS.items():
            protocol_payload = container.get(protocol_name)
            if not isinstance(protocol_payload, Mapping):
                continue

            config_text = _extract_native_config_text_from_payload(
                protocol_name,
                protocol_payload,
                payload,
            )
            suggested_name = str(payload.get("description") or payload.get("hostName") or "").strip()
            return {
                "name": suggested_name or f"Amnezia {protocol_name}",
                "kind": native_kind,
                "config_text": config_text,
            }

    raise ValueError(
        "Ключ vpn:// содержит только неподдерживаемые протоколы. "
        "Сейчас поддерживаются AmneziaWG, WireGuard и OpenVPN."
    )


def resolve_profile_source(
    name: str,
    source_text: str,
    kind_hint: str = "auto",
    cloud_config_fetcher: CloudConfigFetcher | None = None,
) -> tuple[str, str, str]:
    clean_name = name.strip()
    stripped_source = source_text.strip()

    if not stripped_source:
        raise ValueError("Пустой конфиг нельзя сохранить.")

    if is_amnezia_vpn_key(stripped_source):
        payload = resolve_amnezia_payload(
            decode_amnezia_vpn_key(stripped_source),
            cloud_config_fetcher,
        )
        resolved = extract_native_profile_from_amnezia_payload(payload)
        return clean_name or resolved["name"], resolved["kind"], resolved["config_text"]

    parsed_json = parse_json_object(stripped_source)
    if parsed_json is not None:
        if is_amnezia_payload(parsed_json):
            payload = resolve_amnezia_payload(parsed_json, cloud_config_fetcher)
            resolved = extract_native_profile_from_amnezia_payload(payload)
            return clean_name or resolved["name"], resolved["kind"], resolved["config_text"]

        inline_config = parsed_json.get("config")
        if isinstance(inline_config, str) and inline_config.strip():
            detected_kind = detect_profile_type(inline_config, kind_hint)
            suggested_name = clean_name or str(
                parsed_json.get("description") or parsed_json.get("hostName") or ""
            ).strip()
            if not suggested_name:
                raise ValueError("Укажите имя профиля.")
            return suggested_name, detected_kind, normalize_text(inline_config)

    detected_kind = detect_profile_type(stripped_source, kind_hint)
    if not clean_name:
        raise ValueError("Укажите имя профиля.")
    return clean_name, detected_kind, normalize_text(stripped_source)


def detect_profile_type(config_text: str, kind_hint: str = "auto") -> str:
    text = config_text.strip()
    lowered = text.lower()

    if not text:
        raise ValueError("Пустой конфиг нельзя сохранить.")

    if lowered.startswith("vpn://"):
        raise ValueError(
            "Ключи подписки vpn:// пока не поддерживаются. "
            "Сначала экспортируйте из Amnezia файл .conf или .ovpn."
        )

    if kind_hint != "auto":
        if kind_hint not in {"amneziawg", "wireguard", "openvpn"}:
            raise ValueError(f"Неизвестный тип профиля: {kind_hint}")
        return kind_hint

    if "[interface]" in lowered and "[peer]" in lowered:
        if AMNEZIA_MARKERS.search(text):
            return "amneziawg"
        return "wireguard"

    if any(
        marker in lowered
        for marker in (
            "<ca>",
            "client",
            "remote ",
            "proto ",
            "auth-user-pass",
            "dev tun",
            "dev tap",
        )
    ):
        return "openvpn"

    raise ValueError(
        "Не удалось определить тип профиля. "
        "Ожидается OpenVPN (.ovpn) или WireGuard/AmneziaWG (.conf)."
    )


@dataclass
class ProfileRecord:
    id: str
    name: str
    kind: str
    interface_name: str
    config_path: str
    created_at: str
    updated_at: str


@dataclass
class RuntimeState:
    active_profile_id: str | None = None
    connected_at: str | None = None
    last_error: str | None = None
    last_output: str | None = None


class ProfileManager:
    def __init__(
        self,
        settings_root: str,
        runtime_root: str,
        logger: logging.Logger | None = None,
        cloud_config_fetcher: CloudConfigFetcher | None = None,
    ) -> None:
        self.logger = logger or logging.getLogger("amnezia_decky")
        self.settings_root = Path(settings_root)
        self.runtime_root = Path(runtime_root)
        self.config_root = self.settings_root / "profiles"
        self.logs_root = self.runtime_root / "logs"
        self.state_path = self.runtime_root / "state.json"
        self.profiles_path = self.settings_root / "profiles.json"
        self._lock = threading.RLock()
        self._cloud_config_fetcher = cloud_config_fetcher

        self.settings_root.mkdir(parents=True, exist_ok=True)
        self.runtime_root.mkdir(parents=True, exist_ok=True)
        self.config_root.mkdir(parents=True, exist_ok=True)
        self.logs_root.mkdir(parents=True, exist_ok=True)

    def _build_command_env(self) -> dict[str, str]:
        env = os.environ.copy()

        # Decky subprocesses may inherit a loader-specific library path that breaks
        # host shell scripts like wg-quick/awg-quick when bash resolves readline.
        for key in ("LD_LIBRARY_PATH", "LD_PRELOAD", "PYTHONHOME", "PYTHONPATH", "BASH_ENV", "ENV"):
            env.pop(key, None)

        env["PATH"] = env.get("PATH", "").strip() or SYSTEM_COMMAND_PATH

        decky_user = env.get("DECKY_USER", "").strip()
        decky_user_home = env.get("DECKY_USER_HOME", "").strip()
        if decky_user and not env.get("USER", "").strip():
            env["USER"] = decky_user
        if decky_user_home and not env.get("HOME", "").strip():
            env["HOME"] = decky_user_home

        return env

    def _build_amneziawg_command_env(self) -> dict[str, str]:
        env = self._build_command_env()
        amneziawg_go = shutil.which("amneziawg-go", path=env.get("PATH"))
        if amneziawg_go:
            env["WG_QUICK_USERSPACE_IMPLEMENTATION"] = amneziawg_go
        return env

    def _format_amneziawg_protocol_error(self, output: str) -> str:
        lowered = output.lower()
        if "unknown device type" not in lowered and "protocol not supported" not in lowered:
            return output

        return "\n\n".join(
            [
                output,
                (
                    "AmneziaWG kernel backend is not available on this Steam Deck. "
                    "Install or bundle amneziawg-go so awg-quick can fall back to "
                    "userspace via WG_QUICK_USERSPACE_IMPLEMENTATION."
                ),
            ]
        )

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            profiles = self._load_profiles()
            state = self._load_state()
            capabilities = self._inspect_capabilities()

            active_profile = self._find_profile(profiles, state.active_profile_id)
            connected = False
            active_log = None
            last_handshake = None

            if active_profile is not None:
                connected = self._is_profile_active(active_profile)
                if connected:
                    active_log = self._read_log_tail(active_profile)
                    last_handshake = self._read_latest_handshake(active_profile)
                else:
                    state.active_profile_id = None
                    state.connected_at = None
                    self._save_state(state)
                    active_profile = None

            profile_items = []
            for profile in sorted(profiles, key=lambda item: item.name.lower()):
                payload = asdict(profile)
                payload["active"] = (
                    active_profile is not None and active_profile.id == profile.id and connected
                )
                profile_items.append(payload)

            return {
                "connected": connected,
                "active_profile_id": active_profile.id if active_profile else None,
                "active_profile_name": active_profile.name if active_profile else None,
                "active_profile_kind": active_profile.kind if active_profile else None,
                "connected_at": state.connected_at,
                "last_error": state.last_error,
                "last_output": active_log or state.last_output,
                "last_handshake": last_handshake,
                "profiles": profile_items,
                "capabilities": capabilities,
                "notes": self._build_notes(capabilities, profiles),
            }

    def save_profile(self, name: str, config_text: str, kind_hint: str = "auto") -> dict[str, Any]:
        with self._lock:
            try:
                clean_name, kind, resolved_config = resolve_profile_source(
                    name,
                    config_text,
                    kind_hint,
                    self._cloud_config_fetcher,
                )
                if not clean_name:
                    raise ValueError("Укажите имя профиля.")

                profile_id = uuid.uuid4().hex
                interface_name = f"amn{profile_id[:12]}"[:15]
                extension = ".ovpn" if kind == "openvpn" else ".conf"
                config_path = self.config_root / f"{interface_name}{extension}"
                config_path.write_text(normalize_text(resolved_config), encoding="utf-8")

                timestamp = utc_now()
                profile = ProfileRecord(
                    id=profile_id,
                    name=clean_name,
                    kind=kind,
                    interface_name=interface_name,
                    config_path=str(config_path),
                    created_at=timestamp,
                    updated_at=timestamp,
                )

                profiles = self._load_profiles()
                profiles.append(profile)
                self._save_profiles(profiles)
                self._set_state_error(None)

                return self._action(True, f"Профиль '{clean_name}' сохранён.")
            except Exception as exc:  # pragma: no cover - exercised via public contract
                self.logger.exception("Failed to save profile")
                self._set_state_error(str(exc))
                return self._action(False, str(exc))

    def import_profile_from_path(
        self,
        file_path: str,
        name: str = "",
        kind_hint: str = "auto",
    ) -> dict[str, Any]:
        with self._lock:
            try:
                path = Path(file_path).expanduser()
                if not path.is_file():
                    raise ValueError(f"Файл не найден: {path}")

                config_text = path.read_text(encoding="utf-8")
                profile_name = name.strip()
                if not profile_name and not is_amnezia_vpn_key(config_text):
                    parsed_json = parse_json_object(config_text)
                    if parsed_json is None or not is_amnezia_payload(parsed_json):
                        profile_name = path.stem
                return self.save_profile(profile_name, config_text, kind_hint)
            except Exception as exc:  # pragma: no cover - exercised via public contract
                self.logger.exception("Failed to import profile from path")
                self._set_state_error(str(exc))
                return self._action(False, str(exc))

    def delete_profile(self, profile_id: str) -> dict[str, Any]:
        with self._lock:
            try:
                profiles = self._load_profiles()
                profile = self._require_profile(profiles, profile_id)
                state = self._load_state()

                if state.active_profile_id == profile.id:
                    self._disconnect_profile(profile)
                    state.active_profile_id = None
                    state.connected_at = None
                    self._save_state(state)

                self._delete_profile_artifacts(profile)
                profiles = [item for item in profiles if item.id != profile.id]
                self._save_profiles(profiles)
                self._set_state_error(None)

                return self._action(True, f"Профиль '{profile.name}' удалён.")
            except Exception as exc:  # pragma: no cover - exercised via public contract
                self.logger.exception("Failed to delete profile")
                self._set_state_error(str(exc))
                return self._action(False, str(exc))

    def connect_profile(self, profile_id: str) -> dict[str, Any]:
        with self._lock:
            try:
                profiles = self._load_profiles()
                profile = self._require_profile(profiles, profile_id)
                state = self._load_state()

                if state.active_profile_id and state.active_profile_id != profile.id:
                    previous = self._find_profile(profiles, state.active_profile_id)
                    if previous is not None:
                        self._disconnect_profile(previous)

                if self._is_profile_active(profile):
                    state.active_profile_id = profile.id
                    state.connected_at = state.connected_at or utc_now()
                    state.last_error = None
                    self._save_state(state)
                    return self._action(True, f"Профиль '{profile.name}' уже активен.")

                output = self._connect_profile(profile)
                state.active_profile_id = profile.id
                state.connected_at = utc_now()
                state.last_error = None
                state.last_output = output
                self._save_state(state)

                return self._action(True, f"Профиль '{profile.name}' подключён.")
            except Exception as exc:  # pragma: no cover - exercised via public contract
                self.logger.exception("Failed to connect profile")
                self._set_state_error(str(exc))
                return self._action(False, str(exc))

    def disconnect_active(self) -> dict[str, Any]:
        with self._lock:
            try:
                profiles = self._load_profiles()
                state = self._load_state()
                profile = self._find_profile(profiles, state.active_profile_id)

                if profile is None:
                    state.active_profile_id = None
                    state.connected_at = None
                    self._save_state(state)
                    return self._action(True, "Активный VPN уже отключён.")

                output = self._disconnect_profile(profile)
                state.active_profile_id = None
                state.connected_at = None
                state.last_error = None
                state.last_output = output
                self._save_state(state)

                return self._action(True, f"Профиль '{profile.name}' отключён.")
            except Exception as exc:  # pragma: no cover - exercised via public contract
                self.logger.exception("Failed to disconnect profile")
                self._set_state_error(str(exc))
                return self._action(False, str(exc))

    def _connect_profile(self, profile: ProfileRecord) -> str:
        if profile.kind == "openvpn":
            self._require_binary("openvpn")
            pid_path = self._pid_path(profile)
            if pid_path.exists():
                pid_path.unlink(missing_ok=True)

            log_path = self._log_path(profile)
            result = self._run_command(
                [
                    "openvpn",
                    "--config",
                    profile.config_path,
                    "--daemon",
                    f"amnezia-{profile.interface_name}",
                    "--writepid",
                    str(pid_path),
                    "--log",
                    str(log_path),
                ]
            )
            time.sleep(1)
            if not self._is_profile_active(profile):
                raise RuntimeError(
                    "OpenVPN запустился без ошибки, но процесс не удержался. "
                    f"Проверьте лог: {log_path}"
                )
            return self._format_output(result)

        if profile.kind == "wireguard":
            self._require_binary("wg-quick")
            result = self._run_command(["wg-quick", "up", profile.config_path])
            return self._format_output(result)

        if profile.kind == "amneziawg":
            self._require_binary("awg-quick")
            env = self._build_amneziawg_command_env()
            try:
                result = self._run_command(["awg-quick", "up", profile.config_path], env=env)
            except RuntimeError as exc:
                raise RuntimeError(self._format_amneziawg_protocol_error(str(exc))) from exc
            return self._format_output(result)

        raise RuntimeError(f"Тип профиля '{profile.kind}' не поддерживается.")

    def _disconnect_profile(self, profile: ProfileRecord) -> str:
        if profile.kind == "openvpn":
            pid_path = self._pid_path(profile)
            if not pid_path.exists():
                return "OpenVPN pid-файл не найден; считаем профиль уже отключённым."

            pid = int(pid_path.read_text(encoding="utf-8").strip())
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

            for _ in range(20):
                if not self._pid_alive(pid):
                    break
                time.sleep(0.2)

            pid_path.unlink(missing_ok=True)
            return self._read_log_tail(profile) or "OpenVPN остановлен."

        if profile.kind == "wireguard":
            self._require_binary("wg-quick")
            result = self._run_command(["wg-quick", "down", profile.config_path], allow_missing=True)
            return self._format_output(result)

        if profile.kind == "amneziawg":
            self._require_binary("awg-quick")
            result = self._run_command(
                ["awg-quick", "down", profile.config_path],
                allow_missing=True,
                env=self._build_amneziawg_command_env(),
            )
            return self._format_output(result)

        return "Профиль уже отключён."

    def _is_profile_active(self, profile: ProfileRecord) -> bool:
        if profile.kind == "openvpn":
            pid_path = self._pid_path(profile)
            if not pid_path.exists():
                return False
            try:
                pid = int(pid_path.read_text(encoding="utf-8").strip())
            except ValueError:
                return False
            return self._pid_alive(pid)

        if shutil.which("ip") is None:
            return False

        result = subprocess.run(
            ["ip", "link", "show", "dev", profile.interface_name],
            capture_output=True,
            text=True,
            check=False,
            env=self._build_command_env(),
        )
        return result.returncode == 0

    def _read_latest_handshake(self, profile: ProfileRecord) -> str | None:
        if profile.kind == "openvpn":
            return None

        tool = "awg" if profile.kind == "amneziawg" else "wg"
        if shutil.which(tool) is None:
            return None

        result = subprocess.run(
            [tool, "show", profile.interface_name, "latest-handshakes"],
            capture_output=True,
            text=True,
            check=False,
            env=self._build_command_env(),
        )
        if result.returncode != 0:
            return None

        timestamps = []
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                value = int(parts[1])
                if value > 0:
                    timestamps.append(value)

        if not timestamps:
            return None

        latest = max(timestamps)
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(latest))

    def _inspect_capabilities(self) -> dict[str, str | None]:
        return {
            "ip": shutil.which("ip"),
            "wg": shutil.which("wg"),
            "wg_quick": shutil.which("wg-quick"),
            "awg": shutil.which("awg"),
            "awg_quick": shutil.which("awg-quick"),
            "amneziawg_go": shutil.which("amneziawg-go"),
            "openvpn": shutil.which("openvpn"),
        }

    def _build_notes(
        self,
        capabilities: dict[str, str | None],
        profiles: list[ProfileRecord],
    ) -> list[str]:
        notes = [
            "Поддерживаются экспортированные конфиги .conf/.ovpn и ключи Amnezia вида vpn://.",
            "Cloud/subscription key импортируется через api_endpoint и сохраняется как нативный клиентский конфиг.",
            "Full-access ключи и ключи с неподдерживаемыми протоколами вроде Cloak/XRay в этой версии не импортируются.",
        ]

        if any(profile.kind == "amneziawg" for profile in profiles) and not capabilities["awg_quick"]:
            notes.append(
                "Для AmneziaWG нужен awg-quick из amneziawg-tools "
                "и рабочий userspace/backend AmneziaWG."
            )

        if any(profile.kind == "amneziawg" for profile in profiles) and not capabilities["amneziawg_go"]:
            notes.append(
                "Если awg-quick пишет Unknown device type или Protocol not supported, "
                "поставьте amneziawg-go для userspace fallback на Steam Deck."
            )

        if any(profile.kind == "wireguard" for profile in profiles) and not capabilities["wg_quick"]:
            notes.append("Для WireGuard нужен пакет с командой wg-quick.")

        if any(profile.kind == "openvpn" for profile in profiles) and not capabilities["openvpn"]:
            notes.append("Для OpenVPN нужен установленный бинарник openvpn.")

        if not profiles:
            notes.append(
                "Можно вставить .conf/.ovpn, файл .vpn или строку vpn:// прямо в текстовое поле."
            )

        return notes

    def _read_log_tail(self, profile: ProfileRecord, line_limit: int = 40) -> str | None:
        log_path = self._log_path(profile)
        if not log_path.exists():
            return None

        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        tail = lines[-line_limit:]
        return "\n".join(tail).strip() or None

    def _delete_profile_artifacts(self, profile: ProfileRecord) -> None:
        Path(profile.config_path).unlink(missing_ok=True)
        self._pid_path(profile).unlink(missing_ok=True)

    def _load_profiles(self) -> list[ProfileRecord]:
        if not self.profiles_path.exists():
            return []

        raw = json.loads(self.profiles_path.read_text(encoding="utf-8"))
        return [ProfileRecord(**item) for item in raw]

    def _save_profiles(self, profiles: list[ProfileRecord]) -> None:
        payload = [asdict(profile) for profile in profiles]
        self.profiles_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _load_state(self) -> RuntimeState:
        if not self.state_path.exists():
            return RuntimeState()

        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        return RuntimeState(**raw)

    def _save_state(self, state: RuntimeState) -> None:
        self.state_path.write_text(
            json.dumps(asdict(state), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _action(self, ok: bool, message: str) -> dict[str, Any]:
        return {
            "ok": ok,
            "message": message,
            "status": self.get_status(),
        }

    def _set_state_error(self, error_message: str | None) -> None:
        state = self._load_state()
        state.last_error = error_message
        if error_message:
            state.last_output = error_message
        self._save_state(state)

    def _pid_path(self, profile: ProfileRecord) -> Path:
        return self.runtime_root / f"{profile.interface_name}.pid"

    def _log_path(self, profile: ProfileRecord) -> Path:
        return self.logs_root / f"{profile.interface_name}.log"

    def _pid_alive(self, pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True

    def _require_binary(self, binary: str) -> str:
        path = shutil.which(binary)
        if path is None:
            raise RuntimeError(f"Не найден обязательный бинарник: {binary}")
        return path

    def _run_command(
        self,
        command: list[str],
        allow_missing: bool = False,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        self.logger.info("Running command: %s", " ".join(command))
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            env=env or self._build_command_env(),
        )

        if result.returncode != 0:
            output = self._format_output(result)
            if allow_missing and any(
                marker in output.lower()
                for marker in ("not found", "does not exist", "no such")
            ):
                return result
            raise RuntimeError(output or f"Команда завершилась с кодом {result.returncode}")

        return result

    def _format_output(self, result: subprocess.CompletedProcess[str]) -> str:
        parts = [result.stdout.strip(), result.stderr.strip()]
        return "\n".join(part for part in parts if part).strip() or "Команда выполнена."

    def _find_profile(
        self,
        profiles: list[ProfileRecord],
        profile_id: str | None,
    ) -> ProfileRecord | None:
        if profile_id is None:
            return None
        for profile in profiles:
            if profile.id == profile_id:
                return profile
        return None

    def _require_profile(self, profiles: list[ProfileRecord], profile_id: str) -> ProfileRecord:
        profile = self._find_profile(profiles, profile_id)
        if profile is None:
            raise ValueError(f"Профиль не найден: {profile_id}")
        return profile
