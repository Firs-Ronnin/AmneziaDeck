from __future__ import annotations

import json
import logging
import os
import re
import shutil
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .subscriptions import (
    RETRY_SECONDS, Subscription, fetch_feed, load_subscriptions,
    parse_interval, save_subscriptions, subscription_host,
)
from .xray import BINARY, XRAY_KINDS, Xray, link_kind, parse_link

SYSTEM_COMMAND_PATH = "/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin"


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def normalize_text(value: str) -> str:
    normalized = value.replace("\r\n", "\n").replace("\r", "\n").strip()
    return f"{normalized}\n"


def detect_profile_type(config_text: str, kind_hint: str = "auto") -> str:
    text = config_text.strip()
    lower = text.lower()
    proxy_kind = link_kind(text)
    if proxy_kind:
        parse_link(text)
        kind = proxy_kind
    elif lower.startswith("vpn://"):
        raise ValueError("Amnezia keys are not supported.")
    elif "[interface]" in lower and "[peer]" in lower:
        if re.search(r"^\s*(jc|jmin|jmax|s[1-4]|h[1-4]|i[1-5])\s*=", lower, re.M):
            raise ValueError("AmneziaWG is not supported.")
        kind = "wireguard"
    elif re.search(r"^\s*(client|remote|proto|auth-user-pass|dev|<ca>)(\s|$)", lower, re.M):
        kind = "openvpn"
    else:
        raise ValueError("Expected a supported proxy link, WireGuard .conf or OpenVPN .ovpn.")
    if kind_hint not in ("auto", kind):
        raise ValueError("Selected type does not match the profile.")
    return kind


def resolve_profile_source(name: str, source_text: str, kind_hint: str = "auto") -> tuple[str, str, str]:
    text = source_text.strip()
    name = name.strip()
    if text.startswith("{"):
        payload = json.loads(text)
        text = payload.get("config", "")
        if not isinstance(text, str) or "containers" in payload:
            raise ValueError("Unsupported profile format.")
        name = name or str(payload.get("description") or payload.get("hostName") or "").strip()
    kind = detect_profile_type(text, kind_hint)
    if kind in XRAY_KINDS and not name:
        name, _ = parse_link(text.strip())
    if not name:
        raise ValueError("Укажите имя профиля.")
    return name, kind, normalize_text(text)


@dataclass
class ProfileRecord:
    id: str
    name: str
    kind: str
    interface_name: str
    config_path: str
    created_at: str
    updated_at: str
    subscription_id: str | None = None
    retired: bool = False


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
    ) -> None:
        self.logger = logger or logging.getLogger("owltun")
        self.settings_root = Path(settings_root)
        self.runtime_root = Path(runtime_root)
        self.config_root = self.settings_root / "profiles"
        self.logs_root = self.runtime_root / "logs"
        self.state_path = self.runtime_root / "state.json"
        self.profiles_path = self.settings_root / "profiles.json"
        self.subscriptions_path = self.settings_root / "subscriptions.json"
        self._lock = threading.RLock()
        self._subscription_lock = threading.Lock()
        self._stop_refresh = threading.Event()
        self.xray = Xray()

        self.settings_root.mkdir(parents=True, exist_ok=True)
        self.runtime_root.mkdir(parents=True, exist_ok=True)
        self.config_root.mkdir(parents=True, exist_ok=True)
        self.logs_root.mkdir(parents=True, exist_ok=True)

    def _build_command_env(self) -> dict[str, str]:
        env = os.environ.copy()

        # Decky subprocesses may inherit a loader-specific library path that breaks
        # host shell scripts like wg-quick when bash resolves readline.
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

    def shutdown(self):
        self._stop_refresh.set()
        with self._lock:
            self.xray.stop()

    def start_subscription_refresh(self) -> None:
        threading.Thread(target=self._refresh_loop, name="subscription-refresh", daemon=True).start()

    def _refresh_loop(self) -> None:
        while not self._stop_refresh.is_set():
            try:
                with self._lock:
                    due = [sub.id for sub in load_subscriptions(self.subscriptions_path)
                           if sub.next_refresh <= time.time()]
                for subscription_id in due:
                    if self._stop_refresh.is_set():
                        return
                    self._refresh_subscription(subscription_id, only_due=True)
            except Exception:
                self.logger.error("Could not check subscription updates.")
            self._stop_refresh.wait(30)

    def _store_subscriptions(self, entries: list[Subscription]) -> None:
        save_subscriptions(self.subscriptions_path, [asdict(sub) for sub in entries])

    def add_subscription(self, url: str, name: str, interval: str) -> dict[str, Any]:
        try:
            url = url.strip()
            host = subscription_host(url)
            name = name.strip() or host
            sub = Subscription(uuid.uuid4().hex, url, name[:100], parse_interval(interval))
            with self._subscription_lock:
                with self._lock:
                    if any(item.url == url for item in load_subscriptions(self.subscriptions_path)):
                        raise ValueError("This subscription is already saved.")
                sub.locations, sub.provider_hours, sub.skipped = fetch_feed(url, sub.id)
                sub.updated_at = time.time()
                sub.next_refresh = sub.updated_at + sub.effective_hours * 3600
                with self._lock:
                    if self._stop_refresh.is_set():
                        return self._action(False, "Plugin is shutting down.")
                    entries = load_subscriptions(self.subscriptions_path)
                    self._store_subscriptions([*entries, sub])
                    return self._action(True, "Subscription added.")
        except ValueError as exc:
            return self._action(False, str(exc))
        except Exception:
            return self._action(False, "Could not save subscription.")

    def _refresh_subscription(self, subscription_id: str, only_due: bool = False) -> dict[str, Any] | None:
        with self._subscription_lock:
            with self._lock:
                entries = load_subscriptions(self.subscriptions_path)
                sub = next((item for item in entries if item.id == subscription_id), None)
                if sub is None or (only_due and sub.next_refresh > time.time()):
                    return None
            try:
                locations, provider_hours, skipped = fetch_feed(sub.url, sub.id)
                error = None
            except ValueError as exc:
                error = str(exc)
            with self._lock:
                if self._stop_refresh.is_set():
                    return None
                sub.error = error
                if error is None:
                    active_id = self._load_state().active_profile_id
                    if not any(node.id == active_id for node in locations):
                        active = next((node for node in sub.locations if node.id == active_id), None)
                        if active:
                            active.retired = True
                            locations.append(active)
                    sub.locations = locations
                    sub.provider_hours = provider_hours
                    sub.skipped = skipped
                    sub.updated_at = time.time()
                sub.next_refresh = time.time() + (RETRY_SECONDS if error else sub.effective_hours * 3600)
                self._store_subscriptions(entries)
                if not only_due:
                    return self._action(error is None, error or "Subscription updated.")
        return None

    def refresh_subscription(self, subscription_id: str) -> dict[str, Any]:
        return self._refresh_subscription(subscription_id) or self._action(False, "Subscription unavailable.")

    def set_subscription_interval(self, subscription_id: str, interval: str) -> dict[str, Any]:
        try:
            hours = parse_interval(interval)
        except ValueError as exc:
            return self._action(False, str(exc))
        with self._subscription_lock, self._lock:
            entries = load_subscriptions(self.subscriptions_path)
            sub = next((item for item in entries if item.id == subscription_id), None)
            if sub is None:
                return self._action(False, "Subscription unavailable.")
            sub.hours = hours
            sub.next_refresh = (sub.updated_at or 0) + sub.effective_hours * 3600
            self._store_subscriptions(entries)
            return self._action(True, "Refresh interval saved.")

    def delete_subscription(self, subscription_id: str) -> dict[str, Any]:
        with self._subscription_lock, self._lock:
            entries = load_subscriptions(self.subscriptions_path)
            active = self._find_profile(self._load_profiles(), self._load_state().active_profile_id)
            if active and active.subscription_id == subscription_id:
                result = self.disconnect_active()
                if not result["ok"]:
                    return result
            self._store_subscriptions([item for item in entries if item.id != subscription_id])
            return self._action(True, "Subscription removed.")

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
                if not connected and active_profile.kind in XRAY_KINDS:
                    self.xray.stop()
                    state.last_error = "Xray stopped or the TUN interface disappeared."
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
                "subscriptions": [sub.summary() for sub in load_subscriptions(self.subscriptions_path)],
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
                )
                if not clean_name:
                    raise ValueError("Укажите имя профиля.")

                profile_id = uuid.uuid4().hex
                interface_name = f"owl{profile_id[:12]}"[:15]
                extension = {
                    "openvpn": ".ovpn", "vless": ".vless", "hysteria2": ".hy2",
                    "trojan": ".trojan", "shadowsocks": ".ss", "vmess": ".vmess",
                    "socks5": ".socks5", "http": ".http", "https": ".https",
                }.get(kind, ".conf")
                config_path = self.config_root / f"{interface_name}{extension}"
                with os.fdopen(os.open(config_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600),
                               "w", encoding="utf-8") as config:
                    config.write(resolved_config)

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
                if not profile_name and not link_kind(config_text.strip()):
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

                if profile.subscription_id:
                    return self._action(False, "Manage this location through its subscription.")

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

                if profile.retired:
                    return self._action(False, "This location is no longer in the subscription.")
                if state.active_profile_id and state.active_profile_id != profile.id:
                    previous = self._find_profile(profiles, state.active_profile_id)
                    if previous is not None:
                        self._disconnect_profile(previous)
                        state.active_profile_id = None
                        state.connected_at = None
                        self._save_state(state)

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
                    f"owltun-{profile.interface_name}",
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

        if profile.kind in XRAY_KINDS:
            if profile.subscription_id:
                sub = next(item for item in load_subscriptions(self.subscriptions_path)
                           if item.id == profile.subscription_id)
                location = next(node for node in sub.locations if node.id == profile.id)
                return self.xray.start_link(location.link, profile.interface_name, self._build_command_env())
            return self.xray.start(profile.config_path, profile.interface_name, self._build_command_env())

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

        if profile.kind in XRAY_KINDS:
            self.xray.stop()
            return "Xray stopped."

        raise RuntimeError(f"Тип профиля '{profile.kind}' не поддерживается.")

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

        if profile.kind in XRAY_KINDS:
            return self.xray.active(profile.interface_name)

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
        if profile.kind != "wireguard":
            return None

        tool = "wg"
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
            "xray": str(BINARY) if BINARY.is_file() else None,
            "tun": "/dev/net/tun" if os.access("/dev/net/tun", os.R_OK | os.W_OK) else None,
            "resolvectl": shutil.which("resolvectl"),
            "openvpn": shutil.which("openvpn"),
        }

    def _build_notes(
        self,
        capabilities: dict[str, str | None],
        profiles: list[ProfileRecord],
    ) -> list[str]:
        notes = ["Xray TUN status does not verify server connectivity."]
        if any(p.kind in XRAY_KINDS for p in profiles):
            for key in ("xray", "tun", "resolvectl"):
                if not capabilities[key]:
                    notes.append(f"Xray profiles require {key}.")
        if any(profile.kind == "wireguard" for profile in profiles) and not capabilities["wg_quick"]:
            notes.append("Для WireGuard нужен пакет с командой wg-quick.")

        if any(profile.kind == "openvpn" for profile in profiles) and not capabilities["openvpn"]:
            notes.append("Для OpenVPN нужен установленный бинарник openvpn.")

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
        raw = json.loads(self.profiles_path.read_text(encoding="utf-8")) if self.profiles_path.exists() else []
        profiles = [ProfileRecord(**item) for item in raw]
        active_id = self._load_state().active_profile_id
        for sub in load_subscriptions(self.subscriptions_path):
            profiles.extend(
                ProfileRecord(
                    id=node.id, name=node.name, kind=link_kind(node.link) or "vless", interface_name=f"owl{node.id[:12]}",
                    config_path="", created_at="", updated_at="", subscription_id=sub.id, retired=node.retired,
                )
                for node in sub.locations if not node.retired or node.id == active_id
            )
        return profiles

    def _save_profiles(self, profiles: list[ProfileRecord]) -> None:
        payload = [asdict(profile) for profile in profiles if not profile.subscription_id]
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
