from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
PY_MODULES_DIR = ROOT_DIR / "py_modules"

if str(PY_MODULES_DIR) not in sys.path:
    sys.path.insert(0, str(PY_MODULES_DIR))

try:
    import decky  # type: ignore
except ImportError:  # pragma: no cover - only used outside Decky during local checks
    decky = None

from owltun import ProfileManager
from owltun.updates import fetch_latest_release, find_update


def _get_logger() -> logging.Logger:
    if decky is not None and hasattr(decky, "logger"):
        return decky.logger  # type: ignore[return-value]

    logger = logging.getLogger("owltun")
    if not logger.handlers:
        logging.basicConfig(level=logging.INFO)
    return logger


def _resolve_decky_dir(
    attribute_names: tuple[str, ...],
    env_names: tuple[str, ...],
    fallback: Path,
) -> str:
    if decky is not None:
        for attribute_name in attribute_names:
            if hasattr(decky, attribute_name):
                value = getattr(decky, attribute_name)
                if isinstance(value, str) and value.strip():
                    return value

    for env_name in env_names:
        value = os.environ.get(env_name, "").strip()
        if value:
            return value

    return str(fallback)


def _get_settings_dir() -> str:
    return _resolve_decky_dir(
        attribute_names=(
            "DECKY_PLUGIN_SETTINGS_DIR",
            "decky_SETTINGS_DIR",
            "DECKY_SETTINGS_DIR",
        ),
        env_names=(
            "DECKY_PLUGIN_SETTINGS_DIR",
            "DECKY_SETTINGS_DIR",
        ),
        fallback=ROOT_DIR / ".settings",
    )


def _get_runtime_dir() -> str:
    return _resolve_decky_dir(
        attribute_names=(
            "DECKY_PLUGIN_RUNTIME_DIR",
            "decky_RUNTIME_DIR",
            "DECKY_RUNTIME_DIR",
        ),
        env_names=(
            "DECKY_PLUGIN_RUNTIME_DIR",
            "DECKY_RUNTIME_DIR",
        ),
        fallback=ROOT_DIR / ".runtime",
    )


class Plugin:
    def __init__(self) -> None:
        self.logger = _get_logger()
        self.manager: ProfileManager | None = None
        self._init_error: str | None = None

    def _ensure_manager(self) -> ProfileManager:
        if self.manager is not None:
            return self.manager

        self.logger = _get_logger()
        try:
            self.manager = ProfileManager(
                settings_root=_get_settings_dir(),
                runtime_root=_get_runtime_dir(),
                logger=self.logger,
            )
        except Exception as exc:
            self._init_error = str(exc)
            self.logger.exception("Failed to initialize OwlTun backend.")
            raise

        self._init_error = None
        self.logger.info("OwlTun backend initialized.")
        return self.manager

    def _fallback_status(self, error_message: str) -> dict:
        return {
            "connected": False,
            "active_profile_id": None,
            "active_profile_name": None,
            "active_profile_kind": None,
            "connected_at": None,
            "last_error": error_message,
            "last_output": None,
            "last_handshake": None,
            "profiles": [],
            "subscriptions": [],
            "capabilities": {},
            "notes": [
                "Backend did not finish initialization.",
                "Restart Decky Loader and reopen the plugin.",
                error_message,
            ],
        }

    async def _run_manager_action(self, method_name: str, *args: str) -> dict:
        try:
            manager = self._ensure_manager()
            method = getattr(manager, method_name)
            return await asyncio.to_thread(method, *args)
        except Exception as exc:
            self.logger.exception("Backend action failed: %s", method_name)
            self._init_error = str(exc)
            return {
                "ok": False,
                "message": str(exc),
                "status": self._fallback_status(str(exc)),
            }

    async def _main(self) -> None:
        manager = await asyncio.to_thread(self._ensure_manager)
        manager.start_subscription_refresh()

    async def _unload(self) -> None:
        if self.manager is not None:
            await asyncio.to_thread(self.manager.shutdown)
        _get_logger().info("OwlTun backend unloading.")

    async def _uninstall(self) -> None:
        _get_logger().info("OwlTun backend uninstall requested.")
        if self.manager is not None:
            await asyncio.to_thread(self.manager.disconnect_active)

    async def get_status(self) -> dict:
        try:
            manager = self._ensure_manager()
            return await asyncio.to_thread(manager.get_status)
        except Exception as exc:
            self.logger.exception("Failed to get plugin status.")
            self._init_error = str(exc)
            return self._fallback_status(str(exc))

    async def check_update(self) -> dict:
        result = {"current": "", "update": None, "error": None}
        try:
            package = json.loads((ROOT_DIR / "package.json").read_text(encoding="utf-8"))
            result["current"] = package["version"]
            release = await asyncio.to_thread(fetch_latest_release)
            result["update"] = find_update(result["current"], release)
        except ValueError as exc:
            result["error"] = str(exc)
        except Exception:
            self.logger.exception("Update check failed.")
            result["error"] = "Could not check for updates."
        return result

    async def save_profile(self, name: str, config_text: str, kind_hint: str = "auto") -> dict:
        return await self._run_manager_action("save_profile", name, config_text, kind_hint)

    async def import_profile_from_path(
        self,
        file_path: str,
        name: str = "",
        kind_hint: str = "auto",
    ) -> dict:
        return await self._run_manager_action(
            "import_profile_from_path",
            file_path,
            name,
            kind_hint,
        )

    async def delete_profile(self, profile_id: str) -> dict:
        return await self._run_manager_action("delete_profile", profile_id)

    async def connect_profile(self, profile_id: str) -> dict:
        return await self._run_manager_action("connect_profile", profile_id)

    async def disconnect_active(self) -> dict:
        return await self._run_manager_action("disconnect_active")

    async def add_subscription(self, url: str, name: str, interval: str) -> dict:
        return await self._run_manager_action("add_subscription", url, name, interval)

    async def refresh_subscription(self, subscription_id: str) -> dict:
        return await self._run_manager_action("refresh_subscription", subscription_id)

    async def set_subscription_interval(self, subscription_id: str, interval: str) -> dict:
        return await self._run_manager_action("set_subscription_interval", subscription_id, interval)

    async def delete_subscription(self, subscription_id: str) -> dict:
        return await self._run_manager_action("delete_subscription", subscription_id)
