from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .xray import parse_link

DEFAULT_HOURS = 24
MAX_HOURS = 720
MAX_BYTES = 2 * 1024 * 1024
MAX_LOCATIONS = 1000
RETRY_SECONDS = 15 * 60


def subscription_host(url: str) -> str:
    try:
        parts = urlsplit(url)
        if (parts.scheme == "https" and parts.hostname and parts.username is None
                and parts.password is None and not parts.fragment and len(url) <= 8192
                and not any(c.isspace() or ord(c) < 32 for c in url)):
            _ = parts.port
            return parts.hostname
    except ValueError:
        pass
    raise ValueError("Enter a valid HTTPS subscription URL.")


class HTTPSRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        subscription_host(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass
class Location:
    id: str
    name: str
    link: str
    retired: bool = False


@dataclass
class Subscription:
    id: str
    url: str
    name: str
    hours: int | None
    provider_hours: int | None = None
    updated_at: float | None = None
    next_refresh: float = 0
    error: str | None = None
    skipped: int = 0
    locations: list[Location] = field(default_factory=list)

    @property
    def effective_hours(self) -> int:
        return self.hours or self.provider_hours or DEFAULT_HOURS

    def summary(self) -> dict:
        return {
            "id": self.id, "name": self.name, "hours": self.hours,
            "provider_hours": self.provider_hours, "effective_hours": self.effective_hours,
            "updated_at": self.updated_at, "next_refresh": self.next_refresh,
            "error": self.error, "skipped": self.skipped,
            "count": sum(not location.retired for location in self.locations),
        }


def parse_interval(value: str) -> int | None:
    if not value.strip():
        return None
    if not value.strip().isascii() or not value.strip().isdigit() or len(value.strip()) > 3:
        raise ValueError("Refresh interval must be a whole number from 1 to 720 hours.")
    hours = int(value)
    if not 1 <= hours <= MAX_HOURS:
        raise ValueError("Refresh interval must be a whole number from 1 to 720 hours.")
    return hours


def parse_feed(body: bytes, headers, subscription_id: str) -> tuple[list[Location], int | None, int]:
    try:
        content = body.decode("utf-8-sig")
        if "://" not in content:
            encoded = b"".join(body.split())
            content = base64.b64decode(encoded + b"=" * (-len(encoded) % 4),
                                       altchars=b"-_", validate=True).decode("utf-8-sig")
    except ValueError:
        raise ValueError("Expected a text or Base64 subscription with VLESS links.") from None

    locations: dict[str, Location] = {}
    provider_hours = headers.get("profile-update-interval")
    skipped = 0
    for index, raw in enumerate(content.splitlines()):
        line = raw.strip()
        if not line:
            continue
        if line.startswith(("#", "//")):
            key, _, value = line.lstrip("#/ ").partition(":")
            if index < 10 and provider_hours is None and key.lower() == "profile-update-interval":
                provider_hours = value.strip()
            continue
        try:
            name, outbound = parse_link(line)
        except ValueError:
            skipped += 1
            continue
        key = json.dumps(outbound, sort_keys=True)
        location_id = hashlib.sha256(f"{subscription_id}:{key}".encode()).hexdigest()[:32]
        locations.setdefault(location_id, Location(location_id, name, line))
        if len(locations) > MAX_LOCATIONS:
            raise ValueError("The subscription exceeds the limit of 1000 locations.")
    if not locations:
        raise ValueError("The subscription contains no supported VLESS locations.")
    try:
        interval = parse_interval(provider_hours or "")
    except ValueError:
        interval = None
    return list(locations.values()), interval, skipped


def fetch_feed(url: str, subscription_id: str) -> tuple[list[Location], int | None, int]:
    subscription_host(url)
    deadline = time.monotonic() + 20
    try:
        request = Request(url, headers={"User-Agent": "AmneziaDecky/1.0", "Accept": "text/plain, */*"})
        with build_opener(HTTPSRedirect()).open(request, timeout=8) as response:
            payload = bytearray()
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError
                chunk = response.read1(65536)
                if not chunk:
                    break
                payload.extend(chunk)
                if len(payload) > MAX_BYTES:
                    raise ValueError
            headers = response.headers
    except (OSError, ValueError, http.client.HTTPException):
        raise ValueError("Could not download the subscription. Check its URL and network.") from None
    return parse_feed(bytes(payload), headers, subscription_id)


def load_subscriptions(path: Path) -> list[Subscription]:
    if not path.exists():
        return []
    entries = json.loads(path.read_text(encoding="utf-8"))
    return [Subscription(**{**entry, "locations": [Location(**node) for node in entry["locations"]]})
            for entry in entries]


def save_subscriptions(path: Path, entries: list[dict]) -> None:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            json.dump(entries, file, ensure_ascii=False)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
