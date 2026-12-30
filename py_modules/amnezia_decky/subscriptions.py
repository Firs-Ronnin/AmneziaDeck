from __future__ import annotations

import base64
import errno
import hashlib
import http.client
import json
import os
import socket
import ssl
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from .xray import parse_link

DEFAULT_HOURS = 24
MAX_HOURS = 720
MAX_BYTES = 2 * 1024 * 1024
MAX_LOCATIONS = 1000
RETRY_SECONDS = 15 * 60
SYSTEM_CA_BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")


def subscription_tls_context() -> ssl.SSLContext:
    if SYSTEM_CA_BUNDLE.is_file():
        return ssl.create_default_context(cafile=str(SYSTEM_CA_BUNDLE))
    try:
        import certifi
    except ImportError:
        return ssl.create_default_context()
    return ssl.create_default_context(cafile=certifi.where())


def download_error(error: Exception) -> str:
    reason = error.reason if isinstance(error, URLError) else error
    if isinstance(reason, ssl.SSLCertVerificationError):
        return "TLS certificate verification failed. Check the Steam Deck date and the provider's certificate."
    if isinstance(reason, ssl.SSLError):
        return "The HTTPS connection failed during TLS negotiation."
    if isinstance(reason, socket.gaierror):
        return "DNS could not resolve the subscription server."
    if isinstance(reason, TimeoutError):
        return "The subscription server did not respond in time."
    if isinstance(reason, ConnectionRefusedError):
        return "The subscription server refused the connection."
    if isinstance(reason, ConnectionResetError):
        return "The connection to the subscription server was reset."
    if isinstance(reason, OSError) and reason.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        return "The subscription server is unreachable from this network."
    return "Could not download the subscription. Check its URL and network."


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
        try:
            subscription_host(newurl)
        except ValueError:
            raise SubscriptionResponseError("The provider redirected to an invalid or non-HTTPS URL.") from None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class SubscriptionResponseError(ValueError):
    pass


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
    provider_hours = headers.get("profile-update-interval")

    def split_entries(content: str) -> list[str]:
        nonlocal provider_hours
        entries = []
        for index, raw in enumerate(content.splitlines()):
            line = raw.strip()
            if line.startswith(("#", "//")):
                key, _, value = line.lstrip("#/ ").partition(":")
                if index < 10 and provider_hours is None and key.lower() == "profile-update-interval":
                    provider_hours = value.strip()
            elif line:
                entries.append(line)
        return entries

    try:
        content = body.decode("utf-8-sig").strip()
        if content.startswith("<"):
            raise ValueError("The provider returned a web page. Use its direct VLESS subscription URL.")
        if content.startswith(("{", "[")) or content.lower().startswith(("proxies:", "proxy-groups:")):
            raise ValueError("The provider returned a configuration file. Select its VLESS links or Base64 export.")
    except UnicodeError:
        raise ValueError("The subscription response is not UTF-8 text.") from None

    entries = split_entries(content)
    if entries and not any("://" in line for line in entries):
        try:
            encoded = "".join("".join(entries).split()).encode("ascii")
            decoded = base64.b64decode(encoded + b"=" * (-len(encoded) % 4),
                                       altchars=b"-_", validate=True).decode("utf-8-sig")
            entries = split_entries(decoded)
        except ValueError:
            raise ValueError("Expected a text or Base64 subscription with VLESS links.") from None

    locations: dict[str, Location] = {}
    rejected: dict[str, int] = {}
    skipped = 0
    for line in entries:
        if not line.lower().startswith("vless://"):
            skipped += 1
            continue
        try:
            name, outbound = parse_link(line)
        except ValueError as exc:
            reason = str(exc)
            rejected[reason] = rejected.get(reason, 0) + 1
            skipped += 1
            continue
        key = json.dumps(outbound, sort_keys=True)
        location_id = hashlib.sha256(f"{subscription_id}:{key}".encode()).hexdigest()[:32]
        locations.setdefault(location_id, Location(location_id, name, line))
        if len(locations) > MAX_LOCATIONS:
            raise ValueError("The subscription exceeds the limit of 1000 locations.")
    if not locations:
        if rejected:
            reason = max(rejected, key=rejected.__getitem__)
            raise ValueError(f"No VLESS locations could be imported. {reason}")
        raise ValueError("The subscription contains no VLESS links.")
    try:
        interval = parse_interval(provider_hours or "")
    except ValueError:
        interval = None
    return list(locations.values()), interval, skipped


def fetch_feed(url: str, subscription_id: str) -> tuple[list[Location], int | None, int]:
    subscription_host(url)
    deadline = time.monotonic() + 20
    try:
        context = subscription_tls_context()
    except OSError:
        raise ValueError("Could not load trusted certificates for HTTPS on this device.") from None
    try:
        request = Request(url, headers={"User-Agent": "AmneziaDecky/1.0", "Accept": "text/plain, */*"})
        with build_opener(HTTPSRedirect(), HTTPSHandler(context=context)).open(request, timeout=8) as response:
            payload = bytearray()
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError
                chunk = response.read1(65536)
                if not chunk:
                    break
                payload.extend(chunk)
                if len(payload) > MAX_BYTES:
                    raise SubscriptionResponseError("The subscription response exceeds 2 MB.")
            headers = response.headers
    except HTTPError as exc:
        status = exc.code
        exc.close()
        raise ValueError(f"The subscription server returned HTTP {status}. Check the link with your provider.") from None
    except SubscriptionResponseError:
        raise
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise ValueError(download_error(exc)) from None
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
