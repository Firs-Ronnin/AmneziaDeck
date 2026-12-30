from __future__ import annotations

import http.client
import json
import re
from urllib.error import HTTPError
from urllib.request import HTTPSHandler, Request, build_opener

from .subscriptions import subscription_tls_context

REPOSITORY = "Firs-Ronnin/OwlTun"
# This endpoint never returns drafts or pre-releases.
LATEST_RELEASE = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
MAX_BYTES = 1024 * 1024
VERSION = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?")


def version_key(version: str) -> tuple[int, int, int, bool]:
    match = VERSION.fullmatch(version)
    if not match:
        raise ValueError(f"Unexpected version {version}.")
    # A stable release is newer than its own pre-releases.
    return int(match[1]), int(match[2]), int(match[3]), match[4] is None


def fetch_latest_release() -> dict:
    request = Request(LATEST_RELEASE, headers={"User-Agent": "OwlTun", "Accept": "application/vnd.github+json"})
    try:
        opener = build_opener(HTTPSHandler(context=subscription_tls_context()))
        with opener.open(request, timeout=10) as response:
            body = response.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise ValueError
        release = json.loads(body)
        if not isinstance(release, dict):
            raise ValueError
        return release
    except HTTPError as exc:
        status = exc.code
        exc.close()
        if status == 404:
            raise ValueError("No published release was found.") from None
        if status in (403, 429):
            raise ValueError("GitHub request limit reached. Try again in an hour.") from None
        raise ValueError(f"GitHub returned HTTP {status}.") from None
    except (OSError, http.client.HTTPException):
        raise ValueError("Could not reach GitHub. Check the network connection.") from None
    except ValueError:
        raise ValueError("GitHub returned an unexpected response.") from None


def find_update(current: str, release: dict) -> dict | None:
    """Return what Decky needs to install the release, or None if it is not newer."""
    tag = str(release.get("tag_name", ""))
    if version_key(tag) <= version_key(current):
        return None
    version = tag.removeprefix("v")
    name = f"OwlTun-{version}.zip"
    asset = next((item for item in release.get("assets", []) if item.get("name") == name), None)
    if asset is None:
        raise ValueError(f"Release {version} has no plugin ZIP yet.")
    url = str(asset.get("browser_download_url", ""))
    digest = re.fullmatch(r"sha256:([0-9a-f]{64})", str(asset.get("digest", "")))
    # Decky skips verification when the hash is empty, so never continue without one.
    if not digest or url != f"https://github.com/{REPOSITORY}/releases/download/{tag}/{name}":
        raise ValueError(f"Release {version} cannot be verified.")
    return {"version": version, "url": url, "hash": digest[1]}
