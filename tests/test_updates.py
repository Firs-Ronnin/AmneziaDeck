import asyncio
import io
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import main
from py_modules.owltun.updates import fetch_latest_release, find_update

HASH = "a" * 64


def release(tag="v0.4.0", **changes):
    version = tag.removeprefix("v")
    name = f"OwlTun-{version}.zip"
    asset = {"name": name, "digest": f"sha256:{HASH}",
             "browser_download_url": f"https://github.com/Firs-Ronnin/OwlTun/releases/download/{tag}/{name}"}
    return {"tag_name": tag, "assets": [{"name": f"OwlTun-{version}-source.zip"}, {**asset, **changes}]}


class UpdateTests(unittest.TestCase):
    def test_offers_only_newer_versions(self):
        for current in ("0.3.0", "0.3.10", "0.4.0-alpha", "0.4.0-dev.0123abcd"):
            with self.subTest(current=current):
                self.assertEqual(find_update(current, release()), {
                    "version": "0.4.0", "hash": HASH,
                    "url": "https://github.com/Firs-Ronnin/OwlTun/releases/download/v0.4.0/OwlTun-0.4.0.zip"})
        for current in ("0.4.0", "0.4.1", "0.10.0", "1.0.0-alpha"):
            with self.subTest(current=current):
                self.assertIsNone(find_update(current, release()))
        self.assertEqual(find_update("0.3.0", release("0.4.0"))["version"], "0.4.0")

    def test_rejects_unverifiable_releases(self):
        for changes in ({"digest": None}, {"digest": ""}, {"digest": "sha256:123"}, {"name": "other.zip"},
                        {"browser_download_url": "https://example.org/OwlTun-0.4.0.zip"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                find_update("0.3.0", release(**changes))
        for broken in ({}, {"tag_name": "latest"}):
            with self.assertRaises(ValueError):
                find_update("0.3.0", broken)

    def test_reports_network_errors(self):
        cases = [
            (HTTPError("https://x", 404, "", {}, io.BytesIO()), "No published release"),
            (HTTPError("https://x", 403, "", {}, io.BytesIO()), "limit"),
            (HTTPError("https://x", 500, "", {}, io.BytesIO()), "HTTP 500"),
            (URLError("offline"), "Could not reach"),
        ]
        for error, message in cases:
            with self.subTest(message=message), patch("py_modules.owltun.updates.build_opener") as opener:
                opener.return_value.open.side_effect = error
                with self.assertRaisesRegex(ValueError, message):
                    fetch_latest_release()
        with patch("py_modules.owltun.updates.build_opener") as opener:
            opener.return_value.open.return_value = io.BytesIO(b"<html>")
            with self.assertRaisesRegex(ValueError, "unexpected response"):
                fetch_latest_release()

    def test_plugin_method(self):
        with open(main.ROOT_DIR / "package.json", encoding="utf-8") as file:
            current = json.load(file)["version"]
        with patch.object(main, "fetch_latest_release", return_value=release("v999.0.0")):
            result = asyncio.run(main.Plugin().check_update())
        self.assertEqual((result["current"], result["update"]["version"], result["error"]), (current, "999.0.0", None))
        with patch.object(main, "fetch_latest_release", side_effect=ValueError("Offline")):
            result = asyncio.run(main.Plugin().check_update())
        self.assertEqual(result, {"current": current, "update": None, "error": "Offline"})


if __name__ == "__main__":
    unittest.main()
