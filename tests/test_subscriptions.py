import base64
import socket
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from py_modules.owltun.core import ProfileManager, RuntimeState
from py_modules.owltun.subscriptions import (
    fetch_feed, load_subscriptions, parse_feed, subscription_host, subscription_tls_context,
)
from urllib.error import HTTPError, URLError

LINK = "vless://11111111-1111-4111-8111-111111111111@example.org:443?security=tls"
URL = "https://example.org/feed?token=private-test-token"


class SubscriptionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.manager = ProfileManager(str(root / "settings"), str(root / "runtime"))
        self.addCleanup(self.manager.shutdown)

    def test_formats_and_stable_ids(self):
        plain = f"#profile-update-interval: 12\n{LINK}#Paris\nvmess://ignored".encode()
        locations, hours, skipped = parse_feed(plain, {}, "id")
        renamed, hours_from_header, _ = parse_feed(
            base64.urlsafe_b64encode(plain.replace(b"Paris", b"London")).rstrip(b"="),
            {"profile-update-interval": "6"}, "id",
        )
        self.assertEqual((hours, hours_from_header, skipped), (12, 6, 1))
        self.assertEqual(locations[0].id, renamed[0].id)
        self.assertEqual(renamed[0].name, "London")
        with self.assertRaises(ValueError):
            parse_feed(b"<html>Failed</html>", {}, "id")
        with self.assertRaises(ValueError):
            subscription_host(URL.replace("https:", "http:"))

    def test_base64_with_url_metadata_and_bom(self):
        body = "#profile-web-page-url: https://example.org\n#profile-update-interval: 12\n"
        body += base64.b64encode(f"{LINK}#Paris".encode()).decode()
        locations, hours, skipped = parse_feed(body.encode("utf-8-sig"), {}, "id")
        self.assertEqual((locations[0].name, hours, skipped), ("Paris", 12, 0))

    def test_import_error_distinguishes_response_formats(self):
        for body, message in (
            (b"<!doctype html>", "returned a web page"),
            (b'{"outbounds":[]}', "configuration file"),
            (b"vmess://abc", "contains no VLESS or Hysteria 2 links"),
            (f"{LINK}&type=invalid".encode(), "Unsupported VLESS transport"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                parse_feed(body, {}, "id")

    def test_mixed_subscription_exposes_both_profile_kinds(self):
        body = base64.b64encode(f"{LINK}#Paris\nhysteria2://secret@example.org#London".encode())
        with patch("py_modules.owltun.core.fetch_feed",
                   side_effect=lambda url, sub_id: parse_feed(body, {}, sub_id)):
            result = self.manager.add_subscription(URL, "Mixed", "")
        self.assertTrue(result["ok"])
        self.assertEqual({profile["kind"] for profile in result["status"]["profiles"]}, {"vless", "hysteria2"})
        self.assertNotIn("hysteria2://secret", str(result))

    def test_http_failure_reports_status_without_logging_url(self):
        with patch("py_modules.owltun.subscriptions.build_opener") as opener:
            opener.return_value.open.side_effect = HTTPError(URL, 403, URL, {}, None)
            with self.assertRaisesRegex(ValueError, "HTTP 403") as error:
                fetch_feed(URL, "id")
        self.assertNotIn(URL, str(error.exception))

    def test_https_uses_system_ca_bundle_when_present(self):
        module = "py_modules.owltun.subscriptions"
        with patch(f"{module}.SYSTEM_CA_BUNDLE") as bundle, patch(f"{module}.ssl.create_default_context") as context:
            bundle.is_file.return_value = True
            self.assertIs(subscription_tls_context(), context.return_value)
            context.assert_called_once_with(cafile=str(bundle))

    def test_download_errors_are_specific_and_do_not_include_credentials(self):
        for reason, message in (
            (ssl.SSLCertVerificationError(URL), "TLS certificate verification failed"),
            (socket.gaierror(URL), "DNS could not resolve"),
            (TimeoutError(URL), "did not respond in time"),
        ):
            with self.subTest(message=message), patch("py_modules.owltun.subscriptions.build_opener") as opener:
                opener.return_value.open.side_effect = URLError(reason)
                with self.assertRaisesRegex(ValueError, message) as error:
                    fetch_feed(URL, "id")
                self.assertNotIn(URL, str(error.exception))

    def test_refresh_failure_preserves_locations_and_secrets(self):
        with patch("py_modules.owltun.core.fetch_feed",
                   side_effect=lambda url, sub_id: parse_feed(LINK.encode(),
                                                              {"profile-update-interval": "6"}, sub_id)):
            result = self.manager.add_subscription(URL, "Provider", "2")
        self.assertTrue(result["ok"])
        self.assertNotIn(URL, str(result))
        self.assertNotIn(LINK, str(result))
        sub = result["status"]["subscriptions"][0]
        self.assertEqual(sub["effective_hours"], 2)
        result = self.manager.set_subscription_interval(sub["id"], "")
        self.assertEqual(result["status"]["subscriptions"][0]["effective_hours"], 6)
        with patch("py_modules.owltun.core.fetch_feed", side_effect=ValueError("Network error")):
            failed = self.manager.refresh_subscription(sub["id"])
        self.assertFalse(failed["ok"])
        self.assertEqual(failed["status"]["subscriptions"][0]["count"], 1)
        self.assertEqual(failed["status"]["profiles"], result["status"]["profiles"])

    def test_background_refresh_keeps_removed_active_location_until_disconnect(self):
        with patch("py_modules.owltun.core.fetch_feed",
                   side_effect=lambda url, sub_id: parse_feed(LINK.encode(), {}, sub_id)):
            result = self.manager.add_subscription(URL, "", "")
        old_id = result["status"]["profiles"][0]["id"]
        sub = load_subscriptions(self.manager.subscriptions_path)[0]
        sub.next_refresh = time.time() - 1
        self.manager._store_subscriptions([sub])
        self.manager._save_state(RuntimeState(active_profile_id=old_id))

        refreshed = threading.Event()
        store = self.manager._store_subscriptions

        def store_update(entries):
            store(entries)
            refreshed.set()

        with patch("py_modules.owltun.core.fetch_feed", side_effect=lambda url, sub_id: parse_feed(
            LINK.replace("example.org", "example.net").encode(), {}, sub_id,
        )), patch.object(self.manager, "_store_subscriptions", side_effect=store_update):
            self.manager.start_subscription_refresh()
            self.assertTrue(refreshed.wait(3))
        with patch.object(self.manager.xray, "active", return_value=True):
            current = self.manager.get_status()
            self.assertTrue(next(p for p in current["profiles"] if p["id"] == old_id)["retired"])
        state = self.manager.disconnect_active()
        self.assertTrue(state["ok"])
        self.assertNotIn(old_id, [p["id"] for p in state["status"]["profiles"]])
