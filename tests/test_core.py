from __future__ import annotations

import os
import subprocess
import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from py_modules.owltun.core import (
    ProfileManager,
    detect_profile_type,
    resolve_profile_source,
)


AMNEZIAWG_CONFIG = """
[Interface]
PrivateKey = key
Address = 10.8.0.2/32
DNS = 1.1.1.1
Jc = 4
Jmin = 50
Jmax = 1000

[Peer]
PublicKey = peer
AllowedIPs = 0.0.0.0/0
Endpoint = 1.2.3.4:51820
"""

WIREGUARD_CONFIG = """
[Interface]
PrivateKey = key
Address = 10.8.0.2/32

[Peer]
PublicKey = peer
AllowedIPs = 0.0.0.0/0
Endpoint = 1.2.3.4:51820
"""

OPENVPN_CONFIG = """
client
dev tun
proto udp
remote example.org 1194
<ca>
test
</ca>
"""


from py_modules.owltun.xray import configuration

LINK = "vless://11111111-1111-4111-8111-111111111111@example.org:443?"


def normalize_block(value: str) -> str:
    return value.strip().replace("\r\n", "\n").replace("\r", "\n") + "\n"


class ProfileDetectionTests(unittest.TestCase):
    def test_detects_amneziawg(self) -> None:
        with self.assertRaises(ValueError):
            detect_profile_type(AMNEZIAWG_CONFIG, "wireguard")

    def test_detects_wireguard(self) -> None:
        self.assertEqual(detect_profile_type(WIREGUARD_CONFIG), "wireguard")

    def test_detects_openvpn(self) -> None:
        self.assertEqual(detect_profile_type(OPENVPN_CONFIG), "openvpn")

    def test_transports(self):
        for query in ["security=tls&type=" + n for n in ("tcp", "ws", "grpc", "xhttp")] + [
            "security=reality&sni=example.org&flow=xtls-rprx-vision&pbk=" + "a" * 43
        ]:
            with self.subTest(query=query):
                data = configuration(LINK + query, "owl123", resolve=False)
                config = json.loads(data)
                self.assertEqual(config["inbounds"][0]["protocol"], "tun")
                self.assertEqual(config["outbounds"][0]["protocol"], "vless")
                if os.getenv("XRAY_TEST_BINARY"):
                    subprocess.run([os.environ["XRAY_TEST_BINARY"], "run", "-test",
                                    "-format", "json", "-c", "stdin:"],
                                   input=data, check=True, timeout=10)

    def test_invalid_profiles(self):
        for link in ("vpn://abc", LINK + "security=none", LINK + "security=reality",
                     LINK + "security=tls&allowInsecure=1", LINK + "security=tls&type=bad"):
            with self.assertRaises(ValueError):
                detect_profile_type(link)

    def test_hysteria2_config(self):
        link = "hy2://user:pass%40word@[2001:db8::1]?sni=example.org#Test"
        self.assertEqual(detect_profile_type(link), "hysteria2")
        data = configuration(link, "owl123", resolve=False)
        outbound = json.loads(data)["outbounds"][0]
        self.assertEqual(outbound["protocol"], "hysteria")
        self.assertEqual(outbound["settings"], {"version": 2, "address": "2001:db8::1", "port": 443})
        self.assertEqual(outbound["streamSettings"]["hysteriaSettings"]["auth"], "user:pass@word")
        if os.getenv("XRAY_TEST_BINARY"):
            subprocess.run([os.environ["XRAY_TEST_BINARY"], "run", "-test",
                            "-format", "json", "-c", "stdin:"],
                           input=data, check=True, timeout=10)

    def test_rejects_unsupported_hysteria2_options(self):
        for suffix in (":443,5000-6000", "?obfs=salamander", "?insecure=1"):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                detect_profile_type("hysteria2://secret@example.org" + suffix)


class ProfileManagerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.manager = ProfileManager(
            settings_root=str(root / "settings"),
            runtime_root=str(root / "runtime"),
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_save_profile_persists_metadata(self) -> None:
        result = self.manager.save_profile("Deck VLESS", LINK + "security=tls")
        self.assertTrue(result["ok"])

        status = self.manager.get_status()
        self.assertEqual(len(status["profiles"]), 1)
        self.assertEqual(status["profiles"][0]["name"], "Deck VLESS")
        self.assertEqual(status["profiles"][0]["kind"], "vless")

    def test_interface_name_respects_linux_limit(self) -> None:
        result = self.manager.save_profile("Long profile name", WIREGUARD_CONFIG)
        self.assertTrue(result["ok"])

        status = self.manager.get_status()
        interface_name = status["profiles"][0]["interface_name"]
        self.assertLessEqual(len(interface_name), 15)

    def test_import_from_path_uses_file_stem_as_default_name(self) -> None:
        source_path = Path(self.temp_dir.name) / "myvpn.ovpn"
        source_path.write_text(OPENVPN_CONFIG, encoding="utf-8")

        result = self.manager.import_profile_from_path(str(source_path))
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"]["profiles"][0]["name"], "myvpn")

    def test_import_toggle(self):
        link = LINK + "security=tls#My%20VPN"
        result = self.manager.save_profile("", link)
        profile = result["status"]["profiles"][0]
        self.assertEqual(profile["name"], "My VPN")
        self.assertNotIn(link, json.dumps(result))
        with patch.object(self.manager, "xray") as engine:
            engine.active.side_effect = [False, True]
            engine.start.return_value = "Started"
            self.assertTrue(self.manager.connect_profile(profile["id"])["status"]["connected"])
            self.assertFalse(self.manager.disconnect_active()["status"]["connected"])
            engine.stop.assert_called_once()

    def test_resolve_profile_source_reads_json_wrapped_config(self) -> None:
        wrapped = json.dumps({"description": "Wrapped", "config": OPENVPN_CONFIG})
        name, kind, config_text = resolve_profile_source("", wrapped)

        self.assertEqual(name, "Wrapped")
        self.assertEqual(kind, "openvpn")
        self.assertEqual(config_text, normalize_block(OPENVPN_CONFIG))


if __name__ == "__main__":
    unittest.main()
