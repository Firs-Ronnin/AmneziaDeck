from __future__ import annotations

import base64
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from py_modules.amnezia_decky.core import (
    ProfileManager,
    decode_amnezia_vpn_key,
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


def build_vpn_key(payload: dict) -> str:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    compressed = struct.pack(">I", len(raw)) + zlib.compress(raw, 8)
    encoded = base64.urlsafe_b64encode(compressed).decode("ascii").rstrip("=")
    return f"vpn://{encoded}"


def build_guest_awg_payload() -> dict:
    return {
        "description": "Deck Guest",
        "hostName": "vpn.example.org",
        "dns1": "1.1.1.1",
        "dns2": "1.0.0.1",
        "defaultContainer": "amnezia-awg",
        "containers": [
            {
                "container": "amnezia-awg",
                "awg": {
                    "last_config": json.dumps(
                        {
                            "config": normalize_block(AMNEZIAWG_CONFIG),
                            "hostName": "vpn.example.org",
                            "port": 51820,
                        }
                    )
                },
            }
        ],
    }


def normalize_block(value: str) -> str:
    return value.strip().replace("\r\n", "\n").replace("\r", "\n") + "\n"


class ProfileDetectionTests(unittest.TestCase):
    def test_detects_amneziawg(self) -> None:
        self.assertEqual(detect_profile_type(AMNEZIAWG_CONFIG), "amneziawg")

    def test_detects_wireguard(self) -> None:
        self.assertEqual(detect_profile_type(WIREGUARD_CONFIG), "wireguard")

    def test_detects_openvpn(self) -> None:
        self.assertEqual(detect_profile_type(OPENVPN_CONFIG), "openvpn")

    def test_decodes_vpn_key_payload(self) -> None:
        payload = build_guest_awg_payload()
        self.assertEqual(decode_amnezia_vpn_key(build_vpn_key(payload)), payload)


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
        result = self.manager.save_profile("Deck AWG", AMNEZIAWG_CONFIG)
        self.assertTrue(result["ok"])

        status = self.manager.get_status()
        self.assertEqual(len(status["profiles"]), 1)
        self.assertEqual(status["profiles"][0]["name"], "Deck AWG")
        self.assertEqual(status["profiles"][0]["kind"], "amneziawg")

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

    def test_resolves_guest_vpn_key_into_native_awg_profile(self) -> None:
        result = self.manager.save_profile("", build_vpn_key(build_guest_awg_payload()))
        self.assertTrue(result["ok"])

        profile = result["status"]["profiles"][0]
        self.assertEqual(profile["name"], "Deck Guest")
        self.assertEqual(profile["kind"], "amneziawg")

        config_path = Path(profile["config_path"])
        self.assertEqual(config_path.read_text(encoding="utf-8"), normalize_block(AMNEZIAWG_CONFIG))

    def test_resolves_cloud_subscription_key_via_fetcher(self) -> None:
        root = Path(self.temp_dir.name)
        manager = ProfileManager(
            settings_root=str(root / "cloud_settings"),
            runtime_root=str(root / "cloud_runtime"),
            cloud_config_fetcher=lambda _: build_vpn_key(build_guest_awg_payload()),
        )
        cloud_payload = {
            "description": "Premium key",
            "config_version": 1,
            "api_endpoint": "https://api.example.invalid/config",
            "api_key": "secret",
            "protocol": "awg",
        }

        result = manager.save_profile("", build_vpn_key(cloud_payload))
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"]["profiles"][0]["kind"], "amneziawg")

    def test_resolve_profile_source_reads_json_wrapped_config(self) -> None:
        wrapped = json.dumps({"description": "Wrapped", "config": OPENVPN_CONFIG})
        name, kind, config_text = resolve_profile_source("", wrapped)

        self.assertEqual(name, "Wrapped")
        self.assertEqual(kind, "openvpn")
        self.assertEqual(config_text, normalize_block(OPENVPN_CONFIG))


if __name__ == "__main__":
    unittest.main()
