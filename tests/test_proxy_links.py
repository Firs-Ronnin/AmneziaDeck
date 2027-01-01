import base64
import json
import os
import subprocess
import unittest

from py_modules.owltun.core import resolve_profile_source
from py_modules.owltun.subscriptions import parse_feed
from py_modules.owltun.xray import configuration, parse_link


def encode(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


TROJAN = "trojan://pass%40word@example.org:443?type=ws&path=%2Fproxy&sni=tls.example.org#Trojan"
SS = "ss://" + encode("aes-256-gcm:pass%40word") + "@example.org:8388#SS"
VMESS = "vmess://" + encode(json.dumps({
    "v": "2", "ps": "VMess", "add": "example.org", "port": "443",
    "id": "11111111-1111-4111-8111-111111111111", "aid": "0",
    "net": "grpc", "type": "multi", "path": "proxy", "tls": "tls",
}))


class ProxyLinkTests(unittest.TestCase):
    def test_outbounds_are_accepted_by_xray(self):
        key = "AAAAAAAAAAAAAAAAAAAAAA%3D%3D"
        for link, protocol in (
            (TROJAN, "trojan"),
            ("trojan://secret@example.org:443?security=reality&sni=example.org&pbk=" + "a" * 43, "trojan"),
            (SS, "shadowsocks"),
            ("ss://" + encode("aes-256-gcm:legacy@[2001:db8::1]:8388"), "shadowsocks"),
            (f"ss://2022-blake3-aes-128-gcm:{key}@example.org:8388", "shadowsocks"),
            (VMESS, "vmess"),
        ):
            with self.subTest(protocol=protocol):
                _, kind, _ = resolve_profile_source("", link)
                self.assertEqual(kind, protocol)
                data = configuration(link, "owl123", resolve=False)
                self.assertEqual(json.loads(data)["outbounds"][0]["protocol"], protocol)
                if binary := os.getenv("XRAY_TEST_BINARY"):
                    subprocess.run([binary, "run", "-test", "-format", "json", "-c", "stdin:"],
                                   input=data, check=True, timeout=10)

    def test_credentials_and_transport_are_preserved(self):
        self.assertEqual(parse_link(TROJAN)[1]["settings"]["password"], "pass@word")
        self.assertEqual(parse_link(SS)[1]["settings"]["password"], "pass%40word")
        grpc = parse_link(VMESS)[1]["streamSettings"]["grpcSettings"]
        self.assertEqual(grpc["serviceName"], "proxy")
        self.assertTrue(grpc["multiMode"])

    def test_subscription_accepts_all_new_protocols(self):
        nodes, _, skipped = parse_feed(encode("\n".join((TROJAN, SS, VMESS))).encode(), {}, "sub")
        self.assertEqual([node.name for node in nodes], ["Trojan", "SS", "VMess"])
        self.assertEqual(skipped, 0)

    def test_unsupported_parameters_are_rejected(self):
        for link in (TROJAN.replace("#", "&allowInsecure=1#"),
                     SS.replace("#", "?plugin=obfs-local#"),
                     "vmess://" + encode(json.dumps({**json.loads(base64.urlsafe_b64decode(
                         VMESS[8:] + "=" * (-len(VMESS[8:]) % 4))), "aid": 1}))):
            with self.assertRaises(ValueError):
                parse_link(link)
