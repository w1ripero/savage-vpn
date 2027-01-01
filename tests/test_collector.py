import base64
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import collector as C  # noqa: E402

UUID = "11111111-2222-4333-8444-555555555555"


class TestParse(unittest.TestCase):
    def test_vless_reality_ok(self):
        c = C.parse_uri(
            f"vless://{UUID}@cdn.test-server.net:443?security=reality&sni=www.microsoft.com"
            f"&fp=chrome&pbk={'A'*43}&sid=ab12&flow=xtls-rprx-vision#x")
        self.assertEqual(c.security, "reality")
        ob = C.outbound(c, "o")
        self.assertEqual(ob["tls"]["reality"]["public_key"], "A" * 43)

    def test_fake_cnt_entry_rejected(self):
        # real junk seen in the old sub.txt
        with self.assertRaises(C.Reject):
            C.parse_uri("vless://CNTCafe-Telegram@VAPORIZE.the.chain:1819"
                        "?security=none&type=tcp#ad")

    def test_private_ip_rejected(self):
        with self.assertRaises(C.Reject) as cm:
            C.parse_uri(f"vless://{UUID}@192.168.1.1:443?security=tls")
        self.assertEqual(str(cm.exception), "private_or_reserved_ip")

    def test_insecure_flag_rejected(self):
        with self.assertRaises(C.Reject):
            C.parse_uri(f"trojan://secretpass@cdn.test-server.net:443?allowInsecure=1")
        with self.assertRaises(C.Reject):
            C.parse_uri("hysteria2://secretpass@cdn.test-server.net:443?insecure=1")

    def test_trojan_without_tls_rejected(self):
        with self.assertRaises(C.Reject):
            C.parse_uri("trojan://secretpass@cdn.test-server.net:443?security=none")

    def test_xhttp_unsupported_rejected(self):
        with self.assertRaises(C.Reject):
            C.parse_uri(f"vless://{UUID}@cdn.test-server.net:443?security=tls&type=xhttp")

    def test_ss_both_forms_and_weak_method(self):
        cred = base64.b64encode(b"chacha20-ietf-poly1305:secretpass").decode()
        c = C.parse_uri(f"ss://{cred}@8.8.8.8:8388#x")
        self.assertEqual(c.fields["method"], "chacha20-ietf-poly1305")
        whole = base64.b64encode(
            b"aes-256-gcm:secretpass@cdn.test-server.net:8388").decode()
        c2 = C.parse_uri(f"ss://{whole}#y")
        self.assertEqual(c2.host, "cdn.test-server.net")
        weak = base64.b64encode(b"rc4-md5:secretpass").decode()
        with self.assertRaises(C.Reject):
            C.parse_uri(f"ss://{weak}@8.8.8.8:8388")

    def test_vmess_roundtrip_rename(self):
        data = {"v": "2", "ps": "old", "add": "cdn.test-server.net", "port": "443",
                "id": UUID, "aid": "0", "scy": "auto", "net": "ws",
                "type": "none", "host": "cdn.test-server.net", "path": "/ws",
                "tls": "tls", "sni": "cdn.test-server.net"}
        uri = "vmess://" + base64.b64encode(json.dumps(data).encode()).decode()
        c = C.parse_uri(uri)
        c.exit_country, c.score, c.latencies_ms = "DE", 80, [200]
        renamed = C.renamed_uri(c, 1)
        decoded = json.loads(base64.b64decode(renamed[len("vmess://"):]))
        self.assertIn("SAVAGE-001", decoded["ps"])
        self.assertIn("DE", decoded["ps"])

    def test_base64_subscription_extraction(self):
        inner = f"vless://{UUID}@cdn.test-server.net:443?security=tls#x\n"
        blob = base64.b64encode(inner.encode()).decode()
        self.assertEqual(len(C.extract_uris(blob)), 1)
        self.assertEqual(len(C.extract_uris(inner)), 1)

    def test_dedupe_canonical_ignores_name(self):
        a = C.parse_uri(f"vless://{UUID}@cdn.test-server.net:443?security=tls#one")
        b = C.parse_uri(f"vless://{UUID}@cdn.test-server.net:443?security=tls#two")
        self.assertEqual(a.canonical(), b.canonical())

    def test_scoring_bounds(self):
        c = C.parse_uri(f"vless://{UUID}@cdn.test-server.net:443?security=tls")
        c.rounds_ok, c.rounds_tried = 3, 3
        c.latencies_ms = [100, 110, 105]
        c.speed_mbps = 25
        c.source_weight = 5
        s = C.final_score(c)
        self.assertGreater(s, 85)
        self.assertLessEqual(s, 100)
        c.rounds_ok = 0
        self.assertEqual(C.final_score(c), 0)

    def test_sources_yaml_parses(self):
        srcs = C.parse_sources_yaml(
            Path(__file__).resolve().parent.parent / "sources.yaml")
        self.assertGreaterEqual(len(srcs), 10)
        self.assertTrue(all(s["url"].startswith("https://") for s in srcs))


if __name__ == "__main__":
    unittest.main()
