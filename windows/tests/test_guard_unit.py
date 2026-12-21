"""Unit tests for Claude Windows Guard core logic (pure stdlib, runs offline)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import unittest

WIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WIN_ROOT))

from guard import bridge, browser, config, firewall, gate, panel, resolver, routing


class TestConfigAndTimezone(unittest.TestCase):
    def test_simple_toml_parser(self):
        sample = """
        # comment
        [proxy]
        strict_v2rayn = false
        v2rayn_port = 10809 # inline comment
        v2rayn_dir = "C:\\\\Tools\\\\v2rayN"

        [region]
        expected_country = "US"
        """
        parsed = config.parse_simple_toml(sample)
        self.assertIs(parsed["proxy"]["strict_v2rayn"], False)
        self.assertEqual(parsed["proxy"]["v2rayn_port"], 10809)
        self.assertEqual(parsed["proxy"]["v2rayn_dir"], r"C:\Tools\v2rayN")
        self.assertEqual(parsed["region"]["expected_country"], "US")

    def test_windows_iana_tz_equivalence(self):
        self.assertEqual(config.windows_tz_to_iana("Eastern Standard Time"), "America/New_York")
        self.assertEqual(config.iana_to_windows_tz("America/Detroit"), "Eastern Standard Time")
        self.assertTrue(config.timezones_equivalent("America/New_York", "America/Detroit"))
        self.assertTrue(config.timezones_equivalent("America/Los_Angeles", "US/Pacific"))
        self.assertFalse(config.timezones_equivalent("America/New_York", "Asia/Shanghai"))


class TestBridgeSSRFAndConnect(unittest.TestCase):
    def test_parse_connect_host_accepts_public_443(self):
        self.assertEqual(
            bridge.parse_connect_host(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"),
            b"api.anthropic.com",
        )

    def test_parse_connect_host_rejects_ssrf_and_non_443(self):
        bad_headers = [
            b"CONNECT 169.254.169.254:443 HTTP/1.1\r\n\r\n",
            b"CONNECT 1.1.1.1:443 HTTP/1.1\r\n\r\n",
            b"CONNECT api.anthropic.com:80 HTTP/1.1\r\n\r\n",
            b"CONNECT test.localhost:443 HTTP/1.1\r\n\r\n",
            b"CONNECT printer.local:443 HTTP/1.1\r\n\r\n",
            b"CONNECT internal.internal:443 HTTP/1.1\r\n\r\n",
            b"GET http://api.anthropic.com/ HTTP/1.1\r\n\r\n",
        ]
        for hdr in bad_headers:
            self.assertIsNone(bridge.parse_connect_host(hdr), msg=f"Should reject {hdr!r}")

    def test_handle_proxy_client_rejects_unauthorized(self):
        async def run():
            src = asyncio.StreamReader()
            src.feed_data(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
            src.feed_eof()

            class _Sink:
                received = b""
                def write(self, data: bytes): self.received += data
                async def drain(self): pass
                def close(self): pass

            sink = _Sink()

            async def deny(_hdr: bytes) -> bool:
                return False

            await bridge.handle_proxy_client(src, sink, authorize=deny)
            return sink.received

        out = asyncio.run(run())
        self.assertIn(b"403 Guard blocked", out)


class TestFirewallRuleParsing(unittest.TestCase):
    def test_verify_target_rules_pass_and_tamper_detect(self):
        exe = Path(r"C:\Users\Demo\.local\bin\claude.exe")
        raw_rules = [
            f"v2.33|Action=Block|Active=TRUE|Dir=Out|App={exe}|RA4=0.0.0.0-127.0.0.0|RA4=127.0.0.2-255.255.255.255|Name=ClaudeGuard [Claude] Block IPv4 Non-Loopback|",
            f"v2.33|Action=Block|Active=TRUE|Dir=Out|App={exe}|RA6=::/1|RA6=8000::/1|Name=ClaudeGuard [Claude] Block All IPv6|",
            f"v2.33|Action=Block|Active=TRUE|Dir=Out|Protocol=6|App={exe}|RA4=127.0.0.1|RPort=53|RPort=853|RPort=6960|RPort=10808|Name=ClaudeGuard [Claude] Block Loopback Direct Proxy/DNS TCP|",
            f"v2.33|Action=Block|Active=TRUE|Dir=Out|Protocol=17|App={exe}|RA4=127.0.0.1|RPort=53|RPort=123|RPort=853|RPort=3478|RPort=19302|Name=ClaudeGuard [Claude] Block Loopback Direct Proxy/DNS/STUN UDP|",
        ]
        parsed = [firewall.parse_firewall_rule_string(r) for r in raw_rules]
        res = firewall.verify_target_rules(parsed, exe, 10808)
        self.assertTrue(res["ok"])

        # Tamper: disable IPv6 rule
        parsed_tampered = [dict(r) for r in parsed]
        parsed_tampered[1]["Active"] = "FALSE"
        res_bad = firewall.verify_target_rules(parsed_tampered, exe, 10808)
        self.assertFalse(res_bad["ok"])
        self.assertFalse(res_bad["ipv6_block"])


class TestBrowserAndGate(unittest.TestCase):
    def test_analyze_webrtc_detects_srflx_and_non_loopback(self):
        clean = browser.analyze_webrtc({"done": True, "state": "complete", "candidates": []})
        self.assertEqual(clean["srflx"], [])
        self.assertEqual(clean["non_loopback"], [])

        leaked = browser.analyze_webrtc({
            "done": True,
            "state": "complete",
            "candidates": [
                "candidate:1 1 udp 2122260223 192.168.1.50 54321 typ host",
                "candidate:2 1 udp 1686052607 203.0.113.10 54321 typ srflx raddr 192.168.1.50 rport 54321",
            ],
        })
        self.assertEqual(len(leaked["srflx"]), 1)
        self.assertIn("203.0.113.10", leaked["non_loopback"])
        self.assertIn("192.168.1.50", leaked["non_loopback"])

    def test_gate_status_and_summary(self):
        all_ok = [""] * len(gate.NAMES)
        self.assertEqual(gate.summary(all_ok), "允许放行 13/13")
        line = gate.format_status_line(
            all_ok,
            {
                "v2rayn": {"ok": True, "strict": True},
                "exit_geo": {"cc": "US", "ip": "198.51.100.1"},
                "dns_geo": {"cc": "US"},
                "webrtc_srflx": 0,
                "webrtc_non_loopback": 0,
                "udp_blocked": True,
            },
        )
        self.assertIn("允许放行 13/13", line)
        self.assertIn("v2rayN TUN·全局", line)
        self.assertIn("US 198.51.100.1", line)
        self.assertIn("UDP:封锁", line)

    def test_routing_parse_local_proxy(self):
        self.assertEqual(routing._parse_local_proxy("127.0.0.1:10808"), ("127.0.0.1", 10808))
        self.assertEqual(routing._parse_local_proxy("http=127.0.0.1:7890;https=127.0.0.1:7890"), ("127.0.0.1", 7890))
        self.assertIsNone(routing._parse_local_proxy("http://192.168.1.2:10808"))

    def test_resilient_udp_server_lifecycle(self):
        srv = resolver.ResilientUdpServer("127.0.0.1", 0)
        try:
            addr, port = srv._sock.getsockname()
            self.assertEqual(addr, "127.0.0.1")
            self.assertGreater(port, 0)
        finally:
            srv.close()


if __name__ == "__main__":
    unittest.main()
