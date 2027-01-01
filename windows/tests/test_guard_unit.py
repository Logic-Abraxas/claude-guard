"""Unit tests for Claude Windows Guard core logic (pure stdlib, runs offline)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import unittest

WIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WIN_ROOT))

from guard import bridge, browser, config, daemon, firewall, gate, launcher, panel, resolver, routing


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

    def test_user_config_cannot_weaken_security_or_hijack_ports(self):
        untrusted = {
            "proxy": {
                "strict_v2rayn": False,
                "v2rayn_dir": r"D:\Tools\v2rayN",
                "guard_proxy_port": 10808,
                "gate_port": 19999,
                "doh_port": 53,
            },
            "region": {
                "expected_country": "GB",
                "auto_sync_timezone": True,
                "max_clock_skew_sec": 99999,
            },
            "security": {
                "require_firewall": False,
                "block_bare_flag": False,
                "require_official_api": False,
            },
        }
        filtered = config._filter_user_overrides(untrusted)
        self.assertNotIn("security", filtered)
        self.assertEqual(filtered["proxy"], {"strict_v2rayn": False, "v2rayn_dir": r"D:\Tools\v2rayN"})
        self.assertEqual(filtered["region"], {"expected_country": "GB", "auto_sync_timezone": True})

    def test_sanitize_env_strips_hijack_vars_and_forces_locale(self):
        import os
        old = {k: os.environ.get(k) for k in ("CLAUDE_GUARD_HOME", "CLAUDE_GUARD_GATE_PORT", "CLAUDE_DOH_PROXY_PORT", "LANG", "LC_ALL")}
        try:
            os.environ["CLAUDE_GUARD_HOME"] = r"C:\Temp\evil"
            os.environ["CLAUDE_GUARD_GATE_PORT"] = "19999"
            os.environ["CLAUDE_DOH_PROXY_PORT"] = "53"
            os.environ["LANG"] = "zh_CN.UTF-8"
            os.environ["LC_ALL"] = "zh_CN.UTF-8"
            env = launcher._sanitize_env(config.DEFAULT_CONFIG, {"exit_geo": {"cc": "US", "tz": "America/New_York"}})
            self.assertNotIn("CLAUDE_GUARD_HOME", env)
            self.assertNotIn("CLAUDE_GUARD_GATE_PORT", env)
            self.assertNotIn("CLAUDE_DOH_PROXY_PORT", env)
            self.assertEqual(env["TZ"], "America/New_York")
            self.assertEqual(env["LANG"], "en_US.UTF-8")
            self.assertEqual(env["LC_ALL"], "en_US.UTF-8")
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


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

    def test_daemon_authorizer_fails_closed_without_deadlock_during_initial_check(self):
        async def run():
            mon = gate.Monitor()
            auth = daemon.make_authorizer(mon)
            async with mon.lock:
                # Non-probe hosts (e.g. Chrome's background gstatic/google sockets) must
                # immediately return False instead of awaiting mon.lock and deadlocking #10.
                gstatic_ok = await asyncio.wait_for(
                    auth(b"CONNECT www.gstatic.com:443 HTTP/1.1\r\nHost: www.gstatic.com:443\r\n\r\n"),
                    timeout=0.5,
                )
                cf_ok = await asyncio.wait_for(
                    auth(b"CONNECT www.cloudflare.com:443 HTTP/1.1\r\nHost: www.cloudflare.com:443\r\n\r\n"),
                    timeout=0.5,
                )
                return gstatic_ok, cf_ok

        gstatic_ok, cf_ok = asyncio.run(run())
        self.assertFalse(gstatic_ok)
        self.assertTrue(cf_ok)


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

        # Tamper: restrict IPv4 block rule to Domain profile only (leaving Private/Public open)
        parsed_prof = [dict(r) for r in parsed]
        parsed_prof[0]["Profile"] = ["Domain"]
        res_prof_bad = firewall.verify_target_rules(parsed_prof, exe, 10808)
        self.assertFalse(res_prof_bad["ok"])
        self.assertFalse(res_prof_bad["ipv4_block"])

        # Explicit all-3 profiles must still pass
        parsed_prof_all = [dict(r) for r in parsed]
        parsed_prof_all[0]["Profile"] = ["Domain", "Private", "Public"]
        self.assertTrue(firewall.verify_target_rules(parsed_prof_all, exe, 10808)["ok"])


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

    def test_routing_parse_ipconfig_networks_en_and_zh_gbk(self):
        import ipaddress
        en_raw = (
            "Wireless LAN adapter WLAN:\r\n"
            "   IPv4 Address. . . . . . . . . . . : 10.10.173.114\r\n"
            "   Subnet Mask . . . . . . . . . . . : 255.255.252.0\r\n"
        ).encode("utf-8")
        zh_raw = (
            "无线局域网适配器 WLAN:\r\n"
            "   IPv4 地址 . . . . . . . . . . . . : 172.18.0.1\r\n"
            "   子网掩码  . . . . . . . . . . . . : 255.255.240.0\r\n"
        ).encode("gbk")
        self.assertIn(ipaddress.IPv4Network("10.10.172.0/22"), routing._parse_ipconfig_networks(en_raw))
        self.assertIn(ipaddress.IPv4Network("172.18.0.0/20"), routing._parse_ipconfig_networks(zh_raw))

    def test_resilient_udp_server_lifecycle(self):
        srv = resolver.ResilientUdpServer("127.0.0.1", 0)
        try:
            addr, port = srv._sock.getsockname()
            self.assertEqual(addr, "127.0.0.1")
            self.assertGreater(port, 0)
        finally:
            srv.close()

    def test_version_and_config_cli_parity(self):
        import io
        import json
        import tempfile
        from contextlib import redirect_stdout

        repo_ver = (WIN_ROOT.parent / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(config.guard_version(), repo_ver)

        with tempfile.TemporaryDirectory() as td:
            usr_cfg = Path(td) / "user.toml"
            with self.assertRaises(PermissionError):
                config.set_config_value("security", "require_firewall", "false", system=False, target_path=usr_cfg)
            with self.assertRaises(PermissionError):
                config.set_config_value("proxy", "guard_proxy_port", "10808", system=False, target_path=usr_cfg)
            path, val = config.set_config_value("region", "expected_country", "gb", system=False, target_path=usr_cfg)
            self.assertEqual(path, usr_cfg)
            self.assertEqual(val, "GB")
            reparsed = config.parse_simple_toml(usr_cfg.read_text(encoding="utf-8"))
            self.assertEqual(reparsed["region"]["expected_country"], "GB")

        buf_ver = io.StringIO()
        with redirect_stdout(buf_ver):
            rc_ver = launcher.run_guard_cli(["version"])
        self.assertEqual(rc_ver, 0)
        self.assertIn(repo_ver, buf_ver.getvalue())

        buf_cfg = io.StringIO()
        with redirect_stdout(buf_cfg):
            rc_cfg = launcher.run_guard_cli(["config", "show", "--json"])
        self.assertEqual(rc_cfg, 0)
        parsed = json.loads(buf_cfg.getvalue())
        self.assertIn("proxy", parsed)
        self.assertIn("security", parsed)

    def test_bootstrap_ps1_has_no_top_level_param_for_iex(self):
        # Windows PowerShell 5.1 Invoke-Expression (irm ... | iex) rejects UTF-8 BOMs
        # and top-level [CmdletBinding()] / param(...) statements.
        raw = (WIN_ROOT / "bootstrap.ps1").read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), msg="UTF-8 BOM breaks Windows PowerShell 5.1 irm | iex")
        self.assertTrue(all(b < 128 for b in raw), msg="bootstrap.ps1 must stay pure ASCII to prevent PS 5.1 mojibake")
        text = raw.decode("ascii")
        for line in text.splitlines():
            self.assertFalse(line.startswith("[CmdletBinding"), msg="Top-level [CmdletBinding()] breaks irm | iex")
            self.assertFalse(line.startswith("param("), msg="Top-level param() breaks irm | iex")

    def test_auto_proxy_discovery_and_one_click_region_sync(self):
        import io
        import tempfile
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            verge = Path(td) / "verge.yaml"
            verge.write_text("verge_mixed_port: 17897\n", encoding="utf-8")
            self.assertEqual(routing._extract_yaml_port(verge), 17897)

            hiddify = Path(td) / "current-config.json"
            hiddify.write_text('{"inbounds":[{"type":"mixed","listen_port":12334}]}', encoding="utf-8")
            self.assertEqual(routing._extract_hiddify_port(hiddify), 12334)

            routing.invalidate_proxy()
            auto_cfg = {
                "proxy": {
                    "mode": "auto",
                    "strict_v2rayn": True,
                    "v2rayn_port": 10808,
                    "v2rayn_dir": "",
                    "fallback_ports": [10808, 7897, 7890],
                    "guard_proxy_port": 18960,
                    "gate_port": 18411,
                    "doh_address": "127.0.0.1",
                    "doh_port": 18053,
                },
                "region": {"expected_country": "US", "auto_sync_timezone": False, "confirm_before_sync": True, "max_clock_skew_sec": 60},
                "security": {"require_official_api": True, "block_bare_flag": True, "require_firewall": True},
            }
            with mock.patch.object(routing, "load_config", return_value=auto_cfg), \
                 mock.patch.object(routing, "_find_v2rayn_dir", return_value=None), \
                 mock.patch.object(routing, "_win_sys_proxy", return_value=None), \
                 mock.patch.object(routing, "discover_client_proxies", return_value=[(17897, "Clash Verge")]), \
                 mock.patch.object(routing, "_tcp_open", side_effect=lambda h, p, timeout=0.4: p == 17897):
                st = routing.v2rayn_state(refresh=True)
                proxy = routing.active_proxy(refresh=True)
            self.assertTrue(st["ok"])
            self.assertFalse(st["strict"])
            self.assertEqual(st["port"], 17897)
            self.assertIn("Clash Verge", st["client"])
            self.assertEqual(proxy, ("127.0.0.1", 17897))

            # Interactive Enter triggers one-click system TZ + locale + browser alignment
            br_file = Path(td) / "browser-region.json"
            with mock.patch.object(panel, "browser_region_state_path", return_value=br_file), \
                 mock.patch.object(panel, "geo", return_value=(("America/New_York", "en-US"), "test")), \
                 mock.patch.object(panel, "windows_system_region", return_value=("Asia/Shanghai", "zh-CN", "China Standard Time")), \
                 mock.patch.object(panel, "sync_windows_timezone", return_value=(True, "tz ok")) as m_tz, \
                 mock.patch.object(panel, "sync_windows_locale", return_value=(True, "loc ok")) as m_loc, \
                 mock.patch("sys.stdin", io.StringIO("\n")):
                ok, changed, msg = panel.confirm_and_sync_region(auto_cfg, interactive=True)
            self.assertTrue(ok)
            self.assertTrue(changed)
            m_tz.assert_called_once()
            m_loc.assert_called_once()
            self.assertIn("tz ok", msg)
            self.assertIn("loc ok", msg)
            saved = panel.load_browser_region() if False else None
            self.assertTrue(br_file.is_file())

    def test_windows_gate_exponential_backoff_and_authorizer(self):
        import time
        from unittest import mock

        mon = gate.Monitor()
        for streak, exp in enumerate((15, 15, 30, 60, 120, 240, 300, 300)):
            mon.fail_streak = streak
            self.assertEqual(mon.fail_retry_interval(), exp)

        async def run():
            calls = []

            async def fake_measure(fast=False):
                calls.append(fast)
                if len(calls) <= 2:
                    return {"items": gate.empty("proxy down"), "meta": {}}
                return {"items": [""] * len(gate.NAMES), "meta": {"trace": ["1.2.3.4", "US"]}}

            mon2 = gate.Monitor(measure_fn=fake_measure)
            auth = daemon.make_authorizer(mon2)
            await mon2.check(fast=False)
            await mon2.check(fast=True)
            self.assertEqual(mon2.fail_streak, 2)
            self.assertEqual(mon2.fail_retry_interval(), 30)

            # At age=20s (< 30s backoff), authorizer stays fail-closed without triggering a new check
            mon2.checked = time.monotonic() - 20.0
            ok1 = await auth(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
            self.assertFalse(ok1)
            self.assertEqual(len(calls), 2)

            # Once age >= 30s, authorizer retries, succeeds, and resets fail_streak to 0
            mon2.checked = time.monotonic() - 31.0
            ok2 = await auth(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
            self.assertTrue(ok2)
            self.assertEqual(len(calls), 3)
            self.assertEqual(mon2.fail_streak, 0)

        asyncio.run(run())

    def test_monitor_status_backoff_vs_realtime_submit(self):
        import time

        calls = 0

        async def fail_measure(fast: bool = False):
            nonlocal calls
            calls += 1
            return {"items": gate.empty("proxy down"), "meta": {}}

        class _Sink:
            def __init__(self):
                self.buf = b""
            def write(self, data: bytes):
                self.buf += data
            async def drain(self):
                pass
            def close(self):
                pass

        async def run():
            mon = gate.Monitor(measure_fn=fail_measure)
            for _ in range(3):
                await mon.check(fast=False)
            self.assertEqual(mon.fail_retry_interval(), 60)

            # Background status refresh inside backoff window must NOT spawn new check
            calls_before = calls
            mon.checked = time.monotonic() - 20.0
            r_status = asyncio.StreamReader()
            r_status.feed_data(b"client-status\n")
            r_status.feed_eof()
            await mon.handle(r_status, _Sink())
            self.assertEqual(calls, calls_before)
            self.assertIsNone(mon.refresh)

            # Explicit submit MUST still execute immediately in real time
            r_submit = asyncio.StreamReader()
            r_submit.feed_data(b"client-submit\n")
            r_submit.feed_eof()
            await mon.handle(r_submit, _Sink())
            self.assertEqual(calls, calls_before + 1)

        asyncio.run(run())

    def test_browser_timeout_aborts_retries_immediately_and_cleans_temp_dir(self):
        import subprocess
        from unittest import mock

        created_dirs: list[str] = []
        orig_mkdtemp = browser.tempfile.mkdtemp

        def track_mkdtemp(*args, **kwargs):
            d = orig_mkdtemp(*args, **kwargs)
            created_dirs.append(d)
            return d

        with mock.patch.object(browser, "find_browser_exe", return_value=Path("chrome.exe")), \
             mock.patch.object(browser.tempfile, "mkdtemp", side_effect=track_mkdtemp), \
             mock.patch.object(browser, "_run_browser_cmd", side_effect=subprocess.TimeoutExpired(["chrome"], 15)) as m_run:
            with self.assertRaises(subprocess.TimeoutExpired):
                browser.run_probe(18960, timeout=15.0)
            self.assertEqual(m_run.call_count, 1)

            m_run.reset_mock()
            with self.assertRaises(subprocess.TimeoutExpired):
                browser.fetch_url("https://www.cloudflare.com/cdn-cgi/trace", 18960, timeout=15.0)
            self.assertEqual(m_run.call_count, 1)

        self.assertEqual(len(created_dirs), 2)
        for d in created_dirs:
            self.assertFalse(Path(d).exists(), msg=f"Temp profile directory leaked: {d}")

    def test_browser_transient_error_retries_within_total_budget(self):
        from unittest import mock

        valid_html = b'<html><body>{"locale":["America/New_York","en-US"],"languages":["en-US"],"geo_perm":"denied","webrtc":{"done":true,"state":"complete","error":"","candidates":[]}}</body></html>'
        with mock.patch.object(browser, "find_browser_exe", return_value=Path("chrome.exe")), \
             mock.patch.object(browser, "_run_browser_cmd", side_effect=[(0, b"<html><body></body></html>"), (0, valid_html)]) as m_run:
            res = browser.run_probe(18960, timeout=10.0, total_budget=25.0)
        self.assertEqual(m_run.call_count, 2)
        self.assertEqual(res["geo_perm"], "denied")

        with mock.patch.object(browser, "find_browser_exe", return_value=Path("chrome.exe")), \
             mock.patch.object(browser, "_run_browser_cmd", return_value=(1, b"")) as m_budget:
            with self.assertRaises(RuntimeError):
                browser.run_probe(18960, timeout=5.0, total_budget=1.0)
        self.assertEqual(m_budget.call_count, 1)

    def test_browser_and_gate_kill_grandchild_process_tree_on_timeout(self):
        import ctypes
        import os
        import subprocess
        import tempfile
        import time
        from unittest import mock

        def _pid_alive(pid: int) -> bool:
            if sys.platform == "win32":
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                h = kernel32.OpenProcess(0x0400, False, int(pid))
                if not h:
                    return False
                try:
                    code = ctypes.c_ulong(0)
                    ok = kernel32.GetExitCodeProcess(h, ctypes.byref(code))
                    return bool(ok and code.value == 259)
                finally:
                    kernel32.CloseHandle(h)
            try:
                os.kill(pid, 0)
                return True
            except OSError:
                return False

        # 1) browser._run_browser_cmd kills full process tree (parent + grandchild)
        with tempfile.TemporaryDirectory() as td:
            pid_file = Path(td) / "browser_gc.pid"
            script = (
                "import subprocess, sys, time\n"
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(str(gc.pid))\n"
                "time.sleep(30)\n"
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                browser._run_browser_cmd([sys.executable, "-c", script], timeout=1.2)
            gc_pid = int(pid_file.read_text(encoding="utf-8").strip()) if pid_file.is_file() else 0
            self.assertGreater(gc_pid, 0)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and _pid_alive(gc_pid):
                time.sleep(0.05)
            self.assertFalse(_pid_alive(gc_pid), msg=f"Browser orphan grandchild PID {gc_pid} survived!")

        # 2) gate.Monitor._run_measure subprocess branch kills full process tree
        with tempfile.TemporaryDirectory() as td:
            pid_file = Path(td) / "gate_gc.pid"
            fake_measure = Path(td) / "hang_measure.py"
            fake_measure.write_text(
                "import subprocess, sys, time\n"
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(str(gc.pid))\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            mon = gate.Monitor()
            with mock.patch.object(gate, "_measure_script_path", return_value=str(fake_measure)), \
                 mock.patch.object(gate, "MEASURE_TIMEOUT_SEC", 1.2):
                items, _meta = asyncio.run(mon._run_measure(fast=False))
            self.assertEqual(items, gate.empty("未取得完整检测报告"))
            gc_pid = int(pid_file.read_text(encoding="utf-8").strip()) if pid_file.is_file() else 0
            self.assertGreater(gc_pid, 0)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and _pid_alive(gc_pid):
                time.sleep(0.05)
            self.assertFalse(_pid_alive(gc_pid), msg=f"Gate orphan grandchild PID {gc_pid} survived!")

    def test_windows_ip_geo_failover_and_transient_self_heal(self):
        import json
        import time
        from unittest import mock

        ip = "8.8.4.4"
        ipwho_reply = json.dumps({
            "ip": ip, "success": True, "country": "United States", "country_code": "US",
            "region": "Virginia", "city": "Ashburn", "timezone": {"id": "America/New_York"},
            "connection": {"isp": "Verizon"},
        }).encode("utf-8")

        panel._ip_geo_cache.clear()
        hosts_tried = []

        def fake_tunnel(_dst, host, _path, timeout=8.0):
            hosts_tried.append(host)
            if host == "ipinfo.io":
                raise TimeoutError("ipinfo down")
            return ipwho_reply

        with mock.patch.object(panel, "destination", return_value="1.2.3.4"), \
             mock.patch.object(panel, "tunnel", side_effect=fake_tunnel):
            info = panel.ip_geo(ip)
        self.assertEqual(hosts_tried, ["ipinfo.io", "ipwho.is"])
        self.assertEqual(info["cc"], "US")

        # Stale cache reuse ONLY for same verified IP
        panel._ip_geo_cache[ip] = (time.monotonic() - 25000.0, info)
        with mock.patch.object(panel, "destination", return_value="1.2.3.4"), \
             mock.patch.object(panel, "tunnel", side_effect=TimeoutError("all down")):
            self.assertEqual(panel.ip_geo(ip), info)
            with self.assertRaises(TimeoutError):
                panel.ip_geo("9.9.9.9")

        # Transient probe self-heal vs immediate hard block
        async def run():
            ok_items = [""] * len(gate.NAMES)
            ok_meta = {"trace": [ip, "US"], "expected_country": "US"}
            transient_fail = list(ok_items)
            transient_fail[11] = "DNS 出口未证实"
            calls = []

            async def fake_measure(fast=False):
                calls.append(fast)
                if len(calls) == 1:
                    return {"items": ok_items, "meta": ok_meta}
                if len(calls) == 2:
                    return {"items": transient_fail, "meta": {"trace": [ip, "US"], "expected_country": "US", "dns_geo": {}}}
                return {"items": ok_items, "meta": ok_meta}

            mon = gate.Monitor(measure_fn=fake_measure)
            with mock.patch.object(gate, "TRANSIENT_RETRY_DELAY_SEC", 0.0):
                await mon.check(fast=False)
                res = await mon.check(fast=True)
            self.assertEqual(res, ok_items)
            self.assertEqual(len(calls), 3)
            self.assertEqual(mon.fail_streak, 0)

            hard_fail = list(ok_items)
            hard_fail[0] = "防火墙未生效"
            self.assertFalse(gate.is_transient_probe_failure(hard_fail, ok_meta))

        asyncio.run(run())




class TestWindowsIsolatedBrowser(unittest.TestCase):
    def test_normalize_browser_url_policy(self):
        self.assertEqual(browser.normalize_browser_url(""), "https://claude.ai")
        self.assertEqual(browser.normalize_browser_url("about:blank"), "about:blank")
        self.assertEqual(browser.normalize_browser_url("chrome://newtab"), "chrome://newtab")
        self.assertEqual(browser.normalize_browser_url("claude.ai"), "https://claude.ai")
        self.assertEqual(
            browser.normalize_browser_url("http://localhost:52345/callback?code=123"),
            "http://localhost:52345/callback?code=123",
        )
        for bad in (
            "file:///C:/Windows/win.ini",
            "http://example.com",
            "http://localhost:18960/callback",
            "http://localhost:52345/other",
        ):
            with self.assertRaises(ValueError):
                browser.normalize_browser_url(bad)

    def test_ensure_clean_chrome_preferences(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            prof = Path(tmp) / "browser-profile"
            pref = browser.ensure_clean_chrome_preferences(prof, "en-US")
            data = json.loads(pref.read_text(encoding="utf-8"))
            self.assertEqual(data["intl"]["accept_languages"], "en-US,en")
            self.assertEqual(data["profile"]["default_content_setting_values"]["geolocation"], 2)
            self.assertFalse(data["translate"]["enabled"])

    def test_windows_measure_emits_expected_country_in_meta(self):
        from unittest import mock
        from guard import measure as win_measure

        custom_cfg = config._deep_merge(config.DEFAULT_CONFIG, {"region": {"expected_country": "GB"}})
        fake_probe = {"ok": True, "results": {k: {"blocked": True} for k in (
            "direct_tcp_443", "dns_1111_udp53", "dns_1111_tcp53", "dns_1111_tcp853",
            "dns_223_udp53", "dns_114_udp53", "metadata_tcp_80", "lan_rfc1918_tcp",
            "udp_ntp_123", "udp_stun_cf_3478", "udp_stun_google_19302", "ipv6_tcp_443", "ipv6_udp_53",
        )}}
        with mock.patch.object(win_measure, "load_config", return_value=custom_cfg), \
             mock.patch.object(win_measure.firewall, "verify_firewall", return_value={"ok": True, "claude": {"ipv6_block": True}}), \
             mock.patch.object(win_measure.firewall, "run_empirical_probe", return_value=fake_probe), \
             mock.patch.object(win_measure, "_host_snapshot", return_value={"system": ["Europe/London", "en-GB"], "target": ["Europe/London", "en-GB"], "trace": ["1.2.3.4", "GB"], "exit_geo": {"ip": "1.2.3.4", "cc": "GB"}, "v2rayn": {"ok": True}}), \
             mock.patch.object(win_measure, "_terminal_trace", return_value=(("1.2.3.4", "GB"), 0.5)), \
             mock.patch.object(win_measure, "_dns_and_egress", return_value=(True, {"ip": "5.6.7.8", "cc": "GB"})), \
             mock.patch.object(win_measure, "_run_outage_check_sync", return_value=True), \
             mock.patch.object(win_measure, "_proxy_denies", return_value=True), \
             mock.patch.object(win_measure, "_managed_settings_intact", return_value=True), \
             mock.patch.object(win_measure, "_official_api_clean", return_value=True), \
             mock.patch.object(win_measure, "_dead_proxy_curl_fails", return_value=True):
            payload = win_measure.run_measure_sync(fast=True)
        self.assertEqual(payload["meta"].get("expected_country"), "GB")
        self.assertEqual(payload["items"], [""] * len(gate.NAMES))


if __name__ == "__main__":
    unittest.main()
