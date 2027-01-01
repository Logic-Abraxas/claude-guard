"""Unit tests for Linux/WSL2 Guard core logic and cross-platform 13-point parity."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "windows"))
sys.path.insert(0, str(REPO_ROOT / "guard/project"))

from guard import config as win_config
from guard import gate as win_gate


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


linux_config = _load_module("linux_config", REPO_ROOT / "guard/project/config.py")
linux_gate = _load_module("linux_gate", REPO_ROOT / "guard/project/gate.py")
linux_browser = _load_module("linux_browser", REPO_ROOT / "guard/project/browser.py")
linux_outer = _load_module("linux_outer", REPO_ROOT / "guard/project/outer.py")
linux_routing = _load_module("linux_routing", REPO_ROOT / "guard/project/routing.py")
linux_panel = _load_module("linux_panel", REPO_ROOT / "guard/project/panel.py")
linux_bridge = _load_module("linux_bridge", REPO_ROOT / "guard/project/bridge.py")
linux_peer = _load_module("linux_peer", REPO_ROOT / "guard/project/peer.py")
linux_resolver = _load_module("linux_resolver", REPO_ROOT / "guard/resolver.py")


class TestCrossPlatformParity(unittest.TestCase):
    def test_13_point_names_identical_between_linux_and_windows(self):
        self.assertEqual(len(linux_gate.NAMES), 13)
        self.assertEqual(linux_gate.NAMES, win_gate.NAMES)

    def test_version_file_matches_linux_config(self):
        expected = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(linux_config.guard_version(), expected)
        self.assertEqual(win_config.guard_version(), expected)

    def test_gate_summary_and_status_line(self):
        all_ok = [""] * len(linux_gate.NAMES)
        self.assertEqual(linux_gate.summary(all_ok), "允许放行 13/13")
        line = linux_gate.format_status_line(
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


class TestLinuxTieredConfig(unittest.TestCase):
    def test_parse_and_dump_toml_roundtrip(self):
        sample = """
        # comment
        [proxy]
        strict_v2rayn = false
        v2rayn_port = 10809 # inline comment
        fallback_ports = [7897, 7890, 10808]

        [region]
        expected_country = "GB"
        auto_sync_region = false
        """
        parsed = linux_config.parse_simple_toml(sample)
        self.assertIs(parsed["proxy"]["strict_v2rayn"], False)
        self.assertEqual(parsed["proxy"]["v2rayn_port"], 10809)
        self.assertEqual(parsed["proxy"]["fallback_ports"], [7897, 7890, 10808])
        self.assertEqual(parsed["region"]["expected_country"], "GB")
        self.assertIs(parsed["region"]["auto_sync_region"], False)

        reparsed = linux_config.parse_simple_toml(linux_config.dump_toml(parsed))
        self.assertEqual(reparsed, parsed)

    def test_user_config_cannot_override_root_security_settings(self):
        with tempfile.TemporaryDirectory() as td:
            sys_cfg = Path(td) / "system.toml"
            usr_cfg = Path(td) / "user.toml"
            sys_cfg.write_text(
                "[region]\nmax_clock_skew_sec = 45\n\n"
                "[security]\nrequire_official_api = true\nblock_bare_flag = true\n",
                encoding="utf-8",
            )
            usr_cfg.write_text(
                "[proxy]\nstrict_v2rayn = false\nfallback_ports = [7897, 7890]\n\n"
                "[region]\nexpected_country = \"JP\"\nmax_clock_skew_sec = 99999\n\n"
                "[sandbox]\npeer_cli = true\n\n"
                "[security]\nrequire_official_api = false\nblock_bare_flag = false\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {}, clear=False):
                for k in ("CLAUDE_GUARD_ALLOW_OTHER_PROXY", "CLAUDE_GUARD_EXPECTED_COUNTRY", "CLAUDE_GUARD_ENABLE_PEER_CLI"):
                    os.environ.pop(k, None)
                cfg = linux_config.load_config(system_path=sys_cfg, user_path=usr_cfg)
            self.assertIs(cfg["proxy"]["strict_v2rayn"], False)
            self.assertEqual(cfg["proxy"]["fallback_ports"], [7897, 7890])
            self.assertEqual(cfg["region"]["expected_country"], "JP")
            self.assertIs(cfg["sandbox"]["peer_cli"], True)
            # Root-protected keys remain intact
            self.assertEqual(cfg["region"]["max_clock_skew_sec"], 45)
            self.assertIs(cfg["security"]["require_official_api"], True)
            self.assertIs(cfg["security"]["block_bare_flag"], True)

    def test_set_config_value_enforces_boundary_and_validation(self):
        with tempfile.TemporaryDirectory() as td:
            usr_cfg = Path(td) / "user.toml"
            sys_cfg = Path(td) / "system.toml"
            with self.assertRaises(PermissionError):
                linux_config.set_config_value("security", "require_official_api", "false", system=False, target_path=usr_cfg)
            with self.assertRaises(PermissionError):
                linux_config.set_config_value("region", "max_clock_skew_sec", "999", system=False, target_path=usr_cfg)
            with self.assertRaises(ValueError):
                linux_config.set_config_value("region", "expected_country", "INVALID", system=False, target_path=usr_cfg)

            path, val = linux_config.set_config_value("proxy", "fallback_ports", "7897,7890", system=False, target_path=usr_cfg)
            self.assertEqual(path, usr_cfg)
            self.assertEqual(val, [7897, 7890])

            _, sys_val = linux_config.set_config_value("security", "require_official_api", "false", system=True, target_path=sys_cfg)
            self.assertIs(sys_val, False)

    def test_claude_guard_cli_version_and_config_commands(self):
        cli = str(REPO_ROOT / "guard/claude-guard")
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ)
            env["XDG_CONFIG_HOME"] = td
            for k in ("CLAUDE_GUARD_ALLOW_OTHER_PROXY", "CLAUDE_GUARD_EXPECTED_COUNTRY", "CLAUDE_GUARD_ENABLE_PEER_CLI"):
                env.pop(k, None)

            r_ver = subprocess.run([sys.executable, cli, "version"], capture_output=True, text=True, env=env)
            self.assertEqual(r_ver.returncode, 0)
            self.assertIn("claude-guard", r_ver.stdout)

            r_set = subprocess.run([sys.executable, cli, "config", "set", "proxy.strict_v2rayn", "false"], capture_output=True, text=True, env=env)
            self.assertEqual(r_set.returncode, 0, msg=r_set.stderr)

            r_get = subprocess.run([sys.executable, cli, "config", "get", "proxy.strict_v2rayn"], capture_output=True, text=True, env=env)
            self.assertEqual(r_get.returncode, 0)
            self.assertEqual(r_get.stdout.strip(), "false")

            r_deny = subprocess.run([sys.executable, cli, "config", "set", "security.block_bare_flag", "false"], capture_output=True, text=True, env=env)
            self.assertNotEqual(r_deny.returncode, 0)

            r_show = subprocess.run([sys.executable, cli, "config", "show", "--json"], capture_output=True, text=True, env=env)
            self.assertEqual(r_show.returncode, 0)
            parsed = json.loads(r_show.stdout)
            self.assertIs(parsed["proxy"]["strict_v2rayn"], False)
            self.assertIs(parsed["security"]["block_bare_flag"], True)


class TestLinuxRoutingV2rayN(unittest.TestCase):
    def _make_v2rayn_fixture(self, tmp: Path, routing_index_id: str, rows: list[tuple], include_is_active: bool) -> Path:
        gc = tmp / "guiConfigs"
        gc.mkdir(parents=True, exist_ok=True)
        cfg = {
            "Inbound": [{"LocalPort": 10808}],
            "TunModeItem": {"EnableTun": True},
            "RoutingBasicItem": {"RoutingIndexId": routing_index_id},
        }
        (gc / "guiNConfig.json").write_text(json.dumps(cfg), encoding="utf-8")
        db = gc / "guiNDB.db"
        con = sqlite3.connect(str(db))
        try:
            if include_is_active:
                con.execute("CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT, IsActive INTEGER)")
                con.executemany("INSERT INTO RoutingItem VALUES (?, ?, ?)", rows)
            else:
                con.execute("CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT)")
                con.executemany("INSERT INTO RoutingItem VALUES (?, ?)", rows)
            con.commit()
        finally:
            con.close()
        return tmp

    def test_parse_local_proxy(self):
        self.assertEqual(linux_routing._parse_local_proxy("127.0.0.1:10808"), ("127.0.0.1", 10808))
        self.assertEqual(linux_routing._parse_local_proxy("http=127.0.0.1:7890;https=127.0.0.1:7890"), ("127.0.0.1", 7890))
        self.assertIsNone(linux_routing._parse_local_proxy("http://192.168.1.2:10808"))

    def test_v2rayn_legacy_routing_index_id(self):
        with tempfile.TemporaryDirectory() as td:
            vdir = self._make_v2rayn_fixture(
                Path(td),
                routing_index_id="r-global",
                rows=[("r-white", "V3-绕过大陆(Whitelist)"), ("r-global", "V3-全局(Global)")],
                include_is_active=False,
            )
            linux_routing.invalidate_proxy()
            with mock.patch.object(linux_routing, "_find_v2rayn_dir", return_value=vdir), \
                 mock.patch.object(linux_routing, "_tcp_open", return_value=True), \
                 mock.patch.object(linux_routing, "_windows_tun_up", return_value=(True, "singbox_tun")):
                st = linux_routing.v2rayn_state(refresh=True)
            self.assertTrue(st["ok"])
            self.assertTrue(st["is_global"])
            self.assertEqual(st["routing"], "V3-全局(Global)")

    def test_v2rayn_725_is_active_global_and_whitelist_reject(self):
        with tempfile.TemporaryDirectory() as td:
            vdir = self._make_v2rayn_fixture(
                Path(td),
                routing_index_id="",
                rows=[("r-white", "V3-绕过大陆(Whitelist)", 0), ("r-global", "V3-全局(Global)", 1)],
                include_is_active=True,
            )
            linux_routing.invalidate_proxy()
            with mock.patch.object(linux_routing, "_find_v2rayn_dir", return_value=vdir), \
                 mock.patch.object(linux_routing, "_tcp_open", return_value=True), \
                 mock.patch.object(linux_routing, "_windows_tun_up", return_value=(True, "singbox_tun")):
                st = linux_routing.v2rayn_state(refresh=True)
            self.assertTrue(st["ok"])
            self.assertEqual(st["routing"], "V3-全局(Global)")

        with tempfile.TemporaryDirectory() as td:
            vdir = self._make_v2rayn_fixture(
                Path(td),
                routing_index_id="",
                rows=[("r-white", "V3-绕过大陆(Whitelist)", 1), ("r-global", "V3-全局(Global)", 0)],
                include_is_active=True,
            )
            linux_routing.invalidate_proxy()
            with mock.patch.object(linux_routing, "_find_v2rayn_dir", return_value=vdir), \
                 mock.patch.object(linux_routing, "_tcp_open", return_value=True), \
                 mock.patch.object(linux_routing, "_windows_tun_up", return_value=(True, "singbox_tun")):
                st = linux_routing.v2rayn_state(refresh=True)
            self.assertFalse(st["ok"])
            self.assertFalse(st["is_global"])
            self.assertIn("Whitelist", st["reason"])

    def test_non_strict_multi_proxy_discovers_clash_port(self):
        linux_routing.invalidate_proxy()
        custom_cfg = {
            "proxy": {
                "strict_v2rayn": False,
                "v2rayn_port": 10808,
                "v2rayn_dir": "",
                "fallback_ports": [7897, 7890, 10808, 6960],
            },
            "region": {"expected_country": "US", "auto_sync_region": True, "max_clock_skew_sec": 60},
            "sandbox": {"peer_cli": False, "shared_home": True, "font_isolation": True},
            "security": {"require_official_api": True, "block_bare_flag": True},
        }
        with mock.patch.object(linux_routing, "_load_cfg", return_value=custom_cfg), \
             mock.patch.object(linux_routing, "_win_sys_proxy", return_value=None), \
             mock.patch.object(linux_routing, "discover_client_proxies", return_value=[]), \
             mock.patch.object(linux_routing, "_tcp_open", side_effect=lambda h, p, timeout=0.35: p == 7897):
            proxy = linux_routing.active_proxy(refresh=True)
            label = linux_routing.proxy_label(proxy)
        self.assertEqual(proxy, ("127.0.0.1", 7897))
        self.assertIn("Clash Verge", label)

    def test_auto_mode_discovers_clash_verge_when_v2rayn_absent(self):
        with tempfile.TemporaryDirectory() as td:
            verge_yaml = Path(td) / "verge.yaml"
            verge_yaml.write_text("verge_mixed_port: 17897\n", encoding="utf-8")
            self.assertEqual(linux_routing._extract_yaml_port(verge_yaml), 17897)

            hiddify_json = Path(td) / "current-config.json"
            hiddify_json.write_text(json.dumps({"inbounds": [{"type": "mixed", "listen_port": 12334}]}), encoding="utf-8")
            self.assertEqual(linux_routing._extract_hiddify_port(hiddify_json), 12334)

        linux_routing.invalidate_proxy()
        auto_cfg = {
            "proxy": {
                "mode": "auto",
                "strict_v2rayn": True,
                "v2rayn_port": 10808,
                "v2rayn_dir": "",
                "fallback_ports": [10808, 7897, 7890],
            },
            "region": {"expected_country": "US", "auto_sync_region": True, "confirm_before_sync": True, "max_clock_skew_sec": 60},
            "sandbox": {"peer_cli": False, "shared_home": True, "font_isolation": True},
            "security": {"require_official_api": True, "block_bare_flag": True},
        }
        with mock.patch.object(linux_routing, "_load_cfg", return_value=auto_cfg), \
             mock.patch.object(linux_routing, "_find_v2rayn_dir", return_value=None), \
             mock.patch.object(linux_routing, "_win_sys_proxy", return_value=None), \
             mock.patch.object(linux_routing, "discover_client_proxies", return_value=[(17897, "Clash Verge")]), \
             mock.patch.object(linux_routing, "_tcp_open", side_effect=lambda h, p, timeout=0.35: p == 17897):
            st = linux_routing.v2rayn_state(refresh=True)
            proxy = linux_routing.active_proxy(refresh=True)
        self.assertTrue(st["ok"])
        self.assertFalse(st["strict"])
        self.assertEqual(st["port"], 17897)
        self.assertIn("Clash Verge", st["client"])
        self.assertEqual(proxy, ("127.0.0.1", 17897))

        # Status line shows auto-discovered proxy client cleanly
        line = linux_gate.format_status_line([""] * 13, {"v2rayn": st, "exit_geo": {"cc": "US", "ip": "198.51.100.1"}})
        self.assertIn("Clash Verge (17897)", line)

    def test_resolver_reads_configured_fallback_ports(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_file = Path(td) / "config.toml"
            cfg_file.write_text('[proxy]\nmode = "auto"\nv2rayn_port = 10808\nfallback_ports = [7897, 7890]\n', encoding="utf-8")
            with mock.patch.object(linux_resolver, "_SYS_CFG", cfg_file), \
                 mock.patch.object(linux_resolver, "_CFG_CACHE", (0.0, ())):
                ports = linux_resolver._configured_ports()
            self.assertEqual(ports[0], 10808)
            self.assertIn(7897, ports)
            self.assertIn(7890, ports)


class TestLinuxBridgeAndPeer(unittest.TestCase):
    def test_bridge_token_auth_rejects_bad_and_accepts_good(self):
        class _Sink:
            def __init__(self):
                self.received = b""
            def write(self, data: bytes):
                self.received += data
            async def drain(self):
                pass
            def close(self):
                pass

        async def run():
            # Bad token must be rejected with 403
            src_bad = asyncio.StreamReader()
            src_bad.feed_data(b"GUARD AUTH wrong-token\r\nGUARD SNAPSHOT\r\n\r\n")
            src_bad.feed_eof()
            sink_bad = _Sink()
            await linux_bridge.bridge(src_bad, sink_bad, host_side=True, snapshot=lambda: {"ok": True}, bridge_token="secret123")

            # Valid token reaches snapshot handler
            src_ok = asyncio.StreamReader()
            src_ok.feed_data(b"GUARD AUTH secret123\r\nGUARD SNAPSHOT\r\n\r\n")
            src_ok.feed_eof()
            sink_ok = _Sink()
            with mock.patch.object(linux_bridge, "outage_check", new=mock.AsyncMock(return_value=True)):
                await linux_bridge.bridge(src_ok, sink_ok, host_side=True, snapshot=lambda: {"marker": "ok"}, bridge_token="secret123")
            return sink_bad.received, sink_ok.received

        bad_out, ok_out = asyncio.run(run())
        self.assertIn(b"403 Forbidden", bad_out)
        parsed = json.loads(ok_out.decode("utf-8").strip())
        self.assertEqual(parsed["marker"], "ok")
        self.assertTrue(parsed["offline"])

    def test_bridge_rejects_non_443_connect(self):
        class _Sink:
            def __init__(self):
                self.received = b""
            def write(self, data: bytes):
                self.received += data
            async def drain(self):
                pass
            def close(self):
                pass

        async def run():
            src = asyncio.StreamReader()
            src.feed_data(b"CONNECT api.anthropic.com:80 HTTP/1.1\r\n\r\n")
            src.feed_eof()
            sink = _Sink()
            await linux_bridge.bridge(src, sink, host_side=True)
            return sink.received

        self.assertIn(b"403 Forbidden", asyncio.run(run()))

    def test_peer_resolve_cwd_and_env_precedence(self):
        with tempfile.TemporaryDirectory() as td:
            sub = Path(td) / "sub"
            sub.mkdir()
            self.assertEqual(linux_peer.resolve_cwd("/workspace", td), str(Path(td).resolve()))
            self.assertEqual(linux_peer.resolve_cwd("/workspace/sub", td), str(sub.resolve()))
            self.assertEqual(linux_peer.resolve_cwd("/nonexistent/path", td), str(Path(td).resolve()))
            with mock.patch.dict(os.environ, {"CLAUDE_GUARD_ENABLE_PEER_CLI": "1"}):
                self.assertTrue(linux_peer.enabled(td))
            with mock.patch.dict(os.environ, {"CLAUDE_GUARD_ENABLE_PEER_CLI": "0"}):
                self.assertFalse(linux_peer.enabled(td))

    def test_peer_cli_tools_root_only_and_validation(self):
        with tempfile.TemporaryDirectory() as td:
            sys_cfg = Path(td) / "system.toml"
            usr_cfg = Path(td) / "user.toml"
            usr_cfg.write_text('[sandbox]\npeer_cli = true\npeer_cli_tools = ["codex", "bash"]\n', encoding="utf-8")

            # User config cannot alter peer_cli_tools
            cfg = linux_config.load_config(system_path=sys_cfg, user_path=usr_cfg)
            self.assertEqual(cfg["sandbox"]["peer_cli_tools"], ["codex", "agy"])
            with self.assertRaises(PermissionError):
                linux_config.set_config_value("sandbox", "peer_cli_tools", "codex,codex2,agy", system=False, target_path=usr_cfg)

            # Invalid and reserved tool names are rejected
            for bad in ("../evil", "claude", "claude-browser", "bad name"):
                with self.assertRaises(ValueError):
                    linux_config.set_config_value("sandbox", "peer_cli_tools", bad, system=True, target_path=sys_cfg)

            # Root (--system) config can extend the allowlist cleanly
            _, tools = linux_config.set_config_value("sandbox", "peer_cli_tools", "codex,codex2,agy", system=True, target_path=sys_cfg)
            self.assertEqual(tools, ["codex", "codex2", "agy"])
            cfg2 = linux_config.load_config(system_path=sys_cfg, user_path=usr_cfg)
            self.assertEqual(cfg2["sandbox"]["peer_cli_tools"], ["codex", "codex2", "agy"])

            # peer.resolve_tool resolves custom allowlisted executable from ~/.local/bin
            fake_home = Path(td) / "home"
            bin_dir = fake_home / ".local/bin"
            bin_dir.mkdir(parents=True)
            codex2_bin = bin_dir / "codex2"
            codex2_bin.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            codex2_bin.chmod(0o755)
            with mock.patch.object(linux_peer, "allowed_tools", return_value=("codex", "codex2", "agy")), \
                 mock.patch.object(Path, "home", return_value=fake_home):
                self.assertEqual(linux_peer.resolve_tool("codex2"), str(codex2_bin))
                self.assertIsNone(linux_peer.resolve_tool("bash"))


class TestDeadlockHardeningAndBackoff(unittest.TestCase):
    def test_gate_exponential_backoff_and_recovery_reset(self):
        mon = linux_gate.Monitor(restrict=None)
        expected_intervals = [15, 15, 30, 60, 120, 240, 300, 300]
        for streak, exp in enumerate(expected_intervals):
            mon.fail_streak = streak
            self.assertEqual(mon.fail_retry_interval(), exp)

        async def run():
            fail_items = linux_gate.empty("boom")
            ok_items = [""] * len(linux_gate.NAMES)
            mon2 = linux_gate.Monitor(restrict=None)
            calls = []

            async def fake_measure(fast):
                calls.append(fast)
                return (fail_items, {}) if len(calls) <= 2 else (ok_items, {"trace": ["1.2.3.4", "US"]})

            with mock.patch.object(mon2, "_run_measure", side_effect=fake_measure):
                await mon2.check(fast=False)
                self.assertEqual(mon2.fail_streak, 1)
                self.assertEqual(mon2.fail_retry_interval(), 15)
                await mon2.check(fast=True)
                self.assertEqual(mon2.fail_streak, 2)
                self.assertEqual(mon2.fail_retry_interval(), 30)

                # At age=20s (< 30s backoff), status must NOT spawn a background refresh
                class _Sink:
                    def __init__(self):
                        self.data = b""
                    def write(self, b):
                        self.data += b
                    async def drain(self):
                        pass
                    def close(self):
                        pass

                mon2.checked -= 20.0
                r_status = asyncio.StreamReader()
                r_status.feed_data(b"status\n")
                r_status.feed_eof()
                await mon2.handle(r_status, _Sink())
                self.assertIsNone(mon2.refresh)
                self.assertEqual(len(calls), 2)

                # Explicit submit still runs immediately and resets fail_streak on recovery
                r_submit = asyncio.StreamReader()
                r_submit.feed_data(b"submit\n")
                r_submit.feed_eof()
                await mon2.handle(r_submit, _Sink())
                self.assertEqual(len(calls), 3)
                self.assertEqual(mon2.fail_streak, 0)
                self.assertEqual(mon2.fail_retry_interval(), 15)

        asyncio.run(run())

    def test_browser_d_state_chrome_count_and_circuit_breaker(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            samples = {
                "101": "101 (chrome) D 1 1 1 0 -1 0\n",
                "102": "102 (chrome) D 1 1 1 0 -1 0\n",
                "103": "103 (chrome) D 1 1 1 0 -1 0\n",
                "104": "104 (chrome) S 1 1 1 0 -1 0\n",
                "105": "105 (python3) D 1 1 1 0 -1 0\n",
                "106": "106 (chrome (gpu)) D 1 1 1 0 -1 0\n",
            }
            for pid, content in samples.items():
                d = root / pid
                d.mkdir()
                (d / "stat").write_text(content, encoding="utf-8")
            self.assertEqual(linux_browser._d_state_chrome_count(str(root)), 3)

        async def run():
            class _Sink:
                def __init__(self):
                    self.data = b""
                def write(self, b):
                    self.data += b
                async def drain(self):
                    pass
                def close(self):
                    pass

            reader = asyncio.StreamReader()
            reader.feed_data(b"--probe\n")
            reader.feed_eof()
            sink = _Sink()
            with mock.patch.object(linux_browser, "_d_state_chrome_count", return_value=3), \
                 mock.patch.object(asyncio, "create_subprocess_exec") as m_exec:
                await linux_browser.serve(reader, sink, asyncio.Semaphore(2))
            m_exec.assert_not_called()
            self.assertTrue(sink.data.startswith(b"ERROR:"))

        asyncio.run(run())

    def test_local_networks_timeout_fails_closed_without_hanging(self):
        fake_proc = mock.MagicMock()
        fake_proc.communicate.side_effect = subprocess.TimeoutExpired(cmd="ip", timeout=2)
        fake_proc.wait.side_effect = subprocess.TimeoutExpired(cmd="ip", timeout=1)
        with mock.patch.object(linux_routing, "_NETS_CACHE", (0.0, None)), \
             mock.patch.object(subprocess, "Popen", return_value=fake_proc):
            with self.assertRaises(TimeoutError):
                linux_routing.local_networks()
        fake_proc.kill.assert_called_once()

    def test_panel_ip_geo_multi_provider_fallback_and_stale_reuse(self):
        import time as _time

        ip = "8.8.8.8"
        ipinfo_reply = json.dumps({
            "ip": ip, "city": "New York", "region": "New York", "country": "US",
            "org": "AS701 Verizon", "timezone": "America/New_York",
        }).encode("utf-8")
        ipwho_reply = json.dumps({
            "ip": ip, "success": True, "country": "United States", "country_code": "US",
            "region": "Virginia", "city": "Ashburn", "timezone": {"id": "America/New_York"},
            "connection": {"isp": "Verizon"},
        }).encode("utf-8")

        # 1) ipinfo.io fails -> automatically falls back to ipwho.is
        linux_panel._ip_geo_cache.clear()
        calls = []

        def fake_tunnel(_dst, host, _path, timeout=8):
            calls.append(host)
            if host == "ipinfo.io":
                raise TimeoutError("ipinfo timeout")
            return ipwho_reply

        with mock.patch.object(linux_panel, "destination", return_value="1.2.3.4"), \
             mock.patch.object(linux_panel, "tunnel", side_effect=fake_tunnel):
            info = linux_panel.ip_geo(ip)
        self.assertEqual(calls, ["ipinfo.io", "ipwho.is"])
        self.assertEqual(info["cc"], "US")
        self.assertEqual(info["tz"], "America/New_York")

        # 2) Stale cache (>6h, <24h) is reused for the EXACT same IP when all providers time out
        linux_panel._ip_geo_cache[ip] = (_time.monotonic() - 25000.0, info)
        with mock.patch.object(linux_panel, "destination", return_value="1.2.3.4"), \
             mock.patch.object(linux_panel, "tunnel", side_effect=TimeoutError("all down")):
            reused = linux_panel.ip_geo(ip)
            self.assertEqual(reused, info)
            # Unseen IP still strictly fails closed!
            with self.assertRaises(TimeoutError):
                linux_panel.ip_geo("9.9.9.9")

        # 3) ipinfo.io primary path parses cleanly
        linux_panel._ip_geo_cache.clear()
        with mock.patch.object(linux_panel, "destination", return_value="1.2.3.4"), \
             mock.patch.object(linux_panel, "tunnel", return_value=ipinfo_reply):
            info2 = linux_panel.ip_geo(ip)
        self.assertEqual(info2["cc"], "US")
        self.assertEqual(info2["isp"], "AS701 Verizon")

    def test_routing_tunnel_only_invalidates_proxy_on_local_connect_failure(self):
        # Upstream TLS timeout after proxy connect succeeded must NOT invalidate local proxy cache
        fake_conn = mock.MagicMock()
        with mock.patch.object(linux_routing, "active_proxy", return_value=("127.0.0.1", 10808)), \
             mock.patch.object(linux_routing.http.client, "HTTPConnection", return_value=fake_conn), \
             mock.patch.object(linux_routing._SSL_CTX, "wrap_socket", side_effect=TimeoutError("upstream tls slow")), \
             mock.patch.object(linux_routing, "invalidate_proxy") as m_inv:
            with self.assertRaises(TimeoutError):
                linux_routing.tunnel("1.2.3.4", "ipwho.is", "/1.2.3.4")
        m_inv.assert_not_called()

        # Local proxy connection refused MUST invalidate proxy cache
        fake_conn2 = mock.MagicMock()
        fake_conn2.connect.side_effect = ConnectionRefusedError("proxy down")
        with mock.patch.object(linux_routing, "active_proxy", return_value=("127.0.0.1", 10808)), \
             mock.patch.object(linux_routing.http.client, "HTTPConnection", return_value=fake_conn2), \
             mock.patch.object(linux_routing, "invalidate_proxy") as m_inv2:
            with self.assertRaises(ConnectionRefusedError):
                linux_routing.tunnel("1.2.3.4", "ipwho.is", "/1.2.3.4")
        m_inv2.assert_called_once()

    def test_gate_transient_self_heal_and_immediate_block_on_hard_violation(self):
        async def run():
            ok_items = [""] * len(linux_gate.NAMES)
            ok_meta = {"trace": ["198.51.100.1", "US"], "expected_country": "US"}
            transient_fail = list(ok_items)
            transient_fail[11] = "DNS 递归出口或代理出口归属地未证实为 US"  # #12 missing dns_geo
            hard_fail_v2 = list(ok_items)
            hard_fail_v2[12] = "v2rayN 路由非全局"  # #13 hard isolation violation
            wrong_country_fail = list(ok_items)
            wrong_country_fail[9] = "出口国家不符"

            # 1) Previously healthy session self-heals a single transient #12 probe miss
            mon = linux_gate.Monitor(restrict=None)
            calls = []

            async def seq1(fast):
                calls.append(fast)
                if len(calls) == 1:
                    return ok_items, ok_meta
                if len(calls) == 2:
                    return transient_fail, {"trace": ["198.51.100.1", "US"], "expected_country": "US", "dns_geo": {}}
                return ok_items, ok_meta

            with mock.patch.object(mon, "_run_measure", side_effect=seq1), \
                 mock.patch.object(linux_gate, "TRANSIENT_RETRY_DELAY_SEC", 0.0):
                await mon.check(fast=False)
                res = await mon.check(fast=True)
            self.assertEqual(res, ok_items)
            self.assertEqual(len(calls), 3)
            self.assertEqual(mon.fail_streak, 0)

            # 2) Hard violation (#13 v2rayN) blocks IMMEDIATELY with zero retry
            mon2 = linux_gate.Monitor(restrict=None)
            calls2 = []

            async def seq2(fast):
                calls2.append(fast)
                return (ok_items, ok_meta) if len(calls2) == 1 else (hard_fail_v2, ok_meta)

            with mock.patch.object(mon2, "_run_measure", side_effect=seq2), \
                 mock.patch.object(linux_gate, "TRANSIENT_RETRY_DELAY_SEC", 0.0):
                await mon2.check(fast=False)
                res2 = await mon2.check(fast=True)
            self.assertTrue(any(res2))
            self.assertEqual(len(calls2), 2)  # No retry!

            # 3) Confirmed non-US exit country blocks IMMEDIATELY with zero retry
            self.assertFalse(
                linux_gate.is_transient_probe_failure(
                    wrong_country_fail,
                    {"trace": ["1.2.3.4", "CN"], "expected_country": "US"},
                )
            )
            # 4) Confirmed WebRTC leak blocks IMMEDIATELY with zero retry
            webrtc_fail = list(ok_items)
            webrtc_fail[10] = "WebRTC 泄露"
            self.assertFalse(
                linux_gate.is_transient_probe_failure(
                    webrtc_fail,
                    {"expected_country": "US", "webrtc_srflx": 1},
                )
            )

        asyncio.run(run())




class TestGuiBrowser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gui = _load_module("linux_gui_browser", REPO_ROOT / "guard/project/gui_browser.py")

    def test_normalize_url_allows_https_and_oauth_callback_only(self):
        self.assertEqual(self.gui.normalize_url(""), "https://claude.ai")
        self.assertEqual(self.gui.normalize_url("about:blank"), "about:blank")
        self.assertEqual(self.gui.normalize_url("chrome://newtab"), "chrome://newtab")
        self.assertEqual(self.gui.normalize_url("claude.ai/login"), "https://claude.ai/login")
        self.assertEqual(
            self.gui.normalize_url("http://localhost:54321/callback?code=abc"),
            "http://localhost:54321/callback?code=abc",
        )
        for bad in (
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://example.com/",
            "http://localhost:10808/callback?x=1",
            "http://localhost:54321/admin",
            "https://claude.ai/foo\r\nInjected: 1",
        ):
            with self.assertRaises(ValueError):
                self.gui.normalize_url(bad)

    def test_oauth_callback_request_line_filter(self):
        ok = self.gui.is_allowed_oauth_callback(b"GET http://localhost:41234/callback?code=xyz HTTP/1.1")
        self.assertEqual(ok, (b"GET", 41234, b"/callback?code=xyz", b"HTTP/1.1"))
        ok2 = self.gui.is_allowed_oauth_callback(b"GET http://127.0.0.1:41234/oauth/done HTTP/1.1")
        self.assertEqual(ok2, (b"GET", 41234, b"/oauth/done", b"HTTP/1.1"))
        # Blocked proxy/guard ports and non-callback paths
        self.assertIsNone(self.gui.is_allowed_oauth_callback(b"GET http://127.0.0.1:10808/callback HTTP/1.1"))
        self.assertIsNone(self.gui.is_allowed_oauth_callback(b"GET http://127.0.0.1:18960/callback HTTP/1.1"))
        self.assertIsNone(self.gui.is_allowed_oauth_callback(b"GET http://localhost:80/callback HTTP/1.1"))
        self.assertIsNone(self.gui.is_allowed_oauth_callback(b"GET http://localhost:41234/secret HTTP/1.1"))
        self.assertIsNone(self.gui.is_allowed_oauth_callback(b"GET http://169.254.169.254:80/latest/meta-data/ HTTP/1.1"))

    def test_ensure_clean_preferences_preserves_existing_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            prof = Path(tmp) / "profile"
            (prof / "Default").mkdir(parents=True)
            (prof / "Default" / "Preferences").write_text(
                json.dumps({"bookmark_bar": {"show": True}, "intl": {"accept_languages": "zh-CN,en-US"}}),
                encoding="utf-8",
            )
            p = self.gui.ensure_clean_preferences(prof, "en-US")
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(data["bookmark_bar"], {"show": True})
            self.assertEqual(data["intl"]["accept_languages"], "en-US,en")
            self.assertEqual(data["profile"]["default_content_setting_values"]["geolocation"], 2)
            self.assertFalse(data["translate"]["enabled"])

    def test_build_fonts_conf_strict_vs_cjk(self):
        with tempfile.TemporaryDirectory() as tmp:
            strict_p = self.gui.build_fonts_conf(Path(tmp) / "strict.conf", "/opt/guard/fontcache", allow_cjk=False)
            strict_xml = strict_p.read_text(encoding="utf-8")
            self.assertIn("/usr/share/fonts/truetype/liberation", strict_xml)
            self.assertIn("/usr/share/fonts/truetype/dejavu", strict_xml)
            self.assertNotIn("noto", strict_xml.lower())

            cjk_p = self.gui.build_fonts_conf(Path(tmp) / "cjk.conf", "/opt/guard/fontcache", allow_cjk=True)
            cjk_xml = cjk_p.read_text(encoding="utf-8")
            self.assertIn("/usr/share/fonts/opentype/noto", cjk_xml)
            self.assertNotIn("msyh", cjk_xml.lower())

    def test_host_bridge_allows_local_oauth_callback_and_blocks_ssrf(self):
        async def run():
            # Start ephemeral mock OAuth callback listener on host 127.0.0.1
            async def oauth_cb(r, w):
                req = await r.readuntil(b"\r\n\r\n")
                first = req.split(b"\r\n")[0]
                body = b"OAUTH_OK:" + first
                w.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
                await w.drain()
                w.close()

            cb_srv = await asyncio.start_server(oauth_cb, "127.0.0.1", 0)
            cb_port = cb_srv.sockets[0].getsockname()[1]
            token = "test-secret-token"
            hb = self.gui.HostBridge(token)

            with tempfile.TemporaryDirectory() as tmp:
                sock_path = os.path.join(tmp, "bridge.sock")
                b_srv = await asyncio.start_unix_server(hb.handle_client, sock_path)
                try:
                    # 1. Valid OAuth callback passes through
                    r, w = await asyncio.open_unix_connection(sock_path)
                    w.write(
                        f"GUARD AUTH {token}\r\n"
                        f"GET http://localhost:{cb_port}/callback?code=abc HTTP/1.1\r\n"
                        f"Host: localhost:{cb_port}\r\n\r\n".encode()
                    )
                    await w.drain()
                    resp = await asyncio.wait_for(r.read(4096), 3)
                    w.close()
                    self.assertIn(b"200 OK", resp)
                    self.assertIn(b"OAUTH_OK:GET /callback?code=abc HTTP/1.1", resp)

                    # 2. Non-callback localhost path is 403 blocked
                    r2, w2 = await asyncio.open_unix_connection(sock_path)
                    w2.write(
                        f"GUARD AUTH {token}\r\n"
                        f"GET http://localhost:{cb_port}/admin HTTP/1.1\r\n"
                        f"Host: localhost:{cb_port}\r\n\r\n".encode()
                    )
                    await w2.drain()
                    resp2 = await asyncio.wait_for(r2.read(4096), 3)
                    w2.close()
                    self.assertIn(b"403 Forbidden", resp2)

                    # 3. Wrong auth token is 403 blocked
                    r3, w3 = await asyncio.open_unix_connection(sock_path)
                    w3.write(
                        f"GUARD AUTH wrong\r\n"
                        f"GET http://localhost:{cb_port}/callback?code=abc HTTP/1.1\r\n\r\n".encode()
                    )
                    await w3.drain()
                    resp3 = await asyncio.wait_for(r3.read(4096), 3)
                    w3.close()
                    self.assertIn(b"403 Forbidden", resp3)

                    # 4. Metadata SSRF is 403 blocked
                    r4, w4 = await asyncio.open_unix_connection(sock_path)
                    w4.write(
                        f"GUARD AUTH {token}\r\n"
                        f"CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n".encode()
                    )
                    await w4.drain()
                    resp4 = await asyncio.wait_for(r4.read(4096), 3)
                    w4.close()
                    self.assertIn(b"403 Forbidden", resp4)
                finally:
                    b_srv.close()
                    cb_srv.close()
                    await asyncio.gather(b_srv.wait_closed(), cb_srv.wait_closed())

        asyncio.run(run())


class TestNestedBwrapDeletedMountHardening(unittest.TestCase):
    def test_outer_snapshots_volatile_ro_files_into_session_temp(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            snap_dir = root / "snap"
            fake_base = root / "base"
            (fake_base / "project").mkdir(parents=True)
            for rel in (
                "resolv.conf",
                "nsswitch.conf",
                "resolver.py",
                "project/hosts",
                "project/passwd",
                "project/group",
                "project/bridge.py",
                "project/inner.py",
                "project/browser.py",
                "project/gate.py",
                "project/gate-client",
                "project/measure.py",
                "project/fonts.conf",
                "project/chrome-policy.json",
                "project/managed.json",
                "project/network",
            ):
                (fake_base / rel).write_text("stub\n", encoding="utf-8")
            (fake_base / "project/fontcache").mkdir()
            fake_cli = root / "claude.exe"
            fake_cli.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_home = root / "home"
            fake_home.mkdir()
            fake_sock = str(root / "bridge")

            with mock.patch.object(linux_outer, "BASE", fake_base), \
                 mock.patch.object(linux_outer, "info", True):
                _env, argv = linux_outer.args(
                    fake_sock,
                    fake_home,
                    ["/opt/claude/claude", "--version"],
                    region=None,
                    snap_dir=snap_dir,
                    cli_path=fake_cli,
                )

            ro_binds = {}
            i = 0
            while i < len(argv):
                if argv[i] == "--ro-bind" and i + 2 < len(argv):
                    ro_binds[argv[i + 2]] = argv[i + 1]
                    i += 3
                else:
                    i += 1

            for target in (
                "/etc/hosts",
                "/etc/passwd",
                "/etc/group",
                "/etc/resolv.conf",
                "/etc/nsswitch.conf",
                "/opt/guard/fonts.conf",
                "/opt/guard/chrome-policy.json",
            ):
                self.assertIn(target, ro_binds)
                self.assertTrue(
                    Path(ro_binds[target]).is_relative_to(snap_dir),
                    msg=f"{target} should bind from session snap_dir, got {ro_binds[target]}",
                )
            if Path("/etc/ld.so.cache").is_file():
                self.assertTrue(Path(ro_binds["/etc/ld.so.cache"]).is_relative_to(snap_dir))
                self.assertEqual(
                    Path(ro_binds["/etc/ld.so.cache"]).read_bytes(),
                    Path("/etc/ld.so.cache").read_bytes(),
                )

    def test_deleted_mount_targets_parses_mountinfo_and_unescapes(self):
        sample = (
            "1106 1078 8:48 /usr/share/zoneinfo/America/New_York /etc/localtime ro,nosuid - ext4 /dev/sdd rw\n"
            "1108 1078 8:48 /etc/ld.so.cache//deleted /etc/ld.so.cache ro,nosuid - ext4 /dev/sdd rw\n"
            "1109 1078 8:48 /tmp/my\\040file//deleted /etc/my\\040file ro,nosuid - ext4 /dev/sdd rw\n"
        )
        with tempfile.TemporaryDirectory() as td:
            mi = Path(td) / "mountinfo"
            mi.write_text(sample, encoding="utf-8")
            deleted = linux_browser._deleted_mount_targets(str(mi))
        self.assertEqual(deleted, {"/etc/ld.so.cache", "/etc/my file"})

    def test_browser_cmd_stages_only_deleted_bind_sources(self):
        with tempfile.TemporaryDirectory() as td:
            stage_dir = Path(td) / "stage"
            if not Path("/etc/ld.so.cache").is_file():
                self.skipTest("/etc/ld.so.cache not present")
            def find_ro_src(argv, dest):
                for i in range(len(argv) - 2):
                    if argv[i] == "--ro-bind" and argv[i + 2] == dest:
                        return argv[i + 1]
                return None

            argv_clean = linux_browser.cmd(
                "America/New_York", "en-US", "https://example.com",
                stage_dir=stage_dir, deleted_mounts=set(),
            )
            self.assertEqual(find_ro_src(argv_clean, "/etc/ld.so.cache"), os.path.realpath("/etc/ld.so.cache"))

            argv_staged = linux_browser.cmd(
                "America/New_York", "en-US", "https://example.com",
                stage_dir=stage_dir, deleted_mounts={"/etc/ld.so.cache"},
            )
            bound_src = find_ro_src(argv_staged, "/etc/ld.so.cache")
            self.assertIsNotNone(bound_src)
            self.assertTrue(Path(bound_src).is_relative_to(stage_dir))
            self.assertEqual(Path(bound_src).read_bytes(), Path("/etc/ld.so.cache").read_bytes())

    def test_nested_bwrap_survives_host_atomic_replace_of_ld_so_cache(self):
        """Real kernel test: verify both Layer 1 (snapshot) and Layer 2 (stage on //deleted)."""
        if not Path("/usr/bin/bwrap").is_file() or not Path("/usr/bin/python3").is_file():
            self.skipTest("bwrap or /usr/bin/python3 not installed")
        probe = subprocess.run(
            ["/usr/bin/bwrap", "--unshare-user", "--ro-bind", "/", "/", "--", "/bin/true"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if probe.returncode != 0:
            self.skipTest("unprivileged user namespaces unavailable in this test runner")

        with tempfile.TemporaryDirectory(prefix="bwrap-del-test-") as td:
            d = Path(td)
            src = d / "ld.so.cache.fake"
            src.write_bytes(b"cache-v1")
            ready = d / "ready"
            go = d / "go"

            inner_code = f"""
import os, sys, tempfile, subprocess, time
from pathlib import Path
sys.path.insert(0, {str(REPO_ROOT / 'guard/project')!r})
import browser
Path({str(ready)!r}).write_text("1")
while not Path({str(go)!r}).exists():
    time.sleep(0.02)
deleted = browser._deleted_mount_targets()
assert "/etc/ld.so.cache" in deleted, f"expected //deleted mount, got {{deleted}}"
with tempfile.TemporaryDirectory(prefix="stage-") as st:
    bind_args = browser._bind_ro_file("/etc/ld.so.cache", "/etc/ld.so.cache", deleted, st)
    assert len(bind_args) == 3 and bind_args[0] == "--ro-bind" and bind_args[2] == "/etc/ld.so.cache"
    assert Path(bind_args[1]).read_bytes() == b"cache-v1"
    probe_nested = subprocess.run([
        "/usr/bin/bwrap", "--unshare-all", "--share-net", "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
        "--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc", "--dir", "/etc",
        "--", "/bin/true",
    ], capture_output=True)
    if probe_nested.returncode != 0:
        # Ubuntu 24.04 AppArmor runners allow outer bwrap but block nested userns.
        print("STAGED_OUTER_OK")
    else:
        r = subprocess.run([
            "/usr/bin/bwrap", "--unshare-all", "--share-net", "--new-session",
            "--ro-bind", "/usr", "/usr",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
            "--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc", "--dir", "/etc",
            *bind_args,
            "--", "/bin/cat", "/etc/ld.so.cache",
        ], capture_output=True)
        assert r.returncode == 0, f"nested bwrap failed: {{r.stderr!r}}"
        assert r.stdout == b"cache-v1", f"unexpected content: {{r.stdout!r}}"
        print("STAGED_NESTED_OK")
"""
            p = subprocess.Popen(
                [
                    "/usr/bin/bwrap",
                    "--unshare-user", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup",
                    "--uid", str(os.getuid()), "--gid", str(os.getgid()), "--cap-drop", "ALL",
                    "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/etc",
                    "--ro-bind", "/usr", "/usr",
                    "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
                    "--ro-bind", str(REPO_ROOT / "guard/project"), str(REPO_ROOT / "guard/project"),
                    "--bind", str(d), str(d),
                    "--ro-bind", str(src), "/etc/ld.so.cache",
                    "--", "/usr/bin/python3", "-I", "-c", inner_code,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(100):
                if ready.exists():
                    break
                time.sleep(0.05)
            # Atomically replace the host file (simulating ldconfig / unattended-upgrade)
            new_src = d / "ld.so.cache.fake~"
            new_src.write_bytes(b"cache-v2")
            os.replace(new_src, src)
            go.write_text("1")
            out, err = p.communicate(timeout=15)
            self.assertEqual(p.returncode, 0, msg=f"stdout={out!r} stderr={err!r}")
            self.assertTrue("STAGED_NESTED_OK" in out or "STAGED_OUTER_OK" in out, msg=f"stdout={out!r}")


if __name__ == "__main__":
    unittest.main()
