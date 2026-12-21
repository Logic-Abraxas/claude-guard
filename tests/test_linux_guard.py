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
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "windows"))

from guard import gate as win_gate


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


linux_config = _load_module("linux_config", REPO_ROOT / "guard/project/config.py")
linux_gate = _load_module("linux_gate", REPO_ROOT / "guard/project/gate.py")
linux_routing = _load_module("linux_routing", REPO_ROOT / "guard/project/routing.py")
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


if __name__ == "__main__":
    unittest.main()
