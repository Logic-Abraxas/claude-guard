"""Unit tests for Linux/WSL2 Guard core logic and cross-platform 13-point parity."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sqlite3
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


linux_gate = _load_module("linux_gate", REPO_ROOT / "guard/project/gate.py")
linux_routing = _load_module("linux_routing", REPO_ROOT / "guard/project/routing.py")


class TestCrossPlatformParity(unittest.TestCase):
    def test_13_point_names_identical_between_linux_and_windows(self):
        self.assertEqual(len(linux_gate.NAMES), 13)
        self.assertEqual(linux_gate.NAMES, win_gate.NAMES)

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


if __name__ == "__main__":
    unittest.main()
