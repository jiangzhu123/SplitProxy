"""Offline selection, ownership and per-profile routing regressions."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

BACKEND = Path(__file__).resolve().parents[1] / "Resources/backend/server.py"


class RoutingTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.umask, os.umask(0o077))
        spec = importlib.util.spec_from_file_location("test_backend", BACKEND)
        self.a = a = importlib.util.module_from_spec(spec)
        with mock.patch.dict(os.environ, {"SPLITPROXY_DATA_DIR": tmp.name}):
            spec.loader.exec_module(a)
        a.ensure_dirs()
        a.app_search_dirs = lambda: [a.DATA_DIR]
        self.app = str(a.DATA_DIR / "Test.app")
        Path(self.app).mkdir()
        a.notify_router_reload = mock.Mock()
        self.t = 0
        self.r = a.Ranking(lambda: self.t)
        runner = mock.patch.object(a.subprocess, "run", return_value=mock.Mock(returncode=0))
        runner.start()
        self.addCleanup(runner.stop)
        self.profile("profile1")

    def profile(self, key, names=("日本 01", "香港,02")):
        a = self.a
        a.save_profile_index({"activeProfileId": key, "profiles": [{"id": key}]})
        (a.PROFILES_DIR / (key + ".nodes.json")).write_text(json.dumps(
            [{"name": n, "type": "http", "server": "127.0.0.1", "port": i + 1000}
             for i, n in enumerate(names)]))
        a.rebuild_runtime_yaml(hot_reload=False, enabled=True)

    def test_groups_include_every_location_and_favorites(self):
        names = [f"美国 {i}" for i in range(100)] + ["香港 01", "HK02", "Japan 02", "USSR", "法国 01"]
        groups = self.a.build_proxy_groups([{"name": n} for n in names], {"favorites": ["法国 01"]})
        by_name = {g["name"]: g["proxies"] for g in groups}
        for name in (self.a.AUTO_GROUP, self.a.FAILOVER_GROUP):
            self.assertCountEqual(names, by_name[name])
            self.assertEqual("法国 01", by_name[name][0])
            self.assertIn("香港 01", by_name[name][:7])
        self.assertEqual(by_name["🇭🇰 香港 · 自动"], ["香港 01", "HK02"])
        self.assertNotIn("USSR", by_name["🇺🇸 美国 · 自动"])

    def test_rotation_makes_progress(self):
        names = [str(i) for i in range(230)]
        seen = set()
        for _ in range(24):
            batch = self.r.plan({"auto": names}, {"auto": names[2]}, names[-5:])
            self.assertLessEqual(len(batch), 18)
            self.assertIn(names[2], batch)
            for n in batch:
                self.r.record(n, 140)
            seen.update(batch)
            self.t += 45
        self.assertEqual(seen, set(names))

    def test_hysteresis_and_stability(self):
        r = self.r
        for n, samples in {"slow": [160, 180, 170], "fast": [84, 90, 89],
                           "unstable": [50, 60, 0, 30], "similar": [145, 150],
                           "outlier": [95, 89, 1800]}.items():
            for v in samples:
                r.record(n, v)
        self.assertEqual(r.stats("outlier")["median"], 95)
        self.assertEqual(r.best(["unstable", "fast"]), "fast")
        self.assertEqual(r.choose(["slow", "similar"], "slow"), "slow")
        self.assertEqual(r.choose(["slow", "fast"], "slow"), "fast")
        self.assertEqual(r.choose(["slow", "fast"], "slow", fallback=True), "slow")
        r.record("slow", 0)
        self.assertEqual(r.choose(["slow", "fast"], "slow"), "slow")
        r.record("slow", 0)
        self.assertEqual(r.choose(["slow", "fast"], "slow", fallback=True), "fast")
        r.record("fast", 0)
        self.assertEqual(r.choose(["slow", "fast"], "slow"), "slow")
        self.t += 1801
        self.assertIsNone(r.best(["slow", "fast"]))
        self.assertEqual(r.stats("slow"), {})

    def test_saved_targets_isolated_and_missing_target_stops_proxy(self):
        a = self.a
        a.apply_whitelist([self.app], {self.app: "香港,02"}, "profile1")
        self.assertIn("user=" + a.route_user("香港,02"), a.ROUTER_CFG.read_text())
        self.profile("profile2")
        self.assertEqual(a.current_routes(), {})
        self.assertIn("user=router", a.ROUTER_CFG.read_text())
        with self.assertRaises(ValueError):
            a.apply_whitelist([self.app], {}, "profile1")
        self.profile("profile1", ["日本 01"])
        self.assertIn("user=missing", a.ROUTER_CFG.read_text())
        self.assertIn("IN-USER,missing,REJECT", json.loads(a.RUNTIME_CFG.read_text())["rules"])
        self.profile("profile1")
        self.assertEqual(a.current_routes()[self.app], "香港,02")
        self.assertIn("user=" + a.route_user("香港,02"), a.ROUTER_CFG.read_text())
        a.apply_whitelist([self.app], {})
        self.assertFalse(a.current_routes())

    def test_rejected_change_keeps_original_policy(self):
        a = self.a
        a.apply_whitelist([self.app], {self.app: "日本 01"})
        before = (a.WL_PATH.read_bytes(), a.ROUTER_CFG.read_bytes())
        with self.assertRaises(ValueError):
            a.apply_whitelist([self.app], {self.app: "invalid\npath_prefix=/tmp"})
        a.notify_router_reload.side_effect = [OSError("unavailable"), None]
        with self.assertRaises(OSError):
            a.apply_whitelist([self.app], {self.app: "香港,02"})
        self.assertEqual((a.WL_PATH.read_bytes(), a.ROUTER_CFG.read_bytes()), before)

    def test_manual_power_and_generation_guards(self):
        a = self.a
        a.apply_whitelist([self.app], {self.app: "日本 01"})
        a.mihomo_req = mock.Mock(return_value=(200, json.dumps({"proxies": {
            a.MAIN_GROUP: {"now": "日本 01"}, a.AUTO_GROUP: {"now": "日本 01"}}}).encode()))
        a.probe_delay = mock.Mock(return_value=99)
        a.selection_round()
        a.mihomo_req.assert_not_called()
        a.MASTER_ENABLED = True
        a.selection_round()
        a.probe_delay.assert_not_called()
        a.apply_whitelist([self.app], {self.app: a.AUTO_GROUP})
        def invalidate(*args):
            with a.CONFIG_LOCK:
                a.refresh_selection()
            return 100
        a.probe_delay.side_effect = invalidate
        a.selection_round()
        self.assertEqual(a.selection_status()["samples"], {})
        self.assertFalse(any(call.args[0] == "PUT" for call in a.mihomo_req.call_args_list))

    def test_switch_default_leaves_fixed_connections_alone(self):
        a = self.a
        entries = [{"id": "default", "chains": ["jp", a.MAIN_GROUP]},
                   {"id": "fixed", "chains": ["hk"]}, {"id": "bypass", "chains": ["DIRECT"]}]
        a.mihomo_req = mock.Mock(return_value=(200, json.dumps({"connections": entries}).encode()))
        a.disconnect_default()
        self.assertEqual(a.mihomo_req.call_args_list, [
            mock.call("GET", "/connections", timeout=3),
            mock.call("DELETE", "/connections/default", timeout=2)])


if __name__ == "__main__":
    unittest.main()
