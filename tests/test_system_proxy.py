"""Tests for master switch ownership, routing invariants and persistence."""
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "Resources/backend/server.py"


class SystemProxyTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.umask, os.umask(0o077))
        spec = importlib.util.spec_from_file_location("split_backend", SCRIPT)
        self.api = a = importlib.util.module_from_spec(spec)
        with mock.patch.dict(os.environ, {"SPLITPROXY_DATA_DIR": tmp.name}):
            spec.loader.exec_module(a)
        a.ensure_dirs()
        a.app_search_dirs = lambda: [a.DATA_DIR]
        a.mihomo_req = mock.Mock(return_value=(204, b"{}"))
        a.notify_router_reload = mock.Mock()
        a.detect_active_network_service = lambda: "Wi-Fi"
        a.list_physical_network_services = lambda: [("Wi-Fi", "en0"), ("Ethernet", "en1")]
        self.proxies = {}
        self.changes = []
        a._query_proxy_dict = lambda flag, svc: self.proxies.get((svc, flag[4:]), {})
        a._networksetup = self.networksetup
        patcher = mock.patch.object(a.subprocess, "run", return_value=mock.Mock(returncode=0))
        patcher.start()
        self.addCleanup(patcher.stop)
        a.rebuild_runtime_yaml(hot_reload=False)

    def networksetup(self, flag, service, *values):
        self.changes.append((flag, service, *values))
        if flag == "-setproxybypassdomains":
            return
        if flag.endswith("state"):
            self.proxies[(service, flag[4:-5])]["Enabled"] = "No"
        else:
            self.proxies[(service, flag[4:])] = {"Server": values[0], "Port": values[1], "Enabled": "Yes"}

    def runtime(self):
        return json.loads(self.api.RUNTIME_CFG.read_text())

    def test_off_keeps_no_node_path_or_automatic_probes(self):
        a = self.api
        for mode in sorted(a.VALID_MODES):
            a.apply_settings({"routingMode": mode, "systemProxyEnabled": True, "allowLan": True})
            cfg = self.runtime()
            self.assertEqual(cfg["rules"], ["MATCH,DIRECT"])
            self.assertEqual([l["name"] for l in cfg["listeners"]], ["wl-default"])
            self.assertTrue(all(g["type"] == "select" for g in cfg["proxy-groups"]))
            self.assertIn("enabled=0\n", a.ROUTER_CFG.read_text())
        self.assertFalse(self.changes)

    def test_switch_is_persistent_and_closes_connections(self):
        a = self.api
        self.assertTrue(a.set_sysproxy(True)["enabled"])
        self.assertTrue(a.load_settings()["systemProxyEnabled"])
        self.assertIn("enabled=1\n", a.ROUTER_CFG.read_text())
        self.assertFalse(a.set_sysproxy(False)["enabled"])
        self.assertFalse(a.load_settings()["systemProxyEnabled"])
        a.mihomo_req.assert_any_call("DELETE", "/connections", timeout=3)
        self.assertEqual(self.runtime()["rules"], ["MATCH,DIRECT"])
        self.assertTrue(all(v["Enabled"] == "No" for v in self.proxies.values()))

    def test_custom_proxy_rules_cannot_opt_in_an_unlisted_app(self):
        a = self.api
        a.save_custom_rules([{"type": "DOMAIN", "value": "example.test", "target": "PROXY"}])
        a.set_sysproxy(True)
        cfg = self.runtime()
        self.assertNotIn(7898, [l["port"] for l in cfg["listeners"]])
        self.assertNotIn(7897, [l["port"] for l in cfg["listeners"]])
        self.assertTrue(next(l for l in cfg["listeners"] if l["name"] == "wl-proxy")["users"])
        rules = cfg["rules"]
        self.assertLess(rules.index("IN-PORT,17898,DIRECT"), rules.index("DOMAIN,example.test,代理出口"))
        self.assertIn("IN-PORT,17897,代理出口", rules)
        self.assertNotIn("IN-PORT,7898,代理出口", rules)
        self.assertEqual(rules[-1], "MATCH,DIRECT")

    def test_whitelist_save_and_failed_reload(self):
        a = self.api
        path = a.DATA_DIR / "Example.app"
        path.mkdir()
        self.assertEqual(a.apply_whitelist([str(path)] * 2), [str(path)])
        original = a.ROUTER_CFG.read_bytes()
        a.notify_router_reload.side_effect = [OSError("busy"), None]
        with self.assertRaises(OSError):
            a.apply_whitelist([])
        self.assertEqual(a.load_whitelist(), [str(path)])
        self.assertEqual(a.ROUTER_CFG.read_bytes(), original)
        self.assertFalse(self.changes)

    def test_disable_only_owns_individual_fields(self):
        a = self.api
        a.set_sysproxy(True)
        other = {"Server": "other.example", "Port": "8080", "Enabled": "Yes"}
        self.proxies[("Wi-Fi", "securewebproxy")] = other.copy()
        self.proxies[("Ethernet", "webproxy")] = other.copy()
        a.reconcile_sysproxy()
        self.assertFalse(a.MASTER_ENABLED)
        self.assertFalse(a.load_settings()["systemProxyEnabled"])
        self.assertEqual(self.proxies[("Wi-Fi", "securewebproxy")], other)
        self.assertEqual(self.proxies[("Ethernet", "webproxy")], other)
        self.assertEqual(self.proxies[("Wi-Fi", "webproxy")]["Enabled"], "No")

    def test_saving_ports_never_re_enables_disabled_system_proxy(self):
        a = self.api
        a.set_sysproxy(True)
        a.set_sysproxy(False)
        self.changes.clear()
        a.apply_settings({"mixedPort": 17897, "cliPort": 17898, "bypassDomains": ["example.test"]})
        self.assertFalse(self.changes)
        self.assertEqual(self.runtime()["listeners"][0]["port"], 17900)
        self.assertIn("cli_port=17898\n", a.ROUTER_CFG.read_text())
        self.assertFalse(a.load_settings()["systemProxyEnabled"])

    def test_failed_enable_does_not_leave_an_open_proxy(self):
        a = self.api
        a.notify_router_reload.side_effect = [OSError("busy"), None, None, None]
        with self.assertRaises(OSError):
            a.set_sysproxy(True)
        self.assertFalse(a.MASTER_ENABLED)
        self.assertEqual(self.runtime()["rules"], ["MATCH,DIRECT"])
        self.assertIn("enabled=0\n", a.ROUTER_CFG.read_text())
        self.assertTrue(all(v["Enabled"] == "No" for v in self.proxies.values()))

    def test_incomplete_os_switch_is_rejected(self):
        a = self.api
        a._networksetup = lambda flag, *args: (None if flag == "-setsocksfirewallproxy"
                                              else self.networksetup(flag, *args))
        with self.assertRaises(RuntimeError):
            a.set_sysproxy(True)
        self.assertFalse(a.MASTER_ENABLED)
        self.assertTrue(all(v["Enabled"] == "No" for v in self.proxies.values()))

    def test_core_cannot_start_with_a_partial_or_rejected_config(self):
        a = self.api
        before = a.RUNTIME_CFG.read_bytes()
        def check(command, **kwargs):
            candidate = Path(command[-1])
            self.assertNotEqual(candidate, a.RUNTIME_CFG)
            self.assertEqual(a.RUNTIME_CFG.read_bytes(), before)
            self.assertNotEqual(candidate.read_bytes(), before)
            return mock.Mock(returncode=1)
        with mock.patch.object(a.subprocess, "run", side_effect=check):
            with self.assertRaises(RuntimeError):
                a.rebuild_runtime_yaml(hot_reload=False, enabled=True)
        self.assertEqual(a.RUNTIME_CFG.read_bytes(), before)
        self.assertFalse(a.RUNTIME_CFG.with_suffix(".pending.yaml").exists())

    def test_backend_recovery_does_not_reclaim_or_enable_network(self):
        a = self.api
        a.set_sysproxy(True)
        a.MASTER_ENABLED = False  # fresh panel process
        self.changes.clear()
        a.resume_backend()
        self.assertTrue(a.MASTER_ENABLED)
        self.assertTrue(a.load_settings()["systemProxyEnabled"])
        self.assertIn("enabled=1\n", a.ROUTER_CFG.read_text())
        self.assertFalse(self.changes)
        other = {"Enabled": "Yes", "Server": "127.0.0.1", "Port": "9988"}
        self.proxies[("Wi-Fi", "webproxy")] = other.copy()
        a.MASTER_ENABLED = False
        a.resume_backend()
        self.assertFalse(a.MASTER_ENABLED)
        self.assertFalse(a.load_settings()["systemProxyEnabled"])
        self.assertEqual(self.proxies[("Wi-Fi", "webproxy")], other)
        self.assertEqual(self.runtime()["rules"], ["MATCH,DIRECT"])
        self.assertTrue(all(row[0].endswith("state") and row[-1] == "off" for row in self.changes))

    def test_recovery_respects_saved_off_when_network_is_stale(self):
        a = self.api
        a._set_network_proxy(True, a.load_settings())
        self.changes.clear()
        a.resume_backend()
        self.assertFalse(a.MASTER_ENABLED)
        self.assertFalse(a._network_proxy_status()["enabled"])
        self.assertIn("enabled=0\n", a.ROUTER_CFG.read_text())
        self.assertTrue(all(row[-1] == "off" for row in self.changes))

    def test_logs_join_across_rotation_and_clear_only_core_history(self):
        a = self.api
        prior = a.DATA_DIR / "mihomo.log.1"
        untouched = a.DATA_DIR / "router.log"
        untouched.write_text("keep")
        body = ('time="2026-12-25T01:23:45" level=info msg="first"\n'
                'time="2026-12-25T01:23:46" level=warning msg="分流测试"\n').encode()
        prior.write_bytes(body[:-4])
        a.MIHOMO_LOG_PATH.write_bytes(body[-4:])
        logs = a.read_mihomo_logs()
        self.assertEqual(logs["fileSize"], len(body))
        self.assertEqual([item["msg"] for item in logs["entries"]], ["first", "分流测试"])
        self.assertEqual(a.read_mihomo_logs(level="warning", search="分流")["totalLines"], 1)
        a.clear_mihomo_logs()
        self.assertFalse(prior.exists())
        self.assertEqual(a.read_mihomo_logs()["fileSize"], 0)
        self.assertEqual(untouched.read_text(), "keep")

    def test_log_tail_is_bounded_across_segments(self):
        a = self.api
        prior = a.DATA_DIR / "mihomo.log.1"
        prior.write_bytes(b"omit\n" + b"x" * (512 * 1024) + b"\nprevious\n")
        a.MIHOMO_LOG_PATH.write_bytes(b"latest\n")
        result = a.read_mihomo_logs()
        self.assertEqual([line["msg"] for line in result["entries"]], ["previous", "latest"])
        self.assertEqual(a.read_mihomo_logs(limit=1)["entries"][0]["msg"], "latest")

    def test_obsolete_probes_are_rejected_before_and_after_io(self):
        a = self.api
        request = a.Handler.__new__(a.Handler)
        request.path = "/api/mihomo/proxies/example/delay?timeout=3000"
        request.headers = {"X-SplitProxy-Revision": "stale"}
        request.send_json = mock.Mock()
        request.wfile = io.BytesIO()
        with mock.patch.object(a.OPENER, "open") as send:
            request.proxy_mihomo("GET")
            send.assert_not_called()
            self.assertEqual(request.send_json.call_args.args[0], 409)
            request.headers["X-SplitProxy-Revision"] = a.selection_status()["revision"]
            def delayed():
                a.refresh_selection(("different-profile",))
                return b'{"delay":42}'
            send.return_value.__enter__.return_value.read.side_effect = delayed
            request.proxy_mihomo("GET")
            self.assertEqual(request.send_json.call_count, 2)
            self.assertEqual(request.send_json.call_args.args[0], 409)
        self.assertFalse(a.selection_status()["samples"])

    def test_unavailable_controller_is_not_a_failed_node(self):
        a = self.api
        request = a.Handler.__new__(a.Handler)
        request.path = "/api/mihomo/proxies/example/delay?timeout=3000"
        request.headers = {"X-SplitProxy-Revision": a.selection_status()["revision"]}
        request.send_json = mock.Mock()
        with mock.patch.object(a.OPENER, "open", side_effect=ConnectionRefusedError()):
            request.proxy_mihomo("GET")
        self.assertEqual(request.send_json.call_args.args[0], 502)
        self.assertFalse(a.RANKING.samples("example"))
        a.mihomo_req.side_effect = ConnectionRefusedError()
        with self.assertRaises(ConnectionRefusedError):
            a.probe_delay("example", a.load_settings())
        a.mihomo_req.side_effect = a.urllib.error.HTTPError("local", 504, "timeout", {}, None)
        self.assertEqual(a.probe_delay("example", a.load_settings()), 0)

    def test_cancelled_client_does_not_double_count_a_result(self):
        a = self.api
        request = a.Handler.__new__(a.Handler)
        request.path = "/api/mihomo/proxies/example/delay?timeout=3000"
        request.headers = {"X-SplitProxy-Revision": a.selection_status()["revision"]}
        request.send_response = mock.Mock(side_effect=BrokenPipeError)
        with mock.patch.object(a.OPENER, "open") as send:
            send.return_value.__enter__.return_value.read.return_value = b'{"delay":42}'
            request.proxy_mihomo("GET")
        self.assertEqual(a.RANKING.stats("example")["samples"], 1)
        self.assertEqual(a.RANKING.stats("example")["latest"], 42)

    def test_port_migration_while_enabled(self):
        a = self.api
        a.set_sysproxy(True)
        a.apply_settings({"mixedPort": 8801, "cliPort": 8802})
        self.assertTrue(a.get_sysproxy_status()["enabled"])
        self.assertTrue(all(v["Port"] == "8801" for v in self.proxies.values()))
        self.assertIn("listen_port=8801\n", a.ROUTER_CFG.read_text())
        self.assertIn("cli_port=8802\n", a.ROUTER_CFG.read_text())


if __name__ == "__main__":
    unittest.main()
