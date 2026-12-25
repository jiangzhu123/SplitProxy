"""Offline tests for the SplitProxy subscription -> runtime boundary."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "Resources" / "backend" / "server.py"
RAW = {"name": "demo", "type": "ss", "server": "edge.example.com", "port": 1234,
       "plugin": "obfs", "plugin-opts": {"mode": "http", "host": "header.example.org"},
       "cipher": "aes-128-gcm", "password": "fixture"}
ALIAS = "edge.example.com = pool.example.net"
PAIR = {"edge.example.com": "pool.example.net"}


class NodeHostsTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.umask, os.umask(0o077))
        spec = importlib.util.spec_from_file_location("backend", SCRIPT)
        self.api = importlib.util.module_from_spec(spec)
        with mock.patch.dict(os.environ, {"SPLITPROXY_DATA_DIR": folder.name}):
            spec.loader.exec_module(self.api)
        self.api.ensure_dirs()
        self.api.save_settings({"dnsServers": ["system"]})
        self.api.save_profile_index({"activeProfileId": "a", "profiles": [
            {"id": k, "sourceType": "url", "name": k, "url": "https://example.net/sub"} for k in "ab"]})
        for k in "ab":
            (self.api.PROFILES_DIR / f"{k}.nodes.json").write_text(json.dumps([RAW]))
        # Test backend startup, reload and update without a running app or network.
        for attr, value in [("mihomo_req", (204, b"{}")), ("notify_router_reload", None)]:
            patch = mock.patch.object(self.api, attr, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)
        runner = mock.patch.object(self.api.subprocess, "run", return_value=mock.Mock(returncode=0))
        runner.start()
        self.addCleanup(runner.stop)

    def runtime(self):
        return json.loads(self.api.RUNTIME_CFG.read_text())

    def test_host_section_only(self):
        text = ("\ufeff#!url=https://example.org/a\n[General]\nedge.example.com = bad.example.org\n"
                "[HOST]\nunknown.example.org = other.example.org\nEDGE.EXAMPLE.COM. = Pool.Example.net. # comment\n"
                "[Rule]\nedge.example.com = ignored.example.org")
        self.assertEqual(self.api.parse_node_hosts(text, [RAW]), PAIR)

    def test_reject_conflict_and_invalid(self):
        for value in ["127.0.0.1", "localhost", "foo.local", "example.com:8888",
                      "edge.example.com", "https://example.org", "a..example.org", "*.example.org"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.api.parse_node_hosts("edge.example.com = " + value, [RAW])
        with self.assertRaises(ValueError):
            self.api.parse_node_hosts(ALIAS + "\nedge.example.com = other.example.net", [RAW])
        with self.assertRaises(ValueError):
            self.api.parse_node_hosts("x" * 1048577, [RAW])

    def test_non_matching_module_does_not_erase_previous(self):
        self.api.profile_hosts("a", ALIAS)
        with self.assertRaises(ValueError):
            self.api.profile_hosts("a", "[Host]\nfoo.example.com = new.example.net")
        self.assertEqual(self.api.profile_hosts("a")["hosts"], PAIR)

    def test_raw_nodes_and_other_protocols_unchanged(self):
        other = [dict(RAW, type="trojan"), dict(RAW, plugin="v2ray-plugin"),
                 dict(RAW, server="sub.edge.example.com")]
        nodes, count = self.api.apply_node_hosts([RAW] + other, {"nodeHosts": PAIR})
        self.assertEqual(count, 1)
        self.assertEqual(nodes, [dict(RAW, server="pool.example.net")] + other)
        self.assertEqual(RAW["server"], "edge.example.com")

    def test_profile_isolation_and_restore(self):
        self.api.rebuild_runtime_yaml(hot_reload=False)
        original = self.runtime()
        self.api.profile_hosts("b", ALIAS)
        self.assertEqual(self.runtime(), original)
        self.api.mihomo_req.assert_not_called()
        self.assertEqual(self.api.profile_hosts("a", ALIAS)["matched"], 1)
        current = self.runtime()
        self.assertEqual(current["proxies"], [dict(RAW, server="pool.example.net")])
        self.assertEqual(current["dns"]["proxy-server-nameserver"], self.api.DEFAULT_SETTINGS["dnsServers"])
        self.assertEqual(current["dns"]["direct-nameserver"], ["system"])
        self.assertEqual(original["rules"], current["rules"])
        self.assertEqual(json.loads((self.api.PROFILES_DIR / "a.nodes.json").read_text()), [RAW])
        self.api.profile_hosts("a", "")
        self.assertEqual(self.runtime(), original)
        self.assertEqual(self.api.profile_hosts("b")["hosts"], PAIR)

    def test_subscription_refresh_and_restart(self):
        self.api.profile_hosts("a", ALIAS)
        self.api.upsert_profile("a", "url", [dict(RAW, port=9999)], profile_id="a", hot_reload=False)
        self.api.rebuild_runtime_yaml(hot_reload=False)
        self.assertEqual(self.runtime()["proxies"][0], dict(RAW, server="pool.example.net", port=9999))
        self.api.upsert_profile("a", "url", [dict(RAW, server="changed.example.com")], profile_id="a", hot_reload=False)
        self.assertEqual(self.api.profile_hosts("a")["matched"], 0)
        self.assertEqual(self.runtime()["proxies"][0]["server"], "changed.example.com")
        self.assertEqual(self.runtime()["dns"]["proxy-server-nameserver"], ["system"])

    def test_custom_dns_preserved_and_backup_redacted(self):
        self.api.save_settings({"dnsServers": ["system", "1.1.1.1"]})
        self.api.profile_hosts("a", ALIAS)
        self.assertEqual(self.runtime()["dns"]["proxy-server-nameserver"], ["1.1.1.1"])
        self.assertEqual(self.runtime()["dns"]["nameserver"], ["system", "1.1.1.1"])
        safe = self.api.safe_profile_list(self.api.load_profile_index())
        self.assertEqual(safe["profiles"][0]["hostCount"], 1)
        self.assertNotIn("example.", json.dumps(safe))

    def test_rejected_reload_restores_files(self):
        self.api.rebuild_runtime_yaml(hot_reload=False)
        original = self.runtime()
        self.api.mihomo_req.side_effect = OSError("no core")
        with self.assertRaises(RuntimeError):
            self.api.profile_hosts("a", ALIAS)
        self.assertEqual(self.api.profile_hosts("a")["hosts"], {})
        self.assertEqual(self.runtime(), original)


if __name__ == "__main__":
    unittest.main()
