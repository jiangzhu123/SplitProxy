"""macOS integration test. All listeners and destinations use local, temporary ports."""
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from unittest import mock

PROJECT = Path(__file__).resolve().parents[1]
BIN = PROJECT / "build/SplitProxy.app/Contents/Resources/bin"
HOST = "127.0.0.1"
hold = threading.Event()
release = threading.Event()
node_used = threading.Event()
auth_leak = threading.Event()


class Reply(socketserver.StreamRequestHandler):
    def handle(self):
        first = self.rfile.readline()
        if not first:
            return
        if self.server.label == b"PROXY":
            node_used.set()
        for line in self.rfile:
            if line.lower().startswith(b"proxy-authorization:"):
                auth_leak.set()
            if line == b"\r\n":
                break
        if first.startswith(b"CONNECT "):
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            first = self.rfile.readline()
            for line in self.rfile:
                if line.lower().startswith(b"proxy-authorization:"):
                    auth_leak.set()
                if line == b"\r\n":
                    break
        if b"/test" in first:
            time.sleep(0.135 if self.server.label == b"PROXY" else 0.008)
            self.wfile.write(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        if b"/hold" in first:
            hold.set()
            release.wait(20)
            return
        tag = self.server.label
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" %
                         (len(tag), tag))


def start_server(stack, label):
    srv = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Reply))
    srv.daemon_threads = True
    srv.label = label
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    stack.callback(srv.shutdown)
    return srv.server_address[1]


def until(check):
    for _ in range(120):
        try:
            if check():
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError("local service did not become ready")


def run(folder, stack):
    origin = start_server(stack, b"DIRECT")
    exit_port = start_server(stack, b"PROXY")
    second = start_server(stack, b"SECOND")
    with contextlib.ExitStack() as ports:
        reserved = [ports.enter_context(socket.socket()) for _ in range(5)]
        for s in reserved:
            s.bind((HOST, 0))
        mixed, cli, controller, private, plain = [s.getsockname()[1] for s in reserved]
    spec = importlib.util.spec_from_file_location("sp_test", PROJECT / "Resources/backend/server.py")
    api = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, {"SPLITPROXY_DATA_DIR": str(folder)}):
        spec.loader.exec_module(api)
    api.MIHOMO_BIN = os.getenv("TEST_MIHOMO", str(BIN / "mihomo"))
    api.MIHOMO_API = f"http://{HOST}:{controller}"
    api.compute_internal_ports = lambda *_: (private, plain)
    api.app_search_dirs = lambda: [folder]
    # No writes to macOS system settings. Keep the real controller and C router.
    state = {"enabled": False}
    api._network_proxy_status = lambda: dict(state)
    api._set_network_proxy = lambda value, st: state.update(enabled=value)
    real_rules = api.build_rules
    # Only this test's loopback origin may be routed to the loopback test node.
    def test_rules(*args, **kwargs):
        return [r for r in real_rules(*args, **kwargs) if not r.startswith("IP-CIDR,127.")]
    api.build_rules = test_rules
    api.ensure_dirs()
    api.save_settings({"mixedPort": mixed, "cliPort": cli, "dnsServers": ["system"],
                       "testUrl": f"http://{HOST}:{origin}/test"})
    api.save_custom_rules([{"type": "IP-CIDR", "value": "127.0.0.1/32", "target": "PROXY"}])
    api.upsert_profile("test", "file", [{"name": "local", "type": "http", "server": HOST,
                                         "port": exit_port},
                                        {"name": "香港,02", "type": "http", "server": HOST,
                                         "port": second}], hot_reload=False)
    allowed = folder / "Selected.app"
    tool = allowed / "Contents/MacOS/curl"
    tool.parent.mkdir(parents=True)
    # Build an ordinary executable inside each bundle, so libproc can identify
    # the actual client path without mocking the app detection code.
    src = folder / "client.c"
    src.write_text("""
#include <curl/curl.h>
int main(int argc, char **argv) {
    if (argc < 3) return 1;
    CURL *curl = curl_easy_init();
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 8L);
    curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
    curl_easy_setopt(curl, CURLOPT_NOPROXY, "");
    if (argc > 3) curl_easy_setopt(curl, CURLOPT_HTTPPROXYTUNNEL, 1L);
    curl_easy_setopt(curl, CURLOPT_PROXY, argv[1]);
    curl_easy_setopt(curl, CURLOPT_URL, argv[2]);
    CURLcode status = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    return (int)status;
}
""")
    subprocess.run(["/usr/bin/clang", str(src), "-lcurl", "-o", str(tool)], check=True)
    unlisted = folder / "Other.app/Contents/MacOS/codex"
    unlisted.parent.mkdir(parents=True)
    shutil.copy(tool, unlisted)
    child = folder / "plain-client"
    helper = folder / "known-helper"
    shutil.copy(tool, child)
    shutil.copy(tool, helper)
    api.standalone_helpers = lambda app: [str(helper)] if app == str(allowed) else []
    launcher = tool.parent / "Launcher"
    src.write_text("""
#include <unistd.h>
#include <sys/wait.h>
int main(int argc, char **argv) {
    if (argc < 3) return 1;
    pid_t pid = fork();
    if (!pid) { execv(argv[1], argv + 1); _exit(2); }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status)) return 3;
    return WEXITSTATUS(status);
}
""")
    subprocess.run(["/usr/bin/clang", str(src), "-o", str(launcher)], check=True)
    log = stack.enter_context((folder / "test.log").open("wb"))
    def start(*cmd):
        proc = stack.enter_context(subprocess.Popen(cmd, stdout=log, stderr=log))
        stack.callback(proc.terminate)
    start(api.MIHOMO_BIN, "-d", folder, "-f", api.RUNTIME_CFG)
    until(lambda: api.mihomo_req("GET", "/version", timeout=1)[0] == 200)
    start(os.getenv("TEST_ROUTER", str(BIN / "splitproxy-router")),
          "--config", api.ROUTER_CFG, "--sock", api.ROUTER_SOCK)
    until(api.ROUTER_SOCK.exists)
    api.notify_router_reload()
    def command(client, port, protocol, path="/"):
        scheme = "http" if protocol == "connect" else protocol
        args = [str(client), f"{scheme}://{HOST}:{port}", f"http://{HOST}:{origin}{path}"]
        return args + (["tunnel"] if protocol == "connect" else [])
    def verify(client, port, protocol, target):
        result = subprocess.run(command(client, port, protocol), capture_output=True, timeout=10)
        assert result.stdout == target, (str(client), port, protocol, target, result.returncode, result.stdout, result.stderr)
        if not target:
            assert result.returncode != 0
    def check_matrix(on):
        for port in (mixed, cli):
            for proto in ("http", "connect", "socks5h"):
                verify(tool, port, proto, b"PROXY" if on else b"DIRECT")
                verify(unlisted, port, proto, b"DIRECT")
                verify(tool, private, proto, b"")
        assert not auth_leak.is_set(), "internal authentication header reached the origin"
        if not on:
            assert not node_used.is_set(), "node connections detected with switch off"
        print("PASS both ports + HTTP/CONNECT/SOCKS + unlisted + private port, selected route",
              "PROXY" if on else "DIRECT", flush=True)
    def revoke(action, check_unaffected=False, check_pinned=False):
        hold.clear()
        release.clear()
        with subprocess.Popen(command(tool, cli, "http", "/hold"), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as client:
            try:
                assert hold.wait(5), "long connection not established"
                if check_pinned:
                    api.disconnect_default()
                    time.sleep(0.12)
                    assert client.poll() is None, "fixed session was disconnected with the default"
                if check_unaffected:
                    api.apply_whitelist([str(allowed), str(unlisted.parents[2])],
                                        {str(unlisted.parents[2]): "香港,02"})
                    verify(unlisted, cli, "http", b"SECOND")
                    api.apply_whitelist([str(allowed), str(unlisted.parents[2])], {})
                    time.sleep(0.25)
                    assert client.poll() is None, "unrelated app interrupted"
                    verify(unlisted, cli, "connect", b"PROXY")
                action()
                assert client.wait(timeout=3) != 0, "old connection remained active"
            finally:
                release.set()
                if client.poll() is None:
                    client.terminate()
        print("PASS revoked active connection", flush=True)
    api.apply_whitelist([str(allowed)])
    check_matrix(False)
    api.set_sysproxy(True)
    assert api.load_settings()["systemProxyEnabled"] is True
    check_matrix(True)
    a, b = str(allowed), str(unlisted.parents[2])
    # A fresh panel reconnects to the existing router/core without claiming
    # any system settings. All network switches are mocked in this test.
    api.MASTER_ENABLED = False
    api.resume_backend()
    assert api.MASTER_ENABLED and state["enabled"]
    verify(tool, mixed, "connect", b"PROXY")
    verify(unlisted, cli, "socks5h", b"DIRECT")
    print("PASS panel recovery with active whitelist")
    # Snapshot connections from the same process across a change to another app.
    api.apply_whitelist([a, b], {a: "local", b: "香港,02"})
    for port in (mixed, cli):
        for proto in ("http", "connect", "socks5h"):
            verify(tool, port, proto, b"PROXY")
            verify(unlisted, port, proto, b"SECOND")
    assert api.recent_routes()[0]["target"] == "香港,02"
    assert not auth_leak.is_set()
    verify(helper, mixed, "connect", b"PROXY")
    assert api.recent_routes()[0]["reason"] == "helper"
    assert subprocess.check_output([launcher, *command(child, cli, "socks5h")]) == b"PROXY"
    assert api.recent_routes()[0]["reason"] == "parent"
    print("PASS exact helper executable and unbundled child with app parent")
    revoke(lambda: api.apply_whitelist([a, b], {a: "香港,02", b: "local"}), check_pinned=True)
    verify(tool, cli, "connect", b"SECOND")
    verify(unlisted, mixed, "http", b"PROXY")
    api.apply_whitelist([a, b], {a: api.AUTO_GROUP, b: "local"})
    api.selection_round()
    result = api.selection_status()["active"][api.AUTO_GROUP]
    assert result["current"] == "香港,02" and result["tested"] == 2, (result, api.selection_status())
    assert api.RANKING.stats("香港,02")["latest"] > 0
    assert api.RANKING.stats("local")["median"] > api.RANKING.stats("香港,02")["median"]
    print("PASS actual local probes", api.selection_status()["samples"])
    panel = stack.enter_context(api.Server((HOST, 0), api.Handler))
    threading.Thread(target=panel.serve_forever, daemon=True).start()
    stack.callback(panel.shutdown)
    query = urllib.parse.urlencode({"timeout": 1500, "url": api.load_settings()["testUrl"]})
    path = "/api/mihomo/proxies/" + urllib.parse.quote("香港,02", safe="") + "/delay?" + query
    request = urllib.request.Request(f"http://{HOST}:{panel.server_address[1]}{path}",
                                     headers={"X-SplitProxy-Revision": api.selection_status()["revision"]})
    delays = []
    for _ in range(3):
        with api.OPENER.open(request, timeout=4) as res:
            delays.append(json.load(res)["delay"])
    assert min(delays) > 0
    assert [d for _, d in api.RANKING.samples("香港,02")][-3:] == delays
    print("PASS three independent requests through panel and actual local core")

    verify(tool, mixed, "http", b"SECOND")
    verify(unlisted, cli, "socks5h", b"PROXY")
    api.apply_whitelist([a, b], {a: "🇭🇰 香港 · 自动", b: "local"})
    verify(tool, mixed, "connect", b"SECOND")
    api.apply_whitelist([a, b], {})
    api.apply_whitelist([a])
    revoke(api.disconnect_default)
    print("PASS independent destinations, same-app change, active auto selection, region and history")
    revoke(lambda: api.apply_whitelist([]), check_unaffected=True)
    verify(tool, cli, "http", b"DIRECT")
    api.apply_whitelist([str(allowed)])
    verify(tool, cli, "http", b"PROXY")
    revoke(lambda: api.set_sysproxy(False))
    node_used.clear()
    assert api.load_settings()["systemProxyEnabled"] is False
    check_matrix(False)
    api.apply_settings({"routingMode": "global"})
    verify(unlisted, cli, "http", b"DIRECT")
    api.set_sysproxy(True)
    verify(unlisted, cli, "http", b"PROXY")
    api.apply_settings({"routingMode": "direct"})
    verify(tool, cli, "connect", b"DIRECT")
    api.apply_settings({"routingMode": "whitelist"})
    verify(unlisted, cli, "http", b"DIRECT")
    verify(tool, mixed, "socks5h", b"PROXY")
    state["enabled"] = False
    api.reconcile_sysproxy()
    verify(tool, mixed, "socks5h", b"DIRECT")
    print("PASS unaffected app kept alive, restart preference, global/direct/whitelist, external disable")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sp-smoke-", dir="/private/tmp") as td:
        try:
            with contextlib.ExitStack() as ctx:
                run(Path(td), ctx)
        except Exception:
            path = Path(td) / "test.log"
            if path.exists():
                print(path.read_text()[-1650:])
            raise
