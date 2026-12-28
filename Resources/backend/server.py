#!/usr/bin/env python3
"""Local backend and profile/subscription manager for SplitProxy.app (127.0.0.1:9098)."""

import base64
from concurrent.futures import ThreadPoolExecutor
import datetime
import fcntl
import hashlib
import http.server
import json
import os
import plistlib
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

HOST = "127.0.0.1"
PORT = 9098
MIHOMO_API = "http://127.0.0.1:9097"
DEFAULT_NET_SERVICE = "Wi-Fi"

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from splitproxy_selection import Ranking, pools

DATA_DIR = Path(os.environ.get("SPLITPROXY_DATA_DIR") or (Path.home() / "Library" / "Application Support" / "SplitProxy"))
PROFILES_DIR = DATA_DIR / "profiles"
PROFILE_INDEX = PROFILES_DIR / "index.json"
RUNTIME_CFG = DATA_DIR / "runtime.yaml"
WL_PATH = DATA_DIR / "app-whitelist.json"
SETTINGS_PATH = DATA_DIR / "settings.json"
CUSTOM_RULES_PATH = DATA_DIR / "custom-rules.json"
MIHOMO_LOG_PATH = DATA_DIR / "mihomo.log"
ROUTER_CFG = DATA_DIR / "router.conf"
ROUTER_SOCK = DATA_DIR / "router.sock"
INTERNAL_PORT_BASE = 17897

DEFAULT_MIHOMO_CANDIDATES = [
    os.environ.get("SPLITPROXY_MIHOMO_BIN", ""),
    str(SCRIPT_DIR.parent / "bin" / "mihomo"),
    "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
]
MIHOMO_BIN = next((p for p in DEFAULT_MIHOMO_CANDIDATES if p and Path(p).is_file()), DEFAULT_MIHOMO_CANDIDATES[-1])

UI_CANDIDATES = [
    os.environ.get("SPLITPROXY_UI_HTML", ""),
    str(SCRIPT_DIR.parent / "ui" / "index.html"),
]
UI_HTML = Path(next((p for p in UI_CANDIDATES if p and Path(p).is_file()), UI_CANDIDATES[-1]))

SHADOWROCKET_SERVER_MANAGER = (
    Path.home() / "Library" / "Group Containers" / "group.com.liguangming.Shadowrocket" / "ServerManager"
)

DEFAULT_APPS = []

VPN_APPS = {
    "SplitProxy.app",
    "Clash Verge.app",
    "ClashX.app",
    "ClashX Pro.app",
    "Shadowrocket.app",
    "Surge.app",
    "Stash.app",
    "ProxyBridge.app",
    "Tailscale.app",
    "ZeroTier.app",
    "WireGuard.app",
    "EasyConnect.app",
    "SafeConnect.app",
}

MAIN_GROUP = "代理出口"
FAILOVER_GROUP = "故障转移"
AUTO_GROUP = "自动优选"
LEGACY_MAIN_GROUP = "本机代理节点"
LEGACY_GROUP_ALIAS = {
    "自动故障切换（AI推荐）": FAILOVER_GROUP,
    "自动测速选优（AI推荐）": AUTO_GROUP,
    "🇸🇬 新加坡自动": "🇸🇬 新加坡 · 自动",
    "🇯🇵 日本自动": "🇯🇵 日本 · 自动",
    "🇺🇸 美国自动": "🇺🇸 美国 · 自动",
    "🇨🇳 台湾自动": "🇨🇳 台湾 · 自动",
    "🇰🇷 韩国自动": "🇰🇷 韩国 · 自动",
    "🇬🇧 英国自动": "🇬🇧 英国 · 自动",
    "🇭🇰 香港自动": "🇭🇰 香港 · 自动",
}

DEFAULT_BYPASS_DOMAINS = [
    "localhost",
    "127.0.0.1",
    "::1",
    "*.local",
    "169.254/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
]

VALID_MODES = {"whitelist", "smart", "global", "direct"}
VALID_LOG_LEVELS = {"debug", "info", "warning", "error", "silent"}
VALID_RULE_TYPES = {"DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6"}
VALID_RULE_TARGETS = {"PROXY", "DIRECT", "REJECT"}

DEFAULT_SETTINGS = {
    "routingMode": "whitelist",
    "mixedPort": 7897,
    "cliPort": 7898,
    "allowLan": False,
    "logLevel": "info",
    "testUrl": "https://cp.cloudflare.com/generate_204",
    "testTimeout": 3000,
    "autoUpdateHours": 0,
    "dnsServers": ["223.5.5.5", "119.29.29.29"],
    "bypassDomains": list(DEFAULT_BYPASS_DOMAINS),
    "favorites": [],
}

SMART_PROXY_SUFFIXES = [
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
    "anthropic.com", "claude.ai", "claude.com",
    "gemini.google.com", "deepmind.google", "ai.google.dev", "aistudio.google.com",
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com",
    "youtube.com", "youtu.be", "ytimg.com", "ggpht.com",
    "github.com", "githubusercontent.com", "githubassets.com", "gitlab.com",
    "huggingface.co", "hf.co", "npmjs.org", "pypi.org", "docker.com", "docker.io",
    "cloudflare.com", "vercel.com", "netlify.com", "cursor.sh", "cursor.com",
    "perplexity.ai", "poe.com", "grok.com", "x.ai", "notion.so", "figma.com",
    "x.com", "twitter.com", "twimg.com", "t.me", "telegram.org",
    "discord.com", "discordapp.com", "reddit.com", "redd.it", "reddimg.com",
    "wikipedia.org", "wikimedia.org", "stackoverflow.com", "medium.com", "substack.com",
    "arxiv.org", "archive.org", "twitch.tv", "spotify.com", "netflix.com", "nflxvideo.net",
    "steampowered.com", "steamcommunity.com", "pixiv.net",
]

SMART_PROXY_KEYWORDS = [
    "openai", "chatgpt", "anthropic", "claude", "gemini", "github", "youtube", "telegram",
]

CN_DIRECT_SUFFIXES = [
    "cn", "com.cn", "net.cn", "org.cn", "edu.cn", "gov.cn",
    "baidu.com", "bdstatic.com", "bcebos.com",
    "qq.com", "weixin.qq.com", "wechat.com", "tenpay.com",
    "taobao.com", "tmall.com", "alicdn.com", "alipay.com", "alibaba.com", "aliyun.com", "aliyuncs.com",
    "jd.com", "360buyimg.com", "bilibili.com", "hdslb.com", "bilivideo.com",
    "zhihu.com", "zhimg.com", "weibo.com", "sina.com.cn",
    "163.com", "126.com", "netease.com", "douyin.com", "bytedance.com", "toutiao.com", "xiaohongshu.com", "xhscdn.com",
    "meituan.com", "dianping.com", "ctrip.com", "12306.cn",
    "iqiyi.com", "youku.com", "csdn.net", "gitee.com", "feishu.cn", "dingtalk.com",
    "mi.com", "xiaomi.com", "huawei.com", "wps.cn",
    "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
    "cmbchina.com", "icbc.com.cn", "boc.cn", "ccb.com", "abchina.com",
]

SUPPORTED_CLASH_TYPES = {
    "ss", "vmess", "vless", "trojan", "hysteria2", "tuic", "anytls", "socks5", "http", "wireguard"
}

CONFIG_LOCK = threading.RLock()
# Never infer permission to forward from an old runtime.yaml or a saved preference.
# Startup enables forwarding only after macOS confirms the system proxy.
MASTER_ENABLED = False
ROUTER_KEY = DATA_DIR / "router.key"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def now_iso():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ensure_dirs():
    os.umask(0o077)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PROFILES_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(DATA_DIR, 0o700)
    os.chmod(PROFILES_DIR, 0o700)
    if not WL_PATH.is_file():
        existing = [a for a in DEFAULT_APPS if Path(a).is_dir()]
        WL_PATH.write_text(json.dumps({"apps": existing}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(WL_PATH, 0o600)
    if not SETTINGS_PATH.is_file():
        SETTINGS_PATH.write_text(json.dumps(DEFAULT_SETTINGS, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(SETTINGS_PATH, 0o600)
    if not CUSTOM_RULES_PATH.is_file():
        CUSTOM_RULES_PATH.write_text(json.dumps({"rules": []}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(CUSTOM_RULES_PATH, 0o600)


def b64_decode_str(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    if pad:
        s += "=" * pad
    return base64.b64decode(s)


def deduplicate_nodes(nodes):
    seen = set()
    cleaned = []
    for raw in nodes:
        if not isinstance(raw, dict):
            continue
        t = str(raw.get("type") or "").strip().lower()
        name = str(raw.get("name") or "").strip().replace("🇹🇼", "🇨🇳")
        server = str(raw.get("server") or "").strip()
        try:
            port = int(raw.get("port"))
        except (TypeError, ValueError):
            continue
        if t not in SUPPORTED_CLASH_TYPES or not server or not (1 <= port <= 65535):
            continue
        if not name:
            name = f"{t}-{server}:{port}"
        unique_name = name
        if unique_name in seen:
            idx = 2
            while f"{unique_name} ({idx})" in seen:
                idx += 1
            unique_name = f"{unique_name} ({idx})"
        seen.add(unique_name)
        entry = dict(raw)
        entry["type"] = t
        entry["name"] = unique_name
        entry["server"] = server
        entry["port"] = port
        cleaned.append(entry)
    return cleaned


def try_parse_clash_yaml(raw_bytes):
    ruby_code = (
        'require "yaml"; require "json"; '
        'raw = STDIN.read.force_encoding("UTF-8"); '
        'doc = begin; YAML.safe_load(raw, [], [], true); rescue ArgumentError; YAML.safe_load(raw, permitted_classes: [], aliases: true); end; '
        'proxies = doc.is_a?(Hash) ? doc["proxies"] : nil; '
        'if proxies.is_a?(Array) && !proxies.empty?; '
        'puts JSON.generate(proxies.select { |x| x.is_a?(Hash) }); '
        'end'
    )
    proc = subprocess.run(
        ["/usr/bin/ruby", "-e", ruby_code],
        input=raw_bytes,
        capture_output=True,
        timeout=15,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        arr = json.loads(proc.stdout.decode("utf-8"))
        if isinstance(arr, list):
            nodes = deduplicate_nodes(arr)
            if nodes:
                return nodes
    except Exception:
        return None
    return None


def parse_ss_uri(uri):
    parsed = urllib.parse.urlsplit(uri)
    fragment = urllib.parse.unquote(parsed.fragment or "").strip()
    qs = urllib.parse.parse_qs(parsed.query)
    if parsed.hostname and parsed.port:
        user_raw = urllib.parse.unquote(parsed.username or "")
        if ":" in user_raw and not parsed.password:
            cipher, password = user_raw.split(":", 1)
        elif parsed.password is not None and parsed.username:
            cipher = urllib.parse.unquote(parsed.username)
            password = urllib.parse.unquote(parsed.password)
        else:
            decoded = b64_decode_str(user_raw).decode("utf-8", errors="replace")
            if ":" not in decoded:
                return None
            cipher, password = decoded.split(":", 1)
        node = {
            "name": fragment or f"ss-{parsed.hostname}",
            "type": "ss",
            "server": parsed.hostname,
            "port": parsed.port,
            "cipher": cipher,
            "password": password,
            "udp": True,
        }
        plugin_raw = (qs.get("plugin") or [""])[0]
        if plugin_raw:
            parts = [p for p in plugin_raw.split(";") if p]
            pname = parts[0]
            opts = {}
            for kv in parts[1:]:
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    opts[k.strip()] = v.strip()
            if "obfs" in pname:
                node["plugin"] = "obfs"
                plugin_opts = {}
                if "obfs" in opts:
                    plugin_opts["mode"] = opts["obfs"]
                if "obfs-host" in opts:
                    plugin_opts["host"] = opts["obfs-host"]
                if plugin_opts:
                    node["plugin-opts"] = plugin_opts
        return node

    # Legacy ss://base64(method:password@host:port)#name
    body = uri[len("ss://"):].split("#", 1)[0].split("?", 1)[0]
    decoded = b64_decode_str(body).decode("utf-8", errors="replace")
    if "@" not in decoded or ":" not in decoded:
        return None
    creds, hostport = decoded.rsplit("@", 1)
    if ":" not in creds or ":" not in hostport:
        return None
    cipher, password = creds.split(":", 1)
    host, port_s = hostport.rsplit(":", 1)
    return {
        "name": fragment or f"ss-{host}",
        "type": "ss",
        "server": host.strip("[]"),
        "port": int(port_s),
        "cipher": cipher,
        "password": password,
        "udp": True,
    }


def parse_vmess_uri(uri):
    payload = uri[len("vmess://"):].strip()
    obj = json.loads(b64_decode_str(payload).decode("utf-8"))
    net = str(obj.get("net") or "tcp").lower()
    tls = str(obj.get("tls") or "").lower() in ("tls", "1", "true")
    node = {
        "name": str(obj.get("ps") or f"vmess-{obj.get('add', '')}").strip(),
        "type": "vmess",
        "server": str(obj.get("add") or "").strip(),
        "port": int(obj.get("port")),
        "uuid": str(obj.get("id") or "").strip(),
        "alterId": int(obj.get("aid") or 0),
        "cipher": str(obj.get("scy") or "auto"),
        "udp": True,
        "tls": tls,
    }
    if obj.get("sni"):
        node["servername"] = str(obj["sni"])
    if net == "ws":
        node["network"] = "ws"
        ws_opts = {}
        if obj.get("path"):
            ws_opts["path"] = str(obj["path"])
        if obj.get("host"):
            ws_opts["headers"] = {"Host": str(obj["host"])}
        if ws_opts:
            node["ws-opts"] = ws_opts
    elif net == "grpc":
        node["network"] = "grpc"
        if obj.get("path"):
            node["grpc-opts"] = {"grpc-service-name": str(obj["path"])}
    return node


def parse_vless_uri(uri):
    parsed = urllib.parse.urlsplit(uri)
    qs = urllib.parse.parse_qs(parsed.query)
    name = urllib.parse.unquote(parsed.fragment or "").strip() or f"vless-{parsed.hostname}"
    sec = (qs.get("security") or [""])[0].lower()
    net = (qs.get("type") or ["tcp"])[0].lower()
    node = {
        "name": name,
        "type": "vless",
        "server": parsed.hostname or "",
        "port": parsed.port or 443,
        "uuid": urllib.parse.unquote(parsed.username or ""),
        "udp": True,
    }
    flow = (qs.get("flow") or [""])[0]
    if flow:
        node["flow"] = flow
    if sec in ("tls", "reality"):
        node["tls"] = True
    sni = (qs.get("sni") or [""])[0]
    if sni:
        node["servername"] = sni
    fp = (qs.get("fp") or [""])[0]
    if fp:
        node["client-fingerprint"] = fp
    if (qs.get("allowInsecure") or ["0"])[0] in ("1", "true"):
        node["skip-cert-verify"] = True
    if sec == "reality":
        ropts = {}
        pbk = (qs.get("pbk") or [""])[0]
        sid = (qs.get("sid") or [""])[0]
        if pbk:
            ropts["public-key"] = pbk
        if sid:
            ropts["short-id"] = sid
        if ropts:
            node["reality-opts"] = ropts
    if net == "ws":
        node["network"] = "ws"
        ws_opts = {}
        path = (qs.get("path") or [""])[0]
        host = (qs.get("host") or [""])[0]
        if path:
            ws_opts["path"] = path
        if host:
            ws_opts["headers"] = {"Host": host}
        if ws_opts:
            node["ws-opts"] = ws_opts
    elif net == "grpc":
        node["network"] = "grpc"
        svc = (qs.get("serviceName") or [""])[0]
        if svc:
            node["grpc-opts"] = {"grpc-service-name": svc}
    return node


def parse_trojan_uri(uri):
    parsed = urllib.parse.urlsplit(uri)
    qs = urllib.parse.parse_qs(parsed.query)
    name = urllib.parse.unquote(parsed.fragment or "").strip() or f"trojan-{parsed.hostname}"
    node = {
        "name": name,
        "type": "trojan",
        "server": parsed.hostname or "",
        "port": parsed.port or 443,
        "password": urllib.parse.unquote(parsed.username or ""),
        "udp": True,
    }
    sni = (qs.get("sni") or [""])[0]
    if sni:
        node["sni"] = sni
    if (qs.get("allowInsecure") or qs.get("insecure") or ["0"])[0] in ("1", "true"):
        node["skip-cert-verify"] = True
    net = (qs.get("type") or [""])[0].lower()
    if net == "ws":
        node["network"] = "ws"
        ws_opts = {}
        if (qs.get("path") or [""])[0]:
            ws_opts["path"] = qs["path"][0]
        if (qs.get("host") or [""])[0]:
            ws_opts["headers"] = {"Host": qs["host"][0]}
        if ws_opts:
            node["ws-opts"] = ws_opts
    elif net == "grpc":
        node["network"] = "grpc"
        if (qs.get("serviceName") or [""])[0]:
            node["grpc-opts"] = {"grpc-service-name": qs["serviceName"][0]}
    return node


def parse_hy2_uri(uri):
    norm = "hysteria2://" + uri[len("hy2://"):] if uri.startswith("hy2://") else uri
    parsed = urllib.parse.urlsplit(norm)
    qs = urllib.parse.parse_qs(parsed.query)
    name = urllib.parse.unquote(parsed.fragment or "").strip() or f"hy2-{parsed.hostname}"
    node = {
        "name": name,
        "type": "hysteria2",
        "server": parsed.hostname or "",
        "port": parsed.port or 443,
        "password": urllib.parse.unquote(parsed.username or ""),
    }
    sni = (qs.get("sni") or [""])[0]
    if sni:
        node["sni"] = sni
    if (qs.get("insecure") or qs.get("allowInsecure") or ["0"])[0] in ("1", "true"):
        node["skip-cert-verify"] = True
    obfs = (qs.get("obfs") or [""])[0]
    if obfs:
        node["obfs"] = obfs
        obfs_pw = (qs.get("obfs-password") or [""])[0]
        if obfs_pw:
            node["obfs-password"] = obfs_pw
    return node


def parse_anytls_uri(uri):
    parsed = urllib.parse.urlsplit(uri)
    qs = urllib.parse.parse_qs(parsed.query)
    name = urllib.parse.unquote(parsed.fragment or "").strip() or f"anytls-{parsed.hostname}"
    node = {
        "name": name,
        "type": "anytls",
        "server": parsed.hostname or "",
        "port": parsed.port or 443,
        "password": urllib.parse.unquote(parsed.username or ""),
        "udp": True,
    }
    sni = (qs.get("sni") or [""])[0]
    if sni:
        node["sni"] = sni
    if (qs.get("insecure") or qs.get("allowInsecure") or ["0"])[0] in ("1", "true"):
        node["skip-cert-verify"] = True
    return node


def parse_share_links(text):
    stripped = text.strip()
    if stripped and "://" not in stripped and re.fullmatch(r"[A-Za-z0-9+/_\-=\s]+", stripped):
        try:
            decoded = b64_decode_str(re.sub(r"\s+", "", stripped)).decode("utf-8", errors="replace")
            if "://" in decoded:
                text = decoded
        except Exception:
            pass

    parsed = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if line.startswith("ss://"):
                node = parse_ss_uri(line)
            elif line.startswith("vmess://"):
                node = parse_vmess_uri(line)
            elif line.startswith("vless://"):
                node = parse_vless_uri(line)
            elif line.startswith("trojan://"):
                node = parse_trojan_uri(line)
            elif line.startswith("hysteria2://") or line.startswith("hy2://"):
                node = parse_hy2_uri(line)
            elif line.startswith("anytls://"):
                node = parse_anytls_uri(line)
            else:
                node = None
            if node:
                parsed.append(node)
        except Exception:
            continue
    return deduplicate_nodes(parsed)


def parse_subscription_bytes(raw_bytes):
    nodes = try_parse_clash_yaml(raw_bytes)
    if nodes:
        return nodes
    text = raw_bytes.decode("utf-8", errors="replace")
    nodes = parse_share_links(text)
    if nodes:
        return nodes
    raise ValueError("无法识别配置格式：未找到有效的 Clash proxies 或节点分享链接")


def resolve_archiver(objects, x, depth=0):
    if depth > 12:
        return None
    if isinstance(x, plistlib.UID):
        return resolve_archiver(objects, objects[x.data], depth + 1)
    if isinstance(x, list):
        return [resolve_archiver(objects, v, depth + 1) for v in x]
    if isinstance(x, dict):
        if "NS.objects" in x and "NS.keys" in x:
            return {
                resolve_archiver(objects, k, depth + 1): resolve_archiver(objects, v, depth + 1)
                for k, v in zip(x["NS.keys"], x["NS.objects"])
            }
        if "NS.objects" in x:
            return [resolve_archiver(objects, v, depth + 1) for v in x["NS.objects"]]
        if "NS.string" in x:
            return x["NS.string"]
        return {k: resolve_archiver(objects, v, depth + 1) for k, v in x.items() if k != "$class"}
    return x


def list_shadowrocket_subs():
    if not SHADOWROCKET_SERVER_MANAGER.is_file():
        return []
    ar = plistlib.loads(SHADOWROCKET_SERVER_MANAGER.read_bytes())
    items = resolve_archiver(ar["$objects"], ar["$top"]["root"])
    subs = [x for x in items if isinstance(x, dict) and x.get("type") == "Subscribe" and x.get("title")]
    out = []
    for s in subs:
        sub_key = s.get("host")
        cnt = sum(1 for x in items if isinstance(x, dict) and x.get("type") != "Subscribe" and x.get("data") == sub_key)
        out.append({"title": str(s.get("title")), "nodeCount": cnt})
    return out


def extract_shadowrocket_nodes(sub_title):
    if not SHADOWROCKET_SERVER_MANAGER.is_file():
        raise FileNotFoundError("未检测到本地 Shadowrocket 配置")
    ar = plistlib.loads(SHADOWROCKET_SERVER_MANAGER.read_bytes())
    items = resolve_archiver(ar["$objects"], ar["$top"]["root"])
    sub = next(
        (x for x in items if isinstance(x, dict) and x.get("type") == "Subscribe" and x.get("title") == sub_title),
        None,
    )
    if not sub:
        raise ValueError(f"Shadowrocket 中找不到订阅: {sub_title}")

    sub_key = sub.get("host")
    raw_nodes = [
        x for x in items if isinstance(x, dict) and x.get("type") != "Subscribe" and x.get("data") == sub_key
    ]
    if not raw_nodes:
        # Fallback if a subscription stored nodes sequentially without matching data key
        raw_nodes = [x for x in items if isinstance(x, dict) and x.get("type") != "Subscribe"]

    converted = []
    for n in raw_nodes:
        t = str(n.get("type") or "")
        title = str(n.get("title") or "").strip()
        server = str(n.get("server") if n.get("server") else (n.get("host") or "")).strip()
        try:
            port = int(n.get("port"))
        except (TypeError, ValueError):
            continue
        if not title or not server or not (1 <= port <= 65535):
            continue

        if t == "Shadowsocks":
            entry = {
                "name": title,
                "type": "ss",
                "server": server,
                "port": port,
                "cipher": str(n.get("method") or "aes-128-gcm"),
                "password": str(n.get("password") or ""),
                "udp": bool(n.get("udp", True)),
            }
            obfs = str(n.get("obfs") or "").strip().lower()
            obfs_host = str(n.get("obfsParam") or "").strip()
            if obfs in ("http", "tls") and obfs_host:
                entry["plugin"] = "obfs"
                entry["plugin-opts"] = {"mode": obfs, "host": obfs_host}
            if n.get("tfo"):
                entry["tfo"] = True
            converted.append(entry)
        elif t == "AnyTLS":
            entry = {
                "name": title,
                "type": "anytls",
                "server": server,
                "port": port,
                "password": str(n.get("password") or ""),
                "udp": bool(n.get("udp", False)),
            }
            if n.get("peer"):
                entry["sni"] = str(n["peer"])
            if n.get("allowInsecure"):
                entry["skip-cert-verify"] = True
            if n.get("tfo"):
                entry["tfo"] = True
            converted.append(entry)
        elif t == "Hysteria2":
            entry = {
                "name": title,
                "type": "hysteria2",
                "server": server,
                "port": port,
                "password": str(n.get("password") or ""),
            }
            if n.get("peer"):
                entry["sni"] = str(n["peer"])
            if n.get("allowInsecure"):
                entry["skip-cert-verify"] = True
            if n.get("tfo"):
                entry["tfo"] = True
            converted.append(entry)
        elif t == "VLESS":
            entry = {
                "name": title,
                "type": "vless",
                "server": server,
                "port": port,
                "uuid": str(n.get("uuid") or ""),
                "tls": bool(n.get("tls", True)),
                "udp": bool(n.get("udp", False)),
            }
            if n.get("peer"):
                entry["servername"] = str(n["peer"])
            if n.get("xtls"):
                entry["flow"] = "xtls-rprx-vision"
            if n.get("publicKey"):
                entry["reality-opts"] = {
                    "public-key": str(n["publicKey"]),
                    "short-id": str(n.get("shortId") or ""),
                }
            if n.get("allowInsecure"):
                entry["skip-cert-verify"] = True
            if n.get("tfo"):
                entry["tfo"] = True
            converted.append(entry)
    return deduplicate_nodes(converted)


def load_profile_index():
    if PROFILE_INDEX.is_file():
        return json.loads(PROFILE_INDEX.read_text(encoding="utf-8"))
    return {"activeProfileId": None, "profiles": []}


def save_profile_index(index_data):
    temp = PROFILE_INDEX.with_suffix(".tmp")
    temp.write_text(json.dumps(index_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(temp, 0o600)
    os.replace(temp, PROFILE_INDEX)


def node_hostname(value):
    value = str(value or "").lower().rstrip(".")
    if len(value) > 253 or "." not in value or value.endswith(".local"):
        return ""
    if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in value.split(".")):
        return ""
    return value if re.fullmatch(r"[a-z][a-z0-9-]*", value.rsplit(".", 1)[-1]) else ""


def ss_host(node):
    # Only rewrite SS endpoints. Other protocols may derive TLS/SNI from server.
    if node.get("type") == "ss" and node.get("plugin") in (None, "", "obfs"):
        return node_hostname(node.get("server"))
    return ""


def parse_node_hosts(content, nodes):
    """Read exact [Host] aliases only. Never import scripts, rules or module URLs."""
    if not isinstance(content, str) or len(content.encode("utf-8")) > 1_048_576:
        raise ValueError("映射内容应为不超过 1 MB 的文本")
    if not content.strip():
        return {}
    sources = {ss_host(n) for n in nodes} - {""}
    lines = content.lstrip("\ufeff").splitlines()
    in_hosts = not any(line.strip().startswith("[") for line in lines)
    pairs = {}
    for number, line in enumerate(lines, 1):
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        if line.startswith("["):
            in_hosts = line.lower() == "[host]"
            continue
        if not in_hosts or not line:
            continue
        left, sep, right = line.partition("=")
        source = node_hostname(left.strip())
        if source not in sources:
            continue
        target = node_hostname(right.strip())
        if not sep or not target or source == target:
            raise ValueError(f"第 {number} 行需要两个不同的完整域名")
        if source in pairs and pairs[source] != target:
            raise ValueError(f"第 {number} 行与前面的映射冲突")
        pairs[source] = target
    if not pairs:
        raise ValueError("没有匹配此配置 Shadowsocks 节点的域名映射，已保留原设置")
    return pairs


def apply_node_hosts(nodes, profile):
    # A single exact substitution, on runtime copies only. Never change the raw subscription.
    aliases = profile.get("nodeHosts") or {}
    if not aliases:
        return nodes, 0
    result, matched = [], 0
    for node in nodes:
        source = ss_host(node)
        target = node_hostname(aliases.get(source)) if source else ""
        if target and source != target:
            node = dict(node, server=target)
            matched += 1
        result.append(node)
    return result, matched


def profile_hosts(pid, content=None):
    with CONFIG_LOCK:
        idx = load_profile_index()
        profile = next((p for p in idx["profiles"] if p["id"] == pid), None)
        if not profile:
            raise ValueError("找不到指定配置")
        nodes = json.loads((PROFILES_DIR / f"{pid}.nodes.json").read_text(encoding="utf-8"))
        previous = profile.get("nodeHosts") or {}
        if content is not None:
            pairs = parse_node_hosts(content, nodes)
            if pairs != previous:
                original = dict(profile)
                if pairs:
                    profile["nodeHosts"] = pairs
                else:
                    profile.pop("nodeHosts", None)
                save_profile_index(idx)
                if pid == idx.get("activeProfileId"):
                    try:
                        rebuild_runtime_yaml(hot_reload=True)
                    except Exception:
                        profile.clear()
                        profile.update(original)
                        save_profile_index(idx)
                        rebuild_runtime_yaml(hot_reload=True)
                        raise
        _, matched = apply_node_hosts(nodes, profile)
        return {"hosts": profile.get("nodeHosts") or {}, "matched": matched, "total": len(nodes)}


def safe_profile_list(index_data):
    safe = []
    for p in index_data.get("profiles", []):
        safe.append({
            "id": p["id"],
            "name": p["name"],
            "sourceType": p["sourceType"],
            "hasUrl": bool(p.get("url")),
            "userAgent": p.get("userAgent", ""),
            "useProxy": bool(p.get("useProxy", False)),
            "updatedAt": p.get("updatedAt", ""),
            "nodeCount": p.get("nodeCount", 0),
            "hostCount": len(p.get("nodeHosts") or {}),
            "userinfo": p.get("userinfo") or {},
        })
    return {"activeProfileId": index_data.get("activeProfileId"), "profiles": safe}


def load_whitelist():
    if WL_PATH.is_file():
        raw = json.loads(WL_PATH.read_text(encoding="utf-8")).get("apps", [])
        return [a for a in raw if is_valid_app_path(a)]
    return [a for a in DEFAULT_APPS if Path(a).is_dir()]


def normalize_settings(raw):
    merged = {k: (list(v) if isinstance(v, list) else v) for k, v in DEFAULT_SETTINGS.items()}
    if not isinstance(raw, dict):
        return merged

    mode = str(raw.get("routingMode") or merged["routingMode"]).strip().lower()
    if mode in VALID_MODES:
        merged["routingMode"] = mode

    for port_key in ("mixedPort", "cliPort"):
        try:
            pval = int(raw.get(port_key, merged[port_key]))
            if 1024 <= pval <= 65535 and pval not in (9097, 9098):
                merged[port_key] = pval
        except (TypeError, ValueError):
            pass
    if merged["mixedPort"] == merged["cliPort"]:
        merged["mixedPort"] = 7897
        merged["cliPort"] = 7898

    if isinstance(raw.get("systemProxyEnabled"), bool):
        merged["systemProxyEnabled"] = raw["systemProxyEnabled"]

    if "allowLan" in raw:
        merged["allowLan"] = bool(raw.get("allowLan"))

    lvl = str(raw.get("logLevel") or merged["logLevel"]).strip().lower()
    if lvl in VALID_LOG_LEVELS:
        merged["logLevel"] = lvl

    turl = str(raw.get("testUrl") or "").strip()
    if turl.startswith(("http://", "https://")) and len(turl) <= 256:
        merged["testUrl"] = turl

    try:
        tout = int(raw.get("testTimeout", merged["testTimeout"]))
        if 500 <= tout <= 15000:
            merged["testTimeout"] = tout
    except (TypeError, ValueError):
        pass

    try:
        hrs = int(raw.get("autoUpdateHours", merged["autoUpdateHours"]))
        if hrs in (0, 6, 12, 24, 48, 72, 168) or 0 <= hrs <= 720:
            merged["autoUpdateHours"] = hrs
    except (TypeError, ValueError):
        pass

    if isinstance(raw.get("dnsServers"), list):
        dns_list = [str(x).strip() for x in raw["dnsServers"] if str(x).strip() and len(str(x).strip()) <= 128]
        if dns_list:
            merged["dnsServers"] = dns_list[:8]

    if isinstance(raw.get("bypassDomains"), list):
        bp_list = [str(x).strip() for x in raw["bypassDomains"] if str(x).strip() and len(str(x).strip()) <= 128]
        if bp_list:
            merged["bypassDomains"] = bp_list[:64]

    if isinstance(raw.get("favorites"), list):
        seen_fav = []
        for x in raw["favorites"]:
            s = str(x or "").strip()
            if s and s not in seen_fav:
                seen_fav.append(s)
        merged["favorites"] = seen_fav[:500]

    return merged


def load_settings():
    if SETTINGS_PATH.is_file():
        try:
            return normalize_settings(json.loads(SETTINGS_PATH.read_text(encoding="utf-8")))
        except Exception:
            pass
    return normalize_settings({})


def save_settings(data):
    clean = normalize_settings(data)
    tmp = SETTINGS_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(clean, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, SETTINGS_PATH)
    return clean


def load_custom_rules():
    if CUSTOM_RULES_PATH.is_file():
        try:
            items = json.loads(CUSTOM_RULES_PATH.read_text(encoding="utf-8")).get("rules", [])
            if isinstance(items, list):
                return [r for r in items if isinstance(r, dict) and r.get("type") in VALID_RULE_TYPES and r.get("value") and r.get("target") in VALID_RULE_TARGETS]
        except Exception:
            pass
    return []


def save_custom_rules(rules):
    CUSTOM_RULES_PATH.write_text(json.dumps({"rules": rules}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(CUSTOM_RULES_PATH, 0o600)
    return rules


def validate_custom_rule(rtype, value, target):
    rtype = str(rtype or "").strip().upper()
    value = str(value or "").strip()
    target = str(target or "").strip().upper()
    if rtype not in VALID_RULE_TYPES:
        raise ValueError("不支持的规则类型，请选择 DOMAIN-SUFFIX / DOMAIN / DOMAIN-KEYWORD / IP-CIDR")
    if target not in VALID_RULE_TARGETS:
        raise ValueError("目标动作仅支持 PROXY / DIRECT / REJECT")
    if not value or len(value) > 160 or any(ch.isspace() or ch in ",;\r\n" for ch in value):
        raise ValueError("规则匹配值不能为空，且不能包含空格或逗号")
    if rtype in ("IP-CIDR", "IP-CIDR6") and "/" not in value:
        value = f"{value}/128" if ":" in value else f"{value}/32"
    return rtype, value, target


def parse_subscription_userinfo(header_val):
    if not header_val:
        return {}
    out = {}
    for part in str(header_val).split(";"):
        if "=" not in part:
            continue
        k, v = [x.strip() for x in part.split("=", 1)]
        kl = k.lower()
        if kl in ("upload", "download", "total", "expire"):
            try:
                out[kl] = int(float(v))
            except (TypeError, ValueError):
                pass
    return out


def get_lan_ips():
    ips = []
    for iface in ("en0", "en1", "bridge0"):
        try:
            proc = subprocess.run(["/usr/sbin/ipconfig", "getifaddr", iface], capture_output=True, text=True, timeout=2)
            ip = proc.stdout.strip()
            if ip and ip not in ips:
                ips.append(ip)
        except Exception:
            pass
    return ips


def extract_custom_bypass_domains(bypass_domains):
    domains = []
    seen = set()
    for raw in bypass_domains or []:
        item = str(raw or "").strip()
        if not item or item in ("localhost", "*.local", ".local"):
            continue
        if "/" in item or ":" in item or re.fullmatch(r"\d+(?:\.\d+){1,3}", item):
            continue
        dom = item.lstrip("*.").lower()
        if not dom or "." not in dom or any(ch.isspace() or ch in ",;" for ch in dom):
            continue
        if dom not in seen:
            seen.add(dom)
            domains.append(dom)
    return domains


def compute_internal_ports(mixed_port, cli_port):
    reserved = {int(mixed_port), int(cli_port), 9097, 9098}
    ports = []
    cand = INTERNAL_PORT_BASE
    while len(ports) < 2 and cand <= 65535:
        if cand not in reserved and cand not in ports:
            ports.append(cand)
        cand += 1
    return ports[0], ports[1]


def standalone_helpers(app):
    """Associate only installed, known executables, never an arbitrary matching basename."""
    home = Path.home()
    name = Path(app).name
    paths = []
    if name == "Antigravity.app":
        paths = [home / ".gemini/bin/agy", home / ".local/bin/agy"]
    elif name in ("ChatGPT.app", "Codex.app"):
        for prefix in (Path("/usr/local"), Path("/opt/homebrew"), home / ".local"):
            paths.append(prefix / "bin/codex")
            vendor = prefix / "lib/node_modules/@openai/codex/node_modules/@openai"
            paths.extend(vendor.glob("codex-darwin-*/vendor/*/bin/codex"))
    return sorted({str(p.resolve()) for p in paths if p.is_file()
                   and p.resolve().name in ("agy", "codex") and ".app/" not in str(p.resolve())})


def route_user(target):
    # Stable across node reordering. No raw node names in the router protocol.
    return "r" + hashlib.sha256(target.encode()).hexdigest()[:24]


def route_catalog(cfg=None):
    if cfg is None:
        if not RUNTIME_CFG.is_file():
            return []
        cfg = json.loads(RUNTIME_CFG.read_text(encoding="utf-8"))
    groups = cfg.get("proxy-groups") or []
    return list(groups[0]["proxies"]) if groups and not any(
        n.get("name") == "占位节点" for n in cfg.get("proxies", [])) else []


def profile_key():
    return load_profile_index().get("activeProfileId") or ""


def read_bindings():
    if not WL_PATH.is_file():
        return {}
    return json.loads(WL_PATH.read_text(encoding="utf-8")).get("routesByProfile", {})


def current_routes():
    return read_bindings().get(profile_key(), {})


def app_snapshot():
    with CONFIG_LOCK:
        apps, selected, fp = list_installed_apps()
        targets = route_catalog()
        routes = current_routes()
        key = profile_key()
        sig = json.dumps([fp, key, targets, routes], sort_keys=True).encode()
        return {"apps": apps, "selected": selected, "routes": routes, "profileId": key,
                "targets": targets, "fingerprint": hashlib.sha256(sig).hexdigest()[:16],
                "sysproxy": get_sysproxy_status()}


def router_password():
    if not ROUTER_KEY.exists():
        with ROUTER_KEY.open("x", encoding="ascii") as f:
            os.chmod(ROUTER_KEY, 0o600)
            f.write(os.urandom(24).hex())
    return ROUTER_KEY.read_text(encoding="ascii").strip()


def write_router_config(apps, settings, enabled, routes=None):
    st = settings or load_settings()
    mixed_port = int(st.get("mixedPort", 7897))
    cli_port = int(st.get("cliPort", 7898))
    wl_proxy_port, wl_default_port = compute_internal_ports(mixed_port, cli_port)
    if routes is None:
        routes = current_routes()
    valid = set(route_catalog())
    password = router_password()
    lines = [
        f"listen_port={mixed_port}",
        f"cli_port={cli_port}",
        f"enabled={int(enabled)}",
        f"password={password}",
        f"allow_lan={1 if st.get('allowLan') else 0}",
        f"proxy_port={wl_proxy_port}",
        f"default_port={wl_default_port}",
        f"mode={st.get('routingMode', 'whitelist')}",
    ]
    for app in apps or []:
        clean_app = str(Path(app).resolve()).rstrip("/")
        target = routes.get(app)
        user = "router" if not target else route_user(target) if target in valid else "missing"
        basic = base64.b64encode(f"{user}:{password}".encode("ascii")).decode("ascii")
        lines.extend([f"user={user}", f"basic={basic}", f"path_prefix={clean_app}/"])
        for path in standalone_helpers(app):
            if "\r" not in path and "\n" not in path:
                lines.append(f"helper_path={path}")

    tmp_path = DATA_DIR / "router.conf.tmp"
    tmp_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, ROUTER_CFG)


def notify_router_reload():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(2)
        s.connect(str(ROUTER_SOCK))
        s.sendall(b"RELOAD\n")
        if s.recv(128).strip() != b"OK":
            raise RuntimeError("分流服务未能加载新设置，请检查两个端口是否被占用")


def query_router_conns(recent=False):
    if not ROUTER_SOCK.exists():
        return {}
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            s.connect(str(ROUTER_SOCK))
            s.sendall(b"RECENT\n" if recent else b"CONNS\n")
            chunks = []
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            return {}
        data = json.loads(raw)
        if recent:
            return data if isinstance(data, list) else []
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def recent_routes():
    entries = query_router_conns(recent=True)
    names = {route_user(n): n for n in route_catalog()}
    names.update(router="跟随默认", missing="节点已失效 · 暂停")
    for e in entries:
        e["target"] = names.get(e.pop("route", ""), "")
    return entries or []


def build_rules(apps, settings=None, custom_rules=None, *, enabled=True, pinned=()):
    if not enabled:
        return ["MATCH,DIRECT"]
    st = settings or load_settings()
    mode = st.get("routingMode", "whitelist")
    cli_port = int(st.get("cliPort", 7898))
    wl_proxy_port, default_port = compute_internal_ports(int(st.get("mixedPort", 7897)), cli_port)
    crules = load_custom_rules() if custom_rules is None else custom_rules
    bypass_suffixes = extract_custom_bypass_domains(st.get("bypassDomains") or [])

    rules = [
        "DOMAIN,localhost,DIRECT",
        "DOMAIN-SUFFIX,local,DIRECT",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
        "IP-CIDR6,::1/128,DIRECT,no-resolve",
        "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    ]
    for dom in bypass_suffixes:
        rules.append(f"DOMAIN-SUFFIX,{dom},DIRECT")

    if mode == "direct":
        rules.append("MATCH,DIRECT")
        return rules

    # A domain rule must never grant a non-listed app permission to use a node.
    if mode == "whitelist":
        rules.append(f"IN-PORT,{default_port},DIRECT")

    # Never send a stale app binding through another exit. The two public
    # ports share these authenticated destinations and the same bypass policy.
    if pinned:
        rules.append("IN-USER,missing,REJECT")
    custom_proxy = []
    for r in crules:
        if not r.get("enabled", True):
            continue
        dest = MAIN_GROUP if r["target"] == "PROXY" else r["target"]
        out = custom_proxy if pinned and r["target"] == "PROXY" else rules
        suffix = ",no-resolve" if r["type"] in ("IP-CIDR", "IP-CIDR6") else ""
        out.append(f"{r['type']},{r['value']},{dest}{suffix}")

    rules.extend(pinned)
    rules.extend(custom_proxy)
    if mode == "global":
        rules.append(f"MATCH,{MAIN_GROUP}")
        return rules

    rules.append(f"IN-PORT,{wl_proxy_port},{MAIN_GROUP}")

    if mode == "smart":
        for suf in SMART_PROXY_SUFFIXES:
            rules.append(f"DOMAIN-SUFFIX,{suf},{MAIN_GROUP}")
        for kw in SMART_PROXY_KEYWORDS:
            rules.append(f"DOMAIN-KEYWORD,{kw},{MAIN_GROUP}")
        for suf in CN_DIRECT_SUFFIXES:
            rules.append(f"DOMAIN-SUFFIX,{suf},DIRECT")
        rules.append(f"MATCH,{MAIN_GROUP}")
    else:
        rules.append("MATCH,DIRECT")
    return rules


def build_proxy_groups(proxies, settings=None):
    st = settings or load_settings()
    names = [p["name"] for p in proxies]
    eligible, regions = pools(names, st.get("favorites", []))
    # Selectors allow the worker to probe only groups that an app actually uses.
    groups = {MAIN_GROUP: [FAILOVER_GROUP, AUTO_GROUP, *regions, *names],
              FAILOVER_GROUP: eligible, AUTO_GROUP: eligible, **regions}
    return [{"name": name, "type": "select", "proxies": items} for name, items in groups.items()]


SELECTION_WAKE = threading.Event()
SELECTION_EPOCH = 0
RANKING = Ranking()
RANKING_KEY = None
PROBE_REVISION = uuid.uuid4().hex
ACTIVE_GROUPS = {}
SELECTION_ERROR = ""


def refresh_selection(key=None):
    # Call under CONFIG_LOCK. An old batch may finish, but cannot change a new profile.
    global SELECTION_EPOCH, RANKING_KEY, RANKING, SELECTION_ERROR, PROBE_REVISION
    SELECTION_EPOCH += 1
    SELECTION_ERROR = ""
    ACTIVE_GROUPS.clear()
    if key is not None and key != RANKING_KEY:
        RANKING_KEY = key
        PROBE_REVISION = uuid.uuid4().hex
        RANKING = Ranking()
    SELECTION_WAKE.set()


def selection_status():
    with CONFIG_LOCK:
        samples = {name: RANKING.stats(name) for name in RANKING.history}
        return {"revision": PROBE_REVISION, "active": dict(ACTIVE_GROUPS), "error": SELECTION_ERROR,
                "samples": {n: s for n, s in samples.items() if s}}


def probe_delay(name, st):
    timeout = st["testTimeout"]
    query = urllib.parse.urlencode({"url": st["testUrl"], "timeout": timeout})
    path = "/proxies/" + urllib.parse.quote(name, safe="") + "/delay?" + query
    try:
        _, data = mihomo_req("GET", path, timeout=timeout / 1000 + 2)
        return int(json.loads(data).get("delay") or 0)
    except urllib.error.HTTPError as err:
        # A missing node or an unavailable local controller cannot tell us
        # anything about the node's latency. Let selection_loop retry later.
        if err.code in (404, 502):
            raise
        return 0


def selection_round():
    global SELECTION_ERROR
    with CONFIG_LOCK:
        st = load_settings()
        epoch = SELECTION_EPOCH
        if not MASTER_ENABLED or st["routingMode"] == "direct":
            return
        _, data = mihomo_req("GET", "/proxies", timeout=3)
        proxies = json.loads(data)["proxies"]
        selected, assigned = set(load_whitelist()), current_routes()
        requested = set()
        if st["routingMode"] != "whitelist" or selected.difference(assigned):
            requested.add(proxies.get(MAIN_GROUP, {}).get("now"))
        if st["routingMode"] in ("whitelist", "smart"):
            requested.update(n for app, n in assigned.items() if app in selected)
        pools_now = {g["name"]: g["proxies"] for g in
                     json.loads(RUNTIME_CFG.read_text(encoding="utf-8"))["proxy-groups"][1:]
                     if g["name"] in requested and not g["name"].startswith("sp-")
                     and "占位节点" not in g["proxies"]}
        ACTIVE_GROUPS.clear()
        SELECTION_ERROR = ""
        if not pools_now:
            return
        now = {g: proxies.get(g, {}).get("now") for g in pools_now}
        batch = RANKING.plan(pools_now, now, st.get("favorites", []))
        for g, candidates in pools_now.items():
            ACTIVE_GROUPS[g] = {"current": now[g], "total": len(candidates), "probing": True}

    def probe(name):
        with CONFIG_LOCK:
            if epoch != SELECTION_EPOCH or not MASTER_ENABLED:
                return
        value = probe_delay(name, st)
        with CONFIG_LOCK:
            if epoch == SELECTION_EPOCH and MASTER_ENABLED:
                RANKING.record(name, value)

    with ThreadPoolExecutor(max_workers=3) as workers:
        list(workers.map(probe, batch))
        with CONFIG_LOCK:
            if epoch != SELECTION_EPOCH:
                return
            verify = set()
            for g, candidates in pools_now.items():
                winner = RANKING.best(candidates)
                if winner and winner != now[g]:
                    verify.add(winner)
                if now[g] in candidates and not RANKING.stats(now[g]).get("latest"):
                    verify.add(now[g])
        list(workers.map(probe, verify))
    with CONFIG_LOCK:
        if epoch != SELECTION_EPOCH or not MASTER_ENABLED:
            return
        for g, candidates in pools_now.items():
            chosen = RANKING.choose(candidates, now[g], fallback=(g == FAILOVER_GROUP))
            if chosen and chosen != now[g]:
                path = "/proxies/" + urllib.parse.quote(g, safe="")
                mihomo_req("PUT", path, {"name": chosen}, timeout=3)
            ACTIVE_GROUPS[g].update(current=chosen, probing=False,
                                    tested=sum(bool(RANKING.samples(n)) for n in candidates))


def selection_loop():
    global SELECTION_ERROR
    while True:
        SELECTION_WAKE.wait(45)
        SELECTION_WAKE.clear()
        try:
            selection_round()
        except Exception as exc:
            with CONFIG_LOCK:
                ACTIVE_GROUPS.clear()
                SELECTION_ERROR = "优选暂不可用，稍后重试 · " + type(exc).__name__


def disconnect_default():
    """Changing the main selector leaves direct and pinned sessions untouched."""
    _, raw = mihomo_req("GET", "/connections", timeout=3)
    for conn in json.loads(raw).get("connections") or []:
        if MAIN_GROUP in (conn.get("chains") or []) and conn.get("id"):
            try:
                mihomo_req("DELETE", "/connections/" + urllib.parse.quote(conn["id"], safe=""), timeout=2)
            except OSError:
                pass


def mihomo_req(method, path, payload=None, timeout=8):
    url = MIHOMO_API + path
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with OPENER.open(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def rebuild_runtime_yaml(hot_reload=True, close_connections=False, *, enabled=None):
    if enabled is None:
        enabled = MASTER_ENABLED
    ensure_dirs()
    st = load_settings()
    idx = load_profile_index()
    active_id = idx.get("activeProfileId")
    proxies = []
    if active_id:
        nodes_file = PROFILES_DIR / f"{active_id}.nodes.json"
        if nodes_file.is_file():
            proxies = json.loads(nodes_file.read_text(encoding="utf-8"))

    wl_proxy_port, wl_default_port = compute_internal_ports(int(st["mixedPort"]), int(st["cliPort"]))

    if not proxies:
        proxies = [{"name": "占位节点", "type": "socks5", "server": "127.0.0.1", "port": wl_default_port}]

    profile = next((p for p in idx.get("profiles", []) if p["id"] == active_id), {})
    proxies, mapped = apply_node_hosts(proxies, profile)
    apps = load_whitelist()
    crules = load_custom_rules()
    dns_list = st.get("dnsServers") or ["223.5.5.5", "119.29.29.29"]
    bypass_suffixes = extract_custom_bypass_domains(st.get("bypassDomains") or [])
    forwarding = enabled and st["routingMode"] != "direct"
    groups = build_proxy_groups(proxies, settings=st)
    pinned = []
    password = router_password()
    users = [{"username": "router", "password": password}]
    if forwarding and st["routingMode"] in ("whitelist", "smart"):
        users.append({"username": "missing", "password": password})
        for target in groups[0]["proxies"]:
            username = route_user(target)
            users.append({"username": username, "password": password})
            # Avoid embedding a subscription name containing rule separators.
            dest = target
            if any(c in target for c in ",\r\n"):
                dest = "sp-" + username
                groups.append({"name": dest, "type": "select", "proxies": [target]})
            pinned.append(f"IN-USER,{username},{dest}")
    # The router owns BOTH public ports. The private proxy route requires a
    # local credential, so pointing a different application at 17897 cannot opt it in.
    listeners = [{"name": "wl-default", "type": "mixed", "port": wl_default_port, "listen": "127.0.0.1"}]
    if forwarding:
        listeners.append({"name": "wl-proxy", "type": "mixed", "port": wl_proxy_port,
                          "listen": "127.0.0.1", "udp": False,
                          "users": users})
    # Resolve mapped entrances independently of a VPN's virtual system resolver.
    # Keep the user's existing system DNS for direct traffic and intranet domains.
    proxy_dns = dns_list
    if mapped:
        proxy_dns = [d for d in dns_list if d.lower() not in ("system", "system://")] or DEFAULT_SETTINGS["dnsServers"]
    dns_cfg = {
        "enable": True,
        "enhanced-mode": "redir-host",
        "cache-algorithm": "arc",
        "ipv6": False,
        "proxy-server-nameserver": proxy_dns,
        "nameserver": dns_list,
        "direct-nameserver": dns_list,
        "direct-nameserver-follow-policy": True,
    }
    if bypass_suffixes:
        dns_cfg["nameserver-policy"] = {f"+.{dom}": dns_list for dom in bypass_suffixes}

    cfg = {
        "mixed-port": 0,
        "port": 0,
        "socks-port": 0,
        "redir-port": 0,
        "tproxy-port": 0,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "find-process-mode": "off",
        "tcp-concurrent": True,
        "unified-delay": True,
        "keep-alive-idle": 15,
        "keep-alive-interval": 15,
        "external-controller": urllib.parse.urlsplit(MIHOMO_API).netloc,
        "listeners": listeners,
        "tun": {"enable": False, "auto-route": False, "auto-detect-interface": False},
        "dns": dns_cfg,
        "geo-auto-update": False,
        "log-level": st.get("logLevel", "info"),
        "ipv6": False,
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": build_rules(apps, settings=st, custom_rules=crules, enabled=forwarding, pinned=pinned),
    }
    old_router = ROUTER_CFG.read_bytes() if ROUTER_CFG.is_file() else None
    old_cfg = RUNTIME_CFG.read_text(encoding="utf-8") if RUNTIME_CFG.is_file() else None
    saved_choice = None
    if hot_reload:
        for grp in (MAIN_GROUP, LEGACY_MAIN_GROUP):
            try:
                qgroup = urllib.parse.quote(grp, safe="")
                _, raw = mihomo_req("GET", f"/proxies/{qgroup}", timeout=2)
                choice = json.loads(raw.decode("utf-8")).get("now")
                if choice:
                    saved_choice = LEGACY_GROUP_ALIAS.get(choice, choice)
                    break
            except Exception:
                pass

    # Recovery can start a new core at any point. Publish only a complete,
    # validated file, and keep the last good runtime intact on check errors.
    candidate = RUNTIME_CFG.with_suffix(".pending.yaml")
    published = False
    try:
        candidate.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(candidate, 0o600)
        check = subprocess.run(
            [MIHOMO_BIN, "-t", "-d", str(DATA_DIR), "-f", str(candidate)],
            capture_output=True, text=True, timeout=10,
        )
        if check.returncode != 0:
            raise RuntimeError("Mihomo 配置校验失败，已拒绝写入不兼容的节点或规则")
        os.replace(candidate, RUNTIME_CFG)
        published = True

        if hot_reload:
            try:
                mihomo_req("PUT", "/configs?force=true", {"path": str(RUNTIME_CFG)}, timeout=8)
            except Exception as exc:
                raise RuntimeError("内核未确认加载配置") from exc
            if saved_choice and saved_choice in cfg["proxy-groups"][0]["proxies"]:
                qgroup = urllib.parse.quote(MAIN_GROUP, safe="")
                mihomo_req("PUT", f"/proxies/{qgroup}", {"name": saved_choice}, timeout=4)

        write_router_config(apps, st, forwarding)
        if hot_reload:
            notify_router_reload()
            if close_connections:
                mihomo_req("DELETE", "/connections", timeout=3)
            refresh_selection((active_id, st["testUrl"], st["testTimeout"],
                               hashlib.sha256(json.dumps(proxies, sort_keys=True).encode()).digest()))
    except Exception:
        if published and old_cfg is not None:
            candidate.write_text(old_cfg, encoding="utf-8")
            os.chmod(candidate, 0o600)
            os.replace(candidate, RUNTIME_CFG)
        if old_router is not None and ROUTER_CFG.read_bytes() != old_router:
            temp = ROUTER_CFG.with_suffix(".tmp")
            temp.write_bytes(old_router)
            os.replace(temp, ROUTER_CFG)
            if hot_reload:
                notify_router_reload()
        raise
    finally:
        candidate.unlink(missing_ok=True)


def upsert_profile(name, source_type, nodes, url="", user_agent="", use_proxy=False, profile_id=None, activate=True, hot_reload=True, userinfo=None):
    ensure_dirs()
    with CONFIG_LOCK:
        idx = load_profile_index()
        profiles = idx.get("profiles", [])
        target = None
        if profile_id:
            target = next((p for p in profiles if p["id"] == profile_id), None)

        if not target:
            pid = uuid.uuid4().hex[:10]
            target = {"id": pid}
            profiles.append(target)

        target["name"] = name.strip() or "未命名配置"
        target["sourceType"] = source_type
        if url:
            target["url"] = url.strip()
        target["userAgent"] = user_agent
        target["useProxy"] = bool(use_proxy)
        target["updatedAt"] = now_iso()
        target["nodeCount"] = len(nodes)
        if isinstance(userinfo, dict) and userinfo:
            target["userinfo"] = userinfo

        nodes_path = PROFILES_DIR / f"{target['id']}.nodes.json"
        nodes_path.write_text(json.dumps(nodes, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(nodes_path, 0o600)

        if activate or not idx.get("activeProfileId"):
            idx["activeProfileId"] = target["id"]
        idx["profiles"] = profiles
        save_profile_index(idx)
        rebuild_runtime_yaml(hot_reload=hot_reload, close_connections=(hot_reload and activate))
        return target["id"]


def fetch_subscription_url(url, user_agent="clash-verge/v2.5.10", use_proxy=False):
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("订阅链接必须以 http:// 或 https:// 开头")
    headers = {"Accept": "*/*"}
    if user_agent:
        headers["User-Agent"] = user_agent
    req = urllib.request.Request(url.strip(), headers=headers)
    if use_proxy:
        st = load_settings()
        if not MASTER_ENABLED or st["routingMode"] == "direct":
            raise ValueError("请先开启系统代理，或取消订阅的代理下载选项")
        port, _ = compute_internal_ports(st["mixedPort"], st["cliPort"])
        proxy_url = f"http://router:{router_password()}@127.0.0.1:{port}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    else:
        opener = OPENER
    with opener.open(req, timeout=15) as resp:
        raw = resp.read(5_000_001)
        userinfo = parse_subscription_userinfo(resp.headers.get("Subscription-Userinfo"))
    if len(raw) > 5_000_000 or not raw:
        raise ValueError("订阅返回内容为空或体积超出限制")
    return raw, userinfo


def list_physical_network_services():
    try:
        res = subprocess.run(["/usr/sbin/networksetup", "-listnetworkserviceorder"], capture_output=True, text=True, timeout=5)
        out = res.stdout if res.returncode == 0 else ""
    except Exception:
        return []
    services = []
    pending_svc = None
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("(*)"):
            pending_svc = None
            continue
        m_svc = re.match(r"^\(\d+\)\s+(.+)$", s)
        if m_svc:
            pending_svc = m_svc.group(1).strip()
            continue
        m_dev = re.match(r"^\(Hardware Port:.*?,\s*Device:\s*(.*?)\)$", s)
        if m_dev and pending_svc:
            dev = m_dev.group(1).strip()
            if dev and not dev.startswith("utun"):
                services.append((pending_svc, dev))
            pending_svc = None
    return services


def detect_active_network_service():
    services = list_physical_network_services()
    if not services:
        return DEFAULT_NET_SERVICE
    try:
        route = subprocess.run(["/sbin/route", "-n", "get", "default"], capture_output=True, text=True, timeout=3)
        if route.returncode == 0:
            m = re.search(r"^\s*interface:\s*(\S+)", route.stdout, re.MULTILINE)
            if m:
                iface = m.group(1).strip()
                matched = next((svc for svc, dev in services if dev == iface), None)
                if matched:
                    return matched
    except Exception:
        pass
    for svc, dev in services:
        if dev.startswith("en"):
            try:
                ip = subprocess.run(["/usr/sbin/ipconfig", "getifaddr", dev], capture_output=True, text=True, timeout=2)
                if ip.returncode == 0 and ip.stdout.strip():
                    return svc
            except Exception:
                pass
    for svc, _ in services:
        if svc == DEFAULT_NET_SERVICE:
            return svc
    return services[0][0]


def _query_proxy_dict(flag, service):
    res = subprocess.run(["/usr/sbin/networksetup", flag, service], capture_output=True, text=True, timeout=5)
    return dict((k.strip(), v.strip()) for line in res.stdout.splitlines() if ":" in line for k, v in [line.split(":", 1)])


def _owns_proxy(proxy_dict, expected_port):
    return (
        proxy_dict.get("Enabled") == "Yes"
        and proxy_dict.get("Server") == "127.0.0.1"
        and proxy_dict.get("Port") == expected_port
    )


def _network_proxy_status():
    st = load_settings()
    expected_port = str(int(st["mixedPort"]))
    svc = detect_active_network_service()
    w = _query_proxy_dict("-getwebproxy", svc)
    s = _query_proxy_dict("-getsecurewebproxy", svc)
    k = _query_proxy_dict("-getsocksfirewallproxy", svc)
    on = _owns_proxy(w, expected_port) and _owns_proxy(s, expected_port)
    socks_on = _owns_proxy(k, expected_port)
    return {"enabled": on and socks_on, "socksEnabled": socks_on, "service": svc, "server": w.get("Server", ""), "port": w.get("Port", ""), "expectedPort": expected_port}


def get_sysproxy_status():
    with CONFIG_LOCK:
        status = _network_proxy_status()
        status["enabled"] = MASTER_ENABLED and status["enabled"]
        return status


def _networksetup(*args):
    proc = subprocess.run(["/usr/sbin/networksetup", *args], capture_output=True, text=True, timeout=8)
    if proc.returncode:
        raise RuntimeError((proc.stderr or proc.stdout or "无法更改系统代理").strip())


def _set_network_proxy(enabled, st):
    port = str(st["mixedPort"])
    active = detect_active_network_service()
    kinds = ("webproxy", "securewebproxy", "socksfirewallproxy")
    if enabled:
        for kind in kinds:
            _networksetup("-set" + kind, active, HOST, port)
        _networksetup("-setproxybypassdomains", active, *(st["bypassDomains"] or DEFAULT_BYPASS_DOMAINS))
        if not _network_proxy_status()["enabled"]:
            raise RuntimeError("macOS 尚未确认 HTTP、HTTPS 和 SOCKS 三项系统代理均已开启")
    else:
        # Never switch off another client's proxies, even on a partially shared service.
        for svc in dict.fromkeys([active, *(v for v, _ in list_physical_network_services())]):
            for kind in kinds:
                flag = "-get" + kind
                if _owns_proxy(_query_proxy_dict(flag, svc), port):
                    _networksetup("-set" + kind + "state", svc, "off")
                    if _owns_proxy(_query_proxy_dict(flag, svc), port):
                        raise RuntimeError(f"{svc} 的 {kind} 尚未关闭")


def _disable_forwarding(st):
    global MASTER_ENABLED
    MASTER_ENABLED = False
    # Revoke in the router first, including idle CONNECT/SOCKS tunnels. The
    # core is also reset, so a stale explicit proxy never gets a second path.
    try:
        write_router_config(load_whitelist(), st, False)
        notify_router_reload()
    finally:
        try:
            rebuild_runtime_yaml(close_connections=True, enabled=False)
        except Exception:
            mihomo_req("PATCH", "/configs", {"mode": "direct"}, timeout=3)
            mihomo_req("DELETE", "/connections", timeout=3)
            raise


def set_sysproxy(enabled):
    global MASTER_ENABLED
    with CONFIG_LOCK:
        st = load_settings()
        if enabled:
            try:
                _set_network_proxy(True, st)
                rebuild_runtime_yaml(close_connections=True, enabled=True)
                MASTER_ENABLED = True
                save_settings(dict(st, systemProxyEnabled=True))
            except Exception:
                try:
                    _disable_forwarding(st)
                finally:
                    _set_network_proxy(False, st)
                raise
        else:
            try:
                _disable_forwarding(st)
            finally:
                save_settings(dict(st, systemProxyEnabled=False))
                _set_network_proxy(False, st)
        return get_sysproxy_status()


def resume_backend():
    """A replacement panel must never claim system proxy settings on startup."""
    global MASTER_ENABLED
    with CONFIG_LOCK:
        st = load_settings()
        resume = bool(st.get("systemProxyEnabled")) and _network_proxy_status()["enabled"]
        if resume:
            # Verify the stored policy and resynchronize any interrupted edit.
            rebuild_runtime_yaml(enabled=True)
            MASTER_ENABLED = True
            reconcile_sysproxy()
        else:
            try:
                _disable_forwarding(st)
            finally:
                save_settings(dict(st, systemProxyEnabled=False))
                _set_network_proxy(False, st)


def reconcile_sysproxy():
    # Triggered by the native SystemConfiguration observer, including switches
    # between Wi-Fi and Ethernet or a manual change in System Settings.
    with CONFIG_LOCK:
        if MASTER_ENABLED and not _network_proxy_status()["enabled"]:
            return set_sysproxy(False)
        return get_sysproxy_status()


def apply_whitelist(apps, routes=None, profile_id=None):
    with CONFIG_LOCK:
        if not isinstance(apps, list) or len(apps) > 512:
            raise ValueError("白名单最多支持 512 个应用")
        for app in apps:
            if not is_valid_app_path(app):
                raise ValueError(f"非法或不存在的应用路径: {app}")
        clean = list(dict.fromkeys(apps))
        key = profile_key()
        if profile_id is not None and profile_id != key:
            raise ValueError("当前订阅已变化，请刷新后再保存")
        bindings = read_bindings()
        previous_routes = bindings.get(key, {})
        updated = dict(previous_routes)
        if routes is not None:
            if not isinstance(routes, dict):
                raise ValueError("应用节点格式错误")
            catalog = set(route_catalog())
            for path in clean:
                target = routes.get(path)
                if target in (None, ""):
                    updated.pop(path, None)
                elif isinstance(target, str) and (target in catalog or previous_routes.get(path) == target):
                    updated[path] = target
                else:
                    raise ValueError("指定节点不在当前订阅中，请重新选择")
        if updated:
            bindings[key] = updated
        else:
            bindings.pop(key, None)
        # No core reload is needed: both ports share the same C policy. The
        # router atomically invalidates the old generation on a policy change.
        previous = load_whitelist()
        st = load_settings()
        enabled = MASTER_ENABLED and st["routingMode"] != "direct"
        write_router_config(clean, st, enabled, updated)
        try:
            notify_router_reload()
            tmp = WL_PATH.with_suffix(".tmp")
            tmp.write_text(json.dumps({"apps": clean, "routesByProfile": bindings}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.chmod(tmp, 0o600)
            os.replace(tmp, WL_PATH)
            refresh_selection()
        except Exception:
            write_router_config(previous, st, enabled, previous_routes)
            notify_router_reload()
            raise
        return clean


def apply_settings(payload):
    with CONFIG_LOCK:
        old = load_settings()
        merged = dict(old)
        for key in DEFAULT_SETTINGS:
            if key != "favorites" and key in payload:
                merged[key] = payload[key]
        if int(merged["mixedPort"]) == int(merged["cliPort"]):
            raise ValueError("系统代理端口与终端代理端口不能相同")
        updated = normalize_settings(merged)
        network_changed = any(old[k] != updated[k] for k in ("mixedPort", "bypassDomains"))
        active = MASTER_ENABLED and _network_proxy_status()["enabled"]
        reconfigure = network_changed and active
        if MASTER_ENABLED and not active:
            set_sysproxy(False)
            old["systemProxyEnabled"] = updated["systemProxyEnabled"] = False
        if reconfigure and old["mixedPort"] != updated["mixedPort"]:
            _set_network_proxy(False, old)
        try:
            saved = save_settings(updated)
            reset = any(old[k] != saved[k] for k in ("routingMode", "mixedPort", "cliPort", "allowLan"))
            rebuild_runtime_yaml(close_connections=reset or bool(payload.get("closeConnections")))
            if reconfigure:
                _set_network_proxy(True, saved)
            return saved
        except Exception:
            save_settings(old)
            rebuild_runtime_yaml(close_connections=True)
            if reconfigure:
                _set_network_proxy(True, old)
            raise


def parse_log_line(raw_line):
    line = raw_line.lstrip("\x00").strip()
    if not line:
        return None
    m = re.match(r'^time="([^"]+)"\s+level=([a-zA-Z]+)\s+msg="(.*)"$', line)
    if m:
        ts, lvl, msg = m.groups()
        msg = msg.replace('\\"', '"')
        return {"time": ts[11:19] if len(ts) >= 19 else ts, "fullTime": ts, "level": lvl.lower(), "msg": msg}
    return {"time": "", "fullTime": "", "level": "info", "msg": line}


def read_mihomo_logs(level="", search="", limit=300):
    st = load_settings()
    # The writer holds an exclusive flock on the same inode while rotating.
    # Read at most 512 KiB, spanning the boundary even for split UTF-8 lines.
    max_bytes = 512 * 1024
    previous = MIHOMO_LOG_PATH.with_suffix(".log.1")
    fsize, data = 0, b""
    if MIHOMO_LOG_PATH.is_file():
        with MIHOMO_LOG_PATH.open("rb") as current:
            fcntl.flock(current, fcntl.LOCK_SH)
            fsize = current.seek(0, os.SEEK_END)
            current.seek(max(0, fsize - max_bytes))
            data = current.read(max_bytes)
            if previous.is_file() and not previous.is_symlink():
                with previous.open("rb") as old:
                    old_size = old.seek(0, os.SEEK_END)
                    fsize += old_size
                    remaining = max_bytes - len(data)
                    if remaining:
                        old.seek(max(0, old_size - remaining))
                        data = old.read(remaining) + data
    if fsize > max_bytes:
        data = data.partition(b"\n")[2]
    lines = data.decode("utf-8", errors="replace").splitlines()
    lvl_filter = level.strip().lower()
    q_filter = search.strip().lower()
    entries = []
    for raw in lines:
        parsed = parse_log_line(raw)
        if not parsed:
            continue
        if lvl_filter and parsed["level"] != lvl_filter:
            continue
        if q_filter and q_filter not in parsed["msg"].lower() and q_filter not in parsed["level"]:
            continue
        entries.append(parsed)
    return {
        "entries": entries[-max(1, min(limit, 1000)):],
        "totalLines": len(entries),
        "fileSize": fsize,
        "logLevel": st.get("logLevel", "info"),
    }


def clear_mihomo_logs():
    fd = os.open(MIHOMO_LOG_PATH, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as current:
        fcntl.flock(current, fcntl.LOCK_EX)
        MIHOMO_LOG_PATH.with_suffix(".log.1").unlink(missing_ok=True)
        os.ftruncate(current.fileno(), 0)
        os.fchmod(current.fileno(), 0o600)


def app_search_dirs():
    return [Path("/Applications"), Path.home() / "Applications", Path("/System/Applications"),
            Path("/System/Applications/Utilities"), Path("/Applications/Utilities")]


def is_valid_app_path(path_str):
    if not isinstance(path_str, str) or any(ch in path_str for ch in "\r\n\0"):
        return False
    p = Path(path_str)
    allowed_parents = {d.resolve() for d in app_search_dirs() if d.is_dir()}
    return (p.is_absolute() and ".." not in p.parts and p.suffix == ".app" and p.is_dir()
            and p.parent.resolve() in allowed_parents)


def list_installed_apps():
    apps = []
    seen_paths = set()
    candidates = []
    for base in app_search_dirs():
        if base.is_dir():
            for p in base.glob("*.app"):
                if p.is_dir() and str(p) not in seen_paths:
                    seen_paths.add(str(p))
                    candidates.append(p)
    for p in sorted(candidates, key=lambda x: x.name.lower()):
        apps.append({"path": str(p), "name": p.stem, "vpnWarning": p.name in VPN_APPS})
    selected = load_whitelist()
    fp_raw = "\n".join(a["path"] for a in apps) + "\n---\n" + "\n".join(selected)
    fingerprint = hashlib.sha1(fp_raw.encode("utf-8")).hexdigest()[:16]
    return apps, selected, fingerprint


ICON_LOCK = threading.Lock()


def get_app_icon_png(app_name):
    if not app_name or "/" in app_name or "\\" in app_name or ".." in app_name:
        return None
    app_dir = next((d / f"{app_name}.app" for d in app_search_dirs() if (d / f"{app_name}.app").is_dir()), None)
    if app_dir is None:
        return None
    cache_dir = DATA_DIR / "icon-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cache_dir, 0o700)
    safe_key = re.sub(r"[^A-Za-z0-9._\-\u4e00-\u9fff]", "_", app_name)
    out_png = cache_dir / f"{safe_key}.png"
    plist_path = app_dir / "Contents" / "Info.plist"
    cache_fresh = False
    if out_png.is_file() and out_png.stat().st_size > 0:
        cache_fresh = (not plist_path.is_file()) or (out_png.stat().st_mtime >= plist_path.stat().st_mtime)
    if cache_fresh:
        return out_png.read_bytes()

    with ICON_LOCK:
        if out_png.is_file() and out_png.stat().st_size > 0:
            if (not plist_path.is_file()) or (out_png.stat().st_mtime >= plist_path.stat().st_mtime):
                return out_png.read_bytes()
        res_dir = app_dir / "Contents" / "Resources"
        icns_path = None
        if plist_path.is_file():
            try:
                info = plistlib.loads(plist_path.read_bytes())
                icon_file = str(info.get("CFBundleIconFile") or "").strip()
                if icon_file:
                    if not icon_file.lower().endswith(".icns"):
                        icon_file += ".icns"
                    cand = res_dir / icon_file
                    if cand.is_file():
                        icns_path = cand
            except Exception:
                pass
        if icns_path is None and res_dir.is_dir():
            candidates = sorted(res_dir.glob("*.icns"))
            if candidates:
                icns_path = candidates[0]
        if icns_path is None:
            return None
        proc = subprocess.run(
            ["/usr/bin/sips", "-s", "format", "png", "-z", "64", "64", str(icns_path), "--out", str(out_png)],
            capture_output=True,
            timeout=8,
        )
        if proc.returncode == 0 and out_png.is_file() and out_png.stat().st_size > 0:
            os.chmod(out_png, 0o600)
            return out_png.read_bytes()
        return None


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json_body(self):
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def proxy_mihomo(self, method):
        target_path = self.path[len("/api/mihomo"):]
        if not (target_path.startswith("/proxies") or target_path.startswith("/connections") or target_path.startswith("/version")):
            self.send_json(403, {"error": "forbidden"})
            return
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(length) if length > 0 else None
        headers = {"Content-Type": self.headers.get("Content-Type") or "application/json"} if body is not None else {}
        req = urllib.request.Request(MIHOMO_API + target_path, data=body, headers=headers, method=method)
        path = urllib.parse.urlsplit(target_path).path
        delay_req = method == "GET" and path.startswith("/proxies/") and path.endswith("/delay")
        name = urllib.parse.unquote(path[len("/proxies/"):-len("/delay")]) if delay_req else ""
        # A queued request for an old subscription must not probe a namesake
        # in the new one. Check again after I/O before attributing the sample.
        revision = self.headers.get("X-SplitProxy-Revision")
        if delay_req:
            with CONFIG_LOCK:
                current = PROBE_REVISION
            revision = revision or current
            if revision != current:
                self.send_json(409, {"error": "测速配置已变化"})
                return

        def sample(value):
            if not name:
                return True
            with CONFIG_LOCK:
                if revision == PROBE_REVISION:
                    RANKING.record(name, value)
                    return True
            self.send_json(409, {"error": "测速配置已变化"})
            return False

        try:
            with OPENER.open(req, timeout=18 if delay_req else 10) as resp:
                resp_body = resp.read()
                if delay_req and not sample(json.loads(resp_body).get("delay", 0)):
                    return
                if method == "PUT" and urllib.parse.unquote(path) == "/proxies/" + MAIN_GROUP:
                    with CONFIG_LOCK:
                        refresh_selection()
                    try:
                        disconnect_default()
                    except (OSError, ValueError):
                        pass
                if method == "GET" and target_path.startswith("/connections") and resp.status == 200 and resp_body:
                    try:
                        data = json.loads(resp_body.decode("utf-8"))
                        conns = data.get("connections") if isinstance(data, dict) else None
                        if isinstance(conns, list) and conns:
                            st = load_settings()
                            cli_port = int(st.get("cliPort", 7898))
                            wl_proxy_port, _ = compute_internal_ports(int(st.get("mixedPort", 7897)), cli_port)
                            rmap = query_router_conns()
                            for c in conns:
                                if not isinstance(c, dict):
                                    continue
                                meta = c.get("metadata")
                                if not isinstance(meta, dict):
                                    continue
                                src_ip = meta.get("sourceIP")
                                src_port = str(meta.get("sourcePort") or "")
                                info = rmap.get(src_port) if src_ip in ("127.0.0.1", "::1") else None
                                if isinstance(info, dict):
                                    meta["app"] = info.get("app", "")
                                    meta["routeReason"] = info.get("reason", "")
                                    if not meta.get("process") and info.get("process"):
                                        meta["process"] = info["process"]
                                    if not meta.get("processPath") and info.get("processPath"):
                                        meta["processPath"] = info["processPath"]
                                    if c.get("rule") == "InPort" and str(c.get("rulePayload") or "") == str(wl_proxy_port):
                                        c["rule"] = "AppWhitelist"
                                        c["rulePayload"] = info.get("app") or info.get("process") or ""
                            resp_body = json.dumps(data, ensure_ascii=False).encode("utf-8")
                    except Exception:
                        pass
                self.send_response(resp.status)
                self.send_header("Content-Type", resp.headers.get("Content-Type") or "application/json")
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                if resp_body:
                    self.wfile.write(resp_body)
        except urllib.error.HTTPError as err:
            if err.code not in (404, 502) and not sample(0):
                return
            err_body = err.read()
            self.send_response(err.code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(err_body)))
            self.end_headers()
            if err_body:
                self.wfile.write(err_body)
        except (BrokenPipeError, ConnectionResetError):
            # The WebView cancelled its request. Never record a second sample.
            return
        except Exception as exc:
            # A controller outage must not demote every node in the batch.
            self.send_json(502, {"error": str(exc)})

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        if path in ("/", "/index.html"):
            data = UI_HTML.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
        elif path == "/api/apps":
            self.send_json(200, app_snapshot())
        elif path == "/api/selection":
            self.send_json(200, selection_status())
        elif path == "/api/routes/recent":
            self.send_json(200, {"entries": recent_routes()})
        elif path == "/api/app-icon":
            app_name = (qs.get("name") or [""])[0]
            png = get_app_icon_png(app_name)
            if png:
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(png)))
                self.send_header("Cache-Control", "public, max-age=86400")
                self.end_headers()
                self.wfile.write(png)
            else:
                self.send_json(404, {"error": "icon not found"})
        elif path == "/api/sysproxy":
            self.send_json(200, {"sysproxy": get_sysproxy_status()})
        elif path == "/api/settings":
            self.send_json(200, {
                "settings": load_settings(),
                "lanIps": get_lan_ips(),
                "sysproxy": get_sysproxy_status(),
                "dataDir": str(DATA_DIR),
            })
        elif path == "/api/rules":
            st = load_settings()
            self.send_json(200, {
                "rules": load_custom_rules(),
                "routingMode": st.get("routingMode", "whitelist"),
                "builtinDirect": [
                    "localhost / *.local",
                    "127.0.0.0/8, ::1/128 (回环地址)",
                    "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (私有网络)",
                    "100.64.0.0/10, fc00::/7 (共享与本地地址)",
                ],
                "bypassDirect": extract_custom_bypass_domains(st.get("bypassDomains") or []),
            })
        elif path == "/api/logs":
            level = (qs.get("level") or [""])[0]
            q = (qs.get("q") or [""])[0]
            try:
                limit = int((qs.get("limit") or ["300"])[0])
            except (TypeError, ValueError):
                limit = 300
            self.send_json(200, read_mihomo_logs(level=level, search=q, limit=limit))
        elif path == "/api/backup/export":
            backup = {
                "version": 1,
                "exportedAt": now_iso(),
                "settings": load_settings(),
                "whitelist": load_whitelist(),
                "routesByProfile": read_bindings(),
                "customRules": load_custom_rules(),
                "profilesMeta": safe_profile_list(load_profile_index()),
            }
            body = (json.dumps(backup, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="splitproxy-backup.json"')
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/profiles":
            self.send_json(200, safe_profile_list(load_profile_index()))
        elif path == "/api/profiles/hosts":
            try:
                self.send_json(200, profile_hosts((qs.get("id") or [""])[0]))
            except (ValueError, OSError):
                self.send_json(400, {"error": "无法读取该配置的映射"})
        elif path == "/api/profiles/shadowrocket-subs":
            try:
                self.send_json(200, {"subs": list_shadowrocket_subs()})
            except Exception as exc:
                self.send_json(200, {"subs": [], "error": str(exc)})
        elif path.startswith("/api/mihomo/"):
            self.proxy_mihomo("GET")
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        try:
            if self.path == "/api/apps":
                payload = self.read_json_body()
                clean_apps = apply_whitelist(payload.get("apps"), payload.get("routes"), payload.get("profileId"))
                self.send_json(200, {"ok": True, "apps": clean_apps, "routes": current_routes(), "count": len(clean_apps),
                                     "sysproxy": get_sysproxy_status()})

            elif self.path == "/api/sysproxy":
                payload = self.read_json_body()
                enabled = payload.get("enabled")
                if not isinstance(enabled, bool):
                    raise ValueError("开关值必须为布尔值")
                self.send_json(200, {"ok": True, "sysproxy": set_sysproxy(enabled)})

            elif self.path == "/api/sysproxy/reconcile":
                self.read_json_body()
                self.send_json(200, {"ok": True, "sysproxy": reconcile_sysproxy()})

            elif self.path == "/api/mode":
                payload = self.read_json_body()
                mode = str(payload.get("mode") or "").strip().lower()
                if mode not in VALID_MODES:
                    raise ValueError(f"不支持的代理模式: {mode}")
                saved = apply_settings({"routingMode": mode})
                self.send_json(200, {"ok": True, "routingMode": saved["routingMode"], "settings": saved})

            elif self.path == "/api/settings":
                payload = self.read_json_body()
                if not isinstance(payload, dict):
                    raise ValueError("设置格式无效")
                saved = apply_settings(payload)
                self.send_json(200, {"ok": True, "settings": saved, "lanIps": get_lan_ips(), "sysproxy": get_sysproxy_status()})

            elif self.path == "/api/favorites":
                payload = self.read_json_body()
                name = str(payload.get("name") or "").strip()
                if not name:
                    raise ValueError("节点名称不能为空")
                with CONFIG_LOCK:
                    cur = load_settings()
                    favs = list(cur.get("favorites") or [])
                    if "starred" in payload:
                        starred = bool(payload["starred"])
                    else:
                        starred = name not in favs
                    if starred and name not in favs:
                        favs.append(name)
                    elif not starred and name in favs:
                        favs.remove(name)
                    cur["favorites"] = favs
                    saved = save_settings(cur)
                self.send_json(200, {"ok": True, "favorites": saved["favorites"]})

            elif self.path == "/api/rules":
                payload = self.read_json_body()
                action = str(payload.get("action") or "add").strip().lower()
                with CONFIG_LOCK:
                    rules = load_custom_rules()
                    if action == "add":
                        rtype, val, target = validate_custom_rule(payload.get("type"), payload.get("value"), payload.get("target"))
                        rid = uuid.uuid4().hex[:8]
                        rules.insert(0, {
                            "id": rid,
                            "type": rtype,
                            "value": val,
                            "target": target,
                            "enabled": True,
                            "note": str(payload.get("note") or "").strip()[:60],
                            "createdAt": now_iso(),
                        })
                    elif action == "toggle":
                        rid = str(payload.get("id") or "")
                        found = False
                        for r in rules:
                            if r.get("id") == rid:
                                r["enabled"] = bool(payload.get("enabled", not r.get("enabled", True)))
                                found = True
                                break
                        if not found:
                            raise ValueError("找不到指定规则")
                    elif action == "delete":
                        rid = str(payload.get("id") or "")
                        new_rules = [r for r in rules if r.get("id") != rid]
                        if len(new_rules) == len(rules):
                            raise ValueError("找不到指定规则")
                        rules = new_rules
                    else:
                        raise ValueError("不支持的规则操作")
                    save_custom_rules(rules)
                    rebuild_runtime_yaml(hot_reload=True, close_connections=True)
                self.send_json(200, {"ok": True, "rules": rules})

            elif self.path == "/api/logs/clear":
                clear_mihomo_logs()
                self.send_json(200, {"ok": True})

            elif self.path == "/api/profiles/hosts":
                if self.headers.get_content_type() != "application/json":
                    raise ValueError("请使用 JSON 提交映射")
                if int(self.headers.get("Content-Length", "0")) > 2_097_152:
                    raise ValueError("映射文件过大")
                payload = self.read_json_body()
                if not isinstance(payload, dict) or not isinstance(payload.get("content"), str):
                    raise ValueError("缺少映射文本")
                result = profile_hosts(str(payload.get("id") or ""), payload["content"])
                self.send_json(200, {"ok": True, **result})

            elif self.path == "/api/profiles/import-url":
                payload = self.read_json_body()
                url = str(payload.get("url") or "").strip()
                name = str(payload.get("name") or "").strip() or (urllib.parse.urlsplit(url).hostname or "订阅配置")
                ua = str(payload.get("userAgent") or "clash-verge/v2.5.10")
                use_proxy = bool(payload.get("useProxy", False))
                raw, userinfo = fetch_subscription_url(url, user_agent=ua, use_proxy=use_proxy)
                nodes = parse_subscription_bytes(raw)
                pid = upsert_profile(name, "url", nodes, url=url, user_agent=ua, use_proxy=use_proxy, activate=True, userinfo=userinfo)
                self.send_json(200, {"ok": True, "id": pid, "nodeCount": len(nodes), **safe_profile_list(load_profile_index())})

            elif self.path == "/api/profiles/import-text":
                payload = self.read_json_body()
                name = str(payload.get("name") or "").strip() or f"导入配置 {now_iso()[11:16]}"
                content = str(payload.get("content") or "")
                if not content.strip():
                    raise ValueError("配置内容不能为空")
                nodes = parse_subscription_bytes(content.encode("utf-8"))
                pid = upsert_profile(name, "file_or_text", nodes, activate=True)
                self.send_json(200, {"ok": True, "id": pid, "nodeCount": len(nodes), **safe_profile_list(load_profile_index())})

            elif self.path == "/api/profiles/import-shadowrocket":
                payload = self.read_json_body()
                sub_title = str(payload.get("subTitle") or "").strip()
                if not sub_title:
                    raise ValueError("请选择要导入的 Shadowrocket 订阅")
                nodes = extract_shadowrocket_nodes(sub_title)
                if not nodes:
                    raise ValueError(f"Shadowrocket 订阅 {sub_title} 中没有可转换的节点")
                with CONFIG_LOCK:
                    idx = load_profile_index()
                    existing = next((p for p in idx.get("profiles", []) if p.get("sourceType") == "shadowrocket" and p.get("name") == sub_title), None)
                pid = upsert_profile(
                    sub_title,
                    "shadowrocket",
                    nodes,
                    profile_id=existing["id"] if existing else None,
                    activate=True,
                )
                self.send_json(200, {"ok": True, "id": pid, "nodeCount": len(nodes), **safe_profile_list(load_profile_index())})

            elif self.path == "/api/profiles/activate":
                payload = self.read_json_body()
                pid = str(payload.get("id") or "")
                with CONFIG_LOCK:
                    idx = load_profile_index()
                    if not any(p["id"] == pid for p in idx.get("profiles", [])):
                        raise ValueError("找不到指定配置")
                    idx["activeProfileId"] = pid
                    save_profile_index(idx)
                    rebuild_runtime_yaml(hot_reload=True, close_connections=True)
                self.send_json(200, {"ok": True, **safe_profile_list(load_profile_index())})

            elif self.path == "/api/profiles/update":
                payload = self.read_json_body()
                pid = str(payload.get("id") or "")
                idx = load_profile_index()
                target = next((p for p in idx.get("profiles", []) if p["id"] == pid), None)
                if not target:
                    raise ValueError("找不到指定配置")
                if target.get("sourceType") == "shadowrocket":
                    nodes = extract_shadowrocket_nodes(target["name"])
                    upsert_profile(target["name"], "shadowrocket", nodes, profile_id=pid, activate=(idx.get("activeProfileId") == pid))
                elif target.get("url"):
                    raw, userinfo = fetch_subscription_url(target["url"], user_agent=target.get("userAgent", ""), use_proxy=bool(target.get("useProxy", False)))
                    nodes = parse_subscription_bytes(raw)
                    upsert_profile(
                        target["name"],
                        "url",
                        nodes,
                        url=target["url"],
                        user_agent=target.get("userAgent", ""),
                        use_proxy=bool(target.get("useProxy", False)),
                        profile_id=pid,
                        activate=(idx.get("activeProfileId") == pid),
                        userinfo=userinfo,
                    )
                else:
                    raise ValueError("本地文件/文本配置不支持自动更新，请重新导入")
                self.send_json(200, {"ok": True, "nodeCount": len(nodes), **safe_profile_list(load_profile_index())})

            elif self.path == "/api/profiles/delete":
                payload = self.read_json_body()
                pid = str(payload.get("id") or "")
                with CONFIG_LOCK:
                    idx = load_profile_index()
                    profiles = idx.get("profiles", [])
                    if len(profiles) <= 1:
                        raise ValueError("至少需要保留一个配置")
                    new_profiles = [p for p in profiles if p["id"] != pid]
                    if len(new_profiles) == len(profiles):
                        raise ValueError("找不到指定配置")
                    was_active = idx.get("activeProfileId") == pid
                    idx["profiles"] = new_profiles
                    if was_active:
                        idx["activeProfileId"] = new_profiles[0]["id"]
                    save_profile_index(idx)
                    nf = PROFILES_DIR / f"{pid}.nodes.json"
                    if nf.exists():
                        nf.unlink()
                    if was_active:
                        rebuild_runtime_yaml(hot_reload=True, close_connections=True)
                self.send_json(200, {"ok": True, **safe_profile_list(load_profile_index())})

            elif self.path.startswith("/api/mihomo/"):
                self.proxy_mihomo("POST")
            else:
                self.send_json(404, {"error": "not found"})
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
        except urllib.error.HTTPError as exc:
            self.send_json(502, {"error": f"远端返回 HTTP {exc.code}"})
        except Exception as exc:
            self.send_json(500, {"error": str(exc)})

    def do_PUT(self):
        if self.path.startswith("/api/mihomo/"):
            self.proxy_mihomo("PUT")
        else:
            self.send_json(404, {"error": "not found"})

    def do_DELETE(self):
        if self.path.startswith("/api/mihomo/"):
            self.proxy_mihomo("DELETE")
        else:
            self.send_json(404, {"error": "not found"})


def auto_update_loop():
    while True:
        time.sleep(900)
        try:
            st = load_settings()
            hrs = int(st.get("autoUpdateHours") or 0)
            if hrs <= 0:
                continue
            cutoff = datetime.datetime.now() - datetime.timedelta(hours=hrs)
            idx = load_profile_index()
            active_id = idx.get("activeProfileId")
            for target in idx.get("profiles", []):
                updated_str = target.get("updatedAt") or ""
                should_update = True
                if updated_str:
                    try:
                        updated_dt = datetime.datetime.strptime(updated_str, "%Y-%m-%d %H:%M:%S")
                        should_update = updated_dt <= cutoff
                    except Exception:
                        should_update = True
                if not should_update:
                    continue
                pid = target["id"]
                if target.get("sourceType") == "shadowrocket":
                    nodes = extract_shadowrocket_nodes(target["name"])
                    if nodes:
                        upsert_profile(target["name"], "shadowrocket", nodes, profile_id=pid, activate=(active_id == pid), hot_reload=True)
                elif target.get("url"):
                    raw, userinfo = fetch_subscription_url(target["url"], user_agent=target.get("userAgent", ""), use_proxy=bool(target.get("useProxy", False)))
                    nodes = parse_subscription_bytes(raw)
                    if nodes:
                        upsert_profile(
                            target["name"],
                            "url",
                            nodes,
                            url=target["url"],
                            user_agent=target.get("userAgent", ""),
                            use_proxy=bool(target.get("useProxy", False)),
                            profile_id=pid,
                            activate=(active_id == pid),
                            hot_reload=True,
                            userinfo=userinfo,
                        )
        except Exception:
            pass


class Server(http.server.ThreadingHTTPServer):
    allow_reuse_address = True


def main():
    ensure_dirs()
    if "--init-only" in sys.argv:
        ROUTER_KEY.unlink(missing_ok=True)
        rebuild_runtime_yaml(hot_reload=False, enabled=False)
        return
    if "--seed-shadowrocket" in sys.argv:
        pos = sys.argv.index("--seed-shadowrocket")
        if pos + 1 < len(sys.argv):
            sub_title = sys.argv[pos + 1]
        else:
            subs = list_shadowrocket_subs()
            if not subs:
                raise RuntimeError("未检测到可导入的本地 Shadowrocket 订阅")
            sub_title = subs[0]["title"]
        nodes = extract_shadowrocket_nodes(sub_title)
        idx = load_profile_index()
        existing = next((p for p in idx.get("profiles", []) if p.get("sourceType") == "shadowrocket" and p.get("name") == sub_title), None)
        pid = upsert_profile(sub_title, "shadowrocket", nodes, profile_id=existing["id"] if existing else None, activate=True, hot_reload=False)
        print(f"Seeded profile '{sub_title}' (id={pid}, nodes={len(nodes)})")
        return

    if not RUNTIME_CFG.is_file():
        rebuild_runtime_yaml(hot_reload=False)
    if "--resume" in sys.argv:
        resume_backend()
    threading.Thread(target=auto_update_loop, daemon=True).start()
    threading.Thread(target=selection_loop, daemon=True).start()
    Server((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
