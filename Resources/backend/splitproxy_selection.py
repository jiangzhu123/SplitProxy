"""Automatic node selection. Pure ranking and scheduling, no network access."""
from collections import deque
import re
from statistics import median
from time import monotonic

REGIONS = (
    ("🇭🇰 香港 · 自动", ("🇭🇰", "香港", "HK", "Hong Kong")),
    ("🇸🇬 新加坡 · 自动", ("🇸🇬", "新加坡", "SG", "Singapore")),
    ("🇯🇵 日本 · 自动", ("🇯🇵", "日本", "JP", "Japan")),
    ("🇨🇳 台湾 · 自动", ("🇨🇳 台湾", "🇹🇼", "台湾", "TW", "Taiwan")),
    ("🇺🇸 美国 · 自动", ("🇺🇸", "美国", "US", "USA", "United States")),
    ("🇰🇷 韩国 · 自动", ("🇰🇷", "韩国", "KR", "Korea")),
    ("🇬🇧 英国 · 自动", ("🇬🇧", "英国", "GB", "UK", "United Kingdom")),
)
EXPIRY = 1800
WINDOW = 5
BATCH = 18


def region(name):
    for label, tags in REGIONS:
        for tag in tags:
            if tag.isascii():
                if re.search(r"(?<![a-z])" + re.escape(tag) + r"(?![a-z])", name, re.I):
                    return label
            elif tag in name:
                return label
    return ""


def pools(names, favorites):
    """Round-robin regions so a long run of one location cannot dominate cold start."""
    usable = [n for n in names if not any(tag in n for tag in
              ("剩余流量", "到期时间", "过期时间", "套餐到期", "流量重置", "订阅更新", "占位节点"))]
    buckets = {}
    for name in usable:
        buckets.setdefault(region(name), []).append(name)
    ordered = [x for x in favorites if x in usable]
    queues = [deque(v) for v in buckets.values()]
    while any(queues):
        ordered.extend(q.popleft() for q in queues if q)
    all_nodes = list(dict.fromkeys(ordered)) or list(names)
    return all_nodes, {key: buckets[key] for key, _ in REGIONS if key in buckets}


class Ranking:
    """Caller serializes access. Failed probes stay in the recent sample window."""
    def __init__(self, clock=monotonic):
        self.clock = clock
        self.history = {}

    def record(self, name, delay):
        self.history.setdefault(name, deque(maxlen=WINDOW)).append(
            (self.clock(), max(0, int(delay or 0))))

    def samples(self, name):
        since = self.clock() - EXPIRY
        return [(t, d) for t, d in self.history.get(name, ()) if t >= since]

    def stats(self, name):
        samples = self.samples(name)
        if not samples:
            return {}
        delays = [d for _, d in samples]
        good = [d for d in delays if d]
        fails = len(delays) - len(good)
        typical = median(good) if good else 0
        jitter = median(abs(d - typical) for d in good) if good else 0
        score = typical + jitter + 700 * fails / len(delays)
        return {"median": round(typical), "jitter": round(jitter), "failures": fails,
                "samples": len(samples), "latest": delays[-1], "score": round(score),
                "down": len(delays) >= 2 and not any(delays[-2:])}

    def plan(self, groups, current, favorites):
        # One budget across the global pool and all active per-application groups.
        # Oldest samples first. A few early slots go to current/favourite nodes.
        names = list(dict.fromkeys(n for nodes in groups.values() for n in nodes))
        latest = {n: (self.samples(n) or [(-1e12, 0)])[-1][0] for n in names}
        picks = list(dict.fromkeys(n for n in current.values() if n in latest))
        picks.extend(n for n in favorites if n in latest and n not in picks
                     and self.clock() - latest[n] > 150)
        priority = picks[:max(len(groups), 6)]
        for nodes in groups.values():
            if nodes:
                priority.append(min(nodes, key=latest.get))
        return list(dict.fromkeys(priority + sorted(names, key=latest.get)))[:BATCH]

    def best(self, candidates):
        choices = [(self.stats(name), name) for name in candidates]
        valid = [(s["score"], -s["samples"], n) for s, n in choices if s.get("latest")]
        return min(valid)[-1] if valid else None

    def choose(self, candidates, current, fallback=False):
        winner = self.best(candidates)
        if not winner or winner == current:
            return current
        old = self.stats(current)
        if old.get("down") or current not in candidates:
            return winner
        # A single timeout or a small lead must not move a healthy session.
        if fallback or not old.get("latest"):
            return current
        new = self.stats(winner)
        if new["samples"] - new["failures"] < 2:
            return current
        margin = max(40, old["score"] * 0.20)
        return winner if old["score"] - new["score"] >= margin else current
