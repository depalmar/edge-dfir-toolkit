"""Synthetic firewall sessions for the traffic checks: python tests/make_traffic.py OUT.csv [sessions]

Benign traffic goes to external addresses too, and nothing in a row says which
activity made it: the answer key is returned (and printed), never written to
the log. External addresses are documentation ranges, except the one published
indicator a test reads from the repository itself.
"""
from __future__ import annotations

import csv
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

FIELDS = ["time_generated", "src_ip", "dst_ip", "dest_port", "app", "src_user", "action", "bytes_sent",
          "bytes_received", "session_id"]
T0 = datetime(2026, 10, 1, tzinfo=timezone.utc)
DAY = 86400
# what each planted activity is called -> (source, destination, port)
PLANTED = {
    "beacon": ("10.1.0.21", "203.0.113.50", 443),
    "beacon-pauses": ("10.1.0.22", "203.0.113.51", 443),
    "slow-upload": ("10.1.0.23", "203.0.113.52", 443),
    "dns-tunnel": ("10.1.0.24", "203.0.113.53", 53),
    "ssh-443": ("10.1.0.25", "203.0.113.54", 443),
}
SCANNER = "10.1.0.26"
TIME_SERVER = "198.51.100.123"   # benign and periodic: the honest false positive


def make(benign: int = 20000, seed: int = 1, jitter: float = 0.3) -> list[dict]:
    rng = random.Random(seed)
    rows: list[tuple[float, tuple, str, int, int]] = []

    def put(t: float, pair: tuple, app: str, out: int, inn: int) -> None:
        rows.append((t, pair, app, out, inn))

    web = [f"198.51.100.{i}" for i in range(1, 101)] + [f"192.0.2.{i}" for i in range(1, 101)]
    weights = [1 / (i + 1) for i in range(len(web))]
    for _ in range(benign):
        src, dst = f"10.1.0.{rng.randint(30, 129)}", rng.choices(web, weights)[0]
        hour = min(max(rng.gauss(13, 3), 0), 23.99)   # office hours
        t = rng.randint(0, 6) * DAY + hour * 3600
        if rng.random() < 0.15:
            put(t, (src, "198.51.100.53", 53), "dns", rng.randint(60, 180), rng.randint(80, 500))
        else:
            put(t, (src, dst, 443), "ssl", int(rng.lognormvariate(8, 1.2)), int(rng.lognormvariate(10.5, 1.5)))
    for i in range(180):                               # one busy person, one hour, 180 sites
        put(2 * DAY + 10 * 3600 + rng.uniform(0, 3500), ("10.1.0.130", web[i], 443), "ssl", 3000, 40000)
    for h in range(30, 60):                            # time sync, every 1024 s
        for k in range(200):
            put(h + k * 1024 + rng.uniform(-5, 5) + 10, (f"10.1.0.{h}", TIME_SERVER, 123), "ntp", 76, 76)

    t = 1000.0
    for _ in range(300):
        put(t, PLANTED["beacon"], "ssl", rng.randint(200, 400), rng.randint(200, 800))
        t += 300 * (1 + rng.uniform(-jitter, jitter))
    for day in range(5):                               # the laptop is off at night
        t = day * DAY + 9 * 3600
        while t < day * DAY + 17 * 3600:
            put(t, PLANTED["beacon-pauses"], "ssl", rng.randint(200, 400), rng.randint(200, 800))
            t += 600 * (1 + rng.uniform(-jitter, jitter))
    for _ in range(900):                               # 135 MB, never more than 0.2 MB at once
        put(rng.uniform(0, 7 * DAY), PLANTED["slow-upload"], "ssl", rng.randint(100_000, 200_000), rng.randint(500, 2000))
    for _ in range(400):
        put(rng.uniform(0, 7 * DAY), PLANTED["dns-tunnel"], "dns", rng.randint(500, 2500), rng.randint(100, 500))
    put(5000, PLANTED["ssh-443"], "ssh", 9000, 12000)
    for i in range(150):
        put(3 * DAY + i * 10, (SCANNER, f"10.2.0.{i + 1}", 445), "ms-ds-smb", 60, 0)

    rows.sort(key=lambda r: r[0])
    return [dict(zip(FIELDS, ((T0 + timedelta(seconds=t)).strftime("%Y-%m-%dT%H:%M:%SZ"), src, dst, port, app,
                              f"user{src.rsplit('.', 1)[1]}", "allow", out, inn, 1000 + n)))
            for n, (t, (src, dst, port), app, out, inn) in enumerate(rows)]


def write_csv(path: Path, rows: list[dict]) -> Path:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, FIELDS)
        w.writeheader()
        w.writerows(rows)
    return path


if __name__ == "__main__":
    made = make(int(sys.argv[2]) if len(sys.argv) > 2 else 20000)
    write_csv(Path(sys.argv[1]), made)
    print(f"{len(made)} sessions -> {sys.argv[1]}\nplanted:")
    for name, pair in PLANTED.items():
        print(f"  {name:<14} {pair[0]} -> {pair[1]}:{pair[2]}")
    print(f"  {'scan':<14} {SCANNER} -> 10.2.0.0/24:445")
