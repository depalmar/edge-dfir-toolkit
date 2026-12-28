"""Traffic-log leads: exported firewall sessions, grouped by who talked to whom.

The Sigma rules read one log line at a time. Beaconing, uploads split over many
sessions and scanning only show when sessions are added up, so this module
streams traffic logs (CSV or TSV with a header, JSON lines, key=value syslog,
PAN-OS comma syslog) and judges each source, destination and port over the whole file.

What it reports are leads, never a verdict on a device or a host. Every check
says `hit`, `no-hit` or `not-evaluated`; a check whose columns are missing did
not run. The thresholds are this project's own inference, tested on synthetic
data only, and each one can be changed on the command line. Nothing is sent
anywhere: no lookups, no enrichment, no model.

Known limits:
- A beacon carried in one long session, or one that changes destination every
  time, has no interval to measure.
- Reaching many external hosts on a web, DNS or time port is ordinary use, so it is
  not reported as a scan.
- Repeated records of one session (start, interim, end) are merged by session
  id within a pair. Without a session id column they count as separate sessions.
- A timestamp without a zone is read as UTC. Intervals are unaffected; the clock
  times in the report are the log's own.
- Periodic is not malicious. Time sync, update checks and monitoring are
  periodic too, which is why each lead says how many sources use the destination.
"""
from __future__ import annotations

import csv
import gzip
import ipaddress
import itertools
import json
import re
import statistics
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Iterator

import yaml

from . import __version__
from .checks import excerpt
from .evidence import dump_json
from .offbox import _when_from_field
from .util import REPO_ROOT, sha256_file, utcnow

# Standard name -> names seen in exports. Compared lower-case with separators removed.
ALIASES: dict[str, tuple[str, ...]] = {
    "time": ("_time", "@timestamp", "timestamp", "time_generated", "generate time", "generated time", "receive time",
             "eventtime", "start time", "starttime", "datetime", "ts"),
    "src": ("src", "src_ip", "source_ip", "srcip", "source address", "source", "id.orig_h"),
    "dst": ("dst", "dst_ip", "dest_ip", "dstip", "destination_ip", "destination address", "dest", "destination",
            "id.resp_h"),
    "dport": ("dport", "dst_port", "dest_port", "dstport", "destination_port", "id.resp_p"),
    "bytes_out": ("bytes_sent", "bytes sent", "sentbyte", "sent_bytes", "bytes_out", "orig_bytes"),
    "bytes_in": ("bytes_received", "bytes received", "rcvdbyte", "received_bytes", "bytes_in", "resp_bytes"),
    "app": ("app", "application", "app_name"),
    "user": ("user", "src_user", "source_user", "source user", "srcuser", "users"),
    "action": ("action",),
    "session": ("session_id", "sessionid", "session id", "session"),
    "type": ("type", "log_type"),
}
REQUIRED = ("time", "src", "dst")
INTERNAL = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
            "fc00::/7", "fe80::/10", "::1/128")
NOT_A_HOST = ("224.0.0.0/4", "255.255.255.255/32", "0.0.0.0/32", "ff00::/8", "::/128")
# Application names that belong on fixed ports. Only names that mean one protocol.
APP_PORTS = {"dns": {53}, "ssh": {22}, "ftp": {20, 21}, "telnet": {23}, "ms-rdp": {3389}, "rdp": {3389}}

# Records of these log types describe a session the traffic log already has, or no session at all.
OTHER_LOGS = {"threat", "utm", "event", "system", "config", "globalprotect", "userid", "decryption", "hipmatch",
              "authentication", "auth", "iptag", "correlation", "audit"}
# One host reaches hundreds of external addresses on these in an ordinary hour.
COMMON_OUT = {53, 80, 123, 443}

SAME_SESSION = 6 * 3600.0   # firewalls reuse session ids; past this a repeated id is a new session
LONG_GAP = 3.0         # an interval over 3 medians is a pause (sleep, reboot), not part of the rhythm
KEEP_SHARE = 0.8       # ... and at least this share of the intervals must be left
MAX_BAD = 0.2          # more unreadable rows than this and the file is reported as an evidence gap
MAX_LEADS = 50         # shown in the report; the JSON has them all


@dataclass
class Limits:
    min_sessions: int = 20       # sessions in a pair before its rhythm is measured
    max_cv: float = 0.35         # standard deviation / mean of the intervals
    min_interval: float = 5.0    # seconds; faster than this is a busy application, not a beacon
    upload_mb: float = 100.0     # total sent by a pair over the file
    upload_ratio: float = 5.0    # ... and sent / received
    dns_bytes: float = 300.0     # mean bytes sent per DNS session
    fanout: int = 100            # distinct destinations on one port, or ports on one destination, in an hour


@dataclass
class Pair:
    n: int = 0
    times: list[float] = field(default_factory=list)
    out: int = 0
    inn: int = 0
    apps: Counter = field(default_factory=Counter)
    users: Counter = field(default_factory=Counter)
    actions: Counter = field(default_factory=Counter)
    sessions: dict[str, tuple[int, int, float]] = field(default_factory=dict)


CHECKS = {
    "indicator": ("Address published as an indicator", ()),
    "periodic": ("Sessions at regular intervals", ()),
    "upload": ("Far more sent than received", ("bytes_out", "bytes_in")),
    "dns-volume": ("Large DNS sessions", ("bytes_out",)),
    "app-port": ("Application on a port it does not use", ("app", "dport")),
    "fan-out": ("One source reaching many hosts or ports in an hour", ("dport",)),
}


# --------------------------------------------------------------------------- reading
def _norm(name: str) -> str:
    return re.sub(r"[\s_\-]+", "", name.strip().strip('"\ufeff').lower())


_LOOKUP = {std: [_norm(a) for a in al] for std, al in ALIASES.items()}
_ZONE = re.compile(r"(:\d{2}(?:\.\d+)?[+-]\d{2})(\d{2})$")   # +0000, which Python 3.10 does not read
_KV = re.compile(r'([A-Za-z_][\w.\-]*)=("(?:[^"\\]|\\.)*"|[^\s"]*)')


def column_map(names: Iterable[str], own: dict[str, str] | None = None) -> dict[str, str]:
    """Standard name -> this file's column. The operator's --map wins over the aliases."""
    have: dict[str, str] = {}
    for n in names:
        have.setdefault(_norm(n), n)
    out = {}
    for std, al in _LOOKUP.items():
        hit = next((have[a] for a in al if a in have), None)
        if hit is not None:
            out[std] = hit
    for std, col in (own or {}).items():
        if std not in ALIASES:
            raise ValueError(f"--map: unknown field {std!r} (one of {', '.join(ALIASES)})")
        if _norm(col) not in have:
            raise ValueError(f"--map: no column named {col!r}")
        out[std] = have[_norm(col)]
    return out


def _open(path: Path):
    with open(path, "rb") as fh:
        op = gzip.open if fh.read(2) == b"\x1f\x8b" else open
    with op(path, "rb") as fh:
        enc = "utf-16" if fh.read(2) in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return op(path, "rt", encoding=enc, errors="replace", newline="")


def _kv(line: str) -> dict[str, str]:
    r = {k: v[1:-1] if v[:1] == '"' else v for k, v in _KV.findall(line)}
    if "date" in r and "time" in r:   # the device's local clock, split over two fields
        r["time"] = f"{r['date']}T{r['time']}{r.get('tz', '')}"
    return r


# PAN-OS traffic syslog has no header. Position of each field in the order the vendor documents under
# "Traffic Log Fields" (PAN-OS 10.1); a custom log format has its own order and is not read.
_PANOS = re.compile(r"^[^,]*,\d{4}/\d\d/\d\d \d\d:\d\d:\d\d,[^,]*,[A-Z][A-Z0-9-]+,")
_PANOS_AT = {"time": 6, "src": 7, "dst": 8, "user": 12, "app": 14, "session": 22, "dport": 25, "action": 30,
             "bytes_out": 32, "bytes_in": 33}


def _panos_rows(lines: Iterable[str]) -> Iterator[dict[str, Any]]:
    for f in csv.reader(ln for ln in lines if ln.strip()):
        if len(f) > 3 and f[3] != "TRAFFIC":
            yield {"type": f[3]}
        else:
            yield {"type": f[3], **{k: f[i] for k, i in _PANOS_AT.items()}} if len(f) > 33 else {}


def _until_broken(rows: Iterator[dict[str, Any]], problems: list[str]) -> Iterator[dict[str, Any]]:
    """A cut-off or corrupt file still holds evidence: use what can be read, and say where it stopped."""
    try:
        yield from rows
    except (EOFError, OSError, zlib.error, csv.Error) as e:
        problems.append(f"reading stopped early ({type(e).__name__}: {e}); the rest of the file was not seen")


def _json_rows(lines: Iterable[str]) -> Iterator[dict[str, Any]]:
    for ln in lines:
        if ln.strip():
            try:
                r = json.loads(ln)
            except ValueError:
                r = None
            yield r if isinstance(r, dict) else {}


def read_rows(path: Path) -> tuple[str, Iterator[dict[str, Any]]]:
    """(format, rows). An unreadable line is an empty row, so it is counted and not lost."""
    first = ""
    try:
        fh = _open(path)
        for first in fh:
            if first.strip():
                break
    except (EOFError, zlib.error) as e:
        raise ValueError(f"{path.name}: cannot be read ({e})") from e
    if not first.strip():
        raise ValueError(f"{path.name}: empty file")
    lines = itertools.chain([first], fh)
    if first.lstrip().startswith("{"):
        return "jsonl", _json_rows(lines)
    if first.lstrip().startswith("["):
        raise ValueError(f"{path.name}: a JSON array; export JSON lines (one object per line) instead")
    if _PANOS.match(first):
        return "panos-syslog", _panos_rows(lines)
    delim = max("\t,;|", key=first.count)
    if first.count(delim):
        header = next(csv.reader([first], delimiter=delim))
        if {"src", "dst"} <= column_map(header).keys() or not _KV.search(first):
            return "csv", csv.DictReader(lines, delimiter=delim)
    if len(_KV.findall(first)) >= 3:
        return "key=value", (_kv(ln) for ln in lines if ln.strip())
    raise ValueError(f"{path.name}: not CSV with a header, JSON lines, key=value or PAN-OS syslog")


def _int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        try:
            return int(float(str(v).replace(",", "")))
        except (ValueError, OverflowError):
            return None


def _epoch(v: Any) -> float | None:
    s = str(v).strip()
    if s.isdigit() and len(s) in (16, 19):   # microseconds, nanoseconds
        return int(s) / 10 ** (len(s) - 10)
    try:
        dt = datetime.fromisoformat(_ZONE.sub(r"\1:\2", s.replace("/", "-").replace("Z", "+00:00")))
    except ValueError:
        got = _when_from_field(v)
        if got[0] is None or not got[2]:
            return None
        dt = got[0]
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()


def networks(values: Iterable[str]) -> list[Any]:
    return [ipaddress.ip_network(v.strip(), strict=False) for v in values]


def load_known_good(path: Path) -> list[Any]:
    """One address or CIDR per line; # starts a comment."""
    text = (ln.split("#", 1)[0].strip() for ln in path.read_text(encoding="utf-8").splitlines())
    return networks(v for v in text if v)


def published_addresses(ioc_dir: Path | None = None) -> dict[str, list[str]]:
    """IPv4 and IPv6 indicators from artifacts/intel/iocs, with where each came from."""
    out: dict[str, list[str]] = defaultdict(list)
    for p in sorted((ioc_dir or REPO_ROOT / "artifacts" / "intel" / "iocs").glob("EDGE-IOC-*.yml")):
        s = yaml.safe_load(p.read_text(encoding="utf-8"))
        for i in s.get("indicators") or []:
            if i.get("type") in ("ipv4", "ipv6"):
                out[str(ipaddress.ip_address(i["value"]))].append(
                    f"{s['id']} ({s['publisher']}, {s['published']}; {i.get('role', 'role not stated')})")
    return dict(out)


# --------------------------------------------------------------------------- judging
def rhythm(times: list[float], lim: Limits) -> dict[str, Any] | None:
    """Mean interval and its spread, once long pauses are set aside. None when it cannot be measured."""
    t = sorted(set(times))
    if len(t) < lim.min_sessions:
        return None
    gaps = [b - a for a, b in zip(t, t[1:])]
    med = statistics.median(gaps)
    kept = [g for g in gaps if g <= LONG_GAP * med]
    if len(kept) < KEEP_SHARE * len(gaps) or len(kept) < 2:
        return None
    mean = statistics.fmean(kept)
    return {"interval_s": round(mean, 1), "cv": round(statistics.pstdev(kept) / mean, 3), "pauses": len(gaps) - len(kept)}


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def analyze_traffic(files: list[Path], own_map: dict[str, str] | None = None, internal: list[str] | None = None,
                    known_good: list[Any] | None = None, limits: Limits | None = None,
                    ioc_dir: Path | None = None) -> dict[str, Any]:
    lim = limits or Limits()
    inside = networks(list(INTERNAL) + list(internal or []))
    skip, good = networks(NOT_A_HOST), list(known_good or [])
    published = published_addresses(ioc_dir)

    @lru_cache(maxsize=1 << 18)
    def side(ip: str) -> tuple[str, str] | None:
        try:
            a = ipaddress.ip_address(ip.strip())
        except ValueError:
            return None
        if any(a in n for n in good):
            return str(a), "known-good"
        if any(a in n for n in skip):
            return str(a), "not-a-host"
        return str(a), "internal" if any(a in n for n in inside) else "external"

    pairs: dict[tuple[str, str, int | None], Pair] = defaultdict(Pair)
    hosts: dict[tuple[str, int, int], set[str]] = defaultdict(set)
    ports: dict[tuple[str, int, str], set[int]] = defaultdict(set)
    sources: dict[str, set[str]] = defaultdict(set)
    kind: dict[str, str] = {}
    inputs, gaps, seen_cols = [], [], set()
    dropped: Counter = Counter()
    lo, hi = float("inf"), float("-inf")

    hashes: dict[str, str] = {}
    for path in files:
        digest = sha256_file(path)
        if digest in hashes:
            gaps.append(f"{path.name}: identical to {hashes[digest]}, so it was not counted again")
            continue
        hashes[digest] = path.name
        fmt, rows = read_rows(path)
        problems: list[str] = []
        cols: dict[str, str] | None = None
        n = bad = other = 0
        # key=value and JSON records do not all carry the same fields, so map each new set of names once
        maps: dict[tuple[str, ...], dict[str, str]] = {}
        found: set[str] = set()
        for r in _until_broken(rows, problems):
            n += 1
            if fmt == "csv":
                if cols is None:
                    cols = column_map([c for c in r if c], own_map)
            else:
                names = tuple(r)
                if names not in maps:
                    try:
                        maps[names] = column_map(names, own_map)
                    except ValueError:
                        if own_map and set(own_map) - ALIASES.keys():
                            raise
                        maps[names] = column_map(names)
                cols = maps[names]
            found |= cols.keys()
            if "type" in cols and str(r[cols["type"]]).lower() in OTHER_LOGS:
                other += 1
                continue
            if any(c not in cols for c in REQUIRED):
                bad += 1
                continue
            t, s, d = _epoch(r[cols["time"]]), side(str(r[cols["src"]])), side(str(r[cols["dst"]]))
            if t is None or s is None or d is None:
                bad += 1
                continue
            lo, hi = min(lo, t), max(hi, t)
            if "known-good" in (s[1], d[1]) or "not-a-host" in (s[1], d[1]):
                dropped["known-good" if "known-good" in (s[1], d[1]) else "not-a-host"] += 1
                continue

            def get(name: str) -> Any:
                return r.get(cols[name]) if name in cols else None

            src, dst, port = s[0], d[0], _int(get("dport"))
            kind[src], kind[dst] = s[1], d[1]
            sources[dst].add(src)
            p = pairs[(src, dst, port)]
            o, i = _int(get("bytes_out")) or 0, _int(get("bytes_in")) or 0
            sid = get("session")
            old = p.sessions.get(str(sid)) if sid not in (None, "", "0", 0) else None
            # a later record of the same session
            if old is not None and o >= old[0] and i >= old[1] and abs(t - old[2]) <= SAME_SESSION:
                p.out, p.inn = p.out + o - old[0], p.inn + i - old[1]
                p.sessions[str(sid)] = (o, i, t)
                continue
            if sid not in (None, "", "0", 0):
                p.sessions[str(sid)] = (o, i, t)
            p.n, p.out, p.inn = p.n + 1, p.out + o, p.inn + i
            p.times.append(t)
            for name, c in (("app", p.apps), ("user", p.users), ("action", p.actions)):
                v = get(name)
                if v not in (None, ""):
                    c[str(v)] += 1
            if port is not None:
                hour = int(t // 3600)
                if not (d[1] == "external" and port in COMMON_OUT):
                    hosts[(src, hour, port)].add(dst)
                ports[(src, hour, dst)].add(port)
        missing = [c for c in REQUIRED if c not in found]
        if missing and other < n:
            raise ValueError(f"{path.name}: no column for {', '.join(missing)}; name it with --map {missing[0]}=COLUMN")
        gaps += [f"{path.name}: {x}" for x in problems]
        if n and other == n:
            gaps.append(f"{path.name}: no traffic records, only other log types")
        if bad > MAX_BAD * max(n, 1):
            gaps.append(f"{path.name}: {bad} of {n} rows had no readable time, source or destination")
        seen_cols |= found
        inputs.append({"file": path.name, "sha256": digest, "format": fmt, "rows": n, "unreadable": bad,
                       "other_log_types": other,
                       "columns_missing": sorted(set(ALIASES) - found - {"type"})})

    hits: dict[tuple[str, str, int | None], list[dict[str, str]]] = defaultdict(list)
    counted: Counter = Counter()

    def add(key: tuple[str, str, int | None], check: str, detail: str) -> None:
        hits[key].append({"check": check, "detail": detail})
        counted[check] += 1

    # A beacon that changes port has no rhythm on any one of them, so also look at the two hosts together.
    together: dict[tuple[str, str], list[tuple[str, str, int | None]]] = defaultdict(list)
    for key in pairs:
        if kind[key[1]] == "external":
            together[key[:2]].append(key)

    measured = 0
    dns_seen = 0
    for key, p in pairs.items():
        src, dst, port = key
        for ip in (src, dst):
            for ref in published.get(ip, []):
                add(key, "indicator", f"{ip} is in {ref}")
        dns = port == 53 or any(a.lower() == "dns" for a in p.apps)
        if kind[dst] == "external":
            m = rhythm(p.times, lim)
            if m:
                measured += 1
                if m["cv"] <= lim.max_cv and m["interval_s"] >= lim.min_interval:
                    pause = f", {m['pauses']} longer pause(s) set aside" if m["pauses"] else ""
                    add(key, "periodic", f"{p.n} sessions about every {m['interval_s']} s "
                                         f"(spread/mean {m['cv']}{pause})")
            if p.out >= lim.upload_mb * 1e6 and p.out >= lim.upload_ratio * max(p.inn, 1):
                add(key, "upload", f"{p.out / 1e6:.1f} MB sent, {p.inn / 1e6:.1f} MB received over {p.n} session(s)")
            if dns:
                dns_seen += 1
                if p.n >= lim.min_sessions and p.out / p.n >= lim.dns_bytes:
                    add(key, "dns-volume", f"{p.out / p.n:.0f} bytes sent per DNS session on average, {p.n} sessions")
        for a in p.apps:
            want = APP_PORTS.get(a.lower())
            if want and port is not None and port not in want:
                add(key, "app-port", f"{a} on port {port}, usually {'/'.join(map(str, sorted(want)))}")

    for keys in together.values():
        if len(keys) < 2 or any(r["check"] == "periodic" for k in keys for r in hits.get(k, [])):
            continue
        m = rhythm([t for k in keys for t in pairs[k].times], lim)
        if m:
            measured += 1
            if m["cv"] <= lim.max_cv and m["interval_s"] >= lim.min_interval:
                top = max(keys, key=lambda k: pairs[k].n)
                add(top, "periodic", f"{sum(pairs[k].n for k in keys)} sessions about every {m['interval_s']} s across "
                                     f"{len(keys)} ports (spread/mean {m['cv']})")

    scans: list[dict[str, Any]] = []
    best: dict[tuple[str, str], tuple[int, int, str]] = {}
    for (src, hour, port), ds in hosts.items():
        if len(ds) >= lim.fanout and len(ds) > best.get((src, f"port {port}"), (0,))[0]:
            best[(src, f"port {port}")] = (len(ds), hour, "hosts")
    for (src, hour, dst), ps in ports.items():
        if len(ps) >= lim.fanout and len(ps) > best.get((src, dst), (0,))[0]:
            best[(src, dst)] = (len(ps), hour, "ports")
    for (src, on), (count, hour, what) in sorted(best.items(), key=lambda x: -x[1][0]):
        scans.append({"src": src, "from": kind[src], "on": on, "count": count, "of": what, "hour": _iso(hour * 3600)})
    scans.sort(key=lambda x: x["from"] != "internal")   # the internet scans everyone; an inside source is the lead
    counted["fan-out"] = len(scans)

    leads = []
    for key, rs in hits.items():
        p = pairs[key]
        leads.append({"src": key[0], "dst": key[1], "port": key[2], "reasons": rs, "sessions": p.n,
                      "sources_using_destination": len(sources[key[1]]),
                      "first": _iso(min(p.times)), "last": _iso(max(p.times)), "bytes_out": p.out, "bytes_in": p.inn,
                      "apps": [a for a, _ in p.apps.most_common(3)], "users": [u for u, _ in p.users.most_common(3)],
                      "actions": dict(p.actions)})
    leads.sort(key=lambda x: (-len({r["check"] for r in x["reasons"]}), x["sources_using_destination"],
                              -x["sessions"], x["src"], x["dst"], x["port"] or 0))

    checks = []
    for cid, (title, needs) in CHECKS.items():
        lack = [c for c in needs if c not in seen_cols]
        why = None
        if not pairs:
            why = "no usable sessions"
        elif lack:
            why = f"no column for {', '.join(lack)}"
        elif cid == "indicator" and not published:
            why = "no indicator files found"
        elif cid == "periodic" and not measured:
            why = f"no external pair has {lim.min_sessions} sessions with a measurable rhythm"
        elif cid == "dns-volume" and not dns_seen:
            why = "no DNS sessions to an external address"
        status = "hit" if counted[cid] else "not-evaluated" if why else "no-hit"
        checks.append({"id": cid, "title": title, "status": status, "hits": counted[cid],
                       **({"reason": why} if status == "not-evaluated" else {})})
    if any("session" in i["columns_missing"] for i in inputs):
        gaps.append("no session id column in at least one file: start, interim and end records count as separate sessions")
    return {"tool": f"edgetriage {__version__}", "generated": utcnow(), "inputs": inputs,
            "window": [_iso(lo), _iso(hi)] if hi >= lo else None, "limits": vars(lim), "pairs": len(pairs),
            "result": "LEADS" if leads or scans else "NO-INDICATORS-FOUND",
            "excluded_rows": dict(dropped), "checks": checks, "leads": leads, "scans": scans, "evidence_gaps": gaps}


# --------------------------------------------------------------------------- report
def _md(v: Any) -> str:
    """Log content is hostile input: printable, and unable to break the table or carry markup."""
    s = excerpt(str(v), 120)
    return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", s)


def _actions(a: dict[str, int]) -> str:
    """What the firewall did: a blocked beacon still means an infected host, but nothing got out."""
    return ", ".join(f"{_md(k)} {v}" for k, v in sorted(a.items(), key=lambda x: -x[1])[:3]) or "not logged"


def report_md(out: dict[str, Any]) -> str:
    w = out["window"]
    L = ["# Traffic leads", "", f"**{out['result']}** - {len(out['leads'])} pair(s) and {len(out['scans'])} scan(s) "
         f"to review, from {sum(i['rows'] for i in out['inputs'])} rows" + (f", {w[0]} to {w[1]}." if w else "."), "",
         "These are leads, not findings of compromise, and no leads does not mean no compromise. The thresholds are "
         "this project's inference and have been tested on synthetic data only.", "",
         "## Checks", "", "| Check | Result | Notes |", "|---|---|---|"]
    for c in out["checks"]:
        L.append(f"| {c['title']} | {c['status']} | {_md(c.get('reason') or (str(c['hits']) + ' hit(s)'))} |")
    if out["leads"]:
        L += ["", "## Pairs", "", "Most independent reasons first, then the destinations fewest sources use.", "",
              "| Source | Destination | Port | Why | Action | Sources using it | User | First - last |",
              "|---|---|---|---|---|---|---|---|"]
        for x in out["leads"][:MAX_LEADS]:
            L.append(f"| {x['src']} | {x['dst']} | {x['port'] if x['port'] is not None else '-'} | "
                     f"{'; '.join(_md(r['detail']) for r in x['reasons'])} | {_actions(x['actions'])} | "
                     f"{x['sources_using_destination']} | "
                     f"{', '.join(map(_md, x['users'])) or '-'} | {x['first']} - {x['last']} |")
        if len(out["leads"]) > MAX_LEADS:
            L.append(f"\n{len(out['leads']) - MAX_LEADS} more in traffic.json.")
    if out["scans"]:
        L += ["", "## Scans", "", "Sources inside the network first. Scans from outside are usually background noise.", "",
              "| Source | From | Reached | On | Busiest hour |", "|---|---|---|---|---|"]
        L += [f"| {s['src']} | {s['from']} | {s['count']} {s['of']} | {s['on']} | {s['hour']} |" for s in out["scans"][:MAX_LEADS]]
    L += ["", "## Evidence gaps", ""]
    L += [f"- {_md(g)}" for g in out["evidence_gaps"]] or ["- None recorded for these files."]
    if out["excluded_rows"]:
        L.append("- Rows left out: " + ", ".join(f"{v} {k}" for k, v in sorted(out["excluded_rows"].items())))
    L += ["", "## Inputs", ""]
    L += [f"- {_md(i['file'])}: {i['rows']} rows, {i['unreadable']} unreadable, "
          f"{i['other_log_types']} of other log types, {i['format']}, sha256 `{i['sha256']}`"
          for i in out["inputs"]]
    return "\n".join(L) + "\n"


def write_report(out: dict[str, Any], folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    dump_json(folder / "traffic.json", out)
    (folder / "traffic.md").write_text(report_md(out), encoding="utf-8")
