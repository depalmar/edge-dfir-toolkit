"""Traffic-log leads: judged per pair over the whole file. A check without its columns
is not evaluated, a benign periodic service is a labelled lead, and nothing is 'clean'."""
from __future__ import annotations

import gzip
import json
import random
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from edgetriage import traffic  # noqa: E402
from edgetriage.cli import main  # noqa: E402
from edgetriage.traffic import Limits, analyze_traffic, load_known_good, report_md, rhythm  # noqa: E402
from make_traffic import FIELDS, PLANTED, SCANNER, TIME_SERVER, make, write_csv  # noqa: E402


@pytest.fixture(scope="module")
def rows():
    return make()


@pytest.fixture(scope="module")
def out(rows, tmp_path_factory):
    return analyze_traffic([write_csv(tmp_path_factory.mktemp("t") / "s.csv", rows)])


def _why(out, pair):
    return {r["check"] for x in out["leads"] if (x["src"], x["dst"], x["port"]) == pair for r in x["reasons"]}


def _state(out, cid):
    return next(c for c in out["checks"] if c["id"] == cid)


def _row(**kw):
    return {**dict(zip(FIELDS, ("2026-10-01T00:00:00Z", "10.0.0.5", "203.0.113.9", 443, "ssl", "u", "allow", 1, 1, 1))), **kw}


def test_every_planted_activity_is_a_lead(out):
    assert "periodic" in _why(out, PLANTED["beacon"])
    assert "periodic" in _why(out, PLANTED["beacon-pauses"])
    assert "upload" in _why(out, PLANTED["slow-upload"])
    assert "dns-volume" in _why(out, PLANTED["dns-tunnel"])
    assert "app-port" in _why(out, PLANTED["ssh-443"])
    assert [(s["src"], s["count"], s["of"]) for s in out["scans"]] == [(SCANNER, 150, "hosts")]


def test_the_only_benign_leads_are_the_time_server_and_they_say_how_common_it_is(out):
    extra = [x for x in out["leads"] if (x["src"], x["dst"], x["port"]) not in PLANTED.values()]
    assert {x["dst"] for x in extra} == {TIME_SERVER}
    assert all(x["sources_using_destination"] == 30 for x in extra)
    first = [x["dst"] for x in out["leads"][:len(PLANTED)]]
    assert TIME_SERVER not in first   # rare destinations sort above common ones


def test_known_good_rows_are_left_out_and_counted(rows, tmp_path):
    kg = tmp_path / "kg.txt"
    kg.write_text(f"# time\n{TIME_SERVER}  # ntp\n")
    o = analyze_traffic([write_csv(tmp_path / "s.csv", rows)], known_good=load_known_good(kg))
    assert len(o["leads"]) == len(PLANTED) and o["excluded_rows"]["known-good"] == 6000


@pytest.mark.parametrize("jitter", [0, 0.1, 0.3, 0.5])
def test_jitter_does_not_hide_a_beacon(jitter):
    rng, t, ts = random.Random(3), 0.0, []
    for _ in range(200):
        ts.append(t)
        t += 60 * (1 + rng.uniform(-jitter, jitter))
    assert rhythm(ts, Limits())["cv"] <= Limits.max_cv


def test_random_arrivals_are_not_a_beacon():
    for seed in range(50):
        rng, t, ts = random.Random(seed), 0.0, []
        for _ in range(100):
            ts.append(t)
            t += rng.expovariate(1 / 60)
        m = rhythm(ts, Limits())
        assert m is None or m["cv"] > Limits.max_cv


def test_missing_columns_are_not_evaluated_never_passed(rows, tmp_path):
    p = tmp_path / "s.jsonl"
    keep = ("time_generated", "src_ip", "dst_ip")
    p.write_text("\n".join(json.dumps({k: r[k] for k in keep}) for r in rows[:500]))
    o = analyze_traffic([p])
    for cid in ("upload", "dns-volume", "app-port", "fan-out"):
        assert _state(o, cid)["status"] == "not-evaluated" and "no column" in _state(o, cid)["reason"]
    assert any("session id" in g for g in o["evidence_gaps"])


def test_too_few_sessions_is_not_evaluated_and_never_called_clean(tmp_path):
    o = analyze_traffic([write_csv(tmp_path / "s.csv", [_row()])])
    assert _state(o, "periodic")["status"] == "not-evaluated"
    assert o["result"] == "NO-INDICATORS-FOUND"
    assert "clean" not in report_md(o).lower()


def test_key_value_syslog_with_a_split_clock(tmp_path):
    p = tmp_path / "fw.log"
    p.write_text("\n".join(
        f'<189>date=2026-10-01 time={h:02d}:{m:02d}:00 tz="+0000" type="traffic" srcip=10.0.0.5 srcport=5{h:02d}{m:02d} '
        f'dstip=203.0.113.9 dstport=8443 action="accept" sentbyte=300 rcvdbyte=200 sessionid={h * 60 + m + 1}'
        for h in range(3) for m in range(0, 60, 5)))
    o = analyze_traffic([p])
    assert o["inputs"][0]["format"] == "key=value" and o["inputs"][0]["unreadable"] == 0
    assert _why(o, ("10.0.0.5", "203.0.113.9", 8443)) == {"periodic"}
    assert o["window"][0] == "2026-10-01T00:00:00Z"


def test_display_name_headers_and_slash_dates(tmp_path):
    p = tmp_path / "gui.csv"
    p.write_text("Receive Time,Source address,Destination address,Destination Port,Application,Bytes Sent,Bytes Received\n"
                 "2026/10/01 00:00:00,10.0.0.5,203.0.113.9,443,ssl,200000000,100\n")
    assert _why(analyze_traffic([p]), ("10.0.0.5", "203.0.113.9", 443)) == {"upload"}


def test_interim_records_of_one_session_are_counted_once(tmp_path):
    rs = [_row(time_generated=f"2026-10-01T{h:02d}:00:00Z", bytes_sent=(h + 1) * 10_000_000, session_id=77) for h in range(9)]
    o = analyze_traffic([write_csv(tmp_path / "s.csv", rs)])   # 90 MB in all; adding the records up gives 450 MB
    assert not o["leads"]
    o = analyze_traffic([write_csv(tmp_path / "s.csv", rs)], limits=Limits(upload_mb=90))
    assert o["leads"][0]["sessions"] == 1 and o["leads"][0]["bytes_out"] == 90_000_000


def test_published_indicator_is_named_with_its_source(tmp_path):
    ip, refs = next(iter(traffic.published_addresses().items()))
    o = analyze_traffic([write_csv(tmp_path / "s.csv", [_row(dst_ip=ip)])])
    assert refs[0] in o["leads"][0]["reasons"][0]["detail"]


def test_own_public_range_is_internal(rows, tmp_path):
    o = analyze_traffic([write_csv(tmp_path / "s.csv", rows)], internal=["203.0.113.0/24"])
    assert not _why(o, PLANTED["beacon"])


def test_map_names_a_column_and_refuses_unknown_ones(tmp_path):
    p = tmp_path / "s.csv"
    p.write_text("_time,ClientAddr,dst\n2026-10-01T00:00:00Z,10.0.0.5,203.0.113.9\n")
    with pytest.raises(ValueError, match="no column for src"):
        analyze_traffic([p])
    assert analyze_traffic([p], own_map={"src": "ClientAddr"})["pairs"] == 1
    for bad in ({"src": "Nope"}, {"colour": "dst"}):
        with pytest.raises(ValueError, match="--map"):
            analyze_traffic([p], own_map=bad)


def test_unreadable_rows_become_a_gap(tmp_path):
    p = tmp_path / "s.jsonl"
    p.write_text('{"ts":"2026-10-01T00:00:00Z","src":"10.0.0.5","dst":"203.0.113.9"}\nnot json\n{"ts":"x","src":"y","dst":"z"}\n')
    o = analyze_traffic([p])
    assert o["inputs"][0]["unreadable"] == 2 and any("2 of 3 rows" in g for g in o["evidence_gaps"])


def test_log_content_cannot_carry_markup_into_the_report(tmp_path):
    r = _row(src_user="<img src=x>|[a](b)\x1b[31m", bytes_sent=200_000_000)
    md = report_md(analyze_traffic([write_csv(tmp_path / "s.csv", [r])]))
    assert "<img" not in md.replace("\\<img", "") and "\x1b" not in md and "\\|" in md


def test_command_writes_the_report_and_opens_no_connection(rows, tmp_path, monkeypatch, capsys):
    def refuse(*a, **k):
        raise AssertionError("network used")
    monkeypatch.setattr(socket, "socket", refuse)
    p = write_csv(tmp_path / "s.csv", rows)
    assert main(["traffic", str(p), "--output", str(tmp_path / "r")]) == 0
    assert "LEADS" in capsys.readouterr().out
    assert json.loads((tmp_path / "r" / "traffic.json").read_text())["leads"]
    assert main(["traffic", str(tmp_path / "missing.csv")]) == 2


def _at(i, **kw):
    return _row(time_generated=f"2026-10-01T{i // 60:02d}:{i % 60:02d}:00Z", session_id=i + 1, **kw)


def test_ordinary_browsing_is_not_a_scan_but_an_unusual_port_is(tmp_path):
    def scans(port):
        rs = [_row(dst_ip=f"203.0.113.{i}", dest_port=port, session_id=i) for i in range(1, 201)]
        return analyze_traffic([write_csv(tmp_path / "s.csv", rs)])["scans"]
    assert not scans(443)
    assert scans(22)[0]["count"] == 200


def test_scans_from_inside_come_before_louder_ones_from_outside(tmp_path):
    rs = [_row(src_ip="198.51.100.7", dst_ip=f"10.9.{i // 250}.{i % 250 + 1}", dest_port=22, session_id=i + 1) for i in range(400)]
    rs += [_row(src_ip="10.0.0.5", dst_ip=f"10.8.0.{i + 1}", dest_port=445, session_id=9000 + i) for i in range(120)]
    o = analyze_traffic([write_csv(tmp_path / "s.csv", rs)])
    assert [(s["src"], s["from"]) for s in o["scans"]] == [("10.0.0.5", "internal"), ("198.51.100.7", "external")]


def test_a_beacon_that_changes_port_is_found_once(tmp_path):
    rng = random.Random(5)
    o = analyze_traffic([write_csv(tmp_path / "s.csv", [_at(i, dest_port=rng.choice([443, 8443, 8080, 4443])) for i in range(120)])])
    assert len(o["leads"]) == 1 and "across 4 ports" in o["leads"][0]["reasons"][0]["detail"]


def test_the_report_says_whether_the_firewall_blocked_it(tmp_path):
    o = analyze_traffic([write_csv(tmp_path / "s.csv", [_at(i, action="deny") for i in range(60)])])
    assert "| deny 60 |" in report_md(o)


def test_the_same_file_twice_is_counted_once(tmp_path):
    rs = [_at(i) for i in range(60)]
    o = analyze_traffic([write_csv(tmp_path / "a.csv", rs), write_csv(tmp_path / "b.csv", rs)])
    assert o["leads"][0]["sessions"] == 60 and any("identical to a.csv" in g for g in o["evidence_gaps"])


def test_a_cut_off_gzip_is_read_as_far_as_it_goes(tmp_path):
    rng = random.Random(6)
    raw = write_csv(tmp_path / "s.csv", [_at(i % 1440, bytes_sent=rng.randint(1, 10**9)) for i in range(5000)]).read_bytes()
    z = gzip.compress(raw)
    p = tmp_path / "s.csv.gz"
    p.write_bytes(z[:len(z) // 2])
    o = analyze_traffic([p])
    assert 0 < o["inputs"][0]["rows"] < 5000 and any("stopped early" in g for g in o["evidence_gaps"])


def test_utf16_exports_are_read(tmp_path):
    p = tmp_path / "s.csv"
    p.write_bytes(write_csv(tmp_path / "a.csv", [_row()]).read_text(encoding="utf-8").encode("utf-16"))
    assert analyze_traffic([p])["pairs"] == 1


def _panos(kind, i):
    f = [f"Oct  1 {i // 60:02d}:{i % 60:02d}:00 fw 1", "2026/10/01 23:59:59", "0123", kind, "end", "2561",
         f"2026/10/01 {i // 60:02d}:{i % 60:02d}:00", "10.0.0.5", "203.0.113.9", "192.0.2.1", "203.0.113.9", '"rule, one"',
         "corp\\\\bob", "", "ssl", "vsys1", "trust", "untrust", "e1", "e2", "fwd", "", str(i + 1), "1", "50000", "8443",
         "50001", "8443", "0x0", "tcp", "allow", "1000", "400", "600", "10"]
    return ",".join(f)


def test_panos_syslog_without_a_header(tmp_path):
    p = tmp_path / "pan.log"
    p.write_text("\n".join([_panos("THREAT", 0)] + [_panos("TRAFFIC", i) for i in range(60)]))
    o = analyze_traffic([p])
    i, x = o["inputs"][0], o["leads"][0]
    assert (i["format"], i["unreadable"], i["other_log_types"]) == ("panos-syslog", 0, 1)
    assert (x["src"], x["dst"], x["port"], x["sessions"], x["bytes_out"], x["bytes_in"]) == \
        ("10.0.0.5", "203.0.113.9", 8443, 60, 24000, 36000)
    assert x["actions"] == {"allow": 60} and x["apps"] == ["ssl"] and x["first"] == "2026-10-01T00:00:00Z"
    assert i["columns_missing"] == [] and not o["evidence_gaps"]


def test_other_log_types_are_not_counted_as_sessions(tmp_path):
    p = tmp_path / "fw.log"
    base = "date=2026-10-01 time=00:{m:02d}:00 type={t} srcip=10.0.0.5 dstip=203.0.113.9 dstport=443 sessionid={m}"
    p.write_text("\n".join(base.format(m=m, t=t) for m in range(1, 31) for t in ("traffic", "utm")))
    o = analyze_traffic([p])
    assert o["inputs"][0]["other_log_types"] == 30 and o["leads"][0]["sessions"] == 30


def test_a_session_id_reused_a_day_later_is_a_new_session(tmp_path):
    rs = [_row(time_generated=f"2026-10-{d:02d}T00:00:00Z", session_id=7, bytes_sent=60_000_000) for d in (1, 2)]
    assert analyze_traffic([write_csv(tmp_path / "s.csv", rs)])["leads"][0]["bytes_out"] == 120_000_000
