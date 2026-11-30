"""NEXT 301 (pen 30 Nov, URGENT accuracy; spec /data/agentic/briefs/next301/SPEC.md, pen OK with decisions 1-3): discovery took the
scanner's kernel ARP cache (`ip -4 neigh`) as live hosts, STALE entries too. In an office run, ~51 STALE entries left from earlier
scans became phantom arp_only devices (arp-scan answered 25). When arp-scan ran on-link and answered, a cache entry now counts
only if this run's arp-scan replied for it, the TCP sweep found it up, or the kernel holds it REACHABLE (a fresh ARP answer).
The rest are not listed and are recorded as "in the scanner's cache, not answering" (counts + one discover.log line with the
count and up to 20 addresses). Off-link, no arp-scan, a failed one, or one that answered no target: today's list, cache not checked.
Fixtures: RFC 5737 addresses only (192.0.2.0/24 with the scanner at .6; the shapes, never office data)."""
import dataclasses
import json
import re

import pytest

from helpers import FakeGuard, make_ctx, make_scope, nmap_xml, tool_infos, xhost
from scanengine import parsers
from scanengine.stages import discover

ON_LINK = "3: eth0    inet 192.0.2.6/24 brd 192.0.2.255 scope global eth0\n"
RANGE = "192.0.2.0/24"
ARP_OK = tool_infos("nmap", "arp-scan", privileged=("arp-scan",))


def _mac(i):
    return f"00:11:22:33:{i // 256:02x}:{i % 256:02x}"


def _guard(tmp_path, up=(), replies=(), arp_rc=0, arp_text=None, order=None):
    def handler(tool, args, log):
        if order is not None:
            order.append(tool)
        if tool == "nmap":
            (tmp_path / "discover.xml").write_text(nmap_xml(*(xhost(ip) for ip in up)))
            return 0
        (tmp_path / log).write_text(arp_text if arp_text is not None
                                    else "".join(f"{ip}\t{_mac(int(ip.rsplit('.', 1)[1]))}\n" for ip in replies))
        return arp_rc
    return FakeGuard(tmp_path, handler=handler)


def _ctx(tmp_path, guard, neigh, tools=ARP_OK, addrs=ON_LINK):
    return make_ctx(tmp_path, guard, neigh=neigh, addrs=addrs, tools=tools, target_range=RANGE,
                    scope=make_scope(allow=[RANGE]))


def _hosts(tmp_path):
    return {h["ip"]: h for h in json.loads((tmp_path / "hosts.json").read_text())}


def _log(tmp_path):
    p = tmp_path / "discover.log"
    return p.read_text() if p.exists() else ""


# the night runs' shape: 25 devices answer arp-scan (10 of them also the TCP sweep); 51 more sit STALE in the kernel cache
ANSWER = [f"192.0.2.{i}" for i in range(10, 35)]
UP = ANSWER[:10]
PHANTOM = [f"192.0.2.{i}" for i in range(100, 151)]


def _neigh(state_for_phantoms):
    lines = [f"{ip} dev eth0 lladdr aa:bb:cc:00:00:{int(ip.rsplit('.', 1)[1]):02x} REACHABLE" for ip in ANSWER[:5]]
    lines += [f"{ip} dev eth0 lladdr aa:bb:cc:00:01:{int(ip.rsplit('.', 1)[1]) % 256:02x} {state_for_phantoms}" for ip in PHANTOM]
    lines += ["192.0.2.200 dev eth0  FAILED", "192.0.2.201 dev eth0  INCOMPLETE"]
    return "\n".join(lines) + "\n"


def test_a_the_2153_shape_stale_cache_entries_nobody_confirmed_are_not_devices(tmp_path):
    result = discover.run(_ctx(tmp_path, _guard(tmp_path, up=UP, replies=ANSWER), _neigh("STALE")))
    hosts = _hosts(tmp_path)
    assert set(hosts) == set(ANSWER)                                   # 25, not 76
    assert not set(PHANTOM) & set(hosts)
    c = result.counts
    assert c["live"] == 25 and c["tcp"] == 10 and c["arp_only"] == 15
    assert c["cache_checked"] is True and c["cache_not_answering"] == 51
    log = _log(tmp_path)
    line = next(l for l in log.splitlines() if "in the scanner's cache, not answering" in l)
    assert line.startswith("discover: 51 address(es) in the scanner's cache, not answering this run's ARP sweep: not listed: ")
    listed = line.split(": not listed: ", 1)[1]
    assert listed.split(" … and ")[0].split(", ") == PHANTOM[:20]       # address order, capped at 20
    assert listed.endswith(" … and 31 more")


def test_b_the_2209_shape_failed_entries_change_nothing(tmp_path):
    result = discover.run(_ctx(tmp_path, _guard(tmp_path, up=UP, replies=ANSWER), _neigh("FAILED")))
    assert set(_hosts(tmp_path)) == set(ANSWER)
    c = result.counts
    assert c["live"] == 25 and c["arp_only"] == 15
    assert c["cache_checked"] is True and c["cache_not_answering"] == 0
    assert "discover: 0 address(es) in the scanner's cache, not answering this run's ARP sweep" in _log(tmp_path)


def test_c_reachable_is_kept_delay_and_probe_are_not_an_up_host_keeps_its_cached_mac(tmp_path):
    neigh = ("192.0.2.40 dev eth0 lladdr aa:bb:cc:00:00:40 REACHABLE\n"      # a fresh ARP answer this run: kept, no ping needed
             "192.0.2.41 dev eth0 lladdr aa:bb:cc:00:00:41 DELAY\n"
             "192.0.2.42 dev eth0 lladdr aa:bb:cc:00:00:42 PROBE\n"
             "192.0.2.43 dev eth0 lladdr aa:bb:cc:00:00:43 STALE\n"           # up by TCP, no arp-scan reply: kept, cached MAC
             "192.0.2.10 dev eth0 lladdr aa:bb:cc:00:00:10 STALE\n")          # answered arp-scan: its reply's MAC wins
    result = discover.run(_ctx(tmp_path, _guard(tmp_path, up=("192.0.2.43",), replies=("192.0.2.10",)), neigh))
    hosts = _hosts(tmp_path)
    assert set(hosts) == {"192.0.2.10", "192.0.2.40", "192.0.2.43"}
    assert hosts["192.0.2.40"] == {"ip": "192.0.2.40", "mac": "aa:bb:cc:00:00:40", "seen_by": "arp"}
    assert hosts["192.0.2.43"] == {"ip": "192.0.2.43", "mac": "aa:bb:cc:00:00:43", "seen_by": "tcp+arp"}
    assert hosts["192.0.2.10"]["mac"] == _mac(10)
    assert result.counts["cache_not_answering"] == 2
    assert "not listed: 192.0.2.41, 192.0.2.42" in _log(tmp_path)


@pytest.mark.parametrize("why, tools, addrs, arp_kw", [
    ("missing", tool_infos("nmap"), ON_LINK, {}),
    ("rejected", tool_infos("nmap", rejected=("arp-scan",)), ON_LINK, {}),
    ("not privileged", tool_infos("nmap", "arp-scan"), ON_LINK, {}),
    ("off-link", ARP_OK, "3: eth0    inet 198.51.100.6/24 scope global eth0\n", {}),
    ("failed: arp-scan exited 1", ARP_OK, ON_LINK, {"arp_rc": 1, "arp_text": "arp-scan: pcap error\n"}),
    ("used", ARP_OK, ON_LINK, {"replies": ()}),                         # ran, answered no target: fails open
])
def test_d_with_no_usable_arp_scan_answer_the_cache_is_kept_as_today(tmp_path, why, tools, addrs, arp_kw):
    result = discover.run(_ctx(tmp_path, _guard(tmp_path, up=UP, **arp_kw), _neigh("STALE"), tools=tools, addrs=addrs))
    assert result.counts["arp_scan"] == why
    assert set(PHANTOM) <= set(_hosts(tmp_path))                       # today's behaviour: the table is the only ARP evidence
    assert result.counts["cache_checked"] is False and result.counts["cache_not_answering"] == 0
    log = _log(tmp_path)
    if why == "used":
        assert "discover: arp-scan answered no target: cache not checked, entries kept" in log
    else:
        assert f"discover: cache not checked ({why}): entries kept" in log


def test_e_the_cache_is_read_after_the_sweep_and_arp_scan_and_discover_is_its_only_reader(tmp_path):
    order = []
    ctx = _ctx(tmp_path, _guard(tmp_path, replies=ANSWER, order=order), "")
    real = ctx.read_neigh
    discover.run(dataclasses.replace(ctx, read_neigh=lambda: (order.append("neigh"), real())[1]))
    assert order[:3] == ["nmap", "arp-scan", "neigh"]                  # REACHABLE means "answered during this run"
    from pathlib import Path
    root = Path(discover.__file__).resolve().parents[2]
    readers = [p for p in list((root / "scanengine").rglob("*.py")) + list((root / "app").rglob("*.py"))
               if re.search(r"parse_ip_neigh(_states)?\(|read_neigh\(\)", p.read_text())]
    # the host list's only cache reader (scopeprop's gateway read for the scope proposal is another matter: it lists no host)
    assert sorted(p.relative_to(root).as_posix() for p in readers) == ["scanengine/parsers.py", "scanengine/stages/discover.py"]


def test_the_parser_reports_each_entrys_state():
    text = ("192.0.2.2 dev eth0 lladdr aa:bb:cc:00:00:02 REACHABLE\n192.0.2.3 dev eth0 lladdr aa:bb:cc:00:00:03 STALE\n"
            "192.0.2.4 dev eth0  FAILED\n192.0.2.9 dev eth0 lladdr aa:bb:cc:00:00:09 STALE\n")
    assert parsers.parse_ip_neigh_states(text, {"192.0.2.2", "192.0.2.3", "192.0.2.4"}) == {
        "192.0.2.2": ("aa:bb:cc:00:00:02", "REACHABLE"), "192.0.2.3": ("aa:bb:cc:00:00:03", "STALE")}
    assert parsers.parse_ip_neigh(text, {"192.0.2.2", "192.0.2.3"}) == {"192.0.2.2": "aa:bb:cc:00:00:02",
                                                                        "192.0.2.3": "aa:bb:cc:00:00:03"}   # unchanged


# --- r2 (review f1d16c7d NIT 1-3, pen calls 30 Nov) ------------------------------------------------------------------
def test_r2_nit1_the_two_cache_counts_are_evidence_not_report_rows():
    """Pen: a raw "cache_not_answering 51" in a client report reads like an internal fault; both stay in run.json counts and
    the discover.log line, never in the report's, the CLI's or the analyst's count rows (all three filter COUNTS_NOT_SHOWN)."""
    from scanengine import run as run_mod
    assert "cache_checked" in run_mod.COUNTS_NOT_SHOWN and "cache_not_answering" in run_mod.COUNTS_NOT_SHOWN
    assert "arp_only" not in run_mod.COUNTS_NOT_SHOWN and "live" not in run_mod.COUNTS_NOT_SHOWN


def test_r2_nit2_the_log_line_is_written_as_utf8_whatever_the_locale(tmp_path, monkeypatch):
    """The line can hold '…' (more than 20 dropped); a non-UTF-8 default encoding must not crash the stage before hosts.json."""
    import builtins
    import io
    real_open = io.open

    def ascii_default(file, mode="r", buffering=-1, encoding=None, errors=None, newline=None, closefd=True, opener=None):
        if "b" not in mode and encoding in (None, "locale"):     # pathlib passes "locale" for no encoding
            encoding = "ascii"                              # a C-locale host without UTF-8 mode
        return real_open(file, mode, buffering, encoding, errors, newline, closefd, opener)
    monkeypatch.setattr(builtins, "open", ascii_default)
    monkeypatch.setattr(io, "open", ascii_default)
    discover.run(_ctx(tmp_path, _guard(tmp_path, up=UP, replies=ANSWER), _neigh("STALE")))
    assert " … and 31 more" in (tmp_path / "discover.log").read_text(encoding="utf-8")
    assert len(_hosts(tmp_path)) == 25


def test_r2_nit3_no_other_code_runs_ip_neigh_itself():
    """A new reader running ["ip", "-4", "neigh"] directly would slip past the parse/read grep; scopeprop's is the gateway MAC
    for the scope proposal (it lists no host) and hostnet's is the allow-list of the reads themselves."""
    from pathlib import Path
    root = Path(discover.__file__).resolve().parents[2]
    runners = [p.relative_to(root).as_posix() for p in list((root / "scanengine").rglob("*.py")) + list((root / "app").rglob("*.py"))
               if re.search(r"""["']neigh["']""", p.read_text())]
    assert sorted(runners) == ["scanengine/hostnet.py", "scanengine/scopeprop.py", "scanengine/stages/discover.py"]
