"""The web stage with incremental carry (speed option A): which nuclei calls run, what is carried.
FakeGuard only: no tool runs, documentation addresses only."""
import json

from helpers import FakeGuard, make_ctx, make_scope, vet_calls
from scanengine.stages import web
from scanengine.tools import ToolInfo
from scanengine import webcarry
from scanengine.nuclei_pass_a import PASS_A_EXPOSURE_DIRS
from scanengine.scope import NameMap
from test_webcarry import (MACS, NUCLEI, SCOPE, TPL_TEXT, hx, make_run, nl,
                           write_hosts, write_jsonl)

RUN = "20261113_120000"
BASE = "20261113_100000"
A, B = "http://192.0.2.2:80", "http://192.0.2.3:80"
PORTS = {"192.0.2.2": [{"port": 22}, {"port": 80}], "192.0.2.3": [{"port": 80}]}


def tools():
    return {n: ToolInfo(n, f"/opt/{n}", False, NUCLEI if n == "nuclei" else "1.0", None)
            for n in ("nuclei", "httpx")}


def _services(rows):
    """The base run's web-services.json as a GIVEUP-1-era run writes it: every service its nuclei
    checked clean. NEXT 457 r1: a record without `gave_up` reads as not known and is rescanned, so
    the fixture must say what such a run said."""
    return {webcarry.service_url({"scheme": r["scheme"], "ip": r["host"], "port": r["port"],
                                  "name": r.get("name")}):
            {"fingerprint": webcarry.fingerprint(r), "checked_in": BASE,
             "checked_at": "2026-11-13T10:00:00+05:30", "carried_from": None, "gave_up": False}
            for r in rows}


def setup(tmp_path, base_rows=None, base_lines=None, base=True, web_counts=None):
    root = tmp_path / "site"
    if base:
        rows = base_rows if base_rows is not None else [hx(), hx(ip="192.0.2.3")]
        make_run(root, BASE, httpx=rows, nuclei=base_lines or [], ports=PORTS, web_counts=web_counts,
                 services=_services(rows))
    run_dir = root / RUN
    run_dir.mkdir(parents=True)
    (run_dir / "ports.json").write_text(json.dumps(PORTS))
    write_hosts(run_dir, MACS)
    return run_dir


def player(run_dir, rows, fresh=None):
    """httpx answers `rows`; each nuclei pass reports `fresh` lines for the urls it was given."""
    fresh = fresh or {}

    def handler(tool, args, log):
        if tool == "httpx":
            write_jsonl(run_dir / "httpx.json", rows)
            return 0
        urls = [args[i + 1] for i, a in enumerate(args) if a == "-u"]
        out = args[args.index("-jle") + 1]
        write_jsonl(run_dir / out, [o for u in urls for o in fresh.get((u, "-as" in args), [])])
        (run_dir / log).write_text("")
        return 0
    return FakeGuard(run_dir, handler=handler)


def ctx_for(run_dir, guard, full=False, profile_name="standard", tpl_text=TPL_TEXT):
    tpl = run_dir.parent.parent / "tpl"            # the site's template tree: only its checksum file
    tpl.mkdir(exist_ok=True)
    (tpl / "templates-checksum.txt").write_text(tpl_text)
    for d in PASS_A_EXPOSURE_DIRS:
        # the five category dirs Pass A names do exist here, so the tree holds something for every
        # -t path the stage hands nuclei: it drops allowlisted paths the tree does not hold, and a
        # Pass A call stripped of every -t is not something the grammar would let through
        (tpl / d).mkdir(parents=True, exist_ok=True)
    ctx = make_ctx(run_dir, guard, profile={"nuclei": True}, tools=tools(), templates_dir=tpl)
    ctx.started, ctx.target_range = "2026-11-13T12:00:00+05:30", "192.0.2.0/29"
    ctx.profile_name, ctx.full_web = profile_name, full
    ctx.scope_sha256 = SCOPE
    return ctx


def nuclei_urls(guard):
    return [[a[i + 1] for i, x in enumerate(a) if x == "-u"] for t, a in guard.calls
            if t == "nuclei"]


def test_all_unchanged_means_no_nuclei_call_and_findings_carried(tmp_path):
    run_dir = setup(tmp_path, base_lines=[nl("a"), nl("ssh-weak", port=22)])
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3")])
    result = web.run(ctx_for(run_dir, guard))
    assert [t for t, _ in guard.calls] == ["httpx"]
    assert result.state == "done"
    c = result.counts
    assert (c["carried"], c["scanned"], c["carried_from"], c["carried_findings"]) == (2, 0, BASE, 2)
    # item 8: "a" on port 80 is a web finding, "ssh-weak" on port 22 is not
    assert (c["carried_web_findings"], c["carried_other_findings"]) == (1, 1)
    assert c["findings"] == 2 and c["pass_a_total_requests"] == web.ALL_CARRIED
    merged = [json.loads(line) for line in (run_dir / "nuclei.jsonl").read_text().splitlines()]
    assert {o["carried_from"] for o in merged} == {BASE}
    recs = json.loads((run_dir / webcarry.SERVICES_JSON).read_text())
    assert recs[A]["checked_in"] == BASE and recs[A]["carried_from"] == BASE


def test_mixed_scans_only_changed_urls_and_carries_the_rest(tmp_path):
    run_dir = setup(tmp_path, base_lines=[nl("a"), nl("ssh-weak", port=22),
                                          nl("old-b", ip="192.0.2.3")])
    fresh = {(B, False): [nl("new-b", ip="192.0.2.3")]}
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3", title="changed")], fresh)
    result = web.run(ctx_for(run_dir, guard))
    assert nuclei_urls(guard) == [[B], [B]]             # both passes, the changed url only
    vet_calls(guard)                                    # same allow-only grammar as ever
    full = player(run_dir, [hx(), hx(ip="192.0.2.3", title="changed")])
    web.run(ctx_for(run_dir, full, full=True))
    strip = lambda calls: [(t, [x for x in a if x not in (A, B, "-u")]) for t, a in calls]  # noqa: E731
    assert strip(guard.calls) == strip(full.calls)      # no other flag or template differs
    assert result.counts["carried"] == 1 and result.counts["scanned"] == 1


def test_mixed_merge_content(tmp_path):
    run_dir = setup(tmp_path, base_lines=[nl("a"), nl("ssh-weak", port=22),
                                          nl("old-b", ip="192.0.2.3")])
    fresh = {(B, False): [nl("new-b", ip="192.0.2.3")]}
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3", title="changed")], fresh)
    result = web.run(ctx_for(run_dir, guard))
    merged = [json.loads(line) for line in (run_dir / "nuclei.jsonl").read_text().splitlines()]
    got = {o["template-id"]: o.get("carried_from") for o in merged}
    assert got == {"new-b": None, "a": BASE, "ssh-weak": BASE}   # old-b was rescanned, not carried
    assert result.counts["findings"] == 3 and result.counts["carried_findings"] == 2


def test_host_partly_rescanned_does_not_carry_its_non_web_findings(tmp_path):
    rows = [hx(), hx(port=8080)]
    root = tmp_path / "site"
    ports = {"192.0.2.2": [{"port": 22}, {"port": 80}, {"port": 8080}]}
    make_run(root, BASE, httpx=rows, nuclei=[nl("a"), nl("ssh-weak", port=22)], ports=ports,
             services=_services(rows))
    run_dir = root / RUN
    run_dir.mkdir()
    write_hosts(run_dir, MACS)
    (run_dir / "ports.json").write_text(json.dumps(ports))
    fresh = {("http://192.0.2.2:8080", True): [nl("ssh-weak", port=22)]}
    guard = player(run_dir, [hx(), hx(port=8080, title="changed")], fresh)
    web.run(ctx_for(run_dir, guard))
    merged = [json.loads(line) for line in (run_dir / "nuclei.jsonl").read_text().splitlines()]
    assert sorted((o["template-id"], o.get("carried_from")) for o in merged) == [
        ("a", BASE), ("ssh-weak", None)]                # once, and fresh


def test_full_web_and_first_run_scan_everything_as_before(tmp_path):
    for name, kw, base in (("forced", {"full": True}, True), ("first", {}, False)):
        run_dir = setup(tmp_path / name, base=base)
        guard = player(run_dir, [hx(), hx(ip="192.0.2.3")])
        result = web.run(ctx_for(run_dir, guard, **kw))
        assert nuclei_urls(guard) == [[A, B], [A, B]]
        assert result.counts["carried"] == 0 and result.counts["carried_from"] is None
        assert (run_dir / webcarry.CARRIED_JSONL).read_text() == ""
        recs = json.loads((run_dir / webcarry.SERVICES_JSON).read_text())
        assert {r["checked_in"] for r in recs.values()} == {RUN}
    assert result.counts["carry_note"] == "no previous same-profile, same-range run"
    forced = json.loads((tmp_path / "forced" / "site" / RUN / webcarry.SERVICES_JSON).read_text())
    assert forced[A]["carried_from"] is None


def test_full_web_records_the_flag(tmp_path):
    run_dir = setup(tmp_path)
    result = web.run(ctx_for(run_dir, player(run_dir, [hx(), hx(ip="192.0.2.3")]), full=True))
    assert result.counts["full_web"] is True and "carry_note" not in result.counts


def test_without_profile_name_nothing_is_carried(tmp_path):
    run_dir = setup(tmp_path)
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3")])
    web.run(ctx_for(run_dir, guard, profile_name=None))
    assert nuclei_urls(guard) == [[A, B], [A, B]]


def test_without_httpx_there_is_no_carry_at_all(tmp_path):
    run_dir = setup(tmp_path)
    guard = player(run_dir, [])
    ctx = ctx_for(run_dir, guard)
    ctx.tools = {"nuclei": tools()["nuclei"]}
    result = web.run(ctx)
    assert [t for t, _ in guard.calls] == ["nuclei", "nuclei"]
    assert "carried" not in result.counts
    assert not (run_dir / webcarry.SERVICES_JSON).exists()


def test_merge_drops_a_carried_line_found_afresh(tmp_path):
    write_jsonl(tmp_path / web.PASS_A_JSONL, [nl("a")])
    (tmp_path / web.PASS_B_JSONL).write_text(json.dumps(nl("b")))      # torn: no newline
    write_jsonl(tmp_path / webcarry.CARRIED_JSONL, [nl("a") | {"carried_from": BASE},
                                                    nl("c") | {"carried_from": BASE}])
    assert web._merge_findings(tmp_path) == 3
    ids = [json.loads(x)["template-id"] for x in (tmp_path / "nuclei.jsonl").read_text().splitlines()]
    assert ids == ["a", "b", "c"]


def test_merge_reports_the_lines_that_held_no_finding(tmp_path):
    """Item 5: the merged file's unreadable lines travel with the findings total, which is what the
    stage publishes as `nuclei_lines_dropped`; a stop mid-write used to show up as fewer findings."""
    (tmp_path / web.PASS_A_JSONL).write_text(json.dumps(nl("a")) + "\n" + '{"template-id": "torn')
    assert web._merge_findings_counted(tmp_path) == (1, 1)      # one finding, one line lost
    assert web._merge_findings(tmp_path) == 1                   # the total alone, for a plain caller


def test_item3_a_swapped_device_is_scanned_not_carried(tmp_path):
    """Only the MAC for 192.0.2.2 differs between the runs: that service is scanned."""
    run_dir = setup(tmp_path, base_lines=[nl("a")])
    write_hosts(run_dir, MACS | {"192.0.2.2": "02:00:5e:00:00:99"})
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3")])
    result = web.run(ctx_for(run_dir, guard))
    assert nuclei_urls(guard) == [[A], [A]]
    assert result.counts["carried"] == 1 and result.counts["scanned"] == 1


def test_item4_a_template_update_rescans_everything_with_a_note(tmp_path):
    run_dir = setup(tmp_path, base_lines=[nl("a")])
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3")])
    result = web.run(ctx_for(run_dir, guard, tpl_text=TPL_TEXT + "http/new.yaml:feedbeef\n"))
    assert nuclei_urls(guard) == [[A, B], [A, B]]
    assert result.counts["carried"] == 0 and "another nuclei template set" in result.counts["carry_note"]
    assert result.counts["templates_sha256"] and result.counts["pass_a_templates_selected"] == 0


def test_item5_another_approved_scope_rescans_everything_with_a_note(tmp_path):
    run_dir = setup(tmp_path, base_lines=[nl("a")])
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3")])
    ctx = ctx_for(run_dir, guard)
    ctx.scope_sha256 = "6" * 64
    result = web.run(ctx)
    assert nuclei_urls(guard) == [[A, B], [A, B]]
    assert "another approved scope" in result.counts["carry_note"]


def test_item9_all_carried_every_pass_b_count_says_not_run(tmp_path):
    run_dir = setup(tmp_path, base_lines=[nl("a")])
    result = web.run(ctx_for(run_dir, player(run_dir, [hx(), hx(ip="192.0.2.3")])))
    c = result.counts
    for key in ("pass_b_templates_selected", "pass_b_total_requests",
                "pass_b_services_without_tags", "pass_a_total_requests",
                "pass_a_requests_per_service"):
        assert c[key] == web.ALL_CARRIED, key


def test_a_name_url_on_two_addresses_names_no_device_for_the_carry_plan():
    """Two addresses behind one name is no single device to vouch for: the name url stays out of the
    carry plan's address map, and an unmapped name url is scanned, never carried
    (tests/test_webcarry.py, `url_ips` unmapped). One address keeps its mapping."""
    from scanengine.stages.web import _NameProbe, _name_url_ips
    uname = "https://app.example.com:443"
    two = {"app.example.com": [_NameProbe("192.0.2.3", "https://192.0.2.3:443", uname),
                               _NameProbe("198.51.100.9", "https://198.51.100.9:443", uname)]}
    assert _name_url_ips(two) == {}
    one = {"app.example.com": [_NameProbe("192.0.2.3", "https://192.0.2.3:443", uname)]}
    assert _name_url_ips(one) == {uname: "192.0.2.3"}
    # the same address heard twice is still one device
    again = {"app.example.com": one["app.example.com"] * 2}
    assert _name_url_ips(again) == {uname: "192.0.2.3"}


def test_352_the_first_run_after_the_filter_came_in_scans_everything_and_says_why(tmp_path):
    """Pen 1 Dec ruling (2): the first run after 352 has no web carry (no earlier run recorded a template filter), and
    the run says so in words the report prints: carry_note is load_baseline's reason, kept whole by count_word."""
    from scanengine.report import count_word
    from scanengine.nuclei_pass_a import PASS_A_RULE
    from scanengine.nuclei_pass_b import PASS_B_AS_RULE
    from test_webcarry import TPL
    before_352 = {"findings": 1, "pass_a_rule": PASS_A_RULE, "pass_b_rule": PASS_B_AS_RULE} | {
        k: v for k, v in TPL.items() if k != "template_filter"}
    run_dir = setup(tmp_path, base_lines=[nl("a")], web_counts=before_352)
    guard = player(run_dir, [hx(), hx(ip="192.0.2.3")])
    result = web.run(ctx_for(run_dir, guard))
    assert nuclei_urls(guard) == [[A, B], [A, B]]
    note = f"nuclei template filter not recorded for run {BASE}; this run records it, so the next run can carry"  # NEXT 412
    assert result.counts["carried"] == 0 and result.counts["carry_note"] == note
    assert count_word("carry_note", note) == note
    assert result.counts["template_filter"]         # this run records it, so the next one can carry


# NEXT 361 final MIN-3: a per-call file whose own scrub failed (an OSError while a timeout was in flight) still gives the
# merged nuclei.jsonl and the shared copies no raw exchange
RAW = {"request": "GET / HTTP/1.1\r\nX-Auth: SECRET-PASSWORD\r\n\r\n", "response": "HTTP/1.1 200 OK\r\n\r\nSECRET-PASSWORD",
       "curl-command": "curl -H 'X-Auth: SECRET-PASSWORD' 'http://192.0.2.5:80/'"}


def test_next361_the_merge_drops_the_raw_exchange_and_keeps_the_findings(tmp_path):
    hit = nl("a") | {"matched-at": "http://192.0.2.5:80/x"}
    (tmp_path / web.PASS_A_JSONL).write_text(json.dumps(hit | RAW) + "\n" + json.dumps(nl("b") | RAW)[:60])   # + torn
    assert web._merge_findings_counted(tmp_path) == (1, 1)
    merged = (tmp_path / "nuclei.jsonl").read_text()
    assert "SECRET" not in merged and json.loads(merged.splitlines()[0]) == hit


def test_next361_the_shared_copies_drop_the_raw_exchange(tmp_path):
    hit = nl("a") | {"matched-at": "http://192.0.2.5:80/x"}
    (tmp_path / web.PASS_A_JSONL).write_text(json.dumps(hit | RAW) + "\n")
    web._copy_shared(tmp_path, {"http://192.0.2.5:80": ["http://192.0.2.6:80"]})
    lines = (tmp_path / web.SHARED_JSONL).read_text().splitlines()
    assert len(lines) == 1 and "SECRET" not in lines[0] and not set(RAW) & set(json.loads(lines[0]))
    (tmp_path / web.SHARED_JSONL).write_text(json.dumps(hit | RAW | {"shared_from": "x"}) + "\n")   # an older copy
    web._merge_findings_counted(tmp_path)
    assert "SECRET" not in (tmp_path / "nuclei.jsonl").read_text()


# NEXT 392 (361 r2 critical N-c): a name call's rename takes the guard's scrub lock, so a concurrent retry of the
# same file (its own scrub failed under a timeout) cannot interleave with the in-place rewrite
def test_next392_the_name_rename_holds_the_guards_scrub_lock(tmp_path, monkeypatch):
    import threading as _t
    lock = _t.Lock()
    held = []
    monkeypatch.setattr(web, "_rename_lines", lambda path, probes: held.append(lock.locked()))
    web._rename_held(type("G", (), {"scrub_lock": lock})(), tmp_path / "x.jsonl", [])
    web._rename_held(object(), tmp_path / "x.jsonl", [])         # a guard without the lock (a test double): no lock
    assert held == [True, False]


def test_next392_every_name_rename_in_the_stage_goes_through_the_lock():
    from pathlib import Path as _P
    src = _P(web.__file__).read_text()
    assert "_rename_lines(ctx.run_dir" not in src and src.count("_rename_held(ctx.guard, ctx.run_dir / job.out_") == 2
