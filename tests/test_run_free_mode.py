"""A free run (D-24a, ONECLICK-1/2/3): `scan run --site S --profile P` with no `--engagement` takes its
authority from the site's acknowledgement of the network this machine is on now, through one
`Authority` value; `--engagement ID` keeps today's path.

Gate code. Every site is made under tmp_path, every host text is injected (`scopeprop.read_host`
patched, never `hostnet.run`), the pipeline is the recorder `test_cli` uses, so no tool runs. RFC 5737
addresses, MACs from 00:00:5e:00:53:xx and example.com only; no network.
"""
import hashlib
import ipaddress
import json
import socket
from datetime import datetime, timedelta

import pytest
import yaml

from scanengine import authority, cli, doctor, scopeprop
from scanengine.authorisation import (ACK_FILE, ACK_STATEMENT, ACK_VERSION, AuthorisationError, acknowledge,
                                      check_ack, snapshot,
                                      load_acknowledgement, network_token)
from scanengine.engagement import new_engagement
from scanengine.intensity import Intensity
from scanengine.scope import Scope
from scanengine.grammar import Refused
from scanengine.run import RUN_SCHEMA
from test_authorisation import MAC1, MAC2, NOT_ACKED, RETRY, net, rehash, texts
from test_cli import (APPROVER, COVERS, DOCTOR_INFOS, EID, NOW, SITE, approve, audit_lines, run_args,
                      said, stub_pipeline, use_site)

A = dict(ip="192.0.2.10", gw="192.0.2.1")            # the network the site acknowledged: 192.0.2.0/24
B = dict(ip="198.51.100.10", gw="198.51.100.1")      # another office
NETWORK = "192.0.2.0/24"
NO_AUTHORITY = (f"no engagement and no acknowledgement: run scan quickstart --site {SITE} "
                "(free/internal) or pass --engagement ID")
NAMES_REFUSED = "free mode scans the detected network only; names need an engagement"


@pytest.fixture(autouse=True)
def _no_host_route(monkeypatch, host_backstop):
    """Run start's `ip -4 route get` (cli.scanner_route_for, cli.py:552) is never the real host's; and any
    command that still reaches `hostnet.subprocess` fails loudly and is asserted empty at teardown."""
    monkeypatch.setattr(cli, "scanner_route_for", lambda *a, **k: ("192.0.2.10", "eth0"))


def on_link(ip, dev="eth0", src="192.0.2.10"):
    """The kernel's `ip -4 route get IP` answer for an address on `dev`'s own link."""
    return f"{ip} dev {dev} src {src} uid 0\n    cache\n"


def on_host(monkeypatch, host_texts, route=on_link):
    """This machine's three `ip -4` answers, as `scopeprop.read_host` would give them, and its
    `ip -4 route get` answers (`authority.route_get`): by default every address is on eth0's link."""
    monkeypatch.setattr(scopeprop, "read_host", lambda *a, **k: host_texts)
    asked = []

    def answer(ip, *a, **k):
        asked.append(ip)
        return route(ip)
    monkeypatch.setattr(authority, "route_get", answer)
    return asked


def with_iface(host_texts, iface, cidr):
    """The same host with one more address, `cidr` (ADDR/PREFIX), on `iface`."""
    addr, route, neigh = host_texts
    extra = f"9: {iface}    inet {cidr} brd 255.255.255.255 scope global {iface}\\       valid_lft forever\n"
    return addr + extra, route, neigh


def host_never_read(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("the engagement path read this host's interfaces")
    monkeypatch.setattr(scopeprop, "read_host", refuse)
    monkeypatch.setattr(authority, "route_get", refuse)


def ack(site, **where):
    n = net(**where)
    return acknowledge(site, n, token=network_token(site, n), now=datetime.now().astimezone())


def tmp_path_of(site):
    """The test's tmp_path from its site folder (tmp_path/sites/<site>)."""
    return site.dir.parent.parent


def free_args(*more):
    return ["run", "--site", SITE, "--profile", "quick", "--no-baseline", *more]


def no_run(tmp_path) -> bool:
    """No run folder exists: the site's runs dir holds at most its audit log (the ack's own line)."""
    site_runs = tmp_path / "runs" / SITE
    return not site_runs.exists() or {p.name for p in site_runs.iterdir()} <= {"audit.jsonl", ".lock"}


@pytest.fixture
def acked(tmp_path, monkeypatch):
    """A site (scope.allow 192.0.2.0/24, deny .250, fragile .50) acknowledged on network A, with
    this machine on network A now."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    on_host(monkeypatch, texts(**A))
    ack(site, **A)
    return site


# -- the refusals -----------------------------------------------------------------------------------

def test_free_run_without_ack_refused(tmp_path, monkeypatch, capsys):
    use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    on_host(monkeypatch, texts(**A))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    err = capsys.readouterr().err
    assert NO_AUTHORITY in err and "Traceback" not in err
    assert seen == {} and not (tmp_path / "runs").exists()


def test_free_run_network_not_attached_refused(acked, tmp_path, monkeypatch, capsys):
    on_host(monkeypatch, texts(**B))                       # the machine moved to another office
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    err = capsys.readouterr().err
    assert f"scope.allow's {NETWORK} is not on a network this machine is on now" in err
    assert "198.51.100.0/24" in err
    assert seen == {} and no_run(tmp_path)


def test_free_run_no_usable_interface_refused(acked, tmp_path, monkeypatch, capsys):
    on_host(monkeypatch, ("", "", ""))                     # a host with no `ip`, or no address
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "no network it could scan" in capsys.readouterr().err
    assert seen == {} and no_run(tmp_path)


def test_free_run_gateway_changed_refused(acked, tmp_path, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A, mac=MAC2))             # same range, another gateway [R:M4]
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert NOT_ACKED in capsys.readouterr().err
    assert seen == {} and no_run(tmp_path)


def test_free_run_gateway_unreadable_refused_with_retry(acked, tmp_path, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A, mac=None))             # the gateway not in the neighbour table yet
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    err = capsys.readouterr().err
    assert RETRY in err and NOT_ACKED not in err
    assert seen == {} and no_run(tmp_path)


def test_free_run_removed_deny_refused(acked, tmp_path, monkeypatch, capsys):
    (acked.dir / "scope.deny").write_text("# nothing denied now\n")
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    err = capsys.readouterr().err
    assert "192.0.2.250/32 was in scope.deny" in err and "widening" in err
    assert seen == {} and no_run(tmp_path)


def test_free_run_removed_fragile_refused(acked, tmp_path, monkeypatch, capsys):
    (acked.dir / "scope.fragile").write_text("# nothing fragile now\n")
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "192.0.2.50/32 was in scope.fragile" in capsys.readouterr().err
    assert seen == {} and no_run(tmp_path)


def test_free_run_raised_intensity_refused(tmp_path, monkeypatch, capsys):
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    on_host(monkeypatch, texts(**A))
    f = site.dir / "site.yml"
    plain = f.read_text()
    f.write_text(plain + "intensity: {preset: today}\n")
    ack(cli.load_site(SITE), **A)                          # acknowledged at today's speeds
    f.write_text(plain)                                    # back to the scale default: ONECLICK-2 D
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "a raise needs a new acknowledgement" in capsys.readouterr().err
    assert seen == {} and no_run(tmp_path)


def test_free_run_two_allow_networks_refused(acked, tmp_path, monkeypatch, capsys):
    (acked.dir / "scope.allow").write_text("192.0.2.0/25\n192.0.2.128/25\n")
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "one network per scan for now" in capsys.readouterr().err
    assert seen == {} and no_run(tmp_path)


def test_free_run_edited_acknowledgement_refused(acked, tmp_path, monkeypatch, capsys):
    f = acked.dir / ACK_FILE
    f.write_text(f.read_text().replace("192.0.2.0/24", "192.0.2.0/23", 1))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    err = capsys.readouterr().err
    assert "edited after it was acknowledged" in err and "Traceback" not in err
    assert seen == {} and no_run(tmp_path)


def test_free_run_target_names_refused(acked, tmp_path, monkeypatch, capsys):
    host_never_read(monkeypatch)                           # refused before the host is asked anything
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args("--target", "app.example.com")) == 2
    assert NAMES_REFUSED in capsys.readouterr().err
    assert seen == {} and no_run(tmp_path)


def test_free_run_range_outside_the_judged_network_refused(acked, tmp_path, monkeypatch, capsys):
    (acked.dir / "scope.allow").write_text("192.0.2.0/26\n")      # hand-narrowed [R2:N3]
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args("--range", "192.0.2.128/29")) == 2
    assert "--range 192.0.2.128/29 is not inside the acknowledged 192.0.2.0/26" in \
        capsys.readouterr().err
    assert seen == {} and no_run(tmp_path)


def test_free_run_on_managed_site_refused(acked, tmp_path, monkeypatch, capsys):
    approve(acked)                                         # D-26: any engagement makes it managed
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "a managed site: use its engagement" in capsys.readouterr().err
    assert seen == {} and no_run(tmp_path)


def test_free_run_on_managed_site_without_ack_says_managed(tmp_path, monkeypatch, capsys):
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    approve(site)
    host_never_read(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    err = capsys.readouterr().err
    assert "a managed site: use its engagement" in err and NO_AUTHORITY not in err
    assert seen == {} and not (tmp_path / "runs").exists()


# -- the run ----------------------------------------------------------------------------------------

def test_pre_upgrade_acknowledgement_still_passes_check_ack(acked, monkeypatch):
    """GUARD (spec test 17, QSPN-BIND-25N): an acknowledgement written BY HAND in the file shape of 7c6614e
    (5 top-level keys, 9 per entry, no `site` in an entry, no token) still loads, passes `check_ack`, and
    `scan run` returns 0. Goes red if a later unit adds `site` to `_ENTRY_KEYS` or `_payload`."""
    n = net(**A)
    snap = snapshot(acked, n)
    entry = {"cidr": n.cidr, "gateway_mac": MAC1, "no_gateway_reason": None, "deny": list(snap.deny),
             "fragile": list(snap.fragile), "intensity": dict(snap.intensity),
             "at": "2026-11-25T10:00:00+05:30", "by_user": "operator", "on_host": socket.gethostname()}
    doc = rehash({"site": acked.name, "version": ACK_VERSION,
                  "statement_sha256": hashlib.sha256(ACK_STATEMENT.encode()).hexdigest(),
                  "networks": [entry]})
    assert set(doc) == {"site", "version", "statement_sha256", "networks", "checksum"} and len(entry) == 9
    (acked.dir / ACK_FILE).write_text(yaml.safe_dump(doc))
    assert "token" not in (acked.dir / ACK_FILE).read_text()
    assert load_acknowledgement(acked) is not None
    assert check_ack(load_acknowledgement(acked), acked, n) == []
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 0 and seen


def test_free_run_scans_the_acknowledged_network(acked, tmp_path, monkeypatch):
    def calls(ctx):
        ctx.guard.vet("nmap", ["-Pn", "-p", "22", "192.0.2.2"])         # inside: allowed
        with pytest.raises(Refused, match="not an in-scope"):
            ctx.guard.vet("nmap", ["-Pn", "-p", "22", "198.51.100.5"])  # outside the network
        with pytest.raises(Refused, match="not an in-scope"):
            ctx.guard.vet("nmap", ["-Pn", "-p", "22", "192.0.2.250"])   # denied
        with pytest.raises(Refused, match="fragile"):                    # fragile: no version probe
            ctx.guard.vet("nmap", ["-sV", "-Pn", "-n", "-p", "22", "192.0.2.50"])

    seen = stub_pipeline(monkeypatch, calls)
    assert cli.main(free_args()) == 0
    ctx = seen["ctx"]
    assert ctx.target_range == NETWORK and ctx.run_label == NETWORK
    assert ctx.scope.limit == (ipaddress.IPv4Network(NETWORK),)
    assert ctx.guard.ctx.scope is ctx.scope                # the guard vets against the narrowed scope
    saved = json.loads((ctx.run_dir / "run.json").read_text())
    a = load_acknowledgement(acked)
    assert saved["schema_version"] == RUN_SCHEMA == RUN_SCHEMA
    assert saved["engagement"] is None and saved["engagement_checksum"] is None
    assert saved["range"] == NETWORK and saved["ranges"] == [NETWORK]
    (entry,) = a.networks
    assert saved["authorisation"] == {
        "id": "ack-" + a.checksum[:12], "checksum": a.checksum, "cidr": NETWORK,
        "gateway_mac": MAC1, "no_gateway_reason": None, "by_user": entry.by_user,
        "on_host": entry.on_host, "at": entry.at.isoformat()}
    assert saved["authorisation"]["id"].startswith("ack-")
    assert saved["free_run_hours"] == 8   # NEXT 236: the limit in force at start, recorded for display (enforcement: not_after)
    lines = [r for r in audit_lines(tmp_path) if r.get("event") != "acknowledged"]
    assert len(lines) == 4
    assert all(r["authorisation"] == saved["authorisation"]["id"] and "engagement" not in r
               and r["authorisation_checksum"] == a.checksum and "engagement_checksum" not in r
               and r["site"] == SITE and r["scope_sha256"] == saved["scope_sha256"] for r in lines)


def test_free_run_without_a_gateway_records_the_reason_in_run_json(tmp_path, monkeypatch):
    """A range-only acknowledgement (no gateway MAC) records why none was bound, so the report and
    the run page can say the network was recognised by its range only."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    on_host(monkeypatch, texts(ip="192.0.2.10", gw=None))
    ack(site, ip="192.0.2.10", gw=None)
    seen = stub_pipeline(monkeypatch, lambda ctx: None)
    assert cli.main(free_args()) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["authorisation"]["gateway_mac"] is None
    assert saved["authorisation"]["no_gateway_reason"] == "no-default-route"


def test_free_run_narrowed_allow_scans_the_allow_not_the_network(acked, monkeypatch):
    """A hand-narrowed allow inside the acknowledged network is narrowing [R2:N3]: the run scans
    the allow CIDR check_ack judged, not the attached network's."""
    (acked.dir / "scope.allow").write_text("192.0.2.0/26\n")
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 0
    ctx = seen["ctx"]
    assert ctx.target_range == "192.0.2.0/26"
    assert ctx.scope.limit == (ipaddress.IPv4Network("192.0.2.0/26"),)
    assert not ctx.scope.allows("192.0.2.70")


def test_free_run_range_inside_the_network_is_scanned(acked, monkeypatch):
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args("--range", "192.0.2.0/29")) == 0
    ctx = seen["ctx"]
    assert ctx.target_range == "192.0.2.0/29"
    assert ctx.scope.limit == (ipaddress.IPv4Network(NETWORK),)      # the authority's range, as ever


@pytest.mark.parametrize("edit", [False, True])
def test_free_run_ranges_come_from_the_scope_check_ack_judged(acked, monkeypatch, capsys, edit):
    """One read: the Scope cmd_run loads is the one check_ack judges and the one the guard gets [R:S2]. An allow file
    rewritten after it was loaded never reaches the guard: since P5 G3 r1 minor 2 the scope files are hashed before the
    read and again under the site lock, so the run refuses (exit 2) before its run folder and its guard; before that
    it ran on the scope it had loaded."""
    real = authority.authorisation.check_ack
    judged = []

    def check_then_edit(ack, site, network, scope=None):
        judged.append(scope)
        problems = real(ack, site, network, scope)
        if edit:
            (acked.dir / "scope.allow").write_text("192.0.2.0/23\n")       # widened behind the check
        return problems

    monkeypatch.setattr(authority.authorisation, "check_ack", check_then_edit)
    seen = stub_pipeline(monkeypatch)
    capsys.readouterr()
    assert judged == [] and cli.main(free_args()) == (2 if edit else 0)
    assert judged and judged[0] is not None
    if edit:
        assert cli.SCOPE_CHANGED in capsys.readouterr().err and "ctx" not in seen
        return
    ctx = seen["ctx"]
    assert ctx.target_range == NETWORK and ctx.scope.allow == judged[0].allow
    assert ctx.scope.limit == (ipaddress.IPv4Network(NETWORK),)


def test_free_run_guard_not_after_is_eight_hours(acked, monkeypatch):
    assert authority.FREE_RUN_MAX == timedelta(hours=8)                # ONECLICK-1
    # NEXT 236 review NIT-1: run.json records the limit in whole hours, so the limit must be a whole number of hours
    assert authority.FREE_RUN_MAX.total_seconds() % 3600 == 0 and authority.FREE_RUN_MAX >= timedelta(hours=1)
    seen = stub_pipeline(monkeypatch)
    before = datetime.now().astimezone()
    assert cli.main(free_args()) == 0
    after = datetime.now().astimezone()
    not_after = seen["ctx"].guard.not_after
    assert not_after.tzinfo is not None
    assert before + timedelta(hours=8) <= not_after <= after + timedelta(hours=8)


def test_free_run_intensity_is_the_sites_own(acked, monkeypatch):
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 0
    entry, = load_acknowledgement(acked).networks
    assert {k: getattr(seen["ctx"].intensity, k) for k in entry.intensity} == entry.intensity


def test_engagement_run_unchanged(tmp_path, monkeypatch):
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    new_engagement(site, EID, *APPROVER, [COVERS], ["quick"], NOW - timedelta(days=1),
                   NOW + timedelta(days=1), NOW.date(), intensity=Intensity(port_rate=100))
    host_never_read(monkeypatch)                           # the engagement path never asks the host
    seen = stub_pipeline(monkeypatch, lambda ctx: ctx.guard.vet("nmap", ["-Pn", "-p", "22", "192.0.2.2"]))
    assert cli.main(run_args()) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["schema_version"] == RUN_SCHEMA
    assert saved["engagement"] == EID and saved["engagement_checksum"]
    assert saved["ranges"] == [COVERS] and saved["authorisation"] is None
    assert saved["free_run_hours"] is None   # NEXT 236 review SHOULD-2: an engagement run records no free-run limit
    assert seen["ctx"].scope.limit == (ipaddress.IPv4Network(COVERS),)
    assert seen["ctx"].intensity.port_rate == 100 == seen["ctx"].guard.intensity.port_rate
    (line,) = audit_lines(tmp_path)
    assert line["engagement"] == EID and "authorisation" not in line


def test_engagement_run_still_needs_a_target(tmp_path, monkeypatch, capsys):
    use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--profile", "quick"]) == 2
    assert "a run needs a target: pass --range CIDR, --target NAME, or both" in capsys.readouterr().err


# -- the doctor -------------------------------------------------------------------------------------

def test_doctor_free_run_has_no_engagement_block():
    ok = doctor.Check("tool:nmap", True, "found", "", False)
    bare = doctor.Check("engagement", False, doctor.NO_ENGAGEMENT, "fix", True)
    one = doctor.Check("engagement:2026-11-lab", False, "expired", "fix", True)
    row = doctor.Check("authorisation", True, "acknowledged", "", False)
    checks = [ok, bare, one, row]
    assert doctor.for_run(checks, None, free_run=True) == [ok, row]
    gap = doctor.Check("tool:naabu", False, "missing", "fix", True)
    assert doctor.for_run([ok, bare, gap, row], None, free_run=True) == [ok, gap, row]
    assert doctor.for_run(checks, None) == [ok, bare, row]                 # None keeps today's meaning
    assert doctor.for_run(checks, "2026-11-lab") == [ok, bare, one]        # an engagement run: no ack row


def test_doctor_free_run_starts_on_a_site_with_no_engagement(acked, monkeypatch):
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 0                       # the NO_ENGAGEMENT row stopped nothing
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert not any(doctor.NO_ENGAGEMENT in g for g in saved["pre_run_gaps"])


def test_doctor_authorisation_row(acked, monkeypatch, capsys):
    capsys.readouterr()
    assert cli.main(["doctor", "--site", SITE]) == 0
    out = capsys.readouterr().out
    (row,) = said(out, "authorisation")
    assert row.startswith("[ok ]") and NETWORK in row and MAC1 in row
    assert said(out, "engagement") == []                   # one row: the acknowledgement's
    assert "scan run is allowed for this site" in out
    on_host(monkeypatch, texts(**A, mac=MAC2))             # judged against the host now
    assert cli.main(["doctor", "--site", SITE]) == 1
    out = capsys.readouterr().out
    (row,) = said(out, "authorisation")
    assert row.startswith("[MISS]") and NOT_ACKED in row


def test_doctor_no_engagement_fix_names_quickstart_first(tmp_path, monkeypatch, capsys):
    use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    host_never_read(monkeypatch)                           # no acknowledgement: the host is not asked
    capsys.readouterr()
    assert cli.main(["doctor", "--site", SITE]) == 1
    out = capsys.readouterr().out
    (row,) = said(out, "engagement")
    assert doctor.NO_ENGAGEMENT in row and said(out, "authorisation") == []
    fix = out[out.index(row) + len(row):].splitlines()[1].strip()
    assert fix.startswith(f"fix: scan quickstart --site {SITE}")
    assert fix.index("scan quickstart") < fix.index("scan engagement new")


def test_doctor_managed_site_with_an_old_ack_warns_only(acked, monkeypatch, capsys):
    """A site acknowledged and then given an engagement is managed (D-26): its acknowledgement is
    never used, the doctor says so as a warning, and its engagement runs are not blocked by it."""
    approve(acked)
    host_never_read(monkeypatch)
    capsys.readouterr()
    assert cli.main(["doctor", "--site", SITE]) == 0
    out = capsys.readouterr().out
    (row,) = said(out, "authorisation")
    assert row.startswith("[WARN]") and "a managed site" in row and ACK_FILE in row
    assert said(out, f"engagement:{EID}")[0].startswith("[ok ]")
    assert "scan run is allowed for this site" in out


# -- the judged range leaves by the network's own link (review S1) ----------------------------------

def test_free_run_asks_the_route_of_every_usable_address(acked, monkeypatch):
    """NEXT 66b: every usable address is asked (ascending), not only the two ends, so a more-specific
    route over a middle slice cannot leave by a path neither end shows."""
    asked = on_host(monkeypatch, texts(**A))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 0 and seen
    assert asked == [f"192.0.2.{i}" for i in range(1, 255) if i != 10]      # .10 is this machine's own


def test_free_run_own_address_is_not_asked(acked, monkeypatch):
    """This machine's own address answers `local … dev lo`: it is skipped; every other usable
    address is asked."""
    asked = on_host(monkeypatch, texts(ip="192.0.2.1", gw="192.0.2.254"))
    ack(cli.load_site(SITE), ip="192.0.2.1", gw="192.0.2.254")
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 0 and seen
    assert asked == [f"192.0.2.{i}" for i in range(2, 255)]


def test_free_run_more_specific_subnet_on_another_interface_refused(acked, monkeypatch, capsys):
    on_host(monkeypatch, with_iface(texts(**A), "eth1", "192.0.2.130/25"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    err = capsys.readouterr().err
    assert "part of 192.0.2.0/24 is on eth1" in err and "not only on eth0" in err
    assert "one network per scan; narrow scope.allow" in err
    assert seen == {}


def test_free_run_docked_laptop_names_the_real_fix(acked, monkeypatch, capsys):
    """Fix round 3: wired and Wi-Fi up on the same /24. Narrowing scope.allow can never make it pass,
    so the line says to disconnect one; still a refusal."""
    on_host(monkeypatch, with_iface(texts(**A), "wlan0", "192.0.2.30/24"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    err = capsys.readouterr().err
    assert "this machine is on 192.0.2.0/24 twice (eth0, wlan0): disconnect one, then run again" in err
    assert "narrow scope.allow" not in err
    assert seen == {} and no_run(tmp_path_of(acked))


def test_free_run_overlapping_vpn_interface_refused(acked, monkeypatch, capsys):
    """An excluded interface (wg0 is never proposed) still owns part of the range."""
    on_host(monkeypatch, with_iface(texts(**A), "wg0", "192.0.2.200/26"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "part of 192.0.2.0/24 is on wg0" in capsys.readouterr().err
    assert seen == {}


def test_free_run_end_routed_through_another_interface_refused(acked, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A),
            route=lambda ip: on_link(ip, dev="eth1") if ip == "192.0.2.254" else on_link(ip))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert ("part of 192.0.2.0/24 is routed through eth1, not eth0: one network per scan; "
            "narrow scope.allow") in capsys.readouterr().err
    assert seen == {}


def test_free_run_end_routed_via_a_gateway_refused(acked, monkeypatch, capsys):
    def route(ip):
        if ip == "192.0.2.254":
            return f"{ip} via 192.0.2.1 dev eth0 src 192.0.2.10 uid 0\n    cache\n"
        return on_link(ip)
    on_host(monkeypatch, texts(**A), route=route)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "routed through the gateway 192.0.2.1 on eth0" in capsys.readouterr().err
    assert seen == {}


def test_free_run_no_route_answer_refused(acked, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A), route=lambda ip: "")
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "the kernel gave no route for 192.0.2.1" in capsys.readouterr().err
    assert seen == {}


def test_nested_two_interfaces_refused(acked, monkeypatch, capsys):
    on_host(monkeypatch, with_iface(texts(**A), "eth1", "192.0.2.130/25"))
    (acked.dir / "scope.allow").write_text("192.0.2.128/25\n")
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "is on more than one of this machine's networks" in capsys.readouterr().err
    assert seen == {}


def test_doctor_row_sees_a_leak(acked, monkeypatch, capsys):
    on_host(monkeypatch, with_iface(texts(**A), "wg0", "192.0.2.200/26"))
    capsys.readouterr()
    assert cli.main(["doctor", "--site", SITE]) == 1
    (row,) = said(capsys.readouterr().out, "authorisation")
    assert row.startswith("[MISS]") and "wg0" in row


# -- pins (review S2, m2) ---------------------------------------------------------------------------

def test_empty_engagement_is_not_a_free_run(acked, monkeypatch, capsys):
    host_never_read(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", "", "--range", "192.0.2.0/29",
                     "--profile", "quick", "--no-baseline"]) == 2
    assert "invalid engagement id ''" in capsys.readouterr().err
    assert seen == {}


def test_allow_gaps_does_not_pass_the_free_gate(tmp_path, monkeypatch, capsys):
    use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    on_host(monkeypatch, texts(**A))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args("--allow-gaps")) == 2
    assert NO_AUTHORITY in capsys.readouterr().err
    assert seen == {} and not (tmp_path / "runs").exists()


def test_free_run_host_bits_range_refused(acked, monkeypatch, capsys):
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args("--range", "192.0.2.5/28")) == 2
    assert "--range: 192.0.2.5/28 has host bits set" in capsys.readouterr().err
    assert seen == {}


def test_free_run_with_no_authority_and_no_reason_is_refused(acked, monkeypatch, capsys):
    monkeypatch.setattr(authority, "free_authority", lambda *a, **k: (None, []))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    err = capsys.readouterr().err
    assert cli.FREE_NOT_JUDGED in err and "Traceback" not in err
    assert seen == {}


def test_from_acknowledgement_refuses_no_match_and_a_naive_time(acked):
    a = load_acknowledgement(acked)
    scope = Scope.load(acked.dir)
    now = datetime.now().astimezone()
    assert authority.from_acknowledgement(a, net(**A), scope, now).id == "ack-" + a.checksum[:12]
    with pytest.raises(AuthorisationError):
        authority.from_acknowledgement(a, net(**A, mac=MAC2), scope, now)        # no entry matches
    with pytest.raises(AuthorisationError):
        other = Scope((ipaddress.IPv4Network("198.51.100.0/24"),), (), ())
        authority.from_acknowledgement(a, net(**B), other, now)                   # another network
    with pytest.raises(AuthorisationError, match="UTC offset"):
        authority.from_acknowledgement(a, net(**A), scope, datetime.now())        # naive
