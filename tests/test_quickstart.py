"""`scan quickstart` (Z0.4 one path, Task 6): one command from a fresh machine to a report.

It chains the commands that already exist (site new's library half, `scan scope propose --write`,
`scan site authorise`'s acknowledgement, `scan run` in free mode) and adds no gate of its own: the
token is taken from one `authorisation.snapshot` after the write (ONECLICK-4), the run's own gate
judges the acknowledgement again, and an acknowledged network is never asked about again.

Every site is made under tmp_path, every host text is injected (`scopeprop.read_host` and
`authority.route_get` patched, never `hostnet.run`), the tool inventory is faked and the pipeline
runs stand-in stages that send nothing (a network where nothing answered); the real analyse and
report stages run, the PDF print is stubbed. RFC 5737 addresses only; no network.
"""
import json
import shutil
from pathlib import Path

import pytest

from scanengine import authorisation, cli, environment, onboarding, oui, report
from scanengine.authorisation import ACK_FILE, GATEWAY_RETRY, load_acknowledgement
from scanengine.doctor import NO_DENY
from scanengine.pipeline import STAGE_ORDER
from scanengine.scope import load_cidrs
from scanengine.site import load_site
from scanengine.stages import StageResult
from test_authorisation import MAC2, NOT_ACKED, texts
from test_cli import DOCTOR_INFOS, plant_oui
from test_run_free_mode import A, B, on_host

SITE = "local"                         # quickstart's default site name
NET_A, NET_B = "192.0.2.0/24", "198.51.100.0/24"
ZONE = "Asia/Kolkata"
MISMATCH = "the token does not match: the screen changed"
STOPPED = "no acknowledgement written; nothing scanned"


@pytest.fixture
def fresh(tmp_path, monkeypatch, host_backstop):
    """A machine with no site yet: sites, runs, config, tools, the vendor table, the timezone link
    and the environment probes all under tmp_path. Nothing of this machine is read."""
    sites = tmp_path / "sites"
    sites.mkdir()
    monkeypatch.setenv("SCAN_SITES_DIR", str(sites))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))        # ~/nuclei-templates lands here
    monkeypatch.setattr(cli, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(cli, "local_ips", lambda: set())
    monkeypatch.setattr(cli, "scanner_route_for",     # run start's `ip route get`: never the real host
                        lambda *a, **k: ("192.0.2.10", "eth0"))
    monkeypatch.setattr(cli.tools, "inventory",
                        lambda search=None, probe=False: dict(DOCTOR_INFOS))
    monkeypatch.setattr(oui, "DEFAULT_OUI", plant_oui(tmp_path / "oui.csv"))
    config = tmp_path / "config"
    shutil.copytree(cli.CONFIG, config)
    monkeypatch.setattr(cli, "CONFIG", config)
    monkeypatch.setattr(cli, "_host_probes",          # the run's env re-detection reads nothing real
                        lambda: environment.Probes(lambda path: "", lambda argv: "", {}))
    link = tmp_path / "localtime"
    link.symlink_to(f"/usr/share/zoneinfo/{ZONE}")
    monkeypatch.setattr(onboarding, "LOCALTIME", link)
    return tmp_path


def test_fresh_refuses_a_host_command_through_hostnet_subprocess(fresh, request):
    from scanengine import hostnet
    with pytest.raises(AssertionError, match="host command"):
        hostnet.subprocess.run(["true"])
    calls = request.getfixturevalue("host_backstop")          # the one `fresh` itself installed
    assert calls == [["true"]]
    calls.clear()


def quiet_network(monkeypatch) -> list:
    """The real pipeline, its scan stages replaced by ones that send nothing and find no live host;
    the real analyse and report run, and the PDF print writes a stub. Returns each run's ctx."""
    runs = []
    real = cli.run_pipeline

    def stage(name):
        def run(ctx):
            if name == "discover":
                runs.append(ctx)
                (ctx.run_dir / "hosts.json").write_text("[]")
            if name == "ports":
                (ctx.run_dir / "ports.json").write_text("{}")
            return StageResult("done")
        return run

    monkeypatch.setattr(cli, "run_pipeline", lambda state, ctx, table, registry=None:
                        real(state, ctx, table, {n: stage(n) for n in STAGE_ORDER}))

    def pdf(html_path, pdf_path, chrome=None):
        pdf_path.write_bytes(b"%PDF-1.4 stub\n")
        return pdf_path
    monkeypatch.setattr(report, "render_pdf", pdf)
    return runs


def run_calls(monkeypatch) -> list:
    """A spy on `cmd_run`: every free run quickstart starts, so a stop can show it started none."""
    calls = []
    real = cli.cmd_run

    def spy(args):
        calls.append(args)
        return real(args)
    monkeypatch.setattr(cli, "cmd_run", spy)
    return calls


def run_folders(root: Path) -> list[Path]:
    d = root / "runs" / SITE
    return sorted(p for p in d.iterdir() if p.is_dir()) if d.exists() else []


def token_of(out: str) -> str:
    (line,) = [x for x in out.splitlines() if x.strip().startswith("token:")]
    return line.split()[-1]


def site_dir(root: Path) -> Path:
    return root / "sites" / SITE


# -- the plan's seven ---------------------------------------------------------------------------

def test_quickstart_fresh_site_reaches_report(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart"]) == 2                   # first: the screen and the token, no scan
    first = capsys.readouterr()
    token = token_of(first.out)
    assert f"scan quickstart --site {SITE} --i-am-authorised {token}" in first.err
    assert STOPPED in first.err
    assert called == [] and runs == [] and run_folders(fresh) == []
    assert not (site_dir(fresh) / ACK_FILE).exists()
    # a zero-knowledge site: the template's example deny and fragile lines are cut, and quickstart
    # adds none of its own (QA-ZERO-KNOW-1)
    assert [str(n) for n in load_cidrs(site_dir(fresh) / "scope.allow")] == [NET_A]
    assert load_cidrs(site_dir(fresh) / "scope.deny") == []
    assert load_cidrs(site_dir(fresh) / "scope.fragile") == []
    assert "no_deny_list" not in (site_dir(fresh) / "site.yml").read_text()

    assert cli.main(["quickstart", "--i-am-authorised", token]) == 0
    second = capsys.readouterr()
    (run_dir,) = run_folders(fresh)
    assert len(runs) == 1 and runs[0].run_dir == run_dir
    assert runs[0].target_range == NET_A
    saved = json.loads((run_dir / "run.json").read_text())
    assert saved["profile"] == "standard" and saved["engagement"] is None
    assert saved["authorisation"]["cidr"] == NET_A
    assert (run_dir / "report.html").is_file()
    assert f"report: {run_dir / 'report.html'}" in second.out
    assert NO_DENY in second.err                           # the empty-deny warning stays
    assert load_acknowledgement(load_site(SITE)) is not None


def test_quickstart_second_run_does_not_ask_again(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    cli.main(["quickstart"])
    token = token_of(capsys.readouterr().out)
    assert cli.main(["quickstart", "--i-am-authorised", token]) == 0
    capsys.readouterr()
    ack_before = (site_dir(fresh) / ACK_FILE).read_bytes()
    assert cli.main(["quickstart"]) == 0                   # no token: never per scan (D-24a)
    out = capsys.readouterr()
    assert "token:" not in out.out and "--i-am-authorised" not in out.err
    assert len(runs) == 2 and len(run_folders(fresh)) == 2
    assert (site_dir(fresh) / ACK_FILE).read_bytes() == ack_before


def test_quickstart_wrong_token_scans_nothing(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart", "--i-am-authorised", "00000000"]) == 2
    out = capsys.readouterr()
    err = out.err
    assert MISMATCH in err and STOPPED in err
    assert "scan site authorise" not in err                # one instruction: the quickstart line
    assert (f"To acknowledge the screen above, run scan quickstart --site {SITE} "
            f"--i-am-authorised {token_of(out.out)}") in err
    assert called == [] and runs == [] and run_folders(fresh) == []
    assert not (site_dir(fresh) / ACK_FILE).exists()


def test_quickstart_no_network_stops(fresh, monkeypatch, capsys):
    on_host(monkeypatch, ("", "", ""))                    # no usable interface
    runs = quiet_network(monkeypatch)
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart"]) == 2
    out = capsys.readouterr()
    assert onboarding.NO_NETWORK in out.err and "Traceback" not in out.err
    assert "token:" not in out.out
    assert called == [] and runs == [] and not (fresh / "runs" / SITE).exists()
    assert not (site_dir(fresh) / ACK_FILE).exists()


def test_quickstart_network_changed_asks_again(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    cli.main(["quickstart"])
    token_a = token_of(capsys.readouterr().out)
    assert cli.main(["quickstart", "--i-am-authorised", token_a]) == 0
    capsys.readouterr()

    called = run_calls(monkeypatch)
    on_host(monkeypatch, texts(**B))                       # the machine moved: a new range
    assert cli.main(["quickstart"]) == 2
    out = capsys.readouterr()
    token_b = token_of(out.out)
    assert token_b != token_a
    allow = (site_dir(fresh) / "scope.allow").read_text()
    assert allow.startswith(onboarding.PROPOSED_MARK) and NET_B in allow and NET_A not in allow
    assert f"--i-am-authorised {token_b}" in out.err
    assert f"quickstart: asks again: {NOT_ACKED}" in out.out
    assert called == [] and len(runs) == 1                 # nothing scanned until confirmed

    on_host(monkeypatch, texts(**A, mac=MAC2))             # back on A's range, another gateway
    assert cli.main(["quickstart"]) == 2
    token_a2 = token_of(capsys.readouterr().out)
    assert token_a2 not in (token_a, token_b)
    assert called == [] and len(runs) == 1
    assert cli.main(["quickstart", "--i-am-authorised", token_a2]) == 0
    assert len(runs) == 2 and runs[1].target_range == NET_A


def test_quickstart_two_networks_names_remove(fresh, monkeypatch, capsys):
    addr, route, neigh = texts(**A)
    two = (addr + "3: eth1    inet 198.51.100.10/24 brd 198.51.100.255 scope global eth1\\"
                  "       valid_lft forever\n", route, neigh)
    on_host(monkeypatch, two)
    runs = quiet_network(monkeypatch)
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart"]) == 2
    out = capsys.readouterr()
    assert "--remove" in out.err and "token:" not in out.out
    assert f"scan quickstart --site {SITE} --remove {NET_B}" in out.err
    assert called == [] and runs == [] and not (site_dir(fresh) / ACK_FILE).exists()

    assert cli.main(["quickstart", "--remove", "192.0.2.0/25"]) == 2   # not in the proposal
    err = capsys.readouterr().err
    assert "is not in the proposal" in err and "quickstart: to scan" not in err
    assert called == []

    assert cli.main(["quickstart", "--remove", NET_B]) == 2
    out = capsys.readouterr()
    token = token_of(out.out)
    assert (f"scan quickstart --site {SITE} --remove {NET_B} --i-am-authorised {token}"
            in out.err)
    assert called == []
    assert cli.main(["quickstart", "--remove", NET_B, "--i-am-authorised", token]) == 0
    assert len(runs) == 1 and runs[0].target_range == NET_A


def test_site_new_defaults(fresh, monkeypatch, capsys):
    assert cli.main(["site", "new", "lab"]) == 0
    out = capsys.readouterr().out
    site = load_site("lab")
    assert site.display_name == "lab"
    assert site.timezone == ZONE                           # the host's own (/etc/localtime)
    assert site.siem_type == "none"
    assert site.nuclei_templates == fresh / "home" / "nuclei-templates"
    raw = (site.dir / "site.yml").read_text()
    assert "nuclei_templates: ~/nuclei-templates" in raw
    lines = out.splitlines()
    first = next(i for i, x in enumerate(lines) if "scan quickstart --site lab" in x)
    managed = next(i for i, x in enumerate(lines) if "scan engagement new" in x)
    assert first < managed                                 # the free path first, the managed after

    posix = fresh / "posix-link"
    posix.symlink_to(f"/usr/share/zoneinfo/posix/{ZONE}")
    monkeypatch.setattr(onboarding, "LOCALTIME", posix)
    assert onboarding.host_timezone() == (ZONE, None)      # the tree's posix/ prefix is no zone name
    right = fresh / "right-link"
    right.symlink_to(f"/usr/share/zoneinfo/right/{ZONE}")
    assert onboarding.host_timezone(right) == (ZONE, None)

    link = fresh / "nolink"
    link.write_text("not a zone link")                     # unknown: UTC, with a note
    monkeypatch.setattr(onboarding, "LOCALTIME", link)
    assert cli.main(["site", "new", "lab2"]) == 0
    assert load_site("lab2").timezone == "UTC"
    assert "UTC" in capsys.readouterr().out


# -- the brief's three --------------------------------------------------------------------------

def test_quickstart_token_equals_site_authorise_token(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    cli.main(["quickstart"])
    token = token_of(capsys.readouterr().out)
    assert cli.main(["site", "authorise", "--site", SITE]) == 2
    assert token_of(capsys.readouterr().out) == token


def test_quickstart_deny_changed_after_the_stop_refuses(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    called = run_calls(monkeypatch)
    cli.main(["quickstart"])
    token = token_of(capsys.readouterr().out)
    deny = site_dir(fresh) / "scope.deny"
    deny.write_text(deny.read_text() + "192.0.2.77/32\n")   # the screen no longer shows this
    assert cli.main(["quickstart", "--i-am-authorised", token]) == 2
    out = capsys.readouterr()
    assert MISMATCH in out.err and cli.TOKEN_MISMATCH == MISMATCH
    assert authorisation.TOKEN_CHANGED.startswith(MISMATCH)   # site authorise keeps its own line
    assert token_of(out.out) != token                      # the new screen, its own token
    assert called == [] and runs == [] and run_folders(fresh) == []
    assert not (site_dir(fresh) / ACK_FILE).exists()


def test_quickstart_half_read_gateway_retries_without_a_token(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A, mac=None))             # the gateway not in the neighbour table
    runs = quiet_network(monkeypatch)
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart"]) == 2
    out = capsys.readouterr()
    assert GATEWAY_RETRY in out.err
    assert "token:" not in out.out and "--i-am-authorised" not in out.err
    assert called == [] and runs == [] and not (site_dir(fresh) / ACK_FILE).exists()


def test_quickstart_half_read_on_an_acknowledged_site_is_not_an_ask_again(fresh, monkeypatch,
                                                                         capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    cli.main(["quickstart"])
    assert cli.main(["quickstart", "--i-am-authorised", token_of(capsys.readouterr().out)]) == 0
    capsys.readouterr()
    called = run_calls(monkeypatch)
    on_host(monkeypatch, texts(**A, mac=None))
    assert cli.main(["quickstart"]) == 2
    out = capsys.readouterr()
    assert f"quickstart: {GATEWAY_RETRY}" in out.err
    assert "asks again" not in out.out and "token:" not in out.out
    assert called == []


# -- pins ---------------------------------------------------------------------------------------

def test_quickstart_on_a_managed_site_stops(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    cli.main(["quickstart"])
    capsys.readouterr()
    (site_dir(fresh) / "engagements" / "2026-11-lab.yml").write_text("id: 2026-11-lab\n")
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart"]) == 2
    assert authorisation.MANAGED in capsys.readouterr().err
    assert called == [] and runs == []


def test_quickstart_profile_is_carried_into_the_retype_line(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart", "--profile", "quick"]) == 2
    out = capsys.readouterr()
    token = token_of(out.out)
    assert f"scan quickstart --site {SITE} --profile quick --i-am-authorised {token}" in out.err
    assert called == []
    assert cli.main(["quickstart", "--profile", "quick", "--i-am-authorised", token]) == 0
    assert json.loads((runs[0].run_dir / "run.json").read_text())["profile"] == "quick"


# -- fix round (review of 54a51ab) ------------------------------------------------------------------

def acknowledged_and_run(fresh, monkeypatch, capsys, host=A):
    on_host(monkeypatch, texts(**host))
    cli.main(["quickstart"])
    assert cli.main(["quickstart", "--i-am-authorised", token_of(capsys.readouterr().out)]) == 0
    capsys.readouterr()


def test_quickstart_undoing_a_hand_narrowing_stops_once(fresh, monkeypatch, capsys):
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    allow = site_dir(fresh) / "scope.allow"
    allow.write_text(allow.read_text().replace(NET_A, "192.0.2.0/26"))   # narrowed, mark kept
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart"]) == 2
    err = capsys.readouterr().err
    assert (f"scope.allow held 192.0.2.0/26 and now holds all of {NET_A}; nothing scanned. Run the "
            f"same line again to scan {NET_A}; if you narrowed it by hand and want only 192.0.2.0/26, put "
            f"192.0.2.0/26 back in scope.allow, delete its first line, then use scan run --site "
            f"{SITE}") in err
    assert [str(n) for n in load_cidrs(allow)] == [NET_A]   # the write happened
    assert called == [] and len(runs) == 1
    assert cli.main(["quickstart"]) == 0                    # the same line again scans
    assert len(called) == 1 and len(runs) == 2 and runs[1].target_range == NET_A


def test_quickstart_partly_undoing_a_narrowing_stops_too(fresh, monkeypatch, capsys):
    # a marked allow edited to one narrowed slice plus another line: any undone narrowing stops
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    allow = site_dir(fresh) / "scope.allow"
    allow.write_text(allow.read_text().replace(NET_A, "192.0.2.0/26\n198.51.100.0/28"))
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart"]) == 2
    assert "now holds all of" in capsys.readouterr().err
    assert called == [] and len(runs) == 1


def test_quickstart_move_between_acknowledged_networks_never_stops(fresh, monkeypatch, capsys):
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys, host=A)
    acknowledged_and_run(fresh, monkeypatch, capsys, host=B)
    assert len(runs) == 2
    on_host(monkeypatch, texts(**A))                       # back on A: replaced B, not inside A
    assert cli.main(["quickstart"]) == 0
    on_host(monkeypatch, texts(**B))
    assert cli.main(["quickstart"]) == 0                   # ONECLICK-2 E: no stop, no ask
    out = capsys.readouterr()
    assert "token:" not in out.out and "nothing scanned" not in out.err
    assert len(runs) == 4 and runs[3].target_range == NET_B


def test_quickstart_unmarked_allow_stops_and_is_left_alone(fresh, monkeypatch, capsys):
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    allow = site_dir(fresh) / "scope.allow"
    allow.write_text("192.0.2.0/26\n")                    # a person's file: no first-line mark
    before = allow.read_bytes()
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart"]) == 2
    assert "not written by scan scope propose" in capsys.readouterr().err
    assert allow.read_bytes() == before
    assert called == [] and len(runs) == 1


def test_quickstart_after_an_engine_version_change_asks_again(fresh, monkeypatch, capsys):
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    f = site_dir(fresh) / ACK_FILE
    text = f.read_text()
    assert f"version: {authorisation.ACK_VERSION}" in text
    f.write_text(text.replace(f"version: {authorisation.ACK_VERSION}", "version: 1"))
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart"]) == 2
    out = capsys.readouterr()
    assert "quickstart: asks again:" in out.out and "older engine" in out.out
    token = token_of(out.out)
    assert called == [] and len(runs) == 1
    assert cli.main(["quickstart", "--i-am-authorised", token]) == 0
    assert "replaced a version-1 acknowledgement" in capsys.readouterr().out
    assert len(runs) == 2


def test_quickstart_edited_acknowledgement_of_this_version_still_refuses(fresh, monkeypatch,
                                                                         capsys):
    # only another engine version's file becomes an ask; an edited one stays a refusal
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    f = site_dir(fresh) / ACK_FILE
    f.write_text(f.read_text().replace("by_user: ", "by_user: x", 1))
    called = run_calls(monkeypatch)
    assert cli.main(["quickstart"]) == 2
    out = capsys.readouterr()
    assert "edited after it was acknowledged" in out.err and "token:" not in out.out
    assert called == [] and len(runs) == 1


def test_quickstart_token_given_on_an_acknowledged_network_is_not_used(fresh, monkeypatch,
                                                                     capsys):
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    assert cli.main(["quickstart", "--i-am-authorised", "00000000"]) == 0
    assert "already acknowledged: --i-am-authorised not used" in capsys.readouterr().out
    assert len(runs) == 2
