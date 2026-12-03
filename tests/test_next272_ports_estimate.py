"""NEXT 272: the ports stage in the estimate shown before Start (scan time is a hard limit, Swayam 20 Nov).

Before discovery the live count is the one unknown, so the proposal gives no guessed live share (UNKNOWN-ENV-30N: one
network's share says nothing about the next). It gives the per-device figure and the upper bound if every address the
scan would touch answers. Both come from estimate.estimate("ports"), with the inputs the ports stage itself uses
(extra_ports_or_why, the site's intensity, the quickstart profile). The count is the one the sweep touches: the
network's hosts, minus this machine, minus every scope.deny address (discover._sweep_list → scope.hosts).

RFC 5737 addresses only; every host text injected (scopeprop.read_host patched); tools.find patched, no tool runs.
"""
import importlib
import json
from pathlib import Path

import pytest

from scanengine import autofragile, cli, engagement, estimate, scopeprop
from scanengine.intensity import DEFAULT_INTENSITY, parse_intensity, resolve_intensity
from scanengine.site import load_site

from test_scope_propose_cli import A, propose_cli, site_new, texts

def prestart():
    return importlib.import_module("scanengine.prestart")       # imported here, so a RED run fails test by test


BASE = 253 - 1          # the network's hosts minus this machine (address_count), minus the template's gateway deny line


KEYS = {"ports_estimate_max_s", "ports_estimate_max", "ports_s_per_device", "ports_estimate_targets",
        "ports_estimate_profile", "ports_estimate_basis", "ports_estimate_floor"}


@pytest.fixture
def sites(tmp_path, monkeypatch):
    d = tmp_path / "sites"
    d.mkdir()
    monkeypatch.setenv("SCAN_SITES_DIR", str(d))
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    return d


def naabu(monkeypatch, found: bool):
    """tools.find is a PATH lookup: nothing runs. The proposal never probes a tool (tools.inventory, probe=False)."""
    real = cli.tools.find
    monkeypatch.setattr(cli.tools, "find", lambda name, search=None: (
        ("/x/naabu" if found else None) if name == "naabu" else real(name, search)))


def expected(targets, *, found, intensity=DEFAULT_INTENSITY, extra=(), rules=None, profile=cli.QUICKSTART_PROFILE):
    prof = engagement.load_profiles(cli.CONFIG / "profiles.yml")[profile]
    ports, _ = autofragile.extra_ports_or_why(prof, extra, cli.CONFIG, rules, found)
    resolved, _ = resolve_intensity(intensity)
    return estimate.estimate("ports", {"hosts": targets, "naabu": found, "ports": prof.get("top_ports", 100),
                                       "extra": len(ports)}, resolved)


def doc_of(monkeypatch, capsys, *argv, host=None):
    capsys.readouterr()
    assert propose_cli(monkeypatch, host or texts(**A), "--site", "lab", "--json", *argv) == 0
    return json.loads(capsys.readouterr().out)


def append(site_dir: Path, name: str, text: str):
    f = site_dir / name
    f.write_text((f.read_text() if f.exists() else "") + text)


# -- the JSON -------------------------------------------------------------------------------------------------------

def test_the_proposal_carries_the_ports_bound_keys(sites, monkeypatch, capsys):
    site_new()
    naabu(monkeypatch, True)
    doc = doc_of(monkeypatch, capsys)
    assert KEYS <= set(doc)
    assert doc["ports_estimate_targets"] == BASE and doc["ports_estimate_profile"] == "standard"
    assert doc["ports_estimate_max"] == estimate.duration_text(round(doc["ports_estimate_max_s"]))
    assert doc["ports_estimate_max"] == estimate.duration_text(doc["ports_estimate_max_s"])
    assert doc["ports_s_per_device"] == max(1, round(doc["ports_estimate_max_s"] / BASE))          # NIT-4: whole seconds
    assert doc["ports_estimate_basis"] is None


def test_the_profile_is_the_one_quickstart_starts():
    assert cli.QUICKSTART_PROFILE == "standard"
    std, quick = expected(BASE, found=True), expected(BASE, found=True, profile="quick")
    assert std != quick                                   # common_ports and the profile's ports move it


@pytest.mark.parametrize("found", [True, False])
def test_naabu_found_or_not_moves_it(sites, monkeypatch, capsys, found):
    site_new()
    naabu(monkeypatch, found)
    assert doc_of(monkeypatch, capsys)["ports_estimate_max_s"] == expected(BASE, found=found)


def test_without_naabu_the_bound_is_higher_under_scale(sites, monkeypatch, capsys):
    site_new()
    naabu(monkeypatch, True)
    with_naabu = doc_of(monkeypatch, capsys)["ports_estimate_max_s"]
    naabu(monkeypatch, False)
    assert doc_of(monkeypatch, capsys)["ports_estimate_max_s"] > with_naabu


def test_the_proposal_runs_no_tool(sites, monkeypatch, capsys):
    site_new()
    monkeypatch.setattr(cli.tools, "identify", lambda *a, **k: pytest.fail("identify ran a tool"))
    monkeypatch.setattr(cli.tools, "identity_check", lambda *a, **k: pytest.fail("identity_check ran a tool"))
    monkeypatch.setattr(cli.tools, "version", lambda *a, **k: pytest.fail("version ran a tool"))
    monkeypatch.setattr(cli.tools, "has_raw_caps", lambda *a, **k: pytest.fail("getcap ran"))
    naabu(monkeypatch, True)
    doc_of(monkeypatch, capsys)


def test_the_sites_intensity_moves_it(sites, monkeypatch, capsys):
    d = site_new()
    naabu(monkeypatch, True)
    scale = doc_of(monkeypatch, capsys)["ports_estimate_max_s"]
    append(d, "site.yml", "intensity: { preset: today }\n")
    today = parse_intensity({"preset": "today"}, d / "site.yml", required=True)
    got = doc_of(monkeypatch, capsys)["ports_estimate_max_s"]
    assert got == expected(BASE, found=True, intensity=today) and got != scale


def test_the_sites_extra_ports_move_it(sites, monkeypatch, capsys):
    d = site_new()
    naabu(monkeypatch, False)
    before = doc_of(monkeypatch, capsys)["ports_estimate_max_s"]
    append(d, "site.yml", "ports: { extra: [23456, 47808, 20000] }\n")
    got = doc_of(monkeypatch, capsys)["ports_estimate_max_s"]
    assert got == expected(BASE, found=False, extra=load_site("lab").ports_extra()) and got > before


def test_a_broken_ruleset_bills_the_stages_fallback_and_says_so(sites, monkeypatch, capsys):
    d = site_new()
    naabu(monkeypatch, True)
    (d / "rules.yml").write_text("fragile: [\n")
    doc = doc_of(monkeypatch, capsys)
    assert doc["ports_estimate_basis"] == "signature_ports_failed"
    assert doc["ports_estimate_max_s"] == expected(BASE, found=True, rules=d / "rules.yml")


# -- the count: what the sweep would touch --------------------------------------------------------------------------

def test_deny_addresses_are_not_counted(sites, monkeypatch, capsys):
    d = site_new()
    naabu(monkeypatch, True)
    append(d, "scope.deny", "192.0.2.128/26\n")                 # 64 hosts, none of them this machine
    doc = doc_of(monkeypatch, capsys)
    assert doc["ports_estimate_targets"] == BASE - 64
    assert doc["ports_estimate_max_s"] == expected(BASE - 64, found=True)


def test_this_machine_denied_is_not_taken_off_twice(sites, monkeypatch, capsys):
    d = site_new()
    naabu(monkeypatch, True)
    append(d, "scope.deny", "192.0.2.10/32\n192.0.2.1/32\n")   # this machine (already out) and the gateway
    assert doc_of(monkeypatch, capsys)["ports_estimate_targets"] == BASE


def test_the_bound_matches_the_sweep_list(sites, monkeypatch, capsys):
    """The same count scope.hosts gives the discover stage, local address excluded."""
    d = site_new()
    naabu(monkeypatch, True)
    append(d, "scope.deny", "192.0.2.200/29\n192.0.2.64/30\n")
    doc = doc_of(monkeypatch, capsys, "--write")
    scope = load_site("lab").scope()
    assert doc["ports_estimate_targets"] == len(scope.hosts("192.0.2.0/24", exclude={"192.0.2.10"}, links=()))


def test_a_deny_file_that_does_not_load_gives_no_estimate_at_all(sites, monkeypatch, capsys):
    """The site refuses before any figure is built, so no bound is ever counted without its deny list."""
    d = site_new()
    naabu(monkeypatch, True)
    append(d, "scope.deny", "192.0.2.5/24\n")                    # host bits: load_cidrs refuses it
    capsys.readouterr()
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--json") == 2
    assert "ports_estimate" not in capsys.readouterr().out


def test_everything_denied_gives_no_per_device_figure(sites, monkeypatch, capsys):
    d = site_new()
    naabu(monkeypatch, True)
    append(d, "scope.deny", "192.0.2.0/24\n")
    doc = doc_of(monkeypatch, capsys)
    assert doc["ports_estimate_targets"] == 0 and doc["ports_s_per_device"] is None


def test_the_discover_line_is_unchanged(sites, monkeypatch, capsys):
    """The discover estimate keeps address_count (pinned elsewhere); only the new bound takes deny off."""
    d = site_new()
    naabu(monkeypatch, True)
    append(d, "scope.deny", "192.0.2.128/26\n")
    resolved, _ = resolve_intensity(DEFAULT_INTENSITY)
    assert doc_of(monkeypatch, capsys)["discover_estimate_s"] == estimate.estimate("discover", {"targets": 253}, resolved)


def test_profiles_that_do_not_load_give_unknown_not_a_crash(sites, monkeypatch, capsys):
    site_new()
    naabu(monkeypatch, True)

    def broken(path):
        raise engagement.ProfileError("profiles.yml: broken")
    monkeypatch.setattr(engagement, "load_profiles", broken)
    doc = doc_of(monkeypatch, capsys)
    assert (doc["ports_estimate_max_s"], doc["ports_estimate_max"], doc["ports_s_per_device"]) == (None, "unknown", None)


# -- no site, the module, the text ----------------------------------------------------------------------------------

def test_the_siteless_proposal_has_the_same_keys_and_default_intensity(monkeypatch):
    naabu(monkeypatch, True)
    proposal = scopeprop.propose(*texts(**A))
    doc = cli._siteless_proposal(proposal, ())
    assert KEYS <= set(doc)
    assert doc["ports_estimate_targets"] == 253
    assert doc["ports_estimate_max_s"] == expected(253, found=True)


def test_prestart_is_one_function_both_callers_use():
    src = (Path(cli.__file__)).read_text()
    assert src.count("prestart.ports_bound(") == 1              # review b3fd9efe MUST-1: only in cli._estimate_keys
    assert src.count("_estimate_keys(") == 4                   # its def; scope propose, the siteless proposal, _scan_site
    fake = (Path(__file__).parent / "fake_quickstart.py").read_text()
    assert "prestart.ports_bound(" in fake                      # the UI tests' fake shows the same figure


def test_ports_bound_sums_networks_and_holds_no_office_figure():
    resolved, _ = resolve_intensity(DEFAULT_INTENSITY)
    one = prestart().ports_bound([("192.0.2.0/24", "192.0.2.10", 253)], deny=(), intensity=DEFAULT_INTENSITY,
                               ports_extra=(), site_rules=None, naabu=True)
    two = prestart().ports_bound([("192.0.2.0/24", "192.0.2.10", 253), ("198.51.100.0/24", "198.51.100.10", 253)],
                               deny=(), intensity=DEFAULT_INTENSITY, ports_extra=(), site_rules=None, naabu=True)
    assert two["ports_estimate_targets"] == 506 and two["ports_estimate_max_s"] > one["ports_estimate_max_s"]
    src = Path(prestart().__file__).read_text()
    assert "%" not in src                                      # no share of live devices (NIT-7: the bare ban covers it)


def test_the_text_output_prints_the_ports_line(sites, monkeypatch, capsys):
    site_new()
    naabu(monkeypatch, True)
    capsys.readouterr()
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab") == 0
    out = capsys.readouterr().out
    (ln,) = [x for x in out.splitlines() if x.strip().startswith("ports estimate:")]
    mx = estimate.duration_text(expected(BASE, found=True))
    assert f"at most about {mx} if all {BASE} addresses answer" in ln and "for each device found" in ln
    assert "%" not in ln and "standard profile" in ln



# -- review b3fd9efe round ------------------------------------------------------------------------------------------------
import contextlib
import io

from scanengine import authorisation, sitecover

EXTRA = (23456, 47808, 20000)


def _today_site():
    """A site at `today` with three extra ports and a /26 deny: the shape whose figure the siteless one under-promised."""
    d = site_new()
    (d / "scope.allow").write_text("192.0.2.0/24\n")
    append(d, "site.yml", "intensity: { preset: today }\nports: { extra: [23456, 47808, 20000] }\n")
    append(d, "scope.deny", "192.0.2.128/26\n")
    return d


def _item(d):
    return sitecover.CoverItem("lab", "Lab", "2026-11-30T10:00:00+00:00", "created", None, ("192.0.2.0/24",), 2, 0,
                               ("192.0.2.1/32", "192.0.2.128/26"), (), False, True, True, None, None)


def _site_doc(monkeypatch, capsys):
    return doc_of(monkeypatch, capsys)        # scope propose --site lab --json: what the site's run bills


def _qs(monkeypatch, *argv):
    host = texts(**A)
    monkeypatch.setattr(scopeprop, "read_host", lambda *a, **k: host)
    monkeypatch.setattr(cli, "_acknowledge", lambda site, network, token, **k: 2)       # stop at the screen
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        rc = cli.main(["quickstart", "--json", *argv])
    return rc, json.loads(buf.getvalue())


ESTIMATE_KEYS = KEYS | {"discover_estimate_s", "discover_estimate"}


def test_must1_the_exact_winner_ask_shows_the_sites_own_figure(sites, monkeypatch, capsys):
    d = _today_site()
    naabu(monkeypatch, True)
    want = _site_doc(monkeypatch, capsys)
    item = _item(d)
    monkeypatch.setattr(sitecover, "covering_sites", lambda *a, **k: [item])
    monkeypatch.setattr(sitecover, "select", lambda items, network: sitecover.Selection("exact", items=(item,), winner=item))
    rc, out = _qs(monkeypatch, "--site-per-network")
    assert rc == 2 and out["site"] == "lab" and out["proposal"]["site"] is None          # the contract: proposal.site null
    got = out["proposal"]
    assert {k: got[k] for k in ESTIMATE_KEYS} == {k: want[k] for k in ESTIMATE_KEYS}
    assert got["ports_estimate_targets"] == 253 - 1 - 64 and got["ports_estimate_max_s"] == expected(     # gateway /32, the /26
        188, found=True, intensity=load_site("lab").intensity, extra=EXTRA)


def test_must1_the_use_site_ask_shows_the_sites_own_figure(sites, monkeypatch, capsys):
    d = _today_site()
    naabu(monkeypatch, True)
    want = _site_doc(monkeypatch, capsys)
    host = texts(**A)
    (network,) = scopeprop.propose(*host).networks
    token = authorisation.snapshot(load_site("lab"), network).token
    out = {"proposal": cli._siteless_proposal(scopeprop.propose(*host), ()), "site": None, "screen": None, "choices": []}
    args = cli.build_parser().parse_args(["quickstart", "--json", "--site-per-network", "--use-site", "lab",
                                          "--i-am-authorised", token])
    monkeypatch.setattr(cli, "_acknowledge", lambda site, network, token, **k: 2)
    with contextlib.redirect_stdout(io.StringIO()):
        cli._cover_ask(args, out, host, network, [_item(d)])
    assert out["site"] == "lab" and out["proposal"]["site"] is None
    assert {k: out["proposal"][k] for k in ESTIMATE_KEYS} == {k: want[k] for k in ESTIMATE_KEYS}


def test_minor2_quickstart_profile_full_shows_its_own_figure(sites, monkeypatch, capsys):
    site_new()
    naabu(monkeypatch, True)
    _, out = _qs(monkeypatch, "--site", "lab", "--profile", "full")
    p = out["proposal"]
    n = p["ports_estimate_targets"]
    assert p["ports_estimate_profile"] == "full" and p["ports_estimate_max_s"] == expected(n, found=True, profile="full")
    assert p["ports_estimate_max_s"] != expected(n, found=True)                   # not the standard figure
    doc = cli._siteless_proposal(scopeprop.propose(*texts(**A)), (), "quick")
    assert doc["ports_estimate_profile"] == "quick" and doc["ports_estimate_max_s"] == expected(253, found=True, profile="quick")


def test_minor3_nit4_the_words_carry_the_floor_about_and_whole_seconds(sites, monkeypatch, capsys):
    site_new()
    naabu(monkeypatch, True)
    doc = doc_of(monkeypatch, capsys)
    floor = expected(1, found=True)
    assert doc["ports_estimate_floor"] == estimate.duration_text(round(floor))
    assert doc["ports_estimate_max"] == estimate.duration_text(round(expected(BASE, found=True)))
    assert type(doc["ports_s_per_device"]) is int and doc["ports_s_per_device"] >= 1
    line = prestart().words(doc)
    assert line == (f"about {doc['ports_s_per_device']} s for each device found (at least {doc['ports_estimate_floor']} if only "
                    f"one answers), at most about {doc['ports_estimate_max']} if all {BASE} addresses answer (standard profile)")
    assert ".0 s" not in line


def test_nit5_the_keys_are_documented():
    root = Path(cli.__file__).resolve().parents[1]
    for doc in (root / "docs" / "superpowers" / "specs" / "2026-11-24-quickstart-json.md",
                root / "docs" / "superpowers" / "specs" / "2026-11-25-quickstart-site-per-network.md"):
        text = doc.read_text()
        for key in KEYS:
            assert key in text, (doc.name, key)
