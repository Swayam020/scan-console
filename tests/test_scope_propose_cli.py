"""`scan scope propose` (Z0.1, ONECLICK-1/2/3/4): show this host's network, write it on request. It shows no
token: the token is printed only where it is checked, on `scan site authorise`'s screen (ONECLICK-4 (d)).

Writes scope files. Every site is made under tmp_path with `scan site new` from the committed example
(read-only here), and every host text is injected (`scopeprop.read_host` patched, never `hostnet.run`).
RFC 5737 addresses and MACs from the documentation block 00:00:5e:00:53:xx only; no network, no tool.
"""
import hashlib
import json
import shutil
from pathlib import Path

import pytest
import yaml

from scanengine import authorisation, cli, onboarding, scopeprop
from scanengine.onboarding import PROPOSED_MARK, TEMPLATE_DIR, OnboardingError, write_proposed_scope
from scanengine.scopeprop import propose
from scanengine.site import SCOPE_FILES, load_site

REPO = Path(__file__).resolve().parents[1]
EXAMPLE = REPO / "sites" / "example"
MAC1 = "00:00:5e:00:53:01"
MAC2 = "00:00:5e:00:53:02"
ONE_NETWORK = "one network per scan for now: drop the others with --remove CIDR"
NO_NETWORK = "no network to propose: connect this machine to the network you want to scan"


def line(iface, ip, prefix):
    return f"2: {iface}    inet {ip}/{prefix} brd 255.255.255.255 scope global {iface}\\       valid_lft forever\n"


def texts(ip="192.0.2.10", prefix=24, gw="192.0.2.1", mac=MAC1, iface="eth0", extra=""):
    """The three `ip -4` answers for a host on one network (plus `extra` addr lines); gw None = no
    default route, mac None = the gateway is not in the neighbour table."""
    addr = line(iface, ip, prefix) + extra
    route = f"203.0.113.1 via {gw} dev {iface} src {ip} uid 0\n    cache\n" if gw else ""
    neigh = f"{gw} dev {iface} lladdr {mac} REACHABLE\n" if gw and mac else ""
    return addr, route, neigh


A = dict(ip="192.0.2.10", gw="192.0.2.1")              # 192.0.2.0/24
B = dict(ip="198.51.100.10", gw="198.51.100.1")        # 198.51.100.0/24
TWO = texts(**A, extra=line("eth1", "198.51.100.10", 24))


@pytest.fixture
def sites(tmp_path, monkeypatch):
    d = tmp_path / "sites"
    d.mkdir()
    monkeypatch.setenv("SCAN_SITES_DIR", str(d))
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    return d


def no_token(out: str) -> bool:
    """Neither a token line nor any token word: propose never shows one, text or JSON."""
    return "token" not in out


def site_new(name="lab") -> Path:
    assert cli.main(["site", "new", name, "--display-name", "Lab Org", "--timezone", "UTC",
                     "--nuclei-templates", "~/nuclei-templates", "--siem", "none"]) == 0
    return Path(load_site(name).dir)


def propose_cli(monkeypatch, host_texts, *argv):
    monkeypatch.setattr(scopeprop, "read_host", lambda *a, **k: host_texts)
    return cli.main(["scope", "propose", *argv])


def snapshot(d: Path) -> dict:
    return {p.relative_to(d).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(d.rglob("*")) if p.is_file()}


def header(f: Path) -> str:
    """The template file's leading comment lines, as the write keeps them."""
    out = []
    for x in f.read_text(encoding="utf-8").splitlines(keepends=True):
        if not x.startswith("#"):
            break
        out.append(x)
    return "".join(out)


def net(**kw):
    (n,) = propose(*texts(**kw)).networks
    return n


# -- show ---------------------------------------------------------------------------------------------

def test_propose_prints_and_writes_nothing(sites, monkeypatch, capsys):
    d = site_new()
    before = snapshot(sites)
    capsys.readouterr()
    rc = propose_cli(monkeypatch, texts(**A, extra=line("tailscale0", "198.51.100.77", 32)),
                     "--site", "lab")
    out = capsys.readouterr().out
    assert rc == 0
    assert snapshot(sites) == before
    assert no_token(out)                          # ONECLICK-4 (d): printed only where it is checked
    assert "192.0.2.0/24" in out and "eth0" in out and "192.0.2.1" in out and MAC1 in out
    assert "253" in out and "discover estimate" in out
    assert "tailscale0 198.51.100.77/32" in out and scopeprop.R_IFACE in out    # the exclusion, why
    assert not (d / authorisation.ACK_FILE).exists()


def test_propose_never_shows_a_token_and_authorise_does(sites, monkeypatch, capsys):
    """Pen ruling (d): no token in propose's text or JSON, preview or --write; `scan site authorise`
    shows it on its own screen (every hashed value) and accepts it. An uppercase MAC is one network."""
    site_new()
    for mac in (MAC1, MAC1.upper()):
        host = texts(**A, mac=mac)
        for more in ((), ("--write",), ("--json",), ("--write", "--json")):
            capsys.readouterr()
            assert propose_cli(monkeypatch, host, "--site", "lab", *more) == 0
            out = capsys.readouterr().out
            assert no_token(out), more
            if "--json" in more:
                assert "token" not in json.loads(out)
    capsys.readouterr()
    monkeypatch.setattr(scopeprop, "read_host", lambda *a, **k: texts(**A, mac=MAC1.upper()))
    assert cli.main(["site", "authorise", "--site", "lab"]) == 2
    (shown,) = [x.split("token: ")[1] for x in capsys.readouterr().out.splitlines()
                if x.strip().startswith("token: ")]
    assert shown == authorisation.network_token(load_site("lab"), net(**A))
    assert cli.main(["site", "authorise", "--site", "lab", "--i-am-authorised", shown]) == 0
    assert authorisation.load_acknowledgement(load_site("lab")) is not None


def test_no_gateway_note_printed(sites, monkeypatch, capsys):
    """ONECLICK-3: a network with no gateway is proposed, and the note says what that costs."""
    site_new()
    capsys.readouterr()
    rc = propose_cli(monkeypatch, texts(ip="192.0.2.10", gw=None), "--site", "lab")
    out = capsys.readouterr().out
    assert rc == 0 and "192.0.2.0/24" in out
    assert "a move is detected by the address range only" in out and "(why: no-default-route)" in out
    assert no_token(out)


# -- write --------------------------------------------------------------------------------------------

def test_write_on_fresh_site(sites, monkeypatch, capsys):
    d = site_new()
    rc = propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write")
    assert rc == 0
    allow = (d / "scope.allow").read_text(encoding="utf-8")
    assert allow == onboarding.proposed_allow_text(("192.0.2.0/24",))
    assert allow.startswith(PROPOSED_MARK + "\n") and allow.endswith("\n192.0.2.0/24\n")
    assert (d / "scope.deny").read_text(encoding="utf-8") == header(TEMPLATE_DIR / "scope.deny")
    assert (d / "scope.fragile").read_text(encoding="utf-8") == header(TEMPLATE_DIR / "scope.fragile")
    assert "no_deny_list" not in (d / "site.yml").read_text(encoding="utf-8")       # ONECLICK-2 G
    assert "no_deny_list" not in yaml.safe_load((d / "site.yml").read_text(encoding="utf-8"))
    site = load_site("lab")
    assert [str(n) for n in site.scope().allow] == ["192.0.2.0/24"] and not site.scope().deny
    assert site.no_deny_list is None
    assert not [p for p in d.iterdir() if p.name.endswith(".tmp")]               # no temp left behind


def test_rewrite_own_file_allowed(sites, monkeypatch):
    d = site_new()
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write") == 0
    first = snapshot(d)
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write") == 0     # identical
    assert snapshot(d) == first
    assert propose_cli(monkeypatch, texts(**B), "--site", "lab", "--write") == 0     # another one
    assert (d / "scope.allow").read_text() == onboarding.proposed_allow_text(("198.51.100.0/24",))
    assert [str(n) for n in load_site("lab").scope().allow] == ["198.51.100.0/24"]


def test_write_refuses_hand_edited_scope(sites, monkeypatch, capsys):
    d = site_new()
    (d / "scope.allow").write_text("198.51.100.0/24\n")
    before = snapshot(d)
    rc = propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write")
    assert rc == 2 and "--replace" in capsys.readouterr().err
    assert snapshot(d) == before
    # --replace is the operator's own word that the hand edit may go
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write", "--replace") == 0
    assert (d / "scope.allow").read_text() == onboarding.proposed_allow_text(("192.0.2.0/24",))
    # a mark anywhere but the first line is not the mark
    (d / "scope.allow").write_text("192.0.2.0/24\n" + PROPOSED_MARK + "\n")
    with pytest.raises(OnboardingError, match="--replace"):
        write_proposed_scope(d, ("192.0.2.0/24",), replace=False)


def test_empty_or_template_allow_may_be_written(sites, monkeypatch):
    d = site_new()
    assert (d / "scope.allow").read_bytes() == (TEMPLATE_DIR / "scope.allow").read_bytes()
    write_proposed_scope(d, ("192.0.2.0/24",), replace=False)      # the template's own copy
    (d / "scope.allow").write_text("")
    write_proposed_scope(d, ("198.51.100.0/24",), replace=False)   # an empty file
    assert (d / "scope.allow").read_text() == onboarding.proposed_allow_text(("198.51.100.0/24",))


def test_hand_edited_deny_kept(sites, monkeypatch):
    d = site_new()
    (d / "scope.deny").write_text("# ours\n192.0.2.200/32   # the boss's laptop\n")
    (d / "scope.fragile").write_text("# ours\n192.0.2.60/32\n")
    deny, fragile = (d / "scope.deny").read_bytes(), (d / "scope.fragile").read_bytes()
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write") == 0
    assert (d / "scope.deny").read_bytes() == deny
    assert (d / "scope.fragile").read_bytes() == fragile
    assert [str(n) for n in load_site("lab").scope().deny] == ["192.0.2.200/32"]


def test_remove_only_narrows(sites, monkeypatch, capsys):
    d = site_new()
    before = snapshot(d)
    capsys.readouterr()
    rc = propose_cli(monkeypatch, TWO, "--site", "lab", "--remove", "203.0.113.0/24", "--write")
    assert rc == 2 and "not in the proposal" in capsys.readouterr().err
    # a CIDR inside a proposed one is not one of them either: nobody types a range (D-25)
    rc = propose_cli(monkeypatch, TWO, "--site", "lab", "--remove", "192.0.2.0/25", "--write")
    assert rc == 2 and "not in the proposal" in capsys.readouterr().err
    assert snapshot(d) == before
    rc = propose_cli(monkeypatch, TWO, "--site", "lab", "--remove", "198.51.100.0/24", "--write")
    assert rc == 0
    assert [str(n) for n in load_site("lab").scope().allow] == ["192.0.2.0/24"]


def test_two_networks_need_remove(sites, monkeypatch, capsys):
    d = site_new()
    before = snapshot(d)
    capsys.readouterr()
    rc = propose_cli(monkeypatch, TWO, "--site", "lab")         # shown: both, and no token
    out = capsys.readouterr().out
    assert rc == 0 and "192.0.2.0/24" in out and "198.51.100.0/24" in out
    assert ONE_NETWORK in out and "token:" not in out
    rc = propose_cli(monkeypatch, TWO, "--site", "lab", "--write")      # ONECLICK-2 F
    assert rc == 2 and ONE_NETWORK in capsys.readouterr().err
    assert snapshot(d) == before
    rc = propose_cli(monkeypatch, TWO, "--site", "lab", "--remove", "192.0.2.0/24", "--write")
    out = capsys.readouterr().out
    eth1 = next(n for n in propose(*TWO).networks if n.iface == "eth1")    # no gateway: the route is eth0's
    assert rc == 0 and eth1.cidr in out and no_token(out)
    assert [str(n) for n in load_site("lab").scope().allow] == ["198.51.100.0/24"]


def test_empty_proposal_refuses_write(sites, monkeypatch, capsys):
    d = site_new()
    before = snapshot(d)
    capsys.readouterr()
    only_vpn = (line("wg0", "198.51.100.5", 24), "", "")
    for argv in (("--write",), ()):
        rc = propose_cli(monkeypatch, only_vpn, "--site", "lab", *argv)
        captured = capsys.readouterr()
        assert rc == 2 and NO_NETWORK in captured.err
        assert "wg0 198.51.100.5/24" in captured.out                # why, still shown
    assert propose_cli(monkeypatch, ("", "", ""), "--site", "lab", "--write") == 2
    assert NO_NETWORK in capsys.readouterr().err
    # every proposed network removed is no network either
    rc = propose_cli(monkeypatch, texts(**A), "--site", "lab", "--remove", "192.0.2.0/24", "--write")
    assert rc == 2 and "removed" in capsys.readouterr().err
    assert snapshot(d) == before
    with pytest.raises(OnboardingError, match="no network"):
        write_proposed_scope(d, (), replace=False)


def test_example_site_refused(sites, monkeypatch, capsys):
    """[R:M10] a folder named like the template, and the committed template itself."""
    shutil.copytree(EXAMPLE, sites / "example")
    before = snapshot(sites / "example")
    capsys.readouterr()
    rc = propose_cli(monkeypatch, texts(**A), "--site", "example", "--write")
    assert rc == 2 and "sites/example is the template" in capsys.readouterr().err
    assert propose_cli(monkeypatch, texts(**A), "--site", "example", "--write", "--replace") == 2
    assert snapshot(sites / "example") == before
    assert propose_cli(monkeypatch, texts(**A), "--site", "example") == 0     # showing is harmless
    committed = snapshot(EXAMPLE)
    with pytest.raises(OnboardingError, match="sites/example is the template"):
        write_proposed_scope(EXAMPLE, ("192.0.2.0/24",), replace=True)
    assert snapshot(EXAMPLE) == committed


def test_json_output_shape(sites, monkeypatch, capsys):
    site_new()
    capsys.readouterr()
    host = texts(**A, extra=line("docker0", "198.51.100.1", 24) + line("eth1", "198.51.100.9", 32))
    rc = propose_cli(monkeypatch, host, "--site", "lab", "--json")
    out = capsys.readouterr().out
    assert rc == 0
    doc = json.loads(out)                                   # one object, nothing beside it
    assert doc["site"] == "lab" and doc["written"] is False
    assert doc["networks"] == [{"cidr": "192.0.2.0/24", "iface": "eth0", "scanner_ip": "192.0.2.10",
                                "gateway_ip": "192.0.2.1", "gateway_mac": MAC1,
                                "address_count": 253, "no_gateway_reason": None}]
    assert doc["removed"] == []
    assert {"interface": "docker0 198.51.100.1/24", "reason": scopeprop.R_IFACE} in doc["excluded"]
    assert all(set(e) == {"interface", "reason"} for e in doc["excluded"])
    assert isinstance(doc["notes"], list)
    assert isinstance(doc["discover_estimate_s"], int) and doc["discover_estimate"]
    assert set(doc) == {"site", "networks", "removed", "excluded", "notes", "discover_estimate_s",
                        "discover_estimate", "written", "unchanged", "replaced",
                        # NEXT 272: the ports bound (tests/test_next272_ports_estimate.py)
                        "ports_estimate_max_s", "ports_estimate_max", "ports_s_per_device", "ports_estimate_targets",
                        "ports_estimate_profile", "ports_estimate_basis", "ports_estimate_floor"}    # no token
    # written, and two networks: no token, and the one-network line among the notes
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--json", "--write") == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["written"] is True and doc["unchanged"] is False
    assert doc["replaced"] == []                  # the template's own 192.0.2.0/24 was there already
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--json", "--write") == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["written"] is False and doc["unchanged"] is True
    # the MAC is lowercase, however the neighbour table printed it
    assert propose_cli(monkeypatch, texts(**A, mac=MAC1.upper()), "--site", "lab", "--json") == 0
    assert json.loads(capsys.readouterr().out)["networks"][0]["gateway_mac"] == MAC1
    assert propose_cli(monkeypatch, TWO, "--site", "lab", "--json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert ONE_NETWORK in doc["notes"] and len(doc["networks"]) == 2


def test_half_read_gateway_shows_no_token(sites, monkeypatch, capsys):
    """A gateway known by address but not yet in the neighbour table: the retry note, no token
    (`scan site authorise` gives none either), and the scope may still be written."""
    d = site_new()
    capsys.readouterr()
    rc = propose_cli(monkeypatch, texts(**A, mac=None), "--site", "lab", "--write")
    out = capsys.readouterr().out
    assert rc == 0 and "token:" not in out and "retry in a moment" in out
    assert [str(n) for n in load_site("lab").scope().allow] == ["192.0.2.0/24"]
    assert (d / "scope.allow").read_text().startswith(PROPOSED_MARK)


def test_scope_files_named_are_the_three():
    assert SCOPE_FILES == ("scope.allow", "scope.deny", "scope.fragile")
    assert PROPOSED_MARK == "# written by scan scope propose"


# -- fix round 1 ----------------------------------------------------------------------------------------

def test_managed_site_refused(sites, monkeypatch, capsys):
    """D-26 [R:M6]: a site with any engagement is managed: --write is refused, --replace or not."""
    d = site_new()
    (d / "engagements" / "e1.yml").write_text("id: e1\n")
    before = snapshot(d)
    capsys.readouterr()
    for argv in (("--write",), ("--write", "--replace")):
        rc = propose_cli(monkeypatch, texts(**A), "--site", "lab", *argv)
        assert rc == 2 and authorisation.MANAGED in capsys.readouterr().err
    with pytest.raises(OnboardingError, match=onboarding.MANAGED_REFUSAL):
        write_proposed_scope(d, ("192.0.2.0/24",), replace=True)
    assert snapshot(d) == before
    # shown, with the refusal as a note, no token and no next step [S4]
    rc = propose_cli(monkeypatch, texts(**A), "--site", "lab")
    out = capsys.readouterr().out
    assert rc == 0 and f"note:     {authorisation.MANAGED}" in out
    assert "token:" not in out and "next:" not in out
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert "token" not in doc and authorisation.MANAGED in doc["notes"]


def test_refusal_texts_are_the_authorisation_ones():
    assert onboarding.TEMPLATE_REFUSAL == authorisation.TEMPLATE
    assert onboarding.MANAGED_REFUSAL == authorisation.MANAGED


def test_template_site_shows_no_token(sites, monkeypatch, capsys):
    shutil.copytree(EXAMPLE, sites / "example")
    capsys.readouterr()
    assert propose_cli(monkeypatch, texts(**A), "--site", "example") == 0
    out = capsys.readouterr().out
    assert authorisation.TEMPLATE in out and "token:" not in out and "next:" not in out


def test_next_line_names_authorise_without_the_token(sites, monkeypatch, capsys):
    """[S5] the next step is authorise's own screen (statement, binds, token); propose shows none."""
    site_new()
    capsys.readouterr()
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab") == 0
    out = capsys.readouterr().out
    assert no_token(out)
    assert ("next: scan scope propose --site lab --write, then scan site authorise --site lab\n"
            in out)
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write") == 0
    out = capsys.readouterr().out
    assert no_token(out) and "next: scan site authorise --site lab\n" in out
    assert "--i-am-authorised" not in out


def test_symlinked_allow_is_replaced_not_followed(sites, monkeypatch, tmp_path):
    d = site_new()
    outside = tmp_path / "outside.allow"
    shutil.copyfile(TEMPLATE_DIR / "scope.allow", outside)
    (d / "scope.allow").unlink()
    (d / "scope.allow").symlink_to(outside)
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write") == 0
    assert outside.read_bytes() == (TEMPLATE_DIR / "scope.allow").read_bytes()
    assert not (d / "scope.allow").is_symlink() and (d / "scope.allow").is_file()
    assert (d / "scope.allow").read_text() == onboarding.proposed_allow_text(("192.0.2.0/24",))
    # a replace that fails leaves both files as they were, and no temporary file
    allow, deny = (d / "scope.allow").read_bytes(), (d / "scope.deny").read_bytes()

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(onboarding.os, "replace", boom)
    with pytest.raises(OSError):
        write_proposed_scope(d, ("198.51.100.0/24",), replace=False)
    assert (d / "scope.allow").read_bytes() == allow and (d / "scope.deny").read_bytes() == deny
    assert not [p for p in d.iterdir() if p.name.endswith(".tmp")]


def test_allow_is_written_before_deny(sites, monkeypatch):
    """A write that stops after the allow leaves the template deny: narrower, never wider."""
    d = site_new()
    real = onboarding._replace_text

    def only_allow(f, text):
        if f.name == "scope.deny":
            raise OSError("disk full")
        real(f, text)
    monkeypatch.setattr(onboarding, "_replace_text", only_allow)
    with pytest.raises(OSError):
        write_proposed_scope(d, ("192.0.2.0/24",), replace=False)
    assert (d / "scope.allow").read_text() == onboarding.proposed_allow_text(("192.0.2.0/24",))
    assert (d / "scope.deny").read_bytes() == (TEMPLATE_DIR / "scope.deny").read_bytes()


def test_file_mode_kept(sites, monkeypatch):
    d = site_new()
    (d / "scope.allow").chmod(0o640)
    write_proposed_scope(d, ("198.51.100.0/24",), replace=False)
    assert (d / "scope.allow").stat().st_mode & 0o777 == 0o640


def test_writer_takes_one_network_only(sites):
    """ONECLICK-2 F at the writer as well as at the command."""
    d = site_new()
    before = snapshot(d)
    with pytest.raises(OnboardingError, match="one network per scan"):
        write_proposed_scope(d, ("192.0.2.0/24", "198.51.100.0/24"), replace=False)
    with pytest.raises(OnboardingError, match="not a network address"):
        write_proposed_scope(d, ("192.0.2.5/24",), replace=False)          # host bits set
    assert snapshot(d) == before


def test_edited_mark_line_is_not_the_mark(sites):
    d = site_new()
    (d / "scope.allow").write_text(PROPOSED_MARK + " (edited)\n192.0.2.0/24\n")
    before = snapshot(d)
    with pytest.raises(OnboardingError, match="--replace"):
        write_proposed_scope(d, ("192.0.2.0/24",), replace=False)
    assert snapshot(d) == before


def test_template_refused_by_resolved_path(sites, monkeypatch, tmp_path):
    """A folder of another name that is the template once resolved (never the committed one)."""
    copy = tmp_path / "tmpl"
    shutil.copytree(EXAMPLE, copy)
    monkeypatch.setattr(onboarding, "TEMPLATE_DIR", copy)
    link = sites / "lab2"
    link.symlink_to(copy, target_is_directory=True)
    before = snapshot(copy)
    with pytest.raises(OnboardingError, match="is the template"):
        write_proposed_scope(link, ("192.0.2.0/24",), replace=True)
    assert snapshot(copy) == before


def test_template_fragile_cut_other_fragile_kept(sites, monkeypatch, capsys):
    """Pen ruling: the template's fragile line is a documentation example, never bound into an
    acknowledgement; a fragile file of the site's own is never touched."""
    d = site_new()
    assert (d / "scope.fragile").read_bytes() == (TEMPLATE_DIR / "scope.fragile").read_bytes()
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write") == 0
    assert (d / "scope.fragile").read_text() == header(TEMPLATE_DIR / "scope.fragile")
    assert not load_site("lab").scope().fragile
    d2 = site_new("lab2")
    (d2 / "scope.fragile").write_text("# ours\n192.0.2.60/32   # the label printer\n")
    own = (d2 / "scope.fragile").read_bytes()
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab2", "--write") == 0
    assert (d2 / "scope.fragile").read_bytes() == own


def test_replaced_names_the_old_cidrs(sites, monkeypatch, capsys):
    d = site_new()
    (d / "scope.allow").write_text("# ours\n198.51.100.0/24\n")
    capsys.readouterr()
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write", "--replace") == 0
    out = capsys.readouterr().out
    assert "replaced: 198.51.100.0/24" in out and "written:" in out
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write") == 0
    out = capsys.readouterr().out
    assert "unchanged:" in out and "replaced:" not in out and "written:" not in out


def test_cut_needs_the_template_bytes_exactly(sites, monkeypatch):
    """Only the template's exact bytes are cut: a template file with a line of the site's own, or one
    that differs only in whitespace, is the site's and is kept."""
    d = site_new()
    for fname in ("scope.deny", "scope.fragile"):
        (d / fname).write_bytes((TEMPLATE_DIR / fname).read_bytes() + b"192.0.2.60/32   # ours\n")
    kept = {f: (d / f).read_bytes() for f in ("scope.deny", "scope.fragile")}
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab", "--write") == 0
    assert {f: (d / f).read_bytes() for f in kept} == kept
    d2 = site_new("lab2")
    (d2 / "scope.fragile").write_bytes((TEMPLATE_DIR / "scope.fragile").read_bytes().rstrip(b"\n"))
    own = (d2 / "scope.fragile").read_bytes()
    assert propose_cli(monkeypatch, texts(**A), "--site", "lab2", "--write") == 0
    assert (d2 / "scope.fragile").read_bytes() == own


def test_same_network_on_two_interfaces_noted(sites, monkeypatch, capsys):
    """Fix round 3: a docked laptop (wired and Wi-Fi on one /24) is proposed once, with the note that
    names the fix a free run will ask for."""
    site_new()
    capsys.readouterr()
    host = texts(**A, extra=line("wlan0", "192.0.2.30", 24))
    assert propose_cli(monkeypatch, host, "--site", "lab") == 0
    out = capsys.readouterr().out
    assert out.count("network:  ") == 1
    assert "this machine is on 192.0.2.0/24 twice (eth0, wlan0): disconnect one, then run again" in out
    alias = texts(**A, extra=line("eth0", "192.0.2.31", 24))        # one interface, two addresses
    assert propose_cli(monkeypatch, alias, "--site", "lab") == 0
    assert "twice" not in capsys.readouterr().out


def test_write_on_a_fresh_site_for_another_network_replaces_nothing_of_the_templates(sites, monkeypatch, capsys):
    """NEXT 102 (xhigh MINOR-1): the template's own documentation line 192.0.2.0/24 is nobody's scope, so a first
    write for any other network reports `replaced: []`, in the --json object and in the text output."""
    site_new()
    capsys.readouterr()
    assert propose_cli(monkeypatch, texts(**B), "--site", "lab", "--json", "--write") == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["written"] is True and doc["replaced"] == [] and [n["cidr"] for n in doc["networks"]] == ["198.51.100.0/24"]
    site_new("lab2")
    capsys.readouterr()
    assert propose_cli(monkeypatch, texts(**B), "--site", "lab2", "--write") == 0
    out = capsys.readouterr().out
    assert "written:" in out and "replaced:" not in out and "192.0.2.0/24" not in out.split("written:", 1)[1]
