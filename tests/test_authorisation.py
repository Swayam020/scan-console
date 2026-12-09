"""The per-site acknowledgement (D-24a, ONECLICK-2/3): `scanengine.authorisation` and `scan site authorise`.

Gate code: whether a scan may run without a signed engagement. Every site is made under tmp_path from the
committed example (read-only here), every host text is injected (`scopeprop.read_host` patched, never
`hostnet.run`), and the audit log goes to a tmp SCAN_RUNS_DIR. RFC 5737 addresses and MACs from the
documentation block 00:00:5e:00:53:xx only; no network, no tool.
"""
import dataclasses as _dc
import hashlib
import ipaddress
import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from scanengine import authorisation, cli, scopeprop
from scanengine.authorisation import (ACK_FILE, ACK_STATEMENT, ACK_VERSION, AuthorisationError,
                                      acknowledge, check_ack, load_acknowledgement, network_token,
                                      snapshot)
from scanengine.intensity import KEYS
from scanengine.onboarding import SiteDraft, new_site
from scanengine.scopeprop import Network, propose
from scanengine.site import load_site

REPO = Path(__file__).resolve().parents[1]
EXAMPLE = REPO / "sites" / "example"
NOW = datetime(2026, 11, 24, 10, 30, tzinfo=timezone(timedelta(hours=5, minutes=30)))
MAC1 = "00:00:5e:00:53:01"
MAC2 = "00:00:5e:00:53:02"
HOST = "scanner-1.example.com"
NOT_ACKED = ("this network is not acknowledged (or its gateway changed): "
             "run scan quickstart or scan site authorise")
WRONG = "0" * 8                          # a token no network here hashes to
RETRY = "gateway not in the neighbour table yet: retry in a moment"


def texts(ip="192.0.2.10", prefix=24, gw="192.0.2.1", mac=MAC1, iface="eth0"):
    """The three `ip -4` answers for a host on one network; gw None = no default route, mac None =
    the gateway is not in the neighbour table."""
    addr = f"2: {iface}    inet {ip}/{prefix} brd 255.255.255.255 scope global {iface}\\       valid_lft forever\n"
    route = f"203.0.113.1 via {gw} dev {iface} src {ip} uid 0\n    cache\n" if gw else ""
    neigh = f"{gw} dev {iface} lladdr {mac} REACHABLE\n" if gw and mac else ""
    return addr, route, neigh


def net(**kw) -> Network:
    (n,) = propose(*texts(**kw)).networks
    return n


A = dict(ip="192.0.2.10", gw="192.0.2.1")            # network A: 192.0.2.0/24
B = dict(ip="198.51.100.10", gw="198.51.100.1")      # network B: 198.51.100.0/24


@pytest.fixture
def env(tmp_path, monkeypatch):
    sites, runs = tmp_path / "sites", tmp_path / "runs"
    sites.mkdir()
    monkeypatch.setenv("SCAN_SITES_DIR", str(sites))
    monkeypatch.setenv("SCAN_RUNS_DIR", str(runs))
    monkeypatch.setenv("SUDO_USER", "operator")
    monkeypatch.setattr(authorisation, "_uid", lambda: 0)        # under sudo: SUDO_USER is believed
    monkeypatch.setattr("socket.gethostname", lambda: HOST)
    return sites, runs


def make_site(sites: Path, name="lab", allow=("192.0.2.0/24",), deny=("192.0.2.1/32",),
              fragile=("192.0.2.50/32",), intensity: str | None = None):
    new_site(sites, SiteDraft(name=name, display_name="Lab Org", timezone="UTC", siem_type="none",
                              nuclei_templates="~/nuclei-templates"), template=EXAMPLE)
    write_scope(sites / name, allow=allow, deny=deny, fragile=fragile)
    if intensity is not None:
        set_intensity(sites / name, intensity)
    return load_site(name, root=sites)


def write_scope(d: Path, *, allow=None, deny=None, fragile=None):
    for fname, lines in (("scope.allow", allow), ("scope.deny", deny), ("scope.fragile", fragile)):
        if lines is not None:
            (d / fname).write_text("# test scope\n" + "".join(f"{x}\n" for x in lines))


def set_intensity(d: Path, block: str | None):
    f = d / "site.yml"
    text = "".join(line for line in f.read_text().splitlines(keepends=True)
                   if not line.startswith("intensity:"))
    f.write_text(text + (f"intensity: {block}\n" if block else ""))


def reload(site):
    return load_site(site.name, root=site.dir.parent)


def ack(site, network):
    return acknowledge(site, network, token=network_token(site, network), now=NOW)


def rehash(doc: dict) -> dict:
    """A hand edit with the checksum recomputed the way the file's own is (the engagement scheme over
    everything but `checksum`), so the refusal that fires is the parse's, not the checksum's."""
    body = {k: v for k, v in doc.items() if k != "checksum"}
    body["checksum"] = hashlib.sha256(json.dumps({k: v for k, v in body.items()}, sort_keys=True,
                                                 separators=(",", ":")).encode()).hexdigest()
    return body


def audit_lines(runs: Path, name="lab"):
    f = runs / name / "audit.jsonl"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


def run_cli(monkeypatch, host_texts, *argv):
    monkeypatch.setattr(scopeprop, "read_host", lambda *a, **k: host_texts)
    return cli.main(["site", "authorise", *argv])


# -- acknowledge / load -----------------------------------------------------------------------------

def test_statement_is_the_ruling_verbatim():
    assert ACK_STATEMENT == ("I am authorised by the owner of these networks to scan them, and I accept "
                             "that a scan can slow or wake devices on them.")
    assert ACK_FILE == "authorisation.yml" and ACK_VERSION == 2


def test_acknowledge_round_trip(env):
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    got = ack(site, n)
    assert (site.dir / ACK_FILE).is_file()
    loaded = load_acknowledgement(site)
    assert loaded == got
    assert loaded.site == "lab" and loaded.version == ACK_VERSION
    assert loaded.statement_sha256 == hashlib.sha256(ACK_STATEMENT.encode()).hexdigest()
    (entry,) = loaded.networks
    assert entry.cidr == "192.0.2.0/24" and entry.gateway_mac == MAC1
    assert entry.deny == ("192.0.2.1/32",) and entry.fragile == ("192.0.2.50/32",)
    assert set(entry.intensity) == set(KEYS)                  # never preset / preset_explicit
    assert all(isinstance(v, int) for v in entry.intensity.values())
    assert entry.at == NOW and entry.by_user == "operator" and entry.on_host == HOST
    assert len(loaded.checksum) == 64
    assert check_ack(loaded, site, n) == []


def test_all_digit_mac_round_trips_and_unquoted_is_refused(env):
    """YAML 1.1 reads an unquoted 10:22:33:44:55:59 as a base-60 int: the file is written by
    safe_dump (which quotes it), and a hand-written unquoted one is a refusal, never an int MAC."""
    sites, _ = env
    site = make_site(sites)
    digits = "10:22:33:44:55:59"
    n = net(**A, mac=digits)
    assert n.gateway_mac == digits
    ack(site, n)
    (entry,) = load_acknowledgement(site).networks
    assert entry.gateway_mac == digits
    assert check_ack(load_acknowledgement(site), site, n) == []
    f = site.dir / ACK_FILE
    text = f.read_text()
    assert f"'{digits}'" in text or f'"{digits}"' in text
    f.write_text(text.replace(f"'{digits}'", digits).replace(f'"{digits}"', digits))
    assert isinstance(yaml.safe_load(f.read_text())["networks"][0]["gateway_mac"], int)
    with pytest.raises(AuthorisationError, match="gateway_mac"):
        load_acknowledgement(site)


def test_absent_acknowledgement_is_none(env):
    sites, _ = env
    assert load_acknowledgement(make_site(sites)) is None


def test_by_user_is_the_real_login_not_the_environment(env, monkeypatch):
    """[S2] SUDO_USER is believed only under root; anyone else is the login of their real uid."""
    sites, _ = env
    logins = {0: "root", 1000: "plainuser"}

    def getpwuid(uid):
        if uid not in logins:
            raise KeyError(uid)
        return _dc.make_dataclass("Pw", ["pw_name"])(logins[uid])
    monkeypatch.setattr("pwd.getpwuid", getpwuid)
    site = make_site(sites)
    for uid, sudo, want in ((1000, "operator", "plainuser"),     # a forged SUDO_USER is ignored
                            (0, "operator", "operator"),          # sudo set it, as root
                            (0, None, "root"),
                            (4242, None, "4242")):                # a uid with no login: the number
        monkeypatch.setattr(authorisation, "_uid", lambda uid=uid: uid)
        if sudo:
            monkeypatch.setenv("SUDO_USER", sudo)
        else:
            monkeypatch.delenv("SUDO_USER", raising=False)
        (entry,) = ack(site, net(**A)).networks
        assert entry.by_user == want, (uid, sudo)


def test_no_gateway_network_allowed(env, monkeypatch, capsys):
    """ONECLICK-3 DQ2: no readable gateway binds MAC None; the screen says what that costs."""
    sites, _ = env
    site = make_site(sites)
    n = net(ip="192.0.2.10", gw=None)
    assert n.gateway_ip is None and n.gateway_mac is None
    rc = run_cli(monkeypatch, texts(ip="192.0.2.10", gw=None), "--site", "lab")
    out = capsys.readouterr().out
    assert rc == 2 and "no gateway recorded: a move is detected by the address range only" in out
    rc = run_cli(monkeypatch, texts(ip="192.0.2.10", gw=None), "--site", "lab",
                 "--i-am-authorised", network_token(site, n))
    assert rc == 0
    (entry,) = load_acknowledgement(site).networks
    assert entry.gateway_mac is None
    assert check_ack(load_acknowledgement(site), site, n) == []
    # the same range later seen behind a gateway is a different network (its MAC differs from None)
    assert NOT_ACKED in check_ack(load_acknowledgement(site), site, net(**A))


def test_wrong_or_missing_token_writes_nothing(env, monkeypatch, capsys):
    sites, runs = env
    site = make_site(sites)
    n = net(**A)
    before = sorted(p.name for p in site.dir.iterdir())
    with pytest.raises(AuthorisationError, match="token"):
        acknowledge(site, n, token=WRONG, now=NOW)
    rc = run_cli(monkeypatch, texts(**A), "--site", "lab")           # no flag: the screen, exit 2
    out = capsys.readouterr().out
    assert rc == 2
    assert ACK_STATEMENT in out and "192.0.2.0/24" in out and "eth0" in out
    assert MAC1 in out and "192.0.2.1" in out and "253" in out
    assert f"token: {network_token(site, n)}" in out
    rc = run_cli(monkeypatch, texts(**A), "--site", "lab", "--i-am-authorised", WRONG)
    assert rc == 2
    assert "token" in capsys.readouterr().err
    assert sorted(p.name for p in site.dir.iterdir()) == before
    assert audit_lines(runs) == []
    rc = run_cli(monkeypatch, texts(**A), "--site", "lab", "--i-am-authorised", network_token(site, n))
    assert rc == 0 and load_acknowledgement(site) is not None


def test_edited_file_refused(env):
    sites, _ = env
    site = make_site(sites)
    ack(site, net(**A))
    f = site.dir / ACK_FILE
    good = f.read_text()
    f.write_text(good.replace("192.0.2.1/32", "192.0.2.2/32"))
    with pytest.raises(AuthorisationError, match="edited"):
        load_acknowledgement(site)
    doc = yaml.safe_load(good)
    del doc["checksum"]
    f.write_text(yaml.safe_dump(doc))
    with pytest.raises(AuthorisationError, match="edited"):
        load_acknowledgement(site)
    f.write_text("networks: [unclosed\n")
    with pytest.raises(AuthorisationError):
        load_acknowledgement(site)
    f.write_text("- just a list\n")
    with pytest.raises(AuthorisationError):
        load_acknowledgement(site)
    # a re-hashed edit still has to parse: a malformed entry is a refusal, never a traceback
    assert load_ok(f, yaml.safe_load(good), site)                  # rehash() reproduces the real one
    for edit, match in ((lambda d: d["networks"][0].update(intensity={"web_rps": "fast"}), "intensity"),
                        (lambda d: d["networks"][0].pop("by_user"), "exactly"),
                        (lambda d: d["networks"][0].update(note="x"), "exactly"),
                        (lambda d: d["networks"][0].update(at="2026-11-24T10:30:00"), "UTC offset"),
                        (lambda d: d.update(comment="x"), "unknown key"),
                        (lambda d: d["networks"][0].update(gateway_mac=7), "gateway_mac"),
                        (lambda d: d["networks"][0].update(deny=["192.0.2.1/24"]), "deny")):
        doc = yaml.safe_load(good)
        edit(doc)
        f.write_text(yaml.safe_dump(rehash(doc)))
        with pytest.raises(AuthorisationError, match=match):
            load_acknowledgement(site)
    # and acknowledging over an edited file is refused, the evidence kept
    f.write_text(good.replace("192.0.2.1/32", "192.0.2.2/32"))
    with pytest.raises(AuthorisationError, match="edited"):
        ack(site, net(**A))
    assert "192.0.2.2/32" in f.read_text()


def load_ok(f: Path, doc: dict, site) -> bool:
    f.write_text(yaml.safe_dump(rehash(doc)))
    return load_acknowledgement(site) is not None


def test_other_site_or_other_host_refused(env, monkeypatch):
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    ack(site, n)
    other = make_site(sites, name="lab2")
    shutil.copyfile(site.dir / ACK_FILE, other.dir / ACK_FILE)
    with pytest.raises(AuthorisationError, match="lab"):
        load_acknowledgement(other)
    monkeypatch.setattr("socket.gethostname", lambda: "scanner-2.example.com")
    problems = check_ack(load_acknowledgement(site), site, n)
    assert len(problems) == 1 and HOST in problems[0] and "scanner-2.example.com" in problems[0]
    ack(site, n)                                   # acknowledged again here: the entry is replaced
    (entry,) = load_acknowledgement(site).networks
    assert entry.on_host == "scanner-2.example.com"
    assert check_ack(load_acknowledgement(site), site, n) == []


def test_version_or_statement_change_needs_new_ack(env, monkeypatch):
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    ack(site, n)
    # a file of another version, re-hashed so only the version is wrong
    f = site.dir / ACK_FILE
    doc = yaml.safe_load(f.read_text())
    doc["version"] = ACK_VERSION + 1
    doc["checksum"] = authorisation.ack_checksum(authorisation._parse(str(f), doc, check_version=False))
    f.write_text(yaml.safe_dump(doc, sort_keys=False))
    with pytest.raises(AuthorisationError, match="version"):
        load_acknowledgement(site)
    ack(site, n)                                    # a new acknowledgement replaces it
    assert load_acknowledgement(site).version == ACK_VERSION
    assert check_ack(load_acknowledgement(site), site, n) == []
    # the statement changes: the acknowledgement given under the old one no longer counts
    monkeypatch.setattr(authorisation, "ACK_STATEMENT", ACK_STATEMENT + " And more.")
    problems = check_ack(load_acknowledgement(site), site, n)
    assert len(problems) == 1 and "statement" in problems[0]
    # a new network acknowledged under the new statement does not carry A across with it
    write_scope(site.dir, allow=["198.51.100.0/24"])
    ack(site, net(**B))
    assert [e.cidr for e in load_acknowledgement(site).networks] == ["198.51.100.0/24"]
    write_scope(site.dir, allow=["192.0.2.0/24"])
    assert NOT_ACKED in check_ack(load_acknowledgement(site), site, n)
    ack(site, n)
    assert check_ack(load_acknowledgement(site), site, n) == []


def test_new_network_or_new_gateway_needs_ack(env):
    sites, _ = env
    site = make_site(sites)
    ack(site, net(**A))
    a = load_acknowledgement(site)
    assert check_ack(a, site, net(**A, mac=MAC2)) == [NOT_ACKED]           # same range, other gateway
    write_scope(site.dir, allow=["198.51.100.0/24"])
    assert check_ack(a, site, net(**B)) == [NOT_ACKED]                      # another network


def test_two_known_networks_both_pass(env):
    sites, _ = env
    site = make_site(sites)
    ack(site, net(**A))
    write_scope(site.dir, allow=["198.51.100.0/24"])
    ack(site, net(**B))
    a = load_acknowledgement(site)
    assert sorted(e.cidr for e in a.networks) == ["192.0.2.0/24", "198.51.100.0/24"]
    for _ in range(2):                      # moving between them never re-asks
        write_scope(site.dir, allow=["192.0.2.0/24"])
        assert check_ack(a, site, net(**A)) == []
        write_scope(site.dir, allow=["198.51.100.0/24"])
        assert check_ack(a, site, net(**B)) == []


def test_reack_same_network_replaces_not_duplicates(env):
    sites, _ = env
    site = make_site(sites)
    ack(site, net(**A))
    ack(site, net(**A, mac=MAC2))                     # same range, another gateway: a second entry
    ack(site, net(**A))                                # the first one again: replaced in place
    a = load_acknowledgement(site)
    assert sorted((e.cidr, e.gateway_mac) for e in a.networks) == [("192.0.2.0/24", MAC1),
                                                                   ("192.0.2.0/24", MAC2)]


def test_removed_deny_or_fragile_is_widening(env):
    sites, _ = env
    site = make_site(sites, deny=("192.0.2.1/32", "192.0.2.2/32"))
    n = net(**A)
    ack(site, n)
    a = load_acknowledgement(site)
    write_scope(site.dir, deny=["192.0.2.1/32"])
    problems = check_ack(a, site, n)
    assert len(problems) == 1 and "192.0.2.2/32" in problems[0] and "deny" in problems[0]
    write_scope(site.dir, deny=["192.0.2.1/32", "192.0.2.2/32"], fragile=[])
    problems = check_ack(a, site, n)
    assert len(problems) == 1 and "192.0.2.50/32" in problems[0] and "fragile" in problems[0]
    # a wider entry that still covers every acknowledged one is not a widening
    write_scope(site.dir, deny=["192.0.2.0/30"], fragile=["192.0.2.48/29"])
    assert check_ack(a, site, n) == []


def test_added_deny_or_fragile_and_lower_intensity_ok(env):
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    ack(site, n)
    a = load_acknowledgement(site)
    write_scope(site.dir, deny=["192.0.2.1/32", "192.0.2.9/32"],
                fragile=["192.0.2.50/32", "192.0.2.51/32"])
    assert check_ack(a, reload(site), n) == []
    set_intensity(site.dir, "{web_rps: 10, port_rate: 100}")
    assert check_ack(a, reload(site), n) == []


def test_intensity_is_judged_key_by_key(env):
    """ONECLICK-2 D as the plan words it: any one KEYS value above the entry's is a raise. The today
    preset is quieter as a whole but its per-device port rate (300, one device at a time) is above
    scale's (20, sixteen at once), so scale -> today asks again on that one key (design question)."""
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    a = ack(site, n)
    set_intensity(site.dir, "{preset: today}")
    (problem,) = check_ack(a, reload(site), n)
    assert "port_device_rate 300" in problem and "20" in problem


def test_raised_intensity_needs_ack(env):
    sites, _ = env
    site = make_site(sites, intensity="{preset: today}")
    n = net(**A)
    ack(site, n)
    a = load_acknowledgement(site)
    (entry,) = a.networks
    assert entry.intensity["web_rps"] == 50
    set_intensity(site.dir, None)                         # back to the scale default: a raise
    problems = check_ack(a, reload(site), n)
    assert problems and all("intensity" in p for p in problems)
    assert any("web_rps 800" in p and "50" in p for p in problems)
    ack(reload(site), n)                                   # a new acknowledgement takes the raise
    assert check_ack(load_acknowledgement(site), reload(site), n) == []


def test_an_entry_written_as_main_writes_it_still_passes_check_ack(env):
    """NEXT 343 T8 review r1 MF-B option (2), kept by the T11 lane decision: `fragile_devices_parallel` is no intensity
    key, so an acknowledgement entry as main writes it (no such key) still matches the resolved intensity and passes
    `check_ack`: a free run on an acknowledged site is not asked again after the tiers switched on."""
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    a = ack(site, n)
    (entry,) = a.networks
    assert "fragile_devices_parallel" not in entry.intensity   # the key is not written, so main's entry is unchanged
    assert set(entry.intensity) == set(KEYS)
    assert check_ack(a, site, n) == []


def test_intensity_key_missing_from_entry_is_a_problem(env):
    """An entry written before a key existed bounds nothing for it: ask again, never assume."""
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    a = ack(site, n)
    (entry,) = a.networks
    shorter = {k: v for k, v in entry.intensity.items() if k != "tls_parallel"}
    import dataclasses
    a = dataclasses.replace(a, networks=(dataclasses.replace(entry, intensity=shorter),))
    problems = check_ack(a, site, n)
    assert len(problems) == 1 and "tls_parallel" in problems[0]


def test_managed_site_refused(env, monkeypatch, capsys):
    sites, runs = env
    site = make_site(sites)
    n = net(**A)
    ack(site, n)
    (site.dir / "engagements" / "e1.yml").write_text("id: e1\n")
    with pytest.raises(AuthorisationError, match="a managed site: use its engagement"):
        ack(site, n)
    assert any("a managed site: use its engagement" in p
               for p in check_ack(load_acknowledgement(site), site, n))
    before = (site.dir / ACK_FILE).read_bytes()
    rc = run_cli(monkeypatch, texts(**A), "--site", "lab", "--i-am-authorised", network_token(site, n))
    assert rc == 2 and "a managed site: use its engagement" in capsys.readouterr().err
    assert (site.dir / ACK_FILE).read_bytes() == before
    assert len(audit_lines(runs)) == 1                       # only the first acknowledgement


def test_ack_of_other_network_does_not_rebaseline_deny(env):
    """[R2:N1] ack A, drop one of A's deny lines, ack B, back on A: a widening, not a new baseline."""
    sites, _ = env
    site = make_site(sites, deny=("192.0.2.1/32", "198.51.100.1/32"))
    ack(site, net(**A))
    write_scope(site.dir, allow=["198.51.100.0/24"], deny=["198.51.100.1/32"])
    ack(site, net(**B))
    write_scope(site.dir, allow=["192.0.2.0/24"])
    problems = check_ack(load_acknowledgement(site), site, net(**A))
    assert len(problems) == 1 and "192.0.2.1/32" in problems[0]


def test_same_cidr_new_gateway_old_token_refused(env, monkeypatch, capsys):
    """[R2:N2] the token a screen showed for one gateway does not acknowledge the same range behind another."""
    sites, _ = env
    site = make_site(sites)
    old = network_token(site, net(**A))
    with pytest.raises(AuthorisationError, match="token"):
        acknowledge(site, net(**A, mac=MAC2), token=old, now=NOW)
    rc = run_cli(monkeypatch, texts(**A, mac=MAC2), "--site", "lab", "--i-am-authorised", old)
    assert rc == 2
    assert not (site.dir / ACK_FILE).exists()


def test_narrowed_allow_inside_acknowledged_network_ok(env):
    """[R2:N3] a hand-narrowed allow inside an acknowledged network is narrowing."""
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    ack(site, n)
    write_scope(site.dir, allow=["192.0.2.0/26"])
    assert check_ack(load_acknowledgement(site), site, n) == []
    write_scope(site.dir, allow=["192.0.2.0/26", "192.0.2.128/26"])           # two lines: refused
    assert any("one network" in p for p in check_ack(load_acknowledgement(site), site, n))
    write_scope(site.dir, allow=[])
    assert check_ack(load_acknowledgement(site), site, n)
    # acknowledging needs the allow file to hold exactly the network shown
    write_scope(site.dir, allow=["192.0.2.0/26"])
    with pytest.raises(AuthorisationError, match="scope.allow"):
        ack(site, n)


def test_allow_not_on_the_network_checked_is_a_problem(env):
    sites, _ = env
    site = make_site(sites)
    ack(site, net(**A))
    # the allow file still names A, but the machine is now on B with A's gateway MAC
    problems = check_ack(load_acknowledgement(site), site, net(**B))
    assert any("192.0.2.0/24" in p and "198.51.100.0/24" in p for p in problems)


def test_gateway_mac_unreadable_refuses_with_retry_line(env, monkeypatch, capsys):
    """[R2:N4] a gateway known by address but missing from the neighbour table: retry, not 'changed'."""
    sites, runs = env
    site = make_site(sites)
    unread = net(**A, mac=None)
    assert unread.gateway_ip == "192.0.2.1" and unread.gateway_mac is None
    with pytest.raises(AuthorisationError, match=RETRY):
        acknowledge(site, unread, token=network_token(site, unread), now=NOW)
    rc = run_cli(monkeypatch, texts(**A, mac=None), "--site", "lab",
                 "--i-am-authorised", network_token(site, unread))
    captured = capsys.readouterr()
    assert rc == 2 and RETRY in captured.err
    assert "token:" not in captured.out                  # no token for a gateway half read
    assert not (site.dir / ACK_FILE).exists() and audit_lines(runs) == []
    ack(site, net(**A))
    problems = check_ack(load_acknowledgement(site), site, unread)
    assert problems == [RETRY]


def test_template_site_refused(env, monkeypatch, capsys):
    sites, _ = env
    # a folder named like the template, anywhere
    shutil.copytree(EXAMPLE, sites / "example")
    copy = load_site("example", root=sites)
    with pytest.raises(AuthorisationError, match="sites/example is the template"):
        ack(copy, net(**A))
    rc = run_cli(monkeypatch, texts(**A), "--site", "example", "--i-am-authorised",
                 network_token(copy, net(**A)))
    assert rc == 2 and "sites/example is the template" in capsys.readouterr().err
    assert not (copy.dir / ACK_FILE).exists()
    # and the committed one itself, read in place and never written
    real = load_site("example", root=REPO / "sites")
    with pytest.raises(AuthorisationError, match="template"):
        ack(real, net(**A))
    assert not (EXAMPLE / ACK_FILE).exists()


def test_audit_line_written(env, monkeypatch):
    sites, runs = env
    site = make_site(sites)
    n = net(**A)
    a = ack(site, n)
    (line,) = audit_lines(runs)
    assert line["event"] == "acknowledged"
    assert {k: line[k] for k in ("site", "cidr", "gateway_mac", "by_user", "on_host",
                                 "statement_sha256", "checksum")} == {
        "site": "lab", "cidr": "192.0.2.0/24", "gateway_mac": MAC1, "by_user": "operator",
        "on_host": HOST, "statement_sha256": a.statement_sha256, "checksum": a.checksum}
    write_scope(site.dir, allow=["198.51.100.0/24"])
    ack(site, net(**B))
    assert [x["cidr"] for x in audit_lines(runs)] == ["192.0.2.0/24", "198.51.100.0/24"]
def test_no_acknowledgement_or_other_site_is_a_problem(env):
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    assert check_ack(None, site, n) == [NOT_ACKED]
    a = ack(site, n)
    assert any("lab2" in p for p in check_ack(_dc.replace(a, site="lab2"), site, n))


def test_narrowed_deny_or_deny_moved_to_fragile_is_widening(env):
    sites, _ = env
    site = make_site(sites, deny=("192.0.2.0/30",), fragile=())
    n = net(**A)
    a = ack(site, n)
    write_scope(site.dir, deny=["192.0.2.0/31"])
    assert any("192.0.2.0/30" in p and "deny" in p for p in check_ack(a, site, n))
    write_scope(site.dir, deny=[], fragile=["192.0.2.0/30"])
    assert any("192.0.2.0/30" in p and "deny" in p for p in check_ack(a, site, n))


def test_allow_wider_than_the_entry_or_the_attached_network(env, monkeypatch):
    monkeypatch.setattr(scopeprop, "_is_private", lambda n: True)
    sites, _ = env
    site = make_site(sites)
    a = ack(site, net(**A))                                        # entry 192.0.2.0/24
    n23 = net(ip="192.0.2.10", prefix=23, gw="192.0.2.1")
    write_scope(site.dir, allow=["192.0.2.0/23"])
    assert check_ack(a, site, n23) == [NOT_ACKED]                  # wider than the entry
    a = ack(site, n23)                                             # entry 192.0.2.0/23
    assert any("not on this machine's network" in p for p in check_ack(a, site, net(**A)))


def test_audit_failure_leaves_no_acknowledgement(env, monkeypatch):
    sites, _ = env
    site = make_site(sites)
    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(authorisation.auditlog, "append", boom)
    with pytest.raises(OSError):
        ack(site, net(**A))
    assert not (site.dir / ACK_FILE).exists()
    assert not list(site.dir.glob(f".{ACK_FILE}.*"))


def test_newer_overlapping_ack_supersedes_the_older(env, monkeypatch):
    """A netmask change: /24 acknowledged, then /23 with one more deny line, then back on /24 with
    that line dropped. The newest acknowledgement's deny binds: a widening."""
    monkeypatch.setattr(scopeprop, "_is_private", lambda n: True)
    sites, _ = env
    site = make_site(sites, allow=("192.0.2.0/24",), deny=("192.0.2.1/32",))
    ack(site, net(**A))
    write_scope(site.dir, allow=["192.0.2.0/23"], deny=["192.0.2.1/32", "192.0.2.5/32"])
    ack(site, net(ip="192.0.2.10", prefix=23, gw="192.0.2.1"))
    assert [e.cidr for e in load_acknowledgement(site).networks] == ["192.0.2.0/23"]
    write_scope(site.dir, allow=["192.0.2.0/24"], deny=["192.0.2.1/32"])
    problems = check_ack(load_acknowledgement(site), site, net(**A))
    assert len(problems) == 1 and "192.0.2.5/32" in problems[0]


def test_screen_half_read_gateway_has_retry_and_no_token(env):
    """[S3] the screen itself never offers a token for a gateway missing from the neighbour table."""
    sites, _ = env
    site = make_site(sites)
    text = "\n".join(authorisation.screen(site, net(**A, mac=None)))
    assert RETRY in text and "token:" not in text
    assert f"token: {network_token(site, net(**A))}" in "\n".join(authorisation.screen(site, net(**A)))


def test_screen_shows_what_the_acknowledgement_binds(env):
    """[S5, ONECLICK-4 (d)] every deny and fragile entry (all of them: the screen shows what is hashed),
    every intensity value with the preset's name, and that auto-fragile devices come at run time."""
    sites, _ = env
    site = make_site(sites, intensity="{preset: today}")
    text = "\n".join(authorisation.screen(site, net(**A)))
    assert "deny:      192.0.2.1/32" in text and "fragile:   192.0.2.50/32" in text
    assert "web_rps 50" in text and "(the today preset)" in text
    assert all(k in text for k in KEYS)
    assert authorisation.AUTO_FRAGILE_LINE in text
    write_scope(site.dir, deny=[f"192.0.2.{i}/32" for i in range(7, 0, -1)], fragile=[])
    text = "\n".join(authorisation.screen(site, net(**A)))
    assert "deny:      " + ", ".join(f"192.0.2.{i}/32" for i in range(1, 8)) in text   # address order
    assert "fragile:   none" in text


def test_screen_prints_exactly_what_the_token_hashes(env):
    """ONECLICK-4 (d): every hashed value is on the screen, and the token printed is the hash of them."""
    sites, _ = env
    site = make_site(sites, deny=("192.0.2.9/32", "192.0.2.1/32", "192.0.2.1/32"),
                     fragile=("192.0.2.50/32",))
    for n in (net(**A), net(ip="192.0.2.10", gw=None)):
        snap = snapshot(site, n)
        lines = authorisation.screen(site, n, snap)
        text = "\n".join(lines)
        hashed = snap.hashed()
        assert set(hashed) == {"cidr", "site", "gateway_mac", "no_gateway_reason", "deny", "fragile",
                               "intensity", "statement_sha256", "version"}
        assert f"network:   {hashed['cidr']} " in text
        assert f"  site:      {hashed['site']}" in lines
        assert (hashed["gateway_mac"] or hashed["no_gateway_reason"]) in text
        assert f"deny:      {', '.join(hashed['deny'])}" in text and hashed["deny"] == ["192.0.2.1/32",
                                                                                         "192.0.2.9/32"]
        assert f"fragile:   {', '.join(hashed['fragile'])}" in text
        assert all(f"{k} {v}" in text for k, v in hashed["intensity"].items())
        assert hashlib.sha256(ACK_STATEMENT.encode()).hexdigest() == hashed["statement_sha256"]
        assert ACK_STATEMENT in text and f"acknowledgement version {hashed['version']}" in text
        want = hashlib.sha256(json.dumps(hashed, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:8]
        assert lines[-1] == f"  token: {want}" == f"  token: {network_token(site, n)}"
    # behaviour, not only equality: one range read as an isolated lab and behind a full-tunnel VPN
    # gives two tokens, because the reason is hashed
    lab, vpn = net(ip="192.0.2.10", gw=None), vpn_net()
    assert lab.cidr == vpn.cidr and network_token(site, lab) != network_token(site, vpn)
    # and one range behind two gateways gives two tokens (the old scope_token property)
    assert network_token(site, net(**A)) != network_token(site, net(**A, mac=MAC2))


def test_on_host_compares_the_short_name(env, monkeypatch):
    """[S4] scanner-1.example.com and scanner-1.example.net are one machine; the full name is what is stored."""
    sites, _ = env
    monkeypatch.setattr("socket.gethostname", lambda: "Scanner-1.example.com")
    site = make_site(sites)
    n = net(**A)
    (entry,) = ack(site, n).networks
    assert entry.on_host == "Scanner-1.example.com"
    monkeypatch.setattr("socket.gethostname", lambda: "scanner-1.example.net")
    assert check_ack(load_acknowledgement(site), site, n) == []
    monkeypatch.setattr("socket.gethostname", lambda: "scanner-2.example.com")
    (problem,) = check_ack(load_acknowledgement(site), site, n)
    assert "Scanner-1.example.com" in problem and "scanner-2.example.com" in problem


def test_two_allow_cidrs_refused_at_acknowledge(env):
    sites, _ = env
    site = make_site(sites, allow=("192.0.2.0/24", "198.51.100.0/24"))
    with pytest.raises(AuthorisationError, match="scope.allow must hold exactly"):
        ack(site, net(**A))
    assert not (site.dir / ACK_FILE).exists()


def test_no_token_printed_on_a_managed_or_template_site(env, monkeypatch, capsys):
    sites, _ = env
    site = make_site(sites)
    (site.dir / "engagements" / "e1.yml").write_text("id: e1\n")
    shutil.copytree(EXAMPLE, sites / "example")
    for name in ("lab", "example"):
        rc = run_cli(monkeypatch, texts(**A), "--site", name)
        captured = capsys.readouterr()
        assert rc == 2 and "token" not in captured.out + captured.err


def test_uppercase_mac_is_one_network(env):
    """[m6] a MAC printed in capitals is the same gateway: the same token, the same entry."""
    sites, _ = env
    site = make_site(sites)
    upper = net(**A, mac=MAC1.upper())
    assert network_token(site, upper) == network_token(site, net(**A))
    acknowledge(site, upper, token=network_token(site, net(**A)), now=NOW)
    (entry,) = load_acknowledgement(site).networks
    assert entry.gateway_mac == MAC1
    assert check_ack(load_acknowledgement(site), site, net(**A)) == []
    assert check_ack(load_acknowledgement(site), site, upper) == []


def test_check_ack_with_a_scope_judges_that_scope_not_the_files(env, monkeypatch):
    """[R:S2, Task 3 re-review should-2] Task 4 hands check_ack the one Scope the run loads: its
    allow, deny and fragile are what is judged, and the files are not read again."""
    from scanengine.scope import Scope
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    ack(site, n)
    a = load_acknowledgement(site)
    scope = Scope.load(site.dir)
    write_scope(site.dir, allow=["192.0.2.0/23"], deny=[], fragile=[])     # edited after the load
    assert check_ack(a, site, n, scope) == []                    # the loaded Scope is what passed
    assert check_ack(a, site, n)                                 # the files as they read now do not
    narrowed = _dc.replace(scope, allow=(ipaddress.IPv4Network("192.0.2.0/26"),))
    assert check_ack(a, site, n, narrowed) == []                 # narrowing [R2:N3]
    no_deny = _dc.replace(scope, deny=())
    assert any("192.0.2.1/32" in p and "deny" in p for p in check_ack(a, site, n, no_deny))
    no_fragile = _dc.replace(scope, fragile=())
    assert any("192.0.2.50/32" in p and "fragile" in p for p in check_ack(a, site, n, no_fragile))
    two = _dc.replace(scope, allow=scope.allow * 2)
    assert any("one network" in p for p in check_ack(a, site, n, two))

    def no_read(path):
        raise AssertionError(f"check_ack read {path} although it was given a Scope")
    monkeypatch.setattr(authorisation, "load_cidrs", no_read)
    assert check_ack(a, site, n, scope) == []


def test_newer_narrower_ack_supersedes_the_older_wider(env, monkeypatch):
    """The reverse netmask change: /23 acknowledged with no deny, then /24 with a deny line; back on
    the /23 with the deny dropped must ask again, not pass on the older /23 entry."""
    monkeypatch.setattr(scopeprop, "_is_private", lambda n: True)
    sites, _ = env
    site = make_site(sites, allow=("192.0.2.0/23",), deny=())
    wide = net(ip="192.0.2.10", prefix=23, gw="192.0.2.1")
    ack(site, wide)
    write_scope(site.dir, allow=["192.0.2.0/24"], deny=["192.0.2.5/32"])
    ack(site, net(**A))
    assert [e.cidr for e in load_acknowledgement(site).networks] == ["192.0.2.0/24"]
    write_scope(site.dir, allow=["192.0.2.0/23"], deny=[])
    assert check_ack(load_acknowledgement(site), site, wide) == [NOT_ACKED]


def test_a_one_step_intensity_raise_needs_ack(env):
    sites, _ = env
    site = make_site(sites, intensity="{preset: scale, web_rps: 50}")
    n = net(**A)
    ack(site, n)
    set_intensity(site.dir, "{preset: scale, web_rps: 51}")
    problems = check_ack(load_acknowledgement(site), reload(site), n)
    assert problems and any("web_rps 51" in p for p in problems)


def test_naive_time_is_refused_and_writes_nothing(env):
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    with pytest.raises(AuthorisationError, match="UTC offset"):
        authorisation.acknowledge(site, n, token=network_token(site, n), now=datetime(2026, 11, 24, 12, 0))
    assert not (site.dir / ACK_FILE).exists()


def test_two_matching_entries_in_a_forged_file_are_refused(env):
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    ack(site, n)
    a = load_acknowledgement(site)
    (e,) = a.networks
    forged = _dc.replace(a, networks=(e, _dc.replace(e, cidr="192.0.2.0/25")))
    write_scope(site.dir, allow=["192.0.2.0/25"])
    (problem,) = check_ack(forged, site, n)
    assert "more than one acknowledged entry" in problem


def test_a_non_mac_gateway_value_is_refused_before_writing(env):
    sites, _ = env
    site = make_site(sites)
    n = _dc.replace(net(**A), gateway_mac="not-a-mac")
    with pytest.raises(AuthorisationError, match="not a MAC"):
        authorisation.acknowledge(site, n, token=network_token(site, n), now=NOW)
    assert not (site.dir / ACK_FILE).exists()


# -- ONECLICK-4 ----------------------------------------------------------------------------------------

VPN_ROUTE = "203.0.113.1 via 198.51.100.1 dev wg0 src 198.51.100.7 uid 0\n"
VRRP = "00:00:5e:00:01:01"


def vpn_net():
    """192.0.2.0/24 on eth0 while a full-tunnel VPN holds the default route."""
    (n,) = propose(texts(ip="192.0.2.10", gw=None)[0], VPN_ROUTE, "").networks
    return n


def test_vpn_and_isolated_lab_never_match(env):
    """(c) a range-only entry matches only a read with the same reason, both ways round."""
    sites, _ = env
    lab = net(ip="192.0.2.10", gw=None)
    assert lab.no_gateway_reason == "no-default-route"
    assert vpn_net().no_gateway_reason == "route-on-other-interface"
    site = make_site(sites)
    a = ack(site, lab)
    (entry,) = a.networks
    assert (entry.gateway_mac, entry.no_gateway_reason) == (None, "no-default-route")
    assert check_ack(a, site, lab) == []
    assert check_ack(a, site, vpn_net()) == [NOT_ACKED]
    other = make_site(sites, name="lab2")
    b = ack(other, vpn_net())
    assert check_ack(b, other, vpn_net()) == []
    assert check_ack(b, other, lab) == [NOT_ACKED]
    # and the two reasons are two entries, neither superseding the other
    ack(site, vpn_net())
    assert sorted(e.no_gateway_reason for e in load_acknowledgement(site).networks) == [
        "no-default-route", "route-on-other-interface"]


def test_shared_router_gateway_binds_range_only(env, monkeypatch, capsys):
    """(a) behind a VRRP address the entry is range-only with its reason, and the screen says so."""
    sites, _ = env
    site = make_site(sites)
    vrrp = net(**A, mac=VRRP)
    assert (vrrp.gateway_ip, vrrp.gateway_mac, vrrp.no_gateway_reason) == (None, None, "shared-router-mac")
    rc = run_cli(monkeypatch, texts(**A, mac=VRRP), "--site", "lab")
    out = capsys.readouterr().out
    assert rc == 2 and "no gateway recorded: a move is detected by the address range only" in out
    assert "shared-router-mac" in out
    a = ack(site, vrrp)
    assert check_ack(a, site, vrrp) == []
    assert check_ack(a, site, net(**A)) == [NOT_ACKED]                 # a real gateway now
    assert check_ack(a, site, net(ip="192.0.2.10", gw=None)) == [NOT_ACKED]
    # a hand-built Network carrying a shared MAC as its gateway is refused, never bound
    forged = _dc.replace(net(**A), gateway_mac=VRRP)
    with pytest.raises(AuthorisationError, match="shared router"):
        acknowledge(site, forged, token=network_token(site, forged), now=NOW)


def test_no_gateway_without_a_reason_refused(env):
    sites, _ = env
    site = make_site(sites)
    bare = _dc.replace(net(ip="192.0.2.10", gw=None), no_gateway_reason=None)
    with pytest.raises(AuthorisationError, match="no reason"):
        acknowledge(site, bare, token=network_token(site, bare), now=NOW)
    assert not (site.dir / ACK_FILE).exists()


def test_docked_laptop_still_binds_its_mac(env):
    """d69b322: wired listed first, the default route through Wi-Fi: the routed interface's gateway
    MAC is what the acknowledgement binds, and a range-only read of the same range does not pass."""
    sites, _ = env
    site = make_site(sites)
    text = (f"2: eth0    inet 192.0.2.20/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever\n"
            f"3: wlan0    inet 192.0.2.30/24 brd 192.0.2.255 scope global wlan0\\       valid_lft forever\n")
    route = "203.0.113.1 via 192.0.2.1 dev wlan0 src 192.0.2.30\n"
    neigh = f"192.0.2.1 dev wlan0 lladdr {MAC1} REACHABLE\n"
    (docked,) = propose(text, route, neigh).networks
    a = ack(site, docked)
    (entry,) = a.networks
    assert (entry.gateway_mac, entry.no_gateway_reason) == (MAC1, None)
    assert check_ack(a, site, docked) == []
    assert check_ack(a, site, net(ip="192.0.2.30", gw=None)) == [NOT_ACKED]


def test_entry_reason_must_agree_with_its_mac(env):
    sites, _ = env
    site = make_site(sites)
    ack(site, net(**A))
    f = site.dir / ACK_FILE
    good = yaml.safe_load(f.read_text())
    for mac, reason in ((MAC1, "no-default-route"), (None, None), (None, "on-a-boat")):
        doc = yaml.safe_load(yaml.safe_dump(good))
        doc["networks"][0].update(gateway_mac=mac, no_gateway_reason=reason)
        f.write_text(yaml.safe_dump(rehash(doc)))
        with pytest.raises(AuthorisationError, match="no_gateway_reason"):
            load_acknowledgement(site)


def test_version_1_file_is_an_engine_upgrade(env):
    """A file written before reasons were bound: the run is refused in words that say the engine
    changed (not that the file was edited), and a new acknowledgement replaces it whole."""
    sites, _ = env
    site = make_site(sites)
    ack(site, net(**A))
    f = site.dir / ACK_FILE
    doc = yaml.safe_load(f.read_text())
    doc["version"] = 1
    for e in doc["networks"]:
        del e["no_gateway_reason"]
    f.write_text(yaml.safe_dump(rehash(doc)))
    with pytest.raises(AuthorisationError, match="written by an older engine") as caught:
        load_acknowledgement(site)
    assert "edited" not in str(caught.value) and "scan site authorise" in str(caught.value)
    write_scope(site.dir, allow=["198.51.100.0/24"])
    ack(site, net(**B))                                   # replaced fresh: only the new network
    assert [e.cidr for e in load_acknowledgement(site).networks] == ["198.51.100.0/24"]


@pytest.mark.parametrize("change", ["deny", "fragile", "intensity", "statement"])
def test_token_commits_to_what_the_screen_showed(env, monkeypatch, capsys, change):
    """(b) deny, fragile, intensity or the statement changed between the screen and the click: the
    old token no longer matches, nothing is written, and the line says the screen changed."""
    sites, runs = env
    site = make_site(sites)
    n = net(**A)
    shown = network_token(site, n)
    if change == "deny":
        write_scope(site.dir, deny=["192.0.2.1/32", "192.0.2.9/32"])
    elif change == "fragile":
        write_scope(site.dir, fragile=[])
    elif change == "intensity":
        set_intensity(site.dir, "{web_rps: 10}")
    else:
        monkeypatch.setattr(authorisation, "ACK_STATEMENT", ACK_STATEMENT + " Also.")
    site = reload(site)
    assert network_token(site, n) != shown
    with pytest.raises(AuthorisationError, match="the screen changed"):
        acknowledge(site, n, token=shown, now=NOW)
    rc = run_cli(monkeypatch, texts(**A), "--site", "lab", "--i-am-authorised", shown)
    assert rc == 2 and authorisation.TOKEN_CHANGED in capsys.readouterr().err
    assert not (site.dir / ACK_FILE).exists() and audit_lines(runs) == []


def test_token_commits_to_the_version(env, monkeypatch):
    sites, _ = env
    site = make_site(sites)
    shown = network_token(site, net(**A))
    monkeypatch.setattr(authorisation, "ACK_VERSION", ACK_VERSION + 1)
    assert network_token(site, net(**A)) != shown


def test_token_is_canonical(env):
    """(d) comments, blank lines, duplicates and order change nothing; the parsed values do. ONE site:
    the site is part of every token (QSPN-BIND-25N), so two sites can never share one."""
    sites, _ = env
    a = make_site(sites, name="lab", deny=("192.0.2.1/32", "192.0.2.9/32"))
    before = network_token(a, net(**A))
    (a.dir / "scope.deny").write_text("# test scope\n192.0.2.9/32\n192.0.2.1/32\n192.0.2.1/32\n"
                                      "# a note\n\n")
    assert network_token(a, net(**A)) == before
    assert snapshot(a, net(**A)).deny == ("192.0.2.1/32", "192.0.2.9/32")


def test_token_binds_the_site(env):
    """QSPN-BIND-25N: A's token never acknowledges an otherwise identical site B."""
    sites, _ = env
    a = make_site(sites, name="lab")
    b = make_site(sites, name="lab2")
    assert snapshot(a, net(**A)).site == "lab" and snapshot(b, net(**A)).site == "lab2"
    assert network_token(a, net(**A)) != network_token(b, net(**A))
    with pytest.raises(AuthorisationError, match="token"):
        acknowledge(b, net(**A), token=network_token(a, net(**A)), now=NOW)
    assert not (b.dir / ACK_FILE).exists()


def test_screen_refuses_a_snapshot_of_another_site_or_network(env):
    """A cover-screen mix-up (T5/T6) is caught where it would be shown: never print site A's token under B."""
    sites, _ = env
    a, b = make_site(sites, name="lab"), make_site(sites, name="lab2")
    with pytest.raises(AuthorisationError, match="never shown"):
        authorisation.screen(b, net(**A), snapshot(a, net(**A)))
    with pytest.raises(AuthorisationError, match="never shown"):
        authorisation.screen(a, net(**B), snapshot(a, net(**A)))
    assert authorisation.screen(a, net(**A), snapshot(a, net(**A)))


def test_screen_shows_the_site_label(env):
    sites, _ = env
    site = make_site(sites, name="lab")
    assert "  site:      lab" in authorisation.screen(site, net(**A))


def test_pre_upgrade_screen_token_asks_once_more(env, monkeypatch, capsys):
    """A token hashed WITHOUT `site` (a screen opened before the upgrade): rc 2, a new token, nothing
    written."""
    sites, runs = env
    site = make_site(sites, name="lab")
    hashed = snapshot(site, net(**A)).hashed()
    assert hashlib.sha256(json.dumps(hashed, sort_keys=True, separators=(",", ":")).encode()
                          ).hexdigest()[:8] == network_token(site, net(**A))   # the formula the old token leaves
    old = {k: v for k, v in hashed.items() if k != "site"}
    old_token = hashlib.sha256(json.dumps(old, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:8]
    assert old_token != network_token(site, net(**A))
    before = sorted(p.name for p in site.dir.iterdir())
    rc = run_cli(monkeypatch, texts(**A), "--site", "lab", "--i-am-authorised", old_token)
    cap = capsys.readouterr()
    assert rc == 2 and f"  token: {network_token(site, net(**A))}" in cap.out      # the new token is shown
    assert sorted(p.name for p in site.dir.iterdir()) == before and audit_lines(runs) == []


def test_bad_scope_line_refuses(env, monkeypatch, capsys):
    """(d) a deny or fragile line that does not parse refuses: no token, nothing written."""
    sites, _ = env
    site = make_site(sites)
    for fname in ("scope.deny", "scope.fragile"):
        good = (site.dir / fname).read_text()
        (site.dir / fname).write_text(good + "192.0.2.7/24\n")
        with pytest.raises(AuthorisationError, match=fname):
            snapshot(site, net(**A))
        rc = run_cli(monkeypatch, texts(**A), "--site", "lab")
        captured = capsys.readouterr()
        assert rc == 2 and "token" not in captured.out and fname in captured.err
        (site.dir / fname).write_text(good)
    assert not (site.dir / ACK_FILE).exists()


def test_acknowledge_binds_the_tuples_it_hashed(env, monkeypatch):
    """(d) one snapshot: a deny file rewritten right after acknowledge read it is not what is bound."""
    sites, _ = env
    site = make_site(sites, deny=("192.0.2.1/32", "192.0.2.2/32"))
    n = net(**A)
    shown = network_token(site, n)
    real = authorisation.load_cidrs
    reads = []

    def racing(path):
        got = real(path)
        if path.name == "scope.deny":
            reads.append(path)
            path.write_text("192.0.2.1/32\n")            # someone drops a line mid-acknowledgement
        return got
    monkeypatch.setattr(authorisation, "load_cidrs", racing)
    a = acknowledge(site, n, token=shown, now=NOW)
    (entry,) = a.networks
    assert len(reads) == 1
    assert entry.deny == ("192.0.2.1/32", "192.0.2.2/32")      # what was hashed is what is bound
    monkeypatch.setattr(authorisation, "load_cidrs", real)
    assert any("192.0.2.2/32" in p for p in check_ack(load_acknowledgement(site), site, n))


def test_raise_line_names_an_engine_upgrade(env):
    """(d) 6: a preset value that rose with a release reads as such, not as tampering."""
    sites, _ = env
    site = make_site(sites)
    n = net(**A)
    a = ack(site, n)
    (entry,) = a.networks
    lower = {**entry.intensity, "web_rps": entry.intensity["web_rps"] - 1}
    a = _dc.replace(a, networks=(_dc.replace(entry, intensity=lower),))
    (problem,) = check_ack(a, site, n)
    assert "the engine's default speed after an upgrade" in problem


def test_propose_then_authorise_with_the_screens_token(env, monkeypatch, capsys):
    """End to end: `scope propose --write` (no token: pen ruling (d)), then `site authorise` shows the
    token on its own screen and accepts it. The template's documentation deny and fragile lines are
    cut first, so the screen and the entry hold none."""
    sites, _ = env
    new_site(sites, SiteDraft(name="lab", display_name="Lab Org", timezone="UTC", siem_type="none",
                              nuclei_templates="~/nuclei-templates"), template=EXAMPLE)
    monkeypatch.setattr(scopeprop, "read_host", lambda *a, **k: texts(**A))
    capsys.readouterr()
    assert cli.main(["scope", "propose", "--site", "lab"]) == 0
    assert "token" not in capsys.readouterr().out
    assert cli.main(["scope", "propose", "--site", "lab", "--write"]) == 0
    out = capsys.readouterr().out
    assert "token" not in out and "next: scan site authorise --site lab" in out
    assert run_cli(monkeypatch, texts(**A), "--site", "lab") == 2
    screen_out = capsys.readouterr().out
    assert "deny:      none" in screen_out and "fragile:   none" in screen_out
    (shown,) = [x.split("token: ")[1] for x in screen_out.splitlines() if x.strip().startswith("token: ")]
    assert run_cli(monkeypatch, texts(**A), "--site", "lab", "--i-am-authorised", shown) == 0
    site = load_site("lab", root=sites)
    (entry,) = load_acknowledgement(site).networks
    assert entry.deny == () and entry.fragile == ()             # the template's examples were cut
    assert check_ack(load_acknowledgement(site), site, net(**A)) == []


def test_hand_built_network_with_mac_and_reason_writes_nothing(env):
    """Fix round 1: a Network with no gateway address but a MAC and a reason (never a proposal) is
    refused before anything is written or logged; `snapshot` takes the reason from the MAC."""
    sites, runs = env
    site = make_site(sites)
    forged = _dc.replace(net(**A), gateway_ip=None, no_gateway_reason="no-default-route")
    assert forged.gateway_mac == MAC1
    assert snapshot(site, forged).no_gateway_reason is None          # decided by the MAC
    with pytest.raises(AuthorisationError, match="gateway MAC but no gateway address"):
        acknowledge(site, forged, token=network_token(site, forged), now=NOW)
    assert not (site.dir / ACK_FILE).exists() and audit_lines(runs) == []
    assert not list(site.dir.glob(f".{ACK_FILE}.*"))


def test_entry_with_a_shared_router_mac_refused(env):
    """Fix round nit: a Tier A MAC as an entry's gateway_mac (only a hand edit can put it there)."""
    sites, _ = env
    site = make_site(sites)
    ack(site, net(**A))
    f = site.dir / ACK_FILE
    doc = yaml.safe_load(f.read_text())
    doc["networks"][0]["gateway_mac"] = VRRP
    f.write_text(yaml.safe_dump(rehash(doc)))
    with pytest.raises(AuthorisationError, match="shared router address"):
        load_acknowledgement(site)


def test_authorise_says_it_replaced_another_versions_file(env, monkeypatch, capsys):
    sites, _ = env
    site = make_site(sites)
    ack(site, net(**A))
    f = site.dir / ACK_FILE
    doc = yaml.safe_load(f.read_text())
    doc["version"] = 1
    for e in doc["networks"]:
        del e["no_gateway_reason"]
    f.write_text(yaml.safe_dump(rehash(doc)))
    rc = run_cli(monkeypatch, texts(**A), "--site", "lab", "--i-am-authorised",
                 network_token(site, net(**A)))
    out = capsys.readouterr().out
    assert rc == 0
    assert "replaced a version-1 acknowledgement: its networks need acknowledging again" in out
    assert load_acknowledgement(site).version == ACK_VERSION
    rc = run_cli(monkeypatch, texts(**A), "--site", "lab", "--i-am-authorised",
                 network_token(site, net(**A)))
    assert rc == 0 and "replaced a version" not in capsys.readouterr().out
