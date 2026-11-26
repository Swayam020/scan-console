"""`scan quickstart --site-per-network` (spec 2026-11-25-quickstart-site-per-network.md): T4, the guards,
the detection phase and `choose`. Safety code: what is written, and what is not, before a network is chosen.

Same fixtures as test_quickstart*.py: every site under tmp_path, every host text injected, no real tool.
RFC 5737 addresses only. An autouse fixture makes `scopeprop.read_host`, `authority.route_get`,
`cli.local_ips` and `hostnet.run` raise (the first three bind `hostnet.run` at import, so patching it alone
guards nothing); `on_host` overrides them per test, and a test that forgets it fails loudly.
"""
import hashlib
import json
import subprocess
from argparse import Namespace
from datetime import datetime
from pathlib import Path

import pytest
import yaml

from scanengine import authority, cli, estimate, hostnet, onboarding, scopeprop
from scanengine.intensity import DEFAULT_INTENSITY, resolve_intensity
from scanengine.onboarding import PROPOSED_MARK, SiteDraft, new_site, write_proposed_scope
from scanengine.sitekey import site_key
from scanengine.scope import load_cidrs
from test_authorisation import MAC1, MAC2, texts
from test_quickstart import NET_A, NET_B, SITE, fresh, quiet_network, run_calls  # noqa: F401  (fresh is a fixture)
from test_quickstart_json import FLAG_KEYS, KEYS, quick_json
from test_run_free_mode import A, B, on_host, with_iface

RUN_ID = "20261125_120000"
FLAG = ("--site-per-network",)


@pytest.fixture(autouse=True)
def no_host(monkeypatch, host_backstop):
    """Nothing here may read this machine's interfaces: the three readers bind `hostnet.run` at import."""
    def refuse(*a, **k):
        raise AssertionError("a test read the host's interfaces: use on_host(monkeypatch, texts(...))")
    for obj, name in ((hostnet, "run"), (scopeprop, "read_host"), (authority, "route_get"), (cli, "local_ips")):
        monkeypatch.setattr(obj, name, refuse)
    yield


def test_a_test_that_forgets_on_host_fails_loudly_instead_of_reading_the_host(fresh, capsys):
    with pytest.raises(AssertionError, match="on_host"):
        quick_json(capsys, "--site-per-network")


def tree(root: Path) -> str:
    """A hash of every file and folder under sites/ and runs/: equal before and after = nothing written."""
    h = hashlib.sha256()
    for sub in ("sites", "runs"):
        base = root / sub
        for p in sorted(base.rglob("*")) if base.exists() else []:
            h.update(str(p.relative_to(root)).encode())
            if p.is_file():
                h.update(p.read_bytes())
    return h.hexdigest()


def two_networks(monkeypatch):
    on_host(monkeypatch, with_iface(texts(**A), "eth1", "198.51.100.10/24"))


def writes_nothing(fresh, doc):
    """One assertion for every refusal and `choose` here: no folder, no site named, no run."""
    assert tree(fresh) == EMPTY and doc["site"] is None and doc["run_id"] is None


EMPTY = hashlib.sha256().hexdigest()                                   # the hash of nothing (sites/ is empty)


def test_choose_two_networks_writes_nothing_and_offers_one_remove_list_each(fresh, monkeypatch, capsys):
    two_networks(monkeypatch)
    before = tree(fresh)
    rc, doc, err = quick_json(capsys, *FLAG, "--run-id", RUN_ID)
    assert rc == 2 and doc["status"] == "choose" and tree(fresh) == before
    assert doc["site"] is None and doc["site_created"] is False and doc["run_id"] is None
    assert doc["proposal"]["site"] is None and doc["proposal"]["written"] is False
    assert {n["cidr"] for n in doc["proposal"]["networks"]} == {NET_A, NET_B}
    assert doc["proposal"]["discover_estimate"] and doc["screen"] is None
    got = {c["cidr"]: c["remove"] for c in doc["choices"]}
    assert got == {NET_A: [NET_B], NET_B: [NET_A]}
    assert not (fresh / "runs").exists() or not list((fresh / "runs").rglob("audit.jsonl"))
    assert doc["cover"] is None and doc["cover_new"] is None and set(doc) == FLAG_KEYS
    assert "--site-per-network" in err and "--remove" in err and "None" not in err


def test_choose_round_trip_reaches_one_network_not_choose_again(fresh, monkeypatch, capsys):
    two_networks(monkeypatch)
    _, doc, _ = quick_json(capsys, *FLAG)
    remove = [a for c in doc["choices"] if c["cidr"] == NET_A for r in c["remove"] for a in ("--remove", r)]
    rc, doc2, _ = quick_json(capsys, *FLAG, *remove)
    assert doc2["status"] != "choose" and doc2["proposal"]["removed"] == [NET_B]


def test_quickstart_line_under_the_flag_has_no_site_and_keeps_the_held_remove_set():
    ns = Namespace(site=None, site_per_network=True, profile="standard", remove=["198.51.100.0/24"])
    assert cli._quickstart_line(ns) == "scan quickstart --site-per-network --remove 198.51.100.0/24"
    ns = Namespace(site=None, site_per_network=True, profile="full", remove=[])
    assert cli._quickstart_line(ns, "203.0.113.0/24") == \
        "scan quickstart --site-per-network --profile full --remove 203.0.113.0/24"


@pytest.mark.parametrize("argv, line", [
    (["--remove", "203.0.113.0/24"],                                   # not a proposed network
     "scope propose: --remove 203.0.113.0/24 is not in the proposal (192.0.2.0/24); nothing written"),
    (["--run-id", "not-a-run-id"],
     "quickstart: run id 'not-a-run-id' is not a run id: 20261112_145000, or 20261112_145000-2; "
     "nothing written"),
    (["--site", "local"],                                              # --site together with the flag
     "quickstart: choose one of --site and --site-per-network; nothing written"),
    (["--use-site", "../x"],                                           # never used as a path
     "quickstart: --use-site '../x' is not a site name; nothing written"),
    (["--use-site", "net-aaaaaaaaaa", "--new-site"],                   # the two follow-ups exclude each other
     "quickstart: --use-site and --new-site exclude each other; nothing written"),
])
def test_detection_refusals_write_nothing_and_name_no_site(fresh, monkeypatch, capsys, argv, line):
    on_host(monkeypatch, texts(**A))
    rc, doc, err = quick_json(capsys, *FLAG, *argv)
    assert rc == 2 and doc["status"] == "refused" and doc["refusals"] == [line]
    assert "not implemented" not in err
    writes_nothing(fresh, doc)


@pytest.mark.parametrize("argv", [["--use-site", "net-aaaaaaaaaa"], ["--new-site"]])
def test_follow_up_flags_without_the_flag_are_refused(fresh, monkeypatch, capsys, argv):
    on_host(monkeypatch, texts(**A))
    rc, doc, _ = quick_json(capsys, *argv)
    assert rc == 2 and doc["status"] == "refused" and tree(fresh) == EMPTY
    assert doc["site"] is None and doc["refusals"] == [
        "quickstart: --use-site and --new-site belong to --site-per-network; nothing written"]


def test_no_network_all_removed_and_public_only_hosts_are_refused_with_nothing_written(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(ip="100.64.0.10", gw="100.64.0.1"))      # shared/public space only: nothing to scan
    rc, doc, _ = quick_json(capsys, *FLAG)
    assert rc == 2 and doc["status"] == "refused" and doc["proposal"]["networks"] == []
    assert doc["refusals"] == [f"scope propose: {onboarding.NO_NETWORK}"]
    writes_nothing(fresh, doc)
    on_host(monkeypatch, texts(ip="192.0.2.10", gw="192.0.2.1", iface="tun0"))   # a VPN interface: excluded
    rc, doc, _ = quick_json(capsys, *FLAG)
    assert rc == 2 and doc["proposal"]["networks"] == [] and doc["proposal"]["excluded"]
    assert doc["refusals"] == [f"scope propose: {onboarding.NO_NETWORK}"]
    writes_nothing(fresh, doc)
    on_host(monkeypatch, texts(**A))
    rc, doc, err = quick_json(capsys, *FLAG, "--remove", NET_A)           # every proposed network removed
    assert rc == 2 and doc["status"] == "refused" and "every proposed network was removed" in err
    writes_nothing(fresh, doc)


def test_half_gateway_read_is_refused_with_no_folder(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A, mac=None))
    rc, doc, err = quick_json(capsys, *FLAG)
    assert rc == 2 and doc["status"] == "refused" and "retry in a moment" in err
    writes_nothing(fresh, doc)


def test_a_run_id_that_exists_under_any_site_is_refused_before_anything_is_written(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    (fresh / "runs" / "other" / RUN_ID).mkdir(parents=True)
    before = tree(fresh)
    rc, doc, err = quick_json(capsys, *FLAG, "--run-id", RUN_ID)
    assert rc == 2 and doc["status"] == "refused" and "already exists" in err
    assert tree(fresh) == before and doc["site"] is None and not (fresh / "sites" / "local").exists()


def test_host_is_read_once_per_call(fresh, monkeypatch, capsys):
    reads = []
    on_host(monkeypatch, with_iface(texts(**A), "eth1", "198.51.100.10/24"))
    inner = scopeprop.read_host
    monkeypatch.setattr(scopeprop, "read_host", lambda *a, **k: (reads.append(1), inner())[1])
    quick_json(capsys, *FLAG)
    assert len(reads) == 1


# -- the old path is untouched (GUARDS: they pass before the change) ------------------------------------

def test_without_the_flag_nothing_changes_site_defaults_to_local_and_keys_stay(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    rc, doc, _ = quick_json(capsys)
    assert doc["site"] == "local" == SITE and set(doc) == KEYS and "cover" not in doc
    rc, doc, _ = quick_json(capsys, "--site", "lab")
    assert doc["site"] == "lab" and set(doc) == KEYS


# -- T5: selection, create/reuse, always-confirm, widened (spec §3 step 7, §4.2, §5) ----------------------

KEY = site_key(NET_A, MAC1)
R1, R2, R3 = "20261125_120001", "20261125_120002", "20261125_120003"
EXAMPLE = Path(__file__).resolve().parents[1] / "sites" / "example"


def call(capsys, *argv):
    """A flag-mode call: one shared assertion for the whole file, no answer has the `widened` status."""
    rc, doc, err = quick_json(capsys, *FLAG, *argv)
    assert doc["status"] != "widened"
    return rc, doc, err


def key_dir(fresh) -> Path:
    return fresh / "sites" / KEY


def ask_then_confirm(capsys, run_id):
    rc, doc, _ = call(capsys, "--run-id", run_id)
    assert rc == 2 and doc["status"] == "ask"
    rc, doc, _ = call(capsys, "--run-id", run_id, "--i-am-authorised", doc["screen"]["token"])
    assert rc == 0 and doc["status"] == "ran"
    return doc


def test_first_call_makes_the_key_site_asks_and_leaves_no_run_folder(fresh, monkeypatch, capsys):
    reads = []
    on_host(monkeypatch, texts(**A))
    inner = scopeprop.read_host
    monkeypatch.setattr(scopeprop, "read_host", lambda *a, **k: (reads.append(1), inner())[1])
    called = run_calls(monkeypatch)
    rc, doc, err = call(capsys, "--run-id", R1)
    assert rc == 2 and doc["status"] == "ask" and doc["site"] == KEY and doc["site_created"] is True
    assert KEY.startswith("net-") and "192" not in KEY and doc["cover"] is None and doc["cover_new"] is None
    assert doc["screen"]["token"] and doc["screen"]["binds"]["site"] == KEY
    assert doc["proposal"]["site"] == KEY and doc["proposal"]["written"] is True
    assert called == [] and not (fresh / "runs").exists()                    # a site folder, no run folder
    cfg = yaml.safe_load((key_dir(fresh) / "site.yml").read_text())
    assert cfg["display_name"] == f"Network {NET_A}" and cfg["siem"] == {"type": "none"}
    assert datetime.fromisoformat(cfg["created"]).utcoffset() is not None
    assert (key_dir(fresh) / "scope.allow").read_text().splitlines()[0] == PROPOSED_MARK
    assert len(reads) == 1


def test_confirming_runs_in_runs_site_run_id_with_the_id_unchanged(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    doc = ask_then_confirm(capsys, R1)
    assert doc["site"] == KEY and doc["site_created"] is False and doc["run_id"] == R1
    assert Path(doc["run_dir"]) == fresh / "runs" / KEY / R1 and (fresh / "runs" / KEY / R1).is_dir()


def test_always_confirm_even_for_an_acknowledged_unchanged_network(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    ask_then_confirm(capsys, R1)
    rc, doc, _ = call(capsys, "--run-id", R2)                      # same network, same gateway, acknowledged
    assert rc == 2 and doc["status"] == "ask" and doc["asked_again"] == [] and doc["site"] == KEY
    token = doc["screen"]["token"]
    assert not (fresh / "runs" / KEY / R2).exists()
    rc, doc, _ = call(capsys, "--run-id", R2, "--i-am-authorised", "00000000")      # a stale token
    assert rc == 2 and doc["status"] == "ask" and doc["screen"]["token"] == token
    assert not (fresh / "runs" / KEY / R2).exists()
    rc, doc, _ = call(capsys, "--run-id", R2, "--i-am-authorised", token)
    assert rc == 0 and doc["status"] == "ran" and (fresh / "runs" / KEY / R2).is_dir()


def test_widened_is_one_screen_with_a_widened_field_and_line_then_scans(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    d = new_site(fresh / "sites", SiteDraft(name=KEY, display_name="x", timezone="UTC", siem_type="none",
                                            nuclei_templates="~/nuclei-templates"), template=EXAMPLE)
    write_proposed_scope(d, ("192.0.2.0/25",), replace=False)          # machine-written, smaller: an orphan
    rc, doc, err = call(capsys, "--run-id", R1)
    assert rc == 2 and doc["status"] == "ask" and doc["site"] == KEY
    assert doc["widened"] == {"was": ["192.0.2.0/25"], "now": NET_A}
    assert any(l.strip().startswith("widened:") for l in doc["screen"]["lines"]) and "widened:" in err
    rc, doc, _ = call(capsys, "--run-id", R1, "--i-am-authorised", doc["screen"]["token"])
    assert rc == 0 and doc["status"] == "ran"                          # one click: the second call scans


def test_refusals_after_the_choice_carry_the_site(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    # a managed site that covers the network
    rc, doc, _ = call(capsys)
    (key_dir(fresh) / "engagements" / "e1.yml").write_text("id: e1\n")
    rc, doc, err = call(capsys)
    assert rc == 2 and doc["status"] == "refused" and doc["site"] == KEY and "managed" in err
    (key_dir(fresh) / "engagements" / "e1.yml").unlink()
    # a covering site that will not load
    broken = fresh / "sites" / "broken"
    broken.mkdir()
    (broken / "scope.allow").write_text("192.0.2.0/24\n")
    (broken / "site.yml").write_text("name: [broken\n")
    rc, doc, err = call(capsys)
    assert rc == 2 and doc["status"] == "refused" and doc["site"] == "broken" and "broken" in err


def test_the_cmd_run_run_id_race_carries_the_site(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    rc, doc, _ = call(capsys, "--run-id", R1)
    token = doc["screen"]["token"]
    real = cli.cmd_run

    def racing(args):
        (fresh / "runs" / KEY / R1).mkdir(parents=True)               # another caller won the id
        return real(args)
    monkeypatch.setattr(cli, "cmd_run", racing)
    rc, doc, err = call(capsys, "--run-id", R1, "--i-am-authorised", token)
    assert rc == 2 and doc["status"] != "ran" and doc["site"] == KEY and "already exists" in err


def test_an_exact_winner_whose_allow_is_not_the_network_is_refused_and_never_rewritten(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    ask_then_confirm(capsys, R1)
    allow = key_dir(fresh) / "scope.allow"
    allow.write_text(f"{PROPOSED_MARK}\n192.0.2.0/25\n")           # marked, hand-narrowed
    before = allow.read_bytes()
    rc, doc, err = call(capsys, "--run-id", R2)
    assert rc == 2 and doc["status"] == "refused" and doc["site"] == KEY and "192.0.2.0/25" in err
    assert allow.read_bytes() == before and not (fresh / "runs" / KEY / R2).exists()


def test_reuse_keeps_deny_and_fragile_bytes_added_lines_pass_removed_lines_ask(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    ask_then_confirm(capsys, R1)
    deny = key_dir(fresh) / "scope.deny"
    plain = deny.read_bytes()
    deny.write_bytes(plain + b"192.0.2.9/32\n")
    added = deny.read_bytes()
    rc, doc, _ = call(capsys, "--run-id", R2)
    assert doc["asked_again"] == [] and deny.read_bytes() == added               # an added line passes
    ask = doc["screen"]["token"]
    rc, doc, _ = call(capsys, "--run-id", R2, "--i-am-authorised", ask)
    assert doc["status"] == "ran"
    deny.write_bytes(plain)                                                      # the line is removed
    rc, doc, _ = call(capsys, "--run-id", R3)
    assert doc["status"] == "ask" and any("scope.deny" in r for r in doc["asked_again"])
    assert deny.read_bytes() == plain


# -- T6: the cover ask, --use-site, --new-site (spec §4.2 step 2, §4.3) ------------------------------------

def hand_site(fresh, name, allow=("192.0.2.0/24",), deny=(), fragile=(), engagement=False):
    """A site a person made: the template's files, scope written by hand (no PROPOSED_MARK)."""
    d = new_site(fresh / "sites", SiteDraft(name=name, display_name=f"Hand {name}", timezone="UTC",
                                            siem_type="none", nuclei_templates="~/nuclei-templates"),
                 template=EXAMPLE)
    for fname, lines in (("scope.allow", allow), ("scope.deny", deny), ("scope.fragile", fragile)):
        (d / fname).write_text("# by hand\n" + "".join(f"{x}\n" for x in lines))
    if engagement:
        (d / "engagements" / "e1.yml").write_text("id: e1\n")
    return d


def sites_of(fresh):
    return sorted(p.name for p in (fresh / "sites").iterdir())


def item(doc, name):
    (it,) = [c for c in doc["cover"] if c["site"] == name]
    return it


def test_cover_ask_lists_the_hand_site_use_scans_it_as_it_stands_and_creates_nothing(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    hand_site(fresh, "local", fragile=("192.0.2.50/32",))
    before = tree(fresh)
    rc, doc, err = call(capsys, "--run-id", R1)
    assert rc == 2 and doc["status"] == "ask" and doc["site"] is None and doc["screen"]["token"] is None
    (it,) = doc["cover"]
    assert it["site"] == "local" and it["display_name"] == "Hand local" and it["why"] is None
    assert it["created_kind"] == "modified" and it["last_scan"] is None
    assert it["scope"] == {"allow": [NET_A], "deny_lines": 0, "fragile_lines": 1}
    assert it["use"]["token"] and it["use"]["binds"]["site"] == "local"
    assert "--use-site local" in it["use"]["again"] and it["use"]["token"] in it["use"]["again"]
    assert doc["cover_new"]["again"].endswith("--new-site") and tree(fresh) == before
    rc, doc, _ = call(capsys, "--run-id", R1, "--use-site", "local", "--i-am-authorised", it["use"]["token"])
    assert rc == 0 and doc["status"] == "ran" and doc["site"] == "local"
    assert sites_of(fresh) == ["local"] and (fresh / "runs" / "local" / R1).is_dir()
    assert "192.0.2.50/32" in {str(n) for n in runs[0].scope.fragile}          # its fragile line is honoured


def test_a_managed_covering_site_refuses_even_with_new_site(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    hand_site(fresh, "mgd", engagement=True)
    before = tree(fresh)
    for argv in ([], ["--new-site"]):
        rc, doc, err = call(capsys, *argv)
        assert rc == 2 and doc["status"] == "refused" and doc["site"] == "mgd" and "managed" in err
        assert tree(fresh) == before


def test_a_changed_gateway_reaches_the_cover_ask_for_the_old_site(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    ask_then_confirm(capsys, R1)
    before = sites_of(fresh)
    on_host(monkeypatch, texts(**A, mac=MAC2))
    rc, doc, _ = call(capsys, "--run-id", R2)
    assert rc == 2 and doc["status"] == "ask" and [c["site"] for c in doc["cover"]] == [KEY]
    assert any("gateway changed" in r for r in doc["asked_again"]) and sites_of(fresh) == before
    assert item(doc, KEY)["use"] is not None and doc["cover_new"] is not None


def test_new_site_is_idempotent_and_its_confirm_lands_on_the_same_site(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    hand_site(fresh, "local")
    rc, doc, err = call(capsys, "--new-site", "--remove", NET_B, "--run-id", R1) if False else \
        call(capsys, "--new-site", "--run-id", R1)
    assert rc == 2 and doc["status"] == "ask" and doc["cover"] is None and doc["site"] == KEY
    assert doc["again"].endswith("--new-site") and "--site-per-network" in doc["again"]
    t2, made = doc["screen"]["token"], sites_of(fresh)
    assert made == sorted(["local", KEY]) and not (fresh / "runs" / KEY).exists()
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1)                     # asked again: same site
    assert doc["site"] == KEY and sites_of(fresh) == made and doc["screen"]["token"] == t2
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1, "--i-am-authorised", t2)
    assert rc == 0 and doc["status"] == "ran" and doc["site"] == KEY and sites_of(fresh) == made
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R2)                      # confirmed: the NEXT n
    assert doc["site"] == site_key(NET_A, MAC1, 1) and doc["status"] == "ask"
    assert (fresh / "runs" / KEY / R1).is_dir() and not (fresh / "runs" / doc["site"]).exists()


@pytest.mark.parametrize("state", ["ack_no_run", "run_no_ack", "hand_allow"])
def test_new_site_takes_the_next_n_and_leaves_the_old_site_byte_identical(fresh, monkeypatch, capsys, state):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    if state == "ack_no_run":
        ask_then_confirm(capsys, R1)
        import shutil
        shutil.rmtree(fresh / "runs" / KEY)
    else:
        d = new_site(fresh / "sites", SiteDraft(name=KEY, display_name="old", timezone="UTC", siem_type="none",
                                                nuclei_templates="~/nuclei-templates"), template=EXAMPLE)
        write_proposed_scope(d, (NET_A,), replace=False)
        if state == "run_no_ack":
            (fresh / "runs" / KEY / R3).mkdir(parents=True)
        else:
            (d / "scope.allow").write_text("192.0.2.0/24\n")                   # no PROPOSED_MARK
    before = tree(fresh)
    old = {p: p.read_bytes() for p in (fresh / "sites" / KEY).rglob("*") if p.is_file()}
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R2)
    assert doc["status"] == "ask" and doc["site"] == site_key(NET_A, MAC1, 1)
    assert {p: p.read_bytes() for p in (fresh / "sites" / KEY).rglob("*") if p.is_file()} == old


def test_the_cap_refuses_a_call_that_must_create_and_still_lists_covering_sites(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    for n in range(10):
        k = site_key(NET_A, MAC1, n)
        d = new_site(fresh / "sites", SiteDraft(name=k, display_name=f"k{n}", timezone="UTC", siem_type="none",
                                                nuclei_templates="~/nuclei-templates"), template=EXAMPLE)
        write_proposed_scope(d, (NET_A,), replace=False)
        (fresh / "runs" / k / R3).mkdir(parents=True)
    before = tree(fresh)
    rc, doc, err = call(capsys, "--new-site")
    assert rc == 2 and doc["status"] == "refused" and "too many sites" in err and tree(fresh) == before
    rc, doc, err = call(capsys)
    assert rc == 2 and doc["status"] == "ask" and len(doc["cover"]) == 10 and doc["cover_new"] is None
    assert "scan run --site" in err and tree(fresh) == before


def test_use_site_with_a_stale_token_or_another_site_answers_a_fresh_cover_ask(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    hand_site(fresh, "aaa")
    hand_site(fresh, "bbb")
    rc, doc, _ = call(capsys, "--run-id", R1)
    ta, tb = item(doc, "aaa")["use"]["token"], item(doc, "bbb")["use"]["token"]
    assert ta != tb                                                          # only the site name separates them
    before = tree(fresh)
    for argv in (["--use-site", "aaa", "--i-am-authorised", "00000000"],      # stale
                 ["--use-site", "aaa", "--i-am-authorised", tb],              # B's token on A
                 ["--use-site", "nope", "--i-am-authorised", ta],             # not a listed site
                 ["--i-am-authorised", ta]):                                  # plain confirm on a cover ask
        rc, doc, _ = call(capsys, "--run-id", R1, *argv)
        assert rc == 2 and doc["status"] == "ask" and len(doc["cover"]) == 2 and doc["acknowledged"] is None
        assert tree(fresh) == before and runs == []


def test_use_site_after_the_network_changed_and_nothing_covers_is_a_plain_call(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**B))                                         # B: nothing covers it
    quiet_network(monkeypatch)
    hand_site(fresh, "local")                                                # covers A only
    rc, doc, _ = call(capsys, "--use-site", "local", "--i-am-authorised", "00000000")
    assert rc == 2 and doc["status"] == "ask" and doc["cover"] is None and doc["site"] != "local"
    assert not (fresh / "runs").exists()


def test_a_cidr_only_collision_takes_n1_and_a_key_site_that_no_longer_covers_is_skipped(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(ip="192.0.2.10", gw=None))                   # no gateway: a CIDR-only key
    quiet_network(monkeypatch)
    k0, k1 = site_key(NET_A, None), site_key(NET_A, None, 1)
    ask_then_confirm(capsys, R1)                                             # the first client: CIDR-only key
    assert sites_of(fresh) == [k0]
    rc, doc, _ = call(capsys, "--run-id", R2)                                # identity not established: listed
    assert doc["status"] == "ask" and [c["site"] for c in doc["cover"]] == [k0] and doc["site"] is None
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R2)
    assert doc["site"] == k1 and doc["status"] == "ask"
    (fresh / "sites" / k0 / "scope.allow").write_text("198.51.100.0/24\n")   # k0 no longer covers; k1 is an orphan
    rc, doc, _ = call(capsys, "--run-id", R3)
    assert doc["site"] == k1 and doc["status"] == "ask" and doc["cover"] is None


def test_exact_winner_lists_the_others_as_also_covers_not_used(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    ask_then_confirm(capsys, R1)
    hand_site(fresh, "local")
    rc, doc, err = call(capsys, "--run-id", R2)
    assert doc["site"] == KEY and doc["cover"] is None and doc["status"] == "ask"
    assert any("also covers" in l and "local" in l and "not used" in l for l in doc["screen"]["lines"])


def test_two_exact_matches_are_listed_never_silently_reused(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    ask_then_confirm(capsys, R1)
    call(capsys, "--new-site", "--run-id", R2)
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R2, "--i-am-authorised",
                      call(capsys, "--new-site", "--run-id", R2)[1]["screen"]["token"])
    k1 = site_key(NET_A, MAC1, 1)
    assert doc["status"] == "ran" and doc["site"] == k1                      # a second client behind one MAC
    before = tree(fresh)
    rc, doc, _ = call(capsys, "--run-id", R3)
    assert rc == 2 and doc["status"] == "ask" and {c["site"] for c in doc["cover"]} == {KEY, k1}
    assert doc["site"] is None and tree(fresh) == before
    a, b = item(doc, KEY), item(doc, k1)
    assert a["use"]["token"] != b["use"]["token"]
    rc, doc, _ = call(capsys, "--run-id", R3, "--use-site", KEY, "--i-am-authorised", b["use"]["token"])
    assert doc["status"] == "ask" and tree(fresh) == before                  # B's token never confirms A
    rc, doc, _ = call(capsys, "--run-id", R3, "--use-site", KEY, "--i-am-authorised", a["use"]["token"])
    assert doc["status"] == "ran" and doc["site"] == KEY and (fresh / "runs" / KEY / R3).is_dir()


def test_unusable_coverers_are_listed_with_why_and_the_call_is_not_refused(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    hand_site(fresh, "small", allow=("192.0.2.0/25",))
    hand_site(fresh, "big", allow=("192.0.0.0/16",))
    hand_site(fresh, "odd", allow=("not a cidr",))
    hand_site(fresh, "usable")
    rc, doc, _ = call(capsys)
    assert rc == 2 and doc["status"] == "ask" and doc["cover_new"] is not None
    for name in ("small", "big", "odd"):
        it = item(doc, name)
        assert it["use"] is None and it["why"] and it["created_kind"] == "modified"
        assert datetime.fromisoformat(it["created"]).utcoffset() is not None
    assert item(doc, "usable")["use"] is not None and item(doc, "usable")["why"] is None


def test_plain_confirms_never_scan_on_a_cover_ask_or_after_new_site(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    hand_site(fresh, "local")
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1)
    t2 = doc["screen"]["token"]
    before = tree(fresh)
    rc, doc, _ = call(capsys, "--run-id", R1, "--i-am-authorised", t2)       # T2 without --new-site
    assert rc == 2 and doc["status"] == "ask" and doc["cover"] is not None and doc["acknowledged"] is None
    assert tree(fresh) == before and runs == []


def test_the_held_remove_set_rides_on_every_again_and_the_repeat_does_not_choose_again(fresh, monkeypatch, capsys):
    on_host(monkeypatch, with_iface(texts(**A), "eth1", "198.51.100.10/24"))
    runs = quiet_network(monkeypatch)
    hand_site(fresh, "local")
    rc, doc, _ = call(capsys, "--remove", NET_B, "--run-id", R1)
    assert doc["status"] == "ask" and doc["cover"] is not None
    held = f"--remove {NET_B}"
    assert held in doc["cover"][0]["use"]["again"] and held in doc["cover_new"]["again"]
    rc, doc2, _ = call(capsys, "--remove", NET_B, "--run-id", R1, "--use-site", "local",
                       "--i-am-authorised", doc["cover"][0]["use"]["token"])
    assert doc2["status"] == "ran" and doc2["site"] == "local"
    rc, doc3, _ = call(capsys, "--remove", NET_B, "--new-site", "--run-id", R2)
    assert doc3["status"] == "ask" and held in doc3["again"]


def test_the_held_remove_set_is_in_every_choice_and_stderr_line_and_not_duplicated(fresh, monkeypatch, capsys):
    NET_C = "203.0.113.0/24"
    host = with_iface(with_iface(texts(**A), "eth1", "198.51.100.10/24"), "eth2", "203.0.113.10/24")
    on_host(monkeypatch, host)
    rc, doc, err = call(capsys, "--remove", NET_C, "--remove", NET_C)         # given twice
    assert doc["status"] == "choose" and {c["cidr"] for c in doc["choices"]} == {NET_A, NET_B}
    for c in doc["choices"]:
        assert c["remove"].count(NET_C) == 1 and len(c["remove"]) == 2
    lines = [l for l in err.splitlines() if l.startswith("quickstart: to scan")]
    assert len(lines) == 2 and all(f"--remove {NET_C}" in l and l.count(f"--remove {NET_C}") == 1 for l in lines)


def test_a_gateway_lladdr_that_is_not_a_mac_is_a_named_refusal_with_nothing_written(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A, mac="198.51.100.2"))                  # a gre1-style neighbour
    before = tree(fresh)
    rc, doc, err = call(capsys)
    assert rc == 2 and doc["status"] == "refused" and doc["site"] is None and tree(fresh) == before
    assert doc["refusals"] == ["quickstart: the gateway's link-layer address '198.51.100.2' is not a MAC address; nothing written"]
    assert "Traceback" not in err


def test_an_unnamed_value_error_from_the_cover_scan_is_not_a_site_less_refusal(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    def boom(*a, **k):
        raise ValueError("boom")
    monkeypatch.setattr(cli.sitecover, "covering_sites", boom)
    before = tree(fresh)
    rc, doc, err = call(capsys)
    assert rc == 2 and tree(fresh) == before
    assert doc["refusals"] == ["scan: boom"]           # the outer catch, not quickstart's own "nothing written" line


def test_a_cover_refusal_with_no_site_name_gives_site_null(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    def refuse(*a, **k):
        raise cli.sitecover.CoverRefused("", "the network could not be read in full")
    monkeypatch.setattr(cli.sitecover, "covering_sites", refuse)
    rc, doc, err = call(capsys)
    assert rc == 2 and doc["site"] is None
    assert doc["refusals"] == ["quickstart: the network could not be read in full"]


def test_the_estimate_counts_only_the_networks_left_after_remove(fresh, monkeypatch, capsys):
    host = with_iface(with_iface(texts(**A), "eth1", "198.51.100.10/24"), "eth2", "203.0.113.10/24")
    on_host(monkeypatch, host)
    _, doc, _ = call(capsys, "--remove", "203.0.113.0/24")
    resolved, _ = resolve_intensity(DEFAULT_INTENSITY)
    assert doc["status"] == "choose"
    assert doc["proposal"]["discover_estimate_s"] == estimate.estimate("discover", {"targets": 253 + 253}, resolved)
    assert doc["proposal"]["discover_estimate_s"] != estimate.estimate("discover", {"targets": 3 * 253}, resolved)


def test_this_networks_own_drafts_that_hold_lines_are_not_listed_as_coverers(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    rc, doc, _ = call(capsys, "--run-id", R1)
    (key_dir(fresh) / "scope.fragile").write_text((key_dir(fresh) / "scope.fragile").read_text() + PLC2 + "\n")
    rc, doc, _ = call(capsys, "--run-id", R1)                          # same family: reused as it stands
    assert doc["cover"] is None and doc["site"] == KEY and sites_of(fresh) == [KEY]


def test_an_emptied_draft_with_a_comment_line_counts_as_edited_a_bare_one_does_not(fresh, monkeypatch, capsys):
    from scanengine.sitekey import holds_lines
    on_host(monkeypatch, texts(**A))
    call(capsys, "--run-id", R1)
    f = key_dir(fresh) / "scope.fragile"
    header = f.read_text()
    assert not holds_lines(key_dir(fresh))                              # bare header: not yet unioned
    f.write_text(header + "# kept empty on purpose\n")
    assert holds_lines(key_dir(fresh))                                  # a comment line = edited, never re-unioned
    before = f.read_bytes()
    hand_site(fresh, "local", fragile=(PLC2,))
    call(capsys, "--run-id", R1)
    assert f.read_bytes() == before


def test_a_confirmed_run_makes_no_host_call(fresh, monkeypatch, capsys):
    """The teardown of the autouse fixture asserts the backstop logged nothing: a whole ask + confirm + run."""
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    ask_then_confirm(capsys, R1)


def test_the_discover_estimate_is_the_default_intensity_estimate(fresh, monkeypatch, capsys):
    two_networks(monkeypatch)
    _, doc, _ = call(capsys)
    resolved, _ = resolve_intensity(DEFAULT_INTENSITY)
    assert doc["proposal"]["discover_estimate_s"] == estimate.estimate(
        "discover", {"targets": 253 + 253}, resolved)


# -- QSPN-COVER-SCOPE-25N: a new site starts with the deny + fragile lines of every covering site ----------

PLC, HOST_DENY = "192.0.2.50/32", "192.0.2.9/32"
PLC2 = "192.0.2.77/32"                  # not a line of the template


def test_new_site_starts_with_the_union_of_covering_sites_deny_and_fragile_each_labelled(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    hand_site(fresh, "local", deny=(HOST_DENY,), fragile=(PLC,))
    hand_site(fresh, "other", fragile=(PLC, "192.0.2.77/32"))
    before = {p: p.read_bytes() for p in (fresh / "sites").rglob("*") if p.is_file()}
    rc, doc, err = call(capsys, "--new-site", "--run-id", R1)
    new = doc["site"]
    assert doc["status"] == "ask" and new == KEY
    fragile = (fresh / "sites" / new / "scope.fragile").read_text()
    deny = (fresh / "sites" / new / "scope.deny").read_text()
    assert f"# from site local, other\n{PLC}\n" in fragile and "# from site other\n192.0.2.77/32\n" in fragile
    assert f"# from site local\n{HOST_DENY}\n" in deny
    assert doc["screen"]["binds"]["fragile"] == [PLC, "192.0.2.77/32"]       # the token hashes what is there
    assert doc["screen"]["binds"]["deny"] == [HOST_DENY]
    lines = "\n".join(doc["screen"]["lines"])
    assert f"fragile {PLC} (from site local, other)" in lines and f"deny {HOST_DENY} (from site local)" in lines
    assert {p: p.read_bytes() for p in (fresh / "sites").rglob("*") if p.is_file() and new not in p.parts
            and p.parts[-3] != new} == before                          # the covering sites are untouched
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1, "--i-am-authorised", doc["screen"]["token"])
    assert doc["status"] == "ran" and doc["site"] == new
    assert PLC in {str(n) for n in runs[0].scope.fragile} and HOST_DENY in {str(n) for n in runs[0].scope.deny}


def test_new_site_ask_is_idempotent_with_a_union_block(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    hand_site(fresh, "local", deny=(HOST_DENY,), fragile=(PLC,))
    rc, d1, _ = call(capsys, "--new-site", "--run-id", R1)
    files = {p.name: p.read_bytes() for p in (fresh / "sites" / KEY).iterdir() if p.is_file()}
    rc, d2, _ = call(capsys, "--new-site", "--run-id", R1)
    assert d2["site"] == KEY == d1["site"] and d2["screen"]["token"] == d1["screen"]["token"]
    assert {p.name: p.read_bytes() for p in (fresh / "sites" / KEY).iterdir() if p.is_file()} == files


def test_no_covering_site_means_no_union_block(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    rc, doc, _ = call(capsys)
    assert doc["screen"]["binds"]["deny"] == [] and doc["screen"]["binds"]["fragile"] == []
    assert "from site" not in (key_dir(fresh) / "scope.fragile").read_text()


def test_an_unreadable_deny_file_of_a_covering_site_refuses_naming_it(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    d = hand_site(fresh, "local")
    (d / "scope.deny").write_text("not a cidr\n")
    before = tree(fresh)
    rc, doc, err = call(capsys, "--new-site")
    assert rc == 2 and doc["status"] == "refused" and "local" in err and tree(fresh) == before


def test_an_exact_winner_shows_the_other_sites_lines_as_a_warning_and_its_files_stay_byte_identical(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    ask_then_confirm(capsys, R1)
    hand_site(fresh, "local", deny=(HOST_DENY,), fragile=(PLC,))
    own = {p.name: p.read_bytes() for p in key_dir(fresh).iterdir() if p.is_file()}
    rc, doc, _ = call(capsys, "--run-id", R2)
    assert doc["site"] == KEY and doc["cover"] is None and doc["status"] == "ask"
    lines = "\n".join(doc["screen"]["lines"])
    assert "warning" in lines and "local" in lines and HOST_DENY in lines and PLC in lines
    assert doc["screen"]["binds"]["fragile"] == [] and doc["screen"]["binds"]["deny"] == []   # not applied
    assert {p.name: p.read_bytes() for p in key_dir(fresh).iterdir() if p.is_file()} == own


# -- QSPN-DRAFT-25N: a draft is written once, reused as it stands; a call that wrote stops ----------------

def draft_with_union(capsys, monkeypatch, fresh):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    hand_site(fresh, "local", deny=(HOST_DENY,), fragile=(PLC,))
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1)
    assert doc["status"] == "ask" and doc["site"] == KEY
    return doc["screen"]["token"]


@pytest.mark.parametrize("edit", ["widen_in_place", "add_under_home_label", "delete_pair", "add_unlabelled"])
def test_an_edited_draft_is_never_rewritten_the_old_token_never_scans_and_the_new_screen_shows_the_edit(
        fresh, monkeypatch, capsys, edit):
    t2 = draft_with_union(capsys, monkeypatch, fresh)
    f = key_dir(fresh) / "scope.fragile"
    text = f.read_text()
    edited = {"widen_in_place": text.replace(PLC, "192.0.2.48/29"),
              "add_under_home_label": text + "# from site mine\n192.0.2.99/32\n",
              "delete_pair": text.replace(f"# from site local\n{PLC}\n", ""),
              "add_unlabelled": text + "192.0.2.98/32\n"}[edit]
    assert edited != text
    f.write_text(edited)
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1, "--i-am-authorised", t2)
    assert rc == 2 and doc["status"] == "ask" and doc["screen"]["token"] != t2
    assert f.read_text() == edited and not (fresh / "runs" / KEY).exists()          # the edit survives
    assert doc["screen"]["binds"]["fragile"] == [str(n) for n in load_cidrs(f)]       # the screen shows it
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1, "--i-am-authorised", doc["screen"]["token"])
    assert rc == 0 and doc["status"] == "ran" and f.read_text() == edited


def test_a_widening_first_made_on_the_confirming_call_never_scans_on_the_old_token(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    rc, doc, _ = call(capsys, "--run-id", R1)
    t = doc["screen"]["token"]
    allow = key_dir(fresh) / "scope.allow"
    allow.write_text(PROPOSED_MARK + "\n192.0.2.0/25\n")           # narrowed by hand, mark kept: propose may rewrite
    rc, doc, _ = call(capsys, "--run-id", R1, "--i-am-authorised", t)
    assert rc == 2 and doc["status"] == "ask"             # the call's own write: one stop on the screen it shows
    assert "192.0.2.0/24" in allow.read_text() and not (fresh / "runs" / KEY).exists()
    rc, doc, _ = call(capsys, "--run-id", R1, "--i-am-authorised", doc["screen"]["token"])
    assert rc == 0 and doc["status"] == "ran"


def test_the_repeat_after_a_stop_writes_nothing(fresh, monkeypatch, capsys):
    t2 = draft_with_union(capsys, monkeypatch, fresh)
    before = tree(fresh)
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1, "--i-am-authorised", "wrong")
    assert rc == 2 and tree(fresh) == before


def test_the_union_also_copies_from_a_coverer_that_cannot_be_used(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    hand_site(fresh, "narrow", allow=("192.0.2.0/25",), fragile=(PLC,))      # use is null: allow is not the network
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1)
    assert doc["status"] == "ask" and doc["site"] == KEY
    assert f"# from site narrow\n{PLC}\n" in (key_dir(fresh) / "scope.fragile").read_text()


def test_a_coverer_whose_deny_and_fragile_are_the_templates_copy_contributes_no_lines(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    d = hand_site(fresh, "plain")
    for fname in ("scope.deny", "scope.fragile"):
        (d / fname).write_bytes((EXAMPLE / fname).read_bytes())
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1)
    assert doc["status"] == "ask"
    assert "from site" not in (key_dir(fresh) / "scope.deny").read_text()
    assert "from site" not in (key_dir(fresh) / "scope.fragile").read_text()
    assert doc["screen"]["binds"]["deny"] == [] and doc["screen"]["binds"]["fragile"] == []


def test_an_unparseable_allow_coverer_with_an_unreadable_fragile_file_refuses_naming_it(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    d = hand_site(fresh, "broken")
    (d / "scope.allow").write_text("192.0.2.0/24 and more\n")
    (d / "scope.fragile").write_text("not a cidr\n")
    before = tree(fresh)
    rc, doc, err = call(capsys, "--new-site")
    assert rc == 2 and doc["status"] == "refused" and "broken" in err and "scope.fragile" in err
    assert tree(fresh) == before


def test_use_site_of_a_site_that_cannot_be_used_refuses_even_with_a_hand_computed_token(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    hand_site(fresh, "narrow", allow=("192.0.2.0/25",))
    rc, doc, _ = call(capsys)
    assert doc["status"] == "ask" and item(doc, "narrow")["use"] is None
    before = tree(fresh)
    rc, doc, _ = call(capsys, "--use-site", "narrow", "--i-am-authorised", "0" * 64)
    assert rc == 2 and doc["status"] == "ask" and doc["cover"] is not None and tree(fresh) == before


def test_warning_lines_are_only_what_the_winner_lacks(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    ask_then_confirm(capsys, R1)
    (key_dir(fresh) / "scope.fragile").write_text(f"{PLC}\n")                        # the winner already holds PLC
    hand_site(fresh, "local", deny=(HOST_DENY,), fragile=(PLC,))
    rc, doc, _ = call(capsys, "--run-id", R2)
    warn = [l for l in doc["screen"]["lines"] if l.lstrip().startswith("warning:")]
    assert any(HOST_DENY in l for l in warn) and not any(PLC in l for l in warn)
    (key_dir(fresh) / "scope.deny").write_text(f"{HOST_DENY}\n")                      # now it lacks nothing
    rc, doc, _ = call(capsys, "--run-id", R2)
    assert not [l for l in doc["screen"]["lines"] if l.lstrip().startswith("warning:")]


def test_copied_lines_are_sorted_by_address_like_the_file(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    hand_site(fresh, "local", fragile=("192.0.2.100/32", "192.0.2.9/32"))
    rc, doc, _ = call(capsys, "--new-site")
    copied = [l for l in doc["screen"]["lines"] if "copied:" in l]
    assert ["192.0.2.9/32" in copied[0], "192.0.2.100/32" in copied[1]] == [True, True]


def test_a_stop_on_the_use_site_path_keeps_use_site_in_again():
    ns = Namespace(site=None, site_per_network=True, profile="standard", remove=[], use_site="local")
    assert cli._quickstart_line(ns) == "scan quickstart --site-per-network --use-site local"


def test_the_proposal_site_is_null_on_exact_and_use_site_asks_and_the_key_site_on_a_create_ask(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    rc, doc, _ = call(capsys, "--run-id", R1)
    assert doc["proposal"]["site"] == KEY                                    # the key-site create ask
    call(capsys, "--run-id", R1, "--i-am-authorised", doc["screen"]["token"])
    rc, doc, _ = call(capsys, "--run-id", R2)                                 # the exact winner's ask
    assert doc["status"] == "ask" and doc["proposal"]["site"] is None      # the siteless proposal
    hand_site(fresh, "local")
    hand_site(fresh, "other")
    rc, doc, _ = call(capsys, "--use-site", "local")
    assert doc["proposal"]["site"] is None


# -- QSPN-DRAFT-2: other families' edited drafts cover; the union survives a dying call; the stop says why --

def test_an_edited_draft_of_another_gateway_family_is_listed_as_a_coverer_an_untouched_one_is_skipped(
        fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    rc, doc, _ = call(capsys, "--run-id", R1)
    assert doc["site"] == KEY
    on_host(monkeypatch, texts(**A, mac=MAC2))
    rc, doc, _ = call(capsys, "--run-id", R1)                       # untouched draft of the MAC1 family: skipped
    assert doc["cover"] is None and doc["site"] == site_key(NET_A, MAC2)
    (key_dir(fresh) / "scope.fragile").write_text((key_dir(fresh) / "scope.fragile").read_text() + PLC + "\n")
    other = site_key(NET_A, MAC2)
    import shutil
    shutil.rmtree(fresh / "sites" / other)                            # start the MAC2 call afresh
    rc, doc, _ = call(capsys, "--run-id", R1)
    assert rc == 2 and doc["status"] == "ask" and [c["site"] for c in doc["cover"]] == [KEY]
    assert item(doc, KEY)["scope"]["fragile_lines"] == 1 and sites_of(fresh) == [KEY]      # nothing created
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1)
    assert PLC in (fresh / "sites" / doc["site"] / "scope.fragile").read_text()


def test_the_union_is_written_before_propose_so_a_dying_call_keeps_it(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    hand_site(fresh, "local", deny=(HOST_DENY,), fragile=(PLC2,))
    real, state = cli.cmd_scope_propose, {"n": 0}

    def dying(*a, **k):
        state["n"] += 1
        return 2 if state["n"] == 1 else real(*a, **k)
    monkeypatch.setattr(cli, "cmd_scope_propose", dying)
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1)
    assert rc == 2 and PLC2 in (key_dir(fresh) / "scope.fragile").read_text()
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1)         # the draft is found, propose now runs
    assert doc["status"] == "ask" and doc["site"] == KEY
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1, "--i-am-authorised", doc["screen"]["token"])
    assert rc == 0 and doc["status"] == "ran"


def test_a_draft_whose_deny_and_fragile_are_still_the_templates_copy_gets_the_union_and_stops(
        fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    hand_site(fresh, "local", deny=(HOST_DENY,), fragile=(PLC2,))
    new_site(fresh / "sites", SiteDraft(name=KEY, display_name="d", timezone="UTC", siem_type="none",
                                        nuclei_templates="~/nuclei-templates"), template=EXAMPLE)   # died after the folder
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1, "--i-am-authorised", "0" * 64)
    assert rc == 2 and doc["status"] == "ask"
    assert PLC2 in (key_dir(fresh) / "scope.fragile").read_text() and not (fresh / "runs" / KEY).exists()
    assert doc["screen"]["binds"]["fragile"] == [PLC2]


def test_the_one_stop_says_why_in_asked_again_and_on_stderr(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    rc, doc, _ = call(capsys, "--run-id", R1)
    t = doc["screen"]["token"]
    allow = key_dir(fresh) / "scope.allow"
    allow.write_text(PROPOSED_MARK + "\n192.0.2.0/25\n")
    rc, doc, err = call(capsys, "--run-id", R1, "--i-am-authorised", t)
    assert rc == 2 and any("this call changed the scope" in r for r in doc["asked_again"])
    assert "this call changed the scope: confirm this screen again" in err


def test_the_cover_counts_include_a_template_copy_but_the_union_does_not(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    d = hand_site(fresh, "plain")
    for fname in ("scope.deny", "scope.fragile"):
        (d / fname).write_bytes((EXAMPLE / fname).read_bytes())
    rc, doc, _ = call(capsys)
    assert item(doc, "plain")["scope"]["deny_lines"] == 1 and item(doc, "plain")["scope"]["fragile_lines"] == 1


# -- T7: the contract and the help say what the flag does (spec §6.3) -------------------------------------

CONTRACT = Path(__file__).resolve().parents[1] / "docs" / "superpowers" / "specs" / "2026-11-24-quickstart-json.md"


def test_contract_lists_the_flag_contract():
    text = CONTRACT.read_text(encoding="utf-8")
    for needle in ("--site-per-network", "--use-site", "--new-site", "`cover`", "`cover_new`", "`created_kind`",
                   "`why`", "QSPN-KEYS", "never a status", "screen.token", "from site", "runs/<site>/<ID>/",
                   "QSPN-BIND", "write no folder", "under the flag only",
                   "{lines, binds: null, preset: null, token: null}", "ends with `cancel: …`", "`cover[i].use.token`",
                   "null on a cover `ask`", "`# from site a, b`", "`binds.deny`", "Naming no site", "the key cap",
                   "`\"<site>: <reason>\"`", "until a site is chosen", "sites with no confirmation follow, by name",
                   "[--profile P]", "`proposal.site` under the flag", "A draft is reused as it stands", "may EQUAL the token", "never resends a token", "the lines it lacks",
                   "a bad or taken `--run-id`", "to keep an emptied draft emptied, leave a comment line"):
        assert needle in text, needle
    assert "site` is null until a site is chosen" in text and "`binds` gains `site`" in text


def test_help_says_the_flag_asks_on_every_call():
    doc = " ".join(cli.__doc__.split())             # the help wraps lines
    assert "--site-per-network" in doc and "--use-site" in doc and "--new-site" in doc
    assert "Never asks per scan, except under --site-per-network: every call there asks" in doc
    assert "--use-site NAME --i-am-authorised <that site's token>" in doc and "a token per listed site" in doc
    assert "a fresh screen and token" not in doc


def test_the_cover_screen_counts_lines_with_the_noun_that_agrees(fresh, monkeypatch, capsys):
    """NEXT 117: one deny line and one fragile line read "1 line", never "1 lines"; two read "2 lines"."""
    on_host(monkeypatch, texts(**A))
    hand_site(fresh, "one", deny=("192.0.2.5",), fragile=("192.0.2.6",))
    hand_site(fresh, "two", deny=("192.0.2.5", "192.0.2.7"), fragile=("192.0.2.6", "192.0.2.8"))
    rc, doc, err = call(capsys)
    text = json.dumps(doc) + err
    assert "scope.deny 1 line, scope.fragile 1 line" in text and "1 lines" not in text
    assert "scope.deny 2 lines, scope.fragile 2 lines" in text
