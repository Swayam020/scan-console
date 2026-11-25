"""`scan quickstart --site-per-network` (spec 2026-11-25-quickstart-site-per-network.md): T4, the guards,
the detection phase and `choose`. Safety code: what is written, and what is not, before a network is chosen.

Same fixtures as test_quickstart*.py: every site under tmp_path, every host text injected, no real tool.
RFC 5737 addresses only. An autouse fixture makes `hostnet.run` raise, so nothing here can reach the host.
"""
import hashlib
import json
from argparse import Namespace
from pathlib import Path

import pytest

from scanengine import cli, hostnet, scopeprop
from test_authorisation import texts
from test_quickstart import NET_A, NET_B, SITE, fresh, run_calls  # noqa: F401  (fresh is a fixture)
from test_quickstart_json import FLAG_KEYS, KEYS, quick_json
from test_run_free_mode import A, B, on_host, with_iface

RUN_ID = "20261125_120000"
FLAG = ("--site-per-network",)


@pytest.fixture(autouse=True)
def no_host(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a test reached the host through hostnet.run")
    monkeypatch.setattr(hostnet, "run", refuse)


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


@pytest.mark.parametrize("argv", [
    ["--remove", "203.0.113.0/24"],                                    # not a proposed network
    ["--run-id", "not-a-run-id"],
    ["--site", "local"],                                               # --site together with the flag
    ["--use-site", "net-aaaaaaaaaa", "--new-site"],                    # the two follow-ups exclude each other
])
def test_detection_refusals_write_nothing_and_name_no_site(fresh, monkeypatch, capsys, argv):
    on_host(monkeypatch, texts(**A))
    rc, doc, err = quick_json(capsys, *FLAG, *argv)
    assert rc == 2 and doc["status"] == "refused" and doc["refusals"]
    writes_nothing(fresh, doc)


@pytest.mark.parametrize("argv", [["--use-site", "net-aaaaaaaaaa"], ["--new-site"]])
def test_follow_up_flags_without_the_flag_are_refused(fresh, monkeypatch, capsys, argv):
    on_host(monkeypatch, texts(**A))
    rc, doc, _ = quick_json(capsys, *argv)
    assert rc == 2 and doc["status"] == "refused" and tree(fresh) == EMPTY


def test_no_network_all_removed_and_public_only_hosts_are_refused_with_nothing_written(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(ip="100.64.0.10", gw="100.64.0.1"))      # shared/public space only: nothing to scan
    rc, doc, _ = quick_json(capsys, *FLAG)
    assert rc == 2 and doc["status"] == "refused" and doc["proposal"]["networks"] == []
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


def test_the_one_network_path_fails_closed_until_the_flow_is_built(fresh, monkeypatch, capsys):
    """Interim stub (plan T4): a named refusal, nothing written, never a scan and never the old path."""
    on_host(monkeypatch, texts(**A))
    called = run_calls(monkeypatch)
    rc, doc, err = quick_json(capsys, *FLAG)
    assert rc == 2 and doc["status"] == "refused" and "not implemented yet" in err
    assert called == [] and doc["screen"] is None
    writes_nothing(fresh, doc)


def test_host_is_read_once_per_call(fresh, monkeypatch, capsys):
    reads = []
    real = scopeprop.read_host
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
