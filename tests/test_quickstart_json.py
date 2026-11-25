"""`scan quickstart --json` and `--run-id` (NEXT 68, the console's P3 contract): the same steps as
the text command, every line they print on stderr, one object on stdout at exit and nothing else.

The object reports, it never decides: the exit code is the gate, and `screen.token` is present only
when the call stopped to ask, the token the next call checks against a fresh snapshot (ONECLICK-4
(d): no token where it is not checked). Same fixtures as test_quickstart.py: every site under
tmp_path, every host text injected, stand-in stages that send nothing. RFC 5737 addresses only.
"""
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from scanengine import authorisation, cli
from scanengine.authorisation import ACK_FILE, GATEWAY_RETRY
from scanengine.site import load_site
from test_authorisation import NOT_ACKED, texts
from test_quickstart import (MISMATCH, NET_A, NET_B, SITE, STOPPED, acknowledged_and_run, fresh,  # noqa: F401
                             quiet_network, run_calls, run_folders, site_dir, token_of)
from test_run_free_mode import A, B, on_host

RUN_ID = "20261124_120000"
KEYS = {"status", "site", "profile", "site_created", "proposal", "choices", "asked_again", "screen",
        "again", "acknowledged", "widened", "run_id", "run_dir", "report", "rc", "refusals"}


FLAG_KEYS = KEYS | {"cover", "cover_new"}      # QSPN-KEYS-25N: under --site-per-network only


def one_object(text: str, flag: bool = False) -> dict:
    """stdout is exactly one JSON object: json.loads of the whole text, never a line of it. Every
    flag-mode object also carries `cover` and `cover_new`; no object without the flag does."""
    doc = json.loads(text)
    assert isinstance(doc, dict) and set(doc) == (FLAG_KEYS if flag else KEYS)
    return doc


def quick_json(capsys, *argv: str) -> tuple[int, dict, str]:
    rc = cli.main(["quickstart", "--json", *argv])
    out = capsys.readouterr()
    doc = one_object(out.out, flag="--site-per-network" in argv)
    assert doc["rc"] == rc
    return rc, doc, out.err


def test_a_token_hashed_before_the_site_bind_asks_once_more_through_quickstart(fresh, monkeypatch, capsys):
    """A screen opened before the upgrade (a token hashed WITHOUT `site`): status ask, a new token that is
    not the old one, nothing scanned, no run folder."""
    import hashlib
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    rc, doc, _ = quick_json(capsys)
    new = doc["screen"]["token"]
    anchor = hashlib.sha256(json.dumps(doc["screen"]["binds"], sort_keys=True,
                                       separators=(",", ":")).encode()).hexdigest()[:8]
    assert anchor == new                                  # the formula: the token IS the hash of `binds`
    old = {k: v for k, v in doc["screen"]["binds"].items() if k != "site"}
    old_token = hashlib.sha256(json.dumps(old, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:8]
    assert old_token != new and "site" in doc["screen"]["binds"]
    rc, doc, _ = quick_json(capsys, "--i-am-authorised", old_token)
    assert rc == 2 and doc["status"] == "ask" and doc["screen"]["token"] == new != old_token
    assert runs == [] and run_folders(fresh) == [] and doc["acknowledged"] is None


def test_fresh_site_asks_then_runs_with_the_chosen_id(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    rc, doc, err = quick_json(capsys)
    assert rc == 2 and doc["status"] == "ask" and doc["site_created"] is True
    screen = doc["screen"]
    token = screen["token"]
    # the object and the printed screen come from one snapshot: same token, same lines
    assert token_of("\n".join(screen["lines"])) == token
    assert all(line in err for line in screen["lines"])
    assert STOPPED in err and STOPPED in " ".join(doc["refusals"])
    snap = authorisation.snapshot(load_site(SITE), authorisation_network(doc))
    assert screen["binds"] == snap.hashed() and screen["preset"] == snap.preset
    assert snap.token == token
    assert doc["again"] == f"scan quickstart --site {SITE}"
    assert [n["cidr"] for n in doc["proposal"]["networks"]] == [NET_A]
    assert doc["proposal"]["written"] is True
    assert doc["run_id"] is None and runs == [] and run_folders(fresh) == []
    assert not (site_dir(fresh) / ACK_FILE).exists()

    rc, doc, err = quick_json(capsys, "--run-id", RUN_ID, "--i-am-authorised", token)
    assert rc == 0 and doc["status"] == "ran" and doc["site_created"] is False
    (run_dir,) = run_folders(fresh)
    assert run_dir.name == RUN_ID == doc["run_id"] and doc["run_dir"] == str(run_dir)
    assert doc["report"] == str(run_dir / "report.html") and (run_dir / "report.html").is_file()
    assert doc["acknowledged"] == str(authorisation.ack_path(load_site(SITE)))
    assert doc["screen"]["token"] is None                  # acknowledged: nothing left to check
    assert f"report: {run_dir / 'report.html'}" in err      # the text lines all went to stderr
    assert len(runs) == 1 and runs[0].target_range == NET_A


def authorisation_network(doc: dict):
    """The proposal's one network as a scopeprop.Network, to take the test's own snapshot."""
    from scanengine.scopeprop import Network
    (n,) = doc["proposal"]["networks"]
    return Network(**n)


def test_acknowledged_network_runs_with_no_screen_and_no_token(fresh, monkeypatch, capsys):
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    rc, doc, err = quick_json(capsys)
    assert rc == 0 and doc["status"] == "ran" and doc["screen"] is None
    assert doc["acknowledged"] is None and doc["asked_again"] == []
    assert "token" not in err and len(runs) == 2
    assert doc["run_id"] == run_folders(fresh)[-1].name     # no --run-id: the engine's own id


def test_wrong_token_asks_with_the_new_token_and_scans_nothing(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    called = run_calls(monkeypatch)
    rc, doc, err = quick_json(capsys, "--i-am-authorised", "00000000", "--run-id", RUN_ID)
    assert rc == 2 and doc["status"] == "ask"
    assert doc["screen"]["token"] not in (None, "00000000")
    assert any(MISMATCH in r for r in doc["refusals"])
    assert called == [] and runs == [] and run_folders(fresh) == []
    assert doc["run_id"] is None and not (site_dir(fresh) / ACK_FILE).exists()


def test_a_changed_network_asks_again_with_the_reason(fresh, monkeypatch, capsys):
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys, host=A)
    on_host(monkeypatch, texts(**B))
    rc, doc, _ = quick_json(capsys)
    assert rc == 2 and doc["status"] == "ask" and doc["asked_again"] == [NOT_ACKED]
    assert doc["screen"]["binds"]["cidr"] == NET_B and doc["screen"]["token"]
    assert len(runs) == 1


def test_bad_run_id_refuses_before_anything_is_written(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    called = run_calls(monkeypatch)
    for bad in ("../x", "20261124_12000", "20261124_120000-x", "20261124_120000\n",
                "20261124_120000-" + "1" * 130, "\uff12" * 8 + "_120000"):     # NEXT 73
        rc, doc, _ = quick_json(capsys, "--run-id", bad)
        assert rc == 2 and doc["status"] == "refused" and "is not a run id" in doc["refusals"][0]
        assert doc["proposal"] is None and doc["screen"] is None
    assert called == [] and not site_dir(fresh).exists()
    # the text command refuses the same way
    assert cli.main(["quickstart", "--run-id", "../x"]) == 2
    assert "nothing written" in capsys.readouterr().err and not site_dir(fresh).exists()


def test_existing_run_id_refuses_before_the_scope_is_written(fresh, monkeypatch, capsys):
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    taken = run_folders(fresh)[0].name
    on_host(monkeypatch, texts(**B))                       # a write would change scope.allow
    allow = (site_dir(fresh) / "scope.allow").read_bytes()
    rc, doc, _ = quick_json(capsys, "--run-id", taken)
    assert rc == 2 and doc["status"] == "refused" and "already exists" in doc["refusals"][0]
    assert (site_dir(fresh) / "scope.allow").read_bytes() == allow and doc["proposal"] is None
    assert len(runs) == 1


def test_two_networks_give_choices_whose_removes_are_proposed_cidrs(fresh, monkeypatch, capsys):
    addr, route, neigh = texts(**A)
    two = (addr + "3: eth1    inet 198.51.100.10/24 brd 198.51.100.255 scope global eth1\\"
                  "       valid_lft forever\n", route, neigh)
    on_host(monkeypatch, two)
    called = run_calls(monkeypatch)
    rc, doc, _ = quick_json(capsys)
    assert rc == 2 and doc["status"] == "choose" and doc["screen"] is None
    proposed = {n["cidr"] for n in doc["proposal"]["networks"]}
    assert proposed == {NET_A, NET_B}
    assert doc["choices"] == [{"cidr": NET_A, "remove": [NET_B]}, {"cidr": NET_B, "remove": [NET_A]}]
    assert all(set(c["remove"]) <= proposed for c in doc["choices"])
    assert called == []
    rc, doc, _ = quick_json(capsys, "--remove", NET_B)       # one choice taken: the ask follows
    assert rc == 2 and doc["status"] == "ask" and doc["screen"]["binds"]["cidr"] == NET_A


def test_half_read_gateway_is_a_refusal_with_no_screen_and_no_token(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A, mac=None))
    rc, doc, err = quick_json(capsys)
    assert rc == 2 and doc["status"] == "refused" and doc["screen"] is None
    assert any(GATEWAY_RETRY in r for r in doc["refusals"])
    assert "token:" not in err and not (site_dir(fresh) / ACK_FILE).exists()


def test_undone_narrowing_reports_what_was_widened(fresh, monkeypatch, capsys):
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    allow = site_dir(fresh) / "scope.allow"
    allow.write_text(allow.read_text().replace(NET_A, "192.0.2.0/26"))
    rc, doc, _ = quick_json(capsys)
    assert rc == 2 and doc["status"] == "widened"         # its own status: never retried blindly
    assert doc["widened"] == {"was": ["192.0.2.0/26"], "now": NET_A}
    assert doc["run_id"] is None
    assert len(runs) == 1


def test_a_value_error_still_gives_the_object(fresh, monkeypatch, capsys):
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    f = site_dir(fresh) / ACK_FILE
    f.write_text(f.read_text().replace("by_user: ", "by_user: x", 1))   # an edited acknowledgement
    rc, doc, _ = quick_json(capsys)
    assert rc == 2 and doc["status"] == "refused"
    assert doc["refusals"][-1].startswith("scan: ") and "edited after it was acknowledged" in doc["refusals"][-1]
    assert len(runs) == 1
    assert cli._REFUSALS is None                           # the collector is off again


def test_a_managed_site_is_a_refusal(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    cli.main(["quickstart"])
    capsys.readouterr()
    (site_dir(fresh) / "engagements" / "2026-11-lab.yml").write_text("id: 2026-11-lab\n")
    rc, doc, _ = quick_json(capsys)
    assert rc == 2 and doc["status"] == "refused" and doc["screen"] is None
    assert any(authorisation.MANAGED in r for r in doc["refusals"])


def test_other_errors_give_no_object_and_reset_the_collector(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))

    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(cli, "cmd_scope_propose", boom)
    with pytest.raises(RuntimeError):
        cli.main(["quickstart", "--json"])
    assert capsys.readouterr().out == "" and cli._REFUSALS is None


def test_child_processes_writing_to_fd_1_land_on_stderr(capfd):
    with cli._stdout_to_stderr():
        print("from python")
        subprocess.run([sys.executable, "-c", "print('from a child')"], check=True)
    print("after", flush=True)
    subprocess.run([sys.executable, "-c", "print('child after')"], check=True)  # fd 1 is back
    out, err = capfd.readouterr()
    assert out == "after\nchild after\n"
    assert "from python" in err and "from a child" in err and "after" not in err


def test_text_mode_is_unchanged_and_prints_no_object(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    assert cli.main(["quickstart"]) == 2
    out = capsys.readouterr().out
    assert "token:" in out and not out.lstrip().startswith("{")
    assert cli._REFUSALS is None


# -- fix round (xhigh review of 9f6e0c3) --------------------------------------------------------

def test_a_doctor_block_after_the_click_is_a_refusal_with_its_reason(fresh, monkeypatch, capsys):
    # M-1: cmd_run's own refusals (doctor, free gate, stages) reach the object, not only stderr
    on_host(monkeypatch, texts(**A))
    runs = quiet_network(monkeypatch)
    rc, doc, _ = quick_json(capsys)
    token = doc["screen"]["token"]
    gap = SimpleNamespace(detail="tool x is missing", fix="install x")
    monkeypatch.setattr(cli.doctor, "blocking", lambda checks: [gap])
    rc, doc, err = quick_json(capsys, "--run-id", RUN_ID, "--i-am-authorised", token)
    assert rc == 2 and doc["status"] == "refused" and doc["run_id"] is None
    assert doc["refusals"] == ["scan: tool x is missing\nscan: fix: install x"]
    assert "scan: tool x is missing\nscan: fix: install x\n" in err   # stderr bytes as before
    assert doc["acknowledged"] is not None                 # the click's acknowledgement stands
    assert runs == [] and run_folders(fresh) == []


def test_a_free_gate_refusal_reaches_the_object(fresh, monkeypatch, capsys):
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    monkeypatch.setattr(cli.authority, "free_authority",
                        lambda site, scope, now: (None, ["free run refused: a stand-in reason"]))
    rc, doc, _ = quick_json(capsys)
    assert rc == 2 and doc["status"] == "refused"
    assert doc["refusals"] == ["free run refused: a stand-in reason"] and len(runs) == 1


def test_an_error_after_the_run_folder_exists_still_names_the_run(fresh, monkeypatch, capsys):
    # S-2: a folder on disk is reported as the run it is, with rc 2, never as a plain refusal
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)

    def fail(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(cli.baseline, "append_start", fail)
    rc, doc, _ = quick_json(capsys, "--run-id", RUN_ID)
    assert rc == 2 and doc["status"] == "ran" and doc["run_id"] == RUN_ID
    assert doc["run_dir"] == str(fresh / "runs" / SITE / RUN_ID) and doc["report"] is None
    assert doc["refusals"][-1] == "scan: disk full"
    assert (fresh / "runs" / SITE / RUN_ID).is_dir() and len(runs) == 1


def test_choices_after_an_earlier_remove_keep_it(fresh, monkeypatch, capsys):
    # S-3: three networks, one removed: each choice's remove is from networks + removed
    addr, route, neigh = texts(ip="192.0.2.10", prefix=25)
    three = (addr
             + "3: eth1    inet 192.0.2.200/25 brd 192.0.2.255 scope global eth1\\"
               "       valid_lft forever\n"
             + "4: eth2    inet 198.51.100.10/24 brd 198.51.100.255 scope global eth2\\"
               "       valid_lft forever\n", route, neigh)
    on_host(monkeypatch, three)
    rc, doc, _ = quick_json(capsys)
    assert {n["cidr"] for n in doc["proposal"]["networks"]} == {"192.0.2.0/25", "192.0.2.128/25",
                                                                 NET_B}
    rc, doc, _ = quick_json(capsys, "--remove", NET_B)
    assert rc == 2 and doc["status"] == "choose" and doc["proposal"]["removed"] == [NET_B]
    left = [n["cidr"] for n in doc["proposal"]["networks"]]
    assert sorted(left) == ["192.0.2.0/25", "192.0.2.128/25"]
    assert doc["choices"] == [{"cidr": c, "remove": [NET_B, *[o for o in left if o != c]]}
                              for c in left]
    allowed = set(left) | set(doc["proposal"]["removed"])
    assert all(set(c["remove"]) <= allowed for c in doc["choices"])


def test_an_existing_run_id_on_a_fresh_machine_makes_no_site(fresh, monkeypatch, capsys):
    # minor 1: the check comes before the site is made
    on_host(monkeypatch, texts(**A))
    (fresh / "runs" / SITE / RUN_ID).mkdir(parents=True)
    rc, doc, _ = quick_json(capsys, "--run-id", RUN_ID)
    assert rc == 2 and doc["status"] == "refused" and "already exists" in doc["refusals"][0]
    assert doc["site_created"] is False and not site_dir(fresh).exists()
