"""SCAN-REPEAT-30N (2), the engine side (safety: what is written for another network). After a scan of network A this machine
is on network B (another subnet, another gateway MAC): the next `scan quickstart --site-per-network` reads the host again,
makes B its own key site with B's scope only, shows B's own screen and token, and leaves A's site byte for byte as it was
(its acknowledgement, scope and deny lines are never reused for B). A's token never runs B. RFC 5737 addresses only."""
import hashlib
import json
from pathlib import Path

from fake_quickstart import site_key as fake_key
from test_authorisation import MAC1, MAC2, texts
from test_manager_quickstart import OTHER
from test_p3_end_to_end import KEY as E2E_KEY
from test_p3_end_to_end import NEW_NET, e2e, run_folders  # noqa: F401  (e2e is a fixture)
from test_quickstart import NET_A, NET_B, fresh, quiet_network  # noqa: F401  (fresh is a fixture)
from test_quickstart_site_per_network import call
from test_run_free_mode import on_host
from test_web_scan_ui import roots  # noqa: F401  (roots is a fixture)

from scanengine.sitekey import site_key

R1, R2 = "20261130_200001", "20261130_200002"
KEY_A, KEY_B = site_key(NET_A, MAC1), site_key(NET_B, MAC2)


def _files(d: Path) -> dict:
    return {str(p.relative_to(d)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(d.rglob("*")) if p.is_file()}


def test_another_network_gets_its_own_site_screen_and_token_and_a_is_untouched(fresh, monkeypatch, capsys):  # noqa: F811
    on_host(monkeypatch, texts(ip="192.0.2.10", gw="192.0.2.1", mac=MAC1))
    quiet_network(monkeypatch)
    rc, doc, _ = call(capsys, "--run-id", R1)
    assert rc == 2 and doc["site"] == KEY_A
    token_a = doc["screen"]["token"]
    rc, doc, _ = call(capsys, "--run-id", R1, "--i-am-authorised", token_a)
    assert rc == 0 and doc["status"] == "ran"
    a = fresh / "sites" / KEY_A
    (a / "scope.deny").write_text((a / "scope.deny").read_text() + "192.0.2.99/32\n")    # a line of A's own
    assert (a / "authorisation.yml").is_file()
    before = _files(a)

    on_host(monkeypatch, texts(ip="198.51.100.10", gw="198.51.100.1", mac=MAC2))           # the machine moved to network B
    rc, doc, _ = call(capsys, "--run-id", R2)
    assert rc == 2 and doc["status"] == "ask" and doc["site"] == KEY_B != KEY_A and doc["site_created"] is True
    assert doc["asked_again"] == [] and doc["screen"]["binds"]["site"] == KEY_B
    assert doc["screen"]["token"] != token_a
    b = fresh / "sites" / KEY_B
    allow = [x for x in (b / "scope.allow").read_text().splitlines() if x and not x.startswith("#")]
    assert allow == [NET_B]
    assert "192.0.2" not in (b / "scope.deny").read_text() + (b / "scope.fragile").read_text()
    assert not (b / "authorisation.yml").exists()
    assert _files(a) == before                                                            # A byte for byte

    rc, doc, _ = call(capsys, "--run-id", R2, "--i-am-authorised", token_a)                # A's OK never runs B
    assert rc == 2 and doc["status"] == "ask" and not (fresh / "runs" / KEY_B / R2).exists()
    rc, doc, _ = call(capsys, "--run-id", R2, "--i-am-authorised", doc["screen"]["token"])
    assert rc == 0 and doc["status"] == "ran" and (fresh / "runs" / KEY_B / R2).is_dir()
    assert _files(a) == before


# --- the same, through the console (routes + manager over tests/fake_quickstart.py, as tests/test_p3_end_to_end.py drives
# them): a finished scan of network A, then net.json says network B; the next press is B's own screen, A's site untouched ---


def test_console_after_a_scan_of_a_the_next_press_on_network_b_is_bs_own_screen(e2e, roots):  # noqa: F811
    runs, sites = roots
    e2e.launcher.env["FAKE_FINISH"] = "1"
    ask_a = e2e.press()
    first = e2e.confirm(ask_a)
    assert e2e.answer_of(first)["answer"]["status"] == "ran"
    before = _files(sites / E2E_KEY)
    assert "site.yml" in before and "scope.allow" in before                    # A's site was written

    e2e.net_file.write_text(json.dumps(NEW_NET))                 # this machine is now on network B
    ask_b = e2e.press()
    key_b = fake_key(NEW_NET["cidr"], NEW_NET["mac"])
    assert ask_b["answer"]["status"] == "ask" and ask_b["answer"]["site"] == ask_b["site"] == key_b != E2E_KEY
    assert ask_b["answer"]["screen"]["binds"]["cidr"] == OTHER
    assert ask_b["answer"]["screen"]["token"] != ask_a["answer"]["screen"]["token"]
    assert run_folders(runs) == {(E2E_KEY, first)}                              # the press scanned nothing
    assert _files(sites / E2E_KEY) == before                                    # A byte for byte
    second = e2e.confirm(ask_b)
    assert e2e.answer_of(second)["answer"]["site"] == key_b
    assert run_folders(runs) == {(E2E_KEY, first), (key_b, second)}
    assert _files(sites / E2E_KEY) == before
    assert [a for a, _ in e2e.posts] == ["start", "confirm", "start", "confirm"]
