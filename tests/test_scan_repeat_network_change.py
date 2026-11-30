"""SCAN-REPEAT-30N (2), the engine side (safety: what is written for another network). After a scan of network A this machine
is on network B (another subnet, another gateway MAC): the next `scan quickstart --site-per-network` reads the host again,
makes B its own key site with B's scope only, shows B's own screen and token, and leaves A's site byte for byte as it was
(its acknowledgement, scope and deny lines are never reused for B). A's token never runs B. RFC 5737 addresses only."""
import hashlib
from pathlib import Path

from scanengine.sitekey import site_key
from test_authorisation import MAC1, MAC2, texts
from test_quickstart import NET_A, NET_B, fresh, quiet_network  # noqa: F401  (fresh is a fixture)
from test_quickstart_site_per_network import call
from test_run_free_mode import on_host

R1, R2 = "20261130_200001", "20261130_200002"
KEY_A, KEY_B = site_key(NET_A, MAC1), site_key(NET_B, MAC2)


def _files(d: Path) -> dict:
    return {str(p.relative_to(d)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(d.rglob("*")) if p.is_file()}


def test_another_network_gets_its_own_site_screen_and_token_and_a_is_untouched(fresh, monkeypatch, capsys):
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
