"""NEXT 100 (fix/qspn-followups): a --use-site that no longer applies is never silently replaced by a scan
of another site (M1); a covering site with an older-version acknowledgement is listed, not refused (M2);
an edited draft of this network's family is reused before a fresh lower key is made (laptop minor)."""
import pytest

from scanengine import cli, sitekey
from scanengine.sitekey import free_key, site_key
from test_authorisation import MAC1, texts
from test_quickstart import NET_A, fresh, quiet_network  # noqa: F401
from test_quickstart_site_per_network import (KEY, PLC2, R1, R2, ask_then_confirm, call, hand_site, item,  # noqa: F401
                                              key_dir, no_host, tree)
from test_run_free_mode import A, on_host
from test_sitekey import machine_written, roots  # noqa: F401  (roots is a fixture)

CIDR = "192.0.2.0/24"


# -- M1 -----------------------------------------------------------------------------------------------------

def test_use_site_that_the_exact_selection_no_longer_lists_gets_a_fresh_cover_ask_naming_it(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    ask_then_confirm(capsys, R1)                       # the key site is now an exact winner
    hand_site(fresh, "gone")                           # covers, but another site is the exact winner
    (fresh / "sites" / "gone" / "scope.allow").write_text("198.51.100.0/24\n")   # ...and then stops covering
    before = tree(fresh)
    rc, doc, err = call(capsys, "--use-site", "gone", "--i-am-authorised", "00000000", "--run-id", R2)
    assert rc == 2 and doc["status"] == "ask" and tree(fresh) == before          # never scanned, nothing written
    assert doc["cover"] is not None and [c["site"] for c in doc["cover"]] == [KEY]
    assert any("--use-site gone" in r and "not used" in r for r in doc["asked_again"])
    assert "--use-site gone" not in (doc["again"] or "")
    assert not (fresh / "runs" / KEY / R2).exists()


def test_use_site_with_nothing_left_to_list_answers_the_normal_screen_and_drops_it_from_again(fresh, monkeypatch,
                                                                                               capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    hand_site(fresh, "local", allow=("198.51.100.0/24",))                     # covers another network only
    rc, doc, _ = call(capsys, "--use-site", "local", "--i-am-authorised", "00000000", "--run-id", R1)
    assert rc == 2 and doc["status"] == "ask" and doc["cover"] is None and doc["site"] == KEY
    assert any("--use-site local" in r and "not used" in r for r in doc["asked_again"])
    assert "--use-site" not in doc["again"] and not (fresh / "runs").exists()


# -- M2 -----------------------------------------------------------------------------------------------------

def old_ack(d, version=1):
    (d / "authorisation.yml").write_text(f"version: {version}\nnetworks: []\n")


def test_a_covering_site_with_an_older_version_acknowledgement_is_listed_with_a_reason_not_refused(
        fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    d = hand_site(fresh, "local")
    old_ack(d)
    before = tree(fresh)
    rc, doc, err = call(capsys)
    assert rc == 2 and doc["status"] == "ask" and doc["cover"] is not None
    assert item(doc, "local")["use"] is not None
    assert any(r.startswith("local:") and "older" in r for r in doc["asked_again"])
    assert tree(fresh) == before
    rc, doc2, _ = call(capsys, "--use-site", "local", "--i-am-authorised", item(doc, "local")["use"]["token"])
    assert rc == 0 and doc2["status"] == "ran" and doc2["site"] == "local"
    assert "version: 2" in (d / "authorisation.yml").read_text()               # replaced whole by a new one
    assert any("older" in r for r in doc2["asked_again"])


def test_a_corrupt_acknowledgement_of_a_covering_site_still_refuses_naming_it(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    d = hand_site(fresh, "local")
    (d / "authorisation.yml").write_text("version: 2\nnot: [valid")
    before = tree(fresh)
    rc, doc, err = call(capsys)
    assert rc == 2 and doc["status"] == "refused" and doc["site"] == "local" and tree(fresh) == before


# -- free_key -----------------------------------------------------------------------------------------------

def test_free_key_reuses_the_lowest_edited_draft_before_a_fresh_lower_key(roots):
    sites, runs = roots
    k0, k1, k2 = (site_key(CIDR, MAC1, n) for n in range(3))
    machine_written(sites, k1)
    (sites / k1 / "scope.fragile").write_text((sites / k1 / "scope.fragile").read_text() + PLC2 + "\n")   # edited
    assert free_key(sites, runs, CIDR, MAC1) == k1          # k0 is absent, but the edited draft is not stranded
    machine_written(sites, k0)                               # a bare draft below it: still the edited one wins
    assert free_key(sites, runs, CIDR, MAC1) == k1
    machine_written(sites, k2)
    (sites / k2 / "scope.deny").write_text((sites / k2 / "scope.deny").read_text() + "192.0.2.9/32\n")
    assert free_key(sites, runs, CIDR, MAC1) == k1          # the LOWEST edited one


# -- review of ecf9906 (xhigh) ------------------------------------------------------------------------------

def key_confirmed_then_plc(capsys, monkeypatch, fresh):
    """local covers (list ask); the key site K is made and confirmed; K then learns a fragile PLC line."""
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    hand_site(fresh, "local")
    rc, doc, _ = call(capsys, "--run-id", R1)
    tl = item(doc, "local")["use"]["token"]
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1)
    rc, doc, _ = call(capsys, "--new-site", "--run-id", R1, "--i-am-authorised", doc["screen"]["token"])
    assert doc["status"] == "ran" and doc["site"] == KEY
    fr = key_dir(fresh) / "scope.fragile"
    fr.write_text(fr.read_text() + PLC2 + "\n")
    return tl


def test_use_site_of_a_covering_non_winner_stops_on_the_winners_screen_never_scans_the_other(
        fresh, monkeypatch, capsys):
    tl = key_confirmed_then_plc(capsys, monkeypatch, fresh)
    rc, doc, _ = call(capsys, "--run-id", R2, "--use-site", "local", "--i-am-authorised", tl)    # replay of call 1
    assert rc == 2 and doc["status"] == "ask" and doc["site"] == KEY
    assert any(PLC2 in l for l in doc["screen"]["lines"])                       # the winner's screen shows the PLC
    assert any("--use-site local not used" in r and KEY in r for r in doc["asked_again"])
    assert "--use-site" not in doc["again"] and not (fresh / "runs" / KEY / R2).exists()
    assert not (fresh / "runs" / "local").exists()


def test_the_winners_own_token_is_not_taken_on_a_call_that_named_another_site(fresh, monkeypatch, capsys):
    key_confirmed_then_plc(capsys, monkeypatch, fresh)
    rc, doc, _ = call(capsys, "--run-id", R2)
    t_k = doc["screen"]["token"]
    rc, doc, _ = call(capsys, "--run-id", R2, "--use-site", "local", "--i-am-authorised", t_k)
    assert rc == 2 and doc["status"] == "ask" and not (fresh / "runs" / KEY / R2).exists()


def test_use_site_of_a_gone_site_never_carries_the_token_into_the_key_sites_scan(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    rc, doc, _ = call(capsys, "--run-id", R1)                                    # the key site K, a draft
    t_k = doc["screen"]["token"]
    rc, doc, _ = call(capsys, "--run-id", R1, "--use-site", "gone", "--i-am-authorised", t_k)
    assert rc == 2 and doc["status"] == "ask" and not (fresh / "runs").exists()
    assert any("--use-site gone not used" in r for r in doc["asked_again"]) and "--use-site" not in doc["again"]


def test_the_list_path_says_a_named_site_is_not_one_of_those_listed(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    hand_site(fresh, "local")
    hand_site(fresh, "other")
    rc, doc, _ = call(capsys, "--use-site", "ghost", "--i-am-authorised", "0" * 64)
    assert rc == 2 and doc["cover"] is not None
    assert any("--use-site ghost not used: it is not one of the sites listed now" in r for r in doc["asked_again"])


def test_no_note_when_use_site_is_the_key_site_itself(fresh, monkeypatch, capsys):
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    rc, doc, _ = call(capsys, "--run-id", R1)
    tk = doc["screen"]["token"]
    rc, doc, _ = call(capsys, "--run-id", R1, "--use-site", KEY, "--i-am-authorised", tk)
    assert not any("not used" in r for r in doc["asked_again"] or [])
    assert doc["status"] == "ran" and doc["site"] == KEY                         # the token was kept and accepted


def test_a_covering_site_with_a_bad_checksum_or_another_sites_name_in_its_acknowledgement_refuses(
        fresh, monkeypatch, capsys):
    """A real acknowledgement, then tampered: the refusal is the checksum's or the copied file's, not the parse's."""
    import json
    import yaml
    from datetime import datetime, timezone
    from scanengine import authorisation
    from scanengine.authorisation import acknowledge, network_token
    from scanengine.site import load_site
    from test_authorisation import rehash
    from test_authorisation import net as auth_net
    on_host(monkeypatch, texts(**A))
    monkeypatch.setenv("SUDO_USER", "operator")
    monkeypatch.setattr(authorisation, "_uid", lambda: 0)
    d = hand_site(fresh, "local")
    site = load_site("local", root=d.parent)
    n = auth_net(**A)
    acknowledge(site, n, token=network_token(site, n), now=datetime(2026, 11, 24, 10, 30, tzinfo=timezone.utc))
    good = yaml.safe_load((d / "authorisation.yml").read_text())
    assert good["networks"]                                                        # a real one: the parse accepts it
    cases = (({**good, "checksum": "0" * 64}, "edited after it was acknowledged"),
             (rehash({**good, "site": "other"}), "an acknowledgement of site other, not local"))
    for doc, why in cases:
        (d / "authorisation.yml").write_text(yaml.safe_dump(doc))
        before = tree(fresh)
        rc, out, err = call(capsys)
        assert rc == 2 and out["status"] == "refused" and out["site"] == "local" and tree(fresh) == before
        assert why in json.dumps(out), out


# -- NEXT 102 -------------------------------------------------------------------------------------------------

def test_the_templates_own_allow_line_is_never_counted_as_replaced_so_a_containing_network_is_not_widened(
        fresh, monkeypatch, capsys):
    """A new key site starts with the template's documentation line 192.0.2.0/24; a first call for a network that
    strictly contains it (192.0.2.0/23) must not show `widened` for a line the operator never wrote."""
    monkeypatch.setattr("scanengine.scopeprop._is_private", lambda net: True)   # 192.0.2.0/23 is not RFC 1918
    on_host(monkeypatch, texts(ip="192.0.2.10", prefix=23, gw="192.0.2.1"))
    quiet_network(monkeypatch)
    rc, doc, err = call(capsys, "--run-id", R1)
    assert doc["status"] == "ask" and doc["widened"] is None, (doc["refusals"], err)
    assert not any(l.strip().startswith("widened:") for l in doc["screen"]["lines"])


def test_the_key_is_read_once_on_the_none_path_so_a_changed_state_cannot_split_the_screen_from_the_token(
        fresh, monkeypatch, capsys):
    """NEXT 103 NIT-4: free_key answers KEY, then another key; --use-site KEY with KEY's token must scan KEY."""
    on_host(monkeypatch, texts(**A))
    quiet_network(monkeypatch)
    rc, doc, _ = call(capsys, "--run-id", R1)
    tk = doc["screen"]["token"]
    other = site_key(NET_A, MAC1, 1)
    answers = iter([KEY, other, other, other])
    monkeypatch.setattr(sitekey, "free_key", lambda *a: next(answers))
    rc, doc, _ = call(capsys, "--run-id", R1, "--use-site", KEY, "--i-am-authorised", tk)
    assert doc["status"] == "ran" and doc["site"] == KEY
