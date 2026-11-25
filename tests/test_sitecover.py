"""QSPN T3 (spec §4.1-4.2): which existing sites cover the network, and which one answers.

Safety code: `select` decides which site's allow, deny and fragile apply and refuses a managed site;
nothing here writes. Sites are made under tmp_path; RFC 5737 addresses and MACs from 00:00:5e:00:53:xx.
"""
import json
from datetime import datetime, timedelta

import pytest

from pathlib import Path

from scanengine.onboarding import SiteDraft, new_site, write_proposed_scope
from scanengine import authorisation
from scanengine.authorisation import ACK_FILE, acknowledge, network_token
from scanengine.sitecover import CoverRefused, covering_sites, select
from scanengine.sitekey import site_key
from test_authorisation import (A, B, MAC1, MAC2, NOW, env, make_site, net,  # noqa: F401  (env is a fixture)
                                texts)

CIDR = "192.0.2.0/24"
EXAMPLE = Path(__file__).resolve().parents[1] / "sites" / "example"


def confirm(site, network, at=NOW):
    return acknowledge(site, network, token=network_token(site, network), now=at)


def key_site(sites, n=0, mac=MAC1, **kw):
    return make_site(sites, name=site_key(CIDR, mac, n), **kw)


def orphan_key_site(sites, n=0, mac=MAC1):
    """A key site the way propose leaves it before any confirmation: marked allow, header-only deny/fragile."""
    d = new_site(sites, SiteDraft(name=site_key(CIDR, mac, n), display_name="Network " + CIDR,
                                  timezone="UTC", siem_type="none", nuclei_templates="~/nuclei-templates"),
                 template=EXAMPLE)
    write_proposed_scope(d, (CIDR,), replace=False)
    return d


def cover(sites, runs, network=None):
    return covering_sites(sites, runs, network or net(**A))


def test_leftover_dotnew_template_allow_and_orphan_key_site_never_cover(env):
    sites, runs = env
    (sites / ".lab.new").mkdir()
    (sites / ".lab.new" / "scope.allow").write_text("192.0.2.0/24\n")
    make_site(sites, name="fresh", allow=())                      # scope.allow holds a comment only
    orphan_key_site(sites)                                        # a key site never confirmed: orphan
    assert cover(sites, runs) == []


def test_a_site_from_the_template_with_its_allow_untouched_does_not_cover(env):
    sites, runs = env
    new_site(sites, SiteDraft(name="plain", display_name="Plain", timezone="UTC", siem_type="none",
                              nuclei_templates="~/nuclei-templates"), template=EXAMPLE)
    assert cover(sites, runs) == []


def test_an_ack_entry_for_another_cidr_is_not_an_exact_match(env):
    """The key site's entry is for network B (same MAC); its allow is A now: it covers, exact stays False."""
    sites, runs = env
    k = key_site(sites, allow=("198.51.100.0/24",))
    confirm(k, net(**B))
    (k.dir / "scope.allow").write_text("192.0.2.0/24\n")
    (item,) = cover(sites, runs)
    assert item.site == k.name and item.exact is False


def test_a_never_confirmed_hand_named_machine_written_site_is_still_listed(env):
    sites, runs = env
    d = new_site(sites, SiteDraft(name="clienta", display_name="Client A", timezone="UTC", siem_type="none",
                                  nuclei_templates="~/nuclei-templates"), template=EXAMPLE)
    write_proposed_scope(d, (CIDR,), replace=False)
    assert [i.site for i in cover(sites, runs)] == ["clienta"]


def test_an_orphan_key_site_of_another_gateway_is_not_listed(env):
    """A key-shaped orphan (net-<10 hex>) is a never-confirmed site of ours, whatever MAC it was made for."""
    sites, runs = env
    orphan_key_site(sites, mac=MAC2)                  # the gateway changed since: a different key
    assert cover(sites, runs) == []


def test_a_naive_started_next_to_an_aware_one_is_skipped_never_raises(env):
    sites, runs = env
    make_site(sites, name="local")
    for run, started in (("20261120_100000", "2026-11-20T10:00:00"),               # naive: no offset
                         ("20261124_090000", "2026-11-24T09:00:00+05:30")):
        d = runs / "local" / run
        d.mkdir(parents=True)
        (d / "run.json").write_text(json.dumps({"started": started}))
    assert cover(sites, runs)[0].last_scan == "2026-11-24T09:00:00+05:30"
    (runs / "local" / "20261124_090000" / "run.json").unlink()
    assert cover(sites, runs)[0].last_scan is None                                  # naive-only: no offset, skipped


def test_unparseable_allow_counts_deny_and_fragile_lines_best_effort(env):
    sites, runs = env
    s = make_site(sites, name="odd", deny=("192.0.2.1/32", "192.0.2.9/32"), fragile=("192.0.2.50/32",))
    (s.dir / "scope.allow").write_text("not a cidr\n")
    (item,) = cover(sites, runs)
    assert item.use_ok is False and item.deny_lines == 2 and item.fragile_lines == 1


def test_a_half_read_network_is_refused(env):
    sites, runs = env
    with pytest.raises(CoverRefused, match="gateway"):
        covering_sites(sites, runs, net(ip="192.0.2.10", gw="192.0.2.1", mac=None))


def test_one_exact_key_match_wins_and_others_are_listed_not_used(env):
    sites, runs = env
    k = key_site(sites)
    confirm(k, net(**A))
    local = make_site(sites, name="local")
    confirm(local, net(**A))                          # local holds the same CIDR + MAC, but is no key site
    sel = select(cover(sites, runs), net(**A))
    assert sel.kind == "exact" and sel.winner.site == k.name and sel.winner.exact
    assert [i.site for i in sel.others] == [local.name]


def test_two_exact_matches_go_to_the_list_newest_first_name_breaks_ties(env):
    sites, runs = env
    k0, k1 = key_site(sites, 0), key_site(sites, 1)
    confirm(k0, net(**A), NOW)
    confirm(k1, net(**A), NOW + timedelta(minutes=5))
    sel = select(cover(sites, runs), net(**A))
    assert sel.kind == "list" and [i.site for i in sel.items] == [k1.name, k0.name]
    k2 = key_site(sites, 2)
    confirm(k2, net(**A), NOW)                                      # ties k0 on `at`
    names = [i.site for i in select(cover(sites, runs), net(**A)).items]
    assert names[0] == k1.name and names[1:] == sorted([k0.name, k2.name])
    assert all(i.exact for i in select(cover(sites, runs), net(**A)).items)


def test_no_mac_makes_no_exact_match_and_the_key_site_is_listed(env):
    sites, runs = env
    n = net(ip="192.0.2.10", gw=None)                               # no gateway: CIDR-only key
    k = make_site(sites, name=site_key(CIDR, None))
    confirm(k, n)
    other = make_site(sites, name="aaa")
    sel = select(cover(sites, runs, n), n)
    assert sel.kind == "list" and {i.site for i in sel.items} == {k.name, other.name}
    assert not any(i.exact for i in sel.items)


def test_managed_exact_winner_or_any_managed_coverer_is_refused(env):
    sites, runs = env
    k = key_site(sites)
    confirm(k, net(**A))
    managed = make_site(sites, name="mgd")
    (managed.dir / "engagements" / "e1.yml").write_text("id: e1\n")
    sel = select(cover(sites, runs), net(**A))                      # next to ONE exact match
    assert sel.kind == "refused" and "mgd" in sel.reason and sel.site == "mgd"
    assert authorisation.MANAGED in sel.reason
    (managed.dir / "engagements" / "e1.yml").unlink()
    (k.dir / "engagements" / "e1.yml").write_text("id: e1\n")      # the exact winner itself
    sel = select(cover(sites, runs), net(**A))
    assert sel.kind == "refused" and sel.site == k.name


def test_exact_winner_whose_allow_is_not_the_network_is_refused_naming_the_line(env):
    sites, runs = env
    k = key_site(sites)
    confirm(k, net(**A))
    (k.dir / "scope.allow").write_text("192.0.2.0/25\n")
    sel = select(cover(sites, runs), net(**A))
    assert sel.kind == "refused" and "192.0.2.0/25" in sel.reason and sel.site == k.name


def test_unusable_coverers_are_listed_with_use_false_and_a_why(env):
    sites, runs = env
    small = make_site(sites, name="small", allow=("192.0.2.0/25",))
    big = make_site(sites, name="big", allow=("192.0.0.0/16",))
    multi = make_site(sites, name="multi", allow=("192.0.2.0/25", "192.0.2.128/25"))
    ok = make_site(sites, name="usable")
    items = {i.site: i for i in cover(sites, runs)}
    assert set(items) == {"small", "big", "multi", "usable"}
    for name in ("small", "big", "multi"):
        assert items[name].use_ok is False and items[name].why and CIDR in items[name].why
    assert items["usable"].use_ok is True and items["usable"].why is None
    assert select(list(items.values()), net(**A)).kind == "list"


def test_unparseable_allow_covers_and_is_unusable(env):
    sites, runs = env
    s = make_site(sites, name="odd")
    (s.dir / "scope.allow").write_text("not a cidr\n")
    (item,) = cover(sites, runs)
    assert item.site == "odd" and item.use_ok is False and item.why


def test_created_comes_from_the_key_and_falls_back_to_mtime_never_raises(env):
    sites, runs = env
    stamp = "2026-11-25T14:05:00+05:30"
    extra = {"aaa": f"created: '{stamp}'\n",              # the key, a string
             "bbb": "",                                       # an old site: no key
             "ccc": "created: just some words\n",          # junk
             "ddd": "created: 2026-11-25 14:05:00\n",      # unquoted, naive: no offset
             "eee": f"created: {stamp}\n"}                  # unquoted with an offset: accepted
    for name, line in extra.items():
        s = make_site(sites, name=name)
        (s.dir / "site.yml").write_text((s.dir / "site.yml").read_text() + line)
    got = {i.site: i for i in cover(sites, runs)}
    assert got["aaa"].created == stamp and got["aaa"].created_kind == "created"
    assert got["eee"].created == stamp and got["eee"].created_kind == "created"
    for name in ("bbb", "ccc", "ddd"):
        assert got[name].created_kind == "modified"
        assert datetime.fromisoformat(got[name].created).utcoffset() is not None


def test_last_scan_is_the_newest_run_json_started_not_audit(env):
    sites, runs = env
    s = make_site(sites, name="local")
    assert cover(sites, runs)[0].last_scan is None
    for run, started in (("20261120_100000", "2026-11-20T10:00:00+05:30"),
                         ("20261124_090000", "2026-11-24T09:00:00+05:30")):
        d = runs / "local" / run
        d.mkdir(parents=True)
        (d / "run.json").write_text(json.dumps({"started": started}))
    (runs / "local" / "20261125_120000").mkdir()                     # no run.json: not a run
    (runs / "local" / "audit.jsonl").write_text("{}\n")
    assert cover(sites, runs)[0].last_scan == "2026-11-24T09:00:00+05:30"


def test_an_unreadable_acknowledgement_or_unloadable_site_fails_closed(env):
    sites, runs = env
    s = make_site(sites, name="local")
    (s.dir / ACK_FILE).write_text("{ not an acknowledgement")
    with pytest.raises(CoverRefused, match="local"):
        cover(sites, runs)
    (s.dir / ACK_FILE).unlink()
    (s.dir / "site.yml").write_text("name: [broken\n")
    with pytest.raises(CoverRefused, match="local"):
        cover(sites, runs)


def test_selection_none_when_nothing_covers_and_other_networks_do_not_cover(env):
    sites, runs = env
    make_site(sites, name="elsewhere", allow=("198.51.100.0/24",))
    assert select(cover(sites, runs), net(**A)).kind == "none"
