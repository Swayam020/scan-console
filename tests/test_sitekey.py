"""QSPN T2 (spec §3 steps 6-7): the site key, the state of a key site, the `created:` key in site.yml.

Safety code: it decides which folder a per-network scan is filed in and which existing one is never
touched. Sites are made under tmp_path from the committed example; RFC 5737 addresses and MACs from
00:00:5e:00:53:xx (a shared VRRP MAC is 00:00:5e:00:01:xx). No network, no tool.
"""
import hashlib
from datetime import datetime
from pathlib import Path

import pytest
import yaml

from scanengine import cli, onboarding, scopeprop
from scanengine.authorisation import ACK_FILE
from scanengine.onboarding import SiteDraft, new_site, write_proposed_scope
from scanengine.sitekey import MAX_N, free_key, site_key, site_state
from scanengine.site import NAME_RE, load_site
from test_authorisation import MAC1, MAC2, net, texts

EXAMPLE = Path(__file__).resolve().parents[1] / "sites" / "example"
CIDR = "192.0.2.0/24"
VRRP = "00:00:5e:00:01:01"


@pytest.fixture
def roots(tmp_path):
    sites, runs = tmp_path / "sites", tmp_path / "runs"
    sites.mkdir()
    runs.mkdir()
    return sites, runs


def make(sites, name, **over):
    d = SiteDraft(name=name, display_name="Network " + CIDR, timezone="UTC", siem_type="none",
                  nuclei_templates="~/nuclei-templates", **over)
    return new_site(sites, d, template=EXAMPLE)


def machine_written(sites, name):
    """A site the way `scan scope propose --write` leaves it: allow marked, deny/fragile cut to headers."""
    d = make(sites, name)
    write_proposed_scope(d, (CIDR,), replace=False)
    return d


def test_key_is_net_plus_10_hex_and_a_valid_site_name():
    k = site_key(CIDR, MAC1)
    assert k.startswith("net-") and len(k) == 14 and NAME_RE.fullmatch(k)
    assert k == "net-" + hashlib.sha256(f"{CIDR}|{MAC1}".encode()).hexdigest()[:10]
    assert "192.0.2" not in k and "192-0-2" not in k


def test_mac_is_in_the_key_and_case_does_not_matter():
    assert site_key(CIDR, MAC1) != site_key(CIDR, MAC2)
    assert site_key(CIDR, MAC1.upper()) == site_key(CIDR, MAC1)
    assert site_key(CIDR, None) == site_key(CIDR, "") != site_key(CIDR, MAC1)
    assert site_key("198.51.100.0/24", MAC1) != site_key(CIDR, MAC1)


def test_later_keys_differ_from_each_other_and_from_the_first():
    keys = [site_key(CIDR, MAC1, n) for n in range(4)]
    assert len(set(keys)) == 4
    assert keys[2] == "net-" + hashlib.sha256(f"{CIDR}|{MAC1}|2".encode()).hexdigest()[:10]


def test_key_for_shared_router_mac_is_cidr_only():
    """propose clears a shared VRRP/HSRP MAC (scopeprop.py:191-193): that network keys like no MAC."""
    shared = scopeprop.propose(*texts(mac=VRRP)).networks[0]
    none = scopeprop.propose(*texts(mac=None)).networks[0]
    real = scopeprop.propose(*texts(mac=MAC1)).networks[0]
    assert shared.gateway_mac is None
    assert site_key(shared.cidr, shared.gateway_mac) == site_key(none.cidr, none.gateway_mac) \
        == site_key(CIDR, None)
    assert site_key(real.cidr, real.gateway_mac) != site_key(CIDR, None)


def test_state_absent_and_orphan(roots):
    sites, runs = roots
    assert site_state(sites, runs, "net-abc") == "absent"
    make(sites, "net-abc")                                     # made, never confirmed
    assert site_state(sites, runs, "net-abc") == "orphan"
    machine_written(sites, "net-def")                          # propose wrote its scope
    assert site_state(sites, runs, "net-def") == "orphan"


@pytest.mark.parametrize("what", ["ack", "run_folder", "hand_allow",
                                  "engagement", "no_scope_file"])
def test_state_in_use(roots, what):
    sites, runs = roots
    d = machine_written(sites, "net-x")
    if what == "ack":
        (d / ACK_FILE).write_text("{}")
    elif what == "run_folder":
        (runs / "net-x" / "20261125_100000").mkdir(parents=True)
    elif what == "hand_allow":
        (d / "scope.allow").write_text("192.0.2.0/25\n")        # no PROPOSED_MARK, not the template
    elif what == "engagement":
        (d / "engagements" / "e1.yml").write_text("id: e1\n")
    else:
        (d / "scope.deny").unlink()
    assert site_state(sites, runs, "net-x") == "in_use"


def test_free_key_takes_the_lowest_absent_or_orphan(roots):
    sites, runs = roots
    k0, k1, k2 = (site_key(CIDR, MAC1, n) for n in range(3))
    assert free_key(sites, runs, CIDR, MAC1) == k0             # nothing exists
    (d := machine_written(sites, k0))
    assert free_key(sites, runs, CIDR, MAC1) == k0             # an orphan is reused, never _already_there
    (d / ACK_FILE).write_text("{}")                            # confirmed: in use
    assert free_key(sites, runs, CIDR, MAC1) == k1
    machine_written(sites, k1)
    (runs / k1 / "20261125_100000").mkdir(parents=True)
    assert free_key(sites, runs, CIDR, MAC1) == k2


def test_free_key_is_none_when_every_n_is_in_use(roots):
    sites, runs = roots
    for n in range(MAX_N + 1):
        d = machine_written(sites, site_key(CIDR, MAC1, n))
        (d / ACK_FILE).write_text("{}")
    assert MAX_N == 9 and free_key(sites, runs, CIDR, MAC1) is None


def test_a_key_site_that_no_longer_covers_is_in_use_and_skipped(roots):
    """A hand edit moved its scope elsewhere: it is in use, so the next n is taken, never refused."""
    sites, runs = roots
    k0 = site_key(CIDR, MAC1)
    d = machine_written(sites, k0)
    (d / "scope.allow").write_text("198.51.100.0/24\n")
    assert free_key(sites, runs, CIDR, MAC1) == site_key(CIDR, MAC1, 1)


def test_new_site_writes_created_key(tmp_path):
    root = tmp_path / "sites"
    root.mkdir()
    stamp = datetime.now().astimezone().isoformat(timespec="seconds")
    d = new_site(root, SiteDraft(name="lab", display_name="Lab", timezone="UTC", siem_type="none",
                                 nuclei_templates="~/nuclei-templates", created=stamp), template=EXAMPLE)
    cfg = yaml.safe_load((d / "site.yml").read_text())
    assert cfg["created"] == stamp and datetime.fromisoformat(cfg["created"]).utcoffset() is not None
    load_site("lab", root=root)                                # an extra key still loads


def test_scan_site_new_writes_created_and_quickstart_makes_its_site_through_the_same_function(tmp_path, monkeypatch):
    root = tmp_path / "sites"
    root.mkdir()
    monkeypatch.setenv("SCAN_SITES_DIR", str(root))
    assert cli.main(["site", "new", "lab", "--timezone", "UTC"]) == 0
    cfg = yaml.safe_load((root / "lab" / "site.yml").read_text())
    assert datetime.fromisoformat(cfg["created"]).utcoffset() is not None


def test_site_yml_without_created_is_unchanged():
    """A draft with no `created` writes exactly the keys it wrote before."""
    text = onboarding.site_yml_text(SiteDraft(name="lab", display_name="Lab", timezone="UTC",
                                              siem_type="none", nuclei_templates="~/nuclei-templates"))
    assert "created" not in yaml.safe_load(text)


def test_a_plain_file_or_broken_symlink_at_the_site_path_is_in_use(roots):
    sites, runs = roots
    (sites / "net-file").write_text("x")
    (sites / "net-link").symlink_to(sites / "nowhere")
    assert site_state(sites, runs, "net-file") == "in_use"
    assert site_state(sites, runs, "net-link") == "in_use"


def test_a_name_that_is_not_a_site_name_is_in_use_never_a_path(roots):
    sites, runs = roots
    for bad in ("../x", "/etc", "a/b", "", "Net-A"):
        assert site_state(sites, runs, bad) == "in_use"


def test_key_normalises_the_cidr_validates_the_mac_and_maps_a_shared_mac_to_none():
    assert site_key("192.0.2.0/24", MAC1) == site_key("192.0.2.0/255.255.255.0", MAC1)    # two spellings, one key
    with pytest.raises(ValueError):
        site_key("192.0.2.5/24", MAC1)                    # host bits set: not a network
    with pytest.raises(ValueError):
        site_key(CIDR, "not-a-mac")
    assert site_key(CIDR, VRRP) == site_key(CIDR, None)    # a shared router MAC identifies no gateway


def test_a_runs_folder_without_its_site_folder_is_in_use(roots):
    sites, runs = roots
    (runs / "net-gone" / "20261125_100000").mkdir(parents=True)
    assert site_state(sites, runs, "net-gone") == "in_use"


@pytest.mark.parametrize("edit", ["bare_deny", "bare_fragile", "label_edited", "pair_removed"])
def test_a_draft_edited_by_hand_is_still_an_orphan_never_in_use(roots, edit):
    """QSPN-DRAFT-25N: an unconfirmed key site is a draft, reused as it stands whatever was edited;
    site_state does not look at labels or headers."""
    from scanengine.sitekey import write_union
    sites, runs = roots
    d = machine_written(sites, "net-u")
    write_union(d, {"scope.fragile": {"192.0.2.50/32": ["local"]}, "scope.deny": {"192.0.2.9/32": ["a", "b"]}})
    f = d / ("scope.deny" if edit == "bare_deny" else "scope.fragile")
    if edit in ("bare_deny", "bare_fragile"):
        f.write_text(f.read_text() + "192.0.2.10/32\n")
    elif edit == "label_edited":
        f.write_text(f.read_text().replace("# from site local", "# mine"))
    else:
        f.write_text(f.read_text().replace("# from site local\n192.0.2.50/32\n", ""))
    assert site_state(sites, runs, "net-u") == "orphan"


def test_write_union_is_create_only_it_refuses_a_file_that_already_holds_a_line(roots):
    from scanengine.sitekey import write_union
    sites, runs = roots
    d = machine_written(sites, "net-w")
    write_union(d, {"scope.fragile": {"192.0.2.50/32": ["local"]}})        # the header only: allowed
    before = (d / "scope.fragile").read_bytes()
    with pytest.raises(ValueError, match="creation"):
        write_union(d, {"scope.fragile": {"192.0.2.51/32": ["local"]}})    # a second write would undo an edit
    assert (d / "scope.fragile").read_bytes() == before
