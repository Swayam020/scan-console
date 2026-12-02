"""NEXT 343 T1 (FRAGILE-TIERS-1N, spec v6 §1.2-§1.3): the built-in `fragile_tiers:` table in config/rules.yml and its
loader (rules._parse). Built in only: a site rules.yml that names the key is a fragile error, so classification stops and
fails closed (every address with an open port fragile) and no tier is planned for that run (a live change, in the cautious
direction: no site has the key). The built-in table is allow-only: every built-in signature named exactly once, with one of
the known classes; anything else is a tier error and the table is withheld (no device gets a tier: leave_alone, today's
behaviour). A tier error never stops classification. Every refusal path has its own test."""
import json
from pathlib import Path

import pytest
import yaml

from scanengine import autofragile
from scanengine.rules import TIER_CLASSES, load, load_layers

REPO = Path(__file__).resolve().parents[1]
CONFIG_RULES = REPO / "config" / "rules.yml"
EXAMPLE_SITE_RULES = REPO / "sites" / "example" / "rules.yml"

# spec v6 §1.3 table, re-cited on 9c94ff7a (NEXT 339 moved :245 on by +13: network-bgp :258, network-maker :262,
# embedded-ttl :264, embedded-telnet :266, embedded-unknown-maker :271)
SHIPPED = {
    "printer-ports": "printer", "printer-maker": "embedded", "camera-ports": "embedded", "camera-maker": "embedded",
    "ot-ics-ports": "ot_medical", "ot-ics-melsec": "ot_medical", "medical-ports": "ot_medical",
    "medical-maker": "ot_medical", "ot-maker": "ot_medical",                  # NEXT 343 T2
    "hypervisor-esxi-auth": "hypervisor", "hypervisor-esxi-slp": "nothing", "hypervisor-vcenter": "hypervisor",
    "hypervisor-proxmox": "hypervisor", "bmc-maker": "embedded", "power-maker": "truly_fragile",
    "voip-maker": "embedded", "network-bgp": "network", "network-maker": "network",
    "embedded-ttl": "nothing", "embedded-telnet": "nothing", "embedded-unknown-maker": "nothing",
}


def shipped_raw() -> dict:
    return yaml.safe_load(CONFIG_RULES.read_text())


def write(tmp_path, name, doc) -> Path:
    f = tmp_path / name
    f.write_text(doc if isinstance(doc, str) else yaml.safe_dump(doc, sort_keys=False))
    return f


def default_with(tmp_path, tiers) -> Path:
    """The shipped rules.yml with its fragile_tiers value replaced (or removed, for the sentinel `...`)."""
    raw = shipped_raw()
    if tiers is ...:
        raw.pop("fragile_tiers")
    else:
        raw["fragile_tiers"] = tiers
    return write(tmp_path, "rules.yml", raw)


# --- the shipped table -----------------------------------------------------------------------------------------------

def test_the_shipped_table_loads_without_errors_and_is_exactly_the_spec_table():
    rs = load(CONFIG_RULES)
    assert rs.errors == [] and rs.fragile_errors == [] and rs.tier_errors == []
    assert rs.tiers == SHIPPED
    assert rs.site is False


def test_the_shipped_table_names_every_built_in_signature_once_in_signature_order():
    rs = load(CONFIG_RULES)
    assert list(rs.tiers) == [s.id for s in rs.fragile if s.builtin]


def test_the_classes_are_a_closed_list():
    assert set(TIER_CLASSES) == {"embedded", "truly_fragile", "printer", "network", "hypervisor", "ot_medical",
                                 "nothing"}


def test_no_hypervisor_row_and_no_port_only_row_earns_a_tier_by_itself():
    """I6 (table side): the port-only hypervisor and bgp rows carry a condition class (hypervisor, network) or nothing,
    never a plain tier; the SLP row is nothing (hvread.NEVER_ALONE)."""
    rs = load(CONFIG_RULES)
    for sig in ("hypervisor-esxi-auth", "hypervisor-vcenter", "hypervisor-proxmox"):
        assert rs.tiers[sig] == "hypervisor"
    assert rs.tiers["hypervisor-esxi-slp"] == "nothing"
    assert rs.tiers["network-bgp"] == "network"
    assert {rs.tiers[s] for s in ("embedded-ttl", "embedded-telnet", "embedded-unknown-maker")} == {"nothing"}


def test_the_example_site_still_layers_without_errors_and_keeps_the_built_in_table():
    rs = load_layers(CONFIG_RULES, EXAMPLE_SITE_RULES)
    assert rs.errors == [] and rs.fragile_errors == [] and rs.tier_errors == []
    assert rs.tiers == SHIPPED and rs.site is True


def test_layering_with_no_site_file_is_the_built_in_set():
    rs = load_layers(CONFIG_RULES, None)
    assert rs.site is False and rs.tiers == SHIPPED


def test_a_default_file_without_the_key_has_no_table_and_no_error(tmp_path):
    """A test's own product file (or an older one) without fragile_tiers: no table, so no tier (leave_alone), and no
    error for the classifier or the findings."""
    rs = load(default_with(tmp_path, ...))
    assert rs.tiers is None and rs.tier_errors == [] and rs.errors == [] and rs.fragile_errors == []


# --- the site key is a fragile error (spec §1.2, I3) ----------------------------------------------------------------

@pytest.mark.parametrize("value", [SHIPPED, {"network-maker": "embedded"}, {}, None, [], "infrastructure", 0],
                         ids=["the-whole-table", "one-row", "empty-map", "null", "list", "text", "zero"])
def test_a_site_fragile_tiers_key_is_a_fragile_error_whatever_its_value(tmp_path, value):
    site = write(tmp_path, "site-rules.yml", {"fragile_tiers": value})
    rs = load_layers(CONFIG_RULES, site)
    assert any("fragile_tiers" in e and e.startswith("site: ") for e in rs.fragile_errors), rs.fragile_errors
    assert rs.fragile_errors == [e for e in rs.errors if e in rs.fragile_errors]
    assert rs.tiers == SHIPPED          # the site never changes the built-in table
    assert rs.site is True


def test_a_site_fragile_tiers_key_beside_valid_site_rules_is_still_a_fragile_error(tmp_path):
    site = write(tmp_path, "site-rules.yml", {
        "roles": [{"role": "network-device", "when": {"ports_any": [22]}}],
        "fragile": [{"id": "site-extra", "when": {"ports_any": [5020]}}],
        "fragile_tiers": {"site-extra": "embedded"}})
    rs = load_layers(CONFIG_RULES, site)
    assert len([e for e in rs.fragile_errors if "fragile_tiers" in e]) == 1


def test_the_site_key_stops_classification_fail_closed(tmp_path):
    """The live change: the classifier refuses to run on a ruleset with a fragile error, so the hand-off marks every
    address with an open port fragile (pipeline._classified_with); the ports stage's extra list falls back the same way."""
    site = write(tmp_path, "site-rules.yml", {"fragile_tiers": {"network-maker": "embedded"}})
    rs = load_layers(CONFIG_RULES, site)
    with pytest.raises(autofragile.AutoFragileError, match="fragile_tiers"):
        autofragile.signature_ports(rs)
    run = tmp_path / "run"
    run.mkdir()
    (run / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.10", "mac": ""}]))
    (run / "ports.json").write_text(json.dumps({"192.0.2.10": [{"port": 22, "proto": "tcp"}]}))
    from helpers import make_scope
    with pytest.raises(autofragile.AutoFragileError, match="fragile_tiers"):
        autofragile.classify(run, {}, make_scope(["192.0.2.0/24"]), rs, extra_only=())
    profile = {"top_ports": 100}
    ports, why = autofragile.extra_ports_or_why(profile, (), REPO / "config", site, naabu=False)
    assert why is not None and "fragile_tiers" in why


def test_a_site_file_without_the_key_is_no_fragile_error(tmp_path):
    site = write(tmp_path, "site-rules.yml", {"fragile": [{"id": "site-extra", "when": {"ports_any": [5020]}}]})
    rs = load_layers(CONFIG_RULES, site)
    assert rs.fragile_errors == [] and rs.tier_errors == []


@pytest.mark.parametrize("text", ["- a list\n", "just text\n", "{ not: [yaml\n"])
def test_an_unreadable_site_file_still_marks_the_set_as_site_layered(tmp_path, text):
    rs = load_layers(CONFIG_RULES, write(tmp_path, "site-rules.yml", text))
    assert rs.site is True and rs.fragile_errors and rs.tiers == SHIPPED


# --- a broken built-in table is a tier error: the table is withheld (every refusal path) -----------------------------

def _broken(**change):
    rows = dict(SHIPPED)
    for k, v in change.items():
        k = k.replace("_", "-")
        if v is None:
            rows.pop(k)
        else:
            rows[k] = v
    return rows


BROKEN_TABLES = [
    ("null", None),
    ("a list", list(SHIPPED)),
    ("text", "network-maker: network"),
    ("empty", {}),
    ("unknown class", _broken(network_maker="infrastructure")),
    ("tier name as class: leave_alone", _broken(ot_ics_ports="leave_alone")),
    ("class not text", _broken(camera_ports=1)),
    ("class as a list", _broken(camera_ports=["embedded"])),
    ("class as a mapping", _broken(camera_ports={"earns": "embedded"})),
    ("class with case", _broken(camera_ports="Embedded")),
    ("class with blank", _broken(camera_ports="embedded ")),
    ("missing built-in id", _broken(power_maker=None)),
    ("unknown id", {**SHIPPED, "site-extra": "embedded"}),
    ("id not text", {**SHIPPED, 7: "embedded"}),
]


@pytest.mark.parametrize("why, value", BROKEN_TABLES, ids=[b[0] for b in BROKEN_TABLES])
def test_a_broken_built_in_table_is_a_tier_error_and_no_table(tmp_path, why, value):
    rs = load(default_with(tmp_path, value))
    assert rs.tiers is None
    assert rs.tier_errors and all(e in rs.errors for e in rs.tier_errors)
    assert rs.fragile_errors == []          # classification still runs: a tier error only withholds tiers


@pytest.mark.parametrize("value", [{}, None, []], ids=["empty", "null", "list"])
def test_an_empty_table_is_a_tier_error_even_with_no_signature_loaded(tmp_path, value):
    rs = load(write(tmp_path, "rules.yml", {"fragile_tiers": value}))
    assert rs.tiers is None and rs.tier_errors


def test_a_tier_error_never_stops_classification(tmp_path):
    rs = load(default_with(tmp_path, _broken(network_maker="infrastructure")))
    assert autofragile.signature_ports(rs) == autofragile.signature_ports(load(CONFIG_RULES))


def test_a_broken_signature_list_withholds_the_table_too(tmp_path):
    """A built-in signature that does not load leaves a table row naming an id that is not loaded: no table."""
    raw = shipped_raw()
    raw["fragile"][0]["when"] = {"bogus": 1}
    rs = load(write(tmp_path, "rules.yml", raw))
    assert rs.fragile_errors and rs.tiers is None and rs.tier_errors


def test_the_shipped_table_text_names_each_signature_once():
    """YAML keeps the last of two equal keys without a word, so a second row for one signature in the shipped file would
    silently win. The file's own text is checked instead: the block under fragile_tiers names each id on one line only."""
    lines = CONFIG_RULES.read_text().splitlines()
    start = lines.index("fragile_tiers:")
    block = []
    for line in lines[start + 1:]:
        if line and not line.startswith(" "):
            break
        if line.strip() and not line.strip().startswith("#"):
            block.append(line.split(":")[0].strip())
    assert sorted(block) == sorted(SHIPPED) and len(block) == len(set(block))
