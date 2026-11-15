"""site.yml `retention:`: how long this site's raw scans, derived files and records are kept.

Every knob is optional; no block at all is the product policy (Retention's own defaults), so a site
that says nothing keeps raw scans 90 days, derived files a year, records forever, the last 3 runs of
every class, and moves purged files to a trash folder for 7 days instead of deleting them. A `*_days`
set to null never purges that class. A value out of its bounds, an unknown key or a non-mapping block
is a load-time SiteError naming site.yml and the dotted key, like coverage: and vulns:.

A policy shorter than the compliance floor is deliberately NOT refused here (compliance scope is an
open product question); it only warns at dry-run time."""
from dataclasses import fields

import pytest

from scanengine.site import (DEFAULT_RETENTION, RETENTION_KEYS, Retention, Site, SiteError,
                             load_site, parse_retention)
from test_site import make_site, site_config


def _site_with(root, block):
    """Load a lab site whose site.yml carries `retention: <block>`; block may be null."""
    cfg = site_config("lab")
    cfg["retention"] = block                       # set after the None-keys-are-absent pass
    make_site(root, "lab", config=cfg)
    return load_site("lab", root=root)


def _absent(root):
    make_site(root, "lab")
    return load_site("lab", root=root)


# --- the product policy, with and without a block ---------------------------------------------------

def test_a_site_with_no_retention_block_gets_the_product_policy(tmp_path):
    site = _absent(tmp_path)
    assert site.retention == DEFAULT_RETENTION
    assert site.retention == Retention(raw_days=90, derived_days=365, record_days=None,
                                       keep_last=3, trash=True, trash_days=7,
                                       audit_max_bytes=8 * 1024 * 1024)
    for f in fields(Retention):                    # field for field, so a renamed field fails here
        assert getattr(site.retention, f.name) == getattr(DEFAULT_RETENTION, f.name)


def test_retention_null_is_the_product_policy_too(tmp_path):
    assert _site_with(tmp_path / "null", None).retention == DEFAULT_RETENTION


def test_a_full_retention_block_parses_to_those_exact_numbers(tmp_path):
    got = _site_with(tmp_path, {"raw_days": 30, "derived_days": 90, "record_days": None,
                                "keep_last": 5, "trash": False, "trash_days": 1,
                                "audit_max_bytes": 1048576}).retention
    assert got == Retention(raw_days=30, derived_days=90, record_days=None, keep_last=5,
                            trash=False, trash_days=1, audit_max_bytes=1048576)
    assert got.record_days is None and got.trash is False


def test_retention_keys_are_the_dataclass_fields_in_order():
    assert RETENTION_KEYS == tuple(f.name for f in fields(Retention))


def test_retention_is_the_last_site_field_so_call_sites_keep_working():
    assert fields(Site)[-1].name == "retention"
    assert fields(Site)[-1].default is DEFAULT_RETENTION


def test_the_example_site_keeps_the_product_policy(monkeypatch):
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    assert load_site("example").retention == DEFAULT_RETENTION


# --- bounds: every refusal names site.yml and the dotted key --------------------------------------

@pytest.mark.parametrize("key,value,bound", [
    ("raw_days", 0, 7),
    ("derived_days", 29, 30),
    ("record_days", 6, 7),
    ("keep_last", 0, 1),
    ("trash_days", 0, 1),
    ("audit_max_bytes", 1024, 1048576)])
def test_a_value_below_its_bound_is_refused_naming_the_file_and_key(tmp_path, key, value, bound):
    with pytest.raises(SiteError) as exc:
        _site_with(tmp_path, {key: value})
    says = str(exc.value)
    assert "site.yml" in says and f"retention.{key}" in says
    assert f"≥ {bound}" in says and f"got {value}" in says, says


@pytest.mark.parametrize("key,value", [
    ("raw_days", 7), ("derived_days", 30), ("record_days", 7), ("keep_last", 1),
    ("trash_days", 1), ("audit_max_bytes", 1048576)])
def test_a_value_on_its_bound_loads(tmp_path, key, value):
    cfg = site_config("lab")
    cfg["retention"] = {key: value}
    make_site(tmp_path, "lab", config=cfg)
    assert getattr(load_site("lab", root=tmp_path).retention, key) == value


def test_zero_days_is_refused_while_null_means_never(tmp_path):
    """0 would mean "purge today" and null means "never": they are never the same thing."""
    with pytest.raises(SiteError, match=r"retention\.raw_days"):
        _site_with(tmp_path / "zero", {"raw_days": 0})
    got = _site_with(tmp_path / "null", {"raw_days": None}).retention
    assert got.raw_days is None
    assert got.derived_days == DEFAULT_RETENTION.derived_days      # the rest stays the product policy


def test_trash_days_null_never_expires_and_says_nothing_about_the_trash_switch(tmp_path):
    """The fourth `never` knob: `trash_days: null` means the trash drains never, which is not the
    product's 7 days and is not `trash: false` either — a purge still parks files there, it just has
    no age to expire them at (`purge_delete.expire_trash` reads a None cap as "expire nothing")."""
    got = _site_with(tmp_path / "trash-null", {"trash_days": None}).retention
    assert got.trash_days is None
    assert got.trash is DEFAULT_RETENTION.trash is True                  # still parking, never draining
    assert got.audit_max_bytes == DEFAULT_RETENTION.audit_max_bytes      # no other knob moved


# --- the shape of the block ------------------------------------------------------------------------

def test_an_unknown_key_is_refused_by_name_and_the_known_keys_are_listed(tmp_path):
    with pytest.raises(SiteError) as exc:
        _site_with(tmp_path, {"raw_daysy": 90})
    says = str(exc.value)
    assert "raw_daysy" in says and "site.yml" in says
    for key in RETENTION_KEYS:
        assert key in says, says


@pytest.mark.parametrize("block", [90, "90", ["raw_days"], True])
def test_a_retention_block_that_is_not_a_mapping_is_refused(tmp_path, block):
    with pytest.raises(SiteError) as exc:
        _site_with(tmp_path, block)
    assert "site.yml" in str(exc.value)
    assert "retention must be a mapping" in str(exc.value)


@pytest.mark.parametrize("value", ['"yes"', "1", "90"])
def test_trash_must_be_a_real_bool(tmp_path, value):
    """`yes` and 1 are not true/false here, the same strict rule as vulns.hide_low_nofix."""
    import yaml
    block = yaml.safe_load(f"trash: {value}")
    with pytest.raises(SiteError) as exc:
        _site_with(tmp_path / str(value), block)
    assert "retention.trash" in str(exc.value)


def test_trash_true_and_false_both_load(tmp_path):
    assert _site_with(tmp_path / "on", {"trash": True}).retention.trash is True
    assert _site_with(tmp_path / "off", {"trash": False}).retention.trash is False


@pytest.mark.parametrize("key", ["raw_days", "derived_days", "record_days", "keep_last",
                                 "trash_days", "audit_max_bytes"])
def test_a_non_integer_value_is_refused(tmp_path, key):
    """Every value is null or a whole number: "90" is not 90 days."""
    with pytest.raises(SiteError) as exc:
        _site_with(tmp_path, {key: "90"})
    says = str(exc.value)
    assert "site.yml" in says and f"retention.{key}" in says


# --- a retention block beside a bad theme or a bad intensity ---------------------------------------

def test_a_bad_theme_still_refuses_with_a_retention_block_present(tmp_path):
    cfg = site_config("lab", theme={"name": "hotpink"})
    cfg["retention"] = {"raw_days": 90, "keep_last": 3}
    make_site(tmp_path, "lab", config=cfg)
    with pytest.raises(SiteError, match="theme.name must be one of") as exc:
        load_site("lab", root=tmp_path)
    assert "site.yml" in str(exc.value)


def test_a_bad_intensity_still_refuses_with_a_retention_block_present(tmp_path):
    cfg = site_config("lab", intensity={"web_rps": 0, "web_concurrency": 10})
    cfg["retention"] = {"raw_days": 90, "keep_last": 3}
    make_site(tmp_path, "lab", config=cfg)
    with pytest.raises(SiteError, match="positive integer") as exc:
        load_site("lab", root=tmp_path)
    assert "site.yml" in str(exc.value)


def test_a_policy_below_the_compliance_floor_loads_without_refusal(tmp_path):
    """90/90 is under the 180-day floor: a warning at dry-run time (Task 11), never a load error."""
    got = _site_with(tmp_path, {"raw_days": 90, "derived_days": 90}).retention
    assert (got.raw_days, got.derived_days) == (90, 90)


# --- the parser itself, the way load_site calls it ---------------------------------------------------

def test_parse_retention_reads_a_block_of_its_own():
    """Called with site.yml's path as `where`, like parse_coverage; a refusal is a ValueError."""
    assert parse_retention(None, "sites/lab/site.yml") == DEFAULT_RETENTION
    assert parse_retention({"keep_last": 4}, "sites/lab/site.yml").keep_last == 4
    with pytest.raises(ValueError, match=r"sites/lab/site\.yml: retention\.raw_days"):
        parse_retention({"raw_days": 3}, "sites/lab/site.yml")
