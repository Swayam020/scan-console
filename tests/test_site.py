"""Site loading: sites/<site>/site.yml + scope files, and the committed example site."""
import hashlib
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from scanengine import exceptions
from scanengine.intensity import DEFAULT_INTENSITY, Intensity
from scanengine.site import HOSTS_FILE, SiteError, load_site, scope_sha256, sites_dir

REPO = Path(__file__).resolve().parents[1]

SCOPE_FILES = {"scope.allow": "192.0.2.0/24\n",
               "scope.deny": "192.0.2.1/32\n",
               "scope.fragile": "192.0.2.50/32\n"}


def site_config(name="lab", **over) -> dict:
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "UTC",
           "siem": {"type": "none"}, "nuclei_templates": "~/nuclei-templates",
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    cfg.update(over)
    for key in [k for k, v in cfg.items() if v is None]:   # None = key absent
        cfg.pop(key)
    return cfg


def make_site(root: Path, name: str = "lab", config: dict | None = None,
              scopes: dict | None = None) -> Path:
    """Write a minimal valid site folder under root; return the site dir."""
    d = Path(root) / name
    d.mkdir(parents=True)
    (d / "site.yml").write_text(yaml.safe_dump(site_config(name) if config is None else config,
                                               allow_unicode=True), encoding="utf-8")
    for fname, text in (SCOPE_FILES if scopes is None else scopes).items():
        (d / fname).write_text(text)
    return d


def wazuh_siem(root: Path, host="siem-reader@198.51.100.9", cred=None) -> dict:
    return {"type": "wazuh", "host": host,
            "credential_file": str(cred if cred is not None else root / "secrets" / "ssh-pass")}


# --- committed example -------------------------------------------------------

def test_example_site_loads(monkeypatch):
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    site = load_site("example")
    assert site.name == "example" and site.display_name == "Example Org"
    assert site.siem_type == "none" and site.siem_host is None and site.credential_file is None
    assert site.baseline_file is None
    assert site.nuclei_templates == Path.home() / "nuclei-templates"
    assert site.report_org == "Example Org" and site.report_footer == "Example Org · SOC"
    assert site.dir.resolve() == (sites_dir() / "example").resolve()
    assert site.engagements_dir() == site.dir / "engagements"
    scope = site.scope()
    assert scope.allows("192.0.2.9") and not scope.allows("192.0.2.1")
    assert scope.is_fragile("192.0.2.50")


def test_example_site_rules_file_exists():
    site = load_site("example")
    assert site.rules_file() == site.dir / "rules.yml"
    assert site.rules_file().is_file()


def test_example_site_exceptions_file_exists_and_is_inert(monkeypatch):
    """The committed exceptions template (Task 21): every item of it is a comment, so the site
    loop's file loads as no items and no problems and the example's findings are what they were
    before the file existed (spec §8d site loop :479-482)."""
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    site = load_site("example")
    assert (site.dir / exceptions.EXCEPTIONS_FILE).is_file()
    assert exceptions.for_site(site.dir) == ([], [])


# --- a wazuh site ------------------------------------------------------------

def test_wazuh_site_loads(tmp_path):
    make_site(tmp_path, "lab", config=site_config("lab", siem=wazuh_siem(tmp_path),
                                                 baseline_file="~/.assistant/known-context.md"))
    site = load_site("lab", root=tmp_path)
    assert site.siem_type == "wazuh"
    assert site.siem_host == "siem-reader@198.51.100.9"
    assert site.credential_file.resolve() == (tmp_path / "secrets" / "ssh-pass").resolve()
    home_ctx = Path.home() / ".assistant" / "known-context.md"
    assert site.baseline_file in (home_ctx, home_ctx.resolve())
    assert site.timezone == "UTC" and site.tz().key == "UTC"


# --- the credential file is the SIEM password: owner-only at load (SAFE3, 20 Nov) ------------

def cred_file(tmp_path, mode: int) -> Path:
    path = tmp_path / "secrets" / "ssh-pass"
    path.parent.mkdir(exist_ok=True)
    path.write_text("not-a-real-secret\n", encoding="utf-8")
    path.chmod(mode)
    return path


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o444], ids=oct)
def test_a_group_or_other_readable_credential_file_is_refused_naming_file_and_mode(tmp_path, mode):
    cred = cred_file(tmp_path, mode)
    make_site(tmp_path, "lab", config=site_config("lab", siem=wazuh_siem(tmp_path, cred=cred)))
    with pytest.raises(SiteError) as err:
        load_site("lab", root=tmp_path)
    msg = str(err.value)
    assert str(tmp_path / "lab" / "site.yml") in msg and "siem.credential_file" in msg
    assert str(cred) in msg and f"{mode:04o}" in msg and "chmod 600" in msg


@pytest.mark.parametrize("mode", [0o600, 0o400, 0o700], ids=oct)
def test_an_owner_only_credential_file_loads(tmp_path, mode):
    cred = cred_file(tmp_path, mode)
    make_site(tmp_path, "lab", config=site_config("lab", siem=wazuh_siem(tmp_path, cred=cred)))
    assert load_site("lab", root=tmp_path).credential_file == cred


def test_the_mode_checked_is_the_file_a_symlink_names(tmp_path):
    """The password is read through the link, so the target's bits are the ones that matter."""
    target = cred_file(tmp_path, 0o644)
    link = tmp_path / "cred-link"
    link.symlink_to(target)
    make_site(tmp_path, "lab", config=site_config("lab", siem=wazuh_siem(tmp_path, cred=link)))
    with pytest.raises(SiteError, match="0644"):
        load_site("lab", root=tmp_path)


def test_a_missing_credential_file_still_loads(tmp_path):
    # unchanged: a file not (yet) where the site says is the doctor's fix line, not a load refusal
    make_site(tmp_path, "lab", config=site_config("lab", siem=wazuh_siem(tmp_path)))
    assert not load_site("lab", root=tmp_path).credential_file.exists()


def test_rules_file_none_when_absent(tmp_path):
    make_site(tmp_path, "lab")
    assert load_site("lab", root=tmp_path).rules_file() is None


def test_a_credential_symlink_into_the_repo_is_refused(tmp_path):
    """A symlink is the repo path wearing another name: resolve() before deciding where it lives."""
    target = REPO / ".pytest-tmp-cred"               # a real file inside the repository
    target.write_text("hunter2\n", encoding="utf-8")
    try:
        link = tmp_path / "ssh-pass"                 # outside the repo, pointing into it
        link.symlink_to(target)
        make_site(tmp_path, "lab", config=site_config("lab", siem=wazuh_siem(tmp_path, cred=link)))
        with pytest.raises(SiteError, match="credential_file|repository"):
            load_site("lab", root=tmp_path)
    finally:
        target.unlink()


# --- refusals ----------------------------------------------------------------

@pytest.mark.parametrize("case", ["bad-name", "dot-name", "missing-folder", "no-site-yml",
                                  "not-a-mapping", "name-mismatch", "no-timezone", "bad-timezone",
                                  "no-siem", "siem-splunk", "wazuh-no-host", "wazuh-no-cred",
                                  "credential-in-repo", "no-report-org", "missing-scope-deny"])
def test_load_site_refusals(tmp_path, case):
    def build(root):
        if case == "bad-name":
            make_site(root, "x", config=site_config("../x"))
            return "../x"
        if case == "dot-name":
            make_site(root, "Lab", config=site_config("Lab"))
            return "Lab"
        if case == "missing-folder":
            return "ghost"
        if case == "no-site-yml":
            make_site(root, "lab")
            (root / "lab" / "site.yml").unlink()
            return "lab"
        if case == "not-a-mapping":
            make_site(root, "lab")
            (root / "lab" / "site.yml").write_text("just a string\n")
            return "lab"
        if case == "name-mismatch":
            make_site(root, "lab", config=site_config("other"))
            return "lab"
        if case == "no-timezone":
            make_site(root, "lab", config=site_config("lab", timezone=None))
            return "lab"
        if case == "bad-timezone":
            make_site(root, "lab", config=site_config("lab", timezone="Mars/Base"))
            return "lab"
        if case == "no-siem":
            make_site(root, "lab", config=site_config("lab", siem=None))
            return "lab"
        if case == "siem-splunk":
            make_site(root, "lab", config=site_config("lab", siem={"type": "splunk"}))
            return "lab"
        if case == "wazuh-no-host":
            siem = wazuh_siem(root)
            del siem["host"]
            make_site(root, "lab", config=site_config("lab", siem=siem))
            return "lab"
        if case == "wazuh-no-cred":
            siem = wazuh_siem(root)
            del siem["credential_file"]
            make_site(root, "lab", config=site_config("lab", siem=siem))
            return "lab"
        if case == "credential-in-repo":
            cred = REPO / "sites" / "x" / "pass"
            make_site(root, "lab", config=site_config("lab", siem=wazuh_siem(root, cred=cred)))
            return "lab"
        if case == "no-report-org":
            make_site(root, "lab", config=site_config("lab", report={"footer": "f"}))
            return "lab"
        if case == "missing-scope-deny":
            scopes = {k: v for k, v in SCOPE_FILES.items() if k != "scope.deny"}
            make_site(root, "lab", scopes=scopes)
            return "lab"
        raise AssertionError(f"unknown case {case}")

    name = build(tmp_path)
    with pytest.raises(SiteError):
        load_site(name, root=tmp_path)


@pytest.mark.parametrize("case", ["bad-name", "not-a-mapping", "name-mismatch", "bad-timezone",
                                  "credential-in-repo", "missing-scope-deny"])
def test_refusal_names_the_file(tmp_path, case):
    """A refusal must say which file is wrong (§9: never a guess)."""
    site_name = "lab"
    if case == "bad-name":
        make_site(tmp_path, "x", config=site_config("../x"))
        site_name, expect = "../x", r"name"
    elif case == "not-a-mapping":
        make_site(tmp_path, "lab")
        (tmp_path / "lab" / "site.yml").write_text("just a string\n")
        expect = r"site\.yml"
    elif case == "name-mismatch":
        make_site(tmp_path, "lab", config=site_config("other"))
        expect = r"site\.yml"
    elif case == "bad-timezone":
        make_site(tmp_path, "lab", config=site_config("lab", timezone="Mars/Base"))
        expect = r"site\.yml"
    elif case == "credential-in-repo":
        cred = REPO / "sites" / "x" / "pass"
        make_site(tmp_path, "lab", config=site_config("lab", siem=wazuh_siem(tmp_path, cred=cred)))
        expect = r"credential_file|site\.yml"
    else:
        scopes = {k: v for k, v in SCOPE_FILES.items() if k != "scope.deny"}
        make_site(tmp_path, "lab", scopes=scopes)
        expect = r"scope\.deny"
    with pytest.raises(SiteError, match=expect):
        load_site(site_name, root=tmp_path)


def test_site_error_is_a_value_error():
    assert issubclass(SiteError, ValueError)


def test_bad_scope_line_inside_a_site_is_a_site_error(tmp_path):
    scopes = dict(SCOPE_FILES, **{"scope.allow": "192.0.2.0/24\nnot-an-ip\n"})
    make_site(tmp_path, "lab", scopes=scopes)
    with pytest.raises(SiteError, match=r"scope\.allow:2"):
        load_site("lab", root=tmp_path)


# --- an empty deny list (ONE-LIST #13) ----------------------------------------------------------
#
# `scope.deny` is a required file and its entries are not: a site may exclude nothing. The refusal
# stays for the file that is not there at all — that is a site someone forgot to edit — and the
# emptiness becomes a doctor warning and a line at run start unless the site declares it on purpose
# with `no_deny_list: "<reason>"`.


def test_a_deny_file_of_only_blanks_and_comments_loads(tmp_path):
    """No entries is a scope that excludes nothing, not a file that will not parse: the site loads,
    the allow list is still there, and `no_deny_list` is absent because nothing was declared."""
    make_site(tmp_path, "lab",
              scopes=dict(SCOPE_FILES, **{"scope.deny": "# nothing is excluded here\n   \n"}))
    site = load_site("lab", root=tmp_path)
    assert site.scope().deny == () and len(site.scope().allow) == 1
    assert site.no_deny_list is None


def test_a_site_with_no_deny_file_at_all_is_still_refused(tmp_path):
    """ONE-LIST #13 keeps the refusal this already gives: an absent file names the file, so an empty
    one is the only way to load a site that denies nothing."""
    make_site(tmp_path, "lab",
              scopes={k: v for k, v in SCOPE_FILES.items() if k != "scope.deny"})
    with pytest.raises(SiteError, match=r"scope\.deny: not found"):
        load_site("lab", root=tmp_path)


def test_no_deny_list_declares_a_deny_file_with_no_entries(tmp_path):
    make_site(tmp_path, "lab",
              config=site_config("lab", no_deny_list="the whole /24 is ours to scan"),
              scopes=dict(SCOPE_FILES, **{"scope.deny": "# nothing is excluded here\n"}))
    assert load_site("lab", root=tmp_path).no_deny_list == "the whole /24 is ours to scan"


def test_no_deny_list_beside_a_deny_file_with_entries_is_a_load_error(tmp_path):
    """A site that says it excludes nothing and then names two addresses is not saying anything
    true, so the load refuses and counts what the file really holds."""
    make_site(tmp_path, "lab",
              config=site_config("lab", no_deny_list="every address is fair game"),
              scopes=dict(SCOPE_FILES, **{"scope.deny": "192.0.2.1/32\n192.0.2.9/32\n"}))
    with pytest.raises(SiteError, match=r"no_deny_list is set but scope\.deny has 2 entries"):
        load_site("lab", root=tmp_path)


def test_no_deny_list_beside_one_address_is_refused_by_count_not_by_kind(tmp_path):
    """One entry is still an entry: the refusal counts them, so the number it quotes is 1."""
    make_site(tmp_path, "lab", config=site_config("lab", no_deny_list="nothing is off limits"),
              scopes=dict(SCOPE_FILES, **{"scope.deny": "192.0.2.1/32\n"}))
    with pytest.raises(SiteError, match=r"no_deny_list is set but scope\.deny has 1 entries"):
        load_site("lab", root=tmp_path)


@pytest.mark.parametrize("value", ["", "   ", 0, 1, True, ["the whole /24"],
                                   {"because": "it is ours"}])
def test_no_deny_list_must_be_a_non_empty_string(tmp_path, value):
    """A reason is a sentence a reader is owed, so every type but a non-empty string is a load error
    naming the file, like every other optional key this loader reads by hand."""
    make_site(tmp_path, "lab", config=site_config("lab", no_deny_list=value),
              scopes=dict(SCOPE_FILES, **{"scope.deny": ""}))
    with pytest.raises(SiteError, match=r"site\.yml: no_deny_list"):
        load_site("lab", root=tmp_path)


def test_a_written_null_no_deny_list_declares_nothing(tmp_path):
    """`no_deny_list:` with nothing after it is YAML null, and a written null is the key not being
    said, not a reason of zero words: the site loads, and its empty deny file is still the state the
    doctor warns about."""
    cfg = site_config("lab")
    cfg["no_deny_list"] = None                          # written null, not an absent key
    make_site(tmp_path, "lab", config=cfg, scopes=dict(SCOPE_FILES, **{"scope.deny": ""}))
    site = load_site("lab", root=tmp_path)
    assert site.no_deny_list is None and site.scope().deny == ()


def test_the_committed_example_declares_nothing_and_denies_something(monkeypatch):
    """The example site is what an operator copies: it denies its gateway, so it has no business
    carrying `no_deny_list`, and the key is documented beside it as a comment only."""
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    site = load_site("example")
    assert site.no_deny_list is None and len(site.scope().deny) == 1
    text = (REPO / "sites" / "example" / "site.yml").read_text(encoding="utf-8")
    assert "\nno_deny_list:" not in text                  # commented, like every optional key
    assert "no_deny_list:" in text                        # ... and documented


# --- scope hash --------------------------------------------------------------

def test_scope_sha256_stable_and_scope_sensitive(tmp_path):
    d = make_site(tmp_path, "lab")
    first = scope_sha256(d)
    assert scope_sha256(d) == first and len(first) == 64
    (d / "site.yml").write_text("# touched\n" + (d / "site.yml").read_text())
    assert scope_sha256(d) == first
    fragile = d / "scope.fragile"
    fragile.write_bytes(fragile.read_bytes().replace(b"50", b"51"))
    assert scope_sha256(d) != first


def test_scope_sha256_distinguishes_swapped_files(tmp_path):
    a = make_site(tmp_path / "a", "lab")
    b = make_site(tmp_path / "b", "lab",
                  scopes={"scope.allow": SCOPE_FILES["scope.deny"],
                          "scope.deny": SCOPE_FILES["scope.allow"],
                          "scope.fragile": SCOPE_FILES["scope.fragile"]})
    assert scope_sha256(a) != scope_sha256(b)


def _legacy_hash(site_dir: Path) -> str:
    """The §8b formula as a 6-line copy written here on purpose: a site with no scope.hosts must
    hash byte-identically to today, so this file checks that against the formula, not itself."""
    h = hashlib.sha256()
    for fname in ("scope.allow", "scope.deny", "scope.fragile"):
        h.update(fname.encode("utf-8"))
        h.update(b"\n")
        h.update((site_dir / fname).read_bytes())
    return h.hexdigest()


def test_a_site_without_scope_hosts_hashes_exactly_as_before(tmp_path):
    d = make_site(tmp_path, "lab")
    assert scope_sha256(d) == _legacy_hash(d)
    # pinned literal: the committed example site's hash under today's code, so an engagement
    # already approved against it stays valid (Controller steps: paste the 64 hex digits)
    assert scope_sha256(REPO / "sites" / "example") == "befeb92a2962aa9bcb3b7fd367bd1ba94dd840b423feef148a0a4627293f86b2"


def test_scope_hosts_joins_the_hash_only_when_it_exists(tmp_path):
    d = make_site(tmp_path, "lab")
    first = scope_sha256(d)
    hosts = d / HOSTS_FILE
    hosts.write_text("# one comment line\n", encoding="utf-8")
    with_hosts = scope_sha256(d)
    assert with_hosts != first
    hosts.write_text("# one comment line\n", encoding="utf-8")    # same bytes, same hash
    assert scope_sha256(d) == with_hosts


def test_a_bad_scope_hosts_line_is_a_site_load_error(tmp_path):
    make_site(tmp_path, "lab",
              scopes=dict(SCOPE_FILES, **{HOSTS_FILE: "not a host\n"}))
    with pytest.raises(SiteError, match=r"scope\.hosts:1:"):
        load_site("lab", root=tmp_path)


def test_a_site_whose_scope_hosts_wildcard_is_a_public_suffix_does_not_load(tmp_path):
    """NEXT 90(b): the load gate is site.py's validation, so every command that loads this site
    fails on one line naming the file and the line, before anything is scanned."""
    make_site(tmp_path, "lab", scopes=dict(SCOPE_FILES, **{HOSTS_FILE: "*.co.uk\n"}))
    with pytest.raises(SiteError, match=r"scope\.hosts:1:.*co\.uk is a public suffix"):
        load_site("lab", root=tmp_path)


def test_a_site_with_exact_hosts_and_a_private_wildcard_loads(tmp_path):
    make_site(tmp_path, "lab", scopes=dict(SCOPE_FILES, **{HOSTS_FILE: "example.co.uk\n*.example.com\n"}))
    site = load_site("lab", root=tmp_path)
    assert [p.text for p in site.host_patterns()] == ["example.co.uk", "*.example.com"]


def test_a_site_with_a_wildcard_fails_closed_when_the_list_is_unusable(tmp_path, monkeypatch):
    from scanengine import publicsuffix
    monkeypatch.setattr(publicsuffix, "PSL", tmp_path / "gone.dat")
    publicsuffix._rules.cache_clear()
    make_site(tmp_path, "lab", scopes=dict(SCOPE_FILES, **{HOSTS_FILE: "*.example.com\n"}))
    with pytest.raises(SiteError, match="public suffix list"):
        load_site("lab", root=tmp_path)


def test_a_site_without_a_wildcard_loads_when_the_list_is_unusable(tmp_path, monkeypatch):
    from scanengine import publicsuffix
    monkeypatch.setattr(publicsuffix, "PSL", tmp_path / "gone.dat")
    publicsuffix._rules.cache_clear()
    make_site(tmp_path, "lab", scopes=dict(SCOPE_FILES, **{HOSTS_FILE: "app.example.com\n"}))
    assert load_site("lab", root=tmp_path).host_patterns()[0].text == "app.example.com"


# --- timezone and sites dir --------------------------------------------------

def test_tz_label_uses_site_timezone(tmp_path):
    make_site(tmp_path, "lab", config=site_config("lab", timezone="Asia/Kolkata"))
    site = load_site("lab", root=tmp_path)
    assert site.tz_label(datetime(2026, 11, 12, 9, 0, tzinfo=timezone.utc)) == "IST"


def test_sites_dir_follows_env(monkeypatch, tmp_path):
    monkeypatch.setenv("SCAN_SITES_DIR", str(tmp_path / "sites"))
    assert sites_dir() == tmp_path / "sites"
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    assert sites_dir() == REPO / "sites"


# --- analyst endpoint (M4b): per site, never a default host -------------------------------------

def test_a_site_without_an_analyst_block_has_no_analyst(tmp_path):
    make_site(tmp_path)
    assert load_site("lab", root=tmp_path).analyst is None


def test_an_analyst_block_is_loaded_with_its_key_file_expanded(tmp_path):
    make_site(tmp_path, config=site_config(analyst={
        "url": "http://198.51.100.20:8888/v1", "model": "some/model",
        "api_key_file": "~/.config/analyst-key"}))
    a = load_site("lab", root=tmp_path).analyst
    assert (a.url, a.model) == ("http://198.51.100.20:8888/v1", "some/model")
    assert a.api_key_file == Path.home() / ".config" / "analyst-key"


@pytest.mark.parametrize("block", [
    "not-a-mapping", {"model": "m"}, {"url": "http://198.51.100.20/v1"},
    {"url": "file:///etc/passwd", "model": "m"}, {"url": "ftp://198.51.100.20/", "model": "m"},
    {"url": "http://198.51.100.20/v1", "model": ""}])
def test_a_bad_analyst_block_is_a_site_error(tmp_path, block):
    make_site(tmp_path, config=site_config(analyst=block))
    with pytest.raises(SiteError, match="analyst"):
        load_site("lab", root=tmp_path)


# --- extra ports (the optional `ports:` block) --------------------------------------------------

# the eight extra HTTP/HTTPS proxy ports a common CDN publishes, plus 8880: config/ports.yml's one
# preset, pinned here so a site naming `cdn` cannot quietly be given a different list
CDN_PORTS = (2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8880)


def load_extra(root, extra) -> tuple:
    """A site whose `ports:` block asks for `extra`, loaded, returning the ports it came to."""
    make_site(root, "lab", config=site_config("lab", ports={"extra": extra}))
    return load_site("lab", root=root).ports_extra()


def refuse_ports(root, block) -> str:
    """A site whose `ports:` block is `block`: the one-line refusal loading it must raise."""
    make_site(root, "lab", config=site_config("lab", ports=block))
    with pytest.raises(SiteError) as got:
        load_site("lab", root=root)
    return str(got.value)


def test_a_site_without_a_ports_block_has_no_extra_ports(tmp_path):
    """Every site written today scans exactly the ports it scans now."""
    make_site(tmp_path, "lab")
    assert load_site("lab", root=tmp_path).ports_extra() == ()


def test_the_cdn_preset_is_the_nine_proxy_ports(tmp_path):
    """The list a site may name lives in config/ports.yml, not in code; that file is the only
    place presets come from — there is no site-local port file beside site.yml."""
    assert load_extra(tmp_path, "cdn") == CDN_PORTS


def test_a_plain_extra_list_is_sorted_and_deduped(tmp_path):
    assert load_extra(tmp_path, [8880, 2052, 8880]) == (2052, 8880)


def test_an_unknown_preset_is_a_site_error_naming_the_known_ones(tmp_path):
    got = refuse_ports(tmp_path, {"extra": "proxy"})
    assert "ports.extra" in got and "cdn" in got       # the message says what the config does have
    assert len(got.splitlines()) == 1                  # one line, like every other site refusal
    assert "ports.extra" in refuse_ports(tmp_path / "b", {"extra": 80})   # not a list, not a name


def test_a_zero_port_is_a_site_error(tmp_path):
    assert "ports.extra" in refuse_ports(tmp_path, {"extra": [80, 0]})


def test_a_port_above_65535_is_a_site_error(tmp_path):
    assert "ports.extra" in refuse_ports(tmp_path, {"extra": [65536]})


@pytest.mark.parametrize("extra", [["80"], [True]])    # a numeric string and a bool are not ports
def test_a_non_integer_entry_is_a_site_error(tmp_path, extra):
    assert "ports.extra" in refuse_ports(tmp_path, {"extra": extra})


def test_an_empty_extra_list_is_a_site_error(tmp_path):
    assert "ports.extra" in refuse_ports(tmp_path, {"extra": []})


def test_an_unknown_key_in_ports_is_a_site_error(tmp_path):
    """`ports:` is read by hand like `vulns:`: a key the product does not know is a typo, and the
    run would otherwise have scanned the ordinary ports and said nothing about the one asked for."""
    assert "ports" in refuse_ports(tmp_path, {"extra": "cdn", "top": 100})


def test_a_mapping_for_extra_is_a_site_error(tmp_path):
    assert "ports.extra" in refuse_ports(tmp_path, {"extra": {"preset": "cdn"}})


# --- intensity ---------------------------------------------------------------

def test_site_intensity_defaults_when_omitted(tmp_path):
    make_site(tmp_path, "lab")
    assert load_site("lab", root=tmp_path).intensity == DEFAULT_INTENSITY


def test_site_intensity_is_loaded(tmp_path):
    make_site(tmp_path, "lab",
              config=site_config("lab", intensity={"web_rps": 80, "web_concurrency": 20}))
    assert load_site("lab", root=tmp_path).intensity == Intensity(80, 20, preset="scale")


def test_site_intensity_partial_leaves_the_rest_to_the_preset(tmp_path):
    make_site(tmp_path, "lab", config=site_config("lab", intensity={"web_rps": 80}))
    assert load_site("lab", root=tmp_path).intensity == Intensity(80, preset="scale")      # None = the preset's value


def test_site_intensity_rejects_bad_values(tmp_path):
    make_site(tmp_path, "lab", config=site_config("lab", intensity={"web_rps": 0, "web_concurrency": 10}))
    with pytest.raises(SiteError, match="positive integer"):
        load_site("lab", root=tmp_path)


def test_site_intensity_tls_and_port_rate_are_loaded(tmp_path):
    """The two optional caps (audit 5 adds port_rate, naabu's packets/s): absent means the product
    default, and an unknown key next to them is still a load error."""
    make_site(tmp_path, "lab", config=site_config("lab", intensity={"tls_parallel": 2,
                                                                    "port_rate": 120}))
    assert load_site("lab", root=tmp_path).intensity == Intensity(None, None, 2, 120, preset="scale")
    make_site(tmp_path, "lab2", config=site_config("lab2", intensity={"port_rates": 120}))
    with pytest.raises(SiteError, match="port_rates: unknown key"):
        load_site("lab2", root=tmp_path)


def test_example_site_uses_default_intensity(monkeypatch):
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    assert load_site("example").intensity == DEFAULT_INTENSITY


# --- siem.host: an address or a hostname, never an ssh option (M1) ---------------------------------

@pytest.mark.parametrize("host", [
    "-oProxyCommand=id", "-V", "-v.example.com",              # option-shaped: ssh would parse them
    "siem-reader@-oProxyCommand=id", "-user@198.51.100.9",     # ... behind a user part too
    "host name", "198.51.100.9 ", "wazuh\tlab",               # whitespace
    "wazuh;id", "$(id).example", "wazuh`id`", "a/b.example",  # shell and path metacharacters
    "a..b", ".wazuh.example", "trailing.dot.", "bad_label.example", "a.-b.example", "a-.example",
    "256.1.1.1", "198.51.100", "2001:db8::1", "@198.51.100.9", "a@b@198.51.100.9",
    "x" * 64 + ".example"])
def test_a_siem_host_that_is_not_an_address_or_a_hostname_is_refused(tmp_path, host):
    make_site(tmp_path, "lab", config=site_config("lab", siem=wazuh_siem(tmp_path, host=host)))
    with pytest.raises(SiteError, match=r"site\.yml: siem\.host"):
        load_site("lab", root=tmp_path)


@pytest.mark.parametrize("host", ["198.51.100.9", "wazuh.lab.example", "wazuh-mgr", "Wazuh.Lab.Example",
                                  "siem-reader@198.51.100.9", "siem_reader@siem.lab.example"])
def test_a_siem_host_that_is_an_ipv4_address_or_a_hostname_loads(tmp_path, host):
    make_site(tmp_path, "lab", config=site_config("lab", siem=wazuh_siem(tmp_path, host=host)))
    assert load_site("lab", root=tmp_path).siem_host == host
