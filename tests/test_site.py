"""Site loading: sites/<site>/site.yml + scope files, and the committed example site."""
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from scanengine import exceptions
from scanengine.intensity import DEFAULT_INTENSITY, Intensity
from scanengine.site import SiteError, load_site, scope_sha256, sites_dir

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


def wazuh_siem(root: Path, host="siem-user@198.51.100.9", cred=None) -> dict:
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
    assert site.siem_host == "siem-user@198.51.100.9"
    assert site.credential_file.resolve() == (tmp_path / "secrets" / "ssh-pass").resolve()
    home_ctx = Path.home() / ".assistant" / "known-context.md"
    assert site.baseline_file in (home_ctx, home_ctx.resolve())
    assert site.timezone == "UTC" and site.tz().key == "UTC"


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


# --- intensity ---------------------------------------------------------------

def test_site_intensity_defaults_when_omitted(tmp_path):
    make_site(tmp_path, "lab")
    assert load_site("lab", root=tmp_path).intensity == DEFAULT_INTENSITY


def test_site_intensity_is_loaded(tmp_path):
    make_site(tmp_path, "lab",
              config=site_config("lab", intensity={"web_rps": 80, "web_concurrency": 20}))
    assert load_site("lab", root=tmp_path).intensity == Intensity(80, 20)


def test_site_intensity_partial_uses_defaults(tmp_path):
    make_site(tmp_path, "lab", config=site_config("lab", intensity={"web_rps": 80}))
    assert load_site("lab", root=tmp_path).intensity == Intensity(80, 10)


def test_site_intensity_rejects_bad_values(tmp_path):
    make_site(tmp_path, "lab", config=site_config("lab", intensity={"web_rps": 0, "web_concurrency": 10}))
    with pytest.raises(SiteError, match="positive integer"):
        load_site("lab", root=tmp_path)


def test_site_intensity_tls_and_port_rate_are_loaded(tmp_path):
    """The two optional caps (audit 5 adds port_rate, naabu's packets/s): absent means the product
    default, and an unknown key next to them is still a load error."""
    make_site(tmp_path, "lab", config=site_config("lab", intensity={"tls_parallel": 2,
                                                                    "port_rate": 120}))
    assert load_site("lab", root=tmp_path).intensity == Intensity(50, 10, 2, 120)
    make_site(tmp_path, "lab2", config=site_config("lab2", intensity={"port_rates": 120}))
    with pytest.raises(SiteError, match="port_rates: unknown key"):
        load_site("lab2", root=tmp_path)


def test_example_site_uses_default_intensity(monkeypatch):
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    assert load_site("example").intensity == DEFAULT_INTENSITY
