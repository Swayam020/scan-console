"""NEXT 464a: a cloud secret file is refused under the repo, a runs root or /data/agentic.

Builder-written companion to the reviewer's acceptance tests (tests/test_next464a_acceptance.py).
Spec §3 l.45-46: the credential and external-id files live outside the repo, the runs root and
/data/agentic, the trees the Spark backup copies. The roots are the SECRET_FORBIDDEN_ROOTS constant
the pen asked to keep patchable, plus the runs root read from SCAN_RUNS_DIR at load.
Fake values only (AWS documentation example key, RFC 1918/5737 addresses).
"""
import os
from pathlib import Path

import pytest
import yaml

from scanengine import site as site_mod
from scanengine.site import REPO_ROOT, SECRET_FORBIDDEN_ROOTS, SiteError, load_site

ACCT_OK = "135792468024"
GOOD_CREDS = ("[audit]\n"
              "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"       # pragma: allowlist secret
              "aws_secret_access_key = fake-464a-secret-value\n")  # pragma: allowlist secret


def _secret(dirpath: Path, name: str, text: str = GOOD_CREDS, mode: int = 0o600) -> Path:
    dirpath.mkdir(mode=0o700, parents=True, exist_ok=True)
    p = dirpath / name
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p


def _site(root: Path, cloud_yaml: str) -> Path:
    """A minimal valid site plus raw YAML for the cloud keys, so quoting and indentation are exact.
    `root` is the sites root (load_site's `root`); the site itself is its `lab` folder."""
    d = root / "lab"
    d.mkdir(parents=True, exist_ok=True)
    cfg = {"name": "lab", "display_name": "Lab Org", "timezone": "UTC", "siem": {"type": "none"},
           "nuclei_templates": "~/nuclei-templates",
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    (d / "site.yml").write_text(yaml.safe_dump(cfg) + cloud_yaml, encoding="utf-8")
    for fname in ("scope.allow", "scope.deny", "scope.fragile"):
        (d / fname).write_text("192.0.2.0/24\n", encoding="utf-8")
    return d


def _cred(credentials_file: Path, *, extra: str = "") -> str:
    return (f'cloud_cred:\n  aws:\n    credentials_file: "{credentials_file}"\n' + extra)


def test_default_roots_cover_the_repo_and_the_backed_up_tree():
    """The constant itself names the two fixed trees; the runs root is added from the environment."""
    roots = {Path(root).resolve() for root in SECRET_FORBIDDEN_ROOTS}
    assert REPO_ROOT.resolve() in roots
    assert Path("/data/agentic").resolve() in roots


@pytest.mark.parametrize("label", ["repo", "runs", "data-agentic"])
def test_credentials_file_under_a_forbidden_root_is_refused(tmp_path, monkeypatch, label):
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    if label == "repo":
        forbidden = tmp_path / "repo"
        monkeypatch.setattr(site_mod, "SECRET_FORBIDDEN_ROOTS", (forbidden,))
    elif label == "runs":
        forbidden = tmp_path / "runs"
    else:
        forbidden = tmp_path / "data-agentic"
        monkeypatch.setattr(site_mod, "SECRET_FORBIDDEN_ROOTS", (forbidden,))
    key = _secret(forbidden / "secrets", "key.ini")
    root = _site(tmp_path / "site", _cred(key))
    exc = pytest.raises(SiteError, load_site, "lab", tmp_path / "site")
    assert "credentials_file" in str(exc.value)
    assert "must live outside" in str(exc.value)


def test_external_id_file_under_a_forbidden_root_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    forbidden = tmp_path / "repo"
    monkeypatch.setattr(site_mod, "SECRET_FORBIDDEN_ROOTS", (forbidden,))
    key = _secret(tmp_path / "secrets", "key.ini")
    ext = _secret(forbidden / "secrets", "ext.txt", "external-id\n")
    extra = (f'    role_arn: "arn:aws:iam::{ACCT_OK}:role/audit"\n'
             f'    external_id_file: "{ext}"\n')
    _site(tmp_path / "site", _cred(key, extra=extra))
    exc = pytest.raises(SiteError, load_site, "lab", tmp_path / "site")
    assert "external_id_file" in str(exc.value)
    assert "must live outside" in str(exc.value)


def test_a_secret_file_outside_every_root_still_loads(tmp_path, monkeypatch):
    """Positive control: the location rule does not refuse a properly placed 0600 file."""
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    monkeypatch.setattr(site_mod, "SECRET_FORBIDDEN_ROOTS", (tmp_path / "repo",))
    key = _secret(tmp_path / "secrets", "key.ini")
    root = _site(tmp_path / "site", _cred(key))
    loaded = load_site("lab", root=tmp_path / "site")
    assert loaded.cloud_cred is not None
    assert loaded.cloud_cred.credentials_file == key
    assert root.is_dir()


def test_a_symlinked_directory_into_a_forbidden_root_is_refused(tmp_path, monkeypatch):
    """m9: a link under a legal home that points into a forbidden tree is refused, because the rule
    resolves the whole path (the no-resolve mutant must die)."""
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    forbidden = tmp_path / "repo"
    monkeypatch.setattr(site_mod, "SECRET_FORBIDDEN_ROOTS", (forbidden,))
    _secret(forbidden / "secrets", "key.ini")
    legal = tmp_path / "legal"
    legal.mkdir()
    link = legal / "linked"
    link.symlink_to(forbidden / "secrets", target_is_directory=True)
    _site(tmp_path / "site", _cred(link / "key.ini"))
    with pytest.raises(SiteError) as info:
        load_site("lab", tmp_path / "site")
    assert "must live outside" in str(info.value)


def test_a_dot_dot_path_into_a_forbidden_root_is_refused(tmp_path, monkeypatch):
    """m9: `..` is resolved before the comparison, so a path that leaves a legal home is refused."""
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    forbidden = tmp_path / "repo"
    monkeypatch.setattr(site_mod, "SECRET_FORBIDDEN_ROOTS", (forbidden,))
    _secret(forbidden / "secrets", "key.ini")
    legal = tmp_path / "legal"
    legal.mkdir()
    _site(tmp_path / "site", _cred(legal / ".." / "repo" / "secrets" / "key.ini"))
    with pytest.raises(SiteError) as info:
        load_site("lab", tmp_path / "site")
    assert "must live outside" in str(info.value)
