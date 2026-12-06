"""NEXT 464a round 1: the safety review's must-fix list, one test each.

Every test here names the finding it pins (M1, m1-m9 of reviews-verbatim/next464a-safety-dee1bc1a.md).
The acceptance file (test_next464a_acceptance.py) is reviewer-written and not edited. Fake values
only: the AWS documentation example key, made-up 12-digit ids, RFC 5737 ranges and RFC 2606 names.
No network, no process start, no real credential file, no real sites/ or runs/ tree.
"""
import logging
import os
import traceback
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

from scanengine import cloudgate
from scanengine import creds as creds_mod
from scanengine import site as site_mod
from scanengine.engagement import EngagementError, checksum as doc_checksum, load_engagement
from scanengine.site import SECRET_FORBIDDEN_ROOTS, SiteError, load_site, scope_sha256

EID = "2026-12-cloud"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
ACCT_OK = "135792468024"          # never moto's default 123456789012
ACCT_DENIED = "210987654321"
KEY_ID = "AKIAIOSFODNN7EXAMPLE"  # pragma: allowlist secret
CANARY = "464a-r1-CANARY-never-printed"
TOKEN_TAIL = "IQoJb3JpZ2luX2VjR0lURVNUQ0FOQVJZ"  # pragma: allowlist secret (base64 chars)
GOOD_CREDS = (f"[audit]\n"
              f"aws_access_key_id = {KEY_ID}\n"
              f"aws_secret_access_key = fake-464a-r1-secret\n")  # pragma: allowlist secret

SITE_CFG = {"name": "lab", "display_name": "Lab Org", "timezone": "UTC", "siem": {"type": "none"},
            "nuclei_templates": "~/nuclei-templates",
            "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
SCOPES = {"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.250/32\n",
          "scope.fragile": "192.0.2.50/32\n"}


# --- helpers -------------------------------------------------------------------------------------------------------

def _site(root: Path, cloud_yaml: str = "", name: str = "lab") -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "site.yml").write_text(yaml.safe_dump(SITE_CFG) + cloud_yaml, encoding="utf-8")
    for fname, text in SCOPES.items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


def _secret(dirpath: Path, name: str, text: str = GOOD_CREDS, mode: int = 0o600) -> Path:
    dirpath.mkdir(mode=0o700, parents=True, exist_ok=True)
    p = dirpath / name
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p


def _cred_yaml(path: Path, extra: str = "") -> str:
    return f'cloud_cred:\n  aws:\n    credentials_file: "{path}"\n' + extra


def _deny_yaml(accounts) -> str:
    return "cloud_deny:\n  aws: [" + ", ".join(f'"{a}"' for a in accounts) + "]\n"


def _cloud(accounts, regions=("ap-south-1",)) -> dict:
    return {"aws": {"accounts": list(accounts), "regions": list(regions)}}


def _approve(root: Path, cloud: dict, name: str = "lab"):
    """Load the site, write an engagement approved against its scope hash as it stands, load it."""
    site = load_site(name, root=root)
    doc = {"id": EID, "site": name,
           "approver": {"name": "Ada Ray", "role": "CISO", "email": "ada@example.com"},
           "approved_on": date(2026, 12, 1),
           "window": {"start": "2026-12-01T09:00:00+05:30", "end": "2026-12-31T19:00:00+05:30"},
           "ranges": ["192.0.2.0/25"], "profiles": ["quick"],
           "scope_sha256": scope_sha256(site.dir), "cloud": cloud}
    doc["checksum"] = doc_checksum(doc, EID, name)
    d = site.dir / "engagements"
    d.mkdir(exist_ok=True)
    (d / f"{EID}.yml").write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return site, load_engagement(site, EID)


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    (tmp_path / "runs").mkdir()
    return tmp_path


# --- M1: the credentials parser never echoes file text ---------------------------------------------

def _read(path: Path) -> cloudgate.CloudRefusal:
    with pytest.raises(cloudgate.CloudRefusal) as info:
        cloudgate.read_aws_credentials(path)
    return info.value


@pytest.mark.parametrize("shape", ["key", "continuation", "bare"])
def test_a_secret_shaped_line_in_a_credentials_file_is_never_quoted(tmp_path, caplog, shape):
    """M1: the parser named the 'key' of any X = Y line, so a secret used as a key (2a), a wrapped
    continuation line (2b/2c) or a bare token ending `=` (2d) reached the exception. A key is named
    only when it is on the fixed AWS setting list; any other line is refused by its number."""
    caplog.set_level(logging.DEBUG)
    sec = tmp_path / "secrets"
    if shape == "key":
        text, leaked = f"[audit]\n{KEY_ID} = {CANARY}\n", KEY_ID
    elif shape == "continuation":
        text = GOOD_CREDS + f"aws_session_token = {TOKEN_TAIL}\n    {TOKEN_TAIL}==\n"
        leaked = TOKEN_TAIL
    else:
        text, leaked = f"[audit]\n{TOKEN_TAIL}=\n", TOKEN_TAIL
    exc = _read(_secret(sec, f"{shape}.ini", text))
    assert "unrecognised line" in str(exc), f"{shape}: {exc}"
    assert exc.code == "credentials_shape"
    texts = [str(exc), repr(exc), "".join(traceback.format_exception(exc)), caplog.text]
    for t in texts:
        assert leaked not in t, f"{shape}: a secret-shaped line was echoed: {t!r}"
        assert CANARY not in t


def test_a_known_aws_setting_is_still_named_and_a_repeated_key_is_named(tmp_path):
    """Control for M1: a key ON the fixed list is named (the acceptance test needs it), and so is a
    duplicate of an allowed key."""
    sec = tmp_path / "secrets"
    exc = _read(_secret(sec, "extra.ini", GOOD_CREDS + "credential_process = /bin/echo x\n"))
    assert "credential_process" in str(exc)
    exc = _read(_secret(sec, "dup.ini", GOOD_CREDS + f"aws_access_key_id = {KEY_ID}\n"))
    assert "aws_access_key_id" in str(exc)


# --- m1: a cloud* key in any other letter case is refused -------------------------------------------

@pytest.mark.parametrize("key", ["Cloud_deny", "CLOUD_DENY", "Cloud", "cloud_DENY", "Cloud_Cred"])
def test_a_cloud_key_in_another_letter_case_is_refused_not_ignored(tmp_path, key):
    """m1: `str(k).startswith("cloud")` let `Cloud_deny`/`CLOUD_DENY` pass silently, so the deny was
    not applied. Any case but the exact key is an unknown key, refused at load (P9)."""
    root = tmp_path / "sites"
    _site(root, f'{key}:\n  aws: ["{ACCT_DENIED}"]\n')
    with pytest.raises(SiteError) as info:
        load_site("lab", root=root)
    assert "unknown key" in str(info.value)


# --- m2: the deny list and the staleness hash come from one read -----------------------------------

def test_the_deny_list_and_the_staleness_hash_come_from_one_read(tmp_path):
    """m2: the allowed set read site.cloud_deny from load time while the hash read site.yml now, so
    a deny removed then restored between load and check was bound by the hash but not applied.
    Probe 1d: approve with deny D; reload without it; restore D; the denied account must stay out."""
    root = tmp_path / "sites"
    key = _secret(tmp_path / "secrets", "key.ini")
    _site(root, _cred_yaml(key) + _deny_yaml([ACCT_DENIED]))
    _, eng = _approve(root, _cloud([ACCT_OK, ACCT_DENIED]))
    _site(root, _cred_yaml(key))                      # the deny removed, the site reloaded
    stale = load_site("lab", root=root)
    assert stale.cloud_deny == frozenset()
    _site(root, _cred_yaml(key) + _deny_yaml([ACCT_DENIED]))   # restored: the hash matches again
    passed = cloudgate.local_check(stale, eng, NOW)
    assert passed.accounts == frozenset({ACCT_OK}), "the deny read for the hash must be the deny applied"
    assert ACCT_DENIED not in passed.accounts


# --- m3: the forbidden roots cover what the Spark backup copies ------------------------------------

def test_default_roots_also_cover_the_spark_backup_trees():
    """m3 [pen ruling]: spark-backup.sh copies /root/Agentic-Red-Team and every /root/.assistant* tree;
    a credential file there would be backed up. The tuple must refuse them all."""
    roots = {Path(root).resolve() for root in SECRET_FORBIDDEN_ROOTS}
    assert Path("/root/Agentic-Red-Team").resolve() in roots
    for name in (".assistant", ".assistant-alt1", ".assistant-alt2"):
        assert Path("/root", name).resolve() in roots


# --- m4: a relative credentials_file is refused ----------------------------------------------------

def test_a_relative_credentials_file_is_refused_at_load(tmp_path, monkeypatch):
    """m4: a relative path was checked against the cwd at load and read against the cwd at check, so
    a chdir between them could move it into a forbidden root. It must be absolute."""
    monkeypatch.chdir(tmp_path)
    _secret(tmp_path, "key.ini")                     # a legal, present file at the cwd
    root = tmp_path / "sites"
    _site(root, 'cloud_cred:\n  aws:\n    credentials_file: "key.ini"\n')
    with pytest.raises(SiteError) as info:
        load_site("lab", root=root)
    assert "absolute path" in str(info.value)


# --- m5: a non-regular file is refused BEFORE it is opened -----------------------------------------

def test_a_fifo_is_refused_before_it_is_opened(tmp_path, monkeypatch):
    """m5: the kind check opened the path before knowing it was regular, so /dev/null and a fifo
    were opened on every load. Opening a fifo/device can block or have side effects: lstat first."""
    fifo = tmp_path / "pipe.ini"
    os.mkfifo(fifo, 0o600)
    opened = []
    real_open = os.open

    def spy(path, *args, **kwargs):
        opened.append(path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(creds_mod.os, "open", spy)
    with pytest.raises(creds_mod.CredError) as info:
        creds_mod.check_secret_file(fifo, "site.yml cloud_cred.aws.credentials_file")
    assert "not a regular file" in str(info.value)
    assert opened == [], "the fifo was opened before the kind check refused it"


# --- m6: an unreadable site.yml at check ----------------------------------------------------------

def test_an_unreadable_site_yml_does_not_change_a_plain_sites_hash(tmp_path):
    """m6 (first half): a site without a cloud section hashed as base even when site.yml could not be
    re-read; a non-UTF-8 byte made scope_sha256 raise UnicodeDecodeError instead."""
    d = _site(tmp_path / "sites")
    before = scope_sha256(d)
    (d / "site.yml").write_bytes(b"name: lab\xff\n")
    assert scope_sha256(d) == before


def test_an_unreadable_site_yml_at_check_is_a_named_refusal_for_a_cloud_site(tmp_path):
    """m6 (second half): with a cloud section, the same non-UTF-8 byte must be a named CloudRefusal,
    never a crash out of local_check."""
    root = tmp_path / "sites"
    key = _secret(tmp_path / "secrets", "key.ini")
    _site(root, _cred_yaml(key))
    site, eng = _approve(root, _cloud([ACCT_OK]))
    (site.dir / "site.yml").write_bytes(b"name: lab\xff\n")
    with pytest.raises(cloudgate.CloudRefusal) as info:
        cloudgate.local_check(site, eng, NOW)
    assert info.value.code == "approval_stale"


# --- m7: a YAML error shows line/column, never the pasted secret -----------------------------------

def test_a_yaml_error_at_load_shows_line_and_column_but_not_the_secret(tmp_path):
    """m7: a secret pasted into site.yml in INI form was partly shown in PyYAML's snippet, which
    load_site put in its SiteError and the scope page passed on. Line and column only."""
    root = tmp_path / "sites"
    d = _site(root)
    (d / "site.yml").write_text(
        (d / "site.yml").read_text(encoding="utf-8")
        + 'cloud_cred:\n  aws:\n    credentials_file: "/tmp/nowhere.ini"\n'
          f"    {CANARY}\n", encoding="utf-8")
    with pytest.raises(SiteError) as info:
        load_site("lab", root=root)
    message = str(info.value)
    assert "line " in message and "column " in message, message
    assert CANARY not in message


def test_a_yaml_error_at_check_time_shows_no_secret(tmp_path):
    """m7 (site.py:_cloud_deny_for_hash, the check-time reader): the same pasted secret must not
    reach a SiteError there either."""
    root = tmp_path / "sites"
    key = _secret(tmp_path / "secrets", "key.ini")
    _site(root, _cred_yaml(key))
    _approve(root, _cloud([ACCT_OK]))
    f = root / "lab" / "site.yml"
    f.write_text(f.read_text(encoding="utf-8")
                 + 'cloud_cred:\n  aws:\n    credentials_file: "/tmp/nowhere.ini"\n'
                   f"    {CANARY}\n", encoding="utf-8")
    with pytest.raises(SiteError) as info:
        scope_sha256(f.parent)
    assert CANARY not in str(info.value)


# --- m8: unknown-key refusals quote a key only when it is a plain setting name --------------------

def test_an_unknown_cloud_cred_key_is_not_quoted_when_it_is_not_a_plain_name(tmp_path):
    """m8: `unknown key(s) {key}` quoted a key-shaped secret planted in cloud_cred.aws. A key is
    quoted only when it matches [a-z_][a-z0-9_]{0,39}; else "an unknown key"."""
    root = tmp_path / "sites"
    key = _secret(tmp_path / "secrets", "key.ini")
    _site(root, _cred_yaml(key, extra=f'    "{KEY_ID}": "x"\n'))
    with pytest.raises(SiteError) as info:
        load_site("lab", root=root)
    assert "an unknown key" in str(info.value)
    assert KEY_ID not in str(info.value)


def test_a_plain_unknown_cloud_cred_key_is_still_quoted(tmp_path):
    """Control for m8: a normal misspelling is named, so the operator can fix it."""
    root = tmp_path / "sites"
    key = _secret(tmp_path / "secrets", "key.ini")
    _site(root, _cred_yaml(key, extra="    profile: audit\n"))
    with pytest.raises(SiteError) as info:
        load_site("lab", root=root)
    assert "profile" in str(info.value)


def test_an_unknown_engagement_key_is_not_quoted_when_it_is_not_a_plain_name():
    """m8 for the engagement block: the same rule keeps a key-shaped secret out of EngagementError."""
    doc = {"id": EID, "site": "lab",
           "approver": {"name": "Ada Ray", "role": "CISO", "email": "ada@example.com"},
           "approved_on": date(2026, 12, 1),
           "window": {"start": "2026-12-01T09:00:00+05:30", "end": "2026-12-31T19:00:00+05:30"},
           "ranges": ["192.0.2.0/25"], "profiles": ["quick"], "scope_sha256": "0" * 64,
           "cloud": {"aws": {"accounts": [ACCT_OK], "regions": ["ap-south-1"], KEY_ID: "x"}}}
    with pytest.raises(EngagementError) as info:
        doc_checksum(doc, EID, "lab")
    assert "an unknown key" in str(info.value)
    assert KEY_ID not in str(info.value)


# --- m1 round 2: a cloud site's site.yml gone, a directory or empty at check -----------------------

@pytest.mark.parametrize("shape", ["missing", "directory", "empty", "not-a-mapping"])
def test_a_cloud_sites_site_yml_gone_or_blank_at_check_is_a_named_refusal(tmp_path, shape):
    """m1 round 2 (probes G1, G2, G4 plus a non-mapping file): with required=True a site.yml that is
    missing, replaced by a directory, truncated by an in-place save or not a mapping was treated as
    "no deny" and the check carried on. It must be the named refusal, never a wider allow than the
    approval."""
    root = tmp_path / "sites"
    key = _secret(tmp_path / "secrets", "key.ini")
    _site(root, _cred_yaml(key))
    site, eng = _approve(root, _cloud([ACCT_OK, ACCT_DENIED]))
    f = site.dir / "site.yml"
    if shape == "missing":
        f.unlink()
    elif shape == "directory":
        f.unlink()
        f.mkdir()
    elif shape == "not-a-mapping":
        f.write_text("- 192.0.2.1\n", encoding="utf-8")
    else:
        f.write_text("", encoding="utf-8")
    with pytest.raises(SiteError) as info:
        site_mod.scope_sha256_with_deny(site.dir, required=True)
    assert "cannot be read now" in str(info.value)
    with pytest.raises(cloudgate.CloudRefusal) as info:
        cloudgate.local_check(site, eng, NOW)
    assert info.value.code == "approval_stale"


@pytest.mark.parametrize("shape", ["missing", "directory", "empty", "not-a-mapping"])
def test_a_plain_sites_site_yml_gone_or_blank_at_check_hashes_as_base(tmp_path, shape):
    """m1 round 2, other half: without a cloud section (required=False) the same shapes change
    nothing: no deny and the hash is exactly the base hash."""
    d = _site(tmp_path / "sites")
    before = scope_sha256(d)
    f = d / "site.yml"
    if shape == "missing":
        f.unlink()
    elif shape == "directory":
        f.unlink()
        f.mkdir()
    elif shape == "not-a-mapping":
        f.write_text("- 192.0.2.1\n", encoding="utf-8")
    else:
        f.write_text("", encoding="utf-8")
    assert site_mod.scope_sha256_with_deny(d) == (before, frozenset())
