"""site.yml `cred:` (M6b-win): the one service account this site is logged into its hosts as, and
the rule that only a person can put its secret where this loads it from.

Three pieces, in the order a load meets them. `creds.parse_cred` checks the block's SHAPE and
nothing else, and every refusal names site.yml and the field. The WHERE rules — not inside the repo,
not inside the runs root, a real owner-only file of at most 4096 bytes — are applied by `load_site`
beside the SIEM `credential_file` check, through `creds.check_secret_file`, which only ever stats.
`creds.read_one_line` is the one function in the product that reads the secret bytes, which is why
the planted secret can be grepped out of every repr and every error message here. A site with no
`cred:` block loads exactly as it did before this key existed.
"""
import os
import subprocess
import sys
from dataclasses import fields
from pathlib import Path

import pytest

from scanengine import site
from scanengine.creds import CredError, SiteCreds, check_secret_file, parse_cred, read_one_line
from scanengine.site import Site, SiteError, load_site
from test_site import make_site, site_config

REPO = Path(__file__).resolve().parents[1]
SECRET = "S3cret-planted-pw"          # pragma: allowlist secret (the planted secret, exactly)
USER, DOMAIN = "scan-svc", "CORPX"
WHERE = "sites/lab/site.yml"          # the `where` every direct parse_cred call passes


def plant_secret(root: Path, name="win-cred", body: bytes | None = None, mode=0o600) -> Path:
    """The one-line secret file only a person creates, written at the mode the check wants."""
    p = Path(root) / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(SECRET.encode() + b"\n" if body is None else body)
    os.chmod(p, mode)
    return p


def cred_block(path, **over) -> dict:
    """`path` is positional and deliberately NOT named `secret_file`: an override may say
    `secret_file=None` (the key is absent), which would collide with a parameter of that name."""
    block = {"user": USER, "domain": DOMAIN, "secret_file": str(path)}
    block.update(over)
    for key in [k for k, v in block.items() if v is None]:        # None = the key is absent
        block.pop(key)
    return block


def fake_repo(monkeypatch, tmp_path) -> Path:
    """A repository that is not this checkout: the loader's forbidden-root tuple is patched (main
    reads `SECRET_FORBIDDEN_ROOTS` at call time, as it did for cloud secret files), and REPO_ROOT is
    patched too so the default runs root lands under the fake repo."""
    repo = tmp_path / "repo"
    (repo / "runs").mkdir(parents=True)
    monkeypatch.setattr(site, "REPO_ROOT", repo)
    monkeypatch.setattr(site, "SECRET_FORBIDDEN_ROOTS", (repo,))
    monkeypatch.delenv("SCAN_RUNS_DIR", raising=False)
    return repo


def load_with_cred(root: Path, block):
    """A lab site whose site.yml carries `cred: <block>`; block None writes no block at all."""
    cfg = site_config("lab")
    if block is not None:
        cfg["cred"] = block
    make_site(root, "lab", config=cfg)
    return load_site("lab", root=root)


# --- the block, parsed -----------------------------------------------------------

def test_a_full_block_parses_to_site_creds(tmp_path):
    p = plant_secret(tmp_path / "secrets")
    creds = parse_cred(cred_block(p), WHERE)
    assert creds == SiteCreds(user=USER, domain=DOMAIN, secret_file=p)


def test_a_block_with_no_domain_is_a_local_account(tmp_path):
    creds = parse_cred(cred_block(plant_secret(tmp_path / "secrets"), domain=None), WHERE)
    assert creds.domain is None and creds.user == USER


def test_a_64_character_user_is_the_longest_still_accepted(tmp_path):
    assert parse_cred(cred_block(plant_secret(tmp_path / "secrets"), user="u" * 64),
                      WHERE).user == "u" * 64


def test_a_non_mapping_block_is_a_cred_error(tmp_path):
    with pytest.raises(CredError, match=WHERE):
        parse_cred(f"{USER}@{DOMAIN}", WHERE)


@pytest.mark.parametrize("field, over", [
    ("password", {"password": "plaintext"}),           # pragma: allowlist secret (an unknown key names itself)
    ("user", {"user": None}),                          # missing
    ("user", {"user": ""}),                            # empty
    ("user", {"user": "a b"}),                         # a space is not a username
    ("user", {"user": "u" * 65}),                      # one over the cap
    ("domain", {"domain": "a/b"}),                     # a domain holds no slash
    ("secret_file", {"secret_file": None}),
])
def test_parse_cred_refusals_name_the_field_and_the_file(tmp_path, field, over):
    block = cred_block(plant_secret(tmp_path / "secrets"), **over)
    with pytest.raises(CredError) as got:
        parse_cred(block, WHERE)
    says = str(got.value)
    assert field in says and WHERE in says


def test_a_refusal_never_quotes_a_secret(tmp_path):
    """`password: <the secret>` in site.yml is a shape mistake; naming it must not echo it."""
    block = cred_block(plant_secret(tmp_path / "secrets"), password=SECRET)
    with pytest.raises(CredError) as got:
        parse_cred(block, WHERE)
    assert SECRET not in str(got.value)


def test_a_relative_secret_file_is_refused(tmp_path):
    """A relative path is read against whatever the cwd is at read time, so it can leave every
    forbidden root between the load and the read (NEXT 464a m4; NEXT 623a minor 1)."""
    with pytest.raises(CredError, match="cred.secret_file must be an absolute path"):
        parse_cred(cred_block("win-cred"), WHERE)


def test_a_value_pasted_where_a_key_belongs_is_never_echoed(tmp_path):
    """The key would be the value in `an unknown key(s) …`; only a plain setting name is quoted
    (NEXT 464a m8, NEXT 623a minor 2)."""
    block = cred_block(plant_secret(tmp_path / "secrets"), **{"Pw-planted-1": SECRET})
    with pytest.raises(CredError) as got:
        parse_cred(block, WHERE)
    says = str(got.value)
    assert "an unknown key" in says                       # the fixed phrase, ...
    assert "Pw-planted-1" not in says and SECRET not in says   # ... and neither text nor value


@pytest.mark.parametrize("over, field", [
    ({"user": "--version"}, "cred.user"),                 # an argument, not an account
    ({"user": "-scan"}, "cred.user"),
    ({"domain": "-CORPX"}, "cred.domain"),
    ({"domain": "--version"}, "cred.domain"),
])
def test_a_name_starting_with_a_dash_is_refused(tmp_path, over, field):
    """`--version` as a user must never reach a command line that would read it as a flag
    (NEXT 623a nit 1)."""
    with pytest.raises(CredError) as got:
        parse_cred(cred_block(plant_secret(tmp_path / "secrets"), **over), WHERE)
    assert field in str(got.value)


def test_creds_error_is_a_value_error():
    assert issubclass(CredError, ValueError)


def test_creds_sits_before_retention_and_defaults_to_none():
    """main keeps `retention` last (test_site_retention pins it); `creds` is the field just above
    it, defaulted, so a positional Site(...) written before this key still loads."""
    assert fields(Site)[-2].name == "creds" and fields(Site)[-2].default is None
    assert fields(Site)[-1].name == "retention"


# --- reprs, and the secret's only two homes --------------------------------------

def test_creds_repr_names_the_path_and_never_the_bytes(tmp_path):
    p = plant_secret(tmp_path / "secrets")
    creds = parse_cred(cred_block(p), WHERE)
    assert SECRET not in repr(creds)
    assert USER in repr(creds) and p.name in repr(creds)


def test_a_site_repr_carries_no_secret_bytes(tmp_path, monkeypatch):
    fake_repo(monkeypatch, tmp_path)
    p = plant_secret(tmp_path / "secrets")
    loaded = load_with_cred(tmp_path / "sites", cred_block(p))
    assert SECRET not in repr(loaded)
    assert SECRET not in str(loaded.creds)


# --- where the secret file may live: load_site's rules ----------------------------

def test_a_secret_file_inside_the_repo_is_refused(tmp_path, monkeypatch):
    repo = fake_repo(monkeypatch, tmp_path)
    p = plant_secret(repo / "secrets")            # a 0600 file, so only its place is wrong
    with pytest.raises(SiteError, match="secret_file") as got:
        load_with_cred(tmp_path / "sites", cred_block(p))
    assert "repo" in str(got.value).lower()


def test_a_secret_file_inside_the_runs_root_is_refused(tmp_path, monkeypatch):
    """Runs hold captured network data and are purged; a secret sitting in them leaks the same way."""
    fake_repo(monkeypatch, tmp_path)
    runs = tmp_path / "runs"
    monkeypatch.setenv("SCAN_RUNS_DIR", str(runs.resolve()))
    p = plant_secret(runs)
    with pytest.raises(SiteError, match="secret_file") as got:
        load_with_cred(tmp_path / "sites", cred_block(p))
    assert "runs" in str(got.value).lower()


def test_a_secret_symlink_into_the_repo_is_refused(tmp_path, monkeypatch):
    """A symlink is the repo path wearing another name: resolve() before deciding where it lives."""
    repo = fake_repo(monkeypatch, tmp_path)
    target = plant_secret(repo / "secrets", name="planted")
    link = tmp_path / "outside" / "win-cred"        # outside the repo, pointing into it
    link.parent.mkdir()
    link.symlink_to(target)
    with pytest.raises(SiteError, match="secret_file"):
        load_with_cred(tmp_path / "sites", cred_block(link))


def test_the_shape_rules_refuse_through_load_site_too(tmp_path, monkeypatch):
    """A bad `cred:` block is a site.yml load error, like coverage: and retention:."""
    fake_repo(monkeypatch, tmp_path)
    block = cred_block(plant_secret(tmp_path / "secrets"))
    block["domain"] = "a/b"
    with pytest.raises(ValueError, match="domain"):
        load_with_cred(tmp_path / "sites", block)


# --- check_secret_file: a stat, never a read -------------------------------------

@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_check_secret_file_accepts_owner_only(tmp_path, mode):
    check_secret_file(plant_secret(tmp_path / "secrets", mode=mode), WHERE)   # no raise


@pytest.mark.parametrize("mode", [0o640, 0o604])
def test_check_secret_file_refuses_a_group_or_other_readable_file(tmp_path, mode):
    with pytest.raises(CredError) as got:
        check_secret_file(plant_secret(tmp_path / "secrets", mode=mode), WHERE)
    assert WHERE in str(got.value)


def test_check_secret_file_refuses_a_directory(tmp_path):
    d = tmp_path / "creds"
    d.mkdir()
    os.chmod(d, 0o700)                            # the mode is fine: only its type is not
    with pytest.raises(CredError):
        check_secret_file(d, WHERE)


def test_check_secret_file_refuses_a_symlink_even_to_a_good_file(tmp_path):
    good = plant_secret(tmp_path / "secrets", name="real")
    link = tmp_path / "win-cred"
    link.symlink_to(good)
    with pytest.raises(CredError):
        check_secret_file(link, WHERE)


def test_check_secret_file_refuses_a_missing_file(tmp_path):
    with pytest.raises(CredError):
        check_secret_file(tmp_path / "secrets" / "win-cred", WHERE)


def test_check_secret_file_refuses_a_file_too_large_to_be_one_password(tmp_path):
    with pytest.raises(CredError):
        check_secret_file(plant_secret(tmp_path / "secrets", body=b"x" * 5000), WHERE)


def test_check_secret_file_reads_no_body(tmp_path):
    """Bytes no text reader would take: a check that opened and decoded the file would fail here."""
    check_secret_file(plant_secret(tmp_path / "secrets", body=b"\xff\xfe\x00\x01junk"), WHERE)


# --- the one reader of the secret bytes ------------------------------------------

@pytest.mark.parametrize("body, want", [(b"pw\n", "pw"), (b"pw\r\n", "pw"), (b"pw", "pw")])
def test_read_one_line_returns_the_password_alone(tmp_path, body, want):
    assert read_one_line(plant_secret(tmp_path / "secrets", body=body)) == want


def test_read_one_line_returns_the_planted_secret(tmp_path):
    assert read_one_line(plant_secret(tmp_path / "secrets")) == SECRET


@pytest.mark.parametrize("body", [b"", b"\n", b"\n\n", b"a\nb\n"])
def test_read_one_line_refuses_anything_that_is_not_one_line(tmp_path, body):
    with pytest.raises(CredError, match="must hold exactly one line") as got:
        read_one_line(plant_secret(tmp_path / "secrets", body=body))
    words = str(got.value).split()               # the file's bytes are not in the message
    assert "a" not in words and "b" not in words


def test_read_one_line_refuses_a_nul_byte(tmp_path):
    """Popen refuses an argv with an embedded NUL, but only after the guard wrote the ALLOWED line
    (NEXT 623a nit 4)."""
    with pytest.raises(CredError, match="without a NUL byte") as got:
        read_one_line(plant_secret(tmp_path / "secrets", body=b"pw\x00x\n"))
    assert "pw" not in str(got.value)


# --- a site with and without the block -------------------------------------------

def test_load_site_reads_the_block(tmp_path, monkeypatch):
    fake_repo(monkeypatch, tmp_path)
    p = plant_secret(tmp_path / "secrets")
    creds = load_with_cred(tmp_path / "sites", cred_block(p)).creds
    assert creds.user == USER and creds.domain == DOMAIN
    assert creds.secret_file.resolve() == p.resolve()


def test_a_site_without_the_block_loads_exactly_as_today(tmp_path, monkeypatch):
    fake_repo(monkeypatch, tmp_path)
    assert load_with_cred(tmp_path / "sites", None).creds is None


# --- no import cycle --------------------------------------------------------------

NO_SITE = ("import sys; import scanengine.creds;"
           "print('scanengine.site' in sys.modules)")


def test_creds_imports_nothing_from_site():
    """parse_cred and check_secret_file sit under site.py, which calls them; importing creds in a
    clean interpreter must not drag the loader in behind it."""
    got = subprocess.run([sys.executable, "-c", NO_SITE], cwd=REPO, capture_output=True,
                         text=True, env=dict(os.environ, PYTHONPATH=str(REPO)))
    assert got.returncode == 0, got.stderr
    assert got.stdout.splitlines()[0] == "False"
