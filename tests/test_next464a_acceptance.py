"""NEXT 464a acceptance tests: the cloud check's scope clause (spec §2) and credential shape/kind checks (spec §3).

Spec: docs/superpowers/specs/2026-12-05-cloud-check-design.md, r3 (next464 worktree 9b35c039). RED on main 7a09b031.
Written by a reviewer-class agent before the build (coord/WORKFLOW.md tier 2 step 2); the builder implements TO these names.

NAMES FIXED HERE (the spec names only creds.check_secret_file and the module scanengine/cloudgate.py, §3 l.36, §5 l.99):
- scanengine/creds.py: `CredError(ValueError)` and `check_secret_file(path: Path, where: str) -> None`, extracted
  verbatim from feat/m6b-win's creds.py (same signature, so m6b-win then uses this one copy: spec §3 l.35-37).
- scanengine/cloudgate.py:
    `CloudRefusal(Exception)`, carrying `.code: str` (a named refusal, never raw text: §4 l.56);
    `allowed_accounts(site, eng) -> frozenset[str]`: the engagement's aws accounts minus the site's cloud_deny; an
        empty set raises CloudRefusal (§2 l.31);
    `read_aws_credentials(path: Path) -> AwsCredentials`: the ONE reader of the credentials file's bytes (§3 l.38-40),
        attributes `.access_key_id`, `.secret_access_key`, `.session_token` (None when absent); its repr/str never show
        the secret or the token; it re-applies the check_secret_file rules to the file it opens (like read_one_line);
    `local_check(site, eng, now) -> pass record with .accounts` (§4 step 1, local, no network): approval live (window,
        scope hash), then scope (allowed set, role_arn), THEN credentials; every refusal is a CloudRefusal.
- site.yml `cloud_deny:` / `cloud_cred:` refusals are SiteError from load_site; the engagement `cloud:` block's are
  EngagementError from engagement.checksum() / load_engagement(); cloud_deny joins site.scope_sha256() (§2 l.29-30).
[J] Location (§3 l.45-46) is read as "outside the repo, the runs root and /data/agentic"; $TMPDIR is a legal home here.
Not pinned here: N2 (long-lived key = IAM user only) needs GetCallerIdentity's answer, so it is 464b's (Stubber tests).
Fake values only (AWS documentation example key, RFC 5737 ranges, RFC 2606 names). No network, no boto3/botocore.
"""
import hashlib
import logging
import os
import socket
import sys
import traceback
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from scanengine.engagement import EngagementError, load_engagement
from scanengine.engagement import checksum as doc_checksum
from scanengine.site import SiteError, load_site, scope_sha256

EID = "2026-12-cloud"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
AFTER_END = datetime(2027, 1, 5, 12, 0, tzinfo=timezone.utc)
ACCT_OK = "135792468024"          # never moto's default 123456789012 (spec §8 l.134)
ACCT_DENIED = "210987654321"
ACCT_OTHER = "246813579135"
KEY_ID = "AKIAIOSFODNN7EXAMPLE"  # pragma: allowlist secret
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY464aSECRETCANARY"  # pragma: allowlist secret
TOKEN = "IQoJb3JpZ2luX2VjEXAMPLE464aTOKENCANARY"  # pragma: allowlist secret
PLANTED = "464a-PLANTED-value-never-printed"
SCOPES = {"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.250/32\n", "scope.fragile": "192.0.2.50/32\n"}
# what a no-cloud engagement document below hashed to on main 7a09b031: the cloud block must not move it (§2 l.20)
GOLDEN_NO_CLOUD_CHECKSUM = "5bbca45e77dd03d1c31f90e3f9a958e20c70c5b8c4873c3b2a148925da10844f"

GOOD_CREDS = f"[audit]\naws_access_key_id = {KEY_ID}\naws_secret_access_key = {SECRET}\n"


# --- helpers -------------------------------------------------------------------------------------------------------

def secret_file(dirpath: Path, name: str, text: str, mode: int = 0o600) -> Path:
    dirpath.mkdir(mode=0o700, parents=True, exist_ok=True)
    p = dirpath / name
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p


def write_site(root: Path, *, cloud_yaml: str = "", name: str = "lab") -> Path:
    """A minimal valid site (test_engagement.make_site's shape) plus raw YAML for the cloud keys, so quoting is exact."""
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "UTC", "siem": {"type": "none"},
           "nuclei_templates": "~/nuclei-templates", "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    (d / "site.yml").write_text(yaml.safe_dump(cfg, allow_unicode=True) + cloud_yaml, encoding="utf-8")
    for fname, text in SCOPES.items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


def cloud_yaml(cred: Path | None, deny: list[str] | None = None, role_arn: str | None = None) -> str:
    out = ""
    if deny is not None:
        out += "cloud_deny:\n  aws: [" + ", ".join(f'"{a}"' for a in deny) + "]\n"
    if cred is not None:
        out += f'cloud_cred:\n  aws:\n    credentials_file: "{cred}"\n'
        if role_arn is not None:
            out += f'    role_arn: "{role_arn}"\n'
    return out


def eng_doc(site_name: str, scope_sha: str, cloud: dict | None) -> dict:
    doc = {"id": EID, "site": site_name,
           "approver": {"name": "Ada Ray", "role": "CISO", "email": "ada@example.com"},
           "approved_on": date(2026, 12, 1),
           "window": {"start": "2026-12-01T09:00:00+05:30", "end": "2026-12-31T19:00:00+05:30"},
           "ranges": ["192.0.2.0/25"], "profiles": ["quick"], "scope_sha256": scope_sha}
    if cloud is not None:
        doc["cloud"] = cloud
    return doc


def aws(*accounts, regions=("ap-south-1",)) -> dict:
    return {"aws": {"accounts": list(accounts), "regions": list(regions)}}


def write_eng(site_dir: Path, doc: dict, sign: bool = True) -> Path:
    doc = dict(doc)
    if sign:
        doc["checksum"] = doc_checksum(doc, EID, doc["site"])
    d = site_dir / "engagements"
    d.mkdir(exist_ok=True)
    f = d / f"{EID}.yml"
    f.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return f


def approved(root: Path, site_name: str, cloud: dict | None):
    """Load the site, write an engagement approved against its scope hash as it stands, return (site, eng)."""
    site = load_site(site_name, root=root)
    write_eng(site.dir, eng_doc(site.name, scope_sha256(site.dir), cloud))
    return site, load_engagement(site, EID)


def refused(exc_types, fn, *args):
    with pytest.raises(exc_types) as info:
        fn(*args)
    return info.value


def leak_texts(exc) -> list[str]:
    return [str(exc), repr(exc), "".join(traceback.format_exception(exc)), str(getattr(exc, "code", ""))]


def assert_no_leak(texts, *values):
    for text in texts:
        for value in values:
            assert value not in text, f"a secret value was echoed: {text!r}"


def no_network(monkeypatch):
    """§4 step 1 is local: no socket, no DNS, no botocore (the file is never handed to botocore: §3 l.38)."""
    def boom(*a, **k):
        raise AssertionError("a local 464a check touched the network")
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    for mod in ("botocore", "boto3", "botocore.session", "botocore.credentials"):
        monkeypatch.setitem(sys.modules, mod, None)


@pytest.fixture
def env(tmp_path, monkeypatch):
    """sites/, secrets/ (0700) and a runs root that holds neither."""
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    (tmp_path / "runs").mkdir()
    return tmp_path


# --- 1. scope before credentials -----------------------------------------------------------------------------------

def test_cloud_scope_deny_wins_and_out_of_scope_is_refused_before_credentials_are_read(env, monkeypatch):
    """Spec §2 l.31: allowed set = engagement accounts minus site cloud_deny; deny wins; an empty set is a refusal before
    any call. §4 l.57-58 (step 1, local, no network): a role_arn whose account is outside the allowed set, or whose
    partition is not `aws`, is refused before any call. The scope refusal comes BEFORE the credentials file is read."""
    from scanengine import cloudgate
    no_network(monkeypatch)
    good = secret_file(env / "secrets", "good.ini", GOOD_CREDS)
    # a credentials file that would itself be refused (credential_process, M3) if anything read it
    poisoned = secret_file(env / "secrets", "poisoned.ini", GOOD_CREDS + f"credential_process = /bin/echo {PLANTED}\n")

    # in scope: deny wins over the engagement's list, the rest is the allowed set, and the local check passes
    write_site(env / "a", cloud_yaml=cloud_yaml(good, deny=[ACCT_DENIED]))
    site, eng = approved(env / "a", "lab", aws(ACCT_OK, ACCT_DENIED))
    assert cloudgate.allowed_accounts(site, eng) == frozenset({ACCT_OK})
    passed = cloudgate.local_check(site, eng, NOW)
    assert passed.accounts == frozenset({ACCT_OK})
    assert_no_leak([repr(passed), str(passed)], SECRET)

    # every approved account denied: refused, and refused for scope, before the (poisoned) credentials are read
    write_site(env / "b", cloud_yaml=cloud_yaml(poisoned, deny=[ACCT_DENIED]))
    site_b, eng_b = approved(env / "b", "lab", aws(ACCT_DENIED))
    scope_refusal = refused(cloudgate.CloudRefusal, cloudgate.allowed_accounts, site_b, eng_b)
    assert isinstance(scope_refusal.code, str) and scope_refusal.code

    def read_spy(*a, **k):
        raise AssertionError("credentials read before the scope check refused")
    with monkeypatch.context() as m:
        m.setattr(cloudgate, "read_aws_credentials", read_spy)
        got = refused(cloudgate.CloudRefusal, cloudgate.local_check, site_b, eng_b, NOW)
    assert got.code == scope_refusal.code, "local_check must refuse for scope first, not for the credentials file"
    assert "credential_process" not in str(got)
    assert_no_leak(leak_texts(got), PLANTED, SECRET, KEY_ID)

    # role_arn outside the allowed set (denied, or never approved) or outside partition aws: refused before any call
    for i, arn in enumerate((f"arn:aws:iam::{ACCT_DENIED}:role/audit", f"arn:aws:iam::{ACCT_OTHER}:role/audit",
                             f"arn:aws-cn:iam::{ACCT_OK}:role/audit")):
        root = env / f"role{i}"
        write_site(root, cloud_yaml=cloud_yaml(good, deny=[ACCT_DENIED], role_arn=arn))

        def attempt():
            s, e = approved(root, "lab", aws(ACCT_OK, ACCT_DENIED))
            cloudgate.local_check(s, e, NOW)
        refused((SiteError, cloudgate.CloudRefusal), attempt)
    write_site(env / "role-ok", cloud_yaml=cloud_yaml(good, deny=[ACCT_DENIED],
                                                      role_arn=f"arn:aws:iam::{ACCT_OK}:role/audit"))
    s, e = approved(env / "role-ok", "lab", aws(ACCT_OK, ACCT_DENIED))
    assert cloudgate.local_check(s, e, NOW).accounts == frozenset({ACCT_OK})


# --- 2. strict shapes: account ids, regions, cloud* keys, cloud_cred -----------------------------------------------

BAD_ACCOUNT_LISTS = [
    [210987654321],                   # an unquoted id: YAML reads it as an int (M2, P10)
    [210987654321.0],
    ["21098765432"], ["2109876543210"], ["21098765432a"], [" 210987654321"], ["210987654321\n"],
    [True], [],                       # [J] an empty list says nothing: refused like any other bad shape
]
BAD_REGION_LISTS = [["ap-south-1 --profile x"], ["--region"], ["ap-south-1;id"], [""], ["ap-south-1\n"],
                    ["AP-SOUTH-1"], [1], []]


@pytest.mark.parametrize("label", ["engagement", "site"])
def test_cloud_account_ids_regions_and_cloud_keys_are_strict_and_never_echo_a_secret(env, label):
    """Spec §2 l.22-24: account ids are quoted strings matching ^\\d{12}$, any other shape refused in the allow list
    (engagement) and the deny list (site) alike (M2, P10); regions are validated before argv and must be named (m2).
    §2 l.28-29: cloud_deny parsed strictly and an unknown cloud* key in site.yml is a refusal (P9). §3 l.34-35:
    cloud_cred's shape is checked like parse_cred, naming only the field, never echoing a value."""
    if label == "engagement":
        good = aws(ACCT_OK, regions=("ap-south-1", "eu-west-2"))
        doc_checksum(eng_doc("lab", "0" * 64, good), EID, "lab")          # positive control
        bad_blocks = ([{"aws": {"accounts": a, "regions": ["ap-south-1"]}} for a in BAD_ACCOUNT_LISTS]
                      + [{"aws": {"accounts": [ACCT_OK], "regions": r}} for r in BAD_REGION_LISTS]
                      + [{"aws": {"accounts": [ACCT_OK]}},                               # regions absent (§2 l.24)
                         {"aws": {"accounts": ACCT_OK, "regions": ["ap-south-1"]}},    # not a list
                         {"aws": {"accounts": [ACCT_OK], "regions": ["ap-south-1"], "acounts": [ACCT_OTHER]}},
                         {**good, "gcp": {"projects": ["p"]}},                          # [J] not in v1 (§1 l.13)
                         "aws", {"aws": None}])
        for block in bad_blocks:
            refused(EngagementError, doc_checksum, eng_doc("lab", "0" * 64, block), EID, "lab")
        return

    good_cred = secret_file(env / "secrets", "good.ini", GOOD_CREDS)
    write_site(env / "ok", cloud_yaml=cloud_yaml(good_cred, deny=[ACCT_DENIED]))
    load_site("lab", root=env / "ok")                                            # positive control
    cred_line = f'cloud_cred:\n  aws:\n    credentials_file: "{good_cred}"\n'
    bad_texts = [
        f'cloud_denny:\n  aws: ["{ACCT_DENIED}"]\n',                              # P9: a typo must not pass silently
        f'cloud_credz:\n  aws:\n    credentials_file: "{good_cred}"\n',
        "cloud_deny:\n  aws: [210987654321]\n",                                  # unquoted: an int
        "cloud_deny:\n  aws: [012345670123]\n",                                  # YAML 1.1 reads it as an octal int (M2)
        'cloud_deny:\n  aws: ["2109876543"]\n',
        f'cloud_deny:\n  aws: "{ACCT_DENIED}"\n',
        f'cloud_deny:\n  azure: ["{ACCT_DENIED}"]\n',                              # [J] v1 is AWS only
        "cloud_cred:\n  aws: {}\n",                                              # credentials_file required
        "cloud_cred:\n  aws:\n    credentials_file: 42\n",
        cred_line + f'    role_arn: "arn:aws:iam::{ACCT_OK}:user/audit"\n',          # [J] a role ARN must name a role
        cred_line + "    profile: audit\n",
    ]
    for i, text in enumerate(bad_texts):
        write_site(env / f"bad{i}", cloud_yaml=text)
        refused(SiteError, load_site, "lab", env / f"bad{i}")

    # a secret pasted into site.yml: refused, the field named, the value never echoed (parse_cred's rule)
    for key, value in (("aws_secret_access_key", SECRET), ("aws_session_token", TOKEN), ("secret", PLANTED)):
        root = env / f"pasted-{key}"
        write_site(root, cloud_yaml=cred_line + f'    {key}: "{value}"\n')
        exc = refused(SiteError, load_site, "lab", root)
        assert key in str(exc)
        assert_no_leak(leak_texts(exc), value)


# --- 3. the approval binds the cloud block and the deny list -------------------------------------------------------

def test_cloud_block_and_cloud_deny_are_bound_into_the_approval(env):
    """Spec §2 l.18-21 (M1, P1): the cloud block joins the engagement checksum when present; a block added or edited
    after approval makes the engagement stale; engagements without the block hash exactly as today. §2 l.29-30: the
    cloud_deny hash joins the scope hash, so removing a deny needs a new engagement; a site without it hashes as today."""
    write_site(env / "plain")
    plain = load_site("lab", root=env / "plain")
    h = hashlib.sha256()
    for fname in ("scope.allow", "scope.deny", "scope.fragile"):
        h.update(fname.encode() + b"\n" + SCOPES[fname].encode())
    assert scope_sha256(plain.dir) == h.hexdigest(), "a site without cloud_deny must hash exactly as today"
    no_cloud = eng_doc("lab", scope_sha256(plain.dir), None)
    assert doc_checksum(no_cloud, EID, "lab") == GOLDEN_NO_CLOUD_CHECKSUM

    # a block added after approval: stale (today it is not parsed, so it passes: fail-open, M1)
    signed = yaml.safe_load(write_eng(plain.dir, no_cloud).read_text(encoding="utf-8"))
    signed["cloud"] = aws(ACCT_OK)
    write_eng(plain.dir, signed, sign=False)
    refused(EngagementError, load_engagement, plain, EID)
    # a block edited after approval (an account appended, a region appended): stale
    for later in (aws(ACCT_OK, ACCT_OTHER), aws(ACCT_OK, regions=("ap-south-1", "us-east-1"))):
        doc = eng_doc("lab", scope_sha256(plain.dir), aws(ACCT_OK))
        doc["checksum"] = doc_checksum(doc, EID, "lab")
        doc["cloud"] = later
        write_eng(plain.dir, doc, sign=False)
        refused(EngagementError, load_engagement, plain, EID)

    # cloud_deny is in the scope hash: removing or changing it changes the hash, and the cloud check sees it
    from scanengine import cloudgate
    good = secret_file(env / "secrets", "good.ini", GOOD_CREDS)
    root = env / "denied"
    d = write_site(root, cloud_yaml=cloud_yaml(good, deny=[ACCT_DENIED]))
    with_deny = scope_sha256(d)
    site, eng = approved(root, "lab", aws(ACCT_OK, ACCT_DENIED))
    assert cloudgate.local_check(site, eng, NOW).accounts == frozenset({ACCT_OK})
    refused(cloudgate.CloudRefusal, cloudgate.local_check, site, eng, AFTER_END)       # outside the window
    write_site(root, cloud_yaml=cloud_yaml(good, deny=[ACCT_OTHER]))
    assert scope_sha256(d) != with_deny
    write_site(root, cloud_yaml=cloud_yaml(good))                                       # the deny removed
    assert scope_sha256(d) != with_deny
    site_now = load_site("lab", root=root)
    refused(cloudgate.CloudRefusal, cloudgate.local_check, site_now, eng, NOW)          # approval is stale


# --- 4. the strict credentials-file parser -------------------------------------------------------------------------

REFUSED_EXTRA_LINES = [                       # M3: each could start a process, redirect STS, or is simply not ours
    ("credential_process", f"/bin/sh -c 'echo {PLANTED}'"),
    ("role_arn", f"arn:aws:iam::{ACCT_OK}:role/{PLANTED}"),
    ("source_profile", PLANTED),
    ("sso_start_url", f"https://{PLANTED}.example.com/start"),
    ("sso_session", PLANTED),
    ("endpoint_url", f"https://{PLANTED}.example.net"),
    ("ca_bundle", f"/tmp/{PLANTED}.pem"),
    ("region", "ap-south-1"),
    ("aws_access_key_id", f"AKIA{PLANTED}"),   # [J] a duplicate key is ambiguous: refused
]


def test_aws_credentials_file_is_read_by_a_strict_parser_that_never_echoes_a_value(env, monkeypatch, caplog, capsys):
    """Spec §3 l.38-40 (M3): the credentials file is read by our own strict parser, never handed to botocore: exactly
    one profile and only aws_access_key_id, aws_secret_access_key, aws_session_token; credential_process, role_arn,
    source_profile, sso_*, endpoint_url, ca_bundle or any other key is a refusal. §3 l.35 + §8 l.140-141 (m3): no value
    is echoed; a planted secret never appears in any output, log or exception. §3 l.46-47: the kind rules hold too."""
    from scanengine import cloudgate
    from scanengine.creds import CredError
    no_network(monkeypatch)
    caplog.set_level(logging.DEBUG)
    errors = (cloudgate.CloudRefusal, CredError)
    sec = env / "secrets"

    ok = cloudgate.read_aws_credentials(secret_file(sec, "ok.ini", GOOD_CREDS))
    assert (ok.access_key_id, ok.secret_access_key, ok.session_token) == (KEY_ID, SECRET, None)
    tok = cloudgate.read_aws_credentials(secret_file(sec, "tok.ini", GOOD_CREDS + f"aws_session_token = {TOKEN}\n"))
    assert tok.session_token == TOKEN
    assert_no_leak([repr(ok), str(ok), repr(tok), str(tok)], SECRET, TOKEN)

    texts = []
    for i, (key, value) in enumerate(REFUSED_EXTRA_LINES):
        exc = refused(errors, cloudgate.read_aws_credentials, secret_file(sec, f"x{i}.ini", GOOD_CREDS + f"{key} = {value}\n"))
        assert key in str(exc), f"the refusal must name the field {key}"
        assert exc.__context__ is None and exc.__cause__ is None, "no file text may ride along as __context__ (r2 m1)"
        texts += leak_texts(exc)
    shapes = [
        GOOD_CREDS + f"\n[second]\naws_access_key_id = {KEY_ID}\naws_secret_access_key = {SECRET}\n",   # two profiles
        f"aws_access_key_id = {KEY_ID}\naws_secret_access_key = {SECRET}\n",                            # no profile
        "", "[audit]\n",
        f"[audit]\naws_secret_access_key = {SECRET}\n",                                                  # no key id
        f"[audit]\naws_access_key_id = {KEY_ID}\n",                                                      # no secret
        f"[audit]\naws_access_key_id = {KEY_ID}\naws_secret_access_key = {SECRET}\n{PLANTED}\n",        # not key = value
    ]
    for i, text in enumerate(shapes):
        exc = refused(errors, cloudgate.read_aws_credentials, secret_file(sec, f"s{i}.ini", text))
        assert exc.__context__ is None and exc.__cause__ is None, "no file text may ride along as __context__ (r2 m1)"
        texts += leak_texts(exc)
    # r2 minor 1: a non-UTF-8 file. The refusal is raised after the decode block, so the bytes are not __context__.
    bad_bytes = sec / "bytes.ini"
    bad_bytes.write_bytes(b"[audit]\naws_access_key_id = " + KEY_ID.encode()
                          + b"\naws_secret_access_key = " + SECRET.encode() + b"\n\xff\n")
    os.chmod(bad_bytes, 0o600)
    exc = refused(errors, cloudgate.read_aws_credentials, bad_bytes)
    assert getattr(exc, "code", None) == "credentials_shape"
    assert exc.__context__ is None and exc.__cause__ is None, "the decode failure must not carry the file's bytes"
    texts += leak_texts(exc)
    # the file it opens is held to the kind rules again (a loose mode, a symlink), as creds.read_one_line does
    exc = refused(errors, cloudgate.read_aws_credentials, secret_file(sec, "loose.ini", GOOD_CREDS, 0o644))
    assert exc.__context__ is None and exc.__cause__ is None, "the CredError must not chain (r2 m1)"
    texts += leak_texts(exc)
    link = sec / "link.ini"
    link.symlink_to(sec / "ok.ini")
    exc = refused(errors, cloudgate.read_aws_credentials, link)
    assert exc.__context__ is None and exc.__cause__ is None, "the CredError must not chain (r2 m1)"
    texts += leak_texts(exc)

    out = capsys.readouterr()
    texts += [caplog.text, out.out, out.err]
    assert_no_leak(texts, SECRET, PLANTED, TOKEN, KEY_ID)


# --- 5. the secret-file kind check, shared with m6b-win ------------------------------------------------------------

def test_check_secret_file_refuses_every_wrong_kind_and_cloud_cred_files_get_it(env, monkeypatch):
    """Spec §3 l.35-37: 464a extracts creds.check_secret_file onto main (one copy, m7). §3 l.46-47: file kind check as
    check_secret_file: real file, ours, 0600, small. §8 l.140: wrong mode, symlink, too big, missing are refusals; no
    file content in any message. Both secret files of cloud_cred (credentials_file, external_id_file) get it."""
    from scanengine.creds import CredError, check_secret_file
    sec = env / "secrets"
    good = secret_file(sec, "good.ini", GOOD_CREDS)
    assert check_secret_file(good, "site.yml cloud_cred.aws.credentials_file") is None

    bad = {f"mode {m:04o}": secret_file(sec, f"m{m:o}.ini", GOOD_CREDS, m) for m in (0o644, 0o640, 0o604, 0o660, 0o606)}
    link = sec / "link.ini"
    link.symlink_to(good)
    bad["symlink to a good file"] = link
    bad["too big"] = secret_file(sec, "big.ini", (PLANTED + "\n") * 4096)
    bad["missing"] = sec / "absent.ini"
    (sec / "adir").mkdir()
    bad["a directory"] = sec / "adir"
    other = secret_file(sec, "other.ini", f"{PLANTED}\n")
    bad["not ours"] = other
    with monkeypatch.context() as m:
        if os.geteuid() == 0:
            os.chown(other, 65534, 65534)
        else:                                   # not root: the engine's uid is made to differ from the owner's
            mine = os.stat(other).st_uid
            m.setattr(os, "geteuid", lambda: mine + 1)
            m.setattr(os, "getuid", lambda: mine + 1)
        for why, path in bad.items():
            exc = refused(CredError, check_secret_file, path, "site.yml cloud_cred.aws.credentials_file")
            assert "cloud_cred.aws.credentials_file" in str(exc), f"{why}: the refusal must name where"
            assert_no_leak(leak_texts(exc), SECRET, PLANTED, KEY_ID)

    # wired: a cloud_cred secret file of the wrong kind refuses the site at load, or the local check before any call
    from scanengine import cloudgate
    loose = secret_file(sec, "loose.ini", GOOD_CREDS, 0o644)
    ext_loose = secret_file(sec, "ext.txt", f"{PLANTED}\n", 0o644)
    cases = {"credentials_file": f'cloud_cred:\n  aws:\n    credentials_file: "{loose}"\n',
             "external_id_file": (f'cloud_cred:\n  aws:\n    credentials_file: "{good}"\n'
                                  f'    role_arn: "arn:aws:iam::{ACCT_OK}:role/audit"\n'
                                  f'    external_id_file: "{ext_loose}"\n')}
    for field, text in cases.items():
        root = env / f"wired-{field}"
        write_site(root, cloud_yaml=text)

        def attempt():
            s, e = approved(root, "lab", aws(ACCT_OK))
            cloudgate.local_check(s, e, NOW)
        exc = refused((SiteError, cloudgate.CloudRefusal), attempt)
        assert field in str(exc), f"the refusal must name {field}"
        assert_no_leak(leak_texts(exc), SECRET, PLANTED, KEY_ID)
