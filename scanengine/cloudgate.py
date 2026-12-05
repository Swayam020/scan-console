"""Cloud check v1, part a: which AWS account may be checked, and what the credential files may be.

The account logic lives here (spec §5 l.99), away from site.yml's loader and the engagement's
document: site.yml's `cloud_deny:` / `cloud_cred:` and the engagement's `cloud:` block are parsed by
these functions, and the two loaders turn a CloudRefusal into their own error type. Every refusal is
a named code, never provider or file text (spec §4 l.56): a code says what was refused, and no
message here ever quotes a secret, an account id from a file, or a raw line.

`local_check` is spec §4 step 1 and nothing else: approval live (window and scope hash), then scope
(allowed set, role_arn), THEN credentials — all local, no network, no boto3. The credentials file's
bytes are read by `read_aws_credentials`, the one reader, through creds.read_secret_file, which
applies the file-kind rules to the descriptor the bytes came from; the file is never handed to
botocore (spec §3 l.38-40).
"""
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from scanengine.creds import CredError, read_secret_file

ACCOUNT_RE = re.compile(r"[0-9]{12}")
REGION_RE = re.compile(r"[a-z]{2}(?:-[a-z]+)+-[0-9]+")
ROLE_ARN_RE = re.compile(
    r"arn:(?P<partition>[a-z0-9-]+):iam::(?P<account>[0-9]{12}):role/(?P<name>.+)")
PROFILE_RE = re.compile(r"\[(?P<name>[^\[\]]+)\]")
LINE_RE = re.compile(r"(?P<key>[A-Za-z0-9_]+)[ \t]*=[ \t]*(?P<value>.*)")

# engagement `cloud.aws`: what may be checked. site.yml `cloud_deny.aws`: what may never be checked.
ENGAGEMENT_PROVIDERS = ("aws",)
DENY_PROVIDERS = ("aws",)
ENGAGEMENT_KEYS = ("accounts", "regions")
# site.yml `cloud_cred.aws`: where the key is, and optionally the role and its external id.
CRED_KEYS = ("credentials_file", "role_arn", "external_id_file")
# the only keys the credentials file may hold (spec §3 l.38-40): a profile section, then these.
CREDENTIAL_KEYS = ("aws_access_key_id", "aws_secret_access_key", "aws_session_token")
# The AWS settings a credentials file may name. Only CREDENTIAL_KEYS are used; any other one of
# these is refused by NAME, and any line whose key is not on this fixed list is refused by its
# number alone, so no text from the file is ever echoed (NEXT 464a M1, spec §8 l.140-141).
CREDENTIAL_SETTING_NAMES = frozenset(CREDENTIAL_KEYS) | frozenset({
    "credential_process", "role_arn", "source_profile", "web_identity_token_file",
    "sso_start_url", "sso_region", "sso_account_id", "sso_role_name", "sso_session",
    "endpoint_url", "ca_bundle", "region", "output", "max_attempts", "retry_mode",
})
# A key's text is quoted only when it looks like a plain lower-case setting name; anything else
# (an access key id used as a key, a pasted value) is "an unknown key" (NEXT 464a m8).
KEY_NAME_RE = re.compile(r"[a-z_][a-z0-9_]{0,39}")
UNKNOWN_KEY = "an unknown key"


class CloudRefusal(Exception):
    """A named refusal: `.code` is stable and safe to show; the message adds a short fixed reason or
    a field name, never a value. `detail` is None unless the caller gave fixed text."""

    def __init__(self, code: str, detail: str | None = None):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


@dataclass(frozen=True)
class CloudBlock:
    """An engagement's approved cloud accounts and regions, normalised (sorted, each once)."""
    accounts: tuple[str, ...]
    regions: tuple[str, ...]


@dataclass(frozen=True)
class CloudCred:
    """site.yml `cloud_cred.aws`: the key file, and the optional audit role + its external id file.
    Paths are expanded, never read; only the kind/location rules look at the filesystem at load."""
    credentials_file: Path
    role_arn: str | None = None
    external_id_file: Path | None = None


@dataclass(frozen=True)
class CloudPass:
    """The gate's local pass record: the set of accounts an engagement may be checked under. It
    carries no credential value, so it is safe to log and to keep."""
    accounts: frozenset[str]


@dataclass(frozen=True)
class AwsCredentials:
    """The credentials file's parsed fields. The secret and the token are left out of the repr by
    construction, so a logged or formatted record never shows them."""
    access_key_id: str
    secret_access_key: str = field(repr=False)
    session_token: str | None = field(default=None, repr=False)


def key_name(key) -> str:
    """A key's own text when it is a plain lower-case setting name, else a fixed phrase: a value
    pasted where a key belongs is never echoed (NEXT 464a m8)."""
    text = str(key)
    return text if KEY_NAME_RE.fullmatch(text) else UNKNOWN_KEY


def _account(value, field_name: str) -> str:
    """One quoted 12-digit account id. An int, float, bool or any other spelling is refused by
    name, never quoted (YAML reads [012345670123] as an int: spec §2 l.22-24, M2)."""
    if not isinstance(value, str) or ACCOUNT_RE.fullmatch(value) is None:
        raise CloudRefusal("account_shape", f"{field_name} must be quoted 12-digit account ids")
    return value


def _account_list(value, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or not value:
        raise CloudRefusal("account_shape", f"{field_name} must be a non-empty list")
    return tuple(sorted({_account(item, field_name) for item in value}))


def _region_list(value, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or not value:
        raise CloudRefusal("region_shape", f"{field_name} must be a non-empty list")
    for item in value:
        if not isinstance(item, str) or REGION_RE.fullmatch(item) is None:
            raise CloudRefusal("region_shape", f"{field_name} must be AWS region names")
    return tuple(sorted(set(value)))


def _provider_block(value, allowed: tuple[str, ...], field_name: str) -> dict:
    """A `{aws: {...}}` mapping with only the providers v1 knows (spec §1 l.13). A typo is a
    refusal, never a silently ignored block (P9)."""
    if not isinstance(value, dict):
        raise CloudRefusal("cloud_shape", f"{field_name} must be a mapping of aws")
    unknown = sorted(key_name(k) for k in value if k not in allowed)
    if unknown:
        raise CloudRefusal("cloud_key", f"{field_name}: unknown key(s) {', '.join(unknown)}")
    if not value:
        raise CloudRefusal("cloud_shape", f"{field_name} must name aws")
    return value


def parse_engagement_cloud(value) -> CloudBlock:
    """An engagement's `cloud:` block (spec §2 l.17-24). AWS only, `accounts` (quoted 12-digit ids)
    and `regions` (AWS region names) both required; an unknown provider or key is a refusal."""
    block = _provider_block(value, ENGAGEMENT_PROVIDERS, "cloud")
    if "aws" not in block:
        raise CloudRefusal("cloud_shape", "cloud must name aws")
    aws = block["aws"]
    if not isinstance(aws, dict):
        raise CloudRefusal("cloud_shape", "cloud.aws must be a mapping of accounts and regions")
    unknown = sorted(key_name(k) for k in aws if k not in ENGAGEMENT_KEYS)
    if unknown:
        raise CloudRefusal("cloud_key", f"cloud.aws: unknown key(s) {', '.join(unknown)}")
    if "accounts" not in aws:
        raise CloudRefusal("account_shape", "cloud.aws.accounts is required")
    if "regions" not in aws:
        raise CloudRefusal("region_shape", "cloud.aws.regions is required (no all-regions default)")
    return CloudBlock(accounts=_account_list(aws["accounts"], "cloud.aws.accounts"),
                      regions=_region_list(aws["regions"], "cloud.aws.regions"))


def parse_site_cloud_deny(value) -> frozenset[str]:
    """site.yml `cloud_deny:` (spec §2 l.28-31): optional, AWS account ids to deny. Absent or null
    is no deny; any other shape is refused strictly (P9, P10)."""
    if value is None:
        return frozenset()
    block = _provider_block(value, DENY_PROVIDERS, "cloud_deny")
    if "aws" not in block:
        raise CloudRefusal("cloud_shape", "cloud_deny must name aws")
    return frozenset(_account_list(block["aws"], "cloud_deny.aws"))


def _path_text(value, field_name: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise CloudRefusal("cred_shape", f"cloud_cred.aws.{field_name} must be a path")
    path = Path(os.path.expanduser(value.strip()))
    # A relative path is read against whatever the cwd is at check time, so it can leave every
    # forbidden root between the load and the check (NEXT 464a m4).
    if not path.is_absolute():
        raise CloudRefusal("cred_shape", f"cloud_cred.aws.{field_name} must be an absolute path")
    return path


def parse_site_cloud_cred(value) -> CloudCred | None:
    """site.yml `cloud_cred:` (spec §3 l.34-35): the registered key file, an optional role ARN and
    an optional external-id file. The shape is checked like parse_cred; a value is never echoed, only
    the field is named. `role_arn` must name a role, not a user."""
    if value is None:
        return None
    block = _provider_block(value, DENY_PROVIDERS, "cloud_cred")
    if "aws" not in block:
        raise CloudRefusal("cloud_shape", "cloud_cred must name aws")
    aws = block["aws"]
    if not isinstance(aws, dict):
        raise CloudRefusal("cloud_shape", "cloud_cred.aws must be a mapping")
    unknown = sorted(key_name(k) for k in aws if k not in CRED_KEYS)
    if unknown:
        raise CloudRefusal("cred_key", f"cloud_cred.aws: unknown key(s) {', '.join(unknown)}")
    if "credentials_file" not in aws:
        raise CloudRefusal("cred_shape", "cloud_cred.aws.credentials_file is required")
    credentials_file = _path_text(aws["credentials_file"], "credentials_file")
    role_arn = aws.get("role_arn")
    if role_arn is not None:
        if not isinstance(role_arn, str) or ROLE_ARN_RE.fullmatch(role_arn) is None:
            raise CloudRefusal("cred_shape", "cloud_cred.aws.role_arn must be an IAM role ARN")
    external_id_file = None
    if aws.get("external_id_file") is not None:
        external_id_file = _path_text(aws["external_id_file"], "external_id_file")
    return CloudCred(credentials_file=credentials_file, role_arn=role_arn,
                     external_id_file=external_id_file)


def allowed_accounts(site, eng, deny=None) -> frozenset[str]:
    """The engagement's approved accounts minus the site's deny list; deny wins. An empty set is a
    refusal before any call (spec §2 l.31). `deny` lets local_check pass the list it read from
    site.yml for this check, so the allowed set and the staleness hash come from one read (m2).
    No account value is quoted in a message."""
    cloud = getattr(eng, "cloud", None)
    if cloud is None:
        raise CloudRefusal("scope_no_cloud", "the engagement approves no cloud account")
    if deny is None:
        deny = getattr(site, "cloud_deny", frozenset())
    allowed = frozenset(cloud.accounts) - frozenset(deny)
    if not allowed:
        raise CloudRefusal("scope_empty", "every approved account is denied by the site")
    return allowed


def _cred_section(line: str, profile: str | None) -> str | None:
    """The profile name when `line` is a [section] heading; None when it is not. A second heading is
    a refusal, so a file always holds exactly one profile."""
    section = PROFILE_RE.fullmatch(line)
    if section is None:
        return None
    if profile is not None:
        raise CloudRefusal("credentials_profile", "credentials file must hold exactly one profile")
    name = section.group("name").strip()
    if not name:
        raise CloudRefusal("credentials_profile", "the profile name is empty")
    return name


def _cred_value(line: str, number: int, profile: str | None, values: dict[str, str]) -> None:
    """One `key = value` line into `values`. A key is named only when it is on the fixed AWS setting
    list; any other key or line is refused by its number alone, so a secret shaped like a line is
    never quoted (NEXT 464a M1)."""
    if profile is None:
        raise CloudRefusal("credentials_profile",
                           "credentials file must start with one [profile] section")
    parsed = LINE_RE.fullmatch(line)
    if parsed is None or parsed.group("key") not in CREDENTIAL_SETTING_NAMES:
        raise CloudRefusal("credentials_shape", f"credentials file line {number}: unrecognised line")
    key = parsed.group("key")
    if key not in CREDENTIAL_KEYS:
        raise CloudRefusal("credentials_key", f"credentials file names an unsupported key: {key}")
    if key in values:
        raise CloudRefusal("credentials_key", f"credentials file repeats a key: {key}")
    value = parsed.group("value").strip()
    if not value:
        raise CloudRefusal("credentials_shape", f"credentials file leaves {key} empty")
    values[key] = value


def read_aws_credentials(path: Path) -> AwsCredentials:
    """The one reader of a credentials file's bytes (spec §3 l.38-40). The file-kind rules are
    applied to the descriptor the bytes come from; the content is then read by our own strict
    parser, never handed to botocore: exactly one profile, and only the three AWS keys. Any other
    key, a duplicate, a missing key or any other line is a refusal naming the field (a key from the
    fixed AWS setting list) or the line's number, never quoting file text."""
    where = "cloud_cred.aws.credentials_file"
    try:
        data = read_secret_file(Path(path), where)
    except CredError as exc:
        # the kind check's own words name the field and the path, never a byte it read
        raise CloudRefusal("credentials_file", f"{exc}") from None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise CloudRefusal("credentials_shape", "credentials file must be UTF-8 text") from None
    profile = None
    values: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        name = _cred_section(line, profile)
        if name is not None:
            profile = name
            continue
        _cred_value(line, number, profile, values)
    if profile is None:
        raise CloudRefusal("credentials_profile", "credentials file must hold one profile")
    for required in ("aws_access_key_id", "aws_secret_access_key"):
        if required not in values:
            raise CloudRefusal("credentials_shape", f"credentials file is missing {required}")
    return AwsCredentials(access_key_id=values["aws_access_key_id"],
                          secret_access_key=values["aws_secret_access_key"],
                          session_token=values.get("aws_session_token"))


def local_check(site, eng, now) -> CloudPass:
    """Spec §4 step 1, in order, each step failing closed: the approval is live (its window holds
    and the site's scope hash still matches), then scope (a non-empty allowed set, and a role_arn in
    partition `aws` whose account is allowed), THEN the credentials file. Scope refusals therefore
    happen before the credentials file is read, and nothing here touches the network."""
    from scanengine.site import SiteError, scope_sha256_with_deny
    if not eng.start <= now <= eng.end:
        raise CloudRefusal("approval_window", "the engagement window does not cover now")
    # One read of site.yml gives both the deny the staleness hash binds and the deny the allowed
    # set uses (m2). A site with a cloud section whose site.yml cannot be read is a named refusal,
    # never a traceback (m6); a site without one hashes exactly as base.
    has_cloud = bool(getattr(site, "cloud_deny", frozenset())) or \
        getattr(site, "cloud_cred", None) is not None
    try:
        current, deny = scope_sha256_with_deny(site.dir, required=has_cloud)
    except SiteError:
        raise CloudRefusal("approval_stale",
                           "the site's scope cannot be read as approved") from None
    if current != eng.scope_sha256:
        raise CloudRefusal("approval_stale", "the site's scope changed after approval")
    accounts = allowed_accounts(site, eng, deny=deny)
    cred = getattr(site, "cloud_cred", None)
    if cred is None:
        raise CloudRefusal("credentials_missing", "site.yml has no cloud_cred block")
    role = cred.role_arn
    if role is not None:
        parsed = ROLE_ARN_RE.fullmatch(role)
        if parsed is None or parsed.group("partition") != "aws":
            raise CloudRefusal("role_partition", "role_arn must be an arn:aws:iam role ARN")
        if parsed.group("account") not in accounts:
            raise CloudRefusal("role_account", "role_arn names an account outside the allowed set")
    read_aws_credentials(cred.credentials_file)
    return CloudPass(accounts=accounts)
