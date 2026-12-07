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
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from scanengine.creds import CredError, key_name, read_secret_file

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
class CloudRefusal(Exception):
    """A named refusal: `.code` is stable and safe to show; the message adds a short fixed reason or
    a field name, never a value. `detail` is None unless the caller gave fixed text."""

    def __init__(self, code: str, detail: str | None = None):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def refusal_text(exc: CloudRefusal) -> str:
    """The one rendering of a gate refusal: its message (the code and any fixed detail), nothing else.

    Never a traceback and never frame locals (464b r3 carry): the frames of `run_account_gate`,
    `read_aws_credentials` and `parse_helper_output` hold the source secret, the external id or the
    helper's line as local variables, so a renderer that captured locals (traceback capture_locals,
    rich show_locals or similar) would print them. This function reads neither chain field and its
    text is clean, but a refusal may still carry a chain: `approval_stale` is raised inside its
    `except` with `from None`, and a caller that runs the gate inside its own handler gets that
    exception as an unsuppressed `__context__`. Never render a refusal with a traceback or
    `exc_info`; the runner calls `run_account_gate` outside any `except` block (464c r2 nit 5)."""
    return str(exc)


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
    problem = None
    try:
        data = read_secret_file(Path(path), where)
    except CredError as exc:
        # the kind check's own words name the field and the path, never a byte it read
        problem = str(exc)
    if problem is not None:
        # raised outside the except: holding the string, not the exception, keeps __context__ empty (r2 minor 1).
        raise CloudRefusal("credentials_file", problem)
    text = None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    if text is None:
        # outside the except as well: a UnicodeDecodeError carries the whole file in `.object` (r2 minor 1).
        raise CloudRefusal("credentials_shape", "credentials file must be UTF-8 text")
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
    happen before the credentials file is read, and nothing here touches the network. The pass record
    carries no credential value; `_local_check` hands the credentials to `run_account_gate` so the
    file is read once (r2 nit 6)."""
    passed, _ = _local_check(site, eng, now)
    return passed


def _local_check(site, eng, now) -> tuple[CloudPass, AwsCredentials]:
    """`local_check`'s body plus the credentials it read once, for `run_account_gate` (r2 nit 6): the second
    reader would be a second chance for the file to change and a second parse of the secret."""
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
    source = read_aws_credentials(cred.credentials_file)
    return CloudPass(accounts=accounts), source


# --- the account gate (spec §4): request, strict output, runner seam -----------------------------------------------
#
# The helper protocol is duplicated here on purpose: this module must not import botocore or boto3 (botocore is a
# dev/test dependency of the gate tests only, pyproject.toml; the product modules stay botocore-free, spec §5
# l.100-101), and the helper must not import scanengine (it runs with -I in Prowler's venv). The canonical hash
# function is therefore written twice; the two forms are pinned equal by a test.

HELPER_VERSION = 1
HELPER_TIMEOUT_SECONDS = 60
HELPER_MAX_OUTPUT_CHARS = 65536
# The assumed session the helper must return (its ROLE_SESSION_NAME, pinned equal by a test): the assumed-role ARN's
# session part is exactly this name, never any other (n2).
ROLE_SESSION_NAME = "scan-cloud-gate"
# The helper's AssumeRole duration (its SESSION_DURATION_SECONDS, pinned equal by a test): the gate accepts an expiry
# only inside (now, now + this + the skew allowance] (m2).
HELPER_SESSION_SECONDS = 3600
SESSION_EXPIRY_SKEW_SECONDS = 300
# The pinned canonical hash of the additions policy document (spec §4 l.79-82): None until the laptop's
# line-by-line read of Prowler's additions policy (proposal step 0) lands under docs/ with its hash. A gate without
# a pin fails closed before the helper starts; the check never trusts an unpinned additions document.
ADDITIONS_POLICY_SHA256: str | None = None
# The fixed write-action list for the SimulatePrincipalPolicy second proof (spec §4 l.67-70). The spec names no
# literal list: this is the builder's pin (pen Q3, DEFAULT accepted), NOT copied from Prowler (the build is offline
# and the reviewed additions-policy document is not in the tree yet; the reviewer may replace it). Source: exemplars
# from each IAM action family a read-only scan's additions policy must never grant (the m6 review named the missing
# families): compute (EC2 run/terminate/snapshot modify, RDS modify, Lambda create), storage (S3 put/delete object,
# put bucket policy/ACL), network (security-group create/authorize), IAM (create user/access key, attach policy, put
# role/user policy, PassRole), encryption (KMS create grant), audit/logging (CloudTrail stop logging, Config stop
# recorder), threat detection (GuardDuty delete detector); role chaining (sts:AssumeRole); IAM self-escalation
# (CreatePolicyVersion, SetDefaultPolicyVersion, AttachRolePolicy, UpdateAssumeRolePolicy, CreateRole, PutUserPolicy,
# AddUserToGroup, Create/UpdateLoginProfile); remote execution (SSM SendCommand/StartSession, Lambda
# Invoke/UpdateFunctionCode, EC2 Instance Connect); exfiltration by sharing (snapshot modify attribute, bucket ACL);
# destruction (KMS key deletion, leaving the organization); and the data reads Prowler does not need (secrets,
# object get, KMS decrypt; [J], a wrong guess only refuses). Each is a real destructive or escalation action; one
# allowed result fails the gate. The simulate call does not paginate and MaxItems defaults to 100 (a test caps this).
SIMULATE_WRITE_ACTIONS = (
    "ec2:RunInstances",
    "ec2:TerminateInstances",
    "ec2:CreateSecurityGroup",
    "ec2:AuthorizeSecurityGroupIngress",
    "ec2:CreateSnapshot",
    "ec2:ModifyInstanceAttribute",
    "s3:PutObject",
    "s3:DeleteObject",
    "s3:PutBucketPolicy",
    "iam:CreateUser",
    "iam:AttachUserPolicy",
    "iam:CreateAccessKey",
    "iam:PutRolePolicy",
    "iam:PassRole",
    "rds:ModifyDBInstance",
    "lambda:CreateFunction",
    "kms:CreateGrant",
    "cloudtrail:StopLogging",
    "guardduty:DeleteDetector",
    "config:StopConfigurationRecorder",
    # role chaining
    "sts:AssumeRole",
    # IAM self-escalation
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachRolePolicy",
    "iam:UpdateAssumeRolePolicy",
    "iam:CreateRole",
    "iam:PutUserPolicy",
    "iam:AddUserToGroup",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
    # remote execution
    "ssm:SendCommand",
    "ssm:StartSession",
    "lambda:InvokeFunction",
    "lambda:UpdateFunctionCode",
    "ec2-instance-connect:SendSSHPublicKey",
    # exfiltration by sharing
    "ec2:ModifySnapshotAttribute",
    "s3:PutBucketAcl",
    # destruction
    "kms:ScheduleKeyDeletion",
    "organizations:LeaveOrganization",
    # data reads Prowler does not need ([J]; a wrong guess only refuses)
    "secretsmanager:GetSecretValue",
    "s3:GetObject",
    "kms:Decrypt",
)

# The helper's refusal codes (its REFUSAL_CODES, kept equal by a test). Duplicated rather than imported for the
# import boundary above; an unknown code from the helper is refused as helper_refused, never passed through.
HELPER_REFUSAL_CODES = frozenset({
    "request_shape", "role_arn_shape",
    "assume_role_denied", "assume_role_error",
    "identity_denied", "identity_error", "identity_account", "identity_root", "identity_federated",
    "identity_not_user", "identity_role",
    "policy_denied", "policy_error", "policy_truncated", "policy_set", "policy_inline",
    "policy_additions",
    "simulate_denied", "simulate_error", "simulate_truncated", "simulate_results", "simulate_allowed",
    "simulate_context", "iam_session_denied", "helper_internal",
})
# Fixed operator-facing details for codes where the next step is not obvious. Only fixed text, never a value.
HELPER_REFUSAL_DETAILS = {
    "policy_additions": "the additions policy does not match the pinned document",
    "iam_session_denied": "this session token cannot call the IAM list APIs; use role_arn or the user's long-lived key",
}
HELPER_OUTPUT_DETAIL = "the account gate helper did not answer with one protocol line"
# An expiry outside (now, now + session + skew] is usually this machine's clock (r2 nit 7): its own detail text,
# same code, so the operator does not go looking at the helper's protocol.
HELPER_EXPIRY_DETAIL = ("the assumed session's expiry is outside the expected window "
                        "(check this machine's clock)")
HELPER_REFUSED_DETAIL = "the account gate helper refused"
HELPER_FAILED_DETAIL = "the account gate helper did not answer"
# The runner's own refusals (the seam to §5's guard door): one code may pass through, and always with
# THIS fixed detail, never the runner's text (which may hold the helper's line: 464c r2 minor 1).
RUNNER_REFUSAL_DETAILS = {"helper_timeout": "the helper did not answer in time"}
HELPER_OK_FIELDS = frozenset({
    "version", "ok", "account", "arn", "user_id", "access_key_id", "secret_access_key",
    "session_token", "expiration", "role_assumed",
})
HELPER_REFUSAL_FIELDS = frozenset({"version", "ok", "code"})

SHA256_RE = re.compile(r"[0-9a-f]{64}")
ACCESS_KEY_RE = re.compile(r"[A-Z0-9]{16,128}")
EXTERNAL_ID_RE = re.compile(r"[\w+=,.@:/-]{2,1224}", re.ASCII)
# The strict IAM role/user shapes (NEXT 464a n2): the IAM charset, path and 512-char cap before any call, and the
# last path segment is the role's or user's own name (<= 64 chars). re.ASCII: \w is ASCII, as AWS's charset is (n3).
IAM_ROLE_ARN_RE = re.compile(
    r"arn:aws:iam::(?P<account>[0-9]{12}):role/(?P<name>[\w+=,.@/-]{1,512})", re.ASCII)
IAM_USER_ARN_RE = re.compile(
    r"arn:aws:iam::(?P<account>[0-9]{12}):user/(?P<name>[\w+=,.@/-]{1,576})", re.ASCII)


def canonical_policy_sha256(document) -> str:
    """The additions policy's canonical form (spec §4 l.80-82): sorted keys, no whitespace, UTF-8, SHA-256."""
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def pinned_additions_sha256() -> str:
    """The reviewed additions policy's hash, or a refusal: an unpinned gate must not start the helper."""
    pinned = ADDITIONS_POLICY_SHA256
    if not isinstance(pinned, str) or SHA256_RE.fullmatch(pinned) is None:
        raise CloudRefusal("additions_policy_unpinned",
                           "the pinned additions policy hash is missing or malformed")
    return pinned


def _role_name(role_arn: str | None) -> str | None:
    """The IAM role name a strict role ARN names, or None; the path's last segment is the name (n2)."""
    match = IAM_ROLE_ARN_RE.fullmatch(role_arn) if isinstance(role_arn, str) else None
    if match is None:
        return None
    path = match.group("name")
    if path.startswith("/") or path.endswith("/") or "//" in path:
        return None
    name = path.rsplit("/", 1)[-1]
    return name if 1 <= len(name) <= 64 else None


def read_external_id(path: Path) -> str:
    """The external id file at use time (m6): the credentials-file kind rules, UTF-8, exactly one AWS external id
    (`[\\w+=,.@:/-]{2,1224}`), and no file byte ever echoed."""
    where = "cloud_cred.aws.external_id_file"
    problem = None
    try:
        data = read_secret_file(Path(path), where)
    except CredError as exc:
        problem = str(exc)
    if problem is not None:
        raise CloudRefusal("external_id_file", problem)
    text = None
    try:
        text = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        pass
    if text is None:
        # the decode failure's `.object` is the whole external id, so the refusal is raised after the block
        # (r2 minor 1).
        raise CloudRefusal("external_id_shape", "the external id file must be UTF-8 text")
    if EXTERNAL_ID_RE.fullmatch(text) is None:
        raise CloudRefusal("external_id_shape", "the external id file must hold one AWS external id")
    return text


@dataclass(frozen=True)
class HelperRequest:
    """The one JSON request the helper receives. The source secret and the external id are out of the repr."""
    source: AwsCredentials = field(repr=False)
    role_arn: str | None
    external_id: str | None = field(repr=False)
    accounts: tuple[str, ...]
    additions_policy_sha256: str
    write_actions: tuple[str, ...]
    version: int = HELPER_VERSION

    def wire_json(self) -> str:
        """The exact bytes the helper reads on stdin. The only place the source secret is serialised."""
        return json.dumps({
            "version": self.version,
            "source": {"access_key_id": self.source.access_key_id,
                       "secret_access_key": self.source.secret_access_key,
                       "session_token": self.source.session_token},
            "role_arn": self.role_arn,
            "external_id": self.external_id,
            "accounts": list(self.accounts),
            "additions_policy_sha256": self.additions_policy_sha256,
            "write_actions": list(self.write_actions),
        }, separators=(",", ":"))


@dataclass(frozen=True)
class GateResult:
    """The gate's pass record after the helper: the allowed set, the caller the helper proved, and the credentials
    the run will use. The credentials are out of the repr, so a logged result never shows a secret."""
    accounts: frozenset[str]
    account: str
    arn: str
    user_id: str
    credentials: AwsCredentials = field(repr=False)
    role_assumed: bool
    expiration: datetime | None = None


def _one_line(text) -> str:
    if not isinstance(text, str) or len(text) > HELPER_MAX_OUTPUT_CHARS:
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    return lines[0]


def _helper_refusal(payload: dict) -> None:
    if set(payload) != HELPER_REFUSAL_FIELDS:
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    code = payload.get("code")
    if not isinstance(code, str) or code not in HELPER_REFUSAL_CODES:
        raise CloudRefusal("helper_refused", HELPER_REFUSED_DETAIL)
    raise CloudRefusal(code, HELPER_REFUSAL_DETAILS.get(code))


def _helper_text(value, minimum: int, maximum: int) -> str:
    if not isinstance(value, str) or not minimum <= len(value) <= maximum:
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    return value


def _helper_credentials(payload: dict) -> AwsCredentials:
    key = payload["access_key_id"]
    secret = payload["secret_access_key"]
    token = payload["session_token"]
    if not isinstance(key, str) or ACCESS_KEY_RE.fullmatch(key) is None:
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    if not isinstance(secret, str) or not 1 <= len(secret) <= 256:
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    if token is not None and (not isinstance(token, str) or not 1 <= len(token) <= 4096):
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    return AwsCredentials(key, secret, token)


def _check_returned_role(arn: str, credentials: AwsCredentials, role_assumed: bool,
                         request: HelperRequest, account: str) -> None:
    name = _role_name(request.role_arn)
    if role_assumed is not True or name is None:
        raise CloudRefusal("identity_role", "the helper did not assume the requested role")
    role_match = IAM_ROLE_ARN_RE.fullmatch(request.role_arn)
    if role_match is None or role_match.group("account") != account:
        # the returned account must be the one the role ARN names (m1): real STS cannot diverge, but the pass
        # record and 464c's per-finding check key on it.
        raise CloudRefusal("identity_account", "the helper's account is not the role ARN's account")
    expected = f"arn:aws:sts::{account}:assumed-role/{name}/"
    if arn != expected + ROLE_SESSION_NAME:
        # exactly our session name, never a prefix match (n2): a longer/other session is another principal.
        raise CloudRefusal("identity_role", "the helper's caller is not the requested role session")
    if credentials.session_token is None:
        # the role path always runs on an assumed session, which always has a token (m2).
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    if credentials.access_key_id == request.source.access_key_id:
        # the source key must never be the session the later steps run as (spec §3 l.41-44, r1 N1)
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)


def _check_returned_user(arn: str, credentials: AwsCredentials, role_assumed: bool,
                         request: HelperRequest, account: str) -> None:
    if role_assumed is not False:
        raise CloudRefusal("identity_not_user", "the helper's caller is not an IAM user")
    match = IAM_USER_ARN_RE.fullmatch(arn)
    if match is None or match.group("account") != account:
        raise CloudRefusal("identity_not_user", "the helper's caller is not an IAM user")
    if (credentials.access_key_id, credentials.secret_access_key, credentials.session_token) != (
            request.source.access_key_id, request.source.secret_access_key, request.source.session_token):
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)


def _role_expiration(value, now: datetime) -> datetime:
    """The assumed session's expiry (m2): an ISO-8601 timestamp, timezone-aware, strictly after `now` and no later
    than the session this helper can request plus a clock-skew allowance (spec §6 builds the budget from it)."""
    parsed = None
    if isinstance(value, str) and 1 <= len(value) <= 64:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            parsed = None
    if (parsed is None or parsed.tzinfo is None or parsed.utcoffset() is None
            or not now < parsed <= now + timedelta(seconds=HELPER_SESSION_SECONDS + SESSION_EXPIRY_SKEW_SECONDS)):
        raise CloudRefusal("helper_output", HELPER_EXPIRY_DETAIL)
    return parsed


def _gate_result(payload: dict, request: HelperRequest, now: datetime) -> GateResult:
    account = payload["account"]
    if not isinstance(account, str) or ACCOUNT_RE.fullmatch(account) is None:
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    if account not in request.accounts:
        raise CloudRefusal("identity_account", "the caller's account is outside the approved set")
    arn = _helper_text(payload["arn"], 20, 1024)
    user_id = _helper_text(payload["user_id"], 1, 256)
    credentials = _helper_credentials(payload)
    role_assumed = payload["role_assumed"]
    if not isinstance(role_assumed, bool):
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    expiration = payload["expiration"]
    if request.role_arn is not None:
        expiration = _role_expiration(expiration, now)
        _check_returned_role(arn, credentials, role_assumed, request, account)
    else:
        if expiration is not None:
            # the long-lived user path has no assumed session to expire (m2).
            raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
        _check_returned_user(arn, credentials, role_assumed, request, account)
    return GateResult(accounts=frozenset(request.accounts), account=account, arn=arn,
                      user_id=user_id, credentials=credentials, role_assumed=role_assumed,
                      expiration=expiration)


_BAD_PAYLOAD = object()


def parse_helper_output(text, request: HelperRequest, now: datetime) -> GateResult:
    """The helper's one line, parsed strictly (spec §4 l.90-92): one JSON object, our version, exactly ok's fields
    or exactly a known refusal, and a caller that matches the request. A refusal names a code, never the line.

    The refusal is raised outside the except block, so no JSONDecodeError (whose .doc holds the line, and the line
    carries the session secret) rides along as __context__ (m4)."""
    line = _one_line(text)
    try:
        payload = json.loads(line)
    except (ValueError, RecursionError):   # RecursionError: a deeply nested line, under the cap (m3)
        payload = _BAD_PAYLOAD
    if payload is _BAD_PAYLOAD:
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    if not isinstance(payload, dict):
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    version = payload.get("version")
    if type(version) is not int or version != HELPER_VERSION:   # 1.0 is a float, not our version (n5)
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    ok = payload.get("ok")
    if ok is False:
        _helper_refusal(payload)
    if ok is not True or set(payload) != HELPER_OK_FIELDS:
        raise CloudRefusal("helper_output", HELPER_OUTPUT_DETAIL)
    return _gate_result(payload, request, now)


def run_account_gate(site, eng, now, run_helper) -> GateResult:
    """Spec §4 steps 1-3: 464a's local_check, then the request for the helper, then its strict answer.

    `run_helper(request, timeout_s) -> str` is the seam to §5's guard door (the 464c runner); this part spawns
    nothing. A runner failure is helper_failed with fixed text; a named timeout from the runner passes through.
    The helper's environment and interpreter path belong to the runner, not here."""
    passed, source = _local_check(site, eng, now)
    cred = getattr(site, "cloud_cred", None)
    if cred is None:
        raise CloudRefusal("credentials_missing", "site.yml has no cloud_cred block")
    role_arn = cred.role_arn
    if role_arn is not None and _role_name(role_arn) is None:
        raise CloudRefusal("role_shape", "cloud_cred.aws.role_arn must name an IAM role")
    external_id = None
    if cred.external_id_file is not None:
        if role_arn is None:
            raise CloudRefusal("cred_shape", "cloud_cred.aws.external_id_file needs role_arn")
        external_id = read_external_id(cred.external_id_file)
    request = HelperRequest(source=source, role_arn=role_arn, external_id=external_id,
                            accounts=tuple(sorted(passed.accounts)),
                            additions_policy_sha256=pinned_additions_sha256(),
                            write_actions=SIMULATE_WRITE_ACTIONS)
    line = _BAD_PAYLOAD
    passed_through = None
    try:
        line = run_helper(request, HELPER_TIMEOUT_SECONDS)
    except CloudRefusal as exc:
        # only the CODE, and only one RUNNER_REFUSAL_DETAILS names: never the runner's own detail,
        # which may carry the helper's line (the session secret on it). A subclass with no .code, an
        # unknown code and a runner's other exception all become helper_failed with its fixed
        # detail. The fresh refusal is raised after the block, so its chain never rides along
        # either (464b r3 nit 3, 464c r2 minor 1).
        code = getattr(exc, "code", None)
        passed_through = (code if isinstance(code, str) and code in RUNNER_REFUSAL_DETAILS
                          else "helper_failed")
    except Exception:  # broad: any runner failure is a named refusal, never its text
        pass
    if passed_through is not None:
        raise CloudRefusal(passed_through,
                           RUNNER_REFUSAL_DETAILS.get(passed_through, HELPER_FAILED_DETAIL))
    if line is _BAD_PAYLOAD:
        # raised outside the except block: a TimeoutExpired or other exception's text never becomes __context__ (m4)
        raise CloudRefusal("helper_failed", HELPER_FAILED_DETAIL)
    return parse_helper_output(line, request, now)
