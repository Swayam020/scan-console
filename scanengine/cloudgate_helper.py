"""The cloud check's account gate helper: the only code that talks to AWS before Prowler (spec §4).

It is a separate, self-contained script on purpose: the gate runs it with `-I` in Prowler's pinned
venv (spec §4 l.88-92), so it may import the standard library and botocore and nothing from this
product. The parent (`scanengine.cloudgate.run_account_gate`) sends one JSON request on stdin —
the source credentials, the optional audit role and external id, the allowed accounts, the pinned
additions-policy hash and the fixed write-action list — and reads back exactly one JSON line.

The order is the spec's, each step failing closed with a named code (never raw botocore text):
with a role, `sts:AssumeRole` first (ExternalId when configured), then `sts:GetCallerIdentity` and
every later call with the assumed-role session; without one, `GetCallerIdentity` first and the
caller must be an IAM user. Then the read-only proof: the attached and inline policies are exactly
SecurityAudit + ViewOnlyAccess + our pinned additions policy, and `iam:SimulatePrincipalPolicy` on
the fixed write-action list denies every action. Only explicit credentials are ever passed to
botocore (never the default chain); the EC2 metadata service is disabled (spec l.62-63).

The session secret appears only in the one success line, for the parent's pipe. Refusals carry a
code and nothing else, stderr is never written, and no exception text is echoed (spec l.90-92).
"""
import hashlib
import json
import os
import re
import sys
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime

import botocore.config
import botocore.exceptions
import botocore.loaders
import botocore.session

HELPER_VERSION = 1
DEFAULT_REGION = "us-east-1"
ROLE_SESSION_NAME = "scan-cloud-gate"
SESSION_DURATION_SECONDS = 3600
MAX_REQUEST_CHARS = 65536
# IAM's quota is 10 groups per user. _group_names refuses more: the 27-call time sum assumes it, and an answer with
# more groups is not the account the proof expects, so the run fails closed.
MAX_USER_GROUPS = 10

# The only endpoints this helper may prove against (M1): the public STS and IAM endpoints of the DEFAULT_REGION.
# They are passed explicitly to every create_client, so AWS_ENDPOINT_URL*, AWS_CONFIG_FILE and AWS_USE_FIPS_ENDPOINT
# cannot redirect the proof to another host.
FIXED_ENDPOINTS = {
    "sts": "https://sts.us-east-1.amazonaws.com",
    "iam": "https://iam.amazonaws.com",
}

# Calls in the deepest path: the user path makes 4 calls, 2 per group for at most MAX_USER_GROUPS (IAM's quota),
# then 3 more: 4 + 2*10 + 3 = 27 calls. With ONE attempt total (total_max_attempts=1; botocore's client-config
# max_attempts means retries after the initial request) and 1 s connect + 1 s read per call, the timeouts sum to
# 27 x 2 s = 54 s of socket time. That sum is a sum of per-socket-operation timeouts, NOT a wall-clock bound:
# urllib3's read timeout runs between consecutive reads (a slow multi-read response can exceed it), DNS does not
# obey it at all, and TLS work is outside it. The hard wall-clock bound is the runner's 60 s process-group kill
# (464c). The role path is 7 x 2 s = 14 s of socket time. A retry would break the sum
# (27 x 2 attempts x 2 s = 108 s). Connect is 1 s because one lost SYN (RFC 6298's initial retransmit) must not
# widen the sum; a refusal on a lossy link is fail closed, and 464c's first live run may widen it.
CLIENT_CONFIG = botocore.config.Config(
    connect_timeout=1, read_timeout=1,
    retries={"total_max_attempts": 1, "mode": "standard"})

# Variables that point botocore at a proxy, a private CA or a different TLS trust store. They are not AWS_* and
# would otherwise survive the sweep below (M1); every case is removed because botocore and urllib3 read both.
PROXY_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
             "http_proxy", "https_proxy", "all_proxy", "no_proxy")
TLS_CA_ENV = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR")

AWS_MANAGED_READ_POLICIES = frozenset({
    "arn:aws:iam::aws:policy/SecurityAudit",
    "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess",
})

ACCOUNT_RE = re.compile(r"[0-9]{12}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
ACTION_RE = re.compile(r"[a-z0-9-]+:[A-Za-z0-9*]+")
ACCESS_KEY_RE = re.compile(r"[A-Z0-9]{16,128}")
ROLE_ARN_RE = re.compile(r"arn:aws:iam::(?P<account>[0-9]{12}):role/(?P<name>[\w+=,.@/-]{1,512})", re.ASCII)
USER_ARN_RE = re.compile(r"arn:aws:iam::(?P<account>[0-9]{12}):user/(?P<name>[\w+=,.@/-]{1,576})", re.ASCII)
ASSUMED_ROLE_ARN_RE = re.compile(
    r"arn:aws:sts::(?P<account>[0-9]{12}):assumed-role/(?P<role>[\w+=,.@-]{1,64})/"
    r"(?P<session>[\w+=,.@-]{2,64})", re.ASCII)
CUSTOMER_POLICY_ARN_RE = re.compile(
    r"arn:aws:iam::(?P<account>[0-9]{12}):policy/(?P<name>[\w+=,.@/-]{1,512})", re.ASCII)
ROOT_ARN_RE = re.compile(r"arn:aws:iam::[0-9]{12}:root")
FEDERATED_MARK = ":federated-user/"

REQUEST_FIELDS = frozenset({"version", "source", "role_arn", "external_id", "accounts",
                            "additions_policy_sha256", "write_actions"})
SOURCE_FIELDS = frozenset({"access_key_id", "secret_access_key", "session_token"})
DENIED_CODES = frozenset({"AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
                          "UnauthorizedException"})

REFUSAL_CODES = frozenset({
    "request_shape", "role_arn_shape",
    "assume_role_denied", "assume_role_error",
    "identity_denied", "identity_error", "identity_account", "identity_root", "identity_federated",
    "identity_not_user", "identity_role",
    "policy_denied", "policy_error", "policy_truncated", "policy_set", "policy_inline",
    "policy_additions",
    "simulate_denied", "simulate_error", "simulate_truncated", "simulate_results", "simulate_allowed",
    "simulate_context", "iam_session_denied", "helper_internal",
})


class Refusal(Exception):
    """A named refusal: `.code` is the whole message, so no provider or file text can ride along."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class Credentials:
    """Explicit AWS credentials. The secret and the token are out of the repr by construction."""
    access_key_id: str
    secret_access_key: str = field(repr=False)
    session_token: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Request:
    """The parent's one JSON request, parsed and shape-checked."""
    source: Credentials = field(repr=False)
    role_arn: str | None
    external_id: str | None = field(repr=False)
    accounts: tuple[str, ...]
    additions_policy_sha256: str
    write_actions: tuple[str, ...]


@dataclass(frozen=True)
class Identity:
    account: str
    arn: str
    user_id: str


@dataclass(frozen=True)
class Assumed:
    credentials: Credentials = field(repr=False)
    expiration: datetime
    arn: str | None


def canonical_sha256(document) -> str:
    """The additions policy's canonical form (spec §4 l.80-82): sorted keys, no whitespace, UTF-8, SHA-256."""
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _credentials(value) -> Credentials:
    if not isinstance(value, dict) or set(value) != SOURCE_FIELDS:
        raise Refusal("request_shape")
    key = value["access_key_id"]
    secret = value["secret_access_key"]
    token = value["session_token"]
    if not isinstance(key, str) or ACCESS_KEY_RE.fullmatch(key) is None:
        raise Refusal("request_shape")
    if not isinstance(secret, str) or not 1 <= len(secret) <= 256:
        raise Refusal("request_shape")
    if token is not None and (not isinstance(token, str) or not 1 <= len(token) <= 4096):
        raise Refusal("request_shape")
    return Credentials(key, secret, token)


def _role_name(role_arn) -> str | None:
    """The IAM role name a strict role ARN names, or None: the charset and 512-char cap of spec n2."""
    match = ROLE_ARN_RE.fullmatch(role_arn) if isinstance(role_arn, str) else None
    if match is None:
        return None
    path = match.group("name")
    if path.startswith("/") or path.endswith("/") or "//" in path:
        return None
    name = path.rsplit("/", 1)[-1]
    return name if 1 <= len(name) <= 64 else None


def parse_request(wire) -> Request:
    """The one request shape. Every value is checked before a client exists, so a malformed request
    refuses with no call and no secret echoed."""
    if not isinstance(wire, dict) or set(wire) != REQUEST_FIELDS:
        raise Refusal("request_shape")
    if isinstance(wire["version"], bool) or wire["version"] != HELPER_VERSION:
        raise Refusal("request_shape")
    source = _credentials(wire["source"])
    role_arn = wire["role_arn"]
    if role_arn is not None and _role_name(role_arn) is None:
        raise Refusal("request_shape")
    external_id = wire["external_id"]
    if external_id is not None:
        if role_arn is None or not isinstance(external_id, str) or not 2 <= len(external_id) <= 1224:
            raise Refusal("request_shape")
    accounts = wire["accounts"]
    if (not isinstance(accounts, list) or not accounts
            or any(not isinstance(account, str) or ACCOUNT_RE.fullmatch(account) is None for account in accounts)):
        raise Refusal("request_shape")
    additions = wire["additions_policy_sha256"]
    if not isinstance(additions, str) or SHA256_RE.fullmatch(additions) is None:
        raise Refusal("request_shape")
    actions = wire["write_actions"]
    if (not isinstance(actions, list) or not actions or len(set(actions)) != len(actions)
            or any(not isinstance(action, str) or len(action) > 128
                   or ACTION_RE.fullmatch(action) is None for action in actions)):
        raise Refusal("request_shape")
    return Request(source=source, role_arn=role_arn, external_id=external_id,
                   accounts=tuple(accounts), additions_policy_sha256=additions,
                   write_actions=tuple(actions))


def build_session():
    """A botocore session whose data loader searches only botocore's built-in data: ~/.aws/models, whose path
    botocore fixes from HOME at import, is never read (M1 c)."""
    session = botocore.session.get_session()
    loader = botocore.loaders.Loader(
        extra_search_paths=[botocore.loaders.Loader.BUILTIN_DATA_PATH],
        include_default_search_paths=False)
    session.register_component("data_loader", loader)
    return session


def harden_environment() -> None:
    """The process environment may name no endpoint, TLS store, proxy or credential chain (M1, spec §4 l.62-63).
    Every AWS_* variable goes, then the proxy and CA variables that are not AWS_*, then the four settings this helper
    sets itself: metadata off, both config files on the null device, configured endpoint URLs ignored."""
    for name in list(os.environ):
        if name.startswith("AWS_"):
            os.environ.pop(name, None)
    for name in PROXY_ENV + TLS_CA_ENV:
        os.environ.pop(name, None)
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    os.environ["AWS_CONFIG_FILE"] = os.devnull
    os.environ["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull
    os.environ["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] = "true"


def make_client(session, service: str, credentials: Credentials):
    """One client, always from the explicit credentials, the fixed endpoint and TLS verification, and the fixed
    timeouts (spec §4 l.63, 89; M1). The endpoint is ours, never the environment's."""
    return session.create_client(
        service, region_name=DEFAULT_REGION, endpoint_url=FIXED_ENDPOINTS[service], verify=True,
        aws_access_key_id=credentials.access_key_id,
        aws_secret_access_key=credentials.secret_access_key,
        aws_session_token=credentials.session_token,
        config=CLIENT_CONFIG)


def _call(operation, params: dict, denied_code: str, error_code: str):
    """One AWS call; a provider denial and any other failure become named codes, never its text."""
    try:
        return operation(**params)
    except botocore.exceptions.ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        raise Refusal(denied_code if code in DENIED_CODES else error_code) from None
    except botocore.exceptions.BotoCoreError:
        raise Refusal(error_code) from None


def _text(value, code: str, minimum: int = 1, maximum: int = 4096) -> str:
    if not isinstance(value, str) or not minimum <= len(value) <= maximum:
        raise Refusal(code)
    return value


def _expiration(value) -> datetime:
    """The session's expiry: botocore parses it into a datetime; Stubber and a raw wire give the ISO string."""
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            pass
    raise Refusal("assume_role_error")


def assume_role(sts, request: Request) -> Assumed:
    """`sts:AssumeRole` with the external id when configured; the session is <= 1 h (spec §3 l.48, §4 l.59)."""
    params = {"RoleArn": request.role_arn, "RoleSessionName": ROLE_SESSION_NAME,
              "DurationSeconds": SESSION_DURATION_SECONDS}
    if request.external_id is not None:
        params["ExternalId"] = request.external_id
    response = _call(sts.assume_role, params, "assume_role_denied", "assume_role_error")
    credentials = response.get("Credentials") if isinstance(response, dict) else None
    if not isinstance(credentials, dict):
        raise Refusal("assume_role_error")
    assumed = Assumed(
        credentials=Credentials(
            access_key_id=_text(credentials.get("AccessKeyId"), "assume_role_error"),
            secret_access_key=_text(credentials.get("SecretAccessKey"), "assume_role_error"),
            session_token=_text(credentials.get("SessionToken"), "assume_role_error")),
        expiration=_expiration(credentials.get("Expiration")),
        arn=None)
    user = response.get("AssumedRoleUser")
    arn = user.get("Arn") if isinstance(user, dict) else None
    return Assumed(assumed.credentials, assumed.expiration, arn if isinstance(arn, str) else None)


def caller_identity(sts) -> Identity:
    response = _call(sts.get_caller_identity, {}, "identity_denied", "identity_error")
    if not isinstance(response, dict):
        raise Refusal("identity_error")
    account = response.get("Account")
    arn = response.get("Arn")
    user_id = response.get("UserId")
    if not isinstance(account, str) or ACCOUNT_RE.fullmatch(account) is None:
        raise Refusal("identity_error")
    if not isinstance(arn, str) or not 20 <= len(arn) <= 1024:
        raise Refusal("identity_error")
    if not isinstance(user_id, str) or not 1 <= len(user_id) <= 256:
        raise Refusal("identity_error")
    return Identity(account, arn, user_id)


def check_role_identity(identity: Identity, request: Request, assumed: Assumed) -> str:
    """The returned account and ARN against the role the request named (spec §4 l.60-61)."""
    role = ROLE_ARN_RE.fullmatch(request.role_arn)
    if role is None:
        raise Refusal("role_arn_shape")
    name = role.group("name").rsplit("/", 1)[-1]
    if identity.account != role.group("account") or identity.account not in request.accounts:
        raise Refusal("identity_account")
    if ROOT_ARN_RE.fullmatch(identity.arn):
        raise Refusal("identity_root")
    if FEDERATED_MARK in identity.arn:
        raise Refusal("identity_federated")
    match = ASSUMED_ROLE_ARN_RE.fullmatch(identity.arn)
    if match is None or match.group("role") != name or match.group("session") != ROLE_SESSION_NAME:
        raise Refusal("identity_role")
    if match.group("account") not in request.accounts or match.group("account") != identity.account:
        raise Refusal("identity_account")
    if assumed.arn is not None and assumed.arn != identity.arn:
        raise Refusal("identity_role")
    return name


def check_user_identity(identity: Identity, request: Request) -> str:
    """Without a role, only an IAM user in an allowed account may pass (spec §4 l.71-73, r1 N2)."""
    if identity.account not in request.accounts:
        raise Refusal("identity_account")
    if ROOT_ARN_RE.fullmatch(identity.arn):
        raise Refusal("identity_root")
    if FEDERATED_MARK in identity.arn:
        raise Refusal("identity_federated")
    match = USER_ARN_RE.fullmatch(identity.arn)
    if match is None:
        raise Refusal("identity_not_user")
    if match.group("account") not in request.accounts or match.group("account") != identity.account:
        raise Refusal("identity_account")
    name = match.group("name").rsplit("/", 1)[-1]
    if not 1 <= len(name) <= 64:
        raise Refusal("identity_not_user")
    return name


def _list_response(operation, params: dict, denied_code: str) -> dict:
    response = _call(operation, params, denied_code, "policy_error")
    if not isinstance(response, dict):
        raise Refusal("policy_error")
    if response.get("IsTruncated") is True:
        raise Refusal("policy_truncated")
    return response


def _attached_arns(response: dict) -> list[str]:
    entries = response.get("AttachedPolicies")
    if not isinstance(entries, list):
        raise Refusal("policy_error")
    arns = []
    for entry in entries:
        arn = entry.get("PolicyArn") if isinstance(entry, dict) else None
        if not isinstance(arn, str) or not arn:
            raise Refusal("policy_error")
        arns.append(arn)
    return arns


def _policy_names(response: dict) -> list[str]:
    names = response.get("PolicyNames")
    if not isinstance(names, list) or any(not isinstance(name, str) for name in names):
        raise Refusal("policy_error")
    return names


def _group_names(response: dict) -> list[str]:
    groups = response.get("Groups")
    if not isinstance(groups, list):
        raise Refusal("policy_error")
    names = []
    for group in groups:
        name = group.get("GroupName") if isinstance(group, dict) else None
        if not isinstance(name, str) or not 1 <= len(name) <= 128:
            raise Refusal("policy_error")
        names.append(name)
    names = sorted(set(names))
    if len(names) > MAX_USER_GROUPS:
        # IAM's quota is 10 groups per user: more is not the account the proof expects, and the call-count budget
        # assumes it (r2 minor 3). Refuse before reading any group's policies.
        raise Refusal("policy_error")
    return names


def policy_document(raw):
    """The default version's document as parsed JSON: botocore hands back an object, the IAM wire
    carries a URL-encoded string; both are accepted, and anything else is a refusal (spec r2 b)."""
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw:
        raise Refusal("policy_additions")
    try:
        document = json.loads(urllib.parse.unquote(raw))
    except ValueError:
        raise Refusal("policy_additions") from None
    if not isinstance(document, dict):
        raise Refusal("policy_additions")
    return document


def _default_policy_document(iam, policy_arn: str, denied_code: str) -> dict:
    response = _call(iam.get_policy, {"PolicyArn": policy_arn}, denied_code, "policy_error")
    policy = response.get("Policy") if isinstance(response, dict) else None
    version = policy.get("DefaultVersionId") if isinstance(policy, dict) else None
    if not isinstance(version, str) or not version:
        raise Refusal("policy_error")
    response = _call(iam.get_policy_version, {"PolicyArn": policy_arn, "VersionId": version},
                     denied_code, "policy_error")
    policy_version = response.get("PolicyVersion") if isinstance(response, dict) else None
    document = policy_version.get("Document") if isinstance(policy_version, dict) else None
    return policy_document(document)


def _check_policy_set(iam, attached_arns: list[str], request: Request, account: str,
                      denied_code: str) -> None:
    """The attached set is exactly the two managed read policies plus one customer-managed additions
    policy in the run's account, whose default version document hashes to the pinned value."""
    distinct = set(attached_arns)
    if not AWS_MANAGED_READ_POLICIES <= distinct:
        raise Refusal("policy_set")
    others = distinct - AWS_MANAGED_READ_POLICIES
    if len(others) != 1:
        raise Refusal("policy_set")
    additions_arn = next(iter(others))
    match = CUSTOMER_POLICY_ARN_RE.fullmatch(additions_arn)
    if match is None or match.group("account") != account:
        raise Refusal("policy_set")
    document = _default_policy_document(iam, additions_arn, denied_code)
    if canonical_sha256(document) != request.additions_policy_sha256:
        raise Refusal("policy_additions")


def simulate(iam, request: Request, policy_source_arn: str, denied_code: str) -> None:
    """The second read-only proof: every fixed write action is denied exactly once, with no context
    values and no truncation (spec §4 l.67-70)."""
    response = _call(iam.simulate_principal_policy,
                     {"PolicySourceArn": policy_source_arn, "ActionNames": list(request.write_actions)},
                     denied_code, "simulate_error")
    if not isinstance(response, dict):
        raise Refusal("simulate_error")
    if response.get("IsTruncated") is True:
        raise Refusal("simulate_truncated")
    results = response.get("EvaluationResults")
    if not isinstance(results, list):
        raise Refusal("simulate_results")
    seen: dict[str, list[tuple[str, object]]] = {}
    for entry in results:
        action = entry.get("EvalActionName") if isinstance(entry, dict) else None
        decision = entry.get("EvalDecision") if isinstance(entry, dict) else None
        if not isinstance(action, str) or not isinstance(decision, str):
            raise Refusal("simulate_results")
        seen.setdefault(action, []).append((decision, entry.get("MissingContextValues")))
    if set(seen) != set(request.write_actions) or any(len(values) != 1 for values in seen.values()):
        raise Refusal("simulate_results")
    for decision, context in (values[0] for values in seen.values()):
        if decision == "allowed":
            raise Refusal("simulate_allowed")
        if decision not in ("implicitDeny", "explicitDeny"):
            raise Refusal("simulate_results")
        if context:
            raise Refusal("simulate_context")


def role_proof(iam, request: Request, role_name: str, account: str) -> None:
    attached = _attached_arns(_list_response(iam.list_attached_role_policies,
                                             {"RoleName": role_name}, "policy_denied"))
    if _policy_names(_list_response(iam.list_role_policies, {"RoleName": role_name}, "policy_denied")):
        raise Refusal("policy_inline")
    _check_policy_set(iam, attached, request, account, "policy_denied")
    simulate(iam, request, request.role_arn, "simulate_denied")


def user_proof(iam, request: Request, user_name: str, user_arn: str, account: str) -> None:
    denied = "iam_session_denied" if request.source.session_token is not None else "policy_denied"
    attached = _attached_arns(_list_response(iam.list_attached_user_policies,
                                             {"UserName": user_name}, denied))
    if _policy_names(_list_response(iam.list_user_policies, {"UserName": user_name}, denied)):
        raise Refusal("policy_inline")
    groups = _group_names(_list_response(iam.list_groups_for_user, {"UserName": user_name}, denied))
    for group in groups:
        attached += _attached_arns(_list_response(iam.list_attached_group_policies,
                                                  {"GroupName": group}, denied))
        if _policy_names(_list_response(iam.list_group_policies, {"GroupName": group}, denied)):
            raise Refusal("policy_inline")
    _check_policy_set(iam, attached, request, account, denied)
    simulate(iam, request, user_arn, "simulate_denied")


def _ok(identity: Identity, credentials: Credentials, role_assumed: bool, expiration) -> dict:
    return {"version": HELPER_VERSION, "ok": True, "account": identity.account, "arn": identity.arn,
            "user_id": identity.user_id, "access_key_id": credentials.access_key_id,
            "secret_access_key": credentials.secret_access_key,
            "session_token": credentials.session_token,
            "expiration": expiration.isoformat() if expiration is not None else None,
            "role_assumed": role_assumed}


def _run_role(request: Request, session) -> dict:
    source_sts = make_client(session, "sts", request.source)
    assumed = assume_role(source_sts, request)
    sts = make_client(session, "sts", assumed.credentials)
    iam = make_client(session, "iam", assumed.credentials)
    identity = caller_identity(sts)
    role_name = check_role_identity(identity, request, assumed)
    role_proof(iam, request, role_name, identity.account)
    return _ok(identity, assumed.credentials, True, assumed.expiration)


def _run_user(request: Request, session) -> dict:
    sts = make_client(session, "sts", request.source)
    iam = make_client(session, "iam", request.source)
    identity = caller_identity(sts)
    user_name = check_user_identity(identity, request)
    user_proof(iam, request, user_name, identity.arn, identity.account)
    return _ok(identity, request.source, False, None)


def run(wire, session=None) -> dict:
    """The whole gate after the parent's local checks: one parsed request in, one result dict out."""
    request = parse_request(wire)
    session = session if session is not None else build_session()
    if request.role_arn is not None:
        return _run_role(request, session)
    return _run_user(request, session)


def _silence_descriptor(stdout) -> None:
    """Point stdout's descriptor at the null device, so the interpreter's flush at exit cannot print a traceback
    about the closed pipe (the Python signal docs' SIGPIPE recipe; nit 2). A StringIO or a test double without a
    real descriptor is left alone."""
    try:
        descriptor = stdout.fileno()
        null = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null, descriptor)
        finally:
            os.close(null)
    except (AttributeError, OSError, ValueError):
        pass


def _emit(stdout, payload: dict, status: int) -> int:
    """One protocol line; a closed stdout is not a reason to print a traceback or a secret (n1, nit 2)."""
    try:
        stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
        stdout.flush()
    except OSError:
        _silence_descriptor(stdout)
    return status


def main(stdin=None, stdout=None) -> int:
    """Read one request, write exactly one JSON line, never stderr, never a traceback."""
    harden_environment()
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    try:
        raw = stdin.read(MAX_REQUEST_CHARS + 1)
        if not isinstance(raw, str) or len(raw) > MAX_REQUEST_CHARS:
            raise Refusal("request_shape")
        result = run(json.loads(raw))
    except Refusal as exc:
        return _emit(stdout, {"version": HELPER_VERSION, "ok": False, "code": exc.code}, 1)
    except (ValueError, UnicodeError):
        return _emit(stdout, {"version": HELPER_VERSION, "ok": False, "code": "request_shape"}, 1)
    except Exception:  # broad: the helper must answer one line, never a traceback (spec §4 l.90-92)
        return _emit(stdout, {"version": HELPER_VERSION, "ok": False, "code": "helper_internal"}, 2)
    return _emit(stdout, result, 0)


if __name__ == "__main__":
    sys.exit(main())
