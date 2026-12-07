"""NEXT 464b: the cloud check's account gate (spec §4) and its helper script, offline.

Spec: docs/superpowers/specs/2026-12-05-cloud-check-design.md, r4 (docs/next464-cloud-spec 63bb9480).
464a (scanengine/cloudgate.py) is the local half; this file pins the half that talks to AWS:
`scanengine/cloudgate.py`'s `run_account_gate`, `HelperRequest`, `GateResult`, the pinned additions
policy hash and the strict helper protocol, and `scanengine/cloudgate_helper.py` (self-contained:
it runs with `-I` in Prowler's venv, so it imports stdlib + botocore only).

Every AWS answer here comes from botocore's Stubber; no moto, no endpoint, no DNS, no socket (the
autouse fixture trips on any connect/getaddrinfo). The only account is a made-up one, never moto's
default 123456789012 (spec §8 l.134). Fake keys/secrets carry `# pragma: allowlist secret`.
A secret is never printed by the product: the helper's one stdout line is the protocol's only
carrier of the session secret, and stderr, refusals, reprs and the gate's logs carry none (spec
§4 l.90-92, §8 l.140-141).
"""
import ast
import hashlib
import inspect
import io
import json
import logging
import os
import socket
import subprocess
import sys
import traceback
import urllib.parse
from datetime import date, datetime, timezone
from pathlib import Path

import botocore.httpsession
import botocore.loaders
import botocore.session
import pytest
import yaml
from botocore.stub import Stubber

from scanengine import cloudgate, cloudgate_helper as helper
from scanengine.engagement import EngagementError, checksum as doc_checksum
from scanengine.engagement import load_engagement
from scanengine.site import SiteError, load_site, scope_sha256

ACCT = "135792468024"                    # never moto's default 123456789012 (spec §8 l.134)
ACCT_OTHER = "246813579135"
ROLE_ARN = f"arn:aws:iam::{ACCT}:role/team/audit"
ROLE_NAME = "audit"
SESSION_NAME = "scan-cloud-gate"
ASSUMED_ARN = f"arn:aws:sts::{ACCT}:assumed-role/{ROLE_NAME}/{SESSION_NAME}"
USER_ARN = f"arn:aws:iam::{ACCT}:user/team/audit"
USER_NAME = "audit"
SECURITY_AUDIT = "arn:aws:iam::aws:policy/SecurityAudit"
VIEW_ONLY = "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"
ADDITIONS_ARN = f"arn:aws:iam::{ACCT}:policy/prowler-readonly-additions"

SOURCE_KEY = "AKIAIOSFODNN7EXAMPLE"                       # pragma: allowlist secret
SOURCE_SECRET = "fake-464b-source-secret-value"           # pragma: allowlist secret
SESSION_KEY = "ASIASESSIONKEYID0001"                      # pragma: allowlist secret
SESSION_SECRET = "fake-464b-session-secret-value"         # pragma: allowlist secret
SESSION_TOKEN = "fake-464b-session-token-value"           # pragma: allowlist secret
SOURCE_TOKEN = "fake-464c-source-session-token"           # pragma: allowlist secret
EXTERNAL_ID = "external-id-464b-value"                    # pragma: allowlist secret
SECRETS = (SOURCE_KEY, SOURCE_SECRET, SESSION_KEY, SESSION_SECRET, SESSION_TOKEN, EXTERNAL_ID)

# The environment a hardened helper may not inherit: proxies and CA stores that are not AWS_* variables (M1).
PROXY_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
             "http_proxy", "https_proxy", "all_proxy", "no_proxy")
TLS_CA_ENV = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR")
# The families the m6 review named as missing from the write-action backstop (each must stay in the list).
REQUIRED_WRITE_ACTIONS = frozenset({
    "sts:AssumeRole",
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AttachRolePolicy",
    "iam:UpdateAssumeRolePolicy", "iam:CreateRole", "iam:PutUserPolicy", "iam:AddUserToGroup",
    "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
    "ssm:SendCommand", "ssm:StartSession", "lambda:InvokeFunction", "lambda:UpdateFunctionCode",
    "ec2-instance-connect:SendSSHPublicKey",
    "ec2:ModifySnapshotAttribute", "s3:PutBucketAcl",
    "kms:ScheduleKeyDeletion", "organizations:LeaveOrganization",
    "secretsmanager:GetSecretValue", "s3:GetObject", "kms:Decrypt",
})

ADDITIONS_DOC = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["iam:GetPolicy"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["iam:GetPolicyVersion"], "Resource": "*"},
    ],
}
ADDITIONS_SHA = hashlib.sha256(
    json.dumps(ADDITIONS_DOC, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


# --- offline fixtures ----------------------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def no_network(monkeypatch, tmp_path):
    """No endpoint, no DNS, no socket: every AWS answer is stubbed (spec §8 l.130). A test that hardens must leave
    the environment as it found it: this one variable is set by harden_environment and was absent before (r2 minor 2)."""
    assert "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS" not in os.environ, (
        "a previous test leaked AWS_IGNORE_CONFIGURED_ENDPOINT_URLS: the fixture's unroutable endpoint stops applying")
    empty = tmp_path / "empty-aws"
    empty.write_text("", encoding="utf-8")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(empty))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(empty))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://127.0.0.1:9")   # unroutable; nothing may reach it

    def boom(*args, **kwargs):
        raise AssertionError("the gate opened a socket")

    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(botocore.httpsession.URLLib3Session, "send", boom)


def register_hardened_env(monkeypatch):
    """Register every variable harden_environment may pop with monkeypatch, so teardown restores it (n4)."""
    for name in list(os.environ):
        if name.startswith("AWS_"):
            monkeypatch.delenv(name, raising=False)
    for name in PROXY_ENV + TLS_CA_ENV:
        monkeypatch.delenv(name, raising=False)
    # r2 minor 2: harden_environment also sets this one, which is not AWS_* and may have been absent before the
    # test. setenv on the absent name records that absence, so teardown deletes whatever harden_environment set.
    monkeypatch.setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "false")


def harden_with(monkeypatch, **env):
    """Register (n4), then set `env` poisoned and harden. Delenv-before-setenv means a variable the helper removes
    is restored either way."""
    register_hardened_env(monkeypatch)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    helper.harden_environment()


# --- helper: request wire and fake AWS clients ---------------------------------------------------------------------

def wire(role_arn=ROLE_ARN, external_id=None, additions_sha=ADDITIONS_SHA,
         actions=("ec2:RunInstances", "s3:PutObject"), accounts=(ACCT,), source=None):
    return {
        "version": 1,
        "source": source or {"access_key_id": SOURCE_KEY, "secret_access_key": SOURCE_SECRET,
                             "session_token": None},
        "role_arn": role_arn,
        "external_id": external_id,
        "accounts": list(accounts),
        "additions_policy_sha256": additions_sha,
        "write_actions": list(actions),
    }


class Recorder:
    """A client proxy that records the operations called on it, so the test can pin the exact order."""

    def __init__(self, client, log):
        self._client = client
        self._log = log

    def __getattr__(self, name):
        attribute = getattr(self._client, name)
        if not callable(attribute):
            return attribute

        def recorded(**kwargs):
            self._log.append(name)
            return attribute(**kwargs)

        return recorded


def client_for(service, key_id, log):
    """A real botocore client (so Stubber validates shapes) behind a recorder, plus its Stubber."""
    session = botocore.session.get_session()
    client = session.create_client(
        service, region_name="us-east-1", aws_access_key_id=key_id,
        aws_secret_access_key=SOURCE_SECRET, aws_session_token=None)
    stub = Stubber(client)
    return stub, Recorder(client, log)


class FakeSession:
    """What the helper's `session.create_client` sees: it records the explicit credentials it was
    given and returns the prepared, stubbed client."""

    def __init__(self):
        self.calls = []
        self.clients = {}

    def create_client(self, service, **kwargs):
        key = kwargs.get("aws_access_key_id")
        self.calls.append((service, key, kwargs))
        return self.clients[(service, key)]

    def key_ids(self):
        return [call[1] for call in self.calls]


def role_clients(log):
    session = FakeSession()
    source_stub, source_sts = client_for("sts", SOURCE_KEY, log)
    session_stub, session_sts = client_for("sts", SESSION_KEY, log)
    iam_stub, iam = client_for("iam", SESSION_KEY, log)
    session.clients = {("sts", SOURCE_KEY): source_sts, ("sts", SESSION_KEY): session_sts,
                       ("iam", SESSION_KEY): iam}
    return session, {"source_sts": source_stub, "session_sts": session_stub, "iam": iam_stub}


def user_clients(log):
    session = FakeSession()
    sts_stub, sts = client_for("sts", SOURCE_KEY, log)
    iam_stub, iam = client_for("iam", SOURCE_KEY, log)
    session.clients = {("sts", SOURCE_KEY): sts, ("iam", SOURCE_KEY): iam}
    return session, {"sts": sts_stub, "iam": iam_stub}


def activate(*stubs):
    for stub in stubs:
        stub.activate()


def no_pending(*stubs):
    for stub in stubs:
        stub.assert_no_pending_responses()


def assume_response(arn=ASSUMED_ARN, key_id=SESSION_KEY):
    return {"Credentials": {"AccessKeyId": key_id, "SecretAccessKey": SESSION_SECRET,
                            "SessionToken": SESSION_TOKEN, "Expiration": "2026-12-10T11:00:00+00:00"},
            "AssumedRoleUser": {"AssumedRoleId": "AROAEXAMPLE:scan-cloud-gate", "Arn": arn}}


def identity_response(account=ACCT, arn=ASSUMED_ARN):
    return {"UserId": "AROAEXAMPLE:scan-cloud-gate", "Account": account, "Arn": arn}


def attached(*arns):
    return {"AttachedPolicies": [{"PolicyName": arn.rsplit("/", 1)[-1], "PolicyArn": arn} for arn in arns],
            "IsTruncated": False}


def policy_document_stub(document=ADDITIONS_DOC):
    return {"PolicyVersion": {"Document": urllib.parse.quote(json.dumps(document)),
                              "VersionId": "v1", "IsDefaultVersion": True}}


def simulate_ok(actions, decision="implicitDeny"):
    return {"EvaluationResults": [{"EvalActionName": action, "EvalDecision": decision} for action in actions],
            "IsTruncated": False}


ASSUME_PARAMS = {"RoleArn": ROLE_ARN, "RoleSessionName": SESSION_NAME, "DurationSeconds": 3600}
POST_ROLE_PARAMS = [("list_attached_role_policies", {"RoleName": ROLE_NAME}),
                    ("list_role_policies", {"RoleName": ROLE_NAME})]


def add_role_prefix(stubs, *, attached_arns=(SECURITY_AUDIT, VIEW_ONLY, ADDITIONS_ARN),
                    inline=(), attachment_truncated=False, external_id=None):
    params = dict(ASSUME_PARAMS)
    if external_id is not None:
        params["ExternalId"] = external_id
    stubs["source_sts"].add_response("assume_role", assume_response(), params)
    stubs["session_sts"].add_response("get_caller_identity", identity_response(), {})
    stubs["iam"].add_response("list_attached_role_policies",
                              {"AttachedPolicies": attached(*attached_arns)["AttachedPolicies"],
                               "IsTruncated": attachment_truncated}, {"RoleName": ROLE_NAME})
    stubs["iam"].add_response("list_role_policies",
                              {"PolicyNames": list(inline), "IsTruncated": False}, {"RoleName": ROLE_NAME})


def add_additions_read(stubs, document=ADDITIONS_DOC):
    stubs["iam"].add_response("get_policy", {"Policy": {"Arn": ADDITIONS_ARN, "DefaultVersionId": "v1",
                                                        "PolicyName": "prowler-readonly-additions"}},
                              {"PolicyArn": ADDITIONS_ARN})
    stubs["iam"].add_response("get_policy_version", policy_document_stub(document),
                              {"PolicyArn": ADDITIONS_ARN, "VersionId": "v1"})


def add_role_happy(stubs, actions, *, attached_arns=(SECURITY_AUDIT, VIEW_ONLY, ADDITIONS_ARN),
                   document=ADDITIONS_DOC, external_id=None):
    add_role_prefix(stubs, attached_arns=attached_arns, external_id=external_id)
    add_additions_read(stubs, document)
    stubs["iam"].add_response("simulate_principal_policy", simulate_ok(actions),
                              {"PolicySourceArn": ROLE_ARN, "ActionNames": list(actions)})


def add_user_prefix(stubs, *, attached_arns=(SECURITY_AUDIT, VIEW_ONLY, ADDITIONS_ARN), groups=()):
    stubs["sts"].add_response("get_caller_identity", identity_response(arn=USER_ARN), {})
    stubs["iam"].add_response("list_attached_user_policies", attached(*attached_arns), {"UserName": USER_NAME})
    stubs["iam"].add_response("list_user_policies", {"PolicyNames": [], "IsTruncated": False},
                              {"UserName": USER_NAME})
    stubs["iam"].add_response("list_groups_for_user",
                              {"Groups": [{"Path": "/", "GroupName": name,
                                           "GroupId": f"AGPAEXAMPLEGROUP{index:02d}",
                                           "Arn": f"arn:aws:iam::{ACCT}:group/{name}",
                                           "CreateDate": "2026-01-01T00:00:00+00:00"}
                                          for index, name in enumerate(groups)],
                               "IsTruncated": False}, {"UserName": USER_NAME})
    for name in sorted(groups):
        stubs["iam"].add_response("list_attached_group_policies", attached(), {"GroupName": name})
        stubs["iam"].add_response("list_group_policies", {"PolicyNames": [], "IsTruncated": False},
                                  {"GroupName": name})


def assert_refused(code, fn, *args, **kwargs):
    with pytest.raises((helper.Refusal, cloudgate.CloudRefusal)) as caught:
        fn(*args, **kwargs)
    assert getattr(caught.value, "code", None) == code, f"expected {code}, got {caught.value!r}"
    return caught.value


def leak_texts(exc):
    return [str(exc), repr(exc), "".join(traceback.format_exception(exc))]


def armed_traceback(exc, value):
    """464b r3 carry: a reporter that captured frame locals WOULD print `value`. This proves the frame of
    the exception really holds it, so the render pins below are not vacuous (a capture_locals render is
    the trap; the product must never use one)."""
    rendered = "".join(traceback.TracebackException.from_exception(exc, capture_locals=True).format())
    assert value in rendered, "the planted value must sit in a frame's locals for this pin to mean anything"
    return rendered


def assert_renders_message_only(exc, *values):
    """The one renderer (`cloudgate.refusal_text`), str/repr, the CLI's one-line form (`scan: <message>`)
    and a normal traceback all carry the name and fixed detail, never a secret or a frame's locals."""
    texts = [cloudgate.refusal_text(exc), str(exc), repr(exc), f"scan: {cloudgate.refusal_text(exc)}",
             "".join(traceback.format_exception(exc))]
    assert_no_leak(texts, *values)


def assert_no_leak(texts, *values):
    for text in texts:
        for value in values:
            assert value not in text, "a secret value was echoed"


# --- helper: the role path ------------------------------------------------------------------------------------------

def test_role_gate_calls_in_order_and_returns_the_assumed_session_credentials(monkeypatch):
    """§4 l.59-63: with role_arn, AssumeRole (with ExternalId) is the FIRST call, then GetCallerIdentity with
    the session; the return names that role's assumed-role ARN and the session credentials (the source key never
    reaches the later steps: §3 l.41-44, r1 N1). §4 l.89-91: fixed client timeouts, one JSON line."""
    actions = ("ec2:RunInstances", "s3:PutObject")
    log = []
    session, stubs = role_clients(log)
    add_role_happy(stubs, actions, external_id=EXTERNAL_ID)
    activate(*stubs.values())
    # P4: never the default chain; harden must also clear the metadata flag itself (m5), so it is removed first.
    harden_with(monkeypatch, AWS_PROFILE="poisoned",
                AWS_ACCESS_KEY_ID="poisoned-key-do-not-use")  # pragma: allowlist secret

    result = helper.run(wire(external_id=EXTERNAL_ID, actions=actions), session=session)

    assert result["ok"] is True
    assert result["account"] == ACCT and result["arn"] == ASSUMED_ARN
    assert result["access_key_id"] == SESSION_KEY
    assert result["access_key_id"] != SOURCE_KEY, "the child must not run as the source key"
    assert result["secret_access_key"] == SESSION_SECRET
    assert result["session_token"] == SESSION_TOKEN
    assert result["role_assumed"] is True
    assert result["expiration"].startswith("2026-12-10T11:00:00")
    assert log == ["assume_role", "get_caller_identity", "list_attached_role_policies", "list_role_policies",
                   "get_policy", "get_policy_version", "simulate_principal_policy"]
    no_pending(*stubs.values())
    assert session.key_ids() == [SOURCE_KEY, SESSION_KEY, SESSION_KEY]
    for service, key_id, kwargs in session.calls:
        assert kwargs["aws_access_key_id"] == key_id, "every client gets explicit credentials"
        assert kwargs["aws_secret_access_key"], "every client gets explicit credentials"
        assert kwargs["endpoint_url"] == helper.FIXED_ENDPOINTS[service], "the fixed endpoint, not the env's (M1)"
        assert kwargs["verify"] is True, "TLS is always verified against the system trust store (M1)"
        config = kwargs["config"]
        assert (config.connect_timeout, config.read_timeout) == (1, 1)
        assert config.retries["total_max_attempts"] == 1
    assert os.environ.get("AWS_EC2_METADATA_DISABLED") == "true"
    assert "AWS_PROFILE" not in os.environ and "AWS_ACCESS_KEY_ID" not in os.environ


def test_role_gate_external_id_parameter():
    """§4 l.59: with ExternalId when one is configured; absent otherwise."""
    actions = ("ec2:RunInstances",)
    log = []
    session, stubs = role_clients(log)
    add_role_prefix(stubs)
    add_additions_read(stubs)
    stubs["iam"].add_response("simulate_principal_policy", simulate_ok(actions),
                              {"PolicySourceArn": ROLE_ARN, "ActionNames": list(actions)})
    activate(*stubs.values())
    # the stub's expected params carry no ExternalId: a helper that sent one would fail this test
    assert helper.run(wire(external_id=None, actions=actions), session=session)["ok"] is True
    no_pending(*stubs.values())


# --- the fixed target and the time budget (M1, pen ruling) ----------------------------------------------------------

def test_harden_environment_strips_endpoints_tls_proxies_and_the_chain(monkeypatch):
    """M1 (b): every AWS_* variable (endpoint, FIPS, config files, key ids, profile), the proxy variables in both
    cases and the non-AWS CA stores are gone; only the four settings the helper sets itself remain."""
    harden_with(monkeypatch,
                AWS_ENDPOINT_URL="https://192.0.2.11", AWS_ENDPOINT_URL_STS="https://192.0.2.12",
                AWS_ENDPOINT_URL_IAM="https://192.0.2.13", AWS_CA_BUNDLE="/nonexistent/ca2.pem",
                AWS_USE_FIPS_ENDPOINT="true", AWS_PROFILE="poisoned",
                AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE",   # pragma: allowlist secret
                AWS_CONFIG_FILE="/nonexistent/poisoned-config",
                HTTPS_PROXY="http://192.0.2.14:3128", https_proxy="http://192.0.2.14:3128",
                NO_PROXY="example.com", REQUESTS_CA_BUNDLE="/nonexistent/ca3.pem",
                CURL_CA_BUNDLE="/nonexistent/ca4.pem", SSL_CERT_FILE="/nonexistent/ca5.pem",
                SSL_CERT_DIR="/nonexistent/ca6")
    kept = {"AWS_EC2_METADATA_DISABLED", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
            "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"}
    assert {name for name in os.environ if name.startswith("AWS_")} == kept
    assert os.environ["AWS_EC2_METADATA_DISABLED"] == "true"
    assert os.environ["AWS_CONFIG_FILE"] == os.devnull
    assert os.environ["AWS_SHARED_CREDENTIALS_FILE"] == os.devnull
    assert os.environ["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] == "true"
    for name in PROXY_ENV + TLS_CA_ENV:
        assert name not in os.environ, f"{name} survived the hardening"
    assert not hasattr(helper, "DEFAULT_CHAIN_ENV"), "the unused constant has no reader; it must not come back (nit 5)"


def test_a_hardening_test_leaves_no_hardened_variable_behind(monkeypatch):
    """r2 minor 2: after a test that hardens, teardown restores the environment; AWS_IGNORE_CONFIGURED_ENDPOINT_URLS
    is the one variable harden_environment sets that was absent before, so it must be gone again (P8)."""
    with monkeypatch.context() as inner:
        harden_with(inner, AWS_PROFILE="poisoned")
        assert os.environ["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] == "true"
    assert "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS" not in os.environ


def test_a_real_botocore_session_resolves_the_fixed_endpoints_under_a_poisoned_environment(monkeypatch, tmp_path):
    """M1 (d): a REAL botocore session, no call sent, under the full poisoned env AND a poisoned config file: both
    clients still resolve to the fixed AWS endpoints and verify TLS."""
    config = tmp_path / "poisoned-config"
    config.write_text("[default]\nendpoint_url = https://192.0.2.10\nca_bundle = /nonexistent/ca.pem\n",
                      encoding="utf-8")
    harden_with(monkeypatch,
                AWS_ENDPOINT_URL="https://192.0.2.11", AWS_ENDPOINT_URL_STS="https://192.0.2.12",
                AWS_ENDPOINT_URL_IAM="https://192.0.2.13", AWS_CONFIG_FILE=str(config),
                AWS_CA_BUNDLE="/nonexistent/ca2.pem", REQUESTS_CA_BUNDLE="/nonexistent/ca3.pem",
                HTTPS_PROXY="http://192.0.2.14:3128", AWS_USE_FIPS_ENDPOINT="true")
    session = helper.build_session()
    # nit 1: the loader must search botocore's built-in data only; deleting register_component left this green.
    assert session.get_component("data_loader").search_paths == [botocore.loaders.Loader.BUILTIN_DATA_PATH]
    credentials = helper.Credentials(SOURCE_KEY, SOURCE_SECRET, None)
    for service, endpoint in (("sts", "https://sts.us-east-1.amazonaws.com"),
                              ("iam", "https://iam.amazonaws.com")):
        client = helper.make_client(session, service, credentials)
        assert client.meta.endpoint_url == endpoint
        assert client._endpoint.http_session._verify is True
        assert client.meta.config.retries["total_max_attempts"] == 1


def test_the_helpers_worst_case_fits_the_sixty_second_runner_timeout():
    """Pen ruling: the helper's own worst case must fit in 60 s. The user path is deepest: 4 calls + 2 per group for
    IAM's 10-group quota + 3 = 27 calls; 27 x 1 attempt x (1 s connect + 1 s read) = 54 s of socket time. The role
    path is 7 calls x 2 s = 14 s. This figure is a sum of per-socket-operation timeouts, not a wall-clock bound:
    urllib3's read timeout runs between consecutive reads (a slow multi-read response can exceed it), DNS does not
    obey it, and TLS work is outside it; the hard wall-clock bound is the runner's 60 s process-group kill (464c)."""
    config = helper.CLIENT_CONFIG
    assert config.connect_timeout == 1 and config.read_timeout == 1, "fail closed: 1 s connect, 1 s read"
    per_call_seconds = config.connect_timeout + config.read_timeout
    attempts = config.retries["total_max_attempts"]
    user_path_calls = 4 + 2 * helper.MAX_USER_GROUPS + 3
    role_path_calls = 7
    assert attempts == 1
    assert user_path_calls == 27, "the 27-call figure the comment states"
    assert user_path_calls * attempts * per_call_seconds <= 60
    assert role_path_calls * attempts * per_call_seconds <= 60


def test_the_time_budget_comment_states_what_the_bound_really_covers():
    """r2 minor 3 (a): the comment must not present the 54 s sum as a wall-clock bound; it names the per-read
    timeouts, DNS and TLS as outside it and the runner's 60 s process-group kill as the hard bound. A text pin,
    because the claim is text."""
    source = inspect.getsource(helper)
    for phrase in ("sum of per-socket-operation timeouts", "DNS", "TLS", "hard wall-clock bound",
                   "process-group kill"):
        assert phrase in source, f"the time-budget comment must say {phrase!r}"


ROLE_IDENTITY_REFUSALS = [
    ("identity_account", identity_response(account=ACCT_OTHER,
                                           arn=f"arn:aws:sts::{ACCT_OTHER}:assumed-role/{ROLE_NAME}/{SESSION_NAME}")),
    ("identity_account", identity_response(account=ACCT_OTHER)),
    ("identity_root", identity_response(arn=f"arn:aws:iam::{ACCT}:root")),
    ("identity_federated", identity_response(arn=f"arn:aws:sts::{ACCT}:federated-user/ada")),
    ("identity_role", identity_response(arn=f"arn:aws:sts::{ACCT}:assumed-role/other/{SESSION_NAME}")),
    ("identity_role", identity_response(arn=USER_ARN)),
]


@pytest.mark.parametrize("code,identity", ROLE_IDENTITY_REFUSALS)
def test_role_identity_refused_before_any_iam_call(code, identity):
    """§4 l.60-61: the returned Account must be in the allowed set, and the ARN must be that role's assumed-role
    ARN; root and federated-user ARNs are refused by name. No IAM call follows a refusal (exact call count)."""
    actions = ("ec2:RunInstances",)
    log = []
    session, stubs = role_clients(log)
    stubs["source_sts"].add_response("assume_role", assume_response(), ASSUME_PARAMS)
    stubs["session_sts"].add_response("get_caller_identity", identity, {})
    activate(*stubs.values())
    assert_refused(code, helper.run, wire(actions=actions), session=session)
    assert log == ["assume_role", "get_caller_identity"]
    no_pending(stubs["source_sts"], stubs["session_sts"])


def test_role_identity_refuses_when_the_returned_account_is_not_the_role_arns():
    """m1: even when BOTH accounts are approved, the returned account must be the role ARN's account: real STS
    cannot diverge, but the pass record and 464c's per-finding check key on it."""
    actions = ("ec2:RunInstances",)
    other_arn = f"arn:aws:sts::{ACCT_OTHER}:assumed-role/{ROLE_NAME}/{SESSION_NAME}"
    log = []
    session, stubs = role_clients(log)
    stubs["source_sts"].add_response("assume_role", assume_response(arn=other_arn), ASSUME_PARAMS)
    stubs["session_sts"].add_response("get_caller_identity",
                                      identity_response(account=ACCT_OTHER, arn=other_arn), {})
    activate(*stubs.values())
    assert_refused("identity_account", helper.run,
                   wire(actions=actions, accounts=(ACCT, ACCT_OTHER)), session=session)
    assert log == ["assume_role", "get_caller_identity"]
    no_pending(stubs["source_sts"], stubs["session_sts"])


def test_a_different_assumed_role_user_arn_is_refused():
    """m8(a): the AssumedRoleUser ARN the AssumeRole response names must equal the caller ARN GetCallerIdentity
    returns; with both valid-looking, a mismatch is still a refusal."""
    actions = ("ec2:RunInstances",)
    log = []
    session, stubs = role_clients(log)
    stubs["source_sts"].add_response(
        "assume_role", assume_response(arn=f"arn:aws:sts::{ACCT}:assumed-role/{ROLE_NAME}/scan-cloud-gate-2"),
        ASSUME_PARAMS)
    stubs["session_sts"].add_response("get_caller_identity", identity_response(), {})
    activate(*stubs.values())
    assert_refused("identity_role", helper.run, wire(actions=actions), session=session)
    assert log == ["assume_role", "get_caller_identity"]
    no_pending(stubs["source_sts"], stubs["session_sts"])


def test_a_non_canonical_session_name_is_refused():
    """n2: the assumed-role ARN's session must be exactly scan-cloud-gate. Real STS returns only our ROLE_SESSION_NAME,
    but the helper must not accept a different session when both sides name the same ARN."""
    actions = ("ec2:RunInstances",)
    other = f"arn:aws:sts::{ACCT}:assumed-role/{ROLE_NAME}/other"
    log = []
    session, stubs = role_clients(log)
    stubs["source_sts"].add_response("assume_role", assume_response(arn=other), ASSUME_PARAMS)
    stubs["session_sts"].add_response("get_caller_identity", identity_response(arn=other), {})
    activate(*stubs.values())
    assert_refused("identity_role", helper.run, wire(actions=actions), session=session)
    assert log == ["assume_role", "get_caller_identity"]
    no_pending(stubs["source_sts"], stubs["session_sts"])


def test_assume_role_denied_is_a_named_refusal_and_nothing_follows():
    """§4 l.56: each step fails closed with a named code, never raw botocore text; nothing after it runs."""
    log = []
    session, stubs = role_clients(log)
    stubs["source_sts"].add_client_error("assume_role", service_error_code="AccessDenied",
                                         http_status_code=403, expected_params=ASSUME_PARAMS)
    activate(stubs["source_sts"])
    exc = assert_refused("assume_role_denied", helper.run, wire(), session=session)
    assert "AccessDenied" not in str(exc), "raw provider text must not be echoed"
    assert log == ["assume_role"]
    no_pending(stubs["source_sts"])


ROLE_POLICY_SET_REFUSALS = [
    ("missing a managed read policy", (SECURITY_AUDIT, ADDITIONS_ARN)),
    ("missing the additions policy", (SECURITY_AUDIT, VIEW_ONLY)),
    ("an extra AWS managed policy", (SECURITY_AUDIT, VIEW_ONLY, ADDITIONS_ARN,
                                     "arn:aws:iam::aws:policy/AdministratorAccess")),
    ("two customer policies", (SECURITY_AUDIT, VIEW_ONLY, ADDITIONS_ARN, f"arn:aws:iam::{ACCT}:policy/other")),
    ("the additions policy in another account",
     (SECURITY_AUDIT, VIEW_ONLY, f"arn:aws:iam::{ACCT_OTHER}:policy/prowler-readonly-additions")),
    ("an AWS managed replacement", (SECURITY_AUDIT, "arn:aws:iam::aws:policy/ReadOnlyAccess", ADDITIONS_ARN)),
]


@pytest.mark.parametrize("why,attached_arns", ROLE_POLICY_SET_REFUSALS)
def test_role_attached_policies_must_be_exactly_the_allowed_set(why, attached_arns):
    """§4 l.64-67: attached and inline policies must be EXACTLY SecurityAudit + ViewOnlyAccess + our pinned
    additions policy; anything else, or an unreadable list, is a refusal. A bad set refuses before GetPolicy."""
    actions = ("ec2:RunInstances",)
    log = []
    session, stubs = role_clients(log)
    add_role_prefix(stubs, attached_arns=attached_arns)
    activate(*stubs.values())
    assert_refused("policy_set", helper.run, wire(actions=actions), session=session)
    assert log == ["assume_role", "get_caller_identity", "list_attached_role_policies", "list_role_policies"]
    no_pending(*stubs.values())


def test_role_inline_policy_is_refused():
    """§4 l.65: the attached AND inline policies must be exactly the allowed set; any inline policy refuses."""
    actions = ("ec2:RunInstances",)
    log = []
    session, stubs = role_clients(log)
    add_role_prefix(stubs, inline=("extra",))
    activate(*stubs.values())
    assert_refused("policy_inline", helper.run, wire(actions=actions), session=session)
    no_pending(*stubs.values())


@pytest.mark.parametrize("op,response", [
    ("list_attached_role_policies", {"AttachedPolicies": [], "IsTruncated": True}),
    ("list_role_policies", {"PolicyNames": [], "IsTruncated": True}),
])
def test_role_truncated_list_refuses(op, response):
    """§4 l.75: any List call with IsTruncated true refuses."""
    actions = ("ec2:RunInstances",)
    log = []
    session, stubs = role_clients(log)
    stubs["source_sts"].add_response("assume_role", assume_response(), ASSUME_PARAMS)
    stubs["session_sts"].add_response("get_caller_identity", identity_response(), {})
    if op == "list_attached_role_policies":
        stubs["iam"].add_response(op, response, {"RoleName": ROLE_NAME})
    else:
        stubs["iam"].add_response("list_attached_role_policies",
                                  attached(SECURITY_AUDIT, VIEW_ONLY, ADDITIONS_ARN), {"RoleName": ROLE_NAME})
        stubs["iam"].add_response(op, response, {"RoleName": ROLE_NAME})
    activate(*stubs.values())
    assert_refused("policy_truncated", helper.run, wire(actions=actions), session=session)
    no_pending(*stubs.values())


def test_additions_document_is_url_decoded_and_matched_by_canonical_hash():
    """§4 l.79-83: the additions policy is matched by its default version document's canonical hash; IAM returns
    it URL-encoded, so it is decoded before JSON parsing (r2 b). A different document refuses."""
    actions = ("ec2:RunInstances",)
    log = []
    session, stubs = role_clients(log)
    add_role_prefix(stubs)
    add_additions_read(stubs, ADDITIONS_DOC)
    stubs["iam"].add_response("simulate_principal_policy", simulate_ok(actions),
                              {"PolicySourceArn": ROLE_ARN, "ActionNames": list(actions)})
    activate(*stubs.values())
    assert helper.run(wire(actions=actions), session=session)["ok"] is True
    no_pending(*stubs.values())

    log = []
    session, stubs = role_clients(log)
    add_role_prefix(stubs)
    add_additions_read(stubs, {"Version": "2012-10-17", "Statement": []})
    activate(stubs["source_sts"], stubs["session_sts"], stubs["iam"])
    assert_refused("policy_additions", helper.run, wire(actions=actions), session=session)
    no_pending(*stubs.values())


@pytest.mark.parametrize("raw", [
    urllib.parse.quote(json.dumps(ADDITIONS_DOC)),      # what the IAM wire carries (botocore parses it)
    json.dumps(ADDITIONS_DOC, indent=2),                # already decoded
    ADDITIONS_DOC,                                      # some parsers hand back an object
])
def test_policy_document_accepts_the_wire_shapes(raw):
    """The document arrives as botocore's parsed object today; the raw string shapes are accepted too, and the
    canonical hash is over the parsed document, not its whitespace or key order."""
    assert helper.canonical_sha256(helper.policy_document(raw)) == ADDITIONS_SHA


@pytest.mark.parametrize("raw", ["", "not json", "[]", None, 42])
def test_policy_document_refuses_garbage(raw):
    assert_refused("policy_additions", helper.policy_document, raw)


@pytest.mark.parametrize("mutate,code", [
    (lambda r: r.update(IsTruncated=True), "simulate_truncated"),
    (lambda r: r.update(EvaluationResults=r["EvaluationResults"][:-1]), "simulate_results"),
    (lambda r: r["EvaluationResults"].append({"EvalActionName": "ec2:DeleteVpc", "EvalDecision": "implicitDeny"}),
     "simulate_results"),
    (lambda r: r["EvaluationResults"].append(dict(r["EvaluationResults"][0])), "simulate_results"),
    (lambda r: r["EvaluationResults"][0].update(EvalDecision="allowed"), "simulate_allowed"),
    (lambda r: r["EvaluationResults"][0].update(EvalDecision="maybe"), "simulate_results"),
    (lambda r: r["EvaluationResults"][0].update(MissingContextValues=["aws:SourceIp"]), "simulate_context"),
])
def test_simulate_principal_policy_rules(mutate, code):
    """§4 l.67-70: refuse unless every fixed write action has exactly one result, each decision is implicitDeny or
    explicitDeny, MissingContextValues is empty and IsTruncated is false."""
    actions = ("ec2:RunInstances", "s3:PutObject")
    response = simulate_ok(actions)
    mutate(response)
    log = []
    session, stubs = role_clients(log)
    add_role_prefix(stubs)
    add_additions_read(stubs)
    stubs["iam"].add_response("simulate_principal_policy", response,
                              {"PolicySourceArn": ROLE_ARN, "ActionNames": list(actions)})
    activate(*stubs.values())
    assert_refused(code, helper.run, wire(actions=actions), session=session)
    no_pending(*stubs.values())


def test_a_denied_simulate_call_is_a_refusal():
    actions = ("ec2:RunInstances",)
    log = []
    session, stubs = role_clients(log)
    add_role_prefix(stubs)
    add_additions_read(stubs)
    stubs["iam"].add_client_error("simulate_principal_policy", service_error_code="AccessDenied",
                                  http_status_code=403,
                                  expected_params={"PolicySourceArn": ROLE_ARN, "ActionNames": list(actions)})
    activate(*stubs.values())
    assert_refused("simulate_denied", helper.run, wire(actions=actions), session=session)
    no_pending(*stubs.values())


# --- helper: the long-lived user path (r1 N2) ----------------------------------------------------------------------

def test_user_gate_order_and_the_user_policy_set():
    """§4 l.71-78 (r1 N2): without role_arn GetCallerIdentity is the first call and the caller must be an IAM user;
    the user's and each group's attached policies together must be exactly the allowed set, every inline list is
    empty, and the simulate call names the user ARN. The file's own fields are the child's credentials (§3 l.43-44)."""
    actions = ("ec2:RunInstances",)
    log = []
    session, stubs = user_clients(log)
    stubs["sts"].add_response("get_caller_identity", identity_response(arn=USER_ARN), {})
    stubs["iam"].add_response("list_attached_user_policies", attached(SECURITY_AUDIT), {"UserName": USER_NAME})
    stubs["iam"].add_response("list_user_policies", {"PolicyNames": [], "IsTruncated": False},
                              {"UserName": USER_NAME})
    stubs["iam"].add_response("list_groups_for_user",
                              {"Groups": [{"Path": "/", "GroupName": "audit", "GroupId": "AGPAEXAMPLEGROUP01",
                                           "Arn": f"arn:aws:iam::{ACCT}:group/audit",
                                           "CreateDate": "2026-01-01T00:00:00+00:00"},
                                          {"Path": "/", "GroupName": "viewers", "GroupId": "AGPAEXAMPLEGROUP02",
                                           "Arn": f"arn:aws:iam::{ACCT}:group/viewers",
                                           "CreateDate": "2026-01-01T00:00:00+00:00"}],
                               "IsTruncated": False}, {"UserName": USER_NAME})
    stubs["iam"].add_response("list_attached_group_policies", attached(VIEW_ONLY, ADDITIONS_ARN),
                              {"GroupName": "audit"})
    stubs["iam"].add_response("list_group_policies", {"PolicyNames": [], "IsTruncated": False}, {"GroupName": "audit"})
    stubs["iam"].add_response("list_attached_group_policies", attached(), {"GroupName": "viewers"})
    stubs["iam"].add_response("list_group_policies", {"PolicyNames": [], "IsTruncated": False}, {"GroupName": "viewers"})
    add_additions_read(stubs)
    stubs["iam"].add_response("simulate_principal_policy", simulate_ok(actions),
                              {"PolicySourceArn": USER_ARN, "ActionNames": list(actions)})
    activate(*stubs.values())

    result = helper.run(wire(role_arn=None, actions=actions), session=session)

    assert result["ok"] is True and result["role_assumed"] is False
    assert result["arn"] == USER_ARN and result["account"] == ACCT
    assert result["access_key_id"] == SOURCE_KEY and result["session_token"] is None
    assert result["expiration"] is None
    assert log == ["get_caller_identity", "list_attached_user_policies", "list_user_policies",
                   "list_groups_for_user", "list_attached_group_policies", "list_group_policies",
                   "list_attached_group_policies", "list_group_policies", "get_policy", "get_policy_version",
                   "simulate_principal_policy"]
    no_pending(*stubs.values())
    assert session.key_ids() == [SOURCE_KEY, SOURCE_KEY]


@pytest.mark.parametrize("code,arn", [
    ("identity_account", f"arn:aws:iam::{ACCT_OTHER}:user/audit"),
    ("identity_root", f"arn:aws:iam::{ACCT}:root"),
    ("identity_federated", f"arn:aws:sts::{ACCT}:federated-user/ada"),
    ("identity_not_user", ASSUMED_ARN),
    ("identity_not_user", f"arn:aws:iam::{ACCT}:role/audit"),
    ("identity_not_user", f"arn:aws:iam::{ACCT}:user/audité"),   # n3: \w is ASCII, as AWS's charset is
])
def test_user_identity_must_be_an_iam_user_in_an_allowed_account(code, arn):
    """§4 l.71-73: the caller ARN must be arn:aws:iam::<allowed acct>:user/<path/>name; an assumed-role or any
    other caller is refused; root and federated-user are refused by name."""
    log = []
    session, stubs = user_clients(log)
    stubs["sts"].add_response("get_caller_identity", identity_response(arn=arn), {})
    activate(stubs["sts"])
    assert_refused(code, helper.run, wire(role_arn=None), session=session)
    assert log == ["get_caller_identity"]
    no_pending(stubs["sts"])


@pytest.mark.parametrize("where", ["user", "group"])
def test_user_or_group_inline_policy_refuses(where):
    """§4 l.75: any inline policy refuses, the user's and the groups' alike."""
    log = []
    session, stubs = user_clients(log)
    stubs["sts"].add_response("get_caller_identity", identity_response(arn=USER_ARN), {})
    stubs["iam"].add_response("list_attached_user_policies",
                              attached(SECURITY_AUDIT, VIEW_ONLY, ADDITIONS_ARN), {"UserName": USER_NAME})
    stubs["iam"].add_response("list_user_policies",
                              {"PolicyNames": ["inline"] if where == "user" else [], "IsTruncated": False},
                              {"UserName": USER_NAME})
    if where == "group":
        stubs["iam"].add_response("list_groups_for_user",
                                  {"Groups": [{"Path": "/", "GroupName": "audit", "GroupId": "AGPAEXAMPLEGROUP01",
                                               "Arn": f"arn:aws:iam::{ACCT}:group/audit",
                                               "CreateDate": "2026-01-01T00:00:00+00:00"}],
                                   "IsTruncated": False}, {"UserName": USER_NAME})
        stubs["iam"].add_response("list_attached_group_policies", attached(), {"GroupName": "audit"})
        stubs["iam"].add_response("list_group_policies", {"PolicyNames": ["inline"], "IsTruncated": False},
                                  {"GroupName": "audit"})
    activate(*stubs.values())
    assert_refused("policy_inline", helper.run, wire(role_arn=None), session=session)
    no_pending(*stubs.values())


@pytest.mark.parametrize("attached_arns", [
    (SECURITY_AUDIT, VIEW_ONLY),
    (SECURITY_AUDIT, VIEW_ONLY, ADDITIONS_ARN, "arn:aws:iam::aws:policy/AdministratorAccess"),
])
def test_user_policy_set_is_exact(attached_arns):
    """§4 l.74-75: the user's and groups' policies together must be EXACTLY the allowed set."""
    log = []
    session, stubs = user_clients(log)
    stubs["sts"].add_response("get_caller_identity", identity_response(arn=USER_ARN), {})
    stubs["iam"].add_response("list_attached_user_policies", attached(*attached_arns), {"UserName": USER_NAME})
    stubs["iam"].add_response("list_user_policies", {"PolicyNames": [], "IsTruncated": False},
                              {"UserName": USER_NAME})
    stubs["iam"].add_response("list_groups_for_user", {"Groups": [], "IsTruncated": False}, {"UserName": USER_NAME})
    activate(*stubs.values())
    assert_refused("policy_set", helper.run, wire(role_arn=None), session=session)
    no_pending(*stubs.values())


@pytest.mark.parametrize("op", ["list_attached_user_policies", "list_user_policies", "list_groups_for_user"])
def test_user_truncated_list_refuses(op):
    """§4 l.75: any List call with IsTruncated true refuses (the user's lists and each group's)."""
    log = []
    session, stubs = user_clients(log)
    stubs["sts"].add_response("get_caller_identity", identity_response(arn=USER_ARN), {})
    if op == "list_attached_user_policies":
        stubs["iam"].add_response(op, {"AttachedPolicies": [], "IsTruncated": True}, {"UserName": USER_NAME})
    else:
        stubs["iam"].add_response("list_attached_user_policies",
                                  attached(SECURITY_AUDIT, VIEW_ONLY, ADDITIONS_ARN), {"UserName": USER_NAME})
        if op == "list_user_policies":
            stubs["iam"].add_response(op, {"PolicyNames": [], "IsTruncated": True}, {"UserName": USER_NAME})
        else:
            stubs["iam"].add_response("list_user_policies", {"PolicyNames": [], "IsTruncated": False},
                                      {"UserName": USER_NAME})
            stubs["iam"].add_response(op, {"Groups": [], "IsTruncated": True}, {"UserName": USER_NAME})
    activate(*stubs.values())
    assert_refused("policy_truncated", helper.run, wire(role_arn=None), session=session)
    no_pending(*stubs.values())


def test_more_than_ten_groups_is_a_policy_error_before_any_group_call():
    """r2 minor 3 (b): IAM's quota is 10 groups per user, and the 27-call time budget assumes it; an answer with
    more groups is not the account we expect, so it refuses before reading any group's policies."""
    log = []
    session, stubs = user_clients(log)
    stubs["sts"].add_response("get_caller_identity", identity_response(arn=USER_ARN), {})
    stubs["iam"].add_response("list_attached_user_policies",
                              attached(SECURITY_AUDIT, VIEW_ONLY, ADDITIONS_ARN), {"UserName": USER_NAME})
    stubs["iam"].add_response("list_user_policies", {"PolicyNames": [], "IsTruncated": False},
                              {"UserName": USER_NAME})
    groups = [{"Path": "/", "GroupName": f"g{index}", "GroupId": f"AGPAEXAMPLEGROUP{index:02d}",
               "Arn": f"arn:aws:iam::{ACCT}:group/g{index}",
               "CreateDate": "2026-01-01T00:00:00+00:00"} for index in range(helper.MAX_USER_GROUPS + 1)]
    stubs["iam"].add_response("list_groups_for_user", {"Groups": groups, "IsTruncated": False},
                              {"UserName": USER_NAME})
    activate(*stubs.values())
    assert_refused("policy_error", helper.run, wire(role_arn=None), session=session)
    assert log == ["get_caller_identity", "list_attached_user_policies", "list_user_policies",
                   "list_groups_for_user"]
    no_pending(*stubs.values())


def test_user_session_token_iam_denial_names_the_way_out():
    """§4 l.76-78 (r2 d): a GetSessionToken session cannot call the IAM list APIs; that denial refuses with a
    named code that tells the operator to use role_arn or the user's long-lived key.

    464c r2 nit 4: the step that actually sends the token is pinned too: every client the helper makes
    carries the source's aws_session_token (mutant c2-helper-client-no-token)."""
    log = []
    session, stubs = user_clients(log)
    source = {"access_key_id": SOURCE_KEY, "secret_access_key": SOURCE_SECRET,
              "session_token": SESSION_TOKEN}
    stubs["sts"].add_response("get_caller_identity", identity_response(arn=USER_ARN), {})
    stubs["iam"].add_client_error("list_attached_user_policies", service_error_code="AccessDenied",
                                  http_status_code=403, expected_params={"UserName": USER_NAME})
    activate(*stubs.values())
    assert_refused("iam_session_denied", helper.run, wire(role_arn=None, source=source), session=session)
    assert session.calls and all(kwargs.get("aws_session_token") == SESSION_TOKEN
                                 for _, _, kwargs in session.calls), \
        "every client the helper creates must carry the source session token"
    assert "role_arn" in cloudgate.HELPER_REFUSAL_DETAILS["iam_session_denied"]
    no_pending(*stubs.values())


def test_a_long_lived_keys_iam_denial_is_an_ordinary_policy_refusal():
    log = []
    session, stubs = user_clients(log)
    stubs["sts"].add_response("get_caller_identity", identity_response(arn=USER_ARN), {})
    stubs["iam"].add_client_error("list_attached_user_policies", service_error_code="AccessDenied",
                                  http_status_code=403, expected_params={"UserName": USER_NAME})
    activate(*stubs.values())
    assert_refused("policy_denied", helper.run, wire(role_arn=None), session=session)
    no_pending(*stubs.values())


# --- helper: request shape, main and the shared canonical hash -----------------------------------------------------

BAD_WIRES = [
    ("not a mapping", []),
    ("unknown key", {**wire(), "extra": 1}),
    ("missing key", {key: value for key, value in wire().items() if key != "accounts"}),
    ("wrong version", {**wire(), "version": 2}),
    ("no accounts", wire(accounts=())),
    ("int account", {**wire(), "accounts": [135792468024]}),
    ("bad additions hash", wire(additions_sha="xyz")),
    ("no actions", wire(actions=())),
    ("bad action", wire(actions=["not-an-action"])),
    ("duplicate actions", wire(actions=["ec2:RunInstances", "ec2:RunInstances"])),   # m8(d)
    ("external id without a role", wire(role_arn=None, external_id=EXTERNAL_ID)),
    ("bad role arn", wire(role_arn=f"arn:aws:iam::{ACCT}:user/audit")),
    ("non-ascii role name", wire(role_arn=f"arn:aws:iam::{ACCT}:role/audité")),   # n3
    ("bad source key", wire(source={"access_key_id": "", "secret_access_key": "", "session_token": None})),
]


@pytest.mark.parametrize("why,shape", BAD_WIRES)
def test_helper_request_shape_is_strict(why, shape):
    """The helper is fed by our gate, but a garbage request is a named refusal before any client is created."""
    log = []
    session, stubs = role_clients(log)
    assert_refused("request_shape", helper.run, shape, session=session)
    assert session.calls == [], "no AWS client is created for a malformed request"


def test_helper_main_writes_one_json_line_and_never_a_traceback(monkeypatch, caplog):
    caplog.set_level("DEBUG")
    register_hardened_env(monkeypatch)
    log = []
    session, stubs = role_clients(log)
    actions = ("ec2:RunInstances",)
    add_role_happy(stubs, actions)
    activate(*stubs.values())
    monkeypatch.setattr(helper, "build_session", lambda: session)

    out = io.StringIO()
    rc = helper.main(stdin=io.StringIO(json.dumps(wire(actions=actions))), stdout=out)
    lines = [line for line in out.getvalue().splitlines() if line.strip()]
    assert rc == 0 and len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["ok"] is True and payload["access_key_id"] == SESSION_KEY
    assert SESSION_SECRET in lines[0], "the protocol line is the secret's only carrier"
    no_pending(*stubs.values())

    out = io.StringIO()
    assert helper.main(stdin=io.StringIO("not json"), stdout=out) == 1
    assert json.loads(out.getvalue()) == {"version": 1, "ok": False, "code": "request_shape"}

    def boom(*args, **kwargs):
        raise RuntimeError(f"raw text {SESSION_SECRET}")

    monkeypatch.setattr(helper, "run", boom)
    out = io.StringIO()
    assert helper.main(stdin=io.StringIO(json.dumps(wire())), stdout=out) == 2
    assert json.loads(out.getvalue()) == {"version": 1, "ok": False, "code": "helper_internal"}
    assert SESSION_SECRET not in out.getvalue() and SESSION_SECRET not in caplog.text


class _BrokenStdout:
    def write(self, text):
        raise BrokenPipeError("the parent went away")

    def flush(self):
        raise BrokenPipeError("the parent went away")


def test_a_broken_stdout_returns_the_status_instead_of_a_traceback(monkeypatch):
    """n1: a closed stdout (the parent went away) must not escape main; the exit status is still the protocol's."""
    register_hardened_env(monkeypatch)
    assert helper.main(stdin=io.StringIO("not json"), stdout=_BrokenStdout()) == 1
    monkeypatch.setattr(helper, "run", lambda wire: {"version": 1, "ok": True})
    assert helper.main(stdin=io.StringIO("{}"), stdout=_BrokenStdout()) == 0


def test_a_broken_pipe_is_pointed_at_devnull_so_exit_is_quiet(monkeypatch):
    """nit 2: _emit's OSError handler must redirect the descriptor; otherwise the interpreter's flush at exit prints
    'Exception ignored ... BrokenPipeError' to stderr (P7). After main returns, the descriptor names the null device."""
    register_hardened_env(monkeypatch)
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    pipe_out = os.fdopen(write_fd, "w")
    try:
        assert helper.main(stdin=io.StringIO("not json"), stdout=pipe_out) == 1
        after = os.fstat(pipe_out.fileno())
        null = os.stat(os.devnull)
        assert (after.st_dev, after.st_ino) == (null.st_dev, null.st_ino), \
            "the closed pipe must be replaced by the null device before the interpreter flushes"
    finally:
        pipe_out.close()


def test_the_helper_exits_quietly_when_its_stdout_pipe_is_gone():
    """nit 2 end to end (P7): a real helper process whose stdout read end is closed exits with the protocol status
    and writes nothing to stderr, instead of rc 120 and 'Exception ignored ... BrokenPipeError'."""
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    try:
        completed = subprocess.run([sys.executable, "-I", helper.__file__], input=b"not json\n",
                                   stdout=write_fd, stderr=subprocess.PIPE, timeout=60)
    finally:
        os.close(write_fd)
    assert completed.returncode == 1, completed.returncode
    assert completed.stderr == b"", completed.stderr


def test_the_gate_and_the_helper_agree_on_the_canonical_policy_hash():
    """The gate pins one hash form; the helper must compute the same form (spec §4 l.80-82). The non-ASCII, nested
    document catches ensure_ascii drift (m7: all-ASCII samples hid h-canon-ensure-ascii-off)."""
    for document in (ADDITIONS_DOC, {}, {"b": 1, "a": [2, 3]},
                     {"Sid": "é", "n": [1, {"z": None, "a": 2.5}]}):
        assert cloudgate.canonical_policy_sha256(document) == helper.canonical_sha256(document)
    assert cloudgate.canonical_policy_sha256(ADDITIONS_DOC) == ADDITIONS_SHA


def _function_body_dump(function):
    """The AST of a function's body (docstring included), ignoring its name so two copies can be compared."""
    definition = ast.parse(inspect.getsource(function)).body[0]
    return ast.dump(ast.Module(body=definition.body, type_ignores=[]))


def test_the_two_canonical_hash_functions_have_the_same_ast():
    """m7: the duplicated function bodies must stay AST-equal, not merely agree on the samples above. (The review
    wrote ast.dump(...body[0].body), which ast.dump rejects for a list; wrapping the body in a Module is the same
    comparison.)"""
    assert _function_body_dump(cloudgate.canonical_policy_sha256) == _function_body_dump(helper.canonical_sha256)


def test_the_other_duplicated_constants_do_not_drift():
    """m7: the role/user regexes, _role_name's behaviour, the access-key shape and the versions are duplicated
    too; drift narrows (both sides must pass) but is still silent, so pin them equal."""
    assert cloudgate.IAM_ROLE_ARN_RE.pattern == helper.ROLE_ARN_RE.pattern
    assert cloudgate.IAM_ROLE_ARN_RE.flags == helper.ROLE_ARN_RE.flags
    assert cloudgate.IAM_USER_ARN_RE.pattern == helper.USER_ARN_RE.pattern
    assert cloudgate.IAM_USER_ARN_RE.flags == helper.USER_ARN_RE.flags
    assert cloudgate.ACCESS_KEY_RE.pattern == helper.ACCESS_KEY_RE.pattern
    assert cloudgate.HELPER_VERSION == helper.HELPER_VERSION
    assert cloudgate.ROLE_SESSION_NAME == helper.ROLE_SESSION_NAME
    assert cloudgate.HELPER_SESSION_SECONDS == helper.SESSION_DURATION_SECONDS
    for role_arn in (ROLE_ARN, f"arn:aws:iam::{ACCT}:role/team//audit",
                     f"arn:aws:iam::{ACCT}:role/team/", f"arn:aws:iam::{ACCT}:role/{'a' * 65}",
                     f"arn:aws:iam::{ACCT}:role/audité"):
        assert cloudgate._role_name(role_arn) == helper._role_name(role_arn)


def _imported_roots(source):
    roots = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                # nit 3: a relative import has no package under -I, so it is its own root; the subset test fails.
                roots.add("<relative>")
            elif node.module:
                roots.add(node.module.split(".")[0])
    return roots


def test_the_import_boundary_check_flags_relative_imports():
    """nit 3: `from . import cloudgate` in the helper passes a level-0-only scan but fails at import under -I (no
    package), refusing every run; the scan must name it instead of skipping it."""
    assert _imported_roots("from . import cloudgate") == {"<relative>"}
    assert _imported_roots("from ..gate import x") == {"<relative>"}
    assert _imported_roots("from scanengine import creds") == {"scanengine"}
    assert "<relative>" not in _imported_roots(inspect.getsource(helper))


def test_the_helper_imports_only_stdlib_and_botocore_and_the_gate_imports_no_aws_sdk():
    """m9: the import boundary the duplication rests on. The helper runs under -I in Prowler's venv, so a
    scanengine import would fail at import and refuse every run; the gate must not pull in botocore/boto3."""
    helper_roots = _imported_roots(inspect.getsource(helper))
    assert helper_roots <= (set(sys.stdlib_module_names) | {"botocore"}), helper_roots
    gate_roots = _imported_roots(inspect.getsource(cloudgate))
    assert not gate_roots & {"botocore", "boto3"}, gate_roots


def test_the_write_action_backstop_names_every_reviewed_family_and_stays_under_the_simulate_page():
    """m6: the list carries every family the review named, has no duplicates, and stays within Simulate's default
    MaxItems of 100 (the call does not paginate; over it every run would refuse as simulate_truncated)."""
    actions = cloudgate.SIMULATE_WRITE_ACTIONS
    assert REQUIRED_WRITE_ACTIONS <= set(actions)
    assert len(set(actions)) == len(actions)
    assert len(actions) <= 100


def test_the_gates_wire_is_a_request_the_helper_parses(tmp_path, monkeypatch):
    """m6: join the two halves. run_account_gate's real request.wire_json() must parse in the helper's parse_request
    and carry the same values, so the fixed write-action list and the allowed set survive the boundary."""
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN)
    _, calls = run_gate_with(site, eng, monkeypatch, ok_line())
    request = calls[0][0]
    parsed = helper.parse_request(json.loads(request.wire_json()))
    assert parsed.accounts == request.accounts
    assert parsed.role_arn == request.role_arn
    assert parsed.additions_policy_sha256 == request.additions_policy_sha256
    assert parsed.write_actions == request.write_actions
    assert set(parsed.write_actions) == set(cloudgate.SIMULATE_WRITE_ACTIONS)


def test_the_gate_recognises_every_helper_refusal_code():
    """The gate's copy of the helper's refusal codes must not drift: an unrecognised code from the helper would be
    refused as helper_refused, hiding why the gate stopped."""
    assert cloudgate.HELPER_REFUSAL_CODES == helper.REFUSAL_CODES


# --- the gate: local pass, request, strict output ------------------------------------------------------------------

EID = "2026-12-cloud"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
SCOPES = {"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.250/32\n", "scope.fragile": "192.0.2.50/32\n"}
GOOD_CREDS = f"[audit]\naws_access_key_id = {SOURCE_KEY}\naws_secret_access_key = {SOURCE_SECRET}\n"


def secret_file(dirpath, name, text, mode=0o600):
    dirpath.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = dirpath / name
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)
    return path


def secret_bytes(dirpath, name, data: bytes, mode=0o600):
    dirpath.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = dirpath / name
    path.write_bytes(data)
    os.chmod(path, mode)
    return path


def make_site(root, monkeypatch, *, role_arn=None, deny=None, external_id_file=None, name="lab"):
    monkeypatch.setenv("SCAN_RUNS_DIR", str(root / "runs"))
    root.mkdir(parents=True, exist_ok=True)
    (root / "runs").mkdir(exist_ok=True)
    site_dir = root / name
    site_dir.mkdir(parents=True, exist_ok=True)
    config = {"name": name, "display_name": "Lab Org", "timezone": "UTC", "siem": {"type": "none"},
              "nuclei_templates": "~/nuclei-templates", "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    cred = secret_file(root / "secrets", "audit.ini", GOOD_CREDS)
    text = yaml.safe_dump(config)
    if deny is not None:
        text += "cloud_deny:\n  aws: [" + ", ".join(f'"{acct}"' for acct in deny) + "]\n"
    text += f'cloud_cred:\n  aws:\n    credentials_file: "{cred}"\n'
    if role_arn is not None:
        text += f'    role_arn: "{role_arn}"\n'
    if external_id_file is not None:
        text += f'    external_id_file: "{external_id_file}"\n'
    (site_dir / "site.yml").write_text(text, encoding="utf-8")
    for fname, body in SCOPES.items():
        (site_dir / fname).write_text(body, encoding="utf-8")
    return site_dir, cred


def approved(root, monkeypatch, *, role_arn=None, deny=None, external_id_file=None, accounts=(ACCT,)):
    make_site(root, monkeypatch, role_arn=role_arn, deny=deny, external_id_file=external_id_file)
    site = load_site("lab", root=root)
    document = {"id": EID, "site": "lab",
                "approver": {"name": "Ada Ray", "role": "CISO", "email": "ada@example.com"},
                "approved_on": date(2026, 12, 1),
                "window": {"start": "2026-12-01T09:00:00+05:30", "end": "2026-12-31T19:00:00+05:30"},
                "ranges": ["192.0.2.0/25"], "profiles": ["quick"], "scope_sha256": scope_sha256(site.dir),
                "cloud": {"aws": {"accounts": list(accounts), "regions": ["ap-south-1"]}}}
    document["checksum"] = doc_checksum(document, EID, "lab")
    engagements = site.dir / "engagements"
    engagements.mkdir(exist_ok=True)
    (engagements / f"{EID}.yml").write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return site, load_engagement(site, EID)


def ok_line(**overrides):
    payload = {"version": 1, "ok": True, "account": ACCT, "arn": ASSUMED_ARN,
               "user_id": "AROAEXAMPLE:scan-cloud-gate", "access_key_id": SESSION_KEY,
               "secret_access_key": SESSION_SECRET, "session_token": SESSION_TOKEN,
               "expiration": "2026-12-10T12:30:00+00:00",   # NOW + 30 min, inside (now, now + 3900 s]
               "role_assumed": True}
    payload.update(overrides)
    return json.dumps(payload)


def run_gate_with(site, eng, monkeypatch, line):
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    calls = []

    def runner(request, timeout_s):
        calls.append((request, timeout_s))
        return line

    return cloudgate.run_account_gate(site, eng, NOW, runner), calls


def test_gate_role_path_builds_the_helper_request_and_returns_its_session(tmp_path, monkeypatch):
    """§4 l.55-63: step 1 (464a local_check) then the helper; the request carries the source credentials, the role,
    the external id, the allowed set, the pinned additions hash and the fixed write-action list, and the timeout is
    60 s. The result is the assumed session, and no repr or log carries a secret (spec §4 l.90-92)."""
    external = secret_file(tmp_path / "external", "external.txt", EXTERNAL_ID + "\n")
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN, external_id_file=external)

    result, calls = run_gate_with(site, eng, monkeypatch, ok_line())

    assert len(calls) == 1
    request, timeout_s = calls[0]
    assert timeout_s == 60 == cloudgate.HELPER_TIMEOUT_SECONDS
    assert request.role_arn == ROLE_ARN and request.external_id == EXTERNAL_ID
    assert request.accounts == (ACCT,)
    assert request.additions_policy_sha256 == ADDITIONS_SHA
    assert request.write_actions == cloudgate.SIMULATE_WRITE_ACTIONS
    assert request.source.access_key_id == SOURCE_KEY
    assert result.account == ACCT and result.arn == ASSUMED_ARN
    assert result.credentials.access_key_id == SESSION_KEY and result.role_assumed is True
    assert result.expiration == datetime(2026, 12, 10, 12, 30, tzinfo=timezone.utc), "a parsed, aware datetime"
    assert_no_leak([str(result), repr(result), repr(request), str(request)],
                   SOURCE_SECRET, SESSION_SECRET, SESSION_TOKEN, EXTERNAL_ID, SOURCE_KEY)
    wire_object = json.loads(request.wire_json())
    assert wire_object["version"] == 1 and wire_object["accounts"] == [ACCT]
    assert wire_object["write_actions"] == list(cloudgate.SIMULATE_WRITE_ACTIONS)
    assert "AWS_PROFILE" not in repr(request)


def test_gate_user_path_returns_the_file_credentials(tmp_path, monkeypatch):
    site, eng = approved(tmp_path / "site", monkeypatch)
    line = ok_line(arn=USER_ARN, role_assumed=False, access_key_id=SOURCE_KEY,
                   secret_access_key=SOURCE_SECRET, session_token=None, expiration=None)
    result, calls = run_gate_with(site, eng, monkeypatch, line)
    assert calls[0][0].role_arn is None
    assert result.credentials == cloudgate.AwsCredentials(SOURCE_KEY, SOURCE_SECRET, None)
    assert result.role_assumed is False


def test_gate_carries_the_source_session_token_through_every_step(tmp_path, monkeypatch, caplog):
    """464b r3 nit 2: a GetSessionToken source's aws_session_token is carried into the request the runner
    gets, the wire JSON and the user path's result (a rebuilt request that dropped it makes real STS refuse:
    mutant r3-source-token-dropped). It is never in a repr or a log.

    464c r2 nit 2: the role leg's source token is a DISTINCT constant, so the assumed session's own
    token cannot stand in for the source's (mutant c2-role-result-source-token). 464c r2 nit 3: the
    log check runs at DEBUG, so an INFO-level wire log cannot slip under the default WARNING level
    (mutant c2-log-info-wire)."""
    caplog.set_level(logging.DEBUG)
    session_token = SOURCE_TOKEN

    def with_token(root, **kwargs):
        site, eng = approved(root, monkeypatch, **kwargs)
        site.cloud_cred.credentials_file.write_text(
            GOOD_CREDS + f"aws_session_token = {session_token}\n", encoding="utf-8")
        return site, eng

    site, eng = with_token(tmp_path / "user")
    result, calls = run_gate_with(site, eng, monkeypatch, user_line(session_token=session_token))
    request = calls[0][0]
    assert request.source.session_token == session_token
    assert json.loads(request.wire_json())["source"]["session_token"] == session_token
    assert result.credentials.session_token == session_token
    texts = [repr(request), str(request), repr(result), str(result), caplog.text]
    assert_no_leak(texts, session_token, SOURCE_SECRET)

    role_site, role_eng = with_token(tmp_path / "role", role_arn=ROLE_ARN)
    role_result, role_calls = run_gate_with(role_site, role_eng, monkeypatch, ok_line())
    role_request = role_calls[0][0]
    assert role_request.source.session_token == session_token
    assert json.loads(role_request.wire_json())["source"]["session_token"] == session_token
    assert role_result.credentials.session_token == SESSION_TOKEN != SOURCE_TOKEN   # the assumed session's own
    assert_no_leak([repr(role_request), str(role_request), repr(role_result), caplog.text],
                   session_token, SOURCE_SECRET)


def test_gate_refuses_before_the_helper(tmp_path, monkeypatch):
    """Step 1 failures and an unpinned additions policy stop before the runner is called."""
    called = []

    def runner(request, timeout):
        called.append(request)
        return ok_line()

    site, eng = approved(tmp_path / "denied", monkeypatch, deny=[ACCT])   # every approved account denied
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    assert_refused("scope_empty", cloudgate.run_account_gate, site, eng, NOW, runner)
    assert called == []

    site, eng = approved(tmp_path / "unpinned", monkeypatch, role_arn=ROLE_ARN)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", None)
    assert_refused("additions_policy_unpinned", cloudgate.run_account_gate, site, eng, NOW, runner)
    assert called == []

    site, eng = approved(tmp_path / "badrole", monkeypatch, role_arn=f"arn:aws:iam::{ACCT}:role/bad name")
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    assert_refused("role_shape", cloudgate.run_account_gate, site, eng, NOW, runner)
    assert called == []


@pytest.mark.parametrize("role_arn", [
    f"arn:aws:iam::{ACCT}:role/team//audit",
    f"arn:aws:iam::{ACCT}:role/team/",
    f"arn:aws:iam::{ACCT}:role/{'a' * 65}",
    f"arn:aws:iam::{ACCT}:role/audité",   # n3: \w is ASCII
])
def test_gate_refuses_a_bad_role_name_before_the_runner(tmp_path, monkeypatch, role_arn):
    """m8(c): a double slash, a trailing slash, a 65-char name or a non-ASCII name is role_shape, and the helper is
    never started."""
    called = []

    def runner(request, timeout):
        called.append(request)
        return ok_line()

    site, eng = approved(tmp_path / "badrole", monkeypatch, role_arn=role_arn)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    assert_refused("role_shape", cloudgate.run_account_gate, site, eng, NOW, runner)
    assert called == []


def test_gate_refuses_a_returned_account_that_is_not_the_role_arns(tmp_path, monkeypatch):
    """m1: with both accounts approved, the helper's returned account B under a role ARN in account A is
    identity_account, even though B is in the allowed set."""
    other_arn = f"arn:aws:sts::{ACCT_OTHER}:assumed-role/{ROLE_NAME}/{SESSION_NAME}"
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN, accounts=(ACCT, ACCT_OTHER))
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    assert_refused("identity_account", cloudgate.run_account_gate, site, eng, NOW,
                   lambda request, timeout: ok_line(account=ACCT_OTHER, arn=other_arn))


@pytest.mark.parametrize("code,line", [
    ("helper_output", "not json"),
    ("helper_output", "[" * 60000),                       # m3: deep nesting, under the 64 KiB cap
    ("helper_output", ok_line() + "\n" + ok_line()),
    ("helper_output", ok_line(version=2)),
    ("helper_output", ok_line(version=1.0)),              # n5: a float is not our version
    ("helper_refused", json.dumps({"version": 1, "ok": False, "code": "raw_provider_text"})),
    ("helper_output", json.dumps({key: value for key, value in json.loads(ok_line()).items()
                                  if key != "user_id"})),
    ("helper_output", ok_line(extra="x")),
    ("identity_account", ok_line(account=ACCT_OTHER)),
    ("identity_role", ok_line(arn=f"arn:aws:sts::{ACCT}:assumed-role/other/{SESSION_NAME}")),
    ("identity_role", ok_line(arn=f"arn:aws:sts::{ACCT}:assumed-role/{ROLE_NAME}/anything/else here")),  # n2
    ("identity_role", ok_line(arn=f"arn:aws:iam::{ACCT}:root")),
    ("identity_role", ok_line(role_assumed=False)),
    ("helper_output", ok_line(access_key_id="short")),
    ("helper_output", ok_line(access_key_id=SOURCE_KEY)),
    ("helper_output", ok_line(secret_access_key="")),
    ("helper_output", ok_line(session_token=None)),       # m2: the role path always has a session token
    ("helper_output", ok_line(session_token=5)),
    ("helper_output", ok_line(expiration=None)),          # m2: the role path always has an expiry
    ("helper_output", ok_line(expiration="x")),
    ("helper_output", ok_line(expiration="2026-12-10T12:30:00")),           # naive
    ("helper_output", ok_line(expiration="2026-12-10T11:00:00+00:00")),     # in the past
    ("helper_output", ok_line(expiration="2026-12-10T13:05:01+00:00")),     # beyond now + 3600 + 300
    ("helper_output", ok_line() + "\n" + SESSION_SECRET),
    ("helper_output", ok_line(account=135792468024)),
])
def test_gate_output_is_parsed_strictly_and_never_echoes(tmp_path, monkeypatch, code, line):
    """§4 l.90-92: the helper prints one JSON line; our side parses it strictly; garbage or timeout = refusal.
    A refusal names a code, never the line, so a secret-shaped value is not echoed, and no refusal carries the
    line's exception as __context__ (m4)."""
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    exc = assert_refused(code, cloudgate.run_account_gate, site, eng, NOW, lambda request, timeout: line)
    assert_no_leak(leak_texts(exc), SOURCE_SECRET, SESSION_SECRET, SESSION_TOKEN)
    assert exc.__context__ is None, "the secret-bearing line must not ride along as __context__"
    assert exc.__cause__ is None, "no chain of any kind may carry the line"


def test_role_expiration_at_the_edge_of_the_window_is_accepted(tmp_path, monkeypatch):
    """m2: an expiry of exactly now + 3600 s + 300 s is the last accepted instant (sessions are <= 1 h)."""
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    result = cloudgate.run_account_gate(
        site, eng, NOW, lambda request, timeout: ok_line(expiration="2026-12-10T13:05:00+00:00"))
    assert result.expiration == datetime(2026, 12, 10, 13, 5, tzinfo=timezone.utc)


@pytest.mark.parametrize("expiry", ["2026-12-10T11:00:00+00:00",     # in the past
                                    "2026-12-10T13:05:01+00:00"])    # beyond now + 3600 + 300
def test_an_expiry_outside_the_window_points_at_the_clock(tmp_path, monkeypatch, expiry):
    """r2 nit 7: the refusal's detail names the machine's clock, not 'the helper did not answer with one line',
    which points away from the cause."""
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    exc = assert_refused("helper_output", cloudgate.run_account_gate, site, eng, NOW,
                         lambda request, timeout: ok_line(expiration=expiry))
    assert "clock" in str(exc)


def test_run_account_gate_reads_the_credentials_file_once(tmp_path, monkeypatch):
    """r2 nit 6: local_check reads the file; run_account_gate must use those credentials instead of reading it a
    second time (the reviewer's _local_check seam)."""
    site, eng = approved(tmp_path / "site", monkeypatch)
    real = cloudgate.read_aws_credentials
    reads = []

    def counting(path):
        reads.append(path)
        return real(path)

    monkeypatch.setattr(cloudgate, "read_aws_credentials", counting)
    result, calls = run_gate_with(site, eng, monkeypatch, user_line())
    assert len(reads) == 1, reads
    assert calls[0][0].source == result.credentials


def test_gate_maps_a_known_helper_refusal_to_its_code(tmp_path, monkeypatch):
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    line = json.dumps({"version": 1, "ok": False, "code": "policy_additions"})
    exc = assert_refused("policy_additions", cloudgate.run_account_gate, site, eng, NOW,
                         lambda request, timeout: line)
    assert "policy" in str(exc), "the fixed detail names the check, never a value"


def test_gate_runner_failure_is_a_refusal(tmp_path, monkeypatch):
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)

    def timeout(request, seconds):
        raise TimeoutError(f"raw {SESSION_SECRET}")

    exc = assert_refused("helper_failed", cloudgate.run_account_gate, site, eng, NOW, timeout)
    assert_no_leak(leak_texts(exc), SESSION_SECRET)
    assert exc.__context__ is None, "the runner's exception (its message may carry the secret) must not chain (m4)"

    def refusal(request, seconds):
        raise cloudgate.CloudRefusal("helper_timeout", "the helper did not answer in time")

    assert_refused("helper_timeout", cloudgate.run_account_gate, site, eng, NOW, refusal)


def test_a_runners_own_refusal_passes_through_without_its_chain(tmp_path, monkeypatch):
    """464b r3 nit 3: a runner may raise its CloudRefusal inside a handler; the gate raises a fresh refusal
    with the same code and detail after the block, so the original's `__context__` (a TimeoutExpired whose
    `.output` is the helper's one line, session secret and all) never rides along (mutant r3-runner-passthrough
    and the naive runner in the sweep)."""
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)

    def naive_runner(request, seconds):
        try:
            raise TimeoutError(ok_line())   # the runner's own failure, its message carrying the line
        except TimeoutError:
            raise cloudgate.CloudRefusal("helper_timeout", "the helper did not answer in time")

    with pytest.raises(cloudgate.CloudRefusal) as original:
        naive_runner(None, 60)
    armed_traceback(original.value.__context__, SESSION_SECRET)   # the original chain really holds the secret

    exc = assert_refused("helper_timeout", cloudgate.run_account_gate, site, eng, NOW, naive_runner)
    assert cloudgate.refusal_text(exc) == "helper_timeout: the helper did not answer in time"
    assert exc.args == ("helper_timeout: the helper did not answer in time",)
    assert exc.__context__ is None, "the runner's own chain must not ride along"
    assert exc.__cause__ is None
    assert_no_leak(leak_texts(exc), SOURCE_SECRET, SESSION_SECRET, SESSION_TOKEN)

    def bare(request, seconds):      # no detail: the table supplies the fixed one
        raise cloudgate.CloudRefusal("helper_timeout")

    bare_exc = assert_refused("helper_timeout", cloudgate.run_account_gate, site, eng, NOW, bare)
    assert cloudgate.refusal_text(bare_exc) == "helper_timeout: the helper did not answer in time"
    assert bare_exc.__context__ is None and bare_exc.__cause__ is None


def test_a_runner_refusal_keeps_only_the_fixed_text(tmp_path, monkeypatch):
    """464c r2 minor 1: the seam passes through only a code RUNNER_REFUSAL_DETAILS names, and then
    only that table's fixed detail. A runner's own detail (it may hold the helper's line, session
    secret on it), an unknown or non-string code, and a subclass that never set .code are all
    helper_failed with its fixed detail; no runner text and no runner chain survives."""
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)

    def chatty(request, seconds):
        try:
            raise TimeoutError(ok_line())
        except TimeoutError:
            raise cloudgate.CloudRefusal("helper_timeout", "no answer; partial output: " + ok_line())

    exc = assert_refused("helper_timeout", cloudgate.run_account_gate, site, eng, NOW, chatty)
    assert cloudgate.refusal_text(exc) == "helper_timeout: the helper did not answer in time"
    assert_no_leak(leak_texts(exc) + [cloudgate.refusal_text(exc)], SESSION_SECRET)
    assert exc.__context__ is None and exc.__cause__ is None

    for unknown in ("ok", "pass", "", None, 123):        # no code RUNNER_REFUSAL_DETAILS names
        def refusal(request, seconds, unknown=unknown):
            raise cloudgate.CloudRefusal(unknown, SESSION_SECRET)

        caught = assert_refused("helper_failed", cloudgate.run_account_gate, site, eng, NOW, refusal)
        assert cloudgate.refusal_text(caught) == f"helper_failed: {cloudgate.HELPER_FAILED_DETAIL}"
        assert_no_leak(leak_texts(caught) + [cloudgate.refusal_text(caught)], SESSION_SECRET)
        assert caught.__context__ is None and caught.__cause__ is None

    class NoCode(cloudgate.CloudRefusal):
        def __init__(self, message):          # a subclass that never sets .code
            Exception.__init__(self, message)

    def broken(request, seconds):
        try:
            raise TimeoutError(ok_line())
        except TimeoutError:
            raise NoCode(SESSION_SECRET)

    caught = assert_refused("helper_failed", cloudgate.run_account_gate, site, eng, NOW, broken)
    assert cloudgate.refusal_text(caught) == f"helper_failed: {cloudgate.HELPER_FAILED_DETAIL}"
    assert_no_leak(leak_texts(caught) + [cloudgate.refusal_text(caught)], SESSION_SECRET)
    assert caught.__context__ is None and caught.__cause__ is None


def user_line(**overrides):
    fields = {"arn": USER_ARN, "role_assumed": False, "access_key_id": SOURCE_KEY,
              "secret_access_key": SOURCE_SECRET, "session_token": None, "expiration": None}
    fields.update(overrides)
    return ok_line(**fields)


@pytest.mark.parametrize("overrides", [
    {"access_key_id": SESSION_KEY},                                   # a different key id
    {"secret_access_key": "another-secret-value"},   # pragma: allowlist secret  (m8 b: same key id)
    {"session_token": SESSION_TOKEN},                                 # m8(b): same key id, an added token
])
def test_gate_user_credentials_must_be_the_files_own(tmp_path, monkeypatch, overrides):
    """The user path returns the file's own credentials: a key-id-only compare is not enough (m8 b)."""
    site, eng = approved(tmp_path / "site", monkeypatch)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    assert_refused("helper_output", cloudgate.run_account_gate, site, eng, NOW,
                   lambda request, timeout: user_line(**overrides))


def test_gate_user_path_refuses_an_expiry(tmp_path, monkeypatch):
    """m2: the long-lived user path has no assumed session, so any expiry in its line is refused."""
    site, eng = approved(tmp_path / "site", monkeypatch)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    assert_refused("helper_output", cloudgate.run_account_gate, site, eng, NOW,
                   lambda request, timeout: user_line(expiration="2026-12-10T12:30:00+00:00"))


@pytest.mark.parametrize("name,body,loosen,code", [
    ("loose", EXTERNAL_ID + "\n", True, "external_id_file"),
    ("bad-shape", "two words\n", False, "external_id_shape"),
    ("empty", "", False, "external_id_shape"),
    ("non-ascii", "idé中\n", False, "external_id_shape"),   # n3: \w is ASCII, as AWS's charset is
])
def test_gate_external_id_file_is_read_strictly_at_use(tmp_path, monkeypatch, name, body, loosen, code):
    """§3 l.34-35 + n6: the external id is read through creds.read_secret_file at the check, not open(); a file that
    changed after load, or holds no single external id, is a named refusal and its value is never echoed."""
    external = secret_file(tmp_path / "external", f"{name}.txt", body)
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN, external_id_file=external)
    if loosen:
        os.chmod(external, 0o644)     # the file changed after the load: the at-use read must catch it
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    exc = assert_refused(code, cloudgate.run_account_gate, site, eng, NOW, lambda request, timeout: ok_line())
    assert_no_leak(leak_texts(exc), EXTERNAL_ID)
    assert exc.__context__ is None and exc.__cause__ is None, "no exception may ride along"


def test_the_external_id_file_chain_is_pinned_link_by_link(tmp_path, monkeypatch):
    """464b r3 nit 1 (a regression pin; no secret is at risk here, the CredError refuses the file before any
    byte is read): link 1, the gate reads the external id from its file AT USE, through creds.read_secret_file
    with the field name as `where`; link 2, the CredError becomes a CloudRefusal whose detail is that fixed
    string; link 3, the refusal carries no exception chain (mutant r3-extid-file-in-except re-inserts the raise
    inside the except and attaches the CredError as `__context__`); link 4, the helper never starts."""
    external = secret_file(tmp_path / "external", "external.txt", EXTERNAL_ID + "\n")
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN, external_id_file=external)
    os.chmod(external, 0o644)          # changed after the load: only an at-use read catches it
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    calls = []
    real = cloudgate.read_secret_file

    def recording(path, where):
        calls.append((str(path), where))
        return real(path, where)

    monkeypatch.setattr(cloudgate, "read_secret_file", recording)
    started = []
    exc = assert_refused("external_id_file", cloudgate.run_account_gate, site, eng, NOW,
                         lambda request, timeout: started.append(request) or ok_line())
    assert calls[-1] == (str(external), "cloud_cred.aws.external_id_file"), "the id is read through the one reader"
    assert "must be mode 0600 or stricter" in str(exc), "the fixed reason, never a byte of the file"
    assert exc.__context__ is None and exc.__cause__ is None
    assert started == [], "a refused external id must never start the helper"
    assert_no_leak(leak_texts(exc), EXTERNAL_ID)


def test_gate_refuses_an_external_id_without_a_role(tmp_path, monkeypatch):
    external = secret_file(tmp_path / "external", "external.txt", EXTERNAL_ID + "\n")
    site, eng = approved(tmp_path / "site", monkeypatch, external_id_file=external)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    assert_refused("cred_shape", cloudgate.run_account_gate, site, eng, NOW, lambda request, timeout: ok_line())


def test_gate_external_id_must_be_utf8(tmp_path, monkeypatch):
    """r2 minor 1: the external id's bytes must not ride along as __context__ (an audit writer that walks the chain
    would print the whole id). The decode's failure is held in a sentinel and the refusal raised after the block."""
    directory = tmp_path / "external"
    directory.mkdir(mode=0o700)
    external = directory / "external.bin"
    external.write_bytes(b"\xff\xfe\x00bad")
    os.chmod(external, 0o600)
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN, external_id_file=external)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    exc = assert_refused("external_id_shape", cloudgate.run_account_gate, site, eng, NOW,
                         lambda request, timeout: ok_line())
    assert exc.__context__ is None and exc.__cause__ is None


def test_a_non_utf8_credentials_file_is_refused_outside_the_decode_block(tmp_path):
    """r2 minor 1: the credential reader's refusal must not carry the UnicodeDecodeError, whose .object is the whole
    file (P4). Checked at the reader and at the gate, whose step 1 calls it."""
    directory = tmp_path / "secrets"
    path = secret_bytes(directory, "bad.ini",
                        b"[audit]\naws_access_key_id = " + SOURCE_KEY.encode() + b"\n"
                        + b"aws_secret_access_key = " + SOURCE_SECRET.encode() + b"\n\xff\n")
    exc = assert_refused("credentials_shape", cloudgate.read_aws_credentials, path)
    assert exc.__context__ is None and exc.__cause__ is None


def test_gate_credentials_file_must_be_utf8_and_carries_no_exception(tmp_path, monkeypatch):
    """r2 minor 1 at use: local_check reads the credentials file, so the same refusal reaches run_account_gate with
    no __context__/__cause__."""
    site, eng = approved(tmp_path / "site", monkeypatch)
    site.cloud_cred.credentials_file.write_bytes(
        b"[audit]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n\xff\n")   # pragma: allowlist secret
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    exc = assert_refused("credentials_shape", cloudgate.run_account_gate, site, eng, NOW,
                         lambda request, timeout: ok_line())
    assert exc.__context__ is None and exc.__cause__ is None


@pytest.mark.parametrize("bad", [None, "", "xyz", "0" * 63, "0" * 65, 42])
def test_the_pinned_additions_hash_must_be_a_sha256(monkeypatch, bad):
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", bad)
    assert_refused("additions_policy_unpinned", cloudgate.pinned_additions_sha256)


# --- rendering a gate refusal (464b r3 carry: message only, never frame locals) --------------------------------------

def test_a_credentials_reader_refusal_renders_as_its_message_never_the_file(tmp_path, monkeypatch):
    """464b r3 carry: read_aws_credentials' frame holds the parsed values (the source secret among them), so a
    renderer that captured frame locals (traceback capture_locals, rich show_locals) would print the secret.

    The one renderer, `cloudgate.refusal_text`, and the CLI's one-line form show the message only."""
    site, eng = approved(tmp_path / "site", monkeypatch)
    site.cloud_cred.credentials_file.write_text(
        f"[audit]\naws_secret_access_key = {SOURCE_SECRET}\n", encoding="utf-8")
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    exc = assert_refused("credentials_shape", cloudgate.run_account_gate, site, eng, NOW,
                         lambda request, timeout: ok_line())
    armed_traceback(exc, SOURCE_SECRET)          # the reader's `values` local really holds the secret
    assert_renders_message_only(exc, SOURCE_SECRET)
    assert cloudgate.refusal_text(exc) == "credentials_shape: credentials file is missing aws_access_key_id"


def test_a_helper_output_refusal_renders_as_its_message_never_the_line_or_id(tmp_path, monkeypatch):
    """464b r3 carry: parse_helper_output's `line` holds the helper's one line, the session secret on it, and
    run_account_gate's `external_id` holds the id. A capture_locals reporter would print both; the renderer,
    str/repr, the CLI's one-line form and a normal traceback print only the message."""
    external = secret_file(tmp_path / "external", "external.txt", EXTERNAL_ID + "\n")
    site, eng = approved(tmp_path / "site", monkeypatch, role_arn=ROLE_ARN, external_id_file=external)
    monkeypatch.setattr(cloudgate, "ADDITIONS_POLICY_SHA256", ADDITIONS_SHA)
    exc = assert_refused("helper_output", cloudgate.run_account_gate, site, eng, NOW,
                         lambda request, timeout: ok_line() + "\n" + SESSION_SECRET)
    armed_traceback(exc, SESSION_SECRET)         # parse_helper_output's `line` local
    armed_traceback(exc, EXTERNAL_ID)            # run_account_gate's `external_id` local
    assert_renders_message_only(exc, SESSION_SECRET, EXTERNAL_ID, SOURCE_SECRET)


def test_a_site_cloud_refusal_reaches_the_loader_as_its_message_only(tmp_path, monkeypatch):
    """464b r3 carry at the CLI's door: the loader turns a CloudRefusal into SiteError with the message only
    (`from None`), and the CLI prints `scan: <message>`. The pasted value sits in the parser's frame, so a
    capture_locals reporter would print it; neither the SiteError nor a normal traceback does."""
    site_dir, _ = make_site(tmp_path / "site", monkeypatch)
    (site_dir / "site.yml").write_text(
        (site_dir / "site.yml").read_text(encoding="utf-8")
        + f'cloud_deny:\n  aws: ["{SOURCE_SECRET}"]\n', encoding="utf-8")
    with pytest.raises(SiteError) as caught:
        load_site("lab", root=tmp_path / "site")
    refusal = caught.value.__context__
    assert isinstance(refusal, cloudgate.CloudRefusal), "the loader converts, it does not swallow"
    armed_traceback(refusal, SOURCE_SECRET)      # the parser's frame holds the pasted value
    texts = [cloudgate.refusal_text(refusal), str(caught.value), repr(caught.value),
             f"scan: {caught.value}", "".join(traceback.format_exception(caught.value))]
    assert_no_leak(texts, SOURCE_SECRET)
    assert cloudgate.refusal_text(refusal) == refusal.args[0]
    # 464c r2 nit 6: the `from None` is pinned, not assumed: dropping it (or `from exc`) would make
    # the CloudRefusal an unsuppressed context / a cause a reporter walks (mutants c4-site-*).
    assert caught.value.__cause__ is None and caught.value.__suppress_context__ is True


def test_the_check_time_deny_reader_suppresses_its_refusal(tmp_path, monkeypatch):
    """464c r2 nit 6: site.py's check-time reader (`_cloud_deny_for_hash`, used by scope_sha256)
    turns the deny parser's CloudRefusal into SiteError with `from None` too; the pasted value sits
    in the parser's frame, so the refusal must not become an unsuppressed context."""
    site_dir, _ = make_site(tmp_path / "site", monkeypatch)
    (site_dir / "site.yml").write_text(
        (site_dir / "site.yml").read_text(encoding="utf-8")
        + f'cloud_deny:\n  aws: ["{SOURCE_SECRET}"]\n', encoding="utf-8")
    with pytest.raises(SiteError) as caught:
        scope_sha256(site_dir)
    refusal = caught.value.__context__
    assert isinstance(refusal, cloudgate.CloudRefusal), "the reader converts, it does not swallow"
    armed_traceback(refusal, SOURCE_SECRET)      # the parser's frame holds the pasted value
    assert caught.value.__cause__ is None and caught.value.__suppress_context__ is True
    assert_no_leak([str(caught.value), repr(caught.value),
                    "".join(traceback.format_exception(caught.value))], SOURCE_SECRET)


def test_the_engagement_loader_suppresses_its_refusal(tmp_path, monkeypatch):
    """464c r2 nit 6: engagement.py turns a CloudRefusal into EngagementError with `from None`; the
    refusal is a suppressed context, never a cause (mutant c4-eng-no-from-none). The refusal names
    the field, never a value."""
    site, _ = approved(tmp_path / "site", monkeypatch)
    document = {"id": EID, "site": "lab",
                "approver": {"name": "Ada Ray", "role": "CISO", "email": "ada@example.com"},
                "approved_on": date(2026, 12, 1),
                "window": {"start": "2026-12-01T09:00:00+05:30",
                           "end": "2026-12-31T19:00:00+05:30"},
                "ranges": ["192.0.2.0/25"], "profiles": ["quick"],
                "scope_sha256": scope_sha256(site.dir),
                "cloud": {"aws": {"accounts": ["not-an-account"], "regions": ["ap-south-1"]}},
                "checksum": "0" * 64}          # the cloud block is refused before the checksum compares
    (site.dir / "engagements" / f"{EID}.yml").write_text(
        yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    with pytest.raises(EngagementError) as caught:
        load_engagement(site, EID)
    refusal = caught.value.__context__
    assert isinstance(refusal, cloudgate.CloudRefusal), "the loader converts, it does not swallow"
    assert caught.value.__cause__ is None and caught.value.__suppress_context__ is True
    assert "not-an-account" not in str(caught.value) and "not-an-account" not in repr(caught.value)


# --- the one renderer, at the source (464c r2 nit 7) ----------------------------------------------------------------

_PRODUCT_DIRS = ("scanengine", "app")
_LOCAL_CAPTURING_RENDERERS = {"capture_locals", "show_locals", "stackprinter", "better_exceptions"}
_BANNED_MODULES = {"rich.traceback", "stackprinter", "better_exceptions"}


def _dotted(node):
    """`rich.traceback.install` from its Attribute chain (a Name is handed back as itself)."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _import_problem(node):
    """The line of an import of a locals-capturing renderer, or None."""
    if isinstance(node, ast.ImportFrom):
        if node.module in _BANNED_MODULES or (node.module == "rich" and any(
                alias.name == "traceback" for alias in node.names)):
            return node.lineno
    if isinstance(node, ast.Import):
        for alias in node.names:
            if alias.name in _BANNED_MODULES or alias.name.startswith("rich.traceback."):
                return node.lineno
    return None


def _handler_is_cloud_refusal(handler):
    return any(isinstance(part, (ast.Name, ast.Attribute))
               and (getattr(part, "id", None) or getattr(part, "attr", None)) == "CloudRefusal"
               for part in ast.walk(handler.type))


def _renderer_problems(rel, tree):
    """Banned renderers anywhere in the module; a CloudRefusal handler that uses its refusal off
    `refusal_text` (the fixed `code` is the one allowed read)."""
    problems = []
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg in _LOCAL_CAPTURING_RENDERERS:
            problems.append(f"{rel}:{node.value.lineno}: a renderer keyword {node.arg}")
        elif isinstance(node, ast.Name) and node.id in _LOCAL_CAPTURING_RENDERERS:
            problems.append(f"{rel}:{node.lineno}: uses {node.id}")
        elif isinstance(node, ast.Attribute) and (
                _dotted(node) == "rich.traceback" or _dotted(node).startswith("rich.traceback.")):
            problems.append(f"{rel}:{node.lineno}: uses {_dotted(node)}")
        else:
            line = _import_problem(node)
            if line:
                problems.append(f"{rel}:{line}: imports a locals-capturing renderer")
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    for handler in ast.walk(tree):
        if not isinstance(handler, ast.ExceptHandler) or handler.type is None \
                or handler.name is None or not _handler_is_cloud_refusal(handler):
            continue
        for node in ast.walk(handler):
            if not (isinstance(node, ast.Name) and node.id == handler.name
                    and isinstance(node.ctx, ast.Load)):
                continue
            parent = parents.get(node)
            through_renderer = (isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name)
                                and parent.func.id == "refusal_text" and node in parent.args)
            code_only = (isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name)
                         and parent.func.id == "getattr" and len(parent.args) > 1
                         and parent.args[0] is node and isinstance(parent.args[1], ast.Constant)
                         and parent.args[1].value == "code")
            code_attr = (isinstance(parent, ast.Attribute) and parent.attr == "code"
                         and parent.value is node)
            if not (through_renderer or code_only or code_attr):
                problems.append(f"{rel}:{node.lineno}: the refusal is used off refusal_text")
    return problems


def test_no_product_code_renders_a_gate_refusal_off_the_one_renderer():
    """464c r2 nit 7: the runner round adds the first consumers of a gate refusal (audit.log, the
    run page), so the rule is pinned at the source. No scanengine/ or app/ module carries a
    locals-capturing renderer (capture_locals, show_locals, rich.traceback, stackprinter,
    better_exceptions), and inside every `except CloudRefusal` handler the exception may be used
    only through `refusal_text`, or read for its fixed `code`; str/repr/args/a traceback/`exc_info`
    on it fails."""
    root = Path(__file__).resolve().parents[1]
    files = sorted(path for base in _PRODUCT_DIRS for path in (root / base).rglob("*.py"))
    assert files, "the source scan found no product files"
    problems = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        problems += _renderer_problems(rel, tree)
    assert not problems, "\n".join(problems)
