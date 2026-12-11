"""The winreg stage (M6b-win Task 7): one approved Windows host at a time.

The stage logs in only to hosts the engagement's `credentialed:` clause approves, never to a fragile
one, and only with the site's account; the password travels in an environment variable the guard
adds to that one call and nowhere else. A site or approval that never asked for this is skipped with
one reason in run.json — the reader file's fuller reason stays in winreg.json.

helpers.FakeGuard vets each call with a Ctx built from the context's scope and names; its Ctx has no
`cred_hosts`, so `ran()` here re-vets every recorded call with a Ctx carrying the clause's approved
hosts, exactly as cli.py builds the real guard's (review F10). Synthetic host addresses (RFC 5737),
an invented account and a planted password.
"""
import json
import os
import subprocess
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from helpers import FakeGuard, make_ctx, make_scope, tool_infos
from scanengine.creds import SiteCreds
from scanengine.engagement import Credentialed, Engagement
from scanengine.engagement import cred_hosts as approved_for
from scanengine.guard import Stopped, WindowEnded
from scanengine.grammar import GRAMMARS, WINREG_INV_SCRIPT, Ctx, Refused
from scanengine.stages import winreg

PW = "S3cret-planted-pw"          # pragma: allowlist secret
HOSTS = ["192.0.2.20", "192.0.2.21", "192.0.2.22", "192.0.2.23"]
SECRET_REASON = ("secret file unusable (needs exactly one line, mode 0600; "
                 "see the site's cred: block)")


@pytest.fixture
def run(tmp_path):
    d = tmp_path / "run"
    d.mkdir()
    return d


@pytest.fixture
def secret(tmp_path):
    p = tmp_path / "cred-secret"
    p.write_text(PW + "\n", encoding="utf-8")
    p.chmod(0o600)
    return p


def creds(secret, domain=None):
    return SiteCreds(user="scan-svc", domain=domain, secret_file=secret)


def engagement(*hosts, methods=("smb-registry",), timeout_s=60, max_hosts=20):
    return Engagement(id="2026-11-stage", site="test", approver_name="A",
                      approver_role="Owner", approver_email="owner@example.com",
                      approved_on=date(2026, 11, 16),
                      start=datetime(2026, 11, 16, tzinfo=timezone.utc),
                      end=datetime(2026, 11, 17, tzinfo=timezone.utc),
                      ranges=("192.0.2.0/24",), profiles=("standard",),
                      scope_sha256="0" * 64,
                      credentialed=Credentialed(hosts=tuple(hosts), methods=tuple(methods),
                                                timeout_s=timeout_s, max_hosts=max_hosts))


def plant_ports(run, *ips, port=445):
    (run / "ports.json").write_text(json.dumps(
        {ip: [{"port": port, "proto": "tcp"}] for ip in ips}), encoding="utf-8")


def plant_smb(run, rows):
    (run / "smb.json").write_text(json.dumps(rows), encoding="utf-8")


def record(ip, *, ok=True, error=None, started=True, restored=True):
    return {"ip": ip, "ok": ok, "error": error, "read_at": "2026-11-16T12:00:00+05:30",
            "os": {"product": "Windows 10 Pro"} if ok else None, "programs": [],
            "remote_registry": {"before": None, "started": started, "restored": restored}}


def reading(run, records, raising=None):
    """Play the reader: write its fixture object to the call's --out (or nothing), or raise."""
    def handler(tool, args, log_name):
        ip = args[args.index("--target") + 1]
        assert (run / "winreg").is_dir()       # F3: the folder exists before the first call
        if raising is not None and ip in raising:
            raise raising[ip]
        rec = records.get(ip)
        if rec is not None:
            (run / args[args.index("--out") + 1]).write_text(json.dumps(rec), encoding="utf-8")
        return 0
    return handler


def make_stage(run, guard, *, creds=None, eng=None, scope=None, tools=None):
    """The stage's context, with the guard's vet context given the clause's approved hosts, as
    cli.py builds the real guard's Ctx (Task 8)."""
    scope = scope or make_scope(["192.0.2.0/24"])
    approved = approved_for(eng, scope, "smb-registry") if eng is not None else None
    return make_ctx(run, guard=guard, creds=creds, engagement=eng, scope=scope,
                    tools=tool_infos(winreg.TOOL) if tools is None else tools,
                    cred_hosts=frozenset(approved or ()))


def ran(ctx):
    """Run the stage, then vet every call the way the run's real guard would: a Ctx carrying the
    clause's approved hosts, which the fake's own vet context does not have."""
    try:
        return winreg.run(ctx)
    finally:
        approved = (approved_for(ctx.engagement, ctx.scope, "smb-registry")
                    if ctx.engagement is not None else None)
        vet_ctx = Ctx(ctx.scope, ctx.run_dir, ctx.run_dir / "tpl",
                      cred_hosts=frozenset(approved or ()))
        for tool, args in ctx.guard.calls:
            GRAMMARS[tool].vet(args, vet_ctx)


# --- skipping, in the plan's order ---------------------------------------------------

def test_a_site_without_a_cred_block_skips_first(run):
    guard = FakeGuard(run)
    got = ran(make_stage(run, guard))
    assert got.state == "skipped" and got.reason == "site has no cred: block"
    assert got.counts == {} and guard.calls == []
    assert not (run / "winreg.json").exists()


def test_an_engagement_without_the_clause_skips(run, secret):
    guard = FakeGuard(run)
    got = ran(make_stage(run, guard, creds=creds(secret), eng=None))
    assert got.state == "skipped"
    assert got.reason == "engagement has no credentialed clause with smb-registry"
    assert got.counts == {} and guard.calls == []


def test_a_clause_without_smb_registry_skips(run, secret):
    """An in-memory clause naming another method (only smb-registry can be written today): the
    run-time method check, not the write-time one."""
    guard = FakeGuard(run)
    eng = engagement("192.0.2.20/32", methods=("ssh",))
    got = ran(make_stage(run, guard, creds=creds(secret), eng=eng))
    assert got.state == "skipped"
    assert got.reason == "engagement has no credentialed clause with smb-registry"
    assert guard.calls == []


def test_an_unusable_reader_skips_naming_the_reason(run, secret):
    guard = FakeGuard(run)
    got = ran(make_stage(run, guard, creds=creds(secret),
                         eng=engagement("192.0.2.20/32"), tools={}))
    assert got.state == "skipped"
    assert got.reason == "winreg-inv is not usable: winreg-inv is not installed"
    assert got.counts == {} and guard.calls == []


def test_a_two_line_secret_skips_without_naming_or_quoting_it(run, tmp_path):
    bad = tmp_path / "cred-bad"
    bad.write_text("first-line\nsecond-line\n", encoding="utf-8")
    bad.chmod(0o600)
    plant_ports(run, HOSTS[0])
    guard = FakeGuard(run)
    got = ran(make_stage(run, guard, creds=creds(bad), eng=engagement(f"{HOSTS[0]}/32")))
    assert got.state == "skipped" and got.reason == SECRET_REASON
    for text in (str(bad), "first-line", "second-line"):
        assert text not in got.reason
    written = json.loads((run / "winreg.json").read_text(encoding="utf-8"))
    assert written["hosts"] == []
    [skip] = written["skipped"]
    assert skip["ip"] is None
    assert str(bad) in skip["reason"] and "must hold exactly one line" in skip["reason"]
    assert guard.calls == []


# --- which hosts, and how many -------------------------------------------------------

def test_targets_are_approved_hosts_with_445_that_smb_does_not_call_linux(run, secret):
    plant_ports(run, HOSTS[0], HOSTS[1], HOSTS[2])          # HOSTS[3] has no 445
    plant_smb(run, {HOSTS[0]: {"os": "Windows 10 Pro"},    # HOSTS[2] has no os: still tried
                    HOSTS[1]: {"os": "Linux 5.15"}})
    guard = FakeGuard(run, handler=reading(run, {HOSTS[0]: record(HOSTS[0]),
                                                 HOSTS[2]: record(HOSTS[2])}))
    ctx = make_stage(run, guard, creds=creds(secret),
                     eng=engagement(*(f"{ip}/32" for ip in HOSTS)))
    got = ran(ctx)
    targets = [args[args.index("--target") + 1] for _, args in guard.calls]
    assert targets == [HOSTS[0], HOSTS[2]]
    assert got.state == "done"
    assert got.counts["approved"] == 4 and got.counts["attempted"] == 2
    assert got.counts["ok"] == 2 and got.counts["not_windows"] == 1


def test_a_fragile_clause_host_is_never_logged_into_but_counted(run, secret):
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.50/32"])
    plant_ports(run, HOSTS[0], "192.0.2.50")
    guard = FakeGuard(run, handler=reading(run, {HOSTS[0]: record(HOSTS[0])}))
    ctx = make_stage(run, guard, creds=creds(secret), scope=scope,
                     eng=engagement(f"{HOSTS[0]}/32", "192.0.2.50/32"))
    got = ran(ctx)
    assert [args[args.index("--target") + 1] for _, args in guard.calls] == [HOSTS[0]]
    assert got.counts["fragile_skipped"] == 1 and got.counts["approved"] == 1


def test_hosts_over_the_clauses_max_hosts_are_not_tried(run, secret):
    plant_ports(run, *HOSTS[:3])
    guard = FakeGuard(run, handler=reading(run, {HOSTS[0]: record(HOSTS[0])}))
    ctx = make_stage(run, guard, creds=creds(secret),
                     eng=engagement(*(f"{ip}/32" for ip in HOSTS[:3]), max_hosts=1))
    got = ran(ctx)
    assert len(guard.calls) == 1
    assert got.counts["attempted"] == 1 and got.counts["not_tried"] == 2
    skipped = json.loads((run / "winreg.json").read_text(encoding="utf-8"))["skipped"]
    assert [s["ip"] for s in skipped] == [HOSTS[1], HOSTS[2]]
    assert {s["reason"] for s in skipped} == {"over the engagement's max_hosts"}


# --- the one call --------------------------------------------------------------------

def test_the_call_carries_the_account_and_the_password_travels_by_environment(run, secret):
    plant_ports(run, HOSTS[0])
    guard = FakeGuard(run, handler=reading(run, {HOSTS[0]: record(HOSTS[0])}))
    ctx = make_stage(run, guard, creds=creds(secret, domain="CORP"),
                     eng=engagement(f"{HOSTS[0]}/32", timeout_s=90))
    got = ran(ctx)
    tool, args = guard.calls[0]
    assert tool == "winreg-inv"
    assert args == ["--target", HOSTS[0], "--user", "scan-svc", "--domain", "CORP",
                    "--password-env", "SCAN_WINREG_PASSWORD", "--timeout", "90",
                    "--out", f"winreg/{HOSTS[0]}.json"]
    assert guard.logs == [f"winreg/{HOSTS[0]}.log"]
    assert guard.timeouts == [105]                    # the clause's timeout + the guard's 15 s
    assert guard.env_extras == [{"SCAN_WINREG_PASSWORD": PW}]
    blob = repr(guard.calls) + repr(guard.logs) + repr(guard.timeouts)
    assert PW not in blob
    for path in run.rglob("*"):
        if path.is_file():
            assert PW.encode() not in path.read_bytes(), path
    assert got.state == "done" and got.counts["ok"] == 1


def test_a_local_account_is_called_without_a_domain(run, secret):
    plant_ports(run, HOSTS[0])
    guard = FakeGuard(run, handler=reading(run, {HOSTS[0]: record(HOSTS[0])}))
    ctx = make_stage(run, guard, creds=creds(secret), eng=engagement(f"{HOSTS[0]}/32"))
    got = ran(ctx)
    assert "--domain" not in guard.calls[0][1]
    assert got.counts["ok"] == 1


# --- what the reader said ------------------------------------------------------------

def test_a_reader_that_could_not_put_the_service_back_is_counted(run, secret):
    plant_ports(run, HOSTS[0])
    guard = FakeGuard(run, handler=reading(run, {
        HOSTS[0]: record(HOSTS[0], started=True, restored=False)}))
    ctx = make_stage(run, guard, creds=creds(secret), eng=engagement(f"{HOSTS[0]}/32"))
    got = ran(ctx)
    assert got.counts["remote_registry_started"] == 1
    assert got.counts["remote_registry_not_restored"] == 1
    assert got.counts["remote_registry_unknown"] == 0


def test_a_normal_exit_without_a_reader_file_is_an_other_failure(run, secret):
    plant_ports(run, HOSTS[0])
    guard = FakeGuard(run, handler=reading(run, {}))         # writes nothing
    ctx = make_stage(run, guard, creds=creds(secret), eng=engagement(f"{HOSTS[0]}/32"))
    got = ran(ctx)
    assert got.state == "done"
    [host] = json.loads((run / "winreg.json").read_text(encoding="utf-8"))["hosts"]
    assert host == {"ip": HOSTS[0], "ok": False, "error": "other",
                    "remote_registry": {"restored": None}}
    assert got.counts["ok"] == 0 and got.counts["failed_other"] == 1
    assert got.counts["remote_registry_unknown"] == 1


def test_a_timed_out_host_is_unknown_and_the_next_host_is_still_read(run, secret):
    plant_ports(run, HOSTS[0], HOSTS[1])
    guard = FakeGuard(run, handler=reading(
        run, {HOSTS[1]: record(HOSTS[1])},
        raising={HOSTS[0]: subprocess.TimeoutExpired("winreg-inv", 75)}))
    ctx = make_stage(run, guard, creds=creds(secret),
                     eng=engagement(*(f"{ip}/32" for ip in HOSTS[:2])))
    got = ran(ctx)
    assert got.state == "done"
    assert got.counts["attempted"] == 2 and got.counts["ok"] == 1
    assert got.counts["failed_timeout"] == 1
    assert got.counts["remote_registry_unknown"] == 1
    hosts = json.loads((run / "winreg.json").read_text(encoding="utf-8"))["hosts"]
    assert hosts[0]["error"] == "timeout"
    assert hosts[0]["remote_registry"] == {"restored": None}
    assert hosts[1]["ok"] is True


SECRET_IN_ARGS = ("secret file unusable: the password appears in the reader's own arguments")


@pytest.mark.parametrize("pw, domain", [("scan-svc", None), ("LAB", "LAB"), ("0.2.2", None)])
def test_a_password_inside_an_argument_skips_before_any_call(run, tmp_path, pw, domain):
    """minor 4 (P3b): a service password that sits inside the user name, the domain or an address
    would be refused by the guard on the first host, after which argument matched was hinted at in
    the audit's `<redacted>` line. The stage checks the shared secret_leaks itself, before any
    call, and skips with one fixed reason that names no argument."""
    secret = tmp_path / "cred-secret"
    secret.write_text(pw + "\n", encoding="utf-8")
    secret.chmod(0o600)
    plant_ports(run, HOSTS[0])
    guard = FakeGuard(run, handler=reading(run, {HOSTS[0]: record(HOSTS[0])}))
    ctx = make_stage(run, guard, creds=creds(secret, domain=domain),
                     eng=engagement(f"{HOSTS[0]}/32"))
    got = ran(ctx)
    assert got.state == "skipped" and got.reason == SECRET_IN_ARGS
    assert got.counts == {} and guard.calls == []
    written = json.loads((run / "winreg.json").read_text(encoding="utf-8"))
    assert written == {"hosts": [], "skipped": [{"ip": None, "reason": SECRET_IN_ARGS}]}
    assert pw not in got.reason and "--" not in got.reason    # the fixed reason names no argument


def test_a_password_shorter_than_six_characters_skips_with_a_fixed_reason(run, tmp_path):
    """C1 (MASK-MIN-6-11D): a password of fewer than 6 characters cannot be redacted without
    mangling audit lines, so the stage skips before any call with one fixed reason, never calling
    the guard. The hosts list is empty, skipped has one row with ip=None and the fixed reason,
    and no host counts as a timeout or unknown."""
    from scanengine.guard import ENV_EXTRA_TOO_SHORT
    pw = "x8kLm"                                  # 5 characters, won't match any path or arg
    secret = tmp_path / "cred-short"
    secret.write_text(pw + "\n", encoding="utf-8")
    secret.chmod(0o600)
    plant_ports(run, HOSTS[0])
    guard = FakeGuard(run, handler=reading(run, {HOSTS[0]: record(HOSTS[0])}))
    ctx = make_stage(run, guard, creds=creds(secret), eng=engagement(f"{HOSTS[0]}/32"))
    got = ran(ctx)
    assert got.state == "skipped" and got.reason == ENV_EXTRA_TOO_SHORT
    assert got.counts == {} and guard.calls == []
    written = json.loads((run / "winreg.json").read_text(encoding="utf-8"))
    assert written == {"hosts": [], "skipped": [{"ip": None, "reason": ENV_EXTRA_TOO_SHORT}]}
    assert pw not in got.reason                # the fixed reason names no password


LAUNCHED = ("resolved-out", "script-path", "interpreter-path")


@pytest.mark.parametrize("where", LAUNCHED)
def test_a_password_inside_a_launched_value_skips_before_any_call(run, tmp_path, where):
    """r2 minor 1: what the guard launches and logs is not `_argv()` but `[tool_path, *final]` —
    the interpreter, the reader's script the grammar puts first, and the RESOLVED --out. A
    password that is a component of any of them would reach argv and the audit's ALLOWED line, so
    the stage's own pre-check checks those strings too and skips with the same fixed reason."""
    tools = tool_infos(winreg.TOOL)
    pw = {"resolved-out": (run / winreg.OUT_DIR).resolve().parent.name,   # the run folder's own name
          "script-path": Path(WINREG_INV_SCRIPT).name,
          "interpreter-path": Path(tools[winreg.TOOL].path).name}[where]
    secret = tmp_path / "cred-secret"
    secret.write_text(pw + "\n", encoding="utf-8")
    secret.chmod(0o600)
    plant_ports(run, HOSTS[0])
    guard = FakeGuard(run, handler=reading(run, {HOSTS[0]: record(HOSTS[0])}))
    ctx = make_stage(run, guard, creds=creds(secret), eng=engagement(f"{HOSTS[0]}/32"),
                     tools=tools)
    got = ran(ctx)
    assert got.state == "skipped" and got.reason == SECRET_IN_ARGS
    assert got.counts == {} and guard.calls == []
    written = json.loads((run / "winreg.json").read_text(encoding="utf-8"))
    assert written == {"hosts": [], "skipped": [{"ip": None, "reason": SECRET_IN_ARGS}]}
    assert pw not in got.reason and "--" not in got.reason


def test_a_cut_during_the_readers_close_keeps_the_object_it_already_wrote(run, secret):
    """r2 nit 3: the reader writes its object before its restore and close, so a cut that lands
    during the close finds a complete record. The in-flight host then keeps what the reader wrote
    (here a RemoteRegistry it could not put back) instead of being overwritten as an unknown
    timeout; only a missing file is the stage's "timeout" to claim."""
    plant_ports(run, HOSTS[0], HOSTS[1], HOSTS[2])
    kept = record(HOSTS[1], started=True, restored=False)

    def handler(tool, args, log_name):
        ip = args[args.index("--target") + 1]
        out = run / args[args.index("--out") + 1]
        out.write_text(json.dumps(kept if ip == HOSTS[1] else record(ip)), encoding="utf-8")
        if ip == HOSTS[1]:
            raise Stopped("stopped by user")        # the cut lands after the reader wrote
        return 0

    guard = FakeGuard(run, handler=handler)
    ctx = make_stage(run, guard, creds=creds(secret),
                     eng=engagement(*(f"{ip}/32" for ip in HOSTS[:3])))
    with pytest.raises(Stopped) as caught:
        ran(ctx)
    hosts = json.loads((run / "winreg.json").read_text(encoding="utf-8"))["hosts"]
    assert hosts[1] == kept                          # the reader's own object, not a timeout
    counts = caught.value.counts
    assert counts["ok"] == 2 and counts["remote_registry_not_restored"] == 1
    assert counts["remote_registry_unknown"] == 0 and counts.get("failed_timeout", 0) == 0
    assert counts["not_tried"] == 1                  # HOSTS[2] was never tried


@pytest.mark.parametrize("broken", ["x", [], None, "other-host"],
                         ids=["str", "list", "none", "other-host"])
def test_a_reader_record_without_a_remote_registry_object_is_unreadable_and_counted(
        run, secret, broken):
    """r2 nit 4 (P8): `_counts` reads remote_registry's keys, so a record whose remote_registry is
    not an object used to raise AttributeError out of the finally and lose the stage's counts. It
    is treated as unreadable — the host gets the stage's own "other" object, counted, and the
    stage keeps its counts. The same holds for a record about another host."""
    plant_ports(run, HOSTS[0], HOSTS[1])
    if broken == "other-host":
        bad = record(HOSTS[1])                       # the reader's object about somebody else
    else:
        bad = record(HOSTS[0])
        bad["remote_registry"] = broken              # a malformed reader record (P8: "x")
    guard = FakeGuard(run, handler=reading(run, {HOSTS[0]: bad, HOSTS[1]: record(HOSTS[1])}))
    ctx = make_stage(run, guard, creds=creds(secret),
                     eng=engagement(*(f"{ip}/32" for ip in HOSTS[:2])))
    got = ran(ctx)
    assert got.state == "done"
    hosts = json.loads((run / "winreg.json").read_text(encoding="utf-8"))["hosts"]
    assert hosts[0] == {"ip": HOSTS[0], "ok": False, "error": "other",
                        "remote_registry": {"restored": None}}
    assert hosts[1]["ok"] is True
    assert got.counts["ok"] == 1 and got.counts["failed_other"] == 1
    assert got.counts["remote_registry_unknown"] == 1
    assert got.counts["remote_registry_not_restored"] == 0


CUTS = [pytest.param(Stopped("stopped by user"), id="stopped"),
        pytest.param(WindowEnded("the approved window ended"), id="window-ended"),
        pytest.param(Refused("a value passed by environment appears in the arguments"),
                     id="guard-refused"),
        pytest.param(FileNotFoundError("winreg-inv"), id="reader-missing")]


@pytest.mark.parametrize("cut", CUTS)
def test_a_cut_loop_still_records_the_hosts_it_reached(run, secret, cut):
    """must-fix 2 (P4): a Stop, a closed window, a guard refusal or a missing reader file ends the
    loop, but never the record. The host read before the cut keeps its object (here a remote
    registry it could not put back); the in-flight host is written as a timeout whose restore is
    unknown, because its RemoteRegistry may have been left changed; the untried rest is skipped.
    A Stopped/WindowEnded carries this stage's counts, so run.json's row names the unchanged host
    (`pipeline._attempt`, NEXT 255)."""
    plant_ports(run, HOSTS[0], HOSTS[1], HOSTS[2])
    guard = FakeGuard(run, handler=reading(
        run, {HOSTS[0]: record(HOSTS[0], restored=False)},
        raising={HOSTS[1]: cut}))
    ctx = make_stage(run, guard, creds=creds(secret),
                     eng=engagement(*(f"{ip}/32" for ip in HOSTS[:3])))
    with pytest.raises(type(cut)) as caught:
        ran(ctx)
    written = json.loads((run / "winreg.json").read_text(encoding="utf-8"))
    assert [h["ip"] for h in written["hosts"]] == [HOSTS[0], HOSTS[1]]
    assert written["hosts"][0]["remote_registry"]["restored"] is False
    assert written["hosts"][1] == {"ip": HOSTS[1], "ok": False, "error": "timeout",
                                   "remote_registry": {"restored": None}}
    assert written["skipped"] == [{"ip": HOSTS[2], "reason": "not tried: the run stopped"}]
    if isinstance(cut, Stopped):
        counts = caught.value.counts
        assert counts["attempted"] == 3 and counts["ok"] == 1
        assert counts["remote_registry_not_restored"] == 1
        assert counts["remote_registry_unknown"] == 1
        assert counts["failed_timeout"] == 1 and counts["not_tried"] == 1


def test_a_second_cut_during_in_flight_handling_still_writes_winreg_json(run, secret):
    """X1: if _in_flight itself raises, winreg.json is still written. The write in the finally
    block is what guarantees this; moving it into the except block would lose the record."""
    plant_ports(run, HOSTS[0], HOSTS[1], HOSTS[2])

    def handler(tool, args, log_name):
        ip = args[args.index("--target") + 1]
        out = run / args[args.index("--out") + 1]
        out.write_text(json.dumps(record(ip)), encoding="utf-8")
        if ip == HOSTS[1]:
            raise Stopped("first cut")
        return 0

    guard = FakeGuard(run, handler=handler)
    ctx = make_stage(run, guard, creds=creds(secret),
                     eng=engagement(*(f"{ip}/32" for ip in HOSTS[:3])))

    # Make _in_flight raise a second cut when called for HOSTS[1]
    original_in_flight = winreg._in_flight
    second_cut = WindowEnded("second cut during in_flight")

    def in_flight_that_raises(ctx_arg, ip):
        if ip == HOSTS[1]:
            raise second_cut
        return original_in_flight(ctx_arg, ip)

    winreg._in_flight = in_flight_that_raises
    try:
        with pytest.raises(WindowEnded):
            ran(ctx)
    finally:
        winreg._in_flight = original_in_flight

    # The write in finally still happened: HOSTS[0] is recorded, HOSTS[1] was written by reader
    # before the first cut, and HOSTS[2] is skipped (not tried)
    written = json.loads((run / "winreg.json").read_text(encoding="utf-8"))
    assert [h["ip"] for h in written["hosts"]] == [HOSTS[0]]
    assert written["hosts"][0]["ok"] is True
    # HOSTS[1] and HOSTS[2] both end up in skipped because the second cut happened during
    # exception handling (before _in_flight could add HOSTS[1] to hosts list)
    # The key assertion: winreg.json WAS written (the finally ran)
    assert (run / "winreg.json").exists()
    assert [s["ip"] for s in written["skipped"]] == [HOSTS[1], HOSTS[2]]


def test_a_password_matching_a_fixed_result_word_skips_without_any_guard_call(run, tmp_path):
    """X2: a password that is a substring of a fixed result word (ALLOWED, REFUSED, etc.) is
    refused with ENV_EXTRA_MATCHES_FIXED_RESULT before any guard call. The stage skips entirely,
    winreg.json has an empty hosts list and one skipped row with ip=None."""
    from scanengine.guard import ENV_EXTRA_MATCHES_FIXED_RESULT
    pw = "ALLOWED"  # exact match of a fixed result word
    secret = tmp_path / "cred-fixed"
    secret.write_text(pw + "\n", encoding="utf-8")
    secret.chmod(0o600)
    plant_ports(run, HOSTS[0])
    guard = FakeGuard(run, handler=reading(run, {HOSTS[0]: record(HOSTS[0])}))
    ctx = make_stage(run, guard, creds=creds(secret), eng=engagement(f"{HOSTS[0]}/32"))
    got = ran(ctx)
    assert got.state == "skipped"
    assert got.reason == ENV_EXTRA_MATCHES_FIXED_RESULT
    assert got.counts == {} and guard.calls == []
    written = json.loads((run / "winreg.json").read_text(encoding="utf-8"))
    assert written == {"hosts": [], "skipped": [{"ip": None, "reason": ENV_EXTRA_MATCHES_FIXED_RESULT}]}
    assert pw not in got.reason  # the fixed reason names no password


def test_the_reason_lists_each_failure_by_kind(run, secret):
    plant_ports(run, *HOSTS[:3])
    guard = FakeGuard(run, handler=reading(run, {
        HOSTS[0]: record(HOSTS[0], ok=False, error="auth-failed", started=False),
        HOSTS[1]: record(HOSTS[1], ok=False, error="access-denied", started=False),
        HOSTS[2]: record(HOSTS[2])}))
    ctx = make_stage(run, guard, creds=creds(secret),
                     eng=engagement(*(f"{ip}/32" for ip in HOSTS[:3])))
    got = ran(ctx)
    assert got.state == "done"
    assert got.reason == "2 of 3 hosts not read (auth-failed: 1, access-denied: 1)"
    assert got.counts["failed_auth_failed"] == 1
    assert got.counts["failed_access_denied"] == 1
    assert all(type(value) is int for value in got.counts.values())


def test_the_live_feed_tails_the_winreg_stages_per_host_logs(tmp_path):
    """M1 (623b merge): the console's live feed reads `STAGE_LOGS["winreg"]`, one log per host, and
    tails them oldest file first, so it shows the host the reader is working now. The merge dropped
    the only test pinning this (plan m6b-win Task 8); the `versions` one-line entry pin alone would
    not prove feedview reads it, so this drives feedview.stage_logs as the console does (:598)."""
    from app import feedview
    from app.manager import STAGE_LOGS

    logs = tmp_path / "winreg"
    logs.mkdir()
    # the older mtime sits on the higher name, so this pins oldest-first by mtime: a name-only sort
    # (.20 before .21) would show the newer file first and fail (A1-n).
    older, newer = logs / "192.0.2.21.log", logs / "192.0.2.20.log"
    older.write_text("192.0.2.21: no remote registry\n", encoding="utf-8")
    newer.write_text("192.0.2.20: remote registry started\n", encoding="utf-8")
    os.utime(older, (1_760_000_000, 1_760_000_000))
    os.utime(newer, (1_760_000_300, 1_760_000_300))

    assert "winreg/*.log" in STAGE_LOGS["winreg"]
    assert feedview.stage_logs(tmp_path)["winreg"] == [
        "192.0.2.21: no remote registry", "192.0.2.20: remote registry started"]
