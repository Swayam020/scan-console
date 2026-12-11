"""Plan E: the tls stage's one testssl-mass call over tls/targets.txt. Fakes only: a FakeGuard
handler that vets every call with the real grammar and plays each line, and a fake testssl.sh
shell script run through the real Guard. No real testssl, no network."""
import json
import os
import stat
import subprocess
import threading
import time
from pathlib import Path

import pytest

from helpers import FakeGuard, make_ctx, make_scope, tool_infos
from scanengine.budget import FAMILY, Budget
from scanengine.grammar import GRAMMARS, Ctx, mass_line, mass_targets_path
from scanengine.guard import Guard, QuietRefused, _call_ips
from scanengine.intensity import SCALE, TODAY, Intensity
from scanengine.stages import QUIET, tls
from test_stages import (CDN, CDN_IP, SCANPROBLEM_ONLY, TESTSSL_JSON, name_tls_ctx, play_testssl,
                         versions_json)

SEQUENTIAL = Intensity(50, 10, 1)
INTERRUPTED = json.dumps([
    {"id": "SSLv2", "severity": "OK", "finding": "not offered"},
    {"id": "scanTime", "severity": "WARN", "finding": "Scan interrupted"}])


def gctx(ctx):
    return Ctx(ctx.scope, ctx.run_dir, ctx.run_dir / "tpl")


def play_mass(tmp_path, bodies=None, timeout_all=False, tamper=False, refuse_check=True, rc=0):
    """Plays testssl-mass: vets the call with the real grammar (which reads and re-validates the
    file), then writes each line's --jsonfile/--logfile. bodies: target -> JSON text, None = no
    file, "INTERRUPTED" = what a child killed at MAX_WAIT_TEST leaves. A single-target `testssl`
    call is a timed-out target's one retry (task 7): it is recorded and left unanswered, so the
    mass error name stands — the retry's own answers are test_stages' mass-timeout tests."""
    seen = {}

    def handler(tool, args, log):
        if tool == "testssl":
            seen.setdefault("retries", []).append(list(args))
            return rc
        assert tool == "testssl-mass", tool
        ctx = seen["ctx"]
        final, targets = GRAMMARS["testssl-mass"].vet(args, ctx)      # raises on a bad file
        seen.setdefault("targets", []).append(targets)
        seen["mode"] = oct(stat.S_IMODE(os.lstat(mass_targets_path(ctx)).st_mode))
        path = Path(args[args.index("--file") + 1])
        for line in path.read_text().splitlines():
            toks = line.split(" ")
            target = toks[-1]
            body = (bodies or {}).get(target, TESTSSL_JSON)
            if body == "INTERRUPTED":
                body = INTERRUPTED
            Path(toks[toks.index("--logfile") + 1]).write_text(f"testssl {target}\n")
            if body is not None:
                Path(toks[toks.index("--jsonfile") + 1]).write_text(body)
        if tamper:
            with open(path, "a") as f:
                f.write("x\n")
        if timeout_all:
            raise subprocess.TimeoutExpired(["testssl"], 1)
        return rc
    guard = FakeGuard(tmp_path, handler=handler)
    return guard, seen


def run_mass(tmp_path, guard, seen, scope=None, intensity=None):
    ctx = make_ctx(tmp_path, guard, scope=scope, tools=tool_infos("testssl"),
                   intensity=intensity)
    seen["ctx"] = gctx(ctx)
    return tls.run(ctx)


def three_targets(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True), (389, "ldap", True)],
                             "192.0.2.6": [(8443, "https", True)]})


def test_one_mass_call_over_a_stage_written_file(tmp_path):
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path)
    result = run_mass(tmp_path, guard, seen)
    assert len(guard.calls) == 1
    tool, args = guard.calls[0]
    path = str(mass_targets_path(seen["ctx"]))
    assert tool == "testssl-mass" and args == ["--quiet", "--file", path, "--mode", "parallel"]
    assert guard.logs == ["tls/testssl-mass.log"]
    assert guard.timeouts == [tls.mass_timeout(3, 4)] == [360]
    # round robin by host (item 2): each host's 1st port, then the 2nd
    assert seen["targets"] == [["192.0.2.5:389", "192.0.2.6:8443", "192.0.2.5:443"]]
    assert seen["mode"] == "0o600"
    lines = Path(path).read_text().splitlines()
    tdir = str(mass_targets_path(seen["ctx"]).parent)
    assert lines[0] == (f"--jsonfile {tdir}/192.0.2.5_389.json --logfile {tdir}/192.0.2.5_389.log "
                        "--starttls ldap --protocols --vulnerable 192.0.2.5:389")
    assert lines[2] == (f"--jsonfile {tdir}/192.0.2.5_443.json --logfile {tdir}/192.0.2.5_443.log "
                        "--protocols --vulnerable 192.0.2.5:443")
    assert result.state == "done"
    c = result.counts
    assert {k: c[k] for k in ("targets", "checked", "failed", "skipped")} == {
        "targets": 3, "checked": 3, "failed": 0, "skipped": 0}
    assert c["mode"] == "parallel" and c["parallel"] == 4
    import hashlib
    assert c["targets_file_sha256"] == hashlib.sha256(Path(path).read_bytes()).hexdigest()
    # per-target files keep today's names
    names = sorted(p.name for p in (tmp_path / "tls").iterdir())
    assert names == ["192.0.2.5_389.json", "192.0.2.5_389.log", "192.0.2.5_443.json",
                     "192.0.2.5_443.log", "192.0.2.6_8443.json", "192.0.2.6_8443.log",
                     "targets.txt"]


def scenario(tmp_path):
    """Implicit TLS, STARTTLS ldap, unknown STARTTLS skip, fragile excluded, an existing JSON,
    a scanProblem-only JSON, a torn JSON, a missing JSON and a findings exit."""
    versions_json(tmp_path, {
        "192.0.2.5": [(443, "https", True), (389, "ldap", True), (24, "lmtp", False)],
        "192.0.2.6": [(443, "https", True), (636, "ssl/ldap", False)],
        "192.0.2.7": [(443, "https", True)], "192.0.2.8": [(443, "https", True)],
        "192.0.2.9": [(8443, "https", True)],
        "192.0.2.40": [(443, "https", True)]})
    (tmp_path / "tls").mkdir()
    (tmp_path / "tls" / "192.0.2.6_636.json").write_text("[]")
    return (make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"], fragile=["192.0.2.40/32"]),
            {"192.0.2.7:443": SCANPROBLEM_ONLY, "192.0.2.8:443": "{", "192.0.2.9:8443": None})


def test_same_results_as_sequential_on_the_fixture_set(tmp_path):
    seq_dir, par_dir = tmp_path / "seq", tmp_path / "par"
    seq_dir.mkdir()
    par_dir.mkdir()
    scope, bodies = scenario(seq_dir)
    sguard = play_testssl(seq_dir, rcs={"192.0.2.6:443": 1}, bodies=bodies)  # findings exit
    seq = tls.run(make_ctx(seq_dir, sguard, scope=scope, tools=tool_infos("testssl"),
                           intensity=SEQUENTIAL))
    scope, bodies = scenario(par_dir)
    pguard, seen = play_mass(par_dir, bodies=bodies)
    par = run_mass(par_dir, pguard, seen, scope=scope)
    assert len(sguard.calls) == 6 and len(pguard.calls) == 1
    # same targets; mass order is round robin by host (item 2)
    assert sorted(seen["targets"][0]) == sorted(a[-1] for _, a in sguard.calls)
    assert seen["targets"][0][:2] == ["192.0.2.5:389", "192.0.2.6:443"]
    assert "192.0.2.40" not in json.dumps(seen["targets"])           # fragile still excluded
    assert (seq_dir / "tls.json").read_text() == (par_dir / "tls.json").read_text()
    drop = {"errors", "mode", "parallel", "targets_file_sha256", "max_tls_ports_per_host",
            "mass_exit"}
    assert {k: v for k, v in seq.counts.items() if k not in drop} == {
        k: v for k, v in par.counts.items() if k not in drop}
    assert seq.state == par.state == "done"
    assert par.counts["checked"] == 3 and par.counts["failed"] == 4 and par.counts["skipped"] == 1
    assert seq.counts["errors"] == {"ERR_FCREATE": 1}
    assert par.counts["errors"] == {"ERR_FCREATE": 1, "mass-mode: scanProblem": 1,
                                    "mass-mode: unknown": 2}
    assert set(par.counts) == set(seq.counts) | {"mode", "parallel", "targets_file_sha256",
                                                 "max_tls_ports_per_host", "mass_exit"}


def test_a_child_killed_at_max_wait_test_is_failed_not_missing(tmp_path):
    # testssl kills a child after MAX_WAIT_TEST; the child's TERM trap still writes the JSON
    # footer (`scanTime: Scan interrupted`), so the file parses with rows: it must count failed,
    # and the target gets its one retry (task 7), which this player leaves unanswered.
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path, bodies={"192.0.2.6:8443": "INTERRUPTED"})
    result = run_mass(tmp_path, guard, seen)
    assert tls.usable_testssl_json(tmp_path / "tls" / "192.0.2.6_8443.json")   # the trap
    assert result.counts["checked"] == 2 and result.counts["failed"] == 1
    assert result.counts["errors"] == {"mass-mode: timeout": 1}
    assert result.counts["retried"] == 1 and "recovered" not in result.counts
    assert seen["retries"] == [["--quiet", "--jsonfile", "tls/192.0.2.6_8443.retry.json",
                                "--protocols", "--vulnerable", "192.0.2.6:8443"]]
    assert "192.0.2.6" not in json.loads((tmp_path / "tls.json").read_text())
    assert result.state == "done"


def test_a_timed_out_batch_counts_every_target_without_usable_json_failed(tmp_path):
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path, bodies={"192.0.2.5:443": "INTERRUPTED",
                                              "192.0.2.6:8443": None}, timeout_all=True)
    result = run_mass(tmp_path, guard, seen)
    assert result.counts["checked"] == 1 and result.counts["failed"] == 2
    assert result.counts["errors"] == {tls.MASS_BUDGET: 2}          # item 5
    assert result.counts["retried"] == 2 and len(seen["retries"]) == 2   # one sequential try each


def test_all_failed_in_mass_mode_is_failed(tmp_path):
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path, bodies={t: None for t in
                                              ("192.0.2.5:443", "192.0.2.5:389", "192.0.2.6:8443")})
    result = run_mass(tmp_path, guard, seen)
    assert result.state == "failed" and "all 3 TLS targets failed" in result.reason
    assert result.counts["errors"] == {"mass-mode: unknown": 3}


def test_changed_file_after_vet_trips_the_sha256_wire(tmp_path):
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path, tamper=True)
    result = run_mass(tmp_path, guard, seen)
    assert result.state == "failed" and "sha256 tripwire" in result.reason


def test_an_existing_targets_file_is_never_overwritten(tmp_path):
    three_targets(tmp_path)
    (tmp_path / "tls").mkdir()
    (tmp_path / "tls" / "targets.txt").write_text("old\n")
    guard, seen = play_mass(tmp_path)
    result = run_mass(tmp_path, guard, seen)
    assert guard.calls == [] and result.state == "failed" and "already exists" in result.reason
    assert (tmp_path / "tls" / "targets.txt").read_text() == "old\n"


def test_a_refused_file_that_cannot_be_renamed_fails_the_stage(tmp_path, monkeypatch):
    """624d1: the refused call's targets file is kept by a rename before the one re-call. A rename
    that fails is fatal: the stage fails loudly, makes no re-call, and the one path is still there."""
    three_targets(tmp_path)

    def refuse(tool, args, log):
        raise QuietRefused("192.0.2.5: the device is quiet: no further checks")

    guard, seen = play_mass(tmp_path)
    guard.handler = refuse

    def cannot(src, dst):
        raise OSError("read-only file system")

    monkeypatch.setattr(tls.os, "rename", cannot)
    result = run_mass(tmp_path, guard, seen)
    assert result.state == "failed"
    assert "could not keep the refused testssl targets file" in result.reason
    assert len(guard.calls) == 1                          # no re-call after the fatal
    assert (tmp_path / "tls" / "targets.txt").is_file()   # the rename failed: it is still there


def test_a_symlink_at_targets_txt_is_not_followed(tmp_path):
    three_targets(tmp_path)
    (tmp_path / "tls").mkdir()
    victim = tmp_path / "victim.txt"
    (tmp_path / "tls" / "targets.txt").symlink_to(victim)
    guard, seen = play_mass(tmp_path)
    result = run_mass(tmp_path, guard, seen)
    assert guard.calls == [] and result.state == "failed" and not victim.exists()


def test_a_symlinked_tls_dir_fails_the_stage(tmp_path):
    three_targets(tmp_path)
    elsewhere = tmp_path.parent / (tmp_path.name + "-elsewhere")
    elsewhere.mkdir()
    (tmp_path / "tls").symlink_to(elsewhere)
    guard, seen = play_mass(tmp_path)
    result = run_mass(tmp_path, guard, seen)
    assert guard.calls == [] and result.state == "failed" and "real directory" in result.reason
    assert list(elsewhere.iterdir()) == []


def test_a_nonempty_existing_log_is_err_fcreate_in_mass_mode(tmp_path):
    # testssl --logfile refuses a non-empty file (ERR_FCREATE), so it is not started
    three_targets(tmp_path)
    (tmp_path / "tls").mkdir()
    (tmp_path / "tls" / "192.0.2.6_8443.log").write_text("earlier\n")
    guard, seen = play_mass(tmp_path)
    result = run_mass(tmp_path, guard, seen)
    assert seen["targets"] == [["192.0.2.5:389", "192.0.2.5:443"]]
    assert result.counts["errors"] == {"ERR_FCREATE": 1} and result.counts["checked"] == 2


@pytest.mark.parametrize("intensity,n,expect", [
    (None, 3, "mass"), (Intensity(50, 10, 1), 3, "seq"), (None, 1, "seq"),
    (Intensity(50, 10, 40), 3, "mass")])
def test_path_choice(tmp_path, intensity, n, expect):
    table = {"192.0.2.5": [(443, "https", True)], "192.0.2.6": [(443, "https", True)],
             "192.0.2.7": [(443, "https", True)]}
    versions_json(tmp_path, dict(list(table.items())[:n]))
    if expect == "seq":
        guard = play_testssl(tmp_path)
        result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"),
                                  intensity=intensity))
        assert [t for t, _ in guard.calls] == ["testssl"] * n and "mode" not in result.counts
        assert not (tmp_path / "tls" / "targets.txt").exists()
    else:
        guard, seen = play_mass(tmp_path)
        result = run_mass(tmp_path, guard, seen, intensity=intensity)
        assert [t for t, _ in guard.calls] == ["testssl-mass"]
        assert result.counts["parallel"] == (16 if intensity else 4)
        assert guard.timeouts == [tls.mass_timeout(n, result.counts["parallel"])]


def test_mass_timeout_budget():
    assert tls.mass_timeout(21, 4) == 6 * 300 + 60
    assert tls.mass_timeout(21, 1) == 21 * 300 + 60       # parallel 1 = today's budget
    assert tls.mass_timeout(8, 8) == 360


# --- end to end through the real Guard with a fake testssl.sh ---------------------------------

FAKE_TESTSSL = r'''#!/bin/bash
# fake testssl.sh mass mode: honours --file, --mode parallel, MAX_PARALLEL and per-line
# --jsonfile/--logfile; children are backgrounded from this shell (same process group, as the
# real one). A target ending :9999 hangs and is TERM-killed like MAX_WAIT_TEST, and its TERM trap
# writes the "Scan interrupted" footer, as testssl's sig_cleanup -> fileout_footer does.
file=""; mode=""
while [ $# -gt 0 ]; do
  case "$1" in --file) file="$2"; shift;; --mode) mode="$2"; shift;; esac; shift
done
# a call with no --file is a single-target retry of a target the batch ran out of time on (task
# 7): played with no answer here, so that target stays failed with the name the mass pass gave it.
[ -n "$file" ] || exit 0
[ "$mode" = parallel ] || exit 254
echo "MAX_PARALLEL=$MAX_PARALLEL MAX_WAIT_TEST=$MAX_WAIT_TEST"
peak="$(dirname "$file")/.peak"; top=0
child() {
  set -- $1
  js=""; lg=""; tgt=""
  while [ $# -gt 0 ]; do case "$1" in --jsonfile) js="$2"; shift;; --logfile) lg="$2"; shift;;
    --*) ;; *) tgt="$1";; esac; shift; done
  echo "child $tgt" > "$lg"
  case "$tgt" in
    *:9999) row='{"id":"scanTime","severity":"WARN","finding":"Scan interrupted"}'
            # NEXT 294: the trap is armed first, then the sleep's pid is known, and only then is the
            # ready file written. The parent waits for THIS file and TERMs on it, never a fixed sleep:
            # the old `sleep 30 & sp=$!` before the trap let a busy suite TERM a child that could not
            # trap yet, and a fixed `sleep 1` in the parent still raced a child delayed before its
            # trap (both left no JSON: "mass-mode: unknown").
            sp=""; trap '[ -n "$sp" ] && kill $sp; printf "[%s]\n" "$row" > "$js"; exit 0' TERM
            sleep 30 & sp=$!
            : > "$js.ready"
            wait ;;
    *) sleep 0.3; cp "$FAKE_JSON" "$js" ;;
  esac
}
while read -r line; do
  while [ "$(jobs -rp | wc -l)" -ge "${MAX_PARALLEL:-20}" ]; do sleep 0.05; done
  child "$line" &
  n=$(jobs -rp | wc -l); [ "$n" -gt "$top" ] && top=$n
  case "$line" in *:9999) slow=$!; slow_line=$line;; esac
done < "$file"
echo "$top" > "$peak"
if [ -n "$slow" ]; then
  # NEXT 294: wait for the hung child's OWN ready file (its trap is armed and the sleep pid is
  # known), never a glob another child could satisfy and never a fixed sleep. Bounded; a child
  # that exits early or never becomes ready is a loud failure, not a silent TERM.
  set -- $slow_line; slow_js=""
  while [ $# -gt 0 ]; do case "$1" in --jsonfile) slow_js="$2"; shift;; esac; shift; done
  ready="$slow_js.ready"
  for _ in $(seq "${FAKE_READY_TICKS:-600}"); do
    [ -e "$ready" ] && break
    if ! kill -0 "$slow" 2>/dev/null; then
      echo "fake testssl: the hung child exited before it wrote $ready" >&2
      wait; exit 1
    fi
    sleep 0.1
  done
  if [ ! -e "$ready" ]; then
    echo "fake testssl: the hung child never wrote $ready" >&2
    kill -TERM "$slow" 2>/dev/null
    wait; exit 1
  fi
  kill -TERM "$slow"
fi
wait
exit 0
'''


def run_fake_testssl(tmp_path, monkeypatch, fake_text):
    """The end-to-end run through the real Guard with a fake testssl.sh; `fake_text` lets a test
    inject a scheduler delay or a stray ready file into the fake (never a real load generator)."""
    run = tmp_path / "run"
    run.mkdir()
    fake = tmp_path / "testssl.sh"
    fake.write_text(fake_text)
    fake.chmod(0o755)
    (tmp_path / "canned.json").write_text(TESTSSL_JSON)
    monkeypatch.setenv("FAKE_JSON", str(tmp_path / "canned.json"))
    ips = [f"192.0.2.{i}" for i in range(10, 16)]
    versions_json(run, {ip: [(443, "https", True)] for ip in ips} |
                  {"192.0.2.20": [(9999, "https", True)]})
    scope = make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"])
    guard = Guard(Ctx(scope, run, tmp_path / "tpl"), tmp_path / "audit.jsonl",
                  {"testssl": str(fake), "testssl-mass": str(fake)},
                  intensity=Intensity(50, 10, 3))
    ctx = make_ctx(run, guard, scope=scope, tools=tool_infos("testssl"),
                   intensity=Intensity(50, 10, 3))
    return tls.run(ctx), run, tmp_path / "audit.jsonl"


def test_end_to_end_with_a_fake_testssl_through_the_real_guard(tmp_path, monkeypatch):
    result, run, audit_path = run_fake_testssl(tmp_path, monkeypatch, FAKE_TESTSSL)
    log = (run / "tls" / "testssl-mass.log").read_text()
    assert "MAX_PARALLEL=3 MAX_WAIT_TEST=300" in log
    assert 1 <= int((run / "tls" / ".peak").read_text()) <= 3      # never above MAX_PARALLEL
    assert result.counts["checked"] == 6 and result.counts["failed"] == 1
    assert result.counts["errors"] == {"mass-mode: timeout": 1}
    assert result.counts["retried"] == 1 and "recovered" not in result.counts
    for i in range(10, 16):
        assert (run / "tls" / f"192.0.2.{i}_443.log").read_text() == f"child 192.0.2.{i}:443\n"
    audit = [json.loads(x) for x in audit_path.read_text().splitlines()]
    # the mass call, and the one sequential retry of the host that timed out
    assert [r["result"] for r in audit] == ["ALLOWED"] * 2
    assert audit[0]["tool"] == "testssl-mass" and audit[1]["tool"] == "testssl"
    assert audit[0]["targets"] == [f"192.0.2.{i}:443" for i in range(10, 16)] + [
        "192.0.2.20:9999"]


def test_a_sibling_ready_file_and_a_pre_trap_delay_cannot_term_the_hung_child(tmp_path, monkeypatch):
    """NEXT 294 regression (was RED on base efd058a8): a fast child writes its own `.ready`, and the
    :9999 child is delayed before it can arm its trap. The parent must wait for the :9999 child's
    own `$js.ready` and TERM only then, so the hung child still writes its interrupted footer:
    `mass-mode: timeout`, never the `mass-mode: unknown` the old `*.ready` glob + fixed `sleep 1`
    produced (the child died untrapped, no JSON)."""
    slow = (
        "sp=\"\"; trap '[ -n \"$sp\" ] && kill $sp; printf \"[%s]\\n\" \"$row\" > \"$js\"; exit 0' TERM")
    fake = FAKE_TESTSSL.replace(
        slow,
        "sleep 2   # INJECTED: a loaded scheduler delayed the child before its trap\n            " + slow)
    fake = fake.replace(
        "*) sleep 0.3; cp \"$FAKE_JSON\" \"$js\" ;;",
        "*) sleep 0.3; : > \"$js.ready\"; cp \"$FAKE_JSON\" \"$js\" ;;")
    assert fake != FAKE_TESTSSL and fake.count("INJECTED") == 1, "the injected edits must apply"
    result, _run, _audit = run_fake_testssl(tmp_path, monkeypatch, fake)
    assert result.counts["errors"] == {"mass-mode: timeout": 1}


def test_the_fake_fails_loudly_when_the_hung_child_exits_before_it_is_ready(tmp_path):
    """NEXT 294: a child that dies before it writes its ready file must fail the fake at once, not
    leave the parent to TERM a dead pid after a fixed wait."""
    fake = tmp_path / "testssl.sh"
    fake.write_text(FAKE_TESTSSL.replace('            sleep 30 & sp=$!\n            : > "$js.ready"',
                                          '            exit 7'))
    fake.chmod(0o755)
    targets = tmp_path / "targets.txt"
    targets.write_text(f"--jsonfile {tmp_path}/192.0.2.20_9999.json "
                       f"--logfile {tmp_path}/192.0.2.20_9999.log --protocols --vulnerable 192.0.2.20:9999\n")
    proc = subprocess.run([str(fake), "--quiet", "--file", str(targets), "--mode", "parallel"],
                          capture_output=True, text=True, timeout=30, check=False)
    assert proc.returncode == 1
    assert "exited before it wrote" in proc.stderr
    assert not (tmp_path / "192.0.2.20_9999.json").exists()


def test_the_fake_fails_loudly_when_the_hung_child_never_becomes_ready(tmp_path):
    """NEXT 294: the bounded wait has a clear failure: a live child that never writes its ready file
    is TERMed and the fake exits non-zero (it must not silently proceed to a TERM on a fixed timer)."""
    fake = tmp_path / "testssl.sh"
    fake.write_text(FAKE_TESTSSL.replace('            : > "$js.ready"\n', ''))
    fake.chmod(0o755)
    targets = tmp_path / "targets.txt"
    targets.write_text(f"--jsonfile {tmp_path}/192.0.2.20_9999.json "
                       f"--logfile {tmp_path}/192.0.2.20_9999.log --protocols --vulnerable 192.0.2.20:9999\n")
    env = dict(os.environ, FAKE_READY_TICKS="3")   # a 0.3 s bound: a short version of the 60 s wait
    proc = subprocess.run([str(fake), "--quiet", "--file", str(targets), "--mode", "parallel"],
                          capture_output=True, text=True, timeout=30, env=env, check=False)
    assert proc.returncode == 1
    assert "never wrote" in proc.stderr
    # the child's trap was armed, so the cleanup TERM still writes the interrupted footer; the
    # point is the fake failed, it did not silently carry on as if the child were ready
    assert json.loads((tmp_path / "192.0.2.20_9999.json").read_text()) == [
        {"id": "scanTime", "severity": "WARN", "finding": "Scan interrupted"}]


def test_item1_installed_testssl_has_the_mass_mode_facts_the_guard_relies_on():
    """Spark item 1 (cleared by the reviewer against 3.2.5): read-only grep of the installed script;
    skipped where testssl.sh is not installed. Never runs it."""
    import re
    import shutil
    found = shutil.which("testssl.sh") or shutil.which("testssl")
    if found is None:
        pytest.skip("testssl.sh not installed")
    src = Path(found).resolve().read_text(errors="replace")
    assert re.search(r"^\s*--mode\|--mode=\*\)", src, re.M)
    assert re.search(r"^MAX_PARALLEL=\$\{MAX_PARALLEL:-\d+\}", src, re.M)
    assert re.search(r"^MAX_WAIT_TEST=\$\{MAX_WAIT_TEST:-\d+\}", src, re.M)
    assert re.search(r"-ge \$MAX_WAIT_TEST \]\]; then\s*\n(\s*#.*\n)*\s*kill \$\{PARALLEL_TESTING_PID", src)
    assert re.search(r'CHILD_MASS_TESTING=true "\$0" .*&\s*$', src, re.M)
    assert "setsid" not in src


def _file_targets(seen):
    return [line.split(" ")[-1] for line in
            mass_targets_path(seen["ctx"]).read_text().splitlines()]


def test_item2_targets_file_is_round_robin_by_host(tmp_path):
    """Each host's 1st port, then each host's 2nd port...: the first MAX_PARALLEL children spread
    over devices instead of piling onto one."""
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True), (8443, "https", True),
                                           (9443, "https", True)],
                             "192.0.2.6": [(443, "https", True), (8443, "https", True)],
                             "192.0.2.7": [(443, "https", True)]})
    guard, seen = play_mass(tmp_path)
    result = run_mass(tmp_path, guard, seen)
    assert _file_targets(seen) == ["192.0.2.5:443", "192.0.2.6:443", "192.0.2.7:443",
                                   "192.0.2.5:8443", "192.0.2.6:8443", "192.0.2.5:9443"]
    assert result.counts["max_tls_ports_per_host"] == 3
    assert result.reason is None            # 3 ports, 3 hosts: not more ports than hosts


def test_item2_a_host_with_more_tls_ports_than_hosts_is_noted(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True), (8443, "https", True),
                                           (9443, "https", True)],
                             "192.0.2.6": [(443, "https", True)]})
    guard, seen = play_mass(tmp_path)
    result = run_mass(tmp_path, guard, seen)
    assert _file_targets(seen) == ["192.0.2.5:443", "192.0.2.6:443", "192.0.2.5:8443",
                                   "192.0.2.5:9443"]
    assert result.counts["max_tls_ports_per_host"] == 3
    assert result.state == "done" and "192.0.2.5 has 3 TLS ports, more than the 2 hosts" \
        in result.reason and "tls_parallel" in result.reason


@pytest.mark.parametrize("dirname", ["my scans", "copy+1", "scan-é"])
def test_item3_a_run_path_that_cannot_be_a_targets_line_falls_back_to_sequential(tmp_path, dirname):
    """Spark item 3: the mass lines embed the absolute run path; a space, '+' or non-ASCII in it
    would make the grammar refuse the whole call. Fall back to one testssl per target, with a note."""
    run_dir = tmp_path / dirname / "20261113_120000"
    run_dir.mkdir(parents=True)
    three_targets(run_dir)
    inner = play_testssl(run_dir)
    vctx = Ctx(make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"]), run_dir, run_dir / "tpl")

    def vetted(tool, args, log):                     # what the real guard would do first
        GRAMMARS[tool].vet(list(args), vctx)
        return inner.handler(tool, args, log)
    guard = FakeGuard(run_dir, handler=vetted)
    result = tls.run(make_ctx(run_dir, guard, tools=tool_infos("testssl")))
    assert [t for t, _ in guard.calls] == ["testssl"] * 3
    assert result.state == "done" and result.counts["checked"] == 3
    assert "cannot be written as a testssl targets line" in result.reason
    assert result.counts["parallel_fallback"].startswith("run path")
    assert not (run_dir / "tls" / "targets.txt").exists()


def test_item4_the_mass_parents_exit_code_is_recorded(tmp_path):
    """Spark item 4: a 254 (ERR_CMDLINE) parent must not read as 'every host is down'."""
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path, bodies={t: None for t in
                                              ("192.0.2.5:443", "192.0.2.5:389", "192.0.2.6:8443")},
                            rc=254)
    result = run_mass(tmp_path, guard, seen)
    assert result.counts["mass_exit"] == 254
    assert result.counts["errors"]["mass parent: ERR_CMDLINE"] == 1
    assert result.state == "failed" and "testssl-mass exited 254 (ERR_CMDLINE)" in result.reason


def test_item4_a_findings_exit_of_the_parent_is_recorded_but_not_an_error(tmp_path):
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path, rc=3)
    result = run_mass(tmp_path, guard, seen)
    assert result.counts["mass_exit"] == 3 and "errors" not in result.counts
    assert result.state == "done" and result.counts["checked"] == 3


def test_item5_batch_budget_exhausted_is_its_own_error_name(tmp_path):
    """Spark item 5: the guard's whole-call timeout (the batch budget) is not a per-child
    MAX_WAIT_TEST kill. When the guard killed the group, every target without a usable JSON (an
    interrupted footer included: the group TERM also runs the trap) counts as budget exhausted."""
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path, bodies={"192.0.2.5:443": "INTERRUPTED",
                                              "192.0.2.6:8443": None}, timeout_all=True)
    result = run_mass(tmp_path, guard, seen)
    assert result.counts["errors"] == {tls.MASS_BUDGET: 2}
    assert tls.MASS_BUDGET == "mass-mode: batch budget exhausted" != tls.MASS_TIMEOUT
    assert result.counts["batch_budget_exhausted"] is True
    assert "batch budget" in result.reason


def test_item5_without_a_guard_timeout_an_interrupted_child_is_max_wait_test(tmp_path):
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path, bodies={"192.0.2.6:8443": "INTERRUPTED"})
    result = run_mass(tmp_path, guard, seen)
    assert result.counts["errors"] == {tls.MASS_TIMEOUT: 1}
    assert "batch_budget_exhausted" not in result.counts


def test_item6_the_stage_takes_parallel_from_the_guard_not_its_own_intensity(tmp_path):
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path)
    guard.intensity = Intensity(50, 10, 8)       # what the guard applies; ctx.intensity stays default
    result = run_mass(tmp_path, guard, seen)
    assert result.counts["parallel"] == 8
    assert guard.timeouts == [tls.mass_timeout(3, 8)]


def test_item8_a_tripwire_failure_keeps_the_counts_and_the_observed_sha256(tmp_path):
    import hashlib
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path, tamper=True)
    result = run_mass(tmp_path, guard, seen)
    c = result.counts
    assert result.state == "failed" and "sha256 tripwire" in result.reason
    assert c["targets"] == 3 and c["checked"] == 0 and c["failed"] == 3
    observed = hashlib.sha256((tmp_path / "tls" / "targets.txt").read_bytes()).hexdigest()
    assert c["targets_file_sha256_observed"] == observed != c["targets_file_sha256"]


# Q2 (the reviewer 21:42 IST): where the run's tls_parallel came from is in the tls counts in run.json,
# because the engine log that carries the warning exists only for console-started runs.
@pytest.mark.parametrize("site,eng,expect", [
    (None, None, "default"),
    (6, None, "site"),
    (None, Intensity(50, 10, None), "default"),
    (None, Intensity(50, 10, 2), "engagement cap"),
    (None, Intensity(50, 10, 4), "default"),        # equal to the default: nothing capped
    (None, Intensity(50, 10, 6), "default"),        # above the default: no cap applied
    (6, Intensity(50, 10, 3), "engagement cap"),
    (6, Intensity(50, 10, 6), "site"),
    (3, Intensity(50, 10, 6), "site"),
    (20, None, "site"),                             # the ceiling clamp does not change the source
])
def test_q2_tls_parallel_source(site, eng, expect):
    from scanengine.intensity import tls_parallel_source
    assert tls_parallel_source(Intensity(50, 10, site), eng) == expect


@pytest.mark.parametrize("source", ["default", "site", "engagement cap"])
def test_q2_mass_counts_carry_parallel_source(tmp_path, source):
    three_targets(tmp_path)
    guard, seen = play_mass(tmp_path)
    ctx = make_ctx(tmp_path, guard, tools=tool_infos("testssl"), tls_parallel_source=source)
    seen["ctx"] = gctx(ctx)
    result = tls.run(ctx)
    assert result.counts["parallel_source"] == source and result.counts["parallel"] == 4


def test_q2_sequential_counts_carry_parallel_source(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True)]})
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"),
                              tls_parallel_source="site"))
    assert "mode" not in result.counts and result.counts["parallel_source"] == "site"


def test_named_targets_do_not_change_the_parallel_count(tmp_path):
    """A run whose every TLS target is a name makes no mass call at all, and that changes nothing
    about the number the stage reports or about where it says it came from: the name path is a
    one-target-at-a-time path, not a second kind of parallelism."""
    versions_json(tmp_path, {CDN_IP: [(443, "https", True)]})
    guard = play_testssl(tmp_path)
    result = tls.run(name_tls_ctx(tmp_path, guard, ((CDN, (CDN_IP,)),),
                                  tls_parallel_source="site"))
    assert [t for t, _ in guard.calls] == ["testssl"]            # no testssl-mass call
    assert "mode" not in result.counts and "parallel" not in result.counts
    assert result.state == "done" and result.counts["checked"] == 1
    assert result.counts["parallel_source"] == "site"


def test_q2_context_default_is_default():
    from scanengine.stages import StageContext
    assert StageContext.__dataclass_fields__["tls_parallel_source"].default == "default"


def test_q2_cli_hands_the_resolved_source_to_the_stage_context():
    """scan run builds one StageContext; it must pass tls_parallel_source from the same site and
    engagement intensity it resolved (a structural check: the cli run needs real tools)."""
    import ast
    import inspect
    from scanengine import cli
    tree = ast.parse(inspect.getsource(cli))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and getattr(n.func, "id", None) == "StageContext"]
    assert calls, "cli builds a StageContext"
    for call in calls:
        kw = {k.arg: k.value for k in call.keywords}
        assert "tls_parallel_source" in kw
        src = ast.unparse(kw["tls_parallel_source"])
        # the authority's intensity (an engagement's, or None for a free run): the one resolve_intensity reads
        assert "tls_parallel_source(site.intensity, auth.intensity)" in src or src == "parallel_source"


def test_one_port_named_http_by_nmap_and_https_by_httpx_is_one_target(tmp_path):
    """20 Nov office run: nmap called three :443 ports `http` (with an ssl-cert script, so TLS) and
    httpx called them `https`. The two service names made two targets of one ip:port, the mass file
    held the same line twice, and the guard refused it ("a target appears twice"): tls failed and
    the run was partial. One ip:port (and name) is one target, whatever each source calls it."""
    versions_json(tmp_path, {"192.0.2.5": [(443, "http", True)],
                             "192.0.2.6": [(8443, "https", True)]})
    (tmp_path / "httpx.json").write_text(
        json.dumps({"url": "https://192.0.2.5:443", "host": "192.0.2.5", "port": "443",
                    "scheme": "https", "status_code": 200}) + "\n")
    ctx = make_ctx(tmp_path, tools=tool_infos("testssl"))
    assert [(t[0], t[1]) for t in tls.targets(ctx)] == [("192.0.2.5", 443), ("192.0.2.6", 8443)]
    guard, seen = play_mass(tmp_path)
    result = run_mass(tmp_path, guard, seen)
    assert seen["targets"] == [["192.0.2.5:443", "192.0.2.6:8443"]]
    assert result.state == "done"


# --- Task 9 (scan speed): rounds, one target per host at a time -----------------------------------

def rounds_player(tmp_path, delay=0.0):
    """Plays every testssl call (a mass round or a single target) and records, in order, what each
    one was: (tool, its targets, its addresses) and how many were ever in flight at once."""
    seen = {"calls": [], "in_flight": 0, "max_in_flight": 0}
    lock = threading.Lock()

    def handler(tool, args, log):
        if tool == "testssl-mass":
            _final, targets = GRAMMARS["testssl-mass"].vet(args, seen["ctx"])
            path = Path(args[args.index("--file") + 1])
            lines = [line.split(" ") for line in path.read_text().splitlines()]
        else:
            targets = [args[-1]]
            lines = [args]
        with lock:
            seen["in_flight"] += 1
            seen["max_in_flight"] = max(seen["max_in_flight"], seen["in_flight"])
        try:
            time.sleep(delay)
            seen["calls"].append((tool, list(targets), {t.rsplit(":", 1)[0] for t in targets}))
            for toks in lines:
                jf = Path(toks[toks.index("--jsonfile") + 1])
                (jf if jf.is_absolute() else tmp_path / jf).write_text(TESTSSL_JSON)
                if tool == "testssl-mass":
                    Path(toks[toks.index("--logfile") + 1]).write_text("log\n")
        finally:
            with lock:
                seen["in_flight"] -= 1
        return 0
    return FakeGuard(tmp_path, handler=handler), seen


def run_rounds(tmp_path, guard, seen, intensity):
    ctx = make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=intensity)
    seen["ctx"] = gctx(ctx)
    return tls.run(ctx)


def uneven(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True), (8443, "https", True),
                                           (9443, "https", True)],
                             "192.0.2.6": [(443, "https", True), (8443, "https", True)],
                             "192.0.2.7": [(443, "https", True)]})


def test_rounds_by_host_pure():
    t = lambda ip, port: (ip, port, None, None)       # noqa: E731
    start = [t("a", 1), t("a", 2), t("a", 3), t("b", 1), t("c", 1), t("c", 2)]
    assert tls.rounds_by_host(start) == [[t("a", 1), t("b", 1), t("c", 1)],
                                         [t("a", 2), t("c", 2)], [t("a", 3)]]
    assert tls.rounds_by_host([]) == []


def test_today_argv_equals_main(tmp_path):
    """Under today the stage makes main's one mass call, over one file in today's order (each
    host's 1st port, then each host's 2nd, ...), and its residual-risk note is still there."""
    uneven(tmp_path)
    guard, seen = rounds_player(tmp_path)
    result = run_rounds(tmp_path, guard, seen, TODAY)
    path = str(mass_targets_path(seen["ctx"]))
    assert guard.calls == [("testssl-mass", ["--quiet", "--file", path, "--mode", "parallel"])]
    assert guard.logs == ["tls/testssl-mass.log"] and guard.timeouts == [tls.mass_timeout(6, 4)]
    assert seen["calls"][0][1] == ["192.0.2.5:443", "192.0.2.6:443", "192.0.2.7:443",
                                   "192.0.2.5:8443", "192.0.2.6:8443", "192.0.2.5:9443"]
    assert "rounds" not in result.counts
    assert not (tmp_path / "tls" / "targets-round-1.txt").exists()
    assert "192.0.2.5 has 3 TLS ports" not in (result.reason or "")   # 3 ports, 3 hosts: no note


def test_today_keeps_the_crowded_host_note(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True), (8443, "https", True),
                                           (9443, "https", True)],
                             "192.0.2.6": [(443, "https", True)]})
    guard, seen = rounds_player(tmp_path)
    result = run_rounds(tmp_path, guard, seen, TODAY)
    assert len(guard.calls) == 1 and "192.0.2.5 has 3 TLS ports" in result.reason


def test_round_never_repeats_a_host(tmp_path):
    uneven(tmp_path)
    guard, seen = rounds_player(tmp_path)
    result = run_rounds(tmp_path, guard, seen, SCALE)
    assert seen["calls"]
    for _tool, targets, hosts in seen["calls"]:
        assert len(hosts) == len(targets)                 # no host twice in one call
    assert [c[1] for c in seen["calls"] if c[0] == "testssl-mass"] == [
        ["192.0.2.5:443", "192.0.2.6:443", "192.0.2.7:443"], ["192.0.2.5:8443", "192.0.2.6:8443"]]
    assert result.state == "done" and result.counts["checked"] == 6
    assert result.counts["failed"] == 0 and result.counts["rounds"] == 3
    assert result.counts["max_tls_ports_per_host"] == 3
    assert result.reason is None                          # the residual-risk note cannot apply


def test_host_with_three_ports_spans_three_rounds(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True), (8443, "https", True),
                                           (9443, "https", True)],
                             "192.0.2.6": [(443, "https", True)]})
    guard, seen = rounds_player(tmp_path)
    result = run_rounds(tmp_path, guard, seen, SCALE)
    assert result.counts["rounds"] == 3 and result.counts["checked"] == 4
    # round 1 holds both hosts (one mass call); rounds 2 and 3 are one target each: sequential
    assert [(t, tg) for t, tg, _ in seen["calls"]] == [
        ("testssl-mass", ["192.0.2.5:443", "192.0.2.6:443"]),
        ("testssl", ["192.0.2.5:8443"]), ("testssl", ["192.0.2.5:9443"])]
    # each round's own file is kept; the guard's one accepted path is free again at the end
    assert (tmp_path / "tls" / "targets-round-1.txt").is_file()
    assert not (tmp_path / "tls" / "targets.txt").exists()
    assert guard.timeouts[0] == tls.mass_timeout(2, 8)


def test_one_host_with_many_ports_makes_no_mass_call(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True), (8443, "https", True)]})
    guard, seen = rounds_player(tmp_path)
    result = run_rounds(tmp_path, guard, seen, SCALE)
    assert [t for t, _ in guard.calls] == ["testssl", "testssl"]
    assert result.state == "done" and result.counts["checked"] == 2


def test_one_testssl_call_in_flight_at_a_time(tmp_path):
    """R11: the guard injects MAX_PARALLEL = tls_parallel into every mass call, so the scan-wide
    'at most tls_parallel testssl targets at once' holds only while the stage submits one testssl
    call at a time: a round, a name target and a retry never overlap."""
    versions_json(tmp_path, {"192.0.2.4": [(443, "https", True), (8443, "https", True)],
                             "192.0.2.7": [(443, "https", True), (8443, "https", True)],
                             CDN_IP: [(443, "https", True)]})
    guard, seen = rounds_player(tmp_path, delay=0.02)
    ctx = make_ctx(tmp_path, guard, scope=name_tls_scope(), names=((CDN, (CDN_IP,)),),
                   tools=tool_infos("testssl"), intensity=SCALE)
    seen["ctx"] = gctx(ctx)
    result = tls.run(ctx)
    tools = [t for t, _, _ in seen["calls"]]
    assert tools.count("testssl-mass") == 2 and tools.count("testssl") == 1   # the name target
    assert seen["max_in_flight"] == 1
    assert result.counts["checked"] == 5


def name_tls_scope():
    from test_stages import TLS_SCOPE
    return TLS_SCOPE


def test_name_call_and_mass_round_never_share_an_ip():
    """With the Task 3 ledger: a name target (counted as the address it is pinned to) waits while a
    round that holds that address is running, and starts when the round is over."""
    assert FAMILY["testssl"] == FAMILY["testssl-mass"]
    round_ips = _call_ips(["--quiet"], ["192.0.2.3:443", "192.0.2.5:443"])
    name_ips = _call_ips(["--ip", "192.0.2.3", "app.example.com:443"], ["app.example.com:443"])
    assert name_ips == frozenset({"192.0.2.3"}) <= round_ips
    budget = Budget({"testssl": 8})
    slot = budget.acquire("testssl", round_ips, None)
    with pytest.raises(Budget.Expired):
        budget.acquire("testssl", name_ips, time.monotonic() + 0.05)
    budget.release(slot)
    budget.release(budget.acquire("testssl", name_ips, time.monotonic() + 0.05))


# --- SPEC 353-S2 v2: gap-fill cert read (--server-defaults) only where the scan holds no readable nmap cert ------------

S2_FULL = {"not_before": "2024-01-01T00:00:00", "not_after": "2030-01-01T00:00:00", "key_type": "rsa", "key_bits": 2048,
           "self_signed": False}
S2_READ = " --server-defaults"


def _s2_port(n, service, cert=None):
    p = {"port": n, "proto": "tcp", "service": service, "product": "", "scripts": {"ssl-cert": "x"} if cert else {},
         "cert_sha1": None}
    return p | ({"cert": cert} if cert is not None else {})


def s2_run(tmp_path):
    """Read: certs' own notion (R2-4): a readable end date AND certs._key_read not None. 192.0.2.5:443 (rsa 2048),
    192.0.2.7:443 (ed25519, no bits: read) and 192.0.2.8:443 (dsa, no bits: read) are held: today's line. Gaps, read:
    192.0.2.5:389 (STARTTLS ldap, no ssl-cert), 192.0.2.6:8443 (nmap cert without a key size), 192.0.2.6:9443 (rsa 2048 but
    no readable end date), 192.0.2.8:8443 (a cert value that is not an object) and 192.0.2.3:443 (httpx only: no key size).
    192.0.2.9:3306 is a STARTTLS mysql gap: never read (max_connect_errors)."""
    (tmp_path / "versions.json").write_text(json.dumps({
        "192.0.2.5": {"ports": [_s2_port(443, "https", S2_FULL), _s2_port(389, "ldap")], "hostscripts": {}},
        "192.0.2.6": {"ports": [_s2_port(8443, "https", S2_FULL | {"key_bits": None}),
                                _s2_port(9443, "https", S2_FULL | {"not_after": "not a date"})], "hostscripts": {}},
        "192.0.2.7": {"ports": [_s2_port(443, "https", S2_FULL | {"key_type": "ed25519", "key_bits": None})],
                      "hostscripts": {}},
        "192.0.2.8": {"ports": [_s2_port(443, "https", S2_FULL | {"key_type": "dsa", "key_bits": None}),
                                _s2_port(8443, "https", "x")], "hostscripts": {}},
        "192.0.2.9": {"ports": [_s2_port(3306, "mysql")], "hostscripts": {}}}))
    (tmp_path / "httpx.json").write_text(json.dumps(
        {"url": "https://192.0.2.3:443", "host": "192.0.2.3", "port": "443", "scheme": "https",
         "status_code": 200}) + "\n")
    return {"192.0.2.5:443": False, "192.0.2.7:443": False, "192.0.2.8:443": False, "192.0.2.9:3306": False,
            "192.0.2.5:389": True, "192.0.2.6:8443": True, "192.0.2.6:9443": True, "192.0.2.8:8443": True,
            "192.0.2.3:443": True}


def _s2_proto(target):
    return {"389": "ldap", "3306": "mysql"}.get(target.rpartition(":")[2])


def test_353s2_only_a_port_without_a_readable_nmap_cert_gets_the_cert_read_in_the_mass_file(tmp_path):
    want = s2_run(tmp_path)
    guard, seen = play_mass(tmp_path)
    result = run_mass(tmp_path, guard, seen)
    lines = {ln.split(" ")[-1]: ln for ln in mass_targets_path(seen["ctx"]).read_text().splitlines()}
    assert set(lines) == set(want)
    for target, read in want.items():
        today = mass_line(target, _s2_proto(target), seen["ctx"])
        expect = today.replace(" --vulnerable ", " --vulnerable" + S2_READ + " ") if read else today
        assert lines[target] == expect, target
        assert lines[target] == mass_line(target, _s2_proto(target), seen["ctx"], certread=read), target
    assert result.state == "done" and result.counts["certread_targets"] == 5


def test_353s2_no_gap_means_no_cert_read_and_no_new_count(tmp_path):
    """Every port held whole by nmap: the file is today's, byte for byte, and counts carry no certread_targets."""
    three_targets(tmp_path)                       # versions_json cert=True: nmap read a full certificate on each
    guard, seen = play_mass(tmp_path)
    result = run_mass(tmp_path, guard, seen)
    text = mass_targets_path(seen["ctx"]).read_text()
    assert "--server-defaults" not in text and result.state == "done" and "certread_targets" not in result.counts


def test_353s2_a_timed_out_cert_read_target_is_retried_without_the_cert_read(tmp_path):
    """r1 #4(ii): the one retry of a target whose mass child timed out runs today's argv, never -S, so a -S-induced timeout
    does not also cost the target's protocol and vulnerability rows twice."""
    s2_run(tmp_path)
    guard, seen = play_mass(tmp_path, bodies={"192.0.2.6:8443": "INTERRUPTED", "192.0.2.5:443": "INTERRUPTED"})
    run_mass(tmp_path, guard, seen)
    first = {ln.split(" ")[-1]: ln for ln in mass_targets_path(seen["ctx"]).read_text().splitlines()}
    assert S2_READ in first["192.0.2.6:8443"] and S2_READ not in first["192.0.2.5:443"]
    retries = {a[-1]: a for a in seen["retries"]}
    assert set(retries) == {"192.0.2.6:8443", "192.0.2.5:443"}
    assert retries["192.0.2.6:8443"] == tls._single_argv("tls/192.0.2.6_8443.retry", "192.0.2.6", 8443, None, None)
    assert all("--server-defaults" not in a for a in seen["retries"])


def test_353s2_the_sequential_path_reads_the_gap_target_and_leaves_the_rest(tmp_path):
    """tls_parallel 1: one testssl per target; the gap target's own argv carries the read, the held one is today's, and a
    STARTTLS mysql gap is not read."""
    want = s2_run(tmp_path)
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    argv = {a[-1]: a for _tool, a in guard.calls}
    assert set(argv) == set(want)
    for target, read in want.items():
        ip, _, port = target.partition(":")
        assert argv[target] == tls._single_argv(f"tls/{ip}_{port}", ip, int(port), _s2_proto(target), None,
                                                certread=read), target
        assert ("--server-defaults" in argv[target]) is read, target
    assert result.counts["certread_targets"] == 5


def test_353s2_the_unwritable_check_reads_the_lines_the_stage_writes(tmp_path, monkeypatch):
    """r1 #4(iii): _mass_unwritable builds the very lines the mass call writes, cert read included."""
    s2_run(tmp_path)
    built = []
    real = tls.mass_line

    def spy(target, starttls, ctx, certread=False):
        built.append((target, certread))
        return real(target, starttls, ctx, certread=certread)
    monkeypatch.setattr(tls, "mass_line", spy)
    guard, seen = play_mass(tmp_path)
    run_mass(tmp_path, guard, seen)
    checked = built[:len(built) // 2]                 # the unwritable check, then the one call's file
    assert sorted(checked) == sorted(built[len(built) // 2:])
    assert ("192.0.2.6:8443", True) in checked and ("192.0.2.5:443", False) in checked


def test_353s2_a_name_target_gets_no_cert_read(tmp_path):
    """A name target (an edge in scope only through a name) is never read: narrow by design."""
    versions_json(tmp_path, {CDN_IP: [(443, "https", False)], "192.0.2.4": [(443, "https", False)]})
    guard = play_testssl(tmp_path)
    names = ((CDN, (CDN_IP,)),)
    result = tls.run(name_tls_ctx(tmp_path, guard, names, intensity=SEQUENTIAL))
    argv = {a[-1]: a for _tool, a in guard.calls}
    assert "--server-defaults" not in argv[f"{CDN}:443"] and "--server-defaults" in argv["192.0.2.4:443"]
    assert result.counts["certread_targets"] == 1


def test_353s2_an_out_of_scope_or_fragile_address_never_gets_a_cert_read(tmp_path):
    """r1 #3: the selection only toggles a flag on a target the stage built, and never for an address outside the run's
    scope or a fragile one, even when handed one directly (a versions.json naming it by mistake). A fragile address in
    versions.json is no target at all; an out-of-scope one gets no read."""
    (tmp_path / "versions.json").write_text(json.dumps({
        "192.0.2.50": {"ports": [_s2_port(443, "https")], "hostscripts": {}},
        "198.51.100.5": {"ports": [_s2_port(443, "https")], "hostscripts": {}},
        "192.0.2.1": {"ports": [_s2_port(443, "https")], "hostscripts": {}},
        "192.0.2.5": {"ports": [_s2_port(443, "https")], "hostscripts": {}}}))
    scope = make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"], fragile=["192.0.2.50/32"])
    ctx = make_ctx(tmp_path, FakeGuard(tmp_path), scope=scope, tools=tool_infos("testssl"))
    assert "192.0.2.50" not in {t[0] for t in tls.targets(ctx)}
    start = [("192.0.2.50", 443, None, None), ("198.51.100.5", 443, None, None), ("192.0.2.1", 443, None, None),
             ("192.0.2.5", 443, None, None)]
    assert tls.cert_reads(ctx, start) == frozenset({("192.0.2.5", 443)})


@pytest.mark.parametrize("body", ["{not json", "[1, 2]", '"x"', "null"])
def test_353s2_a_versions_file_that_cannot_be_read_means_no_cert_read(tmp_path, body):
    """Fail closed: when versions.json cannot be parsed the stage cannot say which ports it holds a cert for, so it reads
    none (an extra probe only where the data says it is needed)."""
    (tmp_path / "versions.json").write_text(body)
    ctx = make_ctx(tmp_path, FakeGuard(tmp_path), tools=tool_infos("testssl"))
    assert tls.cert_reads(ctx, [("192.0.2.5", 443, None, None)]) == frozenset()


def test_353s2_no_versions_file_means_every_plain_target_is_a_gap(tmp_path):
    """httpx-only runs: no nmap cert anywhere, so every plain target (not mysql, not a name) is read."""
    ctx = make_ctx(tmp_path, FakeGuard(tmp_path), tools=tool_infos("testssl"))
    start = [("192.0.2.5", 443, None, None), ("192.0.2.6", 3306, "mysql", None), ("192.0.2.7", 389, "ldap", None),
             ("192.0.2.3", 443, None, CDN)]
    assert tls.cert_reads(ctx, start) == frozenset({("192.0.2.5", 443), ("192.0.2.7", 389)})


def test_353s2_single_argv_never_reads_for_a_name(tmp_path):
    """Fail closed at the argv builder too: a name call never carries the read, whatever the caller asks."""
    argv = tls._single_argv("tls/x", "192.0.2.3", 443, None, CDN, certread=True)
    assert "--server-defaults" not in argv and argv[-1] == f"{CDN}:443"


# --- 353-S2 fix round r1 ------------------------------------------------------------------------------------------------

def _s2_cert_body(key="RSA 1024 bits (exponent is 65537)", not_after="2025-01-01 00:00"):
    """TESTSSL_JSON plus hostCert#1's rows as testssl 3.2.5 writes them under --server-defaults."""
    rows = json.loads(TESTSSL_JSON)
    rows += [{"id": "cert_notBefore", "severity": "INFO", "finding": "2024-01-01 00:00"},
             {"id": "cert_notAfter", "severity": "INFO", "finding": not_after},
             {"id": "cert_keySize", "severity": "INFO", "finding": key},
             {"id": "cert_caIssuers", "severity": "INFO", "finding": "selfsigned"}]
    return json.dumps(rows)


S2_WEAK = {"not_before": "2024-01-01T00:00:00Z", "not_after": "2025-01-01T00:00:00Z", "key_type": "rsa", "key_bits": 1024,
           "self_signed": True}


def test_353s2_the_mass_path_lands_a_cert_read_in_tls_json_and_counts_what_came_back(tmp_path):
    """PTA 1-2, SFH 3, on the default (mass) path: the gap target's certificate lands in tls.json "certs"; the held port's
    identical body does not (no read on its line); the issues count leaves "certs" out. Of the 5 chosen reads, 2 came back
    with a certificate (certs_kept), 1 of them whole (certread_whole: an end date and a key certs can judge), 3 came back
    with none (certread_lost)."""
    s2_run(tmp_path)
    guard, seen = play_mass(tmp_path, bodies={"192.0.2.6:8443": _s2_cert_body(), "192.0.2.5:443": _s2_cert_body(),
                                              "192.0.2.5:389": _s2_cert_body(key="GOST 256 bits")})
    result = run_mass(tmp_path, guard, seen)
    assert seen.get("targets") and len(guard.calls) == 1 and guard.calls[0][0] == "testssl-mass"
    saved = json.loads((tmp_path / "tls.json").read_text())
    assert saved["certs"] == [{"ip": "192.0.2.5", "port": 389, "cert": S2_WEAK | {"key_type": "", "key_bits": None}},
                              {"ip": "192.0.2.6", "port": 8443, "cert": S2_WEAK}]
    assert result.counts["issues"] == sum(len(v) for k, v in saved.items() if k != "certs") > 0
    c = result.counts
    assert (c["certread_targets"], c["certs_kept"], c["certread_whole"], c["certread_lost"]) == (5, 2, 1, 3)


def _stalling_guard(tmp_path, stall, retry="answer"):
    """Sequential fake testssl: a target in `stall` runs out of time on its first call; its one retry (`<stem>.retry.json`)
    answers, times out ("timeout") or meets the quiet gate ("quiet"). Every other call answers TESTSSL_JSON with a cert."""
    def handler(tool, args, log):
        assert tool == "testssl", tool
        out = Path(args[args.index("--jsonfile") + 1])
        is_retry = out.name.endswith(".retry.json")
        if args[-1] in stall and (not is_retry or retry == "timeout"):
            raise subprocess.TimeoutExpired(["testssl"], 300)
        if args[-1] in stall and retry == "quiet":
            raise QuietRefused(f"{args[-1]}: the device is quiet: no further checks")
        (out if out.is_absolute() else tmp_path / out).write_text(_s2_cert_body())
        return 0
    return FakeGuard(tmp_path, handler=handler)


def _gap_and_held(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True)], "192.0.2.6": [(8443, "https", False)]})


def test_353s2_a_sequential_cert_read_that_times_out_is_retried_once_without_the_read(tmp_path):
    """SFH 2 (spec v2 b): a cert-read target that runs out of time on the sequential path gets ONE retry, today's argv
    (no -S) into <stem>.retry.json, counted as the mass path counts it (retried, recovered). Its answer is checked; the
    retry never reads, so no certificate lands and the read is counted lost."""
    _gap_and_held(tmp_path)
    guard = _stalling_guard(tmp_path, {"192.0.2.6:8443"})
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    calls = [a for _t, a in guard.calls if a[-1] == "192.0.2.6:8443"]
    assert calls == [tls._single_argv("tls/192.0.2.6_8443", "192.0.2.6", 8443, None, None, certread=True),
                     tls._single_argv("tls/192.0.2.6_8443.retry", "192.0.2.6", 8443, None, None)]
    assert "--server-defaults" in calls[0] and "--server-defaults" not in calls[1]
    assert guard.logs[-1] == "tls/192.0.2.6_8443.retry.log" and set(guard.timeouts) == {tls.TARGET_TIMEOUT}
    c = result.counts
    assert result.state == "done" and (c["checked"], c["failed"], c["retried"], c["recovered"]) == (2, 0, 1, 1)
    assert "errors" not in c and (c["certread_targets"], c["certs_kept"], c["certread_lost"]) == (1, 0, 1)
    saved = json.loads((tmp_path / "tls.json").read_text())
    assert saved["192.0.2.6"] and "certs" not in saved


def test_353s2_a_sequential_cert_read_whose_retry_also_times_out_is_failed_with_the_timeout_name(tmp_path):
    _gap_and_held(tmp_path)
    guard = _stalling_guard(tmp_path, {"192.0.2.6:8443"}, retry="timeout")
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert [a[-1] for _t, a in guard.calls].count("192.0.2.6:8443") == 2              # once, then its one retry
    c = result.counts
    assert (c["checked"], c["failed"], c["retried"]) == (1, 1, 1) and "recovered" not in c
    assert c["errors"] == {tls.TARGET_TIMED_OUT: 1}


def test_353s2_a_sequential_target_without_the_read_that_times_out_is_failed_with_the_timeout_name_and_no_retry(tmp_path):
    """SFH 2: every sequential timeout names itself; a target that carried no read already had a testssl to itself and
    today's argv, so it is not retried."""
    _gap_and_held(tmp_path)
    guard = _stalling_guard(tmp_path, {"192.0.2.5:443"})
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert [a[-1] for _t, a in guard.calls].count("192.0.2.5:443") == 1
    c = result.counts
    assert (c["checked"], c["failed"]) == (1, 1) and c["errors"] == {tls.TARGET_TIMED_OUT: 1}
    assert "retried" not in c and "recovered" not in c


def test_353s2_a_name_target_that_times_out_is_failed_with_the_timeout_name_and_no_retry(tmp_path):
    versions_json(tmp_path, {CDN_IP: [(443, "https", False)]})
    names = ((CDN, (CDN_IP,)),)
    guard = _stalling_guard(tmp_path, {f"{CDN}:443"})
    result = tls.run(name_tls_ctx(tmp_path, guard, names, intensity=SEQUENTIAL))
    assert len(guard.calls) == 1 and "--server-defaults" not in guard.calls[0][1]
    assert result.counts["errors"] == {tls.TARGET_TIMED_OUT: 1} and "retried" not in result.counts


def test_353s2_a_sequential_cert_read_retry_the_quiet_gate_refuses_is_not_checked_not_failed(tmp_path):
    """The retry is a one-target call: the quiet gate's refusal there is "not checked" (a quiet row), never a failure and
    never a second retry, as on the mass path."""
    _gap_and_held(tmp_path)
    guard = _stalling_guard(tmp_path, {"192.0.2.6:8443"}, retry="quiet")
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert [a[-1] for _t, a in guard.calls].count("192.0.2.6:8443") == 2
    c = result.counts
    assert (c["checked"], c["failed"]) == (1, 0) and "errors" not in c and "retried" not in c
    assert c["not_checked"] == [{"item": "192.0.2.6", "why": QUIET}]


def test_353s2_a_sequential_cert_read_already_quiet_before_its_retry_gets_no_retry(tmp_path):
    """A mark that lands between the timed-out call and its retry: no retry call, a quiet row (as the mass path's)."""
    _gap_and_held(tmp_path)
    guard = _stalling_guard(tmp_path, {"192.0.2.6:8443"})
    real = guard.handler

    def handler(tool, args, log):
        try:
            return real(tool, args, log)
        except subprocess.TimeoutExpired:
            guard.quiet = frozenset({"192.0.2.6"})
            raise
    guard.handler = handler
    guard.quiet_set = lambda: getattr(guard, "quiet", frozenset())
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert [a[-1] for _t, a in guard.calls].count("192.0.2.6:8443") == 1
    c = result.counts
    assert (c["checked"], c["failed"]) == (1, 0) and "retried" not in c and "errors" not in c
    assert c["not_checked"] == [{"item": "192.0.2.6", "why": QUIET}]


def test_353s2_a_lone_round_cert_read_that_times_out_in_a_mass_run_is_retried_without_the_read(tmp_path):
    """SFH 2 on the commonest sequential case: under `scale` a host's 2nd TLS port, when the other hosts have one, is a
    lone round run on the sequential path. Its timed-out read is retried without -S and counted with the batch's own."""
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True), (8443, "https", False)],
                             "192.0.2.6": [(443, "https", True)]})
    guard, seen = play_mass(tmp_path)
    mass = guard.handler
    single = _stalling_guard(tmp_path, {"192.0.2.5:8443"}).handler
    guard.handler = lambda tool, args, log: (mass if tool == "testssl-mass" else single)(tool, args, log)
    result = run_mass(tmp_path, guard, seen, intensity=SCALE)
    singles = [a for t, a in guard.calls if t == "testssl"]
    assert [a[-1] for a in singles] == ["192.0.2.5:8443", "192.0.2.5:8443"]
    assert "--server-defaults" in singles[0] and singles[1] == tls._single_argv(
        "tls/192.0.2.5_8443.retry", "192.0.2.5", 8443, None, None)
    c = result.counts
    assert (c["checked"], c["failed"], c["retried"], c["recovered"]) == (3, 0, 1, 1) and "errors" not in c


XMPP_SKIP = "not checked: XMPP STARTTLS needs the server's domain name"


@pytest.mark.parametrize("service", ["xmpp", "jabber", "xmpp-client"])
def test_353s2_an_xmpp_address_target_is_skipped_with_an_honest_reason(tmp_path, service):
    """SR 1: testssl needs the XMPP domain for `--starttls xmpp`; from an address it uses the PTR name, which the forced
    `--nodns min` replaces with the text "(instructed to minimize DNS queries)" (testssl.sh:23115-23127), so the handshake
    always fails and would read as "did not offer TLS". Skipped before any call, with that reason, in the stage and the
    estimate (skip_reason); never a cert read."""
    versions_json(tmp_path, {"192.0.2.5": [(5222, service, False), (443, "https", True)]})
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert [a[-1] for _t, a in guard.calls] == ["192.0.2.5:443"]
    c = result.counts
    assert (c["targets"], c["checked"], c["skipped"], c["failed"]) == (2, 1, 1, 0)
    assert c["skip_reasons"] == [f"192.0.2.5:5222 {XMPP_SKIP}"]
    assert tls.skip_reason(("192.0.2.5", 5222, service, None), frozenset()) == f"192.0.2.5:5222 {XMPP_SKIP}"


def test_353s2_an_xmpp_address_target_is_skipped_on_the_mass_path_too(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(5222, "xmpp", False), (443, "https", True)],
                             "192.0.2.6": [(443, "https", True)]})
    guard, seen = play_mass(tmp_path)
    result = run_mass(tmp_path, guard, seen)
    assert seen["targets"] == [["192.0.2.5:443", "192.0.2.6:443"]]
    assert result.counts["skip_reasons"] == [f"192.0.2.5:5222 {XMPP_SKIP}"] and result.counts["skipped"] == 1


def test_353s2_an_xmpp_name_target_is_still_called_and_xmpp_rides_no_cert_read(tmp_path):
    """A name target carries the name testssl sends as the XMPP domain, so it is still checked (never with a read); and
    xmpp is out of CERT_READ_STARTTLS, so a planned xmpp address target is never chosen for a read either."""
    versions_json(tmp_path, {CDN_IP: [(5222, "xmpp", False)]})
    guard = play_testssl(tmp_path)
    result = tls.run(name_tls_ctx(tmp_path, guard, ((CDN, (CDN_IP,)),), intensity=SEQUENTIAL))
    [(_tool, args)] = guard.calls
    assert args[-1] == f"{CDN}:5222" and args[args.index("--starttls") + 1] == "xmpp" and "--server-defaults" not in args
    assert result.counts["checked"] == 1 and "skip_reasons" not in result.counts
    assert "xmpp" not in tls.CERT_READ_STARTTLS
    ctx = make_ctx(tmp_path / "x", FakeGuard(tmp_path), tools=tool_infos("testssl"))
    assert tls.cert_reads(ctx, [("192.0.2.5", 5222, "xmpp", None)]) == frozenset()


NESTED = "[" * 100000


@pytest.mark.parametrize("path", ["sequential", "mass"])
def test_353s2_nested_json_from_a_cert_read_fails_that_target_and_the_stage_goes_on(tmp_path, path):
    """SR 2 / SFH 9: target-controlled certificate text can reach testssl's JSON unescaped (printf %b); a file nested past
    json's recursion limit raises RecursionError, not ValueError. Every testssl JSON reader reads it as unreadable: that
    one target fails, the other targets are checked and tls.json is written."""
    s2_run(tmp_path)
    bodies = {"192.0.2.6:8443": NESTED}
    if path == "sequential":
        guard = play_testssl(tmp_path, bodies=bodies)
        result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    else:
        guard, seen = play_mass(tmp_path, bodies=bodies)
        result = run_mass(tmp_path, guard, seen)
    c = result.counts
    assert result.state == "done" and (c["checked"], c["failed"]) == (8, 1)
    saved = json.loads((tmp_path / "tls.json").read_text())
    assert "192.0.2.6" in saved and "192.0.2.5" in saved


def test_353s2_every_testssl_json_reader_reads_nested_json_as_unreadable(tmp_path):
    p = tmp_path / "tls" / "192.0.2.6_8443.json"
    p.parent.mkdir()
    p.write_text(NESTED)
    from scanengine import parsers
    assert parsers.read_testssl_json(p) is None
    assert parsers.parse_testssl(p) == [] and parsers.parse_testssl_cert(p) is None
    assert tls.usable_testssl_json(p) is False and tls.answered_testssl_json(p) is False
    assert tls.interrupted_testssl_json(p) is False and tls._has_scanproblem(p) is False
    assert tls.early_exit(p, "192.0.2.6:8443", set()) is None
    (tmp_path / "versions.json").write_text(NESTED)
    assert tls.held_certs(tmp_path) is None


def test_353s2_no_versions_file_is_recorded_as_the_cert_read_basis(tmp_path):
    """SFH 8: an httpx-only run reads every plain target (no nmap certificate anywhere), and says so in counts."""
    (tmp_path / "httpx.json").write_text(json.dumps(
        {"url": "https://192.0.2.3:443", "host": "192.0.2.3", "port": "443", "scheme": "https", "status_code": 200}) + "\n")
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert "--server-defaults" in guard.calls[0][1]
    assert result.counts["certread_basis"] == "no versions.json" and result.counts["certread_targets"] == 1


def test_353s2_an_unreadable_versions_file_reads_nothing_and_says_why(tmp_path, monkeypatch):
    """SFH 4: when the stage cannot say which ports it holds a cert for, it reads none (fail closed) and records why, so
    "no reads" and "could not choose" are told apart."""
    _gap_and_held(tmp_path)
    monkeypatch.setattr(tls, "held_certs", lambda run_dir: None)        # torn between targets() and the choice
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert all("--server-defaults" not in a for _t, a in guard.calls) and len(guard.calls) == 2
    c = result.counts
    assert c["certread_basis"] == "versions.json unreadable"
    assert not {"certread_targets", "certs_kept", "certread_whole", "certread_lost"} & set(c)


def test_353s2_a_readable_versions_file_records_no_basis(tmp_path):
    _gap_and_held(tmp_path)
    result = tls.run(make_ctx(tmp_path, play_testssl(tmp_path), tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert "certread_basis" not in result.counts and result.counts["certread_targets"] == 1


def _long_run(tmp_path, over):
    """A run dir whose cert-read line for 192.0.2.6:8443 is the first length past TESTSSL_MASS_MAX_LINE (`over` True) or
    the last that fits (each run-dir character adds two: the --jsonfile and the --logfile), while the same target's line
    without the read fits either way."""
    from scanengine.grammar import TESTSSL_MASS_MAX_LINE
    scope = make_scope(["192.0.2.0/24"])

    def lens(n):
        gc = Ctx(scope, tmp_path / ("r" * n), tmp_path / ("r" * n))
        return (len(mass_line("192.0.2.6:8443", None, gc, certread=True)), len(mass_line("192.0.2.6:8443", None, gc)))
    n = next(n for n in range(1, 250) if lens(n)[0] > TESTSSL_MASS_MAX_LINE) - (0 if over else 1)
    read, plain = lens(n)
    assert plain <= TESTSSL_MASS_MAX_LINE and (read > TESTSSL_MASS_MAX_LINE) is over
    assert read >= TESTSSL_MASS_MAX_LINE - 1
    run = tmp_path / ("r" * n)
    run.mkdir()
    return run


def test_353s2_a_cert_read_line_too_long_for_the_mass_file_falls_back_to_one_testssl_per_target(tmp_path):
    """SR 4: -S makes a line 18 characters longer; a line the guard would refuse as too long makes the stage take the
    sequential path (relative paths), not fail the whole stage on the guard's refusal."""
    run = _long_run(tmp_path, over=True)
    _gap_and_held(run)
    guard, seen = play_mass(run)
    single = play_testssl(run).handler
    mass = guard.handler
    guard.handler = lambda tool, args, log: (mass if tool == "testssl-mass" else single)(tool, args, log)
    result = run_mass(run, guard, seen)
    assert {t for t, _a in guard.calls} == {"testssl"} and len(guard.calls) == 2
    assert result.state == "done" and result.counts["parallel_fallback"] == tls.MASS_UNWRITABLE
    assert "too long" in tls.MASS_UNWRITABLE


def test_353s2_a_cert_read_line_at_the_limit_still_takes_the_mass_path(tmp_path):
    run = _long_run(tmp_path, over=False)
    _gap_and_held(run)
    guard, seen = play_mass(run)
    result = run_mass(run, guard, seen)
    assert [t for t, _a in guard.calls] == ["testssl-mass"] and "parallel_fallback" not in result.counts


def test_353s2_a_versions_cert_whose_key_type_is_not_a_string_is_a_gap_not_a_crash(tmp_path):
    """SFH 5: a hand-edited or corrupt versions.json cert (key_type a list or dict) no longer fails the whole TLS stage
    in the gap test; certs cannot judge that key, so the port gets the read."""
    (tmp_path / "versions.json").write_text(json.dumps({
        "192.0.2.5": {"ports": [_s2_port(443, "https", S2_FULL | {"key_type": ["rsa"]}),
                                _s2_port(8443, "https", S2_FULL | {"key_type": {"t": "rsa"}})], "hostscripts": {}},
        "192.0.2.6": {"ports": [_s2_port(443, "https", S2_FULL)], "hostscripts": {}}}))
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    argv = {a[-1]: a for _t, a in guard.calls}
    assert result.state == "done" and result.counts["checked"] == 3
    assert ["--server-defaults" in argv[t] for t in ("192.0.2.5:443", "192.0.2.5:8443", "192.0.2.6:443")] == [
        True, True, False]
