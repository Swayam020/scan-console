"""`scanengine/auditlog.py`: the one writer of a site's audit log, and size rotation with a sha256
handover line (M7b Task 2).

`append` is Guard's existing write, unchanged: mkdir the parent, one `json.dumps(record)` line in
append mode. `rotate` moves an over-large `audit.jsonl` aside to `audit-<YYYYMMDDTHHMMSSZ>-<n>.jsonl`,
hashes the bytes it moved, then appends a handover line naming them. The order is the point: rename,
then hash, then append, and never truncate. A guard opens the log per line, so a guard writing while
a purge rotates either gets its line into the renamed file before the hash (the hash counts it) or
into the new file, above or below the handover line — no line is torn in half and none is lost.

Rotation is reached only from `scan purge`, under the site's exclusive lock (Task 3): never from a
scan, never from a dry run (Task 12 asserts a dry run rotates nothing).
"""
import hashlib
import json
import os
from datetime import datetime, timezone

import pytest

from helpers import ECHO, make_scope
from scanengine import auditlog
from scanengine.auditlog import ROTATED_GLOB, append, audit_files, rotate
from scanengine.grammar import Ctx, Grammar, target_ip
from scanengine.guard import Guard

AUDIT = "audit.jsonl"
SITE = "lab"
TS = datetime(2026, 11, 14, 9, 8, 7, tzinfo=timezone.utc)     # 20261114T090807Z in a rotated name
TS2 = datetime(2026, 11, 14, 9, 8, 8, tzinfo=timezone.utc)    # a second later: the next rotation
MAX_BYTES = 1024                                             # a seed log of 8 records is twice it


def name_for(ts, n):
    return f"audit-{ts.strftime('%Y%m%d%H%M%SZ')}-{n}.jsonl"


def site_dir(tmp_path):
    d = tmp_path / SITE
    d.mkdir(parents=True, exist_ok=True)
    return d


def lines(path):
    return [json.loads(l) for l in path.read_text().splitlines()]


def seed(d, *records):
    """Write audit.jsonl out by hand, so a rotate test does not lean on append() to build it."""
    path = d / AUDIT
    with open(path, "a") as handle:
        for rec in records:
            handle.write(json.dumps(rec) + "\n")
    return path


def calls(n, pad=200):
    """n records of about `pad` bytes each, so a threshold is easy to cross on purpose."""
    return [{"result": "ALLOWED", "tool": "nmap", "n": i, "pad": "x" * pad} for i in range(n)]


def forbid_opens(monkeypatch):
    """Any open() from here on is a failure: under the threshold rotate may only stat the file."""
    def boom(*args, **kwargs):
        raise AssertionError("rotate opened a file while the log was under the threshold")
    monkeypatch.setattr("builtins.open", boom)
    monkeypatch.setattr("io.open", boom)
    monkeypatch.setattr("pathlib.Path.open", boom)


# --- append: today's write, moved verbatim ----------------------------------------------------------

def test_append_creates_the_parent_and_writes_exactly_one_line_per_call(tmp_path):
    path = tmp_path / SITE / "deeper" / AUDIT                  # not one part of this path exists
    first = {"ts": "2026-11-14T09:08:07+0000", "run": "20261114T090807Z", "result": "ALLOWED"}
    append(path, first)
    assert path.read_text() == json.dumps(first) + "\n"        # one line, the record as json gives it
    append(path, {"result": "REFUSED"})                        # append mode: nothing is rewritten
    assert [r["result"] for r in lines(path)] == ["ALLOWED", "REFUSED"]
    assert [p.name for p in path.parent.iterdir()] == [AUDIT]  # the one file it made, and no others


# --- rotate under the threshold: nothing happens, nothing is even opened ----------------------------

@pytest.mark.parametrize("size", [MAX_BYTES - 1, MAX_BYTES])   # strictly greater rotates
def test_a_log_at_or_under_the_threshold_is_left_alone_and_unopened(tmp_path, size, monkeypatch):
    d = site_dir(tmp_path)
    body = b"x" * size
    (d / AUDIT).write_bytes(body)
    forbid_opens(monkeypatch)
    try:
        got = rotate(d, max_bytes=MAX_BYTES, ts=TS, site=SITE)
    finally:
        monkeypatch.undo()
    assert got is None
    assert (d / AUDIT).read_bytes() == body                    # not touched, not truncated
    assert list(d.glob(ROTATED_GLOB)) == []                    # and nothing was renamed


def test_a_site_dir_with_no_audit_log_rotates_nothing_but_exists(tmp_path):
    d = tmp_path / SITE                                        # runs_dir()/<site>, not created yet
    assert rotate(d, max_bytes=MAX_BYTES, ts=TS, site=SITE) is None
    assert d.is_dir()                                          # created if absent
    assert not (d / AUDIT).exists()
    assert list(d.glob(ROTATED_GLOB)) == []


# --- rotate over the threshold: rename, hash, then the handover line --------------------------------

def test_an_over_large_log_is_renamed_and_the_new_one_holds_only_its_handover_line(tmp_path):
    d = site_dir(tmp_path)
    body = seed(d, *calls(8)).read_bytes()
    got = rotate(d, max_bytes=MAX_BYTES, ts=TS, site=SITE)
    rotated = name_for(TS, 1)
    assert (d / rotated).read_bytes() == body                  # renamed whole, before it is hashed
    assert got is not None and lines(d / AUDIT) == [got]       # the new log is that one line
    assert set(got) == {"ts", "action", "site", "prev", "prev_bytes", "prev_sha256"}
    assert got["action"] == "audit_rotate" and got["site"] == SITE
    assert got["prev"] == rotated                              # names the rotated file
    assert got["prev_bytes"] == len(body)
    assert got["prev_sha256"] == hashlib.sha256(body).hexdigest()
    assert str(got["ts"]).startswith("2026-11-14T09:08:07")    # the ts rotate() was given


def test_the_hash_covers_every_byte_of_a_multi_mib_log(tmp_path):
    """The hash is a stream over 1 MiB chunks: a log bigger than a chunk is still hashed whole."""
    d = site_dir(tmp_path)
    body = (json.dumps({"result": "ALLOWED", "pad": "y" * 1024}) + "\n").encode() * 1500
    assert len(body) > 1024 * 1024
    (d / AUDIT).write_bytes(body)
    got = rotate(d, max_bytes=MAX_BYTES, ts=TS, site=SITE)
    assert got["prev_bytes"] == len(body)
    assert got["prev_sha256"] == hashlib.sha256(body).hexdigest()
    assert (d / got["prev"]).read_bytes() == body


def test_a_second_rotation_chains_onto_the_first(tmp_path):
    d = site_dir(tmp_path)
    seed(d, *calls(8))
    first = rotate(d, max_bytes=MAX_BYTES, ts=TS, site=SITE)
    for rec in calls(8):                                       # the new log grows over the limit
        append(d / AUDIT, rec)
    second = rotate(d, max_bytes=MAX_BYTES, ts=TS2, site=SITE)
    body1, body2 = (d / name_for(TS, 1)).read_bytes(), (d / name_for(TS2, 1)).read_bytes()
    assert lines(d / AUDIT) == [second]                        # only this rotation's line
    assert second["prev"] == name_for(TS2, 1)
    assert second["prev_sha256"] == hashlib.sha256(body2).hexdigest()
    # the chain: file 2 opens with the line that hashed file 1, and file 1 is still byte for byte
    # what that line hashed, because a rotated file is never written to again
    assert body2.splitlines()[0] == json.dumps(first).encode()
    assert lines(d / name_for(TS2, 1))[0] == first
    assert first["prev_sha256"] == hashlib.sha256(body1).hexdigest()


@pytest.mark.parametrize("taken", [1, 2])
def test_a_rotation_name_already_in_use_bumps_the_number(tmp_path, taken):
    d = site_dir(tmp_path)
    body = seed(d, *calls(8)).read_bytes()
    planted = [name_for(TS, n) for n in range(1, taken + 1)]
    for n, name in enumerate(planted, start=1):
        (d / name).write_bytes(f"planted {n}\n".encode())
    got = rotate(d, max_bytes=MAX_BYTES, ts=TS, site=SITE)
    assert got["prev"] == name_for(TS, taken + 1)
    assert (d / got["prev"]).read_bytes() == body
    for n, name in enumerate(planted, start=1):                # the earlier rotations are untouched
        assert (d / name).read_bytes() == f"planted {n}\n".encode()


def test_when_all_100_names_for_that_second_exist_the_log_is_kept_whole(tmp_path):
    d = site_dir(tmp_path)
    body = seed(d, *calls(8)).read_bytes()
    for n in range(1, 101):
        (d / name_for(TS, n)).write_bytes(b"planted\n")
    with pytest.raises(Exception):
        rotate(d, max_bytes=MAX_BYTES, ts=TS, site=SITE)
    assert (d / AUDIT).read_bytes() == body                    # refused, and lost nothing
    assert len(list(d.glob(ROTATED_GLOB))) == 100


# --- the ordering case the review asked for ---------------------------------------------------------

def test_a_line_appended_after_a_rotation_sits_below_the_handover_line(tmp_path):
    """An appender that beats the purge to the new file simply lands above or below the handover
    line; the recorded hash still describes the bytes that were moved aside."""
    d = site_dir(tmp_path)
    body = seed(d, *calls(8)).read_bytes()
    got = rotate(d, max_bytes=MAX_BYTES, ts=TS, site=SITE)
    late = {"result": "ALLOWED", "tool": "nmap", "n": 99}
    append(d / AUDIT, late)
    assert lines(d / AUDIT) == [got, late]
    assert got["prev_sha256"] == hashlib.sha256((d / got["prev"]).read_bytes()).hexdigest()


def test_a_rotated_file_is_never_opened_for_writing_again(tmp_path):
    d = site_dir(tmp_path)
    seed(d, *calls(8))
    got = rotate(d, max_bytes=MAX_BYTES, ts=TS, site=SITE)
    rotated = d / got["prev"]
    body, mode = rotated.read_bytes(), rotated.stat().st_mode
    os.chmod(rotated, 0o444)                                   # writing to it now would raise
    try:
        for rec in calls(8):
            append(d / AUDIT, rec)
        again = rotate(d, max_bytes=MAX_BYTES, ts=TS2, site=SITE)
    finally:
        os.chmod(rotated, mode)
    assert again is not None and again["prev"] != got["prev"]  # the second rotation made a new file
    assert rotated.read_bytes() == body                        # the first one is what it always was
    assert got["prev_sha256"] == hashlib.sha256(body).hexdigest()


# --- what a purge can list --------------------------------------------------------------------------

def test_the_rotated_glob_is_the_rotated_name_shape():
    assert ROTATED_GLOB == "audit-*.jsonl"
    assert not AUDIT.startswith("audit-")                      # the live log is never a rotated one


def test_audit_files_lists_the_log_and_every_rotated_file_sorted_by_name(tmp_path):
    assert audit_files(tmp_path / SITE / "nowhere") == []      # absent: nothing this purge can list
    d = site_dir(tmp_path)
    assert audit_files(d) == []
    (d / name_for(TS2, 1)).write_bytes(b"second\n")            # planted newest first, on purpose
    (d / name_for(TS, 1)).write_bytes(b"first\n")
    seed(d, {"result": "ALLOWED"})
    (d / "audit-notes.txt").write_text("not an audit file\n")  # neither name matches the glob
    (d / "audit.jsonl.bak").write_text("not an audit file\n")
    assert audit_files(d) == sorted([d / name_for(TS, 1), d / name_for(TS2, 1), d / AUDIT])
    assert len(audit_files(d)) == 3


# --- Guard delegates, and its records do not change ---------------------------------------------------

@pytest.fixture
def ctx(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    return Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl")


def make_guard(ctx, tmp_path, **extra):
    return Guard(ctx, tmp_path / AUDIT, {"echoer": ECHO},
                 {"echoer": Grammar(positional=target_ip)}, **extra)


def test_guard_hands_its_record_to_append(ctx, tmp_path, monkeypatch):
    seen = []

    def spy(path, record):
        seen.append((path, record))

    monkeypatch.setattr(auditlog, "append", spy)
    monkeypatch.setattr("scanengine.guard.append", spy, raising=False)   # a from-import binding
    make_guard(ctx, tmp_path, audit_extra={"site": SITE}).vet("echoer", ["192.0.2.5"])
    assert len(seen) == 1 and seen[0][0] == tmp_path / AUDIT
    rec = seen[0][1]
    assert list(rec) == ["ts", "run", "site", "result", "tool", "args", "targets"]
    assert rec | {"ts": None} == {"ts": None, "run": "run", "site": SITE, "result": "ALLOWED",
                                  "tool": "echoer", "args": ["192.0.2.5"],
                                  "targets": ["192.0.2.5"]}


def test_the_line_guard_writes_is_the_line_append_writes(ctx, tmp_path):
    """Byte-identical to appending the same record directly: neither the record nor the write
    changes when it moves into auditlog (tests/test_guard.py passes unedited, including :66, :122)."""
    make_guard(ctx, tmp_path).vet("echoer", ["192.0.2.5"])
    written = (tmp_path / AUDIT).read_text()
    assert json.loads(written) | {"ts": None} == {
        "ts": None, "run": "run", "result": "ALLOWED", "tool": "echoer",
        "args": ["192.0.2.5"], "targets": ["192.0.2.5"]}
    direct = tmp_path / "direct" / AUDIT                       # a parent append() has to create
    auditlog.append(direct, json.loads(written))
    assert direct.read_text() == written


def test_concurrent_appends_all_parse(tmp_path):
    """Many guard calls in flight append at once (scan speed): every line stays whole."""
    import threading
    from pathlib import Path
    from scanengine import auditlog
    path = Path(tmp_path) / "audit.jsonl"
    big = ["x" * 100] * 200                      # about 20 KB of args per record

    def work(t):
        for i in range(50):
            auditlog.append(path, {"t": t, "i": i, "args": big})

    threads = [threading.Thread(target=work, args=(t,)) for t in range(32)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    lines = path.read_text().splitlines()
    assert len(lines) == 32 * 50
    assert len({(r["t"], r["i"]) for r in map(json.loads, lines)}) == 1600
