"""`scanengine/purge.py` part 2: the keep rules (M7b Task 7).

`protected` answers run id -> the reason a whole run is never touched, before a single file is put on
a plan: a run whose engine is still writing (its `state`, or an `engine.pid` that is a live process),
a run whose engagement holds it, the newest `keep_last` complete runs of each profile, a run that a
surviving run still names as its `diff.json` baseline or its web carry source, and a run folder whose
`run.json` will not load. The first rule that applies decides the reason, and that reason is what the
dry run prints. `protected` neither mutates nor deletes: a run it lists contributes no entries to the
plan, files and all, which is why these tests ask about runs rather than about single files.

`COMPLETE` (`done`, `partial`, `imported`) moved out of `app/rundata.py` into `scanengine/run.py`,
because a keep rule inside the engine cannot import the app (global constraint 8); `app.rundata`
keeps an alias, so every import of `app.rundata.COMPLETE` still resolves to the one tuple.

Synthetic site `lab` under `tmp_path` — its config folder holds the engagements, its run-data folder
holds the runs, as `sites/<name>` and `runs/<site>` do — and RFC 5737 addresses only, no network.
"""
import json
import os
import subprocess
import sys
from datetime import datetime

import pytest

from app import rundata
from helpers import plant_run
from scanengine import purge, run
from scanengine.engagement import EngagementError, checksum as doc_checksum, load_engagement
from scanengine.site import load_site
from test_engagement import EID, base_doc, write_doc
from test_site import make_site, site_config

SITE = "lab"
LOCAL = datetime.now().astimezone().tzinfo      # run_id_time reads an id as local wall time
NOW = datetime(2026, 4, 20, 12, tzinfo=LOCAL)   # every planted run is far past any policy's age

RUNNING = "running"                             # rule 1: the label is the whole reason
UNREADABLE = "unreadable run.json"              # rule 5: likewise
NOT_A_BOOL = f"legal_hold in engagement {EID} is not true or false"
NOT_READABLE = f"engagement {EID} not readable"
NO_ENGAGEMENT = "no engagement recorded, so no legal hold"
HELD = object()               # the held case: kept, for a reason this brief leaves unworded

# A planted run holds a file of three purge classes, so "kept whole" is a claim about real bytes.
FILES = {"ports.xml": "<nmaprun/>", "tls/192.0.2.5_443.log": "tls\n", "inventory.json": "[]"}
CARRIED_URL, SCANNED_URL = "https://192.0.2.5:443/", "https://192.0.2.9:443/"


def rid(month, day, hh=12):
    """A run id in 2026, at local midday: written in date order, the ids sort oldest first."""
    return datetime(2026, month, day, hh, 0, 0).strftime("%Y%m%d_%H%M%S")


def make_lab(tmp_path, keep_last):
    """The loaded `lab` site, whose `retention:` keeps the newest `keep_last` runs of a profile."""
    root = tmp_path / "sites"
    make_site(root, SITE, config=site_config(SITE, retention={"keep_last": keep_last}))
    return load_site(SITE, root=root)


def runs_at(tmp_path):
    """The site's run-data folder, where the run folders go (`runs/<site>` in production)."""
    d = tmp_path / "runs" / SITE
    d.mkdir(parents=True, exist_ok=True)
    return d


def plant(site_dir, run_id, *, state="done", profile="quick", engagement=None, files=None,
          extra=None):
    """One run folder of the planted site: a `run.json` written through `RunState.save`, and one
    file of each purge class. `engagement` defaults to none — the D10 case, a run nothing could
    hold — so an unrelated keep rule cannot quietly protect a planted run."""
    return plant_run(site_dir, run_id, state=state, profile=profile, engagement=engagement,
                     files={**FILES, **(files or {})}, extra=extra)


def protected_by(site_dir, site, now=NOW):
    """`purge.protected` over the runs `run_dirs` enumerates at `now`: {run id: keep reason}."""
    return purge.protected(site_dir, purge.run_dirs(site_dir, now=now), site=site, now=now)


def planned_files(site_dir, kept):
    """What a plan may name: every file `site_files` enumerates, minus every protected run's. A
    protected run contributes no entries at all, so no file of its folder is in this set."""
    return {rel for rel, _ in purge.site_files(site_dir) if rel.split("/", 1)[0] not in kept}


def module_words() -> list[str]:
    """Every string this module defines, so one phrase the brief fixes can be pinned by its words."""
    return [v for v in vars(purge).values() if isinstance(v, str)]


def dead_pid() -> int:
    """A pid that was alive and is reaped, so `os.kill(pid, 0)` raises ProcessLookupError: every
    real run folder leaves an `engine.pid` behind, so a rule that read the file and not the process
    would keep every run in the site forever (the same trick tests/test_manager.py:46-50 plays)."""
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait(timeout=60)
    return proc.pid


def write_engagement(site, body):
    """`engagements/<EID>.yml` from raw YAML text, so a test can write a document `load_engagement`
    would refuse and the hold still has to be seen."""
    d = site.engagements_dir()
    d.mkdir(parents=True, exist_ok=True)
    f = d / f"{EID}.yml"
    f.write_text(body, encoding="utf-8")
    return f


def hold_doc(body):
    """An engagement document carrying `legal_hold: <body>` and nothing else: the checksum covers
    only the fields `_engagement` reads (`scanengine/engagement.py:217-236`), so this key is
    invisible to it and the raw document is the only place a hold can be read from."""
    return f"id: {EID}\nsite: {SITE}\nlegal_hold: {body}\n"


# An approval that says nothing about a hold, which is every engagement but the held one's.
PLAIN_DOC = f"id: {EID}\nsite: {SITE}\n"


# --- 1, 2 and 3: the quota, its profile, and the runs that count towards it ----------------------

def test_the_newest_three_complete_runs_of_a_profile_are_kept(tmp_path):
    site = make_lab(tmp_path, keep_last=3)
    site_dir = runs_at(tmp_path)
    ids = [rid(1, d) for d in (2, 9, 16, 23, 30)]
    for i in ids:
        plant(site_dir, i)
    kept = protected_by(site_dir, site)
    assert sorted(kept) == sorted(ids[2:])                    # the 2 oldest are candidates …
    assert len(kept) == 3                                     # … and the 3 newest are kept
    for i in ids[2:]:
        assert kept[i].startswith("keep_last")                # the reason names the rule …
        assert "quick" in kept[i]                             # … and the profile whose quota …
        assert "3" in kept[i]                                 # … and how many runs that quota holds


def test_keep_last_is_a_quota_per_profile(tmp_path):
    site = make_lab(tmp_path, keep_last=3)
    site_dir = runs_at(tmp_path)
    quick = [rid(1, 2), rid(1, 16), rid(2, 6), rid(2, 20)]
    full = [rid(1, 9), rid(1, 23), rid(2, 13), rid(3, 6)]     # interleaved, so ids alone decide
    for i in quick:
        plant(site_dir, i, profile="quick")
    for i in full:
        plant(site_dir, i, profile="full")
    kept = protected_by(site_dir, site)
    assert sorted(kept) == sorted(quick[1:] + full[1:])       # 6 kept: the newest 3 of each profile
    assert [i for i in sorted(quick + full) if i not in kept] == [quick[0], full[0]]


@pytest.mark.parametrize("state", ["partial", "imported"])
def test_a_site_of_only_partial_or_imported_runs_still_keeps_three(tmp_path, state):
    """D4: a `partial` run finished, with a failed stage it names, and an `imported` one arrived
    whole, so both are complete runs and both fill a quota — otherwise a site of nothing but
    partial runs would purge every raw capture it has."""
    site = make_lab(tmp_path, keep_last=3)
    site_dir = runs_at(tmp_path)
    ids = [rid(1, d) for d in (2, 9, 16, 23)]
    for i in ids:
        plant(site_dir, i, state=state)
    kept = protected_by(site_dir, site)
    assert sorted(kept) == sorted(ids[1:])                    # one candidate: the oldest
    plan = planned_files(site_dir, kept)
    assert f"{ids[0]}/tls/192.0.2.5_443.log" in plan          # its raw capture is on the plan …
    assert not [rel for rel in plan if rel.startswith(f"{ids[-1]}/")]   # … the newest run's, nothing


# --- 4: a stopped run makes room, a running one is never touched (D1) ----------------------------

def test_a_stopped_run_is_not_counted_by_keep_last_and_is_selected_at_100_days(tmp_path):
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    old_stopped, new_stopped, done = rid(1, 10), rid(2, 10), rid(3, 10)
    plant(site_dir, old_stopped, state="stopped")
    plant(site_dir, new_stopped, state="stopped")             # the newest run in the site
    plant(site_dir, done)
    got = {r.id: r for r in purge.run_dirs(site_dir, now=NOW)}
    assert got[old_stopped].age_days == 100                   # 10 Jan to 20 Apr 2026, exactly
    kept = protected_by(site_dir, site)
    # the stopped runs are neither counted nor kept: the one quota place fell to the `done` run
    assert list(kept) == [done]
    assert kept[done].startswith("keep_last")


def test_a_run_whose_run_json_says_running_is_kept_at_any_age(tmp_path):
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    running = rid(1, 10)                                      # 100 days old, and still writing
    plant(site_dir, running, state="running")
    assert protected_by(site_dir, site) == {running: RUNNING}


def test_a_stopped_run_with_a_live_engine_pid_is_running_at_any_age(tmp_path):
    """The other half of rule 1, and the half that decides a crash: a `run.json` that says `stopped`
    over a pid that is still alive is a run still being written (`app/manager.py:482-488`)."""
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    mine = rid(1, 10)
    plant(site_dir, mine, state="stopped")
    (site_dir / mine / "engine.pid").write_text(f"{os.getpid()}\n")
    assert protected_by(site_dir, site) == {mine: RUNNING}


@pytest.mark.parametrize("body", [dead_pid, "not-a-pid"])
def test_a_dead_or_bogus_engine_pid_proves_nothing(tmp_path, body):
    """Both pids are read inside the test, never at collection: the dead one is a real pid, reaped.
    A finished run keeps its `engine.pid`, so this is what stops every old run looking protected."""
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    stopped, done = rid(1, 10), rid(3, 10)
    plant(site_dir, stopped, state="stopped")
    plant(site_dir, done)
    (site_dir / stopped / "engine.pid").write_text(f"{body() if callable(body) else body}\n")
    kept = protected_by(site_dir, site)
    assert stopped not in kept                                # selected, at 100 days and any age
    assert list(kept) == [done]


# --- 5 and 6: the engagement's own hold, read from the raw document ------------------------------

@pytest.mark.parametrize("doc,want", [
    pytest.param(hold_doc("true"), HELD, id="held"),
    pytest.param(hold_doc("false"), None, id="released"),
    pytest.param(hold_doc("'yes'"), NOT_A_BOOL, id="a_string"),   # quoted: a bare yes is YAML's true
    pytest.param(hold_doc("1"), NOT_A_BOOL, id="a_number"),       # 1 == True in Python, and is not it
    pytest.param(PLAIN_DOC, None, id="no-hold-key"),          # an ordinary approval holds nothing
    pytest.param(None, NOT_READABLE, id="no-file"),           # run.json names an approval with no file
])
def test_the_engagement_document_decides_whether_a_run_is_held(tmp_path, doc, want):
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    held, newer = rid(1, 5), rid(3, 5)
    plant(site_dir, held, engagement=EID)                     # only the older run names an approval
    plant(site_dir, newer)               # the other records none, so only rule 3 can keep it
    if doc is not None:
        write_engagement(site, doc)
    kept = protected_by(site_dir, site)
    assert kept[newer].startswith("keep_last")           # the quota keeps its run, whatever the hold
    got = kept.get(held)
    if want is None:
        assert got is None                       # a run is held by a `legal_hold:` that says it is
    elif want is HELD:
        assert got is not None and got.startswith("legal_hold") and EID in got
    else:
        assert got == want              # the brief's own words for a hold that is not a bool, or for
    assert set(kept) == ({newer} if want is None else {held, newer})     # an engagement not there


def test_a_held_run_keeps_every_file_it_holds(tmp_path):
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    held, newer = rid(1, 5), rid(3, 5)
    plant(site_dir, held, engagement=EID)
    plant(site_dir, newer)
    write_engagement(site, hold_doc("true"))
    assert not [rel for rel in planned_files(site_dir, protected_by(site_dir, site))
                if rel.startswith(f"{held}/")]          # the whole 105-day-old run, every class of it
    plan = planned_files(site_dir, {})                              # nothing protected at all, and
    assert {f"{held}/{name}" for name in FILES} <= plan             # those very files are candidates


def test_an_edited_engagement_is_stale_to_the_loader_and_still_holds_the_run(tmp_path):
    """The raw-document rule, and why it is necessary rather than tidy: `load_engagement` refuses a
    file whose recomputed checksum differs (`scanengine/engagement.py:186-192`), while a
    `legal_hold:` key changes no hash at all — so a hold in a file somebody widened the window in
    must still keep its run, and must not be lost along with a refusal."""
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    held, newer = rid(1, 5), rid(3, 5)
    plant(site_dir, held, engagement=EID)
    plant(site_dir, newer)
    approved = {**base_doc(site), "legal_hold": True}
    signed = {**approved, "checksum": doc_checksum(approved, EID, site.name)}
    write_doc(site, signed, sign=False)                    # as approved: the hold, and its checksum
    assert load_engagement(site, EID)                                  # it loads, hold and all
    write_doc(site, {**signed, "ranges": ["192.0.2.0/24"]}, sign=False)   # widened after approval
    with pytest.raises(EngagementError):
        load_engagement(site, EID)                                     # the loader will not read it
    assert protected_by(site_dir, site)[held].startswith("legal_hold")   # the hold still stands


@pytest.mark.parametrize("engagement", [None, ""])
def test_a_run_that_records_no_engagement_is_not_held(tmp_path, engagement):
    """D10: an M1 or an imported run has nothing that could hold it, so it is selected like any
    other, and the reason the dry run prints for it is this module's, said only for such a run."""
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    plain, newer = rid(1, 5), rid(3, 5)
    plant(site_dir, plain, engagement=engagement)
    plant(site_dir, newer)
    assert list(protected_by(site_dir, site)) == [newer]               # nothing records an approval
    assert NO_ENGAGEMENT in module_words()


# --- 7: baselines, and the fixed point that makes a reference worth anything ---------------------

def plant_diff(site_dir, run_id, previous, **kw):
    """A run whose analyse stage named `previous` as the run it was diffed against: the `previous`
    key of `scanengine/analyse.py:60-64`, and the only baseline a compare page can offer."""
    return plant(site_dir, run_id, files={"diff.json": json.dumps({"previous": previous})}, **kw)


def test_a_surviving_run_keeps_the_run_it_was_diffed_against(tmp_path):
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    a, b = rid(1, 5), rid(3, 5)
    plant(site_dir, a)
    plant_diff(site_dir, b, a)                              # B keeps one file, so A is still needed
    kept = protected_by(site_dir, site)
    assert kept[a] == f"baseline of {b}"
    assert kept[b].startswith("keep_last")


def test_a_reference_from_a_run_that_keeps_nothing_protects_nothing(tmp_path):
    """Why one pass is not enough (roadmap §5 :133-135, "until that newer run is itself purged"):
    B is selected, so every file it holds is going, so the run it was diffed against is alone."""
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    a, b, c = rid(1, 5), rid(2, 5), rid(3, 5)
    plant(site_dir, a)
    plant_diff(site_dir, b, a)                              # B's reference protects no one
    plant_diff(site_dir, c, None)                           # the newest run diffed against nothing
    assert list(protected_by(site_dir, site)) == [c]        # only C survives, and it names nobody


def test_a_baseline_chain_keeps_every_run_in_it(tmp_path):
    """C -> B -> A with only C inside `keep_last`: the second pass protects B, the third A, so the
    loop converges in as many passes as the chain has links and a diff never lands on a gone run."""
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    a, b, c = rid(1, 5), rid(2, 5), rid(3, 5)
    plant(site_dir, a)
    plant_diff(site_dir, b, a)
    plant_diff(site_dir, c, b)
    kept = protected_by(site_dir, site)
    assert kept[b] == f"baseline of {c}"
    assert kept[a] == f"baseline of {b}"                    # carried along by a protected run
    assert set(kept) == {a, b, c}


# --- 8: the three carry sources, each on its own -------------------------------------------------

def carry_artefact(kind, source, own):
    """`(files, extra)` for a carrier run that took its web findings from `source`: the reference in
    each of the three places the engine writes one, beside a record that names only this very run
    and so names no baseline at all."""
    if kind == "counts":                       # the web stage's counts, scanengine/stages/web.py:213
        return {}, {"stages": {"web": {"state": "done",
                                       "counts": {"carried": 2, "carried_from": source}}}}
    if kind == "services":                     # web-services.json, scanengine/webcarry.py:404-415
        return {"web-services.json": json.dumps({
            CARRIED_URL: {"fingerprint": None, "checked_in": source,
                          "checked_at": "2026-01-05T12:00:00+00:00", "carried_from": source},
            SCANNED_URL: {"fingerprint": None, "checked_in": own,
                          "checked_at": "2026-03-05T12:00:00+00:00", "carried_from": None}})}, {}
    return {"nuclei-carried.jsonl":                            # a carried line, webcarry.py:400
            json.dumps({"matched-at": CARRIED_URL, "carried_from": source}) + "\n"}, {}


@pytest.mark.parametrize("kind", ["counts", "services", "jsonl"])
def test_a_carried_run_keeps_the_run_it_came_from(tmp_path, kind):
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    source, carrier = rid(1, 5), rid(3, 5)
    plant(site_dir, source)
    files, extra = carry_artefact(kind, source, carrier)
    plant(site_dir, carrier, files=files, extra=extra or None)
    kept = protected_by(site_dir, site)
    assert kept[source] == f"baseline of {carrier}"     # one rule, and one wording, for all three
    assert set(kept) == {source, carrier}                   # the self-reference named no third run


# --- 9: a run folder whose run.json will not load -------------------------------------------------

@pytest.mark.parametrize("body", [None, "{ not json"])
def test_a_run_folder_whose_run_json_is_gone_or_will_not_load_is_kept(tmp_path, body):
    """The same test `app/console.py:46-54` applies, and the state a folder reaches once a record
    purge has taken its `run.json`: still a run folder, so still kept, and reported as such."""
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    unreadable, done = rid(1, 5), rid(3, 5)
    for i in (unreadable, done):
        plant(site_dir, i)
    (site_dir / unreadable / "run.json").unlink()
    if body is not None:
        (site_dir / unreadable / "run.json").write_text(body)
    kept = protected_by(site_dir, site)
    assert kept[unreadable] == UNREADABLE                # a folder nobody can read is not deleted
    assert len(kept) == 2                  # the other run is kept by the quota, so nothing else is


# --- the constant a keep rule needed, and where it lives ----------------------------------------

def test_complete_runs_are_the_engine_s_own_constant_now():
    """Global constraint 8: the engine cannot import `app`, so `COMPLETE` moved to
    `scanengine/run.py` and `app/rundata.py` aliases it — every existing import of it, and every page
    that asks whether a run is over, reads the one tuple."""
    assert run.COMPLETE == ("done", "partial", "imported")
    assert rundata.COMPLETE is run.COMPLETE


def test_the_keep_rules_touch_nothing_on_disk(tmp_path):
    site = make_lab(tmp_path, keep_last=1)
    site_dir = runs_at(tmp_path)
    plant(site_dir, rid(1, 5))
    plant_diff(site_dir, rid(3, 5), rid(1, 5))
    before = sorted(p.relative_to(site_dir).as_posix() for p in site_dir.rglob("*"))
    protected_by(site_dir, site)
    assert sorted(p.relative_to(site_dir).as_posix() for p in site_dir.rglob("*")) == before
