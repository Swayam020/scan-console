"""M7b Task 4: every CLI command that writes run data takes the site lock, shared, so a `scan purge`
cannot delete under it (D6).

Shared, not exclusive: `flock` shared excludes only an exclusive holder, so two readers of one site
(a report and an analyst thread) still overlap each other exactly as today, and the one overlap that
can lose a file — a purge moving bytes out from under a writer — is the one that is refused. The
primitive is `scanengine/sitelock.py`; what these tests pin is that all five writers use it:
`run`, `rebuild`, `report`, `analyst` and `import-harness`.

A held site is refused like every other CLI refusal: one stderr line naming the site, exit 2, and
nothing written, which a before/after snapshot of the site dir proves. `scan run` refuses before its
run folder exists, the way the engagement gate already does, and a run holds the lock for its whole
life so a killed engine cannot leave a site locked.
"""
from pathlib import Path

import pytest

from scanengine import cli
from scanengine.sitelock import LOCK_FILE, LockHeld, SiteLock, acquire
from test_cli import (_analysed_run, _fake_print, SITE, approve, make_harness, run_args, site,
                      stub_pipeline)  # noqa: F401  (site: the fixture test_cli defines)


def site_dir(tmp_path) -> Path:
    """The site dir the commands lock: the runs root test_cli points at, under the site's own name."""
    return cli.runs_dir() / SITE


def snapshot(d: Path) -> dict:
    """Every path under a site dir and its size: what a refused command must leave identical."""
    return {str(p.relative_to(d)): ("dir" if p.is_dir() else p.stat().st_size)
            for p in sorted(d.rglob("*"))}


def refused(capsys) -> None:
    """One stderr line, no traceback, saying the site is busy — the shape of every other refusal
    (`scanengine/cli.py:103-105` and the catch-all at `:496-498`, which a `LockHeld` reaches). A
    `scan: warning:` line is no part of the refusal — whether the vendor table is on this machine
    decides if there is one, and no command prints it as a reason to refuse."""
    err = capsys.readouterr().err
    assert "Traceback" not in err, err
    lines = [l for l in err.splitlines() if not l.startswith("scan: warning:")]
    assert len(lines) == 1, err
    assert "busy" in lines[0] and SITE in lines[0], err


# --- a purge in progress refuses every writer, and writes nothing -----------------------------------

def test_a_purge_holding_the_site_refuses_a_run_before_any_run_folder_exists(
        site, tmp_path, monkeypatch, capsys):
    approve(site)
    stub_pipeline(monkeypatch)                       # no tool runs, whatever the gate decides
    d = site_dir(tmp_path)
    holder = acquire(d, shared=False)                # a purge mid-plan holds the site exclusive
    before = snapshot(d)
    capsys.readouterr()
    try:
        assert cli.main(run_args("--run-id", "20261112_145000")) == 2
    finally:
        holder.release()
    refused(capsys)
    assert snapshot(d) == before                     # no run.json, no engine.pid, nothing at all
    assert not (d / "20261112_145000").exists()      # refused before the folder was created


def test_a_purge_holding_the_site_refuses_a_rebuild_that_would_rewrite_the_run(
        site, tmp_path, capsys):
    run_dir = _analysed_run(tmp_path)                # run.json records the site, so the lock is ours
    d = site_dir(tmp_path)
    holder = acquire(d, shared=False)
    before = snapshot(d)
    capsys.readouterr()
    try:
        assert cli.main(["rebuild", str(run_dir)]) == 2
    finally:
        holder.release()
    refused(capsys)
    assert snapshot(d) == before                     # the inventory.json a rebuild rewrites stands


def test_a_purge_holding_the_site_refuses_a_report_and_writes_no_page(
        site, tmp_path, monkeypatch, capsys):
    run_dir = _analysed_run(tmp_path)
    _fake_print(monkeypatch)
    d = site_dir(tmp_path)
    holder = acquire(d, shared=False)
    before = snapshot(d)
    capsys.readouterr()
    try:
        assert cli.main(["report", str(run_dir)]) == 2
    finally:
        holder.release()
    refused(capsys)
    assert snapshot(d) == before                     # no report.html, no report.pdf
    assert not (run_dir / "report.html").exists()


def test_a_purge_holding_the_site_refuses_an_analyst_run_and_writes_no_notes(
        site, tmp_path, capsys):
    run_dir = _analysed_run(tmp_path)
    d = site_dir(tmp_path)
    holder = acquire(d, shared=False)
    before = snapshot(d)
    capsys.readouterr()
    try:
        assert cli.main(["analyst", str(run_dir)]) == 2
    finally:
        holder.release()
    refused(capsys)
    assert snapshot(d) == before                     # no analyst.json, analyst.md, analyst.raw.txt


def test_a_purge_holding_the_site_refuses_an_import_before_it_opens_a_run_folder(
        site, tmp_path, capsys):
    harness = make_harness(tmp_path)
    d = site_dir(tmp_path)
    holder = acquire(d, shared=False)
    before = snapshot(d)
    capsys.readouterr()
    try:
        assert cli.main(["import-harness", str(harness), "--site", SITE, "--range", "192.0.2.0/24",
                         "--scanner-ip", "192.0.2.83",
                         "--started", "2026-11-12T14:50:00+05:30"]) == 2
    finally:
        holder.release()
    refused(capsys)
    assert snapshot(d) == before
    assert [p.name for p in d.iterdir()] == [LOCK_FILE]      # the lock file, and no run folder


# --- the mode is shared: readers overlap, a purge does not -------------------------------------------

def test_two_reports_can_hold_the_site_at_the_same_time(site, tmp_path, monkeypatch, capsys):
    """Shared is the mode, so two writers of one site still overlap exactly as they do today: this
    report runs, and writes its page, while another reader of the site is already inside it."""
    run_dir = _analysed_run(tmp_path)
    _fake_print(monkeypatch)
    real = cli.report.generate
    joined = []

    def generate(run, loaded_site, now):
        with acquire(run.parent, shared=True):       # a second shared reader: no raise
            joined.append(run.name)
        return real(run, loaded_site, now)

    monkeypatch.setattr(cli.report, "generate", generate)
    holder = acquire(site_dir(tmp_path), shared=True)        # a writer of the same site is already in
    try:
        assert cli.main(["report", str(run_dir)]) == 0
    finally:
        holder.release()
    assert joined == [run_dir.name]
    assert (run_dir / "report.html").is_file()
    capsys.readouterr()


def test_a_report_holds_the_site_while_it_writes_and_a_purge_cannot_join(
        site, tmp_path, monkeypatch, capsys):
    """Probed from inside the work, with no other holder: the running command holds the site, so a
    purge is refused for exactly as long as the report is writing into the run folder, and a
    refused purge is a `LockHeld` raised at once rather than a wait (see the refusal tests above)."""
    run_dir = _analysed_run(tmp_path)
    _fake_print(monkeypatch)
    real = cli.report.generate
    held = []

    def generate(run, loaded_site, now):
        with pytest.raises(LockHeld):                # a purge cannot start under this report
            acquire(run.parent, shared=False)
        held.append(run.name)
        return real(run, loaded_site, now)

    monkeypatch.setattr(cli.report, "generate", generate)
    assert cli.main(["report", str(run_dir)]) == 0
    assert held == [run_dir.name]
    assert isinstance(acquire(site_dir(tmp_path), shared=False), SiteLock)   # free again afterwards
    capsys.readouterr()


def test_a_rebuild_and_an_import_hold_the_site_while_their_analysis_runs(
        site, tmp_path, monkeypatch, capsys):
    """The two writers that reach the run folder through `_analyse`, probed from inside it: while
    either is at work, a purge is refused. The import also shows the lock is taken before
    `new_run_dir` opens a folder a purge could then find half-written."""
    held = []
    real = cli.analyse

    def probe(run_dir, *a, **kw):
        with pytest.raises(LockHeld):                # a purge cannot start under this analysis
            acquire(site_dir(tmp_path), shared=False)
        held.append(run_dir.name)
        return real(run_dir, *a, **kw)

    monkeypatch.setattr(cli, "analyse", probe)
    run_dir = _analysed_run(tmp_path)
    (run_dir / "inventory.json").unlink()            # a rebuild is what rewrites this
    assert cli.main(["rebuild", str(run_dir)]) == 0
    harness = make_harness(tmp_path)
    assert cli.main(["import-harness", str(harness), "--site", SITE, "--range", "192.0.2.0/24",
                     "--scanner-ip", "192.0.2.83",
                     "--started", "2026-11-12T14:50:00+05:30"]) == 0
    assert len(held) == 2 and held[0] == run_dir.name     # the second is the run the import opened
    assert isinstance(acquire(site_dir(tmp_path), shared=False), SiteLock)   # free again afterwards


def test_an_analyst_run_holds_the_site_while_the_model_answers(site, tmp_path, monkeypatch, capsys):
    """The analyst is the slow writer — a model call between reading a run and writing its notes — so
    it is the one a delete has the most room to race; the site stays locked across the call."""
    def fake(run, loaded_site, now):
        with pytest.raises(LockHeld):
            acquire(site_dir(tmp_path), shared=False)
        (run / "analyst.md").write_text("notes\n", encoding="utf-8")

    monkeypatch.setattr(cli.analyst, "run_analyst", fake)
    run_dir = _analysed_run(tmp_path)
    assert cli.main(["analyst", str(run_dir)]) == 0
    assert (run_dir / "analyst.md").is_file()


def test_a_run_holds_the_site_shared_for_its_whole_life_and_frees_it_afterwards(
        site, tmp_path, monkeypatch, capsys):
    approve(site)
    seen = []

    def mid_run(ctx):
        with acquire(ctx.run_dir.parent, shared=True):   # another reader still gets in …
            with pytest.raises(LockHeld):                # … a purge does not
                acquire(ctx.run_dir.parent, shared=False)
            seen.append("mid-run")

    stub_pipeline(monkeypatch, mid_run)
    d = site_dir(tmp_path)
    holder = acquire(d, shared=True)                     # an uncontended shared lock is no obstacle
    try:
        assert cli.main(run_args()) == 0
    finally:
        holder.release()
    assert seen == ["mid-run"]
    assert isinstance(acquire(d, shared=False), SiteLock)    # the run is over: a purge gets in


def test_a_run_that_dies_part_way_through_leaves_the_site_free_for_the_next_purge(
        site, tmp_path, monkeypatch, capsys):
    """The release is in a `finally`, so an engine that raises — like one that is killed — cannot
    strand its site behind a lock nobody is holding any more."""
    approve(site)

    def died(ctx):
        with pytest.raises(LockHeld):                # still held as the engine dies …
            acquire(site_dir(tmp_path), shared=False)
        raise RuntimeError("pipeline died")

    stub_pipeline(monkeypatch, died)
    d = site_dir(tmp_path)
    with pytest.raises(RuntimeError, match="pipeline died"):
        cli.main(run_args())
    assert isinstance(acquire(d, shared=False), SiteLock)
