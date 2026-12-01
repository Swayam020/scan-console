"""NEXT 355 (pen ruling 1 Dec): the template set's version and install date, stamped in run.json and the report's method
section, with an age warning past 30 days in the report and the doctor. No refresh anywhere: a newer set is unvetted.

Sources (no network): the version is nuclei's own `.templates-config.json` (`nuclei-templates-version`), only while its
`nuclei-templates-directory` is this tree; the date is the mtime of the tree's `templates-checksum.txt`, which every
`nuclei -ut` rewrites ("installed on": no release date is kept locally, so the words never say released or published)."""
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from scanengine import doctor, report, webcarry
from scanengine.run import RunState, StageState

VERSION = "v10.5.3"
STARTED = "2026-11-12T14:50:00+05:30"
IST = timezone(timedelta(hours=5, minutes=30))


def plant_tree(root: Path, installed: datetime | None) -> Path:
    """A templates tree whose templates-checksum.txt was written at `installed` (None: no such file)."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "tech-detect.yaml").write_text("id: tech-detect\n", encoding="utf-8")
    if installed is not None:
        f = root / webcarry.TEMPLATES_CHECKSUM
        f.write_text("http/a.yaml:0123abcd\n", encoding="utf-8")
        ns = int(installed.timestamp() * 1_000_000_000)
        os.utime(f, ns=(ns, ns))
    return root


def plant_config(config_dir: Path, tree: Path | str, version=VERSION) -> Path:
    """nuclei's config folder (`$XDG_CONFIG_HOME/nuclei`) as `nuclei -ut` leaves it."""
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / ".templates-config.json").write_text(json.dumps(
        {"nuclei-templates-directory": str(tree), "nuclei-templates-version": version,
         "nuclei-latest-version": "v3.11.1"}), encoding="utf-8")
    return config_dir


# ---- the stamp -------------------------------------------------------------------------------------------------------

def test_the_stamp_reads_the_version_and_the_install_date(tmp_path):
    when = datetime(2026, 11, 1, 6, 0, tzinfo=timezone.utc)
    tree = plant_tree(tmp_path / "tpl", when)
    cfg = plant_config(tmp_path / "cfg" / "nuclei", tree)
    assert webcarry.templates_stamp(tree, cfg) == {"templates_version": VERSION,
                                                   "templates_installed": "2026-11-01T06:00:00+00:00"}


def test_the_stamp_reads_nucleis_config_under_xdg_config_home(tmp_path, monkeypatch):
    tree = plant_tree(tmp_path / "tpl", datetime(2026, 11, 1, tzinfo=timezone.utc))
    plant_config(tmp_path / "xdg" / "nuclei", tree)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert webcarry.templates_stamp(tree)["templates_version"] == VERSION


def test_a_hand_swapped_tree_never_borrows_the_configs_version(tmp_path):
    """The config names another directory (a tree copied in by hand, a site pointing elsewhere): its version is not this
    tree's, so the stamp says not recorded rather than a version that may be wrong."""
    tree = plant_tree(tmp_path / "tpl", datetime(2026, 11, 1, tzinfo=timezone.utc))
    other = plant_tree(tmp_path / "other", datetime(2026, 11, 1, tzinfo=timezone.utc))
    cfg = plant_config(tmp_path / "cfg" / "nuclei", other)
    got = webcarry.templates_stamp(tree, cfg)
    assert got["templates_version"] is None and got["templates_installed"] is not None


def test_a_symlinked_tree_is_the_same_tree(tmp_path):
    tree = plant_tree(tmp_path / "real", datetime(2026, 11, 1, tzinfo=timezone.utc))
    link = tmp_path / "link"
    link.symlink_to(tree)
    cfg = plant_config(tmp_path / "cfg" / "nuclei", tree)
    assert webcarry.templates_stamp(link, cfg)["templates_version"] == VERSION


@pytest.mark.parametrize("version", ["", 10, None, "v10.5.3<script>", "x" * 40, "latest", "v10.5.3 "])
def test_a_version_that_is_not_a_plain_version_is_not_recorded(tmp_path, version):
    tree = plant_tree(tmp_path / "tpl", datetime(2026, 11, 1, tzinfo=timezone.utc))
    cfg = plant_config(tmp_path / "cfg" / "nuclei", tree, version=version)
    assert webcarry.templates_stamp(tree, cfg)["templates_version"] is None


@pytest.mark.parametrize("text", ["{not json", "[]", '{"nuclei-templates-directory": 5}'])
def test_an_unreadable_config_is_not_recorded(tmp_path, text):
    tree = plant_tree(tmp_path / "tpl", datetime(2026, 11, 1, tzinfo=timezone.utc))
    cfg = tmp_path / "cfg" / "nuclei"
    cfg.mkdir(parents=True)
    (cfg / ".templates-config.json").write_text(text, encoding="utf-8")
    assert webcarry.templates_stamp(tree, cfg)["templates_version"] is None


def test_no_checksum_file_no_config_no_tree(tmp_path):
    tree = plant_tree(tmp_path / "tpl", None)
    assert webcarry.templates_stamp(tree, tmp_path / "none") == {"templates_version": None,
                                                                 "templates_installed": None}
    assert webcarry.templates_stamp(None, tmp_path / "none") == {"templates_version": None,
                                                                 "templates_installed": None}


# ---- run.json: the web stage's counts, outside the carry key ---------------------------------------------------------

def test_the_web_stage_records_the_stamp_in_its_counts(tmp_path, monkeypatch):
    from test_web_incremental import ctx_for, player, setup
    from test_webcarry import hx
    from scanengine.stages import web
    run_dir = setup(tmp_path, base=False)
    ctx = ctx_for(run_dir, player(run_dir, [hx()]))
    when = datetime(2026, 11, 2, 3, 4, 5, tzinfo=timezone.utc)
    f = Path(ctx.templates_dir) / webcarry.TEMPLATES_CHECKSUM
    ns = int(when.timestamp() * 1_000_000_000)
    os.utime(f, ns=(ns, ns))
    plant_config(tmp_path / "xdg" / "nuclei", ctx.templates_dir)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    counts = web.run(ctx).counts
    assert counts["templates_version"] == VERSION
    assert counts["templates_installed"] == "2026-11-02T03:04:05+00:00"


def test_a_stamp_only_change_keeps_the_baseline(tmp_path):
    """Same templates_sha256, another version or install date (a re-install of the same set): the stamp is not part of
    the carry key, so the earlier run is still the baseline."""
    from test_webcarry import NUCLEI, SCOPE, TPL, current, hx, make_run
    from scanengine.nuclei_pass_a import PASS_A_RULE
    from scanengine.nuclei_pass_b import PASS_B_AS_RULE
    make_run(tmp_path, "20261113_100000", httpx=[hx()],
             web_counts={"findings": 0, "pass_a_rule": PASS_A_RULE, "pass_b_rule": PASS_B_AS_RULE,
                         "templates_version": "v10.5.2", "templates_installed": "2026-10-01T00:00:00+00:00"} | TPL)
    now = TPL | {"templates_version": VERSION, "templates_installed": "2026-11-12T00:00:00+00:00"}
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, now,
                                       scope_sha256=SCOPE)
    assert why is None and base is not None


# ---- the report's method section -------------------------------------------------------------------------------------

def run_with(web_counts: dict | None, started: str = STARTED, web_state: str = "done") -> RunState:
    stages = {"discover": StageState(state="done"), "analyse": StageState(state="done")}
    if web_counts is not None:
        stages["web"] = StageState(state=web_state, counts=web_counts)
    return RunState(id="20261112_145000", range="192.0.2.0/29", profile="standard", started=started,
                    scanner_ip="192.0.2.6", privileged=False, stages=stages)


def web_counts(version=VERSION, installed=None):
    counts = {"findings": 0, "pass_a_templates_selected": 12, "templates_sha256": "a" * 64}
    if version is not None:
        counts["templates_version"] = version
    if installed is not None:
        counts["templates_installed"] = installed
    return counts


def tline(run) -> dict | None:
    return report._method(run, [], None, None)["templates"]


def test_the_method_line_names_version_install_date_and_age():
    got = tline(run_with(web_counts(installed="2026-11-01T06:00:00+00:00")))
    assert got["line"] == "Web check templates: v10.5.3, installed 1 Nov 2026 (11 days before this run)."
    assert got["warning"] is None


def test_one_day_is_singular():
    got = tline(run_with(web_counts(installed="2026-11-11T06:00:00+00:00")))
    assert got["line"].endswith("installed 11 Nov 2026 (1 day before this run).")


@pytest.mark.parametrize("installed", ["2026-11-12T06:00:00+00:00",      # earlier the same day
                                       "2026-11-12T10:00:00+00:00"])     # after the start (installed mid-run)
def test_never_a_zero_day_age(installed):
    got = tline(run_with(web_counts(installed=installed)))
    assert got["line"] == "Web check templates: v10.5.3, installed 12 Nov 2026 (the day of this run)."
    assert "0 day" not in got["line"]


def test_the_install_date_is_the_runs_own_zone():
    """23:00 UTC on 11 Nov is 12 Nov in the run's zone (+05:30): the date printed is the one the run's clock read."""
    got = tline(run_with(web_counts(installed="2026-11-11T23:00:00+00:00")))
    assert "installed 12 Nov 2026" in got["line"]


def test_thirty_days_is_not_old_thirty_one_is():
    started = datetime(2026, 11, 12, 14, 50, tzinfo=IST)
    at30 = (started - timedelta(days=30, hours=1)).astimezone(timezone.utc).isoformat(timespec="seconds")
    at31 = (started - timedelta(days=31, hours=1)).astimezone(timezone.utc).isoformat(timespec="seconds")
    assert tline(run_with(web_counts(installed=at30)))["warning"] is None
    got = tline(run_with(web_counts(installed=at31)))
    assert got["warning"] == ("The web check templates were installed 31 days before this run, so checks for flaws "
                              "published after that date were not included.")


def test_the_threshold_is_the_doctors():
    assert report.TEMPLATES_MAX_AGE_DAYS == doctor.TEMPLATES_MAX_AGE_DAYS == 30


def test_a_version_without_a_date_prints_what_it_has():
    got = tline(run_with(web_counts(installed=None)))
    assert got == {"line": "Web check templates: v10.5.3, install date not recorded.", "warning": None}


def test_a_date_without_a_version_prints_what_it_has():
    got = tline(run_with(web_counts(version=None, installed="2026-11-01T06:00:00+00:00")))
    assert got["line"] == "Web check templates: version not recorded, installed 1 Nov 2026 (11 days before this run)."


def test_neither_recorded_says_so():
    """A run that ran nuclei before NEXT 355 (or with neither source on the host)."""
    got = tline(run_with(web_counts(version=None)))
    assert got == {"line": "Web check templates: version and install date not recorded for this run.",
                   "warning": None}


def test_a_start_time_that_cannot_be_read_gives_the_date_without_an_age():
    got = tline(run_with(web_counts(installed="2026-11-01T06:00:00+00:00"), started="12 Nov 2026, 14:50"))
    assert got["line"] == "Web check templates: v10.5.3, installed 1 Nov 2026."
    assert got["warning"] is None


@pytest.mark.parametrize("bad", ["yesterday", 5, "2026-13-01T00:00:00+00:00", "2026-11-01T06:00:00"])
def test_an_unreadable_or_zoneless_install_date_is_not_recorded(bad):
    got = tline(run_with(web_counts(installed=bad)))
    assert got["line"] == "Web check templates: v10.5.3, install date not recorded."


def test_a_version_in_run_json_that_is_not_plain_is_not_printed():
    got = tline(run_with(web_counts(version="<b>v1</b>", installed=None)))
    assert got["line"] == "Web check templates: version and install date not recorded for this run."


@pytest.mark.parametrize("counts", [None, {"findings": 0}])      # no web stage; a web stage that never reached nuclei
def test_no_line_when_the_run_used_no_template_set(counts):
    assert tline(run_with(counts)) is None


def test_the_words_never_say_released():
    for installed in ("2026-11-01T06:00:00+00:00", "2026-09-01T06:00:00+00:00"):
        got = tline(run_with(web_counts(installed=installed)))
        assert "released" not in got["line"] and "published" not in got["line"]


def test_the_method_page_prints_the_line_and_the_warning(tmp_path):
    from test_next168_r4_hv import _sec, _text
    from test_report_context import NOW, SITE, STAGES, make_site, plant, run_files
    from scanengine.report import build_context, render_main
    from scanengine.site import load_site
    make_site(tmp_path)
    stages = dict(STAGES) | {"web": StageState(state="done", counts=web_counts(installed="2026-09-01T06:00:00+00:00"))}
    run_dir = plant(tmp_path, stages=stages, artefacts=run_files({}))
    text = _text(_sec(render_main(build_context(run_dir, load_site(SITE, root=tmp_path), NOW)), "method"))
    assert "Web check templates: v10.5.3, installed 1 Sep 2026 (72 days before this run)." in text
    assert ("The web check templates were installed 72 days before this run, so checks for flaws published after "
            "that date were not included.") in text


# ---- the doctor ------------------------------------------------------------------------------------------------------

NOW = datetime(2026, 11, 15, 9, 0, tzinfo=timezone(timedelta(hours=1)))


def tcheck(tmp_path, monkeypatch, installed, *, config=True, yaml_age_days=0):
    tree = plant_tree(tmp_path / "tpl", installed)
    then = int((NOW - timedelta(days=yaml_age_days)).timestamp() * 1_000_000_000)
    os.utime(tree / "tech-detect.yaml", ns=(then, then))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    if config:
        plant_config(tmp_path / "xdg" / "nuclei", tree)

    class S:
        nuclei_templates = tree
    return doctor._templates_check(S, NOW)


def test_doctor_names_version_and_install_age(tmp_path, monkeypatch):
    got = tcheck(tmp_path, monkeypatch, NOW - timedelta(days=3))
    assert (got.ok, got.blocking) == (True, False)
    assert got.detail == f"{tmp_path / 'tpl'}: 1 templates, v10.5.3, installed 3 days ago"


def test_doctor_old_set_warns_with_the_bump_and_blocks_nothing(tmp_path, monkeypatch):
    got = tcheck(tmp_path, monkeypatch, NOW - timedelta(days=45))
    assert (got.ok, got.blocking) == (False, False)
    assert got.detail == ("nuclei templates v10.5.3 installed 45 days ago (over 30): flaws published since are "
                          "not checked")
    assert got.fix == "run the reviewed template bump (docs/ops/template-bump.md)"


def test_doctor_age_comes_from_the_checksum_file_not_the_newest_template(tmp_path, monkeypatch):
    """A template touched today (an edit by hand) does not make a 45-day-old set new; nor does an old yaml mtime make a
    fresh install old."""
    assert tcheck(tmp_path / "a", monkeypatch, NOW - timedelta(days=45), yaml_age_days=0).ok is False
    assert tcheck(tmp_path / "b", monkeypatch, NOW - timedelta(days=1), yaml_age_days=90).ok is True


def test_doctor_missing_checksum_is_an_unknown_age_warning(tmp_path, monkeypatch):
    got = tcheck(tmp_path, monkeypatch, None)
    assert (got.ok, got.blocking) == (False, False)
    assert got.detail == ("nuclei templates v10.5.3: install date not recorded (templates-checksum.txt missing or not "
                          "readable), so their age is unknown")
    assert got.fix == "run the reviewed template bump (docs/ops/template-bump.md)"


def test_doctor_without_a_version_says_so(tmp_path, monkeypatch):
    got = tcheck(tmp_path, monkeypatch, NOW - timedelta(days=45), config=False)
    assert got.detail.startswith("nuclei templates (version not recorded) installed 45 days ago")


def test_doctor_same_day_install_is_today(tmp_path, monkeypatch):
    got = tcheck(tmp_path, monkeypatch, NOW - timedelta(hours=2))
    assert got.detail.endswith("v10.5.3, installed today")


# ---- the runbook -----------------------------------------------------------------------------------------------------

def test_the_bump_runbook_holds_the_pens_steps():
    text = (Path(__file__).resolve().parents[1] / "docs" / "ops" / "template-bump.md").read_text(encoding="utf-8").lower()
    for must in ("nuclei -ut -ud", "never during a scan", "# walked", "# end", "45%", "50%", "swap by hand"):
        assert must in text, must


# ---- fix round 1 (critical-reviewer e40599bc) -----------------------------------------------------------------------

class _Site:
    """Only what _templates_line reads from a site: its zone."""
    def __init__(self, tz):
        self._tz = tz

    def tz(self):
        return self._tz


def test_s2_with_a_site_the_date_and_days_are_in_the_sites_zone():
    """The report prints the run's start in the site's zone; the install date and its day count follow it. 20:00 UTC on
    11 Nov is 12 Nov in the scanner's +05:30 but still 11 Nov in a UTC site, a day before the run's 12 Nov."""
    run = run_with(web_counts(installed="2026-11-11T20:00:00+00:00"))
    assert report._templates_line(run)["line"].endswith("installed 12 Nov 2026 (the day of this run).")
    got = report._templates_line(run, _Site(timezone.utc))
    assert got["line"] == "Web check templates: v10.5.3, installed 11 Nov 2026 (1 day before this run)."
    assert report._method(run, [], None, None)["templates"] == report._templates_line(run)


def test_s3_doctor_counts_calendar_days_in_the_hosts_zone(tmp_path, monkeypatch):
    """Installed at 23:00 yesterday (the doctor's clock), read at 09:00: one day ago, not today."""
    yesterday_23 = NOW.replace(hour=23) - timedelta(days=1)
    assert tcheck(tmp_path, monkeypatch, yesterday_23).detail.endswith("v10.5.3, installed 1 day ago")


def test_s3_doctor_and_report_agree_at_the_edge(tmp_path, monkeypatch):
    """31 calendar days but under 31 x 24 h: both say over 30."""
    when = NOW.replace(hour=23) - timedelta(days=31)
    got = tcheck(tmp_path, monkeypatch, when)
    assert got.ok is False and "installed 31 days ago" in got.detail


def test_n2_the_stamp_is_not_a_stage_table_row():
    from scanengine.run import COUNTS_NOT_SHOWN
    assert {"templates_version", "templates_installed"} <= set(COUNTS_NOT_SHOWN)


def test_n3_an_unreadable_checksum_file_reads_as_not_readable(tmp_path, monkeypatch):
    got = tcheck(tmp_path, monkeypatch, None)
    assert "templates-checksum.txt missing or not readable" in got.detail


def test_runbook_restores_the_config_on_abort_and_prewarms_the_live_list():
    text = (Path(__file__).resolve().parents[1] / "docs" / "ops" / "template-bump.md").read_text(encoding="utf-8")
    for must in (".templates-config.json.before-bump", "restore", "`mv`", "never `cp", "pre-warm",
                 "the template safety lists cannot be read", "# safety"):
        assert must in text, must


# ---- fix round 2 (critical-reviewer r1 ecbb3c28) --------------------------------------------------------------------

def test_new1_the_annex_names_the_template_set(tmp_path):
    """The stamp is hidden from the stage tables (COUNTS_NOT_SHOWN), so Appendix J prints the method line once."""
    from test_next168_r4_hv import _sec, _text
    from test_report_context import NOW, SITE, STAGES, make_site, plant, run_files
    from scanengine.report import build_context, render_annex
    from scanengine.site import load_site
    make_site(tmp_path)
    stages = dict(STAGES) | {"web": StageState(state="done", counts=web_counts(installed="2026-09-01T06:00:00+00:00"))}
    run_dir = plant(tmp_path, stages=stages, artefacts=run_files({}))
    text = _text(_sec(render_annex(build_context(run_dir, load_site(SITE, root=tmp_path), NOW)), "annex-j"))
    assert "Web check templates: v10.5.3, installed 1 Sep 2026 (72 days before this run)." in text
    assert "templates_version=" not in text and "templates_installed=" not in text


def test_new2_method_passes_the_site_to_the_template_line(tmp_path):
    from test_report_context import SITE, make_site
    from scanengine.site import load_site
    make_site(tmp_path, tz="UTC")
    run = run_with(web_counts(installed="2026-11-11T20:00:00+00:00"))
    got = report._method(run, [], load_site(SITE, root=tmp_path), None)["templates"]
    assert got["line"].endswith("installed 11 Nov 2026 (1 day before this run).")


def test_new3_a_checksum_file_whose_time_cannot_be_read_is_not_recorded(tmp_path, monkeypatch):
    """The file is there but its time is no date (a stat that fails, a time out of range): the stamp has no install date
    and the doctor says 'missing or not readable', not 'missing'."""
    tree = plant_tree(tmp_path / "tpl", datetime(2026, 11, 1, tzinfo=timezone.utc))

    class Broken(datetime):
        @classmethod
        def fromtimestamp(cls, *a, **k):
            raise OverflowError("timestamp out of range")
    monkeypatch.setattr(webcarry, "datetime", Broken)
    assert (tree / webcarry.TEMPLATES_CHECKSUM).is_file()
    assert webcarry.templates_stamp(tree, tmp_path / "none")["templates_installed"] is None

    class S:
        nuclei_templates = tree
    got = doctor._templates_check(S, NOW)
    assert (got.ok, got.blocking) == (False, False) and "missing or not readable" in got.detail


def test_runbook_r2_prewarm_runs_as_the_scanning_user():
    text = (Path(__file__).resolve().parents[1] / "docs" / "ops" / "template-bump.md").read_text(encoding="utf-8")
    assert "as the same user, with the same HOME and XDG_CACHE_HOME, that runs scans" in text
