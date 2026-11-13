from scanengine import baseline


def test_path_follows_the_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("SCAN_BASELINE_FILE", str(tmp_path / "known-context.md"))
    assert baseline.path() == tmp_path / "known-context.md"
    assert baseline.path(tmp_path / "other.md") == tmp_path / "other.md"


def test_path_has_no_hard_coded_default(tmp_path, monkeypatch):
    monkeypatch.delenv("SCAN_BASELINE_FILE", raising=False)
    assert baseline.path() is None                       # the site decides, not this module
    assert not hasattr(baseline, "DEFAULT")
    assert baseline.path(tmp_path / "known-context.md") == tmp_path / "known-context.md"


def test_appends_section_once_and_marks_end(tmp_path):
    f = tmp_path / "known-context.md"
    f.write_text("# Baseline\n")
    baseline.append_start("20261112_145000", "192.0.2.83", "192.0.2.0/24", "standard",
                          "2026-11-12T14:50:00+05:30", path=f, tz_label="IST", site="example")
    baseline.append_start("20261112_160000", "192.0.2.83", "192.0.2.0/24", "quick",
                          "2026-11-12T16:00:00+05:30", path=f, tz_label="IST")
    baseline.mark_end("20261112_145000", "2026-11-12T15:30:00+05:30", path=f)
    text = f.read_text()
    assert text.count(baseline.HEADING) == 1
    first = next(l for l in text.splitlines() if "20261112_145000" in l)
    assert "2026-11-12 14:50" in first and "finished 15:30" in first and "192.0.2.83" in first
    assert "finished" not in next(l for l in text.splitlines() if "20261112_160000" in l)


def test_the_line_carries_the_given_tz_label_and_site(tmp_path):
    f = tmp_path / "known-context.md"
    baseline.append_start("20261112_145000", "192.0.2.83", "198.51.100.0/24", "quick",
                          "2026-11-12T14:50:00+00:00", path=f, tz_label="UTC", site="acme")
    line = next(l for l in f.read_text().splitlines() if "run 20261112_145000" in l)
    assert line.startswith("- 2026-11-12 14:50 UTC · site acme · run 20261112_145000")
    assert line.endswith(" · source 192.0.2.83 · 198.51.100.0/24 · profile quick")


def test_no_resolvable_path_writes_no_file_and_is_not_an_error(tmp_path, monkeypatch):
    monkeypatch.delenv("SCAN_BASELINE_FILE", raising=False)
    baseline.append_start("20261112_145000", "192.0.2.83", "192.0.2.0/24", "quick",
                          "2026-11-12T14:50:00+05:30", tz_label="IST", site="example")
    baseline.mark_end("20261112_145000", "2026-11-12T15:30:00+05:30")
    assert list(tmp_path.iterdir()) == []


def test_append_start_writes_optional_notes_as_indented_lines(tmp_path):
    f = tmp_path / "known-context.md"
    baseline.append_start("20261112_145000", "192.0.2.83", "192.0.2.0/24", "standard",
                          "2026-11-12T14:50:00+05:30", path=f, tz_label="IST", site="example",
                          notes=[baseline.SMB_ANON_NOTE])
    lines = f.read_text().splitlines()
    window = next(l for l in lines if "run 20261112_145000 " in l)
    assert window.endswith(" · profile standard")
    assert "anonymous" not in window.lower()
    note = next(l for l in lines if "anonymous" in l.lower())
    assert note.startswith("  ")
    assert "NetExec" in note and "SMB" in note
    # mark_end still lands on the window line, not on the note
    baseline.mark_end("20261112_145000", "2026-11-12T15:30:00+05:30", path=f)
    lines = f.read_text().splitlines()
    window = next(l for l in lines if "run 20261112_145000 " in l)
    assert "finished 15:30" in window
    note = next(l for l in lines if "anonymous" in l.lower())
    assert "finished" not in note
