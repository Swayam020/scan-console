from scanengine import baseline


def test_path_follows_the_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("SCAN_BASELINE_FILE", str(tmp_path / "known-context.md"))
    assert baseline.path() == tmp_path / "known-context.md"
    assert baseline.path(tmp_path / "other.md") == tmp_path / "other.md"


def test_appends_section_once_and_marks_end(tmp_path):
    f = tmp_path / "known-context.md"
    f.write_text("# Baseline\n")
    baseline.append_start("20261112_145000", "192.0.2.83", "192.0.2.0/24", "standard",
                          "2026-11-12T14:50:00+05:30", path=f)
    baseline.append_start("20261112_160000", "192.0.2.83", "192.0.2.0/24", "quick",
                          "2026-11-12T16:00:00+05:30", path=f)
    baseline.mark_end("20261112_145000", "2026-11-12T15:30:00+05:30", path=f)
    text = f.read_text()
    assert text.count(baseline.HEADING) == 1
    first = next(l for l in text.splitlines() if "20261112_145000" in l)
    assert "2026-11-12 14:50" in first and "finished 15:30" in first and "192.0.2.83" in first
    assert "finished" not in next(l for l in text.splitlines() if "20261112_160000" in l)
