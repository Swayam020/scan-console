"""Hint layer tests: local index only, no network, no nuclei run."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

import scanengine.vulnkb.hints as hints
from scanengine.vulnkb.store import VulnStore

INDEX = Path(__file__).resolve().parent / "fixtures" / "m5b" / "nuclei" / "cves.json"


@pytest.fixture
def store(tmp_path):
    s = VulnStore(tmp_path / "vulnkb.sqlite")
    s.initialize()
    yield s
    s.close()


def test_load_nuclei_index_fixture_and_lookup(store):
    assert hints.load_nuclei_cve_index(INDEX, store) == 1
    assert hints.hint_for("CVE-0000-0001", store) == "http/cves/0000/CVE-0000-0001.yaml"
    assert hints.hint_for("CVE-0000-0002", store) is None


def test_load_json_array_form(store, tmp_path):
    p = tmp_path / "cves.json"
    p.write_text('[{"ID": "CVE-0000-0005"}]')
    assert hints.load_nuclei_cve_index(p, store) == 1
    assert hints.hint_for("CVE-0000-0005", store) == "CVE-0000-0005"


def test_missing_index_is_ok(store, tmp_path):
    hints.load_nuclei_cve_index(INDEX, store)
    assert hints.load_nuclei_cve_index(tmp_path / "absent.json", store) == 0
    assert hints.hint_for("CVE-0000-0001", store) is not None   # untouched


def test_oversized_index_is_refused(store, tmp_path, monkeypatch):
    monkeypatch.setattr(hints, "HINT_INDEX_MAX_BYTES", 10)
    with pytest.raises(ValueError):
        hints.load_nuclei_cve_index(INDEX, store)


def test_hints_module_has_no_http_imports():
    tree = ast.parse(Path(hints.__file__).read_text())
    names = {a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
             for a in n.names} | {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not names & {"urllib", "urllib.request", "http", "socket", "subprocess", "https_get",
                        "scanengine.vulnkb.http"}



# fix wave 3 item 13: a top-level {...} object is refused and the hints are left untouched
def test_wave3_item13_a_top_level_object_is_refused(store, tmp_path):
    hints.load_nuclei_cve_index(INDEX, store)
    p = tmp_path / "cves.json"
    p.write_text('{\n  "templates": [{"ID": "CVE-0000-0009"}]\n}\n')
    with pytest.raises(ValueError, match="top-level JSON object"):
        hints.load_nuclei_cve_index(p, store)
    assert hints.hint_for("CVE-0000-0001", store) is not None   # untouched


def test_wave3_item13_a_one_line_object_without_a_cve_is_refused(store, tmp_path):
    hints.load_nuclei_cve_index(INDEX, store)
    p = tmp_path / "cves.json"
    p.write_text('{"templates": [{"ID": "CVE-0000-0009"}]}')
    with pytest.raises(ValueError):
        hints.load_nuclei_cve_index(p, store)
    assert hints.hint_for("CVE-0000-0001", store) is not None


def test_wave3_item13_one_line_jsonl_still_loads(store, tmp_path):
    p = tmp_path / "cves.json"
    p.write_text('{"ID": "CVE-0000-0007", "file_path": "http/cves/x.yaml"}\n')
    assert hints.load_nuclei_cve_index(p, store) == 1
