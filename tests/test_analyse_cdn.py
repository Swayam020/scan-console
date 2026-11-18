"""The CDN table's own errors travel with the run's findings.

analyse() used to call cdn.load inline and drop the returned Table's `errors`, so a config/cdn.yml
entry the table refused (a name with no evidence, a bad glob) vanished: the run looked clean. Now
the errors go into findings.json beside the rule errors and a count into what analyse returns."""
import json
import shutil
from pathlib import Path

from helpers import make_scope
from scanengine.analyse import analyse

REPO = Path(__file__).resolve().parents[1]


def config_dir(tmp_path, cdn_text):
    """A site config dir: the repo's rules plus the cdn.yml under test."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    shutil.copy(REPO / "config" / "rules.yml", cfg / "rules.yml")
    (cfg / "cdn.yml").write_text(cdn_text, encoding="utf-8")
    return cfg


def run_it(tmp_path, cdn_text):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    result = analyse(run_dir, config_dir(tmp_path, cdn_text),
                     make_scope(["192.0.2.0/24"]), {}, "192.0.2.0/24", "standard")
    return run_dir, result


def test_an_entry_with_no_evidence_is_published_not_dropped(tmp_path):
    # an entry naming a CDN but carrying no evidence key: cdn.load refuses it, and the refusal
    # has to reach the run record, not disappear with the inline call
    run_dir, result = run_it(tmp_path, "cdns:\n  - name: cloudflare\n")
    written = json.loads((run_dir / "findings.json").read_text())
    assert len(written["cdn_errors"]) == 1
    assert "cloudflare" in written["cdn_errors"][0]
    assert result["cdn_errors"] == 1


def test_a_valid_table_reports_no_errors(tmp_path):
    run_dir, result = run_it(
        tmp_path, "cdns:\n  - name: cloudflare\n    server: [cloudflare]\n")
    written = json.loads((run_dir / "findings.json").read_text())
    assert written["cdn_errors"] == []
    assert result["cdn_errors"] == 0
