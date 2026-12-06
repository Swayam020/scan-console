"""pen 29 Nov (ui-4's report review, item C): a vulns step whose results are missing or unreadable reads "could not be read" on
the console, the same words as the feed's own area reason (feedview PLAIN_REASON), never "did not check"."""
import json
import subprocess
from pathlib import Path

import pytest

from app.feedview import PLAIN_REASON
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

MODEL = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "model.js"


@needs_node
def test_missing_or_unreadable_vulns_results_read_could_not_be_read():
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    states = [{"run": {"state": "done"}, "coverage": {"vulns": {"state": s}}} for s in ("missing", "unreadable", "skipped")]
    # review d94ffdd5 MUST 1: the LAN view's coverage carries only {word, reason} (feedview _lan_coverage), the reason word for word
    states += [{"run": {"state": "done"}, "coverage": {"vulns": {"word": "not checked in this scan", "reason": PLAIN_REASON[k]}}} for k in ("missing", "unreadable")]
    js = ("globalThis.document = { querySelector: () => null };"
          f"import('{MODEL.as_uri()}').then((m) => console.log(JSON.stringify({json.dumps(states)}.map(m.uncheckedWhy))));")
    path, env = NODE
    out = subprocess.run([path, "--input-type=module", "-e", js], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert out.returncode == 0, out.stderr
    missing, unreadable, skipped, lan_missing, lan_unreadable = json.loads(out.stdout)
    assert missing == unreadable == lan_missing == lan_unreadable == "the results of the check for known vulnerabilities could not be read"
    assert "could not be read" in PLAIN_REASON["missing"] and "could not be read" in PLAIN_REASON["unreadable"]   # the one word source
    assert skipped == "this scan did not check for known vulnerabilities"
