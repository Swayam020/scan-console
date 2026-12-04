"""FIX 2, the UI's copy of the rule (pen ruling 30 Nov: a JS copy, one shared vectors file, no LAN-view path change).
app/static/ui/model.js versionNotExact runs in node over tests/fixtures/inexact_versions.json, the list the engine's
inexact_version is tested against; the two copies' alternatives are the same strings in the same order; portVersionNote gives
the drawer's line ("version not exact (…): not matched") only once the lookup ran and only for a port it could match; the
drawer's port row prints it. Synthetic data only."""
import ast
import json
import re
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "app" / "static" / "ui"
VECTORS = ROOT / "tests" / "fixtures" / "inexact_versions.json"

HARNESS = r"""
const [, , root, vectorsJson, portsJson] = process.argv;
globalThis.document = { querySelector: () => null };
const M = await import(root + '/model.js');
const V = JSON.parse(vectorsJson), PORT0 = JSON.parse(portsJson)[0];
// NEXT 278: one rule for both views, the server's not_exact_recorded (tests/test_next278_lan_notexact.py); FIX 2's row-on-port rule is gone
const ran = { shape: 'lan', not_exact_recorded: true, coverage: { vulns: { word: 'checked' } } }, notRan = { shape: 'lan', not_exact_recorded: true, coverage: { vulns: { word: 'not checked' } } };
const oldRun = { shape: 'lan', coverage: { vulns: { word: 'checked' } } };
console.log(JSON.stringify({
  inexact: V.inexact.map(([, v]) => M.versionNotExact(v)), exact: V.exact.map(([, v]) => M.versionNotExact(v)),
  odd: [null, undefined, '', 5].map((v) => M.versionNotExact(v)),
  notes: JSON.parse(portsJson).map((p) => [M.portVersionNote(p, ran), M.portVersionNote(p, notRan)]),
  // review 2462b4b4 MUST 1, now by the run (NEXT 278): a run looked up before FIX 2 has no flag, so no line whatever its rows;
  // a run with the flag says the line beside any non-vmsa row (its lookup never matches a not-exact port)
  old: [[{ port: 3306, cve: 'CVE-2021-0001' }], []].flatMap((rows) => [M.portVersionNote(PORT0, oldRun, { vulns: rows, possible: [] }),
                                                     M.portVersionNote(PORT0, ran, { vulns: rows, possible: [] })])
       .concat([M.portVersionNote(PORT0, ran, { vulns: [{ port: 22 }], possible: [{ port: 80 }] })]),
  // review SHOULD 1: linear at 64 KiB (the old alternative 8 took 8 s here)
  ms: ['1'.repeat(65536), '1.'.repeat(32768), '1a'.repeat(32768), '1 '.repeat(32768)].map((x) => { const t = Date.now(); M.versionNotExact(x); return Date.now() - t; }),
}));
"""

PORTS = [
    {"port": 3306, "product": "MariaDB 10.3.23 or earlier unauthorized", "version": "10.3.23 or earlier", "cpes": ["cpe:/a:mariadb:mariadb"]},
    {"port": 22, "product": "OpenSSH 9.6p1 Ubuntu 3ubuntu13.15", "version": "9.6p1 Ubuntu 3ubuntu13.15"},
    {"port": 445, "product": "", "version": "3.X - 4.X", "cpes": []},                 # nothing the lookup could match
    {"port": 80, "product": "Before Widget or earlier", "version": "1.0"},            # the product name never trips it
]


@needs_node
def test_the_ui_copy_agrees_with_every_vector_and_says_the_drawer_line(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    (tmp_path / "harness.mjs").write_text(HARNESS)
    vectors = json.loads(VECTORS.read_text())
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), UI.as_uri(), json.dumps(vectors), json.dumps(PORTS)],
                       env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["inexact"] == [True] * len(vectors["inexact"]), [v for v, ok in zip(vectors["inexact"], out["inexact"]) if not ok]
    assert out["exact"] == [False] * len(vectors["exact"]), [v for v, ok in zip(vectors["exact"], out["exact"]) if ok]
    assert out["odd"] == [False, False, False, False]
    assert out["notes"] == [["version not exact (10.3.23 or earlier): not matched", ""], ["", ""], ["", ""], ["", ""]]
    line = "version not exact (10.3.23 or earlier): not matched"
    assert out["old"] == ["", line, "", line, line]
    assert max(out["ms"]) < 1000, out["ms"]


def _py_alternatives():
    src = (ROOT / "scanengine" / "vulnkb" / "match_banner.py").read_text()
    body = src[src.index("_INEXACT = re.compile"):]
    tup = body[body.index("((") + 1:body.index(")), re.IGNORECASE | re.ASCII)")+1]
    return list(ast.literal_eval(tup))


def _js_alternatives():
    src = (UI / "model.js").read_text()
    body = src[src.index("const INEXACT = new RegExp(["):src.index("].join('|'), 'i');")]
    return re.findall(r"String\.raw`([^`]*)`", body)


def test_the_two_copies_are_the_same_alternatives_in_the_same_order():
    py, js = _py_alternatives(), _js_alternatives()
    assert len(py) == 7 and py == js                  # review 2462b4b4 SHOULD 3 (pen): the unspaced X-Y alternative dropped


def test_the_drawer_port_row_prints_the_note():
    frame = (UI / "frame.js").read_text()
    row = frame[frame.index('<table class="t dw-ports">'):]
    row = row[:row.index("</table>")]
    assert row.count("model.portVersionNote(p, feed.state, v)") == 1     # once per port (NIT), with the device (MUST 1)
