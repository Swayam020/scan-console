"""Swayam 29 Nov 17:2x on build 1: after the 17:09 scan finished, Overview (Home) still showed the 16:10 run; /api/sites was right.
Cause (reproduced on a copy of the two runs): frame.js read /api/sites once, at load; with an ended run on screen nothing polls, so a
run that starts or ends later never reached the open page. Now, while the shown run has ended, the frame reads /api/sites again
every NEWER_MS and moves to a newer run (live or ended): on the URL's ?site=, or on any site when the URL names none. A ?run= that
named an older run than the site's newest at load (a pick from History or Reports) stays; a held Stop, a stop line or a scan call
of this tab hold the page where it is; each newer run moves the page once."""
import json
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

FRAME = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "frame.js"
START = "const newerRun = (sites, siteId, curId) => {"

HARNESS = r"""
const [, , src, casesJson] = process.argv;
const FINISHED = ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'], LIVE = ['running', 'starting'];
const f = new Function('FINISHED', 'LIVE', `${src}\nreturn newerRun;`)(FINISHED, LIVE);
const out = {};
for (const [name, [sites, site, cur]] of Object.entries(JSON.parse(casesJson))) out[name] = f(sites, site, cur);
console.log(JSON.stringify(out));
"""

R = lambda i, st="done": {"id": i, "state": st}
OLD, NEW = "20261129_161024", "20261129_170935"
CASES = {
    "the newest finishes while Home is open": [[{"site": "net", "runs": [R(NEW), R(OLD)]}], None, OLD],
    "a newer run that is still live": [[{"site": "net", "runs": [R(NEW, "running"), R(OLD)]}], "net", OLD],
    "nothing newer": [[{"site": "net", "runs": [R(OLD)]}], "net", OLD],
    "a newer unreadable run does not count": [[{"site": "net", "runs": [R(NEW, "unreadable"), R(OLD)]}], "net", OLD],
    "another site's run, the URL names a site": [[{"site": "net", "runs": [R(OLD)]}, {"site": "lab", "runs": [R(NEW)]}], "net", OLD],
    "another site's run, the URL names none": [[{"site": "net", "runs": [R(OLD)]}, {"site": "lab", "runs": [R(NEW)]}], None, OLD],
    "the first run on a console with none shown": [[{"site": "net", "runs": [R(NEW)]}], None, ""],
    "an odd answer": [None, None, OLD],
}


def _cut() -> str:
    src = FRAME.read_text()
    assert src.count(START) == 1
    i = src.index(START)
    return src[i:src.index("\n};\n", i) + 3]


@needs_node
def test_a_newer_run_is_found_on_the_followed_site(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    path, env = NODE
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), _cut(), json.dumps(CASES)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out == {
        "the newest finishes while Home is open": {"site": "net", "id": NEW},
        "a newer run that is still live": {"site": "net", "id": NEW},
        "nothing newer": None,
        "a newer unreadable run does not count": None,
        "another site's run, the URL names a site": None,
        "another site's run, the URL names none": {"site": "lab", "id": NEW},
        "the first run on a console with none shown": {"site": "net", "id": NEW},
        "an odd answer": None,
    }, out


def test_the_watch_holds_for_stops_calls_and_old_picks_and_moves_once():
    src = FRAME.read_text()
    assert "const NEWER_MS = 5000;" in src
    assert "boot.newest = runs[0]?.id || '';" in src
    assert "const followsNewest = () => !Q.get('run') || Q.get('run') === boot.newest;" in src
    hold = "const newerHeld = () => !followsNewest() || feed.state.phase.live || following() || stopping() || stopFailed() || Boolean(tabCall())"
    assert hold in src and "|| [...document.querySelectorAll('.ui-stop [data-stop-line]')].some((l) => !l.hidden)\n" in src
    # review de47a4bb F3 (slot unread holds), F2 (the Scan page), F5 (an open Stop confirm), F7 (a hidden tab)
    assert "|| !slotRead({ lan: LAN }) || route === 'scan' || Boolean(document.querySelector('.ui-stop-pop:not([hidden])')) || document.hidden;" in src
    body = src[src.index("async function watchNewer() {"):src.index("setTimeout(watchNewer, NEWER_MS);\n}") + 40]
    assert body.index("if (!newerHeld()) {") < body.index("await getJSON('/api/sites')") < body.index("if (t && !newerHeld()) {")
    assert "const mark = `newer-run-opened:${t.site}/${t.id}`; if (sessionStorage.getItem(mark)) throw new Error('seen'); sessionStorage.setItem(mark, '1');" in body
    # no ?run=: the boot picks the live or newest run; F1: with no ?site= a bare /ui, so a live run on another site still wins (T06b)
    assert "const url = Q.get('site') ? `/ui?site=${encodeURIComponent(t.site)}${tab}` : `/ui${tab}`;" in body and "if (new URL(url, location.href).href.split('#')[0] === location.href.split('#')[0]) location.reload(); else location.assign(url);" in body
    assert "newerRun(Array.isArray(body) ? body : body?.sites, Q.get('site'), boot.run?.id || '')" in body
    assert src.rstrip().endswith("setTimeout(watchNewer, NEWER_MS);\nwindow.__draft.ready = true;")
