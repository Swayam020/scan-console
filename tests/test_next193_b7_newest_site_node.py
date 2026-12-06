"""NEXT 193 B7 (28 Nov rehearsal): a load with no ?site= after a scan ended (a second tab, or a load made while the run was live
whose URL kept no site) opened the first network by name that has a finished scan (frame.js boot: /api/sites lists sites in name
order), not the one just scanned. Now it opens the site whose newest shown run is the newest (run ids are start times,
YYYYMMDD_HHMMSS, newest first in each site). The slot's run, ?site= and a live run still come first (unchanged). The real boot
lines of app/static/ui/frame.js run in node over fake site lists."""
import json
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

FRAME = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "frame.js"
SHOWABLE = "  const showable = (s) => (s.runs || []).filter((r) => FINISHED.includes(r.state) || LIVE.includes(r.state));"
NEWEST = "  const newestShown = "

HARNESS = r"""
const [, , src, casesJson] = process.argv;
const FINISHED = ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'], LIVE = ['running', 'starting'];
const pick = new Function('FINISHED', 'LIVE', 'sites', `${src}\nreturn newestShown(sites);`);
const out = {};
for (const [name, sites] of Object.entries(JSON.parse(casesJson))) out[name] = pick(FINISHED, LIVE, sites)?.site ?? null;
console.log(JSON.stringify(out));
"""

R = lambda i, st="done": {"id": i, "state": st}
CASES = {
    "just scanned sorts last by name": [{"site": "alpha", "runs": [R("20261128_090000")]}, {"site": "zulu", "runs": [R("20261129_150000")]}],
    "newest first by name already": [{"site": "alpha", "runs": [R("20261129_150000")]}, {"site": "zulu", "runs": [R("20261128_090000")]}],
    "a newer unshowable run does not count": [{"site": "alpha", "runs": [R("20261128_090000")]},
                                              {"site": "zulu", "runs": [R("20261129_150000", "unreadable"), R("20261127_090000")]}],
    "a site with no runs is skipped": [{"site": "alpha", "runs": []}, {"site": "beta", "runs": [R("20261127_090000")]}],
    "no showable run anywhere": [{"site": "alpha", "runs": []}, {"site": "beta"}],
    "a tie keeps the first by name": [{"site": "alpha", "runs": [R("20261129_150000")]}, {"site": "zulu", "runs": [R("20261129_150000")]}],
}


def _cut() -> str:
    src = FRAME.read_text()
    assert src.count(SHOWABLE) == 1 and src.count(NEWEST) == 1
    i = src.index(NEWEST)
    return SHOWABLE + "\n" + src[i:src.index("\n", i)]


@needs_node
def test_next193_b7_a_load_without_a_site_opens_the_newest_scanned_network(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    path, env = NODE
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), _cut(), json.dumps(CASES)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out == {"just scanned sorts last by name": "zulu", "newest first by name already": "alpha",
                   "a newer unshowable run does not count": "alpha", "a site with no runs is skipped": "beta",
                   "no showable run anywhere": None, "a tie keeps the first by name": "alpha"}, out


def test_next193_b7_the_boot_order_is_kept_and_only_the_last_choice_changes():
    src = FRAME.read_text()
    assert ("boot.site = (slotRun && slotSite) || boot.sites.find((s) => s.site === want) || boot.sites.find((s) => (s.runs || []).some((r) => LIVE.includes(r.state)))\n"
            "    || newestShown(boot.sites) || boot.sites[0] || null;") in src
    assert "boot.sites.find((s) => showable(s).length)" not in src
