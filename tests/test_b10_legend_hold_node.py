"""NEXT 251 (pen 30 Nov, from review 8e19da78's NITs): under a held Stop the map legend's not-checked row said "(no version was read)"
while the device card said the Stop's words. The row's reason now follows the hold as the card does (unconfirmed.js whyNot: a
Stop's words first), then the lookup's own reason when it ran (model.noVersionWhy), else nothing. The real ncWhy line of pages/map.js
and the real whyNot run in node; the flow-2d legend is left as it is (it reads no hold: pen "only if a one-liner", kept design)."""
import json
import subprocess
from pathlib import Path

import pytest

from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
MAP = (UI / "pages" / "map.js").read_text()
UNC = (UI / "pages" / "unconfirmed.js").read_text()
MODEL = (UI / "model.js").read_text()


def _line(js, start):
    i = js.index(start)
    return js[i:js.index("\n", i)]


def _why(case):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    path, env = NODE
    src = f"""
const c = {json.dumps(case)};
const words = () => (c.held ? {{ why: c.held }} : null);
{_line(UNC, "export const whyNot = ").replace("export const", "const")}
const base = {{ matchingRan: () => c.ran, noVersionWhy: () => c.nv, uncheckedWhy: () => 'RUN WHY' }};
{_line(MODEL, "export const legendNoVersion = ").replace("export const", "const")}
const M = {{ ...base, legendNoVersion }}, feed = {{ state: {{}} }}, ctx = {{}}, by = {{ 'not-checked': c.n }};
{_line(MAP, "    const ncWhy = ")}
console.log(JSON.stringify(ncWhy));"""
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


NV, HELD = "no version was read", "not checked yet: the scan is being stopped"


@needs_node
@pytest.mark.parametrize("case, want", [
    ({"n": 2, "ran": True, "nv": NV}, NV),                                   # no hold: the lookup's own reason
    ({"n": 2, "ran": True, "nv": NV, "held": HELD}, HELD),                   # a held Stop: its words, as the card
    ({"n": 2, "ran": False, "nv": NV, "held": HELD}, HELD),                  # held, the lookup not run: still the Stop's words
    ({"n": 2, "ran": False, "nv": NV}, ""),                                  # no hold, not run: nothing (as before)
    ({"n": 0, "ran": True, "nv": NV, "held": HELD}, ""),                     # no not-checked row: nothing to say
], ids=["ran", "held", "held-not-ran", "not-ran", "no-row"])
def test_next251_the_legends_reason_follows_the_hold_as_the_card_does(case, want):
    assert _why(case) == want


def test_next251_the_card_and_the_legend_share_whynot():
    assert "import { whyNot } from './unconfirmed.js';" in MAP
    assert "else if (r.status === 'not-checked') probs = `<p class=\"steel\">Not checked: ${esc(whyNot(ctx, M.forDevice(M, v), s))}.</p>`;" in MAP
    assert "const ncWhy = by['not-checked'] ? whyNot(ctx, M.legendNoVersion(M), feed.state) : '';" in MAP
    assert "export const legendNoVersion = (m) => ({ ...m, uncheckedWhy: (st) => (m.matchingRan(st) ? m.noVersionWhy(st) : '') });" in MODEL
