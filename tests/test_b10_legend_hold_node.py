"""NEXT 251 (pen 30 Nov, from review 8e19da78's NITs): under a held Stop the map legend's not-checked row said "(no version was read)"
while the device card said the Stop's words. The row's reason now follows the hold as the card does (unconfirmed.js whyNot: a
Stop's words first), then the lookup's own reason when it ran (model.noVersionWhy), else nothing. The real ncWhy line of pages/map.js
and the real whyNot run in node; the flow-2d legend is left as it is (it reads no hold: pen "only if a one-liner", kept design)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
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
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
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


# pen 30 Nov (review bf133e77 SHOULD 1 + NIT 1): the internet card's row and Home's "not checked" line follow the hold too; here with
# the REAL unconfirmed.js (words / said / whyNot over a ctx), so a failed Stop proves WHY_UNCONF itself, not a stub's text
REAL = r"""
const [, , root, casesJson, lines] = process.argv;
globalThis.document = { querySelectorAll: () => [] };
const { whyNot, words, WHY_UNCONF, WHY_STOPPING, CHECKING_WHY } = await import(root + '/pages/unconfirmed.js');
const L = JSON.parse(lines), out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const ctx = { lan: c.lan, stopFailed: () => c.failed, stopping: () => c.stopping };
  const base = { matchingRan: () => true, noVersionWhy: () => 'no version was read', uncheckedWhy: () => 'RUN WHY', noVersionRead: () => c.nover };
  const legendNoVersion = new Function(L.model.replace('export const legendNoVersion = ', 'return '))();
  const M = { ...base, legendNoVersion }; ctx.model = M;
  const feed = { state: {} }, s = feed.state, by = { 'not-checked': 1 }, v = {};
  const run = (line, name) => new Function('whyNot', 'words', 'M', 'ctx', 'feed', 's', 'by', 'v', line + ` return ${name};`)(whyNot, words, M, ctx, feed, s, by, v);
  out[name] = { legend: run(L.map, 'ncWhy'), inet: run(L.inet, 'why'), home: run(`const h = ${L.home};`, 'h') };
}
out._ = { WHY_UNCONF, WHY_STOPPING, CHECKING_WHY };
console.log(JSON.stringify(out));
"""


@needs_node
def test_next251_the_legend_the_internet_card_and_home_say_the_real_stop_words(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    (tmp_path / "pages").mkdir()
    shutil.copy(UI / "pages" / "unconfirmed.js", tmp_path / "pages" / "unconfirmed.js")
    (tmp_path / "package.json").write_text('{"type": "module"}')
    (tmp_path / "harness.mjs").write_text(REAL)
    home = (UI / "pages" / "home.js").read_text()
    expr = "whyNot(ctx, ctx.model.legendNoVersion(ctx.model), feed.state)"
    assert f"not checked: ${{{expr}}}." in home and home.count("noVersionWhy(") == 0       # Home's line: the hold first, never bare
    lines = {"model": _line(MODEL, "export const legendNoVersion = ").strip().rstrip(";"),
             "map": _line(MAP, "    const ncWhy = ").strip(),
             "inet": _line((UI / "pages" / "inetcard.js").read_text(), "      const why = ").strip(), "home": expr}
    cases = {"failed": {"lan": True, "failed": True, "stopping": False, "nover": True},
             "failed, version not the reason": {"lan": True, "failed": True, "stopping": False, "nover": False},
             "stopping": {"lan": True, "failed": False, "stopping": True, "nover": True},
             "slot not read": {"lan": False, "failed": False, "stopping": False, "nover": True},
             "no hold": {"lan": True, "failed": False, "stopping": False, "nover": True},
             "no hold, version not the reason": {"lan": True, "failed": False, "stopping": False, "nover": False}}
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), tmp_path.as_uri(), json.dumps(cases), json.dumps(lines)],
                       env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1]); w = out.pop("_")
    assert w["WHY_UNCONF"] and w["WHY_STOPPING"] and w["CHECKING_WHY"]
    want = {"failed": w["WHY_UNCONF"], "stopping": w["WHY_STOPPING"], "slot not read": w["CHECKING_WHY"], "no hold": NV}
    for name, why in want.items():
        assert out[name] == {"legend": why, "inet": why, "home": why}, (name, out[name])
    assert out["failed, version not the reason"]["inet"] == w["WHY_UNCONF"]       # the internet card: the Stop's words as the device card
    assert out["no hold, version not the reason"]["inet"] == ""                 # no hold, not a no-version device: nothing (as before)
    assert all("RUN WHY" not in json.dumps(o) for o in out.values())            # never the run's own reason
