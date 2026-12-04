"""NEXT 270 step 1, the console side: the engine's role_likely reaches the analyst view only (feedview's role patch; LAN_PATCH
does not list it, so the LAN view keeps "Not identified yet": fails closed), and the real feed.js + model.js say "Likely …" with
its reason while v.role stays "unknown" (every group, count and filter as before). Synthetic addresses (192.0.2.x) only."""
import json
import subprocess

import pytest

import ui_fixture
from app.feedview import LAN_PATCH, lan_view
from node_timeout import NODE_TIMEOUT
from test_feedview_lan import _snap_of
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import UI

FEED = r"""
const [, , root, snapPath] = process.argv;
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
const { readFileSync } = await import('node:fs');
const { createFeed } = await import(root + '/feed.js');
const M = await import(root + '/model.js');
const f = createFeed({ snapshot: JSON.parse(readFileSync(snapPath, 'utf8')) });
console.log(JSON.stringify(Object.fromEntries([...f.state.devices.values()].map((v) => [v.id, [v.role, M.roleLabel(v), v.role_likely]]))));
"""
LIKELY = {"rule": "pc-nic", "label": "PC or laptop", "why": "its network card was made by a maker of PC and laptop network cards",
          "source": "IEEE OUI registry (the MAC's maker)"}


def _run(tmp_path):
    run_dir = ui_fixture.plant(tmp_path, "full")[0]
    inv = json.loads((run_dir / "inventory.json").read_text())
    probe = next(d for d in inv if not d.get("fragile"))
    probe.update(role="unknown", role_likely=LIKELY)
    other = next(d for d in inv if d is not probe and not d.get("fragile") and d.get("role") not in (None, "", "unknown"))
    other["role_likely"] = LIKELY                       # a stale guess on a device a rule named: never shown
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    return run_dir, probe["id"], other["id"], other["role"]


@needs_node
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_the_likely_role_reaches_the_analyst_view_only_and_reads_likely(tmp_path, lan):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    run_dir, probe, other, other_role = _run(tmp_path)
    snap = _snap_of(run_dir)
    if lan:
        snap = lan_view(snap)
        assert "role_likely" not in json.dumps(snap) and "role_likely" not in LAN_PATCH
    (tmp_path / "snap.json").write_text(json.dumps(snap))
    (tmp_path / "h.mjs").write_text(FEED)
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "h.mjs"), UI.as_uri(), str(tmp_path / "snap.json")], env=env,
                       capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    if lan:
        assert out[probe] == ["unknown", "Not identified yet", None]
    else:
        assert out[probe] == ["unknown", "Likely PC or laptop", {"label": LIKELY["label"], "why": LIKELY["why"]}]
    assert out[other][0] == other_role and out[other][2] is None and not out[other][1].startswith("Likely")


def test_the_drawer_and_the_scope_page_say_the_guess():
    frame = (UI / "frame.js").read_text()
    assert "${esc(model.guessWords(v.role_likely))}: ${esc(v.role_likely.why)}" in frame[frame.index("<dt>Type</dt>"):][:300]
    assert "!v.role_likely && v.vendor" in (UI / "pages" / "scope.js").read_text()
