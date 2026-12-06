"""Sweep 2 #31 (28 Nov): the Live stage strip broke "Remote sign-in" after its hyphen ("Remote sign- / in") when its grid
columns were narrow (10 steps at about 1220-1260 wide, 12 steps at 1440). A hyphenated word in a step label is wrapped in
a nowrap span; the strip's status-line styles are child-only so they never reach that span."""
import json
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
import test_ui_settings_static as sts

ATLAS = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "dash" / "atlas"
LINE = ("<b>${esc(short).replace(/\\S+-\\S+/g, (w) => `<span class=\"at-nw\">${w}</span>`)}</b><i></i><span>${esc(word)}</span></li>`;")


def test_a_hyphenated_step_word_is_kept_whole():
    js = (ATLAS / "main.js").read_text()
    assert js.count(LINE) == 1
    css = (ATLAS / "style.css").read_text()
    assert ".at-st b .at-nw { white-space: nowrap; }" in css
    # the status line's rules reach only the li's own span, not one inside the label (that made "sign-in" a grey second line)
    assert ".at-st > span { display: block;" in css and ".at-st.running > span { color: var(--steel); }" in css
    assert ".at-st span" not in css and ".at-st.running span" not in css


@sts.needs_node
def test_the_label_replace_wraps_only_hyphenated_words_and_keeps_escaping():
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    js = (ATLAS / "main.js").read_text()
    start = js.index("esc(short).replace(") + len("esc(short)")
    expr = js[start:js.index("}</b>", start)]
    prog = ("const esc = (s) => String(s).replace(/[&<>\"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;' })[c]);"
            f"console.log(JSON.stringify(['Remote sign-in', 'Find devices', 'A <b>x-y</b>', 'Known CVEs'].map((s) => esc(s){expr})));")
    path, env = sts.NODE
    r = subprocess.run([path, "-e", prog], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == ['Remote <span class="at-nw">sign-in</span>', "Find devices",
                                    'A <span class="at-nw">&lt;b&gt;x-y&lt;/b&gt;</span>', "Known CVEs"]
