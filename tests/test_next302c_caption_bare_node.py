"""NEXT 302c (pen 1 Dec ~03:0x, from ui-3's R2 review). (1) 302 adds labels from an earlier scan, so the one "Partially identified"
caption names that source too: "Type read from the network card's maker, its open ports or an earlier scan, not confirmed" (model.js
GUESS_CAPTION; the key's dashed-area row says the same; ui-3's report twin pins against model.js). (2) model.js bare(), which drops a
label's brackets for a group name, was quadratic on many "(" (safety-reviewer: 8.6 s on 32k): it now cuts the label to 120
characters first and drops only innermost (...) groups. Run in node from the shipped model.js. No addresses."""
import json

from test_next299_partly_identified_node import KEY, MODEL, UI
from test_uip_a3_one_stop_source_node import _node

CAPTION = "Type read from the network card's maker, its open ports or an earlier scan, not confirmed"
OLD = "Type read from the network card's maker or open ports, not confirmed"


def _short(labels, js=False):
    """guessShort/guessOne of each label, and the ms each took; js=True: the labels are JS expressions built in node (argv limit)."""
    arr = "[" + ", ".join(labels) + "]" if js else json.dumps(labels)
    src = f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
(async () => {{
const m = await import({json.dumps(MODEL.as_uri())});
const out = []; for (const k of {arr}) {{ const t = Date.now(); const s = m.guessShort(k); const o = m.guessOne(k); out.push([s, o, Date.now() - t]); }}
console.log(JSON.stringify({{ cap: m.GUESS_CAPTION, out }}));
}})();"""
    return _node(src)


def test_the_caption_names_the_earlier_scan_too():
    assert _short([])["cap"] == CAPTION


def test_the_key_row_says_the_same_caption():
    js = KEY.read_text()
    assert f"Dashed area: partially identified. {CAPTION}." in js


def test_the_old_caption_is_gone_from_the_shipped_ui():
    for p in UI.rglob("*.js"):
        assert OLD not in p.read_text(), p


def test_bare_is_fast_on_32k_open_brackets_and_on_unclosed_nesting():
    labels = ["'('.repeat(32000)", "'x ('.repeat(20000)", "'('.repeat(16000) + ')'.repeat(16000)", "'a('.repeat(30000) + ')'"]
    for s, o, ms in _short(labels, js=True)["out"]:
        assert ms < 250, ms
        assert len(s) <= 120 and len(o) <= 120


def test_bare_still_names_a_label_without_its_brackets():
    out = _short(["Router, firewall or DNS appliance (DNS answered)", "Windows Hyper-V host", "Camera (RTSP) or recorder (NVR)",
                  "Google Cast device (Chromecast, TV or speaker)", "Network equipment or IP phone (switch, router, access point or desk phone)"])["out"]
    assert [s for s, _, _ in out] == ["Router, firewall or DNS appliance", "Windows Hyper-V host", "Camera or recorder",
                                      "Google Cast device", "Network gear"]


def test_bare_cuts_a_long_label_to_120_characters_first():
    (s, o, _), = _short(["W" * 300])["out"]
    assert s == o == "W" * 120
