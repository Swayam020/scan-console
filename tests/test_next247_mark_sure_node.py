"""NEXT 247 (pen 30 Nov, ui-2 kev-noscore SHOULD-1): deviceMark.sure for a device whose rows carry no score comes from the rows'
confirmation, not the score: a CONFIRMED unscored device draws a solid mark (map, Live and the legend's "not confirmed" count),
and the mark and model.wordSure always agree."""
import json

import test_ui_settings_static as sts
from test_noscore_words_everywhere_node import C, L, _m, dev

CASES = {
    "unscored_confirmed": dev([{"cvss": None, **C}]),
    "unscored_likely": dev([{"cvss": None, **L}]),
    "unscored_two_likely": dev([{"cvss": None, **L}, {"cvss": None, **L}]),
    "unscored_mixed": dev([{"cvss": None, **L}, {"cvss": None, **C}]),
    "high_confirmed": dev([{"cvss": 7.5, **C}]),
    "high_likely": dev([{"cvss": 7.5, **L}]),
    "high_likely_unscored_confirmed": dev([{"cvss": 7.5, **L}, {"cvss": None, **C}]),
    "finding": dev(findings=[{"severity": "medium"}]),
    "nothing": dev(),
}


@sts.needs_node
def test_an_unscored_device_is_sure_when_a_row_is_confirmed():
    out = _m("Object.fromEntries(Object.entries(" + json.dumps(CASES) + ").map(([k, v]) => [k, m.deviceMark(v)]))")
    assert out["unscored_confirmed"] == {"level": "unknown", "sure": True}
    assert out["unscored_mixed"] == {"level": "unknown", "sure": True}
    assert out["unscored_likely"] == {"level": "unknown", "sure": False}
    assert out["unscored_two_likely"] == {"level": "unknown", "sure": False}
    assert out["high_likely_unscored_confirmed"] == {"level": "high", "sure": False}   # the worst level is not confirmed
    assert out["nothing"] == {"level": "none", "sure": True}


@sts.needs_node
def test_the_mark_and_the_word_always_agree():
    out = _m("Object.fromEntries(Object.entries(" + json.dumps(CASES) + ").map(([k, v]) => [k, [m.deviceMark(v).sure, m.wordSure(v)]]))")
    assert all(mark == word for mark, word in out.values()), out
