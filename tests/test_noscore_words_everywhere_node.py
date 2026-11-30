"""Pen 30 Nov (after eaae1c67), from review b34060f7 SHOULD-1/-2 and 6ec40c33 NIT-1:
(1) a device whose rows carry no score was always "not confirmed" (deviceMark gave sure:false for 'unknown'), even with a CONFIRMED
    row: the WORD now comes from the rows (model.wordSure); since NEXT 247 deviceMark.sure does too, so the marks agree.
(2) "Low" (or any level) beside "Known exploited" when every known-exploited row is unscored reads as an exploited flaw at that level:
    the tag says "Known exploited, no score" (model.kevNoScore), on the map card and its tip, Fix first (Home, the dashboard rail, the
    Fix page) and both Patching pages, as Live's feed line ("known exploited, no score").
(3) Home's level counts and its bar's label name the matches with no score too ("1 high · 2 no score")."""
import json

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

MODEL = UI / "model.js"
FRAME, HOME, MAP, SCENE, PATCH, FIX, PLAN, DEVS, CHANGES = (
    (UI / f).read_text() for f in ("frame.js", "pages/home.js", "pages/map.js", "dash/atlas/scene.js", "pages/patching.js", "pages/fix.js",
                                   "pages/plan.js", "pages/devices.js", "pages/changes.js"))


def _m(expr):
    src = f"""(async () => {{
globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const m = await import({json.dumps(MODEL.as_uri())});
console.log(JSON.stringify({expr}));
}})();"""
    return _node(src)


def dev(vulns=(), findings=()):
    return {"vulns": list(vulns), "findings": list(findings), "possible": []}


C, L = {"confidence": "distro"}, {"confidence": "nvd"}          # catalog.tierOf: distro = confirmed


@sts.needs_node
def test_the_word_comes_from_the_rows():
    cases = {
        "unscored_confirmed": dev([{"cvss": None, **C}]),
        "unscored_likely": dev([{"cvss": None, **L}]),
        "unscored_mixed": dev([{"cvss": None, **L}, {**C}]),
        "high_confirmed": dev([{"cvss": 7.5, **C}]),
        "high_likely_unscored_confirmed": dev([{"cvss": 7.5, **L}, {"cvss": None, **C}]),   # the worst is high and not confirmed
        "finding": dev(findings=[{"severity": "medium"}]),
    }
    out = _m("Object.fromEntries(Object.entries(" + json.dumps(cases) + ").map(([k, v]) => [k, [m.deviceMark(v).level, m.deviceMark(v).sure, m.wordSure(v)]]))")
    assert out == {"unscored_confirmed": ["unknown", True, True],           # NEXT 247: the mark agrees with the word (solid)
                   "unscored_likely": ["unknown", False, False], "unscored_mixed": ["unknown", True, True],
                   "high_confirmed": ["high", True, True], "high_likely_unscored_confirmed": ["high", False, False],
                   "finding": ["medium", True, True]}, out


@sts.needs_node
def test_known_exploited_no_score():
    rows = {"all_unscored": [{"cvss": None, "kev": True}, {"cvss": 3.1}], "one_scored": [{"cvss": None, "kev": True}, {"cvss": 3.1, "kev": True}],
            "no_kev": [{"cvss": None}], "none": []}
    out = _m("Object.fromEntries(Object.entries(" + json.dumps(rows) + ").map(([k, r]) => [k, [m.kevNoScore(r, 'low'), m.kevNoScore(r, 'unknown')]]))")
    # at 'unknown' the level word already says "No score": never twice
    assert out == {"all_unscored": [True, False], "one_scored": [False, False], "no_kev": [False, False], "none": [False, False]}, out


def test_the_kev_tag_and_its_sites():
    assert "const kevTag = (q = '') => " in FRAME and ">Known exploited${w ? `, ${w}` : ''}</span>" in FRAME   # NEXT 248 S1: model.kevWord's qualifier
    # the map card and its tip
    assert "kevNoScore: M.kevNoScore(v.vulns, mk.level), kevWord: M.kevWord(v.vulns, mk.level), wordSure: M.wordSure(v, mk)" in SCENE
    assert "${r.wordSure ? '' : ', not confirmed'}" in SCENE and "${r.sure ? '' : ', not confirmed'}" not in SCENE
    assert "Yes (CISA KEV)${r.kevWord ? `, ${esc(r.kevWord)}` : ''}" in SCENE
    assert "if (r.kev) tags.push(kevTag(r.kevWord));" in MAP and "${r.wordSure ? '' : ' <span class=\"conf\">not confirmed</span>'}" in MAP
    # Fix first: the plan item carries it; Home, the rail and the Fix page show it
    assert "it.kevNoScore = model.kevNoScore(it.rows, it.level); it.kevWord = model.kevWord(it.rows, it.level);" in PLAN
    assert "${x.kev && !H() ? ctx.ui.kevTag(x.kevWord) : ''}" in HOME
    assert "${x.kev ? ` ${kevTag(x.kevWord)}` : ''}" in FRAME and "${it.kev ? kevTag(it.kevWord) : ''}" in FIX
    # both Patching pages
    # pen 30 Nov (b): both call model.kevNoScore on the group's own rows; the inline kevScored copy is gone
    assert "${g.kev ? kevTag(model.kevWord(g.rows, g.worst)) : ''}" in FRAME and "g.rows.push(r)" in FRAME
    assert "${g.kev ? kevTag(ctx.model.kevWord(g.rows, g.worst)) : ''}" in PATCH and "x.rows.push(r)" in PATCH
    assert "kevScored" not in FRAME and "kevScored" not in PATCH


def test_the_other_word_sites_use_the_rows():
    # NEXT 298: the worst level rests on a Likely row; the mark says so in the report's words
    assert "${model.wordSure(v, mk) ? '' : ` <span class=\"conf\" title=\"${esc(`Likely: ${LIKELY_WORDS}; not confirmed`)}\">not confirmed</span>`}" in FRAME
    assert "${model.wordSure(v, mk) ? '' : '<div class=\"conf\">not confirmed</div>'}" in DEVS
    assert "${model.wordSure(v, mk) ? '' : ' <span class=\"conf\">not confirmed</span>'}" in CHANGES


def test_home_counts_name_the_unscored():
    assert "const levelsAll = [levels, ok && Number(by.unknown) > 0 ? `${fmt(by.unknown)} no score` : ''].filter(Boolean).join(' · ');" in HOME
    assert 'aria-label="${esc(levelsAll)}"' in HOME and "${levelsAll ? `<br>${esc(levelsAll)}`" in HOME


def test_the_internet_card_tags_known_exploited_no_score_too():
    """review fb77eb8d SHOULD-1: the Map page's internet card (inetcard.js) shows the device's level beside the KEV tag as well."""
    card = (UI / "pages" / "inetcard.js").read_text()
    assert "const kev = M.hasKev(v) ? kevTag(M.kevWord(v.vulns, mk.level)) : '';" in card   # NEXT 259: fragile too
    assert "kevTag() : ''" not in card


def test_the_plan_comments_sit_on_their_own_lines():
    """review fb77eb8d NIT-1: the 'confirmed only when …' note stays on the it.sure line, the new note on the kevNoScore line."""
    assert "rankOf(it.sureAt) >= rankOf(it.level);   // confirmed only when a confirmed row sits at the group's worst level (review 2)" in PLAN
    assert "(findings: no rows, never)   // confirmed only" not in PLAN
