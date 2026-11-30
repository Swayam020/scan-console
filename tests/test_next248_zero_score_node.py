"""NEXT 248 (pen 30 Nov, ruling (a)): NVD's CVSS 0.0 is a real score (CVSS severity "None"), not a missing one. It stays in the
grey 'unknown' bucket (no level or colour of its own), but wherever a row said "No score" a 0.0 row now says
"CVSS 0.0: no impact rated", in the console and the PDF alike; a null score stays "No score" and never prints as "CVSS 0.0"; a
known-exploited CVE at 0.0 still reads known exploited (never "Known exploited, no score")."""
import json
import re

import test_ui_settings_static as sts
from test_noscore_words_everywhere_node import C, L, _m, dev
from test_uip_a3_one_stop_source_node import UI

from scanengine import report_vulns

ZERO = "CVSS 0.0: no impact rated"
MODEL, FRAME, VULNS, MAP, PLAN, FIX, HOME, LEDGER = (
    (UI / f).read_text() for f in ("model.js", "frame.js", "pages/vulns.js", "pages/map.js", "pages/plan.js", "pages/fix.js",
                                   "pages/home.js", "ledger.js"))


def test_the_console_and_the_pdf_use_the_same_words():
    assert re.search(r"export const ZERO_WORD = '([^']+)';", MODEL).group(1) == ZERO == report_vulns.ZERO_LABEL


@sts.needs_node
def test_a_row_at_0_0_against_a_row_with_no_score():
    out = _m("[0, null, undefined, 7.5, 0.1].map((c) => [m.levelOf(c), m.rowWord(c), m.cvssNum(c), m.cvssBeside(c)])")
    assert out == [["unknown", ZERO, "0.0", None], ["unknown", "No score", None, None], ["unknown", "No score", None, None],
                   ["high", "High", "7.5", "7.5"], ["low", "Low", "0.1", "0.1"]]


@sts.needs_node
def test_a_0_0_device_stays_in_the_grey_bucket():
    out = _m("[m.deviceMark(" + json.dumps(dev([{"cvss": 0, **C}])) + "), m.deviceMark(" + json.dumps(dev([{"cvss": None, **C}])) + ")]")
    assert out == [{"level": "unknown", "sure": True}, {"level": "unknown", "sure": True}]


@sts.needs_node
def test_a_known_exploited_cve_at_0_0_still_reads_known_exploited():
    """S1 (pen 30 Nov): beside a level from other rows the tag says "Known exploited, CVSS 0.0", as ", no score" does for null."""
    kev0, kevnull, high = {"cvss": 0, "kev": True, **C}, {"cvss": None, "kev": True, **C}, {"cvss": 7.5, **C}
    kevhigh = {"cvss": 7.5, "kev": True, **C}
    out = _m(f"""[[m.kevNoScore({json.dumps([kev0, high])}, 'high'), m.kevWord({json.dumps([kev0, high])}, 'high')],
                 [m.kevNoScore({json.dumps([kevnull, high])}, 'high'), m.kevWord({json.dumps([kevnull, high])}, 'high')],
                 m.kevWord({json.dumps([kev0, kevnull, high])}, 'high'), m.kevWord({json.dumps([kevhigh, kev0])}, 'high'),
                 m.feedProblem({json.dumps([kev0, high])}, [], false, false).kevWord,
                 m.feedProblem({json.dumps([kevnull, high])}, [], false, false).kevWord,
                 m.feedProblem({json.dumps([kev0])}, [], false, false)]""")
    assert out[:6] == [[True, "CVSS 0.0"], [True, "no score"], "no score", "", "CVSS 0.0", "no score"]
    assert out[6]["kev"] is True and out[6]["show"] is True and out[6]["kevWord"] == ""   # alone: its level word says 0.0


def test_the_tag_feed_line_and_atlas_tip_carry_the_qualifier():
    assert "const Q = { 'no score': '; it has no CVSS score', 'CVSS 0.0': " in FRAME
    assert "Known exploited${w ? `, ${w}` : ''}" in FRAME                            # the tag: fixed words only
    assert "known exploited${p.kevWord ? `, ${p.kevWord}` : ''}" in FRAME              # Live's feed line
    assert "Yes (CISA KEV)${r.kevWord ? `, ${esc(r.kevWord)}` : ''}" in (UI / "dash/atlas/scene.js").read_text()
    for name in ("frame.js", "pages/fix.js", "pages/home.js", "pages/map.js", "pages/patching.js", "pages/inetcard.js"):
        assert not re.search(r"kevTag\([^)]*kevNoScore", (UI / name).read_text()), name     # every tag takes kevWord


@sts.needs_node
def test_the_vulnerabilities_list_puts_0_0_before_no_score_and_the_panel_names_both():
    vulns = (UI / "pages/vulns.js").as_uri()
    cves = [{"id": f"CVE-2099-04{i}", "cvss": c, "kev": False, "n": 1, "sure": 1, "where": [], "prods": [], "names": [], "short": [],
             "devs": []} for i, c in enumerate([None, 0, 5.0, None, 0, 9.8])]
    out = _m(f"""await (async () => {{ const V = await import({json.dumps(vulns)});
      const d = {{ cves: {json.dumps(cves)}.map((x) => ({{ ...x, where: new Set(), prods: new Set(), names: new Set(), short: new Set(), devs: new Set() }})), possible: [] }};
      return V.listData(d, {{ q: '', lvl: 'all', kev: false, sure: '', prod: '' }}, m).map((x) => x.cvss); }})()""")
    assert out == [9.8, 5.0, 0, 0, None, None], out
    assert "unknown: 'No score or 0.0' }" in VULNS
    assert "grpWord = (g) => (g === 'zero' ? model.ZERO_WORD : LV_WORD[g]);" in VULNS and "const LV_WORD = { ...LEVEL_LABEL, unknown: 'No score' };" in VULNS   # the null group stays "No score"
    assert "kevTag(true)" not in FRAME and "Object.hasOwn(Q, q)" in FRAME          # r2 NIT-1: only known qualifiers


@sts.needs_node
def test_a_plan_item_whose_rows_are_all_0_0_is_marked_zero():
    rows = {"zero": [{"device": "192.0.2.5", "port": 22, "cve": "CVE-2099-0480", "cvss": 0, "kev": True, **C}],
            "null": [{"device": "192.0.2.5", "port": 22, "cve": "CVE-2099-0481", "cvss": None, **C}],
            "mixed": [{"device": "192.0.2.5", "port": 22, "cve": "CVE-2099-0480", "cvss": 0, **C},
                      {"device": "192.0.2.5", "port": 22, "cve": "CVE-2099-0481", "cvss": None, **C}]}
    devs = {"192.0.2.5": {"id": "192.0.2.5", "ips": ["192.0.2.5"], "names": {}, "ports": [{"port": 22, "service": "ssh", "product": "OpenSSH"}],
                          "vulns": [], "findings": [], "possible": []}}
    plan = (UI / "pages/plan.js").as_uri()
    out = _m(f"""await (async () => {{ const P = await import({json.dumps(plan)}), devs = {json.dumps(devs)};
      return Object.fromEntries(Object.entries({json.dumps(rows)}).map(([k, hl]) => {{
        const it = P.buildPlan({{ state: {{ findings: [], headline: hl }}, device: (id) => devs[id] }}, m)[0];
        return [k, [it.level, !!it.zero, it.kev, it.kevWord]]; }})); }})()""")
    assert out == {"zero": ["unknown", True, True, ""], "null": ["unknown", False, False, ""],
                   "mixed": ["unknown", False, False, ""]}, out


def test_each_row_site_takes_the_row_word_and_never_prints_a_missing_score_as_0_0():
    for name, src in (("frame.js", FRAME), ("pages/vulns.js", VULNS)):
        assert not re.search(r"Number\(\w+\.cvss\)\.toFixed", src), name           # Number(null).toFixed(1) is "0.0"
    assert FRAME.count("rowWord(r.cvss)") >= 2 and "rowWord(r0.cvss)" in FRAME and "rowWord(x.cvss)" in FRAME
    assert "x.zero ? ZERO_WORD" in FRAME                                            # the dashboard's Fix first rail
    assert "rowWord(x.cvss)" in VULNS and "ZERO_WORD" in VULNS                      # the list rows and the 0.0 group's heading
    assert "word: M.rowWord(r.cvss)" in MAP and "esc(x.word)" in MAP                # the map card's problem rows
    assert "it.zero = " in PLAN and "it.zero ? model.ZERO_WORD" in FIX and "x.zero ? ctx.model.ZERO_WORD" in HOME
    assert "rowWord(r.cvss)" in LEDGER
