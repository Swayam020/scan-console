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
    out = _m("[0, null, undefined, 7.5, 0.1].map((c) => [m.levelOf(c), m.rowWord(c), m.cvssNum(c)])")
    assert out == [["unknown", ZERO, "0.0"], ["unknown", "No score", None], ["unknown", "No score", None],
                   ["high", "High", "7.5"], ["low", "Low", "0.1"]]


@sts.needs_node
def test_a_0_0_device_stays_in_the_grey_bucket():
    out = _m("[m.deviceMark(" + json.dumps(dev([{"cvss": 0, **C}])) + "), m.deviceMark(" + json.dumps(dev([{"cvss": None, **C}])) + ")]")
    assert out == [{"level": "unknown", "sure": True}, {"level": "unknown", "sure": True}]


@sts.needs_node
def test_a_known_exploited_cve_at_0_0_still_reads_known_exploited():
    kev0, kevnull, high = {"cvss": 0, "kev": True, **C}, {"cvss": None, "kev": True, **C}, {"cvss": 7.5, **C}
    out = _m(f"""[m.kevNoScore({json.dumps([kev0, high])}, 'high'), m.kevNoScore({json.dumps([kevnull, high])}, 'high'),
                 m.feedProblem({json.dumps([kev0, high])}, [], false, false).kevNoScore,
                 m.feedProblem({json.dumps([kevnull, high])}, [], false, false).kevNoScore,
                 m.feedProblem({json.dumps([kev0])}, [], false, false)]""")
    assert out[:4] == [False, True, False, True]
    assert out[4]["kev"] is True and out[4]["show"] is True and out[4]["kevNoScore"] is False   # still listed as known exploited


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
        return [k, [it.level, !!it.zero, it.kev, it.kevNoScore]]; }})); }})()""")
    assert out == {"zero": ["unknown", True, True, False], "null": ["unknown", False, False, False],
                   "mixed": ["unknown", False, False, False]}, out


def test_each_row_site_takes_the_row_word_and_never_prints_a_missing_score_as_0_0():
    for name, src in (("frame.js", FRAME), ("pages/vulns.js", VULNS)):
        assert not re.search(r"Number\(\w+\.cvss\)\.toFixed", src), name           # Number(null).toFixed(1) is "0.0"
    assert FRAME.count("rowWord(r.cvss)") >= 2 and "rowWord(r0.cvss)" in FRAME and "rowWord(x.cvss)" in FRAME
    assert "x.zero ? ZERO_WORD" in FRAME                                            # the dashboard's Fix first rail
    assert "rowWord(x.cvss)" in VULNS and "ZERO_WORD" in VULNS                      # the list rows and the 0.0 group's heading
    assert "word: M.rowWord(r.cvss)" in MAP and "esc(x.word)" in MAP                # the map card's problem rows
    assert "it.zero = " in PLAN and "it.zero ? model.ZERO_WORD" in FIX and "x.zero ? ctx.model.ZERO_WORD" in HOME
    assert "rowWord(r.cvss)" in LEDGER
