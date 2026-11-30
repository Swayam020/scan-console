"""NEXT 298 (ui-3 flag 30 Nov; VULN-ACCURACY-29N ruling (a)): the console still said a Likely vulnerability match was "from the version
a service shows", the pre-29 Nov meaning. Since VULN-ACCURACY-29N a version banner alone is Possible; Likely means the product's own
build was read from the device. The report says it in one string (scanengine/report_main.py LIKELY_WORDS, ui-3 feat/report-v3,
pen-accepted d3d9ad08); the console now says the same words, from one constant (catalog.js LIKELY_WORDS), in every place that
defines Likely: the tier text on each row (model.js honesty), the Vulnerabilities page's Likely hint (pages/vulns.js), the device
drawer's lede (frame.js) and the home page's "Not confirmed" number (empty.js). No addresses."""
import json
import re

from test_uip_a3_one_stop_source_node import UI, _node

# the report's sentence, verbatim; NEXT 168 batch 5 (review 639c7a35 SHOULD-1): now read from the report itself, so the console and
# the client report cannot drift apart (the GUESS_CAPTION twin's pattern)
from scanengine.report_main import LIKELY_WORDS  # noqa: E402
OLD = ("version a service shows", "version the service shows", "only the version number matched",
       "version number a service shows", "a version match", "version banner alone is marked")   # r1: review 5d4a0f84 M1, N1
FILES = ("model.js", "catalog.js", "frame.js", "empty.js", "pages/vulns.js")


def _js(src):
    return _node("globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };\n(async () => {\n" + src + "\n})();")


def test_the_one_constant_is_the_reports_sentence():
    out = _js(f"const c = await import({json.dumps((UI / 'catalog.js').as_uri())}); console.log(JSON.stringify(c.LIKELY_WORDS));")
    assert out == LIKELY_WORDS


def test_a_likely_row_says_it_in_those_words():
    out = _js(f"""const m = await import({json.dumps((UI / 'model.js').as_uri())});
console.log(JSON.stringify(m.honesty({{ cve: 'CVE-2024-0001', status: 'vulnerable', tier: 'likely' }})));""")
    assert out["tier"] == "likely" and not out["confirmed"]
    assert out["text"] == f"Likely: {LIKELY_WORDS}; not confirmed"


def test_every_place_that_defines_likely_reads_the_constant():
    vulns = (UI / "pages" / "vulns.js").read_text()
    hint = re.search(r"\{ id: 'likely', label: 'Likely', hint: (.*) \},", vulns).group(1)
    assert "LIKELY_WORDS" in hint and "not confirmed" in hint
    assert "LIKELY_WORDS" in re.search(r"const VULN_LEDE = `[^`]*`", (UI / "frame.js").read_text()).group(0)
    # r1 (review S1): the empty home shows the real home's three numbers; NEXT 252 removed the not-confirmed one (always 0)
    empty = (UI / "empty.js").read_text()
    assert "'Not confirmed'" not in empty and "row('Known-exploited', 'on the CISA KEV list')}</section>" in empty
    # r1 (review M1): the drawer's "Worst problem" mark, when the worst level rests on a Likely row
    assert "title=\"${esc(`Likely: ${LIKELY_WORDS}; not confirmed`)}\">not confirmed</span>" in (UI / "frame.js").read_text()
    assert "likely: `Likely: ${LIKELY_WORDS}; not confirmed`" in (UI / "model.js").read_text()


def test_the_old_meaning_is_gone_from_the_shipped_ui():
    for p in UI.rglob("*.js"):
        text = p.read_text()
        for old in OLD:
            assert old not in text, (p, old)
