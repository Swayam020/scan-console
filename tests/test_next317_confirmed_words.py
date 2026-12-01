"""NEXT 317 (spec briefs/next317/spec.md v2; pen ruling DECIDE-NIGHT-30N item 22, 1 Dec): one meaning of "Confirmed" across the
client report and the console. Every confirmed row today is `distro`: an Ubuntu package build read from the service's banner that the
vendor's own security data lists as affected; nothing reads what is installed. So no place says "installed" about a Confirmed (or a
ruled-out) match; one py/js twin says it (CONFIRMED_WORDS, and CONFIRMED_SHORT for a tight slot). RFC 5737 addresses only."""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import test_next168_r5_tiles as r5                                       # noqa: E402
from test_l98_js_modules_parse import needs_node                          # noqa: E402
from scanengine import report_main                                       # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "app" / "static" / "ui"
WORDS = "the operating system vendor's own security data lists the exact package build the service reports as affected"
SHORT = "the vendor's security data lists this exact build as affected"


def _js(src):
    from test_uip_a3_one_stop_source_node import _node
    return _node("globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };\n(async () => {\n" + src + "\n})();")


# --- the words (pen's ruling, verbatim) and the twin ----------------------------------------------------------------------------

def test_the_report_says_the_rulings_words():
    assert report_main.CONFIRMED_WORDS == WORDS and report_main.CONFIRMED_SHORT == SHORT
    assert report_main.SURE_MEANS == f"Confirmed: {WORDS}."


@needs_node
def test_the_console_holds_the_same_two_strings():
    out = _js(f"const c = await import({json.dumps((UI / 'catalog.js').as_uri())});"
              " console.log(JSON.stringify([c.CONFIRMED_WORDS, c.CONFIRMED_SHORT]));")
    assert out == [report_main.CONFIRMED_WORDS, report_main.CONFIRMED_SHORT]


@needs_node
def test_a_confirmed_row_says_it_in_those_words_with_its_no_fix_suffix():
    out = _js(f"""const m = await import({json.dumps((UI / 'model.js').as_uri())});
console.log(JSON.stringify([m.honesty({{ cve: 'CVE-2024-6387', confidence: 'distro', status: 'vulnerable' }}),
  m.honesty({{ cve: 'CVE-2024-6387', confidence: 'distro', status: 'vulnerable, no fix released' }})]));""")
    assert out[0] == {"text": f"Confirmed: {SHORT}", "confirmed": True, "tier": "confirmed"}
    assert out[1]["text"] == f"Confirmed: {SHORT} · no fix released yet"


def test_every_console_place_that_defines_confirmed_reads_the_constant():
    vulns = (UI / "pages" / "vulns.js").read_text()
    hint = re.search(r"\{ id: 'confirmed', label: 'Confirmed', hint: (.*) \},", vulns).group(1)
    assert "CONFIRMED_SHORT" in hint
    assert "${CONFIRMED_WORDS}" in re.search(r"const VULN_LEDE = `[^`]*`", (UI / "frame.js").read_text()).group(0)
    assert "confirmed: `Confirmed: ${CONFIRMED_SHORT}`" in (UI / "model.js").read_text()
    assert "confirmed from the operating system vendor's security data" in (UI / "pages" / "reports.js").read_text()


# --- the rendered report: main and annex ----------------------------------------------------------------------------------------

def _pages(tmp_path):
    from scanengine.report import render_annex, render_main
    ctx = r5.ctx_of(tmp_path, [r5.CONFIRMED, {**r5.CONFIRMED, "cve": "CVE-2024-0002", "status": "vulnerable, no fix released"},
                               r5.LIKELY], [r5.RULED])
    return r5.text(render_main(ctx)), r5.text(render_annex(ctx))


def _sentences(words):
    return re.split(r"(?<=[.;])\s+", words)


def test_the_main_report_says_confirmed_in_those_words(tmp_path):
    main, _ = _pages(tmp_path)
    assert f"A match is confirmed when {WORDS}; likely when" in main            # p5 head
    assert f"Confirmed : {SHORT}" in main or f"Confirmed: {SHORT}" in main      # p5 tile (tight: the short twin)
    assert "distro is a match" not in main and "Confirmed: distro" not in main   # Q5: main shows no confidence column
    assert "the operating system vendor's own security data shows this exact build is fixed" in main     # Q1 ruled out
    bad = [s for s in _sentences(main) if re.search(r"\binstalled\b", s) and re.search(r"onfirm|uled out|fixed", s)]
    assert not bad, bad


def test_the_annex_says_what_confirmed_means_and_carries_the_distro_label(tmp_path):
    _, annex = _pages(tmp_path)
    assert annex.count(f'"Confirmed" means {WORDS}.') == 1
    assert "distro (Ubuntu) means Confirmed (see below)" in annex
    assert "the operating system vendor's own security data shows the exact package build each service reports already " \
           "carries the fix" in annex
    bad = [s for s in _sentences(annex) if re.search(r"\binstalled\b", s) and re.search(r"onfirm|uled out|fixed|carries", s)]
    assert not bad, bad


# --- sweeps and the rule for later sources --------------------------------------------------------------------------------------

def test_no_shipped_line_pairs_installed_with_a_confirmed_claim():
    allowed = {("config/rules.yml", 'action: "Confirm the installed version on the host')}   # advice to check, not a claim
    hits = []
    for p in [*UI.rglob("*.js"), ROOT / "config" / "rules.yml", ROOT / "scanengine" / "report_main.py",
              *(ROOT / "scanengine" / "templates").glob("report-*.html")]:
        rel = p.relative_to(ROOT).as_posix()
        for n, line in enumerate(p.read_text().splitlines(), 1):
            if re.match(r"\s*(#|//|\*|/\*|\{#)", line):          # a comment says the rule, the shipped text must keep it
                continue
            if re.search(r"\binstalled\b", line) and "onfirm" in line and not any(rel == a and b in line for a, b in allowed):
                hits.append(f"{rel}:{n}")
    assert not hits, hits


def test_the_kev_rule_title_names_the_evidence():
    rules = (ROOT / "config" / "rules.yml").read_text()
    assert 'title: "Known-exploited CVE (CISA KEV) confirmed by the operating system vendor\'s security data"' in rules


def test_only_an_inside_read_may_say_installed_so_its_source_must_bring_its_own_words():
    """Spec 3.3 (pen: 'good'): Confirmed has one phrase because one source writes it. The day code assigns `authenticated` (an
    inside read, the only source that may say "installed"), this fails until that source gets its own words."""
    import ast
    hits = []

    def auth(node):
        return isinstance(node, ast.Constant) and node.value == "authenticated"

    for p in (ROOT / "scanengine").rglob("*.py"):
        for node in ast.walk(ast.parse(p.read_text())):
            found = (isinstance(node, ast.keyword) and node.arg == "confidence" and auth(node.value)) or \
                (isinstance(node, (ast.Assign, ast.AnnAssign)) and any(
                    isinstance(t, ast.Name) and t.id == "confidence" and auth(v)
                    for t, v in _pairs(node)))
            if found:
                hits.append(f"{p.relative_to(ROOT).as_posix()}:{node.lineno if hasattr(node, 'lineno') else node.value.lineno}")
    assert not hits, f"a source now writes confidence 'authenticated': give it its own Confirmed words (spec 3.3): {hits}"


def _pairs(node):
    """(target, value) pairs of an assignment, tuples unpacked (model.py: `source, confidence, status = "oval", "distro", ...`)."""
    import ast
    targets = node.targets if hasattr(node, "targets") else [node.target]
    for t in targets:
        if isinstance(t, ast.Tuple) and isinstance(node.value, ast.Tuple) and len(t.elts) == len(node.value.elts):
            yield from zip(t.elts, node.value.elts)
        else:
            yield t, node.value
