"""NEXT 217 (final3 critical-words 76873fc6 SHOULD-1; pen 30 Nov: "Stop not confirmed" is the single status word): one state, a stop
that did not confirm, had three phrasings. Now app/static/ui/pages/unconfirmed.js holds the words: UNCONF (the sentence), END_UNCONF
(the status word beside a date, a label, a pill, a row's end) and STEP_UNCONF (the same word inside a line). Every UI page imports
them; no UI file spells them itself. The analyst bundle (scan/uistop.js, scan/page.js: their node harnesses stub their imports) and
the server's own copies say them word for word, pinned here. UI words only: no hold, no test of when a stop is out, changes."""
import re
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"
UI = APP / "static" / "ui"
UN = (UI / "pages" / "unconfirmed.js").read_text()
SENTENCE, WORD = "The scan did not confirm it stopped", "Stop not confirmed"


def test_the_one_source():
    assert f"export const UNCONF = '{SENTENCE}';" in UN
    assert f"export const END_UNCONF = '{WORD}';" in UN
    assert f"export const STEP_UNCONF = '{WORD.lower()}';" in UN
    assert "note: NOTE_UNCONF, step: STEP_UNCONF, first: 'the scan did not confirm it stopped'," in UN   # first: the sentence, lower case
    assert "Did not confirm it stopped" not in UN                                                          # the old status word is gone


def test_no_ui_page_spells_the_words_itself():
    # a quoted string (', " or `) that starts with one of the words, in any UI module but the source: never (comments may name them)
    pat = re.compile(r"""['"`>](?:The scan did not confirm it stopped|[Ss]top not confirmed|Did not confirm it stopped|The Stop did not confirm|The stop of (?:this|a) scan is)""")
    hits = [f"{p.relative_to(UI)}:{i}" for p in UI.rglob("*.js") if p.name != "unconfirmed.js"
            for i, line in enumerate(p.read_text().splitlines(), 1) if pat.search(line.split("//")[0] if "`" not in line else line)
            and not line.lstrip().startswith("//")]
    assert hits == [], hits


def test_every_page_imports_them():
    for rel, names in (("frame.js", "UNCONF"), ("dash/atlas/main.js", "UNCONF, END_UNCONF, STEP_UNCONF"),
                       ("pages/history.js", "UNCONF, END_UNCONF, STEP_UNCONF"), ("pages/reports.js", "UNCONF, END_UNCONF"), ("pages/home.js", "UNCONF")):
        src = (UI / rel).read_text()
        assert re.search(r"import \{ " + re.escape(names) + r" \} from '(?:\./|\.\./\.\./)?(?:pages/)?unconfirmed\.js';", src), rel
    assert "const STOP_FAILED = UNCONF;" in (UI / "frame.js").read_text()


def test_the_analyst_bundle_says_them_word_for_word():
    stop = (APP / "static_analyst" / "scan" / "uistop.js").read_text()
    assert f'data-stop-line="failed" hidden>{SENTENCE}</span>' in stop
    assert stop.count(f"<b>{SENTENCE}.</b>") == 2
    page = (APP / "static_analyst" / "scan" / "page.js").read_text()
    assert f"topLabel.nodeValue = failed ? '{WORD}' :" in page


def test_the_servers_copies_say_them_word_for_word():
    assert (APP / "templates" / "run.html").read_text().count(f"{SENTENCE}. Stop it by") == 2
    assert (APP / "web_runs.py").read_text().count(f'"{SENTENCE}; {{what}} waits until its tools are gone."') == 2
    assert f'"not_stopped": "{SENTENCE[0].lower()}{SENTENCE[1:]}: stop it by hand",' in (APP / "web_scan_ui.py").read_text()
    assert f'and {SENTENCE[0].lower()}{SENTENCE[1:]}."' in (APP / "feedview.py").read_text()
