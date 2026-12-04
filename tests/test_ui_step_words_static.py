"""P2b (pen, 26 Nov): the client never reads the wrong step. One word list for both views: the running step's plain sentence
from app/feedview.py's STAGE_CATALOG. Loopback reads it from the snapshot's `meta.stages` (the catalogue itself); LAN gets
progress.step_name, which the server passes only from that list (STEP_WORDS). Before: on LAN, with no stage list, the
status said "Finding devices on your network" for every step until matching ended."""
import re
from pathlib import Path

from app import feedview

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_client_phase_is_the_running_steps_own_sentence():
    model = _code((UI / "model.js").read_text())
    fn = model[model.index("export function clientPhase(state) {"):model.index("\n}\n", model.index("export function clientPhase(state) {"))]
    assert "return t && t !== 'Working' ? t : 'Scanning';" in fn
    assert "current_stage" not in fn and "Finding devices on your network" not in fn and "Checking devices for known vulnerabilities" not in fn


def test_both_instances_take_the_words_from_the_one_catalogue():
    feed = _code((UI / "feed.js").read_text())
    assert "const stageCatalog = (!lan && snap.meta?.stages) ||" in feed
    assert "text: running ? stageCatalog[running.name]?.plain || running.name : 'Working'" in feed       # loopback
    assert "text: (typeof snap.progress?.step_name === 'string' && snap.progress.step_name) || 'Scanning'" in feed   # LAN
    src = (REPO / "app" / "feedview.py").read_text()
    # loopback's catalogue is the catalogue itself (NEXT 466a adds the counts the pipeline leaves out beside it)
    assert '"meta": {"stages": STAGE_CATALOG, "counts_not_shown": list(COUNTS_NOT_SHOWN)}' in src
    assert feedview.STEP_WORDS == frozenset(e["plain"] for e in feedview.STAGE_CATALOG.values())   # LAN's allow-list of words
