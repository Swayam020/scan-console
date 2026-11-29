"""Swayam 29 Nov 19:05 (build 5): Live's "Happening now" shows the events the run's files prove (feed.js liveEventsOf ->
frame.js eventWords/seedFeed). Static pins: kept only live and only with their shape, a device the feed does not draw is never
named, every word from the files is escaped, each line carries its own time into the scan, and a finished scan's card is headed
"What this scan did" (its list is a summary, not live)."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
FRAME = (UI / "frame.js").read_text()
FEED = (UI / "feed.js").read_text()
WORDS = FRAME[FRAME.index("function eventWords(e, v) {"):FRAME.index("function seedFeed() {")]
SEED = FRAME[FRAME.index("function seedFeed() {"):FRAME.index("feed.on('reset'")]


def test_the_feed_keeps_events_only_while_live_and_only_with_their_shape():
    assert "state.liveEvents = state.phase.live ? liveEventsOf(snap.live_events) : [];" in FEED
    fn = FEED[FEED.index("function liveEventsOf(xs) {"):FEED.index("// A different run, or a snapshot")]
    assert "if (!Array.isArray(xs)) return [];" in fn and "xs.slice(0, 14)" in fn
    assert "typeof x.device !== 'string'" in fn and "Number.isFinite(x.t) && x.t >= 0" in fn
    for kind in ("'ports'", "'services'", "'web'", "'tls'", "'ssh'", "'checking'"):
        assert f"x.kind === {kind}" in fn, kind
    assert fn.rstrip().endswith("return [];\n    });\n  }") or "return [];\n    });" in fn            # anything else dropped


def test_only_a_drawn_device_is_named_and_every_file_word_is_escaped():
    assert "const v = feed.device(e.device), w = v ? eventWords(e, v) : '';" in SEED
    assert 'data-dev="${esc(e.device)}">${esc(nameOf(v))}</button>' in WORDS
    assert "esc(model.productText(x) || x.name)" in WORDS and "esc(e.server)" in WORDS
    for m in re.finditer(r"\$\{([^{}]+)\}", WORDS):                     # every interpolation: escaped, a number, or our own words
        expr = m.group(1)
        assert ("esc(" in expr or re.search(r"^portText\([ex]\.port\)$|e\.ports\.map\(portText\)|e\.(status|more)|more\(|pl\(|who|e\.port != null", expr) or expr in ("w", "n", "x.guess ? 'likely ' : ''")
                or expr.startswith("e.status != null")), expr


def test_each_event_line_carries_its_own_time_and_the_newest_is_on_top():
    assert "function feedPush(html, cls = '', t = null) {" in FRAME and "const c = t ?? feed.state.clock," in FRAME
    assert "for (const [e, w] of evs.slice(0, room).reverse()) feedPush(w, e.kind === 'checking' ? '' : 'found', e.t);" in SEED
    # review 43a9ea57 N1: events take what the summary lines leave (2..5), so the worst-vulnerability line is never pushed off
    assert "const LIVE_EVENTS_SHOWN = 5, LIVE_EVENTS_MIN = 2, FEED_KEEP = 7;" in FRAME
    assert "const room = Math.min(LIVE_EVENTS_SHOWN, Math.max(LIVE_EVENTS_MIN, FEED_KEEP - ul.children.length));" in SEED
    assert "while (ul.children.length > 7) ul.lastChild.remove();" in FRAME     # FEED_KEEP is feedPush's own cap


def test_a_finished_scans_card_reads_what_this_scan_did():
    assert '<h2 id="feed-h">Happening now</h2>' in FRAME
    assert "if (h) h.textContent = s.phase.live && !evHold ? 'Happening now' : 'What this scan did';" in SEED


def test_safety_no_event_reads_as_happening_while_a_stop_is_out_or_not_confirmed():
    """review 43a9ea57 M2 (as SAFETY T07b): a tool's unfinished file would read "checking" under the Stop's held words."""
    assert "const evHold = stopping() || stopFailed();" in SEED
    assert "const evs = (evHold ? [] : s.liveEvents || []).flatMap(" in SEED
    assert SEED.index("const evHold") < SEED.index("if (h) h.textContent") < SEED.index("if (!s.devices.size)")   # set before any return


def test_nmaps_port_table_name_reads_likely():
    assert "guess: s.guess === true" in FEED
    assert "${x.guess ? 'likely ' : ''}${esc(model.productText(x) || x.name)} on ${portText(x.port)}" in WORDS
    assert not re.findall(r"\$\{[ex]\.port\}", WORDS)   # 5d f3: a port in HTML is a number (portText)


def test_event_words_claim_only_what_the_files_prove():
    lits = " ".join(a or b for a, b in re.findall(r"`([^`]*)`|'([^']*)'", WORDS)).lower()
    for bad in ("safe", "secure", "no problem", "clean", "vulnerab", "%", "done"):
        assert bad not in lits, bad


def test_safety_a_stop_that_flips_reseeds_happening_now_at_once():
    """review 57678386 M2-b: seedFeed ran only on a changed poll, so a Stop click (or the failed line after a fresh load, whose Stop
    mounts later) left the events on screen; stopSignal (the Stop's MutationObserver and the slot) now re-seeds on a hold flip."""
    assert "let evHeldSeen = null;" in FRAME and "const evHold = stopping() || stopFailed(); evHeldSeen = evHold;" in SEED
    assert ("function stopSignal() {\n  updateStatus(); viz?.stopChanged?.(); if (route === 'dashboard' && (!feed.state.devices.size "
            "|| evHeldSeen !== (stopping() || stopFailed()))) seedFeed();") in FRAME
