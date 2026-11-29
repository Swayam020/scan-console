"""feat/ui-live3 items 2+3 (Swayam 29 Nov 16:24): the step card's live count and the in-progress pulse. Static pins: the count is
shown only while the scan is live with no Stop out, not confirmed or unread (SAFETY: the held words stay the Stop's own), the pulse
only while the scene moves, and the feed keeps a live_step only when every field has its shape."""
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
MAIN = (UI / "dash" / "atlas" / "main.js").read_text()
SCENE = (UI / "dash" / "atlas" / "scene.js").read_text()
FEED = (UI / "feed.js").read_text()


def test_the_live_count_is_gated_by_every_hold():
    assert "liveCount(isLive && !unconfirmed && !halting && !checking ? s.liveStep : null);" in MAIN


def test_the_live_count_words_are_counts_never_estimates():
    words = MAIN[MAIN.index("const COUNT_WORDS = {"):MAIN.index("let shownNum")]
    assert "checked so far" in words and "found so far" in words and "read so far" in words
    assert "about" not in words.lower() and "estimate" not in words.lower() and "done" not in words.split("=>", 1)[0]


def test_the_pulse_runs_only_while_the_scene_moves_and_only_for_feed_named_devices():
    assert "busy: () => new Set(alive() ? feed.state.liveStep?.now || [] : [])," in MAIN
    assert "busy = still ? null : opt.busy?.();" in SCENE and "if (busy?.has(r.id)) {" in SCENE


def test_glides_and_drop_ins_happen_only_while_the_scene_moves():
    assert "glide = moving() && recs.size > 0;" in SCENE
    assert "if (fadeCan && fp < 1 && !still)" in SCENE


def test_the_feed_keeps_a_live_step_only_while_live_and_only_with_its_shape():
    assert "state.liveStep = state.phase.live ? liveStepOf(snap.live_step) : null;" in FEED
    fn = FEED[FEED.index("function liveStepOf(x) {"):FEED.index("// A different run, or a snapshot")]
    assert "['discover', 'ports', 'versions'].includes(x.stage)" in fn
    assert "Number.isInteger(v) && v >= 0" in fn and "x.pct <= 100" in fn and "out.done > out.of" in fn
