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
    import re
    words = MAIN[MAIN.index("const COUNT_WORDS = {"):MAIN.index("let shownNum")]
    shown = re.sub(r"\$\{[^{}]*(\{[^{}]*\}[^{}]*)*\}", " ", words)            # the template text without its ${...} parts
    lits = " ".join("".join(m) for m in re.findall(r"'([^']*)'|\"([^\"]*)\"|`([^`]*)`", shown)).lower()
    assert "checked so far" in lits and "found so far" in lits and "read so far" in lits
    for bad in ("done", "all ", "none", "about", "estimate", "%"):
        assert bad not in lits, (bad, lits)
    assert "pct" not in words
    assert "if (!c || (c.stage === 'ports' ? !c.ports : c.done == null))" in MAIN   # a 0 ports count shows nothing


def test_the_pulse_runs_only_while_the_scene_moves_and_only_for_feed_named_devices():
    assert "busy: () => new Set(alive() ? feed.state.liveStep?.now || [] : [])," in MAIN
    assert "busy = still ? null : opt.busy?.();" in SCENE and "if (busy?.has(r.id)) {" in SCENE


def test_glides_and_drop_ins_happen_only_while_the_scene_moves():
    assert "glide = moving() && recs.size > 0;" in SCENE
    # held or still: the last frame draws every device at its own place, never part-way through a glide or a drop
    assert "const [x, z] = still ? [r.x, r.z] : at(r, now), drop = still || !r.born ? 1 : ease(" in SCENE
    assert "const [x, z] = moving() ? at(r, performance.now()) : [r.x, r.z]," in SCENE


def test_centring_never_trades_size_for_the_middle():
    assert "if (clearF < f0) { ox = ox0; oy = oy0; dists = layout(opt.districts()); }" in SCENE
    assert "if (fadeCan && fp < 1 && !still)" in SCENE


def test_the_feed_keeps_a_live_step_only_while_live_and_only_with_its_shape():
    assert "state.liveStep = state.phase.live ? liveStepOf(snap.live_step) : null;" in FEED
    fn = FEED[FEED.index("function liveStepOf(x) {"):FEED.index("// A different run, or a snapshot")]
    assert "['discover', 'ports', 'versions'].includes(x.stage)" in fn
    assert "Number.isInteger(v) && v >= 0" in fn and "x.pct <= 100" in fn and "out.done > out.of" in fn


def test_live_mounts_the_shared_mark_key_on_its_step_card_with_the_pulse_row_and_removes_it():
    key = (UI / "dash" / "atlas" / "key.js").read_text()
    assert "import { mountKey } from './key.js';" in MAIN
    assert "mountKey(root.querySelector('.at-step'), { height: 'plane', news: true, inet: true, busy: true, ring: true, guess: true, cls: 'at-mk' });" in MAIN
    assert "markKey.destroy();" in MAIN
    assert "${busy ? row('busy', 'A pulsing ring: being checked now.') : ''}" in key


def test_name_tags_keep_off_the_cards_like_the_names():
    assert "const cardBoxes = keep.map((c) => box(c.l, -1e4, c.r - c.l, c.b + 1e4));" in SCENE
    assert "placed.concat(cardBoxes).find(" in SCENE


def test_the_open_live_key_lies_beside_the_step_card_never_stretching_it():
    css = (UI / "dash" / "atlas" / "style.css").read_text()
    assert ".at-mk .mk-panel { position: absolute; z-index: 6; left: calc(100% + 34px); bottom: 0;" in css
