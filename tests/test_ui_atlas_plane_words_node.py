"""Atlas plane (feat/ui-atlas-real, ui-1 29 Nov), review b08ef45c, and B9 item 5 (Swayam 29 Nov 22:3x, build 8).
B9: the words under "The internet" never print a 0 or "reaches": what the internet can reach needs an outside scan, which this
console has not run, so every state says "open to the internet: not checked yet (no outside scan)"; a count says what the inside scan
saw on the approved public addresses (this supersedes b08ef45c MUST-1's done-only 0). The map's chip, tag and caption say "public
address", never "from the internet" (critical-reviewer 1585ce64 MUST-1, SHOULD-1).
SHOULD-1: the ring takes the step's own count only when the step gives a whole done count, else the scan's estimate (no invented 0).
SHOULD-2: many zones narrow their gaps so every zone stays on the host. The functions run in node from the shipped files."""
import json

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

CARD, SCENE, MAP, MAIN = UI / "pages" / "inetcard.js", UI / "dash" / "atlas" / "scene.js", UI / "pages" / "map.js", UI / "dash" / "atlas" / "main.js"


def _fn(text, start):
    i = text.index(start)
    return text[i:text.index("\n}\n", i) + 2]


def _word(state, live, held, n):
    fn = _fn(CARD.read_text(), "export function inetWord(feed, ctx, n) {").replace("export function", "function")
    src = f"""
const heldEnd = () => {json.dumps(held)};
const ctx = {{ model: {{ pl: (n, a, b) => (n === 1 ? a : b) }} }};
const feed = {{ state: {{ phase: {{ live: {json.dumps(live)} }}, run: {{ state: {json.dumps(state)} }} }} }};
{fn}
console.log(JSON.stringify(inetWord(feed, ctx, {n})));"""
    return _node(src)


NOT_CHECKED = "open to the internet: not checked yet (no outside scan)"


@sts.needs_node
def test_no_zero_ever_reads_as_measured():
    """B9 item 5 (Swayam 29 Nov 22:3x, build 8): "The internet: reaches 0" read as no internet at all ("how am I talking to the
    VM"). What comes in from the internet needs an outside scan, which this console has not run: every state, a done one too, says
    so, and never prints a 0 (supersedes review b08ef45c MUST-1's done-only 0)."""
    for state, live, held in (("done", False, None), ("partial", False, None), ("running", True, None), ("stopped", False, None),
                              ("failed", False, None), ("interrupted", False, None), ("imported", False, None),
                              ("done", False, "Checking…"), ("done", False, "Stopping…")):
        w = _word(state, live, held, 0)
        assert w == NOT_CHECKED, (state, live, held)
        assert "0" not in w and "reaches" not in w


@sts.needs_node
def test_a_count_says_what_the_inside_scan_saw_and_that_inbound_is_not_checked():
    """The devices on approved public addresses are what the inside scan saw, not what the internet reaches."""
    assert _word("running", True, None, 3) == "3 on approved public addresses; from outside: not checked yet (no outside scan)"
    assert _word("done", False, None, 1) == "1 on approved public addresses; from outside: not checked yet (no outside scan)"
    assert "reaches" not in _fn(CARD.read_text(), "export function inetWord(feed, ctx, n) {")


def test_the_card_title_says_where_the_devices_answered():
    card = CARD.read_text()
    assert "answers', 'answer')} from the internet" not in card
    assert "${M.pl(n, 'answers', 'answer')} on the public addresses you approved</h2>" in card


def test_the_report_says_its_open_services_are_seen_from_inside():
    html = (UI.parents[2] / "scanengine" / "templates" / "report-annex.html").read_text()     # NEXT 168 R1: v2 Annex B
    sec = html[html.index('<section id="annex-b"'):html.index('<section id="annex-c"')]
    assert ("Open on your own networks as the inside scan saw them. What is open to the internet needs an outside scan, "
            "which this report does not include.") in sec


def test_both_pages_pass_the_words_and_the_scene_escapes_them():
    assert "plane: true, inetWord: (n) => inetWord(feed, ctx, n), keep: cards" in MAP.read_text()
    assert "plane: true, inetWord: (n) => inetWord(feed, ctx, n)," in MAIN.read_text()
    scene = SCENE.read_text()
    assert "w = opt.inetWord ? opt.inetWord(nInet) :" in scene and "<b>The internet</b><span>${esc(w)}</span>" in scene
    assert "no outside scan yet'}" not in scene                                                    # the old unconditional 0 is gone


@sts.needs_node
def test_the_ring_takes_the_steps_count_only_when_it_is_whole():
    scene = SCENE.read_text()
    assert "const ls = s.liveStep; if (Number.isInteger(ls?.done) && ls.of > 0) return { share:" in scene
    src = """
const f = (ls) => (Number.isInteger(ls?.done) && ls.of > 0 ? 'step' : 'scan');
console.log(JSON.stringify([f({ done: 8, of: 14 }), f({ done: null, of: 14 }), f({ done: 0, of: 0 }), f(null)]));"""
    assert _node(src) == ["step", "scan", "scan", "scan"]


def test_many_zones_stay_on_the_host():
    lay = SCENE.read_text()
    assert "const gap = zs.length > 1 ? Math.min(PLANE_GAP, Math.max(8, (R - L - zs.length * PLANE_MINW) / (zs.length - 1))) : 0, room = Math.max(1, R - L - gap * (zs.length - 1));" in lay
    assert "x = xr0 + gap;" in lay and "x = xr0 + PLANE_GAP;" not in lay


def test_a_stop_change_repaints_the_words():
    """re-review 53720f4e MUST-1: a Stop or slot change with no feed tick (a done run) repaints the plane, so the words follow heldEnd."""
    assert "stopChanged() { words2(); sc.redrawTwin(); sc.schedule(); inetCard.again(); }," in MAP.read_text()
    assert "stopChanged() { emptyLine(); stepCard(); stepStrip(); sc.redrawTwin(); sc.schedule(); }," in MAIN.read_text()


def test_on_a_phone_the_view_buttons_and_names_keep_off_the_internet():
    """Build 4 phone shots (390 px): Live's view buttons sat over The internet and counted as a foot box at the top (zones squeezed);
    a group's name could climb over The internet's words or off the top."""
    css, scene = (UI / "dash/atlas/style.css").read_text(), SCENE.read_text()
    narrow = css[css.index("@media (max-width: 1100px) {"):]
    assert ".at.plane .at-pov { top: 392px; bottom: auto; max-width: none; }" in narrow[:narrow.index("\n}\n")]
    assert "@media (max-width: 640px) { .at-lab { font-size: 10.5px; } .at-lab b { font-size: 15px; }" in css
    un = scene[scene.index("  function unclash() {"):scene.index("\n  function ", scene.index("  function unclash() {") + 10)]   # the whole function (RING-B-30N grew it)
    assert "const sky = opt.plane && labs.querySelector('.at-lab.inet');" in un
    assert un.index("placed.push(box(parseFloat(sky.style.left) - w / 2") < un.index("for (const e of els) {")


def test_the_internet_sits_between_the_side_cards_and_always_has_its_words():
    """Click-through 29 Nov (80c238e5): with the map's Internet layer on at 1440 its card (crossing the middle) counted as a right card,
    so The internet sat half under the search card; on Live with no device yet the gold dot showed without its words."""
    scene = SCENE.read_text()
    lay = scene[scene.index("function layoutPlane(nets) {"):scene.index("  function sync() {")]
    assert "keep.filter((c) => c.l < W * .25 && c.r < W / 2)" in lay and "keep.filter((c) => c.r > W * .75 && c.l > W / 2)" in lay
    assert lay.index("sky = [((midTop[0] + midTop[1]) / 2 - ox) / sc") < lay.index("if (!zs.length) return [];")   # an empty plane has it too
    assert "if (nInet || opt.plane) { const [x, y0]" in scene and "opt.plane && recs.size" not in scene


def test_the_map_never_labels_a_count_from_the_internet():
    """critical-reviewer 1585ce64 MUST-1: the chip read "From the internet 0" after a finished scan; SHOULD-1: the device tag and the
    panel caption made the same inbound claim. All three now say public address, and the chip's title says inbound is not checked."""
    mp = MAP.read_text()
    assert "From the internet" not in mp
    assert "{ id: 'inet', label: 'Public addresses', test: (r) => r.inet, glyph: 'inet', layer: true }," in mp
    assert "if (c.id === 'inet' && !why) why = 'Devices the inside scan found on the public addresses you approved. Open to the internet: not checked yet (no outside scan).';" in mp
    assert "<span class=\"mp-inet\">Public address</span>" in mp and "<span class=\"mp-cap\">Public address</span>" in mp
    assert "reachable from the internet" not in (UI / "feed.js").read_text()
