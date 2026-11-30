"""UI tonight item 5 (Swayam 29 Nov, real-scan test: "a small place where it shows what icons represent what"): one shared,
collapsible "What each mark means" key (dash/atlas/key.js) of the marks scene.js draws, mounted on Internet-facing and the
Network map (Live mounts the same component). Its words are the pages' own lines, so the key and the lines never disagree."""
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app/static/ui"
KEY = (UI / "dash/atlas/key.js").read_text()
CSS = (UI / "dash/atlas/key.css").read_text()


def test_one_native_collapsible_key_shut_by_default_and_remembered():
    assert "document.createElement('details')" in KEY and "<summary>" in KEY and "What each mark means</summary>" in KEY
    assert "el.open = localStorage.getItem(OPEN) === '1';" in KEY                  # shut unless the user opened it before
    assert "el.addEventListener('toggle', onToggle); el.addEventListener('keydown', onKey);" in KEY and "el.removeEventListener('keydown', onKey); el.remove();" in KEY
    assert "if (e.key === 'Escape' && el.open) { e.stopPropagation(); el.open = false; el.querySelector('summary').focus(); }" in KEY
    assert "l.href = new URL('./key.css', import.meta.url).href" in KEY and ".mk > summary:focus-visible" in CSS


def test_every_mark_scene_draws_has_a_row_in_the_pages_own_words():
    live = (UI / "dash/atlas/main.js").read_text(); page = (UI / "pages/map.js").read_text()
    # pen item 5 (29 Nov): Live's card no longer repeats the legend: each mark's meaning is in the key only
    for words in ("Grey: found, still being checked", "Aqua rings: news in the last minute", "Grey rings: not checked for known vulnerabilities",
                  "Dashed rings: fragile devices, left alone", "A hollow centre: not confirmed.", "The big aqua ring: how far"):
        assert words in KEY and words not in live, words
    assert "busy: true, ring: true, guess: true, cls: 'at-mk' });" in live and "${ring ? row('news', 'The big aqua ring:" in KEY
    for words in ("Taller light = worse problem.", "Gold line = a device on a public address you approved."):
        assert words in KEY and words in page, words
    for w in ("Critical", "High", "Medium", "Low", "Nothing found (we cannot see inside the device)", "A match with no score", "Possible matches: check first"):   # b9 S5
        assert f"'{w}'" in KEY, w
    assert "A beam over the light: critical (tall) or high (short)." in KEY and "A white ring: the device you selected or point at." in KEY
    assert "${news ? row('news'" in KEY and "${inet ? row('inet'" in KEY and "height === 'pole'" in KEY


def test_no_feed_data_in_the_key():
    assert "feed" not in KEY.split("export function keyRows")[1] and "ctx" not in KEY


def test_mounted_on_internet_facing_and_the_map():
    # ONE-MAP (29 Nov): Internet-facing is the map's Internet layer now, so the map's key is the one key
    assert not (UI / "pages/internet.js").exists()
    mp = (UI / "pages/map.js").read_text()
    assert "import { mountKey } from '../dash/atlas/key.js';" in mp
    assert "mountKey($('.mp-legend'), { height: 'plane', news: true, inet: true, guess: true, cls: 'mp-key' });" in mp and "key.destroy(); inetCard.destroy(); sc.destroy();" in mp
    assert ".mp-legend:has(.mk[open]) { z-index: 7; max-height: calc(100% - 40px); overflow-y: auto;" in (UI / "pages/map.css").read_text()
    assert "const open = $('.mp-key[open] .mk-panel'), lift = open ? open.offsetHeight + 8 : 0;" in mp   # review 65f25428 finding 1: rows never move for an open key
    assert "[[$('.mp-find'), 0], [$('.mp-legend'), lift], [$('.mp-layer'), 0]].filter(([e]) => !e.hidden)" in mp and "b: a.bottom - c.top + 8 - up" in mp
    assert ".mk.up .mk-panel { position: absolute; z-index: 6; left: 0; bottom: calc(100% + 8px);" in CSS


def test_item7_the_map_picture_is_centred_and_fills_its_room():
    """UI tonight item 7 (Swayam 29 Nov, real scan: the map's disc sat off-centre with a big empty area): the map uses the same
    centring as Internet-facing (opt.low between opt.ceil and the device card, never below it) and grows rows to fill."""
    # the Atlas target (Swayam approved 26-27 Nov, again 29 Nov 17:38) replaces it: one plane across the whole host, each group a zone
    # sized by its count (at least its name's width), under the find and key cards and over the device card and the twin
    mp, scene = (UI / "pages/map.js").read_text(), (UI / "dash/atlas/scene.js").read_text()
    assert "plane: true, inetWord: (n) => inetWord(feed, ctx, n), keep: cards, clear: foot, pick:" in mp
    lay = scene[scene.index("function layoutPlane(nets) {"):scene.index("  function sync() {")]
    assert "hz = oy + HOR * sc, L = 28, R = W - 28;" in lay and "const wt = zs.map((n) => n.devices.length ** .6);" in lay
    assert "PLANE_MINW" in lay and "keep.filter(over).map((c) => c.b + 96)" in lay
