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
    for words, where in (("Grey: found, still being checked", live), ("Aqua rings: news in the last minute", live),
                         ("Grey rings: not checked for known vulnerabilities", live), ("Dashed rings: fragile devices, left alone", live),
                         ("A hollow centre: not confirmed.", live), ("Taller light = worse problem.", page),
                         ("Gold line = a device on a public address you approved.", page)):
        assert words in KEY and words in where, words
    for w in ("Critical", "High", "Medium", "Low", "Nothing found", "A match with no score"):
        assert f"'{w}'" in KEY, w
    assert "A beam over the light: critical (tall) or high (short)." in KEY and "A white ring: the device you selected or point at." in KEY
    assert "${news ? row('news'" in KEY and "${inet ? row('inet'" in KEY and "height === 'pole'" in KEY


def test_no_feed_data_in_the_key():
    assert "feed" not in KEY.split("export function keyRows")[1] and "ctx" not in KEY


def test_mounted_on_internet_facing_and_the_map():
    inet = (UI / "pages/internet.js").read_text(); mp = (UI / "pages/map.js").read_text()
    assert "import { mountKey } from '../dash/atlas/key.js';" in inet and "import { mountKey } from '../dash/atlas/key.js';" in mp
    assert "mountKey($('.in-key'), { height: 'beam', news: true, inet: true, up: true, cls: 'in-mk' });" in inet and "destroy() { unslot(); key.destroy(); sc.destroy();" in inet
    assert "mountKey($('.mp-legend'), { height: 'pole', news: true, inet: true, cls: 'mp-key' });" in mp and "key.destroy(); sc.destroy();" in mp
    assert ".mp-legend:has(.mk[open]) { z-index: 7; max-height: calc(100% - 40px); overflow-y: auto;" in (UI / "pages/map.css").read_text()
    assert "const open = $('.mp-key[open] .mk-panel'), lift = open ? open.offsetHeight + 8 : 0;" in mp   # review 65f25428 finding 1: rows never move for an open key
    assert "[[$('.mp-find'), 0], [$('.mp-legend'), lift]]" in mp and "b: a.bottom - c.top + 8 - up" in mp
    assert ".mk.up .mk-panel { position: absolute; z-index: 6; left: 0; bottom: calc(100% + 8px);" in CSS


def test_item7_the_map_picture_is_centred_and_fills_its_room():
    """UI tonight item 7 (Swayam 29 Nov, real scan: the map's disc sat off-centre with a big empty area): the map uses the same
    centring as Internet-facing (opt.low between opt.ceil and the device card, never below it) and grows rows to fill."""
    mp = (UI / "pages/map.js").read_text()
    assert "keep: cards, floor: cardTop, ceil: () => 12, low: true, fill: 0.9, pick:" in mp
