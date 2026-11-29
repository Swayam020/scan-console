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
    assert "el.addEventListener('toggle', onToggle);" in KEY and "el.removeEventListener('toggle', onToggle); el.remove();" in KEY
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
    assert "A beam over the light: critical (tall) or high (short)." in KEY and "A white ring: the device you selected." in KEY
    assert "${news ? row('news'" in KEY and "${inet ? row('inet'" in KEY and "height === 'pole'" in KEY


def test_no_feed_data_in_the_key():
    assert "feed" not in KEY.split("export function keyRows")[1] and "ctx" not in KEY


def test_mounted_on_internet_facing_and_the_map():
    inet = (UI / "pages/internet.js").read_text(); mp = (UI / "pages/map.js").read_text()
    assert "import { mountKey } from '../dash/atlas/key.js';" in inet and "import { mountKey } from '../dash/atlas/key.js';" in mp
    assert "mountKey($('.in-key'), { height: 'beam', news: true, inet: true, up: true, cls: 'in-mk' });" in inet and "key.destroy(); unslot();" in inet
    assert "mountKey($('.mp-legend'), { height: 'pole', news: true, inet: true, cls: 'mp-key' });" in mp and "key.destroy(); sc.destroy();" in mp
    assert ".mp-legend:has(.mk[open]) { z-index: 7; max-height: calc(100% - 40px); overflow-y: auto;" in (UI / "pages/map.css").read_text()
    assert ".mk.up .mk-panel { position: absolute; z-index: 6; left: 0; bottom: calc(100% + 8px);" in CSS
