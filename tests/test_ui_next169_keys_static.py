"""NEXT 169 K5-K7 + K8 (frame part), ui-1: the console by keyboard alone. K5: the drawer is a modal dialog and Tab / Shift+Tab stay
inside it while it is open (Escape closes it, as before). K6: on the map's 2D view each device is a key stop (a named button),
Enter or Space picks it, and a redraw keeps the keyboard on the same device. K7: the search pill shows the global focus ring, the
2D device its own. K8: the CVE drawer's device rows take Enter or Space as a click does. Checked by keyboard on the render kit
(/data/agentic/p2b-renders-20261127/k5-k8-patches/renders/)."""
from pathlib import Path

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
TPL = Path(__file__).resolve().parent.parent / "app" / "templates" / "ui.html"


def test_next169_k5_the_drawer_is_a_modal_dialog_that_keeps_tab_inside():
    assert '<aside class="drawer" id="drawer" role="dialog" aria-modal="true" aria-labelledby="drawer-title" hidden></aside>' in TPL.read_text()
    f = (UI / "frame.js").read_text()
    trap = f[f.index("// NEXT 169 K5:"):f.index("});", f.index("// NEXT 169 K5:")) + 3]
    assert "if (e.key !== 'Tab' || !d.classList.contains('on')) return;" in trap
    assert "if (!d.contains(here)) { e.preventDefault(); (e.shiftKey ? last : first).focus(); }" in trap
    assert "else if (e.shiftKey && here === first) { e.preventDefault(); last.focus(); }" in trap
    assert "else if (!e.shiftKey && here === last) { e.preventDefault(); first.focus(); }" in trap
    assert ".filter((x) => x.offsetParent !== null);" in trap               # only what can be seen takes the focus


def test_next169_k6_k7_the_2d_view_devices_are_key_stops_with_their_own_ring():
    sc = (UI / "dash" / "atlas" / "scene.js").read_text()
    assert "const key = named ? ` tabindex=\"0\" role=\"button\" aria-label=\"${esc(`${r.name}, ${levelText(r).toLowerCase()}`)}\"` : '';" in sc
    assert "<circle class=\"tw-hit\" cx=\"${cx}\" cy=\"${cy}\" r=\"4\" fill=\"transparent\"/>" in sc
    assert "role=\"${named ? 'group' : 'img'}\"" in sc                    # the small twin stays one picture
    m = (UI / "pages" / "map.js").read_text()
    assert "const g = (e.key === 'Enter' || e.key === ' ') && e.target.closest?.('.mp-flat [data-id]');" in m
    assert "if (g) { e.preventDefault(); pick(g.dataset.id); return; }" in m
    assert "const had = document.activeElement?.closest?.('.mp-flat [data-id]')?.dataset.id;" in m
    assert ".find((n) => n.dataset.id === had)?.focus({ preventScroll: true });" in m
    css = (UI / "pages" / "map.css").read_text()
    assert ".mp-search:has(input:focus-visible) { outline: 2px solid var(--signal); outline-offset: 2px; }" in css
    assert ".mp-flat [data-id]:focus-visible .tw-hit { stroke: var(--signal); stroke-width: 1.2; }" in css


def test_next169_k8_the_cve_drawers_device_rows_take_the_keyboard():
    f = (UI / "frame.js").read_text()
    assert "<tr class=\"click\" data-dev=\"${esc(v.id)}\" tabindex=\"0\" role=\"button\">" in f
    assert ("$('#drawer').addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { const r = e.target.closest('tr.click');"
            " if (r) { e.preventDefault(); r.click(); } } });") in f


def test_review_b39734bf_should1_the_drawer_trap_never_takes_tab_from_the_stop():
    frame = (Path(__file__).resolve().parents[1] / "app/static/ui/frame.js").read_text()
    trap = frame[frame.index("const d = $('#drawer'); if (e.key !== 'Tab'"):]
    trap = trap[:trap.index("\n});")]
    assert trap.index("if (document.activeElement?.closest?.('.ui-stop')) return;") < trap.index("e.preventDefault()")
