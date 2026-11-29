"""UI polish item 3, the part every direction shares (pen UI-POLISH-28N, 28 Nov): Live's landscape can be turned (drag), zoomed
(wheel, pinch, + and -) and moved (shift-drag), with named views (Overview, Low, Top-down, Reset); it is alive while a stage runs.
The layout is untouched: the camera only moves the eye. The scene is shared with the Network map, which since build 9 item 3 passes
the camera too (Internet-facing is gone: ONE-MAP). Static pins only; the renders
are the builder's, on the fakes."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
SCENE = UI / "dash" / "atlas" / "scene.js"
LIVE = UI / "dash" / "atlas" / "main.js"
CSS = UI / "dash" / "atlas" / "style.css"
MAP = UI / "pages" / "map.js"
POV = UI / "dash" / "atlas" / "pov.js"                         # the view toolbar, shared by Live and the map (build 9 item 3)
INTERNET = UI / "pages" / "internet.js"


def _body(text, start, end):
    return text[text.index(start):text.index(end, text.index(start))]


def test_live_and_the_map_turn_the_view():
    """build 9 item 3 (Swayam 29 Nov 22:3x, "why isnt there drag and zoom out zoom in here"): the map turns and zooms like Live,
    with the same toolbar (pov.js), and with Live's camera it frames the devices as Live does; only Live is alive (no alive: on the map)."""
    live, page = LIVE.read_text(), MAP.read_text()
    assert not INTERNET.exists()                                   # ONE-MAP (29 Nov): Internet-facing is the map's Internet layer
    assert "camera: true, alive, viewChanged, wheelHint, twin: hud.twin," in live
    assert "camera: true, viewChanged: povBar.viewChanged, wheelHint: povBar.wheelHint," in page and "alive:" not in page
    for text in (live, page):
        assert "import { POV_HTML, wirePov } from" in text and "${POV_HTML}" in text and "povBar.bind(sc);" in text and "povBar.destroy();" in text
    assert "povBar.pov.hidden = !all.length || flat;" in page      # no controls over an empty scene or the big 2D view
    assert "povBar.pov.hidden = flat || !sc.recs().size;" in page
    assert "return [$('.mp-dev'), $('.at-twin'), povBar.pov].filter((e) => !e.hidden)" in page   # the map's plane keeps clear of the toolbar
    css = (MAP.parent / "map.css").read_text()
    assert ".mp .at-pov { bottom: calc(24px + var(--mp-foot, 220px) + 12px); flex-direction: column-reverse; }" in css
    assert ".mp .at-pov:not(:hover):not(:focus-within) .at-hint { display: none; }" in css
    assert "  .mp .at-pov { top: 396px; bottom: auto; }" in css
    # review 29833161 SHOULD: a pick changes the device card's height with no repaint, so the toolbar's place is set after a pick too
    assert "function pick(id) { picked = id; sc.select(id); drawDevice(); foot2();" in page and page.count("foot2()") == 4   # + onShort (frame C, b9 mapfit)
    assert "function foot2() { root.style.setProperty('--mp-foot', `${Math.max(el.dev.offsetHeight, $('.at-twin').offsetHeight)}px`); }" in page
    assert ".mp .at-wheel { left: 50%; bottom: calc(24px + var(--mp-foot, 220px) + 12px); }" in css and "  .mp .at-wheel { top: 12px; bottom: auto; }" in css
    style = (LIVE.parent / "style.css").read_text()   # the same slim toolbar as Live's
    assert ".at.plane .at-chips button, .at.mp .at-chips button { padding: 4px 9px; font-size: 11.5px; }" in style
    assert ".at.plane .at-reset, .at.mp .at-reset { padding: 4px 9px; font-size: 11.5px; }" in style


def test_lives_home_looks_down_a_little_and_every_other_page_keeps_the_frames_view():
    """Pen ruling 28 Nov (pool spread, option a, toward frame A that Swayam picked): from the frame's own shallow view a pool of
    51 lights is a flat oval about 280 x 70 px and its lights overlap however they are spread, so Live's home (A Neighbourhoods,
    the only page with a camera) looks down HOME_TILT more. The Overview and Reset buttons go back to that home. The map and
    Internet-facing pass no camera: their home stays the frame's projection, prj0, exactly (rendered pixel-identical)."""
    scene = SCENE.read_text()
    assert "const HOME_TILT = 0.27, FIT_WORK = 600;" in scene
    assert "const homeT = opt.camera && opt.hoods ? HOME_TILT : 0, VW = { ...VIEWS, overview: { ...VIEWS.overview, tilt: homeT } };" in scene
    assert "const cam = { yaw: 0, tilt: homeT, k: 1, px: 0, pz: 0 };" in scene
    assert "if (homeT && ds.length) clearAtHome(ds, grow, keep);" in scene   # the plains are fitted as seen from that home
    # the fit sees what Live's home sees: the same eye as a turned view (basis, prjV), never the camera's current one
    fit = _body(scene, "function clearAtHome(ds, grow, keep) {", "function sync() {")
    assert "const home = { yaw: 0, tilt: homeT, k: 1, px: 0, pz: 0 }" in fit and "basis(home, pivOf(ds))" in fit and "prjV(B," in fit
    assert "prj(" not in fit and "cam." not in fit and "V." not in fit and "V =" not in fit
    # bounded: one fit scores at most FIT_WORK plains, calls x networks (review MUST-1), counted and never timed so every machine
    # draws the same scan the same (ui-1's walk 29 Nov), and the outline tests run only where the boxes meet; the search itself is
    # run for real in test_ui_live_fit_node.py
    assert "const HOME_TILT = 0.27, FIT_WORK = 600;" in scene and "fitSearch(F, E, DX, (at) => { put(at); return bad(); }, Math.max(1, Math.floor(FIT_WORK / ds.length)));" in fit
    search = _body(scene, "export function fitSearch(", "export function createScene(")
    assert "export function fitSearch(F, E, DX, score, budget = Infinity) {" in search   # no clock parameter
    assert "performance.now" not in search and "Date.now" not in search and "now(" not in search
    assert "const near = (j, c) => rb[j] && meets(rb[j], c) && touches(rings[j], c);" in fit
    live = LIVE.read_text()
    assert "keep: cards, clear });" in live                                 # it keeps off the point-of-view buttons, the twin and the steps
    clear = _body(live, "function clear() {", "const off = feed.on(")
    assert "[pov, root.querySelector('.at-twin'), root.querySelector('.at-steps')]" in clear


def test_the_home_view_is_the_frames_own_projection():
    scene = SCENE.read_text()
    assert "const prj0 = (x, z, y = 0) => { const s = FOC / (z + CAM); return [CX + x * s, HG + (CH - elev(x, z) - y) * s, s * MK]; };" in scene
    assert "const HG = FIELD ? HOR - FIELD_LIFT : HOR;" in scene and "let MK = 1;" in scene   # off the field: HG = HOR, MK = 1, as before
    assert "if (!opt.camera || atHome()) { V = null; return; }" in scene
    assert "if (!V) return prj0(x, z, y);" in scene                      # at home (and on the map) every point is drawn as before
    lay = _body(scene, "function layout(nets) {", "function sync() {")
    assert "prj0(0, DEPTH[r]" in lay and "prj(" not in lay.replace("prj0(", "")   # the layout never follows the camera
    assert "dists.map((d) => prj0(d.cx, d.cz)[1])" in scene and "dists.map((d) => prj0(d.cx, d.cz + d.rz)[1])" in scene   # nor the map's floor fit


def test_nothing_behind_the_eye_is_drawn():
    scene = SCENE.read_text()
    assert "if (zc < NEAR) return [NaN, NaN, 0];" in scene
    paint = _body(scene, "function paint() {", "// ---------- the words on the scene")
    assert paint.count("if (!(s > 0)) continue;") == 1 and "if (!(s > 0)) return;" in paint   # the lights, the internet's paths
    ground = _body(scene, "function paintGround(g) {", "function ground() {")
    assert ground.count("!(s > 0)") == 3                                  # the pools, the ground's dots, the neighbourhoods' pools
    assert "if (!Number.isFinite(px)) return null;" in scene             # screenPosition: no card for a light behind the eye
    assert "if (V && !(prj(d.cx, d.cz)[2] > 0)) return '';" in scene     # no name for a district behind the eye


def test_the_camera_keeps_in_reach_and_a_drag_is_never_a_click():
    scene = SCENE.read_text()
    assert "const TILT = [-0.08, 1.35], ZOOM = [0.35, 1.8], PAN = 900;" in scene
    assert "cam.tilt = clamp(cam.tilt, TILT[0], TILT[1]); cam.k = clamp(cam.k, ZOOM[0], FIELD ? FIT_K : ZOOM[1]);" in scene   # build 10: a fixed cap, never raised by a past fit
    assert "if (drag?.moved) skipClick = true;" in scene
    down = _body(scene, "const onDown = (e) => {", "function onDrag(e)")
    assert "clearTimeout(hoverT);" in down                                # review SHOULD: no tooltip lands on a drag
    assert "cv.addEventListener('pointercancel', onUp);" in scene
    assert "const onClick = (e) => { if (skipClick) { skipClick = false; return; }" in scene
    assert "if (!drag.moved && Math.hypot(e.clientX - drag.x, e.clientY - drag.y) < 5) return true;" in scene
    # pen ruling 28 Nov: the page never traps the wheel: a plain wheel scrolls the page and says how to zoom; Ctrl/Cmd + wheel zooms
    wheel = _body(scene, "const onWheel = (e) => {", "if (opt.camera) {")
    assert "if (!e.ctrlKey && !e.metaKey) { opt.wheelHint?.(); return; }\n    e.preventDefault();" in wheel
    assert wheel.count("preventDefault") == 1
    pov = POV.read_text()
    assert '<p class="at-wheel" aria-hidden="true" hidden>Ctrl + scroll to zoom</p>' in pov
    assert "const wheelHint = () => { if (said) return; said = true;" in pov and "destroy() { clearTimeout(t);" in pov
    assert "drag to turn · Ctrl + scroll to zoom · shift-drag to move" in pov and "· scroll to zoom" not in pov
    css = CSS.read_text()
    assert ".at-scene.cam { touch-action: pan-y; }" in css and "touch-action: none" not in css   # touch never traps the page either


def test_the_device_keys_stay_and_the_camera_keys_are_apart():
    scene = SCENE.read_text()
    keys = _body(scene, "const CAM_KEYS = {", "const onFocus")
    assert "if (opt.camera && CAM_KEYS[e.key]) { e.preventDefault(); hideTip(); CAM_KEYS[e.key](); return; }" in keys
    assert "if (e.key.startsWith('Arrow'))" in keys and "(e.key === 'Enter' || e.key === ' ') && foc" in keys and "e.key === 'Escape'" in keys
    cam_keys = re.search(r"const CAM_KEYS = \{(.*?)\};", scene).group(1)
    assert not re.search(r"'(Arrow\w*|Enter| |Escape)'", cam_keys)        # no camera key takes a device key


def test_the_alive_motion_never_runs_while_the_scan_is_held():
    live, scene = LIVE.read_text(), SCENE.read_text()
    # the same condition as the pill's live dot: no Stop out, its stop confirmed, the slot read
    assert "const alive = () => feed.state.phase.live && !ctx.stopFailed?.() && !ctx.stopping?.() && !checkingSlot();" in live
    assert ("const moving = () => Boolean(opt.alive?.()) && !rm?.matches && !document.hidden && Boolean(feed.state?.phase?.live)"
            " && dists.length > 0;") in scene
    assert "const rm = window.matchMedia?.('(prefers-reduced-motion: reduce)');" in scene
    # feat/ui-live3 (Swayam 29 Nov "very jittery"; replaces the 28 Nov 24/30 caps): a frame on every display refresh, an even 30 a
    # second (every second refresh) on a machine whose paint averages over SLOW_MS; the loop still stops when nothing moves
    assert "const SLOW_MS = 9, FAST_MS = 6, HALF_MS = 1000 / 30," in scene
    assert "const due = (now, last) => now - last >= frameMs - 4;" in scene
    assert "frameMs = paintAvg > SLOW_MS ? HALF_MS : paintAvg < FAST_MS ? 0 : frameMs;" in scene
    lk = _body(scene, "function look() {", "function setCam(c) {")
    assert "if (!due(now, camLast)) { camRaf = requestAnimationFrame(frame); return; }" in lk and "camLast = now; paint(); labels();" in lk
    assert "{ aliveLast = now; paint(); }" in scene
    # a held scan stops it at its next frame: each frame reads alive() (the Stop's own lines), so stopChanged needs no new call
    loop0 = _body(scene, "function alive(now) {", "const onVis")
    assert "if (!moving()) { paint(); return; }" in loop0                 # the still frame at once (final read NIT)
    assert "if (due(now, aliveLast) && !camRaf) { aliveLast = now; paint(); }" in loop0   # a moving camera paints its own frames
    assert "opt.after?.(); wake(); }" in scene                            # it starts again with the next render (the feed's ticks)
    paint = _body(scene, "function paint() {", "// ---------- the words on the scene")
    assert "still = !moving()" in paint and "const b = still ? 1 :" in paint and "if (!still && !d.h) {" in paint   # still = the frame's look
    assert "if (!still && d.h) beam(g, d, t);" in paint                   # the neighbourhoods' beam and ripple: only while alive too
    bm = _body(scene, "function beam(g, d, t) {", "function paint() {")
    assert "rippleAt" in bm and "rippleAt" not in paint                  # the ripple is drawn only inside beam(), so never while held
    assert scene.count("beam(g, d, t);") == 1 and scene.count("beam(") == 2   # beam() has one caller, behind !still (final read NIT 3)
    # data repaints are unchanged: at most 4 a second; the idle frames paint only (no sync, no words)
    assert "const MIN_PAINT_MS = 250;" in scene
    loop = _body(scene, "function alive(now) {", "const onVis")
    assert "sync()" not in loop and "render()" not in loop and "labels()" not in loop


def test_the_named_views_and_their_controls():
    live, scene, pov = LIVE.read_text(), SCENE.read_text(), POV.read_text()
    assert ("const VIEWS = { overview: { yaw: 0, tilt: 0, k: 1 }, low: { yaw: 0.42, tilt: -0.06, k: 0.85 }, "
            "top: { yaw: 0, tilt: 1.32, k: 1.05 } };") in scene
    assert "goTo(name === 'reset' ? { ...VW.overview, px: 0, pz: 0 } : VW[name] || VW.overview)" in scene   # Reset and Overview: Live's home
    assert ("const viewName = () => Object.keys(fitFor).find((n) => sameCam(cam, fitFor[n])) || "
            "Object.keys(VW).find((n) => ['yaw', 'tilt', 'k'].every((q) => Math.abs(cam[q] - VW[n][q]) < 1e-3)) || null;") in scene   # build 10: a fitted view counts too
    assert "ms = rm?.matches ? 0 : 450" in scene                          # reduced motion: a named view is reached at once
    for word in ('data-view="overview" aria-pressed="true">Overview<', 'data-view="low" aria-pressed="false">Low<',
                 'data-view="top" aria-pressed="false">Top-down<', 'data-view="reset">Reset<',
                 'data-zoom="in" aria-label="Zoom in">+<', 'data-zoom="out" aria-label="Zoom out">−<'):
        assert word in pov
    assert 'class="at-pov" role="group" aria-label="Point of view" hidden' in pov
    assert "if (b.dataset.view !== 'reset') b.setAttribute('aria-pressed', String(b.dataset.view === name));" in pov   # Reset is never pressed
    assert "pov.hidden = !sc.recs().size;" in live                        # no controls over an empty scene
    assert "destroy() { off(); hudRO?.disconnect(); povBar.destroy(); cancelAnimationFrame(numRaf); markKey.el.removeEventListener('toggle', keyRoom); window.removeEventListener('resize', keyRoom); markKey.destroy(); sc.destroy(); root.remove(); }," in live
    assert "destroy() { clearTimeout(t); pov.removeEventListener('click', onPov); }" in pov   # final3: the key cap's listeners
    d = _body(scene, "destroy() {", "hideTip();\n    },")
    for f in ("cancelAnimationFrame(aliveRaf)", "cancelAnimationFrame(camRaf)", "cancelAnimationFrame(twRaf)",
              "removeEventListener('visibilitychange', onVis)", "removeEventListener('wheel', onWheel)", "removeEventListener('pointerdown', onDown)"):
        assert f in d


def test_live_is_neighbourhoods_and_the_map_keeps_its_districts():
    """Swayam's pick 28 Nov (item 3 = A Neighbourhoods): Live's network is a flat plain with one pool per device type round its
    middle; the map and Internet-facing keep their discs and hills (rendered pixel-identical to 289b98db on the kit)."""
    # the Atlas target (Swayam approved 26-27 Nov, again 29 Nov 17:38): Live and the map draw one wide plane (opt.plane); hoodsOf
    # stays in scene.js (its node test runs it) but no page passes opt.hoods now
    live, scene, page = LIVE.read_text(), SCENE.read_text(), MAP.read_text()
    assert "districts: () => M.districtsOf(feed.meta, feed.state), plane: true," in live and "plane: true," in page
    assert "hoods" not in live and "hoods" not in page
    assert "const elev = opt.hoods || opt.plane ? () => 0 : hills;" in scene   # the plane is flat
    assert "if (opt.hoods) { const h = hoodsOf(" in scene and "const rx = Math.min(720, Math.max(opt.minR || 200, k * Math.sqrt(c) + 70));" in scene
    h = _body(scene, "export function hoodsOf(devices, classes, classOf) {", "export function createScene(")   # run for real in test_ui_live_hoods_node.py
    # every device is in exactly one pool (an unknown type goes to "not identified yet"); no device is invented or dropped
    assert "const by = new Map(classes.map((c) => [c.id, []]));" in h
    assert "for (const v of devices) (by.get(classOf(v)) || by.get('unknown')).push(v);" in h
    assert "const h = hoodsOf(n.devices, M.CLASSES, M.classOf)," in scene
    assert "label: c.label, list: by.get(c.id).sort(byFound) })).filter((g) => g.list.length);" in h
    assert "const list = d.h ? d.h.gs.flatMap((g) => g.list) : d.n.devices.slice().sort(byFound);" in scene
    # a pool's name is the product's own type name, escaped, with its count
    assert '<div class="at-hood" style="left:${x.toFixed(1)}px;top:${y.toFixed(1)}px">${esc(h.label)}<span class="mono">${fmt(h.list.length)}</span></div>' in scene
    # a ripple only when a step really finished (the feed's stages), never on the first read
    assert "if (opt.hoods && stepsDone != null && done > stepsDone) rippleAt = performance.now();" in scene


def test_several_networks_never_overlap_and_pool_names_never_cover_names():
    scene = SCENE.read_text()
    lay = _body(scene, "function layout(nets) {", "function sync() {")
    assert "const shift = Math.max(0, far + 60 - Math.min(...row.map((d) => d.cz - d.rz)));" in lay   # a row of plains starts behind the one in front
    assert "far = Math.max(far, ...row.map((d) => d.cz + d.rz));" in lay
    un = _body(scene, "function unclash() {", "function twinSVG(")
    assert "e.hidden = took.some((p) =>" in un and "const took = placed.slice();" in un


def test_finish_pass_item7_the_view_buttons_are_one_toolbar_with_tips():
    """Swayam's finish pass item 7 (29 Nov): Overview / Low / Top-down, the zoom and Reset sit in one small toolbar, each with a tip
    on hover or keyboard focus; the right-hand tips open leftwards so none runs off the screen."""
    live, css = POV.read_text(), (LIVE.parent / "style.css").read_text()   # pov.js (build 9: Live and the map share it)
    i = live.index('<div class="at-tools">'); tools = live[i:live.index("\n      </div>\n", i)]
    for word in ('data-tip="The whole network at an angle" data-view="overview"', 'data-tip="Lower and turned: closer to the devices" data-view="low"',
                 'data-tip="Looking down, like a map" data-view="top"', 'data-tip="Zoom in (or Ctrl + scroll)" data-zoom="in"',
                 'data-tip="Zoom out (or Ctrl + scroll)" data-zoom="out"', 'class="at-reset" data-tip="Back to the starting view" data-view="reset"'):
        assert word in tools, word
    assert tools.count('class="at-sep" aria-hidden="true"') == 2
    assert ".at-tools { display: flex; align-items: center; gap: 4px; padding: 4px; background: var(--d3-night-card);" in css
    assert ".at-tools [data-tip]::after { content: attr(data-tip);" in css
    assert ".at-tools [data-tip]:hover::after, .at-tools [data-tip]:focus-visible::after { opacity: 1; transition-delay: .3s; }" in css
    assert ".at-tools .at-zoom [data-tip]::after, .at-tools .at-reset::after { left: auto; right: -5px; transform: none; }" in css
    assert ".at-tools .at-chips button:first-child::after { left: -5px; transform: none; }" in css
