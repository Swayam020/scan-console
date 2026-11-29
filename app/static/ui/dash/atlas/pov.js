// dash/atlas/pov.js: the view toolbar on the scene (Swayam's finish pass item 7, 29 Nov), shared by Live and the Network map (build 9
// item 3: the map turns and zooms like Live, with the same toolbar). Overview / Low / Top-down | + − | Reset, each with a tip on hover
// or focus; the hint under it and the one-time wheel note. The page wires it to its scene: wirePov(root, sc) below.
export const POV_HTML = `    <div class="at-pov" role="group" aria-label="Point of view" hidden>
      <!-- Swayam's finish pass item 7 (29 Nov): the view buttons and the zoom in one small toolbar; each says what it does on hover or focus -->
      <div class="at-tools">
        <div class="at-chips"><button type="button" data-tip="The whole network at an angle" data-view="overview" aria-pressed="true">Overview</button><button type="button" data-tip="Lower and turned: closer to the devices" data-view="low" aria-pressed="false">Low</button><button type="button" data-tip="Looking down, like a map" data-view="top" aria-pressed="false">Top-down</button></div>
        <i class="at-sep" aria-hidden="true"></i>
        <div class="at-zoom"><button type="button" data-tip="Zoom in (or Ctrl + scroll)" data-zoom="in" aria-label="Zoom in">+</button><button type="button" data-tip="Zoom out (or Ctrl + scroll)" data-zoom="out" aria-label="Zoom out">−</button></div>
        <i class="at-sep" aria-hidden="true"></i>
        <button type="button" class="at-reset" data-tip="Back to the starting view" data-view="reset">Reset</button>
      </div>
      <p class="at-hint" aria-hidden="true"><span class="mouse">drag to turn · Ctrl + scroll to zoom · shift-drag to move</span><span class="touch">drag to turn · pinch to zoom</span></p>
    </div>
    <p class="at-wheel" aria-hidden="true" hidden>Ctrl + scroll to zoom</p>`;

// the page's scene drives the pressed view; the buttons go to sc.view; a plain wheel over the scene says once how to zoom (2 s)
export function wirePov(root) {
  const pov = root.querySelector('.at-pov'), wheelTip = root.querySelector('.at-wheel');
  let sc = null, said = false, t = 0;
  const viewChanged = (name) => { for (const b of pov.querySelectorAll('[data-view]')) if (b.dataset.view !== 'reset') b.setAttribute('aria-pressed', String(b.dataset.view === name)); };
  const wheelHint = () => { if (said) return; said = true; wheelTip.hidden = false; t = setTimeout(() => { wheelTip.hidden = true; }, 2000); };
  const onPov = (e) => { const b = e.target.closest('button'); if (!b || !sc) return; if (b.dataset.view) sc.view.go(b.dataset.view); else sc.view.zoom(b.dataset.zoom === 'in' ? 1 / 1.25 : 1.25); };
  pov.addEventListener('click', onPov);
  return { pov, viewChanged, wheelHint, bind(s) { sc = s; }, destroy() { clearTimeout(t); pov.removeEventListener('click', onPov); } };
}
