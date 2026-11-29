"""NEXT 226 (pen 30 Nov; filed 29 Nov after the finish pass): during the scan the 2D twin's big ring was cut at its panel edge
because the twin fitted the devices, not the ring. Frame C (b4aa627b) fits the twin to the network rings; the one path left
that fitted the devices while it drew a ring (no network ring yet, the progress ellipse round the devices) now fits that ring
too. UI only."""
from test_ui_b9_nested_node import JS


def _twin():
    return JS[JS.index("  function twinSVG(named = false) {"):JS.index("    const dots = [...recs.values()].map((r) => {")]


def test_the_twin_fits_whatever_ring_it_draws():
    tw = _twin()
    # the fallback progress ellipse is built once, before the fit, and the same points are drawn and fitted
    assert "const rb = opt.plane && ringF != null && !(FIELD && netRings.length) ? ringBox() : null," in tw
    assert "ringPts = rb ? Array.from({ length: 48 }, (_, i) => { const a = i / 48 * Math.PI * 2; return [rb.cx + Math.cos(a) * rb.A * ringF, rb.cz + Math.sin(a) * rb.B * ringF]; }) : [];" in tw
    assert tw.index("ringPts = rb ?") < tw.index("const k = ")
    assert "[...recs.values(), ...ringPts.map(([x, z]) => ({ x, z }))]" in tw          # the field's fallback fit
    assert "for (const [x, z] of ringPts.map(([x, z]) => F(x, z)))" in tw             # the plane without the field
    assert "ringPts.map(([x, z]) => `${PX(x, z)},${PY(x, z)}`)" in tw and "rb.A * ringF, z = rb.cz" not in tw   # drawn from the same points
