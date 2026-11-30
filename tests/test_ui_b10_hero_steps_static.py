"""Build 10 item 3 (pen 30 Nov; ui-4 render check 931f4baf item 4): on the start screen over A Horizon at 1920 the step row sits on
the horizon's bright band, so the 1-2-3 markers lost their circle outlines and the connectors were faint (fine at 1366, where the row
sits above the band). Over the horizon only, a step not reached yet gets a solid panel fill, a stronger outline and connector, and a
shadow under its word; the reached, current and stopped states keep their own colours (the rules name the todo state only)."""
from pathlib import Path

CSS = (Path(__file__).resolve().parents[1] / "app" / "static_analyst" / "scan" / "style.css").read_text()


def test_hero_todo_step_markers_keep_their_circle_on_the_bright_band():
    for line in (
        '.sc-page.hz-on .sc-steps li[data-s="todo"] .sc-n { background: var(--d3-carbon-panel); border-color: var(--d3-carbon-mut); color: var(--d3-carbon-ink); }',
        '.sc-page.hz-on .sc-steps li[data-s="todo"]:not(:last-child)::after { background: var(--d3-carbon-mut); }',
        '.sc-page.hz-on .sc-steps li { text-shadow: 0 1px 10px var(--d3-carbon); }',
    ):
        assert line in CSS, line


def test_the_hero_rules_never_touch_the_reached_current_or_stopped_steps():
    hero = [ln for ln in CSS.splitlines() if ln.startswith(".sc-page.hz-on .sc-steps")]
    assert hero and all('"now"' not in ln and '"done"' not in ln and '"stopped"' not in ln for ln in hero), hero
    assert all(".sc-n" not in ln or '[data-s="todo"]' in ln for ln in hero), hero
