"""Report v2 (NEXT 168) step 1: the approved look's stylesheet, fonts and macros, before any page uses them.

Print rules (pen 29 Nov): local OFL fonts only, static Hanken Grotesk instances, IBM Plex Mono never above 500, no emoji, no
transparent gradients; the printed PDF embeds every font as CID TrueType and none as Type 3 (pdffonts). The print check
needs a real Chrome (CHROME_PATH or one of the engine's names) and poppler's pdffonts: with REPORT_PRINT_REQUIRED=1 (the
VM's suite env) a missing one FAILS; without it the test skips and says why (a box that cannot print). Fixtures: made-up
names and documentation ranges only."""
import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from jinja2 import Environment, FileSystemLoader

from scanengine import report
from scanengine.site import Theme

TEMPLATES = Path(report.__file__).resolve().parent / "templates"
FONTS = TEMPLATES / "themes" / "fonts"
V2_CSS = TEMPLATES / "report-v2.css"
PARTS = TEMPLATES / "report-parts.html"
# the approved design's font files (report-design/1-final-approved/scan-report/fonts, 27 Nov), byte for byte
V2_FONTS = {
    "Gloock-Regular.ttf": ("LICENSE-Gloock.txt", "Gloock"),               # upstream repo files, unmodified (pen 29 Nov,
    "HankenGrotesk-Regular.ttf": ("LICENSE-HankenGrotesk.txt", "Hanken Grotesk"),   # NEXT 208); where from:
    "HankenGrotesk-SemiBold.ttf": ("LICENSE-HankenGrotesk.txt", "Hanken Grotesk"),  # SOURCE-Gloock-HankenGrotesk.txt
    "IBMPlexMono-Regular.ttf": ("LICENSE-IBMPlexMono.txt", "Plex"),     # IBM's own release 2.5.0, unmodified (pen 29 Nov,
    "IBMPlexMono-Medium.ttf": ("LICENSE-IBMPlexMono.txt", "Plex"),      # NEXT 208); SOURCE-IBMPlexMono.txt says where from
}
EMOJI = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\u3030\u303D\u203C\u2049\u231A\u231B\u23E9-\u23FA\u25AA-\u25FE\uFE0F]")
META = {"org": 'Example "Works" Ltd', "site": "plant", "title": "Internal Network Scan", "run_id": "20261117_0912",
        "started": "17 Nov 2026, 09:12", "marking": "Confidential"}


def test_v2_fonts_are_the_approved_files_each_with_its_licence():
    for name, (licence, holder) in V2_FONTS.items():
        f = FONTS / name
        assert f.is_file() and f.stat().st_size > 10_000, name
        text = (FONTS / licence).read_text()
        assert "SIL OPEN FONT LICENSE Version 1.1" in text and holder in text.splitlines()[0], licence
    css = V2_CSS.read_text()
    for name in V2_FONTS:
        assert f"url(fonts/{name})" in css, name                          # every approved font is used, nothing else
    assert len(re.findall(r"@font-face", css)) == len(V2_FONTS)


def test_v2_fonts_are_static_instances_at_their_named_weights():
    """A variable font has an fvar table; the ttf table directory names it in clear. Every report font is a TrueType file
    now (upstream files, NEXT 208), so each one is checked here."""
    for name in ("Gloock-Regular.ttf", "HankenGrotesk-Regular.ttf", "HankenGrotesk-SemiBold.ttf", "IBMPlexMono-Regular.ttf",
                 "IBMPlexMono-Medium.ttf"):
        head = (FONTS / name).read_bytes()[:12 + 16 * 64]
        assert b"fvar" not in head and b"gvar" not in head, name
    weights = {int(w) for w in re.findall(r'font-weight:(\d+)\}', V2_CSS.read_text())}
    assert weights == {400, 600, 500}


def test_v2_css_print_rules_mono_weight_gradients_emoji():
    css = V2_CSS.read_text()
    rules = re.sub(r"\{#.*?#\}", "", css, flags=re.S)
    assert "{% set mono = 'IBM Plex Mono' %}" in rules and rules.count("IBM Plex Mono") == 1   # the mono face is named once
    for m in re.finditer(r'font:(\d+)\s[^;}]*(?:var\(--mono\)|"\{\{ mono \| css \}\}")', css):
        assert int(m.group(1)) <= 500, m.group(0)                          # mono is never set above 500
    assert not re.search(r"rgba|hsla|transparent|#[0-9A-Fa-f]{8}\b|opacity", css)
    for g in re.findall(r"gradient\(([^)]*)\)", css):                     # the one gradient: solid colours only
        assert all(len(c) in (4, 7) for c in re.findall(r"#[0-9A-Fa-f]+", g)), g
    for f in (V2_CSS, PARTS):
        assert not EMOJI.search(f.read_text()), f.name
    # left out on purpose (plan section 7, M3): no fix progress, no due date, no outside scan in the product
    for gone in (".box.half", ".late", ".fix .due", ".pill.inet", "--inet", "conic-gradient"):
        assert gone not in css, gone
    assert "SecureWatch" not in css and "Example Manufacturing" not in css and "20261117_0912" not in css   # design sample text


def test_v2_css_every_value_goes_through_the_css_filter_and_nothing_is_synthesised():
    css = V2_CSS.read_text()
    values = re.findall(r"\{\{(.*?)\}\}", css, re.S)
    assert values and all(v.strip().endswith("| css") for v in values), values   # no unfiltered value can end a CSS string
    assert "body{font-synthesis:none;" in css                                      # mono under a 600 parent: no faux bold


def test_v2_css_a_missing_run_id_or_org_is_left_out_never_none():
    css = report.v2_css({"title": "Internal Network Scan"})
    assert "None" not in css and "every figure is counted from this run" in css


def test_v2_css_carries_no_comment_and_no_path_into_the_page(monkeypatch):
    """ui-2's catch (29 Nov): a CSS comment is printed into every report.html / annex.html; the template's comments are
    Jinja comments, so the page carries none, and no machine path."""
    for name in ("navy", "midgrey-teal"):                     # both shipped themes (step-2 re-read NIT)
        for full in (False, True):
            monkeypatch.setattr(report, "V2_THEME_FULL", full)
            css = report.v2_css(META, Theme(name=name, logo=None))
            assert "/*" not in css and "/data/" not in css and "report-design" not in css, (name, full)


def test_v2_theme_band_colour_is_opaque_hex_only(tmp_path, monkeypatch):
    t = tmp_path / "themes"; t.mkdir()
    (t / "x.css").write_text(":root { --navy: #0A162880; }")
    monkeypatch.setattr(report, "TEMPLATES", tmp_path)
    assert report._theme_accent("x") is None


def test_v2_css_inlines_every_font_and_escapes_the_running_header():
    css = report.v2_css(META)
    assert "url(fonts/" not in css
    assert css.count("data:font/ttf;base64,") == 5 and "data:font/woff2" not in css
    assert "{{" not in css and css.count('--mono:"IBM Plex Mono"') == 1 and css.count('font-family:"IBM Plex Mono"') == 2
    assert '"Example \\22 Works\\22  Ltd"' in css                       # a quote from site.yml cannot end the CSS string
    assert "Run 20261117_0912" in css
    assert 'counter(page) " of " counter(pages)' in css


def test_v2_theme_switch_logo_and_accent_by_default_whole_theme_when_set(monkeypatch):
    navy = Theme(name="navy", logo=None)
    css = report.v2_css(META, navy)
    assert css.rstrip().endswith(":root{--band:#0A1628}")                 # M7 default: the band takes the theme's colour
    assert '"DM Sans"' not in css and "Sora" not in css                    # its fonts and page boxes stay out
    monkeypatch.setattr(report, "V2_THEME_FULL", True)
    full = report.v2_css(META, navy)
    assert "--navy: #0A1628" in full and '"DM Sans"' in full and "url(fonts/" not in full   # the theme's own fonts, inlined too


def _parts(src):
    env = Environment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=True)
    return env.from_string('{% import "report-parts.html" as p %}' + src).render()


def test_v2_macros_severity_is_shape_and_word_and_the_bar_never_divides_by_zero():
    for level, word in (("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low"),
                        ("fragile", "Left alone"), ("unknown", "Unknown"), ("HIGH", "High"), ("", "Unknown"), (None, "Unknown")):
        out = _parts("{{ p.sev(none) }}" if level is None else f'{{{{ p.sev({level!r}) }}}}')
        assert "<svg" in out and ("<polygon" in out or "<circle" in out or "<rect" in out) and out.endswith(f"{word}</span>"), out
    assert _parts('{{ p.sev("high", "<b>x</b>") }}').endswith("&lt;b&gt;x&lt;/b&gt;</span>")   # a word is text, never markup
    empty = _parts('{{ p.sevbar({"critical": 0, "high": 0, "medium": 0, "low": 0}) }}')
    assert 'class="bar"' not in empty and "<b>0</b>" in empty
    bar = _parts('{{ p.sevbar({"critical": 1, "high": 1, "medium": 2, "low": 0}) }}')
    assert 'width:25.00%' in bar and 'width:50.00%' in bar and 'class="bl"' not in bar
    assert _parts('{{ p.pill("inet") }}') == ""                             # no outside scan: no internet pill


def _tool(name, find):
    path = find()
    if path:
        return path
    if os.environ.get("REPORT_PRINT_REQUIRED") == "1":
        pytest.fail(f"{name} is needed for the print check on this machine (REPORT_PRINT_REQUIRED=1)")
    pytest.skip(f"{name} not found: this box cannot print the report (set REPORT_PRINT_REQUIRED=1 where it must)")


def test_v2_printed_pdf_embeds_every_font_as_cid_truetype_and_none_as_type3(tmp_path):
    chrome = _tool("Chrome", report.find_chrome)
    pdffonts = _tool("pdffonts", lambda: shutil.which("pdffonts"))
    body = ('<div class="cover"><div class="band"><div class="brand"><i></i>Example Works Ltd</div><span class="conf">CONFIDENTIAL</span></div>'
            '<div class="body"><div class="client">Example Works<span>Plant network</span></div></div></div>'
            '<div class="page"><div class="kick"><span class="tab">1</span>At a glance</div><h1>Gloock headline</h1>'
            '<p>Hanken regular <b>Hanken semibold</b> <span class="mono">192.0.2.10</span> <b class="mono">plex 500</b></p></div>')
    html = tmp_path / "v2.html"
    html.write_text(f'<!doctype html><html lang="en"><head><meta charset="utf-8"><style>{report.v2_css(META)}</style></head><body>{body}</body></html>')
    pdf = report.render_pdf(html, tmp_path / "v2.pdf", chrome=chrome)
    out = subprocess.run([pdffonts, str(pdf)], capture_output=True, text=True, timeout=60, check=True).stdout
    rows = out.splitlines()[2:]
    names = {r.split()[0].split("+", 1)[-1] for r in rows}
    # IBM's own Plex Mono 2.5.0 names its Regular "IBMPlexMono" and its Medium "IBMPlexMono-Medm" (PostScript names)
    assert names == {"Gloock-Regular", "HankenGrotesk-Regular", "HankenGrotesk-SemiBold", "IBMPlexMono", "IBMPlexMono-Medm"}, out
    assert rows and all("CID TrueType" in r for r in rows), out
    assert "Type 3" not in out, out
    assert hashlib.sha256(pdf.read_bytes()).hexdigest()                   # a real file, printed
