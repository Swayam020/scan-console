"""Site themes: a site may name one of the product's look-and-feel themes in its site.yml, plus a
logo that stays in the site folder (never in the repo). The default, no `theme:` key, is `navy`;
`theme: neutral` asks for the old plain look instead, which is no theme at all.

    theme: navy                                  # short form (also the default when absent)
    theme: neutral                               # the plain look, no stylesheet, no logo
    theme: {name: navy, logo: brand/logo.png}    # with a logo, relative to the site folder

The console takes its theme from the sites it serves (one theme named by any site; two different
themes cancel out to the neutral look, and a neutral site votes on neither), and a report takes the
theme of its own run's site. The report inlines the logo as a data: URI (it prints with nothing
fetched); the console serves it once from GET /brand/logo, cached, instead of repeating it in every
page."""
import base64
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from scanengine import report
from scanengine.report import build_context, generate, render_annex, render_main
from scanengine.site import REPORT_TEXT_DEFAULTS, THEMES, SiteError, Theme, load_site
from test_report_context import DEVICES, NOW, RUN_ID, SITE, device, plant, port, run_files
from test_site import make_site, site_config

PNG = base64.b64decode(  # a 1x1 transparent PNG
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=")


def themed(root: Path, theme, name: str = "lab", logo: str | None = None) -> Path:
    d = make_site(root, name, config=site_config(name, theme=theme))
    if logo:
        (d / logo).parent.mkdir(parents=True, exist_ok=True)
        (d / logo).write_bytes(PNG)
    return d


# --- site.yml -----------------------------------------------------------------------------------

def test_a_site_with_no_theme_key_wears_the_navy_default(tmp_path):
    make_site(tmp_path)
    assert load_site("lab", root=tmp_path).theme == Theme(name="navy", logo=None)


def test_neutral_is_an_accepted_name_and_gives_the_plain_look(tmp_path):
    assert "neutral" in THEMES                      # so a site may ask for it by name
    themed(tmp_path / "a", "neutral")
    assert load_site("lab", root=tmp_path / "a").theme is None
    themed(tmp_path / "b", {"name": "neutral"})
    assert load_site("lab", root=tmp_path / "b").theme is None


def test_a_logo_with_the_neutral_look_is_refused_naming_the_file(tmp_path):
    """The plain look shows no logo, so a site that asks for both gets told, not ignored."""
    themed(tmp_path, {"name": "neutral", "logo": "logo.png"}, logo="logo.png")
    with pytest.raises(SiteError, match="theme.logo") as exc:
        load_site("lab", root=tmp_path)
    assert "site.yml" in str(exc.value)


def test_the_committed_example_site_wears_the_default_theme(monkeypatch):
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    assert load_site("example").theme == Theme(name="navy", logo=None)


def test_the_short_form_names_a_theme_without_a_logo(tmp_path):
    themed(tmp_path, "navy")
    assert load_site("lab", root=tmp_path).theme == Theme(name="navy", logo=None)
    assert "navy" in THEMES


def test_a_logo_is_read_from_the_site_folder_and_inlined(tmp_path):
    d = themed(tmp_path, {"name": "navy", "logo": "brand/logo.png"}, logo="brand/logo.png")
    theme = load_site("lab", root=tmp_path).theme
    assert theme.name == "navy" and theme.logo == d / "brand" / "logo.png"
    assert theme.logo_uri() == "data:image/png;base64," + base64.b64encode(PNG).decode()


@pytest.mark.parametrize("theme, error", [
    ("nope", "theme"),                                        # not a theme the product ships
    ({"logo": "logo.png"}, "theme.name"),                      # a logo with no theme
    ({"name": "navy", "logo": "missing.png"}, "theme.logo"),  # no such file
    ({"name": "navy", "logo": "site.yml"}, "theme.logo"),     # not an image
    (["navy"], "theme"),                                      # neither a name nor a mapping
])
def test_a_theme_the_product_cannot_show_is_refused_naming_the_file(tmp_path, theme, error):
    themed(tmp_path, theme)
    with pytest.raises(SiteError, match=error) as exc:
        load_site("lab", root=tmp_path)
    assert "site.yml" in str(exc.value)


# --- the report -----------------------------------------------------------------------------------

def test_an_unthemed_report_carries_no_theme(tmp_path):
    make_site(tmp_path, SITE)
    ctx = build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    for page in (render_main(ctx), render_annex(ctx)):
        assert 'data-theme' not in page and "font/woff2" not in page and "--band:#0A1628" not in page


def test_a_themed_report_takes_the_themes_accent_and_logo_and_nothing_fetched(tmp_path):
    """v2 (M7, V2_THEME_FULL off): a theme keeps its logo and its accent, the band colour; the one
    approved look and its own fonts stay, so the theme's woff2 fonts are not inlined."""
    make_site(tmp_path, SITE)
    ctx = build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    logo = tmp_path / "logo.png"
    logo.write_bytes(PNG)
    for page in (render_main(ctx, theme=Theme(name="navy", logo=logo)),
                 render_annex(ctx, theme=Theme(name="navy", logo=logo))):
        assert '<html lang="en" data-theme="navy">' in page
        assert ":root{--band:#0A1628}" in page                       # navy.css's --navy, as the band
        assert "font/woff2" not in page and "url(fonts/" not in page   # nothing fetched, no theme fonts
        assert 'class="brand-logo" src="data:image/png;base64,' in page
        assert "<script" not in page


def test_a_themed_report_inlines_the_whole_theme_stylesheet_and_fonts_when_the_switch_is_on(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "V2_THEME_FULL", True)
    make_site(tmp_path, SITE)
    ctx = build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    page = render_main(ctx, theme=Theme(name="navy"))
    assert "data:font/woff2;base64," in page and "url(fonts/" not in page   # nothing fetched
    assert "--navy: #0A1628" in page and "<script" not in page


def test_generate_uses_the_theme_of_the_runs_own_site(tmp_path, monkeypatch):
    d = make_site(tmp_path, SITE)
    (d / "site.yml").write_text((d / "site.yml").read_text() + "theme: navy\n")
    monkeypatch.setattr(report, "render_pdf", lambda html, pdf, chrome=None: pdf)
    html_path, _ = generate(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    assert 'data-theme="navy"' in html_path.read_text(encoding="utf-8")


# --- the console -----------------------------------------------------------------------------------

def client_over(tmp_path, monkeypatch):
    (tmp_path / "runs").mkdir()
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    return TestClient(create_app(tmp_path / "runs", tmp_path / "sites"),
                      base_url="http://127.0.0.1:8765")


def test_the_console_wears_the_navy_default_when_no_site_names_a_theme(tmp_path, monkeypatch):
    make_site(tmp_path / "sites")                              # no `theme:` key at all
    page = client_over(tmp_path, monkeypatch).get("/classic").text
    assert 'data-theme="navy"' in page
    assert '<link rel="stylesheet" href="/static/themes/navy.css">' in page
    assert 'class="brand-logo"' not in page                    # a default theme brings no logo


def test_one_themed_site_themes_the_whole_console_with_its_logo(tmp_path, monkeypatch):
    themed(tmp_path / "sites", {"name": "navy", "logo": "logo.png"}, name="office", logo="logo.png")
    # a site that asked for the plain look votes on none of this: no theme, no logo, no name
    themed(tmp_path / "sites", "neutral", name="lab")
    client = client_over(tmp_path, monkeypatch)
    for path in ("/classic", "/runs", "/scans/new"):
        page = client.get(path).text
        assert 'data-theme="navy"' in page, path
        assert '<link rel="stylesheet" href="/static/themes/navy.css">' in page, path
        assert 'class="brand-logo" src="/brand/logo?v=' in page, path    # one cached route
        assert "data:image/png;base64," not in page, path                  # not inlined per page
    assert client.get("/static/themes/navy.css").status_code == 200
    logo = client.get("/brand/logo")
    assert logo.status_code == 200 and logo.content == PNG
    assert logo.headers["content-type"] == "image/png"
    assert "max-age" in logo.headers["cache-control"]
    assert "sandbox" in logo.headers["content-security-policy"]
    assert logo.headers["x-content-type-options"] == "nosniff"
    again = client.get("/brand/logo", headers={"if-none-match": logo.headers["etag"]})
    assert again.status_code == 304


def test_two_sites_naming_different_themes_fall_back_to_neutral(tmp_path, monkeypatch, ):
    themed(tmp_path / "sites", "navy", name="one")
    themed(tmp_path / "sites", "navy", name="two")
    client = client_over(tmp_path, monkeypatch)
    assert 'data-theme="navy"' in client.get("/classic").text        # the same theme twice is one theme
    monkeypatch.setattr("scanengine.site.THEMES", ("navy", "other"))
    (tmp_path / "sites" / "two" / "site.yml").write_text(
        (tmp_path / "sites" / "two" / "site.yml").read_text().replace("theme: navy", "theme: other"))
    assert "data-theme" not in client.get("/classic").text


# --- U2: the theme is the console's, the logo belongs to a site ------------------------------------

def renamed(root: Path, name: str, display: str) -> Path:
    """A site folder with its own display name, so a brand can disagree with a neighbour's."""
    d = themed(root, "navy", name=name)
    (d / "site.yml").write_text((d / "site.yml").read_text()
                                .replace("display_name: Lab Org", f"display_name: {display}"))
    return d


def look_over(tmp_path, monkeypatch):
    return client_over(tmp_path, monkeypatch).app.state.console.look()


def test_two_navy_sites_one_with_a_logo_and_one_without_show_no_logo(tmp_path, monkeypatch):
    renamed(tmp_path / "sites", "one", "One Org")
    themed(tmp_path / "sites", {"name": "navy", "logo": "logo.png"}, name="two", logo="logo.png")
    theme, brand = look_over(tmp_path, monkeypatch)
    assert theme == Theme(name="navy", logo=None)              # the look stands, the mark does not
    assert brand is None                                       # and neither org's name is guessed


def test_the_logo_stays_when_every_site_wearing_the_theme_carries_that_same_image(tmp_path,
                                                                                 monkeypatch):
    for name in ("one", "two"):        # two folders, two paths, one and the same logo
        themed(tmp_path / "sites", {"name": "navy", "logo": "logo.png"}, name=name,
               logo="logo.png")
    theme, _brand = look_over(tmp_path, monkeypatch)
    assert theme.name == "navy" and theme.logo.name == "logo.png"
    assert theme.logo_bytes()[0] == PNG


def test_two_navy_sites_with_two_different_logos_show_no_logo(tmp_path, monkeypatch):
    themed(tmp_path / "sites", {"name": "navy", "logo": "logo.png"}, name="one", logo="logo.png")
    d = themed(tmp_path / "sites", {"name": "navy", "logo": "other.png"}, name="two",
               logo="other.png")
    (d / "other.png").write_bytes(PNG + b"\0")        # a different file, so a different image
    theme, _brand = look_over(tmp_path, monkeypatch)
    assert theme == Theme(name="navy", logo=None)


# --- review 17:32: one pass, the logo route, logo checks, a vanished logo -----------------------

JPEG = b"\xff\xd8\xff\xe0" + b"\0" * 60
WEBP = b"RIFF\x10\0\0\0WEBPVP8 " + b"\0" * 52
SVG = b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>'


@pytest.mark.parametrize("fname, data", [("logo.png", PNG), ("logo.jpg", JPEG),
                                         ("logo.jpeg", JPEG), ("logo.webp", WEBP),
                                         ("logo.svg", SVG), ("logo.svg", b"  <svg/>")])
def test_a_logo_whose_magic_bytes_match_its_extension_is_accepted(tmp_path, fname, data):
    d = make_site(tmp_path, "lab", config=site_config("lab", theme={"name": "navy", "logo": fname}))
    (d / fname).write_bytes(data)
    assert load_site("lab", root=tmp_path).theme.logo == d / fname


@pytest.mark.parametrize("fname, data", [
    ("logo.png", JPEG),                                   # a jpeg named .png
    ("logo.png", b"-----BEGIN OPENSSH PRIVATE KEY-----"), # a key file named .png
    ("logo.svg", b"<html><script>x</script></html>"),     # not an svg
    ("logo.webp", b"RIFF\x10\0\0\0WAVEfmt "),              # RIFF but not WEBP
])
def test_a_logo_whose_bytes_are_not_its_type_is_refused(tmp_path, fname, data):
    d = make_site(tmp_path, "lab", config=site_config("lab", theme={"name": "navy", "logo": fname}))
    (d / fname).write_bytes(data)
    with pytest.raises(SiteError, match="theme.logo") as exc:
        load_site("lab", root=tmp_path)
    assert "site.yml" in str(exc.value)


def test_a_symlinked_logo_is_refused_even_if_it_points_at_a_real_png(tmp_path):
    secret = tmp_path / "key.png"
    secret.write_bytes(PNG)
    d = make_site(tmp_path, "lab", config=site_config("lab", theme={"name": "navy",
                                                                   "logo": "logo.png"}))
    (d / "logo.png").symlink_to(secret)
    with pytest.raises(SiteError, match="symlink"):
        load_site("lab", root=tmp_path)


def test_a_logo_swapped_for_a_symlink_after_load_is_not_served_or_inlined(tmp_path, monkeypatch):
    d = themed(tmp_path / "sites", {"name": "navy", "logo": "logo.png"}, name="office",
               logo="logo.png")
    client = client_over(tmp_path, monkeypatch)
    theme = load_site("office", root=tmp_path / "sites").theme
    secret = tmp_path / "secret.png"
    secret.write_bytes(PNG)
    (d / "logo.png").unlink()
    (d / "logo.png").symlink_to(secret)
    with pytest.raises(OSError, match="symlink"):
        theme.logo_uri()
    # the site no longer loads, so the console is neutral and the route has nothing to serve
    assert client.get("/brand/logo").status_code == 404


def test_the_logo_route_is_404_without_a_themed_logo(tmp_path, monkeypatch):
    make_site(tmp_path / "sites")
    assert client_over(tmp_path, monkeypatch).get("/brand/logo").status_code == 404


def test_render_loads_the_sites_once_per_page(tmp_path, monkeypatch):
    themed(tmp_path / "sites", {"name": "navy", "logo": "logo.png"}, name="office",
           logo="logo.png")
    make_site(tmp_path / "sites", "lab")
    client = client_over(tmp_path, monkeypatch)
    calls = []
    import app.console as console_module
    real = console_module.load_site
    monkeypatch.setattr(console_module, "load_site",
                        lambda name, root=None: calls.append(name) or real(name, root))
    client.get("/runs")
    # one pass over the two sites for the look (the page itself may load sites for its own rows)
    from collections import Counter
    look_calls = Counter(calls)
    assert calls and max(look_calls.values()) <= 2, calls   # was 3+ per site: theme() twice + brand
    calls.clear()
    console_module.Console.look(client.app.state.console)
    assert sorted(calls) == ["lab", "office"]


def test_a_report_whose_logo_vanished_prints_without_it(tmp_path):
    make_site(tmp_path, SITE)
    ctx = build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    for page in (render_main(ctx, theme=Theme(name="navy", logo=tmp_path / "gone.png")),
                 render_annex(ctx, theme=Theme(name="navy", logo=tmp_path / "gone.png"))):
        assert 'data-theme="navy"' in page and '<img class="brand-logo"' not in page


def _worded_site(tmp_path):
    make_site(tmp_path, SITE, config=site_config(SITE, report={
        "org": "Lab Org", "footer": "Lab Org · SOC", "marking": "Restricted",
        "cover_kicker": "Network review", "cover_note": 'Quote " and </style> stay text'}))
    return load_site(SITE, root=tmp_path)


def test_the_navy_report_takes_its_words_from_the_site_not_its_css(tmp_path):
    css = (Path(report.__file__).parent / "templates" / "themes" / "navy.css").read_text()
    for text in REPORT_TEXT_DEFAULTS.values():
        assert text not in css
    site = _worded_site(tmp_path)
    assert (site.report_marking, site.report_cover_kicker) == ("Restricted", "Network review")
    ctx = build_context(plant(tmp_path), site, NOW)
    main, annex = render_main(ctx, theme=Theme(name="navy")), render_annex(ctx, theme=Theme(name="navy"))
    assert '<div class="conf">RESTRICTED · SITE LAB</div>' in main        # the site's marking, not a default
    assert "CONFIDENTIAL" not in main
    assert "TECHNICAL ANNEX · RESTRICTED" in annex
    assert f'content:"Restricted · Run {RUN_ID} ·' in main                  # and in the running footer


def test_the_navy_report_prints_the_sites_cover_kicker_and_note_escaped(tmp_path):
    """R1 A7-8 (pen: text on the v2 cover, not theme CSS variables, so escaping is Jinja autoescape)."""
    ctx = build_context(plant(tmp_path), _worded_site(tmp_path), NOW)
    page = render_main(ctx, theme=Theme(name="navy"))
    assert '<div class="kick" id="cover-kicker">Network review · ' in page
    assert '<p class="note" id="cover-note">Quote &#34; and &lt;/style&gt; stay text</p>' in page
    assert "</style> stay text" not in page and 'Quote " and' not in page   # escaped
    assert "Security assessment" not in page
    annex = render_annex(ctx, theme=Theme(name="navy"))
    assert "Quote &#34; and &lt;/style&gt; stay text" in annex and "</style> stay text" not in annex


def test_a_hostile_cover_kicker_stays_text(tmp_path):
    """r1b (review 3368759f SHOULD-3): the kicker is escaped as the note is (a `| safe` on it would let site.yml markup in)."""
    make_site(tmp_path, SITE, config=site_config(SITE, report={
        "org": "Lab Org", "footer": "Lab Org · SOC", "marking": "Restricted",
        "cover_kicker": 'Kick "q" </style><b>x</b>'}))
    page = render_main(build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW), theme=Theme(name="navy"))
    assert '<div class="kick" id="cover-kicker">Kick &#34;q&#34; &lt;/style&gt;&lt;b&gt;x&lt;/b&gt; · ' in page
    assert "<b>x</b>" not in page and 'Kick "q"' not in page


def test_a_report_text_that_is_not_a_string_is_refused(tmp_path):
    make_site(tmp_path, SITE, config=site_config(SITE, report={
        "org": "Lab Org", "footer": "Lab Org · SOC", "marking": ["no"]}))
    with pytest.raises(SiteError, match="report.marking"):
        load_site(SITE, root=tmp_path)


def test_report_text_defaults_are_neutral_and_overridable(tmp_path):
    make_site(tmp_path, SITE)
    site = load_site(SITE, root=tmp_path)
    assert site.report_marking == REPORT_TEXT_DEFAULTS["marking"]
    assert site.report_cover_kicker == REPORT_TEXT_DEFAULTS["cover_kicker"]
    # the page half (the default cover kicker printed) is test_the_default_cover_kicker_is_printed below


def test_the_default_cover_kicker_is_printed(tmp_path):
    make_site(tmp_path, SITE)
    site = load_site(SITE, root=tmp_path)
    assert "Security assessment" in render_main(build_context(plant(tmp_path), site, NOW), theme=Theme(name="navy"))


# --- the console's unknown-role line (M7 Task 17) ----------------------------------------------------

def test_the_dashboard_says_how_many_devices_have_no_role_yet(tmp_path, monkeypatch):
    """E6: the count is a quiet line under the coverage bar, not a sixth cell in a strip pinned to
    the five severities. Two of the five hosts this run saw carry no role, however the inventory
    words it, and the page says so once, in words a reader can act on."""
    client = client_over(tmp_path, monkeypatch)     # makes the runs tree the run is then planted in
    make_site(tmp_path / "sites")
    unlabelled = [device("192.0.2.30", role="unknown", ports=[port(8888, service="unknown")]),
                  device("192.0.2.31", role=None, ports=[])]
    plant(tmp_path, artefacts=run_files({"inventory.json": [*DEVICES, *unlabelled]}))
    page = client.get("/classic").text
    assert "2 devices have no role yet: 1 no open ports; 1 services seen, no matching rule." in page
    assert page.index("coverage-bar") < page.index("devices have no role yet")
    assert page.count('class="kpi"') == 5, "the severity strip gained a cell"


# --- the unclassified-device page (M7 Task 18): a new page of a run still wears the site ----------

UNLABELLED = device("192.0.2.30", role="unknown", ports=[port(554, service="rtsp")])


def test_the_unknowns_page_wears_the_sites_theme_and_the_console_shell(tmp_path, monkeypatch):
    """A page added to the row of links every run carries is still a page of this console, so it is
    asked the same two questions every themed page is: does it wear the site's theme, and does it
    load the site's own stylesheet. Nothing is inlined into the page and nothing is fetched from
    further than this host, and the page arrives inside the shell — a new page cannot slip out of the
    site's look, and it cannot arrive as a bare fragment either."""
    themed(tmp_path / "sites", "navy")                  # the site these runs belong to, no logo
    client = client_over(tmp_path, monkeypatch)         # makes the runs tree the run is planted in
    plant(tmp_path, artefacts=run_files({"inventory.json": [*DEVICES, UNLABELLED]}))
    page = client.get(f"/runs/{SITE}/{RUN_ID}/unclassified")
    assert page.status_code == 200
    assert "192.0.2.30" in page.text                    # the device this run gave no role to
    assert 'data-theme="navy"' in page.text
    assert '<link rel="stylesheet" href="/static/themes/navy.css">' in page.text
    assert 'class="brand-logo"' not in page.text        # a default theme brings no logo
    assert "data:image/png;base64," not in page.text    # and nothing is inlined per page
    assert 'id="nav"' in page.text                     # inside the shell, not a bare fragment
