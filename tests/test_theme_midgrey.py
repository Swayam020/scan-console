"""Site theme "midgrey-teal": the shipped mid-grey + teal look, plus a site logo and the
site's display name in the sidebar and on the report cover. Navy is the default; a site names this
one to wear it instead.

    theme: midgrey-teal
    theme: {name: midgrey-teal, logo: brand/logo.png}

The theme is refused when it is unknown (covered with the others in test_theme.py). These
tests only cover what is new: the name is accepted, both stylesheets ship, the console
wears the site's display name, and a report inlines Barlow and the logo."""
from pathlib import Path

from app.main import create_app
from scanengine import report
from scanengine.report import build_context, render_annex, render_main
from scanengine.site import THEMES, Theme, load_site
from test_report_context import SITE, NOW, plant
from test_site import make_site
from test_theme import PNG, client_over, themed


def test_midgrey_teal_is_a_theme_the_product_ships():
    assert "midgrey-teal" in THEMES
    assert (Path("app/static/themes/midgrey-teal.css")).is_file()
    assert (Path("scanengine/templates/themes/midgrey-teal.css")).is_file()
    for face in ("Barlow-400.woff2", "Barlow-500.woff2", "Barlow-600.woff2",
                 "BarlowCondensed-500.woff2", "BarlowCondensed-600.woff2"):
        assert (Path("scanengine/templates/themes/fonts") / face).is_file()


def test_the_short_form_and_a_logo_load_for_midgrey_teal(tmp_path):
    themed(tmp_path, "midgrey-teal")
    assert load_site("lab", root=tmp_path).theme == Theme(name="midgrey-teal", logo=None)
    d = themed(tmp_path, {"name": "midgrey-teal", "logo": "brand/logo.png"},
               name="office", logo="brand/logo.png")
    theme = load_site("office", root=tmp_path).theme
    assert theme.name == "midgrey-teal" and theme.logo == d / "brand" / "logo.png"
    assert theme.logo_uri().startswith("data:image/png;base64,")


def test_a_midgrey_teal_report_takes_its_accent_and_the_logo(tmp_path):
    """v2 default (V2_THEME_FULL off): the theme's --navy becomes the band; no theme fonts are inlined."""
    make_site(tmp_path, SITE)
    ctx = build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    logo = tmp_path / "logo.png"
    logo.write_bytes(PNG)
    for page in (render_main(ctx, theme=Theme(name="midgrey-teal", logo=logo)),
                 render_annex(ctx, theme=Theme(name="midgrey-teal", logo=logo))):
        assert '<html lang="en" data-theme="midgrey-teal">' in page
        assert ":root{--band:#161c23}" in page
        assert "font/woff2" not in page and "url(fonts/" not in page
        assert 'class="brand-logo" src="data:image/png;base64,' in page
        assert "<script" not in page


def test_a_midgrey_teal_report_inlines_barlow_when_the_whole_theme_is_on(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "V2_THEME_FULL", True)
    make_site(tmp_path, SITE)
    ctx = build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    page = render_main(ctx, theme=Theme(name="midgrey-teal"))
    assert "data:font/woff2;base64," in page and "url(fonts/" not in page
    assert "Barlow" in page and "Barlow Condensed" in page
    assert "--teal: #12687a" in page


def test_the_console_wears_midgrey_teal_and_the_sites_display_name(tmp_path, monkeypatch):
    d = themed(tmp_path / "sites", {"name": "midgrey-teal", "logo": "logo.png"},
               name="office", logo="logo.png")
    # give the themed site a distinctive name; a plain-looking neighbour must not replace it
    yml = (d / "site.yml")
    yml.write_text(yml.read_text().replace("display_name: Lab Org",
                                           "display_name: Lab Org Services"))
    themed(tmp_path / "sites", "neutral", name="lab")
    client = client_over(tmp_path, monkeypatch)
    for path in ("/scans/new", "/nope"):                     # a kept page and an HTML error page (458a)
        page = client.get(path, headers={"Accept": "text/html"}).text
        assert 'data-theme="midgrey-teal"' in page, path
        assert '<link rel="stylesheet" href="/static/themes/midgrey-teal.css">' in page, path
        assert 'class="brand-logo" src="/brand/logo?v=' in page, path    # one cached route
        assert "data:image/png;base64," not in page, path                  # not inlined per page
        assert "Lab Org Services" in page, path
        assert "product-name" in page and "product-sub" in page, path
    css = client.get("/static/themes/midgrey-teal.css")
    assert css.status_code == 200
    assert "Barlow" in css.text and "12687a" in Path("app/static/style.css").read_text()


def test_a_neutral_console_still_says_scan_console(tmp_path, monkeypatch):
    """`theme: neutral` is the way back to the plain look now that navy is the default."""
    themed(tmp_path / "sites", "neutral")
    page = client_over(tmp_path, monkeypatch).get("/scans/new").text
    assert "SecureWatch Scan" in page and "product-sub" not in page
    assert "data-theme" not in page


def test_two_sites_sharing_the_theme_but_not_a_name_leave_the_title_alone(tmp_path, monkeypatch):
    themed(tmp_path / "sites", "midgrey-teal", name="one")
    d = themed(tmp_path / "sites", "midgrey-teal", name="two")
    (d / "site.yml").write_text(d.joinpath("site.yml").read_text().replace(
        "display_name: Lab Org", "display_name: Other Org"))
    page = client_over(tmp_path, monkeypatch).get("/scans/new").text
    assert 'data-theme="midgrey-teal"' in page
    assert "product-sub" not in page
    # the generic product title stays; neither org name is guessed
    assert ">SecureWatch Scan<" in page or ">SecureWatch Scan</span>" in page
