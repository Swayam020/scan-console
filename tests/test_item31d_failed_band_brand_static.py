"""Item 31 d (ui-3's R3 read: on a failed stop the brand words "Scan Console" drop out of a full band). Cause: app.css hid them
on every failed band (T07 NIT): the band's red status and the Stop's red line take their room. Measured on the render kit's
failed band over all 33 pages the nav links to (each group pill carries its current page's name), with the words forced on:
"Platform" scrolls out of the nav at every page at 1440 and 1536 px, on 5 pages at 1800, 2 at 1840, none at 1880 and 1920. So
the words hide on the failed band below 1900 px only (a 20 px margin over 1880); a full-HD band names the product again. Below
1400 px every band hides them (Q5), and at 860 and below the failed band still hides them, as before."""
import re
from pathlib import Path

CSS = Path(__file__).resolve().parent.parent / "app" / "static" / "ui" / "css" / "app.css"


def _media_blocks(css):
    out, i = [], 0
    while (i := css.find("@media", i)) >= 0:
        j = css.index("{", i); depth = 0
        for k in range(j, len(css)):
            depth += {"{": 1, "}": -1}.get(css[k], 0)
            if depth == 0:
                out.append((css[i:j].strip(), css[j + 1:k])); i = k; break
    return out


def test_item31d_the_failed_band_hides_the_brand_words_only_below_1900px():
    css = re.sub(r"/\*.*?\*/", "", CSS.read_text(), flags=re.S)
    rule = ".top:has(.status.failed) .brand b { display: none; }"
    homes = [q for q, body in _media_blocks(css) if rule in body]
    assert homes == ["@media (max-width: 1899px)"]
    assert css.count(".top:has(.status.failed) .brand b") == 1                     # no other failed-band rule on the words
    assert "@media (max-width: 1400px) { .top .brand b { display: none; } }" in css   # Q5 below 1400 unchanged
