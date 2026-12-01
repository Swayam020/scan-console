"""NEXT 309 (pen 1 Dec, report R7 review NIT-1): a long site.yml report.footer was clipped without a word in the PDF's
running footer (60 words, ~440 characters, lost its end on page 2), and report.cover_kicker and report.cover_note can
overflow the cover the same way. Each is capped at load: a longer one refuses the site with a message naming the key, its
length and the cap, never cut. Caps: footer 120 (the review's figure: with the marking and run id it shares the footer box
with, ~2.4 of the ~4 lines the box holds), cover_kicker 60
(one line beside the run's title), cover_note 400 (the default is ~150; a short paragraph). Made-up site, no addresses."""
import pytest

from scanengine import site as site_module
from scanengine.site import REPORT_TEXT_DEFAULTS, SiteError, load_site
from test_site import make_site, site_config

SITE = "lab"
CAPS = {"footer": 120, "cover_kicker": 60, "cover_note": 400}


def _load(tmp_path, **report):
    make_site(tmp_path, SITE, config=site_config(SITE, report={"org": "Lab Org", "footer": "Lab Org · SOC", **report}))
    return load_site(SITE, root=tmp_path)


def test_the_caps_are_the_named_ones():
    assert site_module.REPORT_TEXT_MAX == CAPS


@pytest.mark.parametrize("key", CAPS)
def test_text_at_the_cap_loads_whole(tmp_path, key):
    text = "x" * CAPS[key]
    site = _load(tmp_path, **{key: text})
    assert getattr(site, f"report_{key}") == text                       # never cut


@pytest.mark.parametrize("key", CAPS)
def test_text_past_the_cap_refuses_the_site_and_says_why(tmp_path, key):
    with pytest.raises(SiteError) as err:
        _load(tmp_path, **{key: "x" * (CAPS[key] + 1)})
    msg = str(err.value)
    assert f"report.{key}" in msg and str(CAPS[key] + 1) in msg and str(CAPS[key]) in msg and "site.yml" in msg


def test_the_reviews_60_word_footer_is_refused(tmp_path):
    with pytest.raises(SiteError, match="report.footer"):
        _load(tmp_path, footer=" ".join(["confidential"] * 60))


def test_the_defaults_fit_their_own_caps():
    for key in ("cover_kicker", "cover_note"):
        assert len(REPORT_TEXT_DEFAULTS[key]) <= CAPS[key]


def test_characters_not_bytes_are_counted(tmp_path):
    site = _load(tmp_path, footer="·" * 120)                             # 240 bytes in UTF-8, 120 characters
    assert site.report_footer == "·" * 120


# --- `scan site new`: refused before a folder exists (onboarding's own promise), not after ---------------------------

@pytest.mark.parametrize("over", [{"display_name": "L" * 121}, {"report_org": "L" * 121},
                                  {"report_footer": "F" * 121}], ids=["display-name", "report-org", "report-footer"])
def test_scan_site_new_refuses_a_footer_past_the_cap_and_leaves_no_folder(tmp_path, monkeypatch, over):
    from scanengine.onboarding import OnboardingError
    from test_onboarding import create, draft
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    with pytest.raises(OnboardingError, match=r"report\.footer is 121 characters; at most 120.*--report-footer"):
        create(tmp_path, draft(**over))
    assert list(tmp_path.iterdir()) == []                               # nothing left behind


def test_scan_site_new_takes_a_long_org_with_a_short_footer(tmp_path, monkeypatch):
    from test_onboarding import create, draft
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    d = create(tmp_path, draft(display_name="L" * 121, report_footer="Lab · SOC"))
    assert load_site(d.name, root=tmp_path).report_footer == "Lab · SOC"
