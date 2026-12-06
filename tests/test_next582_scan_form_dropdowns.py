"""NEXT 582 (C6, UI-EFFORT-1): the New scan form's empty controls and the broken-site line.

QA on the Advanced form (the new console copies GET /scans/new node by node):
11. a site that loaded but offers no profile/range drew an empty <select id="profile"> and an empty range
    (the "loose grey bar" is that option-less select in a control's box). No engagement can be used: the
    fields now render disabled with one plain option and a plain reason, so they cannot be submitted;
    a names-only engagement disables only the range, with its own reason.
12. a site folder that will not load printed its absolute site.yml path in tiny help text; it now prints a
    fixed plain-words reason, never the engine's text (which can hold a path, an address or a secret).

Display only: nothing the Scan does changes. The server still refuses a start without a valid profile/range
exactly as before (test F), and disabled controls are omitted from FormData, so the page cannot post them.
Fixtures: test_web_scans' lab site over RFC 5737 ranges, a fake launcher; no scan starts.
"""
import logging
import re
from datetime import timedelta
from html import unescape

from app import web_scans
from scanengine.engagement import EngagementError
from scanengine.site import SiteError
from test_web_scans import (BROKEN, EID, EID_EXPIRED, EID_HOSTS_ONLY, EID_WIDE, HOST, NOW, RANGE,
                            SITE, build, make_site, post, write_engagement)

LEAK_PATH = "/data/secret-client/sites/lab/site.yml"
LEAK_ADDR = "198.51.100.77"
LEAK_MARK = "NOT-A-REAL-VALUE-582"
LEAK = f"siem.credential_file {LEAK_PATH}: address {LEAK_ADDR} value {LEAK_MARK}"
PLAIN_SIEM = "its site.yml has a SIEM setting the scanner cannot use"
PLAIN_GENERIC = "its site.yml or one of its scope files cannot be used; the console's log has the detail"


def _main(html: str) -> str:
    assert html.count("<main>") == 1 and html.count("</main>") == 1
    return html.split("<main>", 1)[1].split("</main>", 1)[0]


def _open_tag(tag: str) -> str:
    return tag.split(">", 1)[0] + ">"


def _select(page: str, sid: str) -> str:
    m = re.search(rf'<select\b[^>]*\bid="{sid}"[^>]*>.*?</select>', page, re.S)
    assert m, sid
    return m.group(0)


def _options(select_html: str) -> list[str]:
    return [unescape(o).strip() for o in re.findall(r"<option\b[^>]*>(.*?)</option>", select_html, re.S)]


def _input(page: str, name: str) -> str:
    m = re.search(rf'<input\b[^>]*\bname="{name}"[^>]*>', page)
    assert m, name
    return m.group(0)


def _disabled(tag: str) -> bool:
    return re.search(r"\bdisabled\b", _open_tag(tag)) is not None


def _no_engagements(app) -> None:
    for f in (app.state.console.sites_root / SITE / "engagements").glob("*.yml"):
        f.unlink()


def _only_expired(app) -> None:
    for f in (app.state.console.sites_root / SITE / "engagements").glob("*.yml"):
        if f.stem != EID_EXPIRED:
            f.unlink()


def _no_leak(page: str, tmp_path=None) -> None:
    for part in (LEAK_PATH, LEAK_ADDR, LEAK_MARK, "/sites/"):
        assert part not in page, part
    if tmp_path is not None:
        assert str(tmp_path) not in page


# -- A: no engagement at all -> Step 3 disabled, one plain option, one plain reason -----------------------

def test_no_usable_engagement_disables_step_three_with_plain_words(tmp_path, monkeypatch):
    app, _launcher, client = build(tmp_path, monkeypatch)
    _no_engagements(app)
    resp = client.get(f"/scans/new?site={SITE}")
    assert resp.status_code == 200
    page = _main(resp.text)
    profile = _select(page, "profile")
    assert _disabled(profile)
    assert _options(profile) == ["No profile available"]
    for name in ("range", "hosts"):
        assert _disabled(_input(page, name)), name
    assert ("No engagement of this site can be used right now, so there is no range, hostnames or profile "
            "to offer. The Engagement step above says why.") in page
    _no_leak(page, tmp_path)


# -- B: engagements exist but none is selectable -> the select says so instead of being blank ---------------

def test_only_an_expired_engagement_renders_a_disabled_select_with_words(tmp_path, monkeypatch):
    app, _launcher, client = build(tmp_path, monkeypatch)
    _only_expired(app)
    page = _main(client.get(f"/scans/new?site={SITE}").text)
    engagement = _select(page, "engagement")
    assert _disabled(engagement)
    assert _options(engagement) == ["No engagement can be used now"]
    assert _disabled(_select(page, "profile"))
    assert "is not selectable:" in page                     # the reason line stays below it
    _no_leak(page, tmp_path)


# -- C: a names-only approval offers its profile and hostnames, but no range ------------------------------

def test_a_names_only_engagement_offers_no_range_with_its_own_reason(tmp_path, monkeypatch):
    app, _launcher, client = build(tmp_path, monkeypatch)
    (tmp_path / "sites" / SITE / "engagements" / f"{EID}.yml").unlink()
    write_engagement(tmp_path / "sites", EID_HOSTS_ONLY, ranges=(), hosts=("app.example.com",),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    page = _main(client.get(f"/scans/new?site={SITE}").text)
    profile = _select(page, "profile")
    assert not _disabled(profile) and _options(profile) == ["quick", "standard"]
    rng = _input(page, "range")
    assert _disabled(rng) and 'value=""' in rng
    assert "This engagement approves hostnames only, so there is no range to type." in page
    hosts = _input(page, "hosts")
    assert not _disabled(hosts) and 'value="app.example.com"' in hosts


# -- a scope file read again after the site loaded: plain words, never its path:line ----------------------

def test_a_scope_file_that_will_not_load_gives_the_preview_plain_words(tmp_path, monkeypatch):
    class BadScope:
        name = "lab"

        def scope(self):
            raise ValueError(f"{LEAK_PATH}:3: bad range")

    preview = web_scans._preview(BadScope(), "192.0.2.0/29")
    assert preview == {"text": web_scans.SCOPE_UNREADABLE, "lines": []}
    for part in (LEAK_PATH, LEAK_ADDR, LEAK_MARK):
        assert part not in preview["text"]


def test_a_scope_reload_error_on_a_start_is_plain(tmp_path, monkeypatch):
    from scanengine.site import Site
    app, launcher, client = build(tmp_path, monkeypatch)
    monkeypatch.setattr(web_scans, "_gate_lines", lambda *a, **k: [])

    def boom(self):
        raise ValueError(f"{LEAK_PATH}:3: bad range")

    monkeypatch.setattr(Site, "scope", boom)
    resp = post(client, app)
    assert resp.status_code == 400
    page = unescape(_main(resp.text))
    assert web_scans.SCOPE_UNREADABLE in page
    _no_leak(_main(resp.text), tmp_path)
    assert launcher.argvs == []


# -- D/E: a broken site's reason is plain words, never a filesystem path ----------------------------------

def test_a_broken_site_folder_is_named_with_plain_words_never_a_path(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    resp = client.get("/scans/new")
    page = _main(resp.text)
    m = re.search(rf"<li><strong>{BROKEN}</strong>:\s*(.*?)</li>", page, re.S)
    assert m, "the broken site is listed with its reason"
    reason = unescape(m.group(1)).strip()
    assert "site.yml" in reason and "missing" in reason
    _no_leak(page, tmp_path)


def test_a_site_missing_a_scope_file_names_the_file_plainly(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    (tmp_path / "sites" / SITE / "scope.deny").unlink()
    page = unescape(_main(client.get("/scans/new").text))
    m = re.search(rf"<li><strong>{SITE}</strong>:\s*(.*?)</li>", page, re.S)
    assert m, "the site missing scope.deny is listed with its reason"
    assert m.group(1).strip() == "its scope.deny is missing"
    _no_leak(page, tmp_path)


def test_a_post_for_a_missing_site_gets_plain_words_not_a_path(tmp_path, monkeypatch):
    app, _launcher, client = build(tmp_path, monkeypatch)
    resp = client.post("/scans", data={"token": app.state.console.token, "site": "nosuchsite"},
                       follow_redirects=False)
    assert resp.status_code == 400
    page = unescape(_main(resp.text))
    assert "site 'nosuchsite': its folder is missing" in page   # the line names its subject (n2)
    _no_leak(_main(resp.text), tmp_path)


def test_a_post_site_name_that_is_not_a_name_is_never_echoed(tmp_path, monkeypatch):
    app, _launcher, client = build(tmp_path, monkeypatch)
    resp = client.post("/scans", data={"token": app.state.console.token, "site": "../secrets"},
                       follow_redirects=False)
    assert resp.status_code == 400
    page = unescape(_main(resp.text))
    assert "its folder name is not a valid site name" in page
    assert "../secrets" not in page


# -- F: the server still refuses a start without a profile/range, as today --------------------------------

def test_the_server_still_refuses_a_scan_without_profile_or_range(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, profile="", range="", hosts="", stages=None)
    assert resp.status_code == 400
    page = unescape(_main(resp.text))
    assert "give a range or at least one hostname" in page
    assert "profile '' is not a known profile" in page
    assert "choose at least one stage" in page
    assert launcher.argvs == []


# -- the engine's text (path, address, token) never reaches the page; the log keeps it --------------------

def test_a_site_error_text_never_reaches_the_page_and_is_logged(tmp_path, monkeypatch, caplog):
    app, _launcher, client = build(tmp_path, monkeypatch)
    real = web_scans.load_site

    def boom(name, root=None):
        if name == SITE:
            raise SiteError(LEAK)
        return real(name, root)

    monkeypatch.setattr(web_scans, "load_site", boom)
    caplog.set_level(logging.WARNING, logger="scan-console.scans")
    page = _main(client.get("/scans/new").text)
    assert PLAIN_SIEM in page
    _no_leak(page, tmp_path)
    asked = client.get(f"/scans/new?site={SITE}")              # the asked-site path, same helper
    _no_leak(_main(asked.text), tmp_path)
    resp = client.post("/scans", data={"token": app.state.console.token, "site": SITE},
                       follow_redirects=False)                   # the POST load path, same helper
    _no_leak(_main(resp.text), tmp_path)
    assert caplog.text.count(LEAK) >= 3
    assert LEAK_ADDR in caplog.text       # the full raw text (path, address, token) is in the log


def test_an_unknown_site_error_uses_the_generic_fallback(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    real = web_scans.load_site
    raw = f"something at {LEAK_PATH} and {LEAK_ADDR} value {LEAK_MARK}"

    def boom(name, root=None):
        if name == SITE:
            raise SiteError(raw)
        return real(name, root)

    monkeypatch.setattr(web_scans, "load_site", boom)
    page = unescape(_main(client.get("/scans/new").text))
    assert PLAIN_GENERIC in page
    _no_leak(page, tmp_path)


def test_an_oserror_reading_site_yml_is_plain_and_keeps_the_path_out(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    real = web_scans.load_site

    def boom(name, root=None):
        if name == SITE:
            raise OSError(13, "Permission denied", LEAK_PATH)
        return real(name, root)

    monkeypatch.setattr(web_scans, "load_site", boom)
    page = unescape(_main(client.get("/scans/new").text))
    assert "its site.yml cannot be read; the console's log has the detail" in page
    _no_leak(page, tmp_path)


def test_a_site_query_that_is_not_a_site_name_is_said_plainly(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    resp = client.get("/scans/new?site=../secrets")
    assert resp.status_code == 200
    page = unescape(_main(resp.text))
    assert "its folder name is not a valid site name" in page
    assert "../secrets" not in page


def test_an_engagement_error_text_never_reaches_the_page(tmp_path, monkeypatch, caplog):
    app, _launcher, client = build(tmp_path, monkeypatch)
    real = web_scans.load_engagement

    def boom(site, eid):
        if eid == EID:
            raise EngagementError(LEAK)
        return real(site, eid)

    monkeypatch.setattr(web_scans, "load_engagement", boom)
    caplog.set_level(logging.WARNING, logger="scan-console.scans")
    page = unescape(_main(client.get(f"/scans/new?site={SITE}").text))
    assert "its approval file cannot be used; the console's log has the detail" in page
    _no_leak(page, tmp_path)
    resp = post(client, app)                                   # the POST load path
    assert resp.status_code == 400
    _no_leak(_main(resp.text), tmp_path)
    assert LEAK in caplog.text


# -- M1 (safety review): a names-only entry sorting first must not disable a range another offers -----

def test_a_range_engagement_keeps_the_range_usable_while_a_names_only_one_sorts_first(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    # EID_WIDE ("2026-12-…") sorts first and approves names only; EID, still offered in the same
    # select, approves RANGE. The range must stay usable for EID (M1)
    write_engagement(tmp_path / "sites", EID_WIDE, ranges=(), hosts=(HOST,),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    page = _main(client.get(f"/scans/new?site={SITE}").text)
    engagement = _select(page, "engagement")
    assert _options(engagement)[:2] == [EID_WIDE, EID]
    assert not _disabled(_input(page, "range"))
    assert "This engagement approves hostnames only, so there is no range to type." not in page
    resp = post(client, app, engagement=EID, range=RANGE)      # the field the page now offers works
    assert resp.status_code == 303
    assert len(launcher.argvs) == 1


# -- m1 (safety review): one fixed family per engagement-load failure, prefixed with a valid id ------

def test_no_engagement_chosen_says_so_and_starts_nothing(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, engagement="")                    # what the disabled select posts
    assert resp.status_code == 400
    page = unescape(_main(resp.text))
    assert "no engagement was chosen" in page
    _no_leak(_main(resp.text), tmp_path)
    assert launcher.argvs == []


def test_an_engagement_id_that_is_not_valid_is_never_echoed(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, engagement="../secret")           # a crafted id, never repeated
    assert resp.status_code == 400
    page = unescape(_main(resp.text))
    assert "the engagement id is not valid; choose an engagement from the list" in page
    assert "../secret" not in page
    assert launcher.argvs == []


def test_a_missing_engagement_file_is_named_and_starts_nothing(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, engagement="2099-01-none")        # a valid id with no file
    assert resp.status_code == 400
    page = unescape(_main(resp.text))
    assert "engagement '2099-01-none': its approval file is missing" in page
    _no_leak(_main(resp.text), tmp_path)
    assert launcher.argvs == []


def test_an_engagement_edited_after_approval_says_that_not_cannot_be_read(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    f = tmp_path / "sites" / SITE / "engagements" / f"{EID}.yml"
    f.write_text(f.read_text(encoding="utf-8").replace("A Approver", "B Approver"), encoding="utf-8")
    resp = post(client, app)                                   # the tampered engagement, as posted
    assert resp.status_code == 400
    page = unescape(_main(resp.text))
    assert f"engagement {EID!r}: it was edited after approval; write a new engagement" in page
    assert "cannot be used; the console's log has the detail" not in page
    _no_leak(_main(resp.text), tmp_path)
    assert launcher.argvs == []


# -- m2 (safety review): the family is read from the message, never from a word in the path ---------

def test_a_site_name_holding_reason_words_gets_its_own_reason(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    d = make_site(tmp_path / "sites", name="siem-lab")         # the path contains "siem"…
    (d / "scope.allow").write_text("not-a-range\n", encoding="utf-8")   # …the reason says nothing of it
    page = unescape(_main(client.get("/scans/new").text))
    m = re.search(r"<li><strong>siem-lab</strong>:\s*(.*?)</li>", page, re.S)
    assert m, "the broken siem-lab site is listed with its reason"
    reason = m.group(1).strip()
    assert PLAIN_GENERIC in reason
    assert "SIEM" not in reason


# -- n1 (safety review): a failed engagement on a POST does not hide a usable one --------------------

def test_a_failed_engagement_on_a_post_does_not_hide_a_usable_one(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    write_engagement(tmp_path / "sites", "2026-12-lab",      # a second usable engagement the select shows
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    f = tmp_path / "sites" / SITE / "engagements" / f"{EID}.yml"
    f.write_text(f.read_text(encoding="utf-8").replace("A Approver", "B Approver"), encoding="utf-8")
    resp = post(client, app)                                   # engagement=EID, which no longer loads
    assert resp.status_code == 400
    page = _main(resp.text)
    assert not _disabled(_select(page, "profile"))
    assert len(_options(_select(page, "profile"))) >= 2
    assert "No engagement of this site can be used right now" not in page
    assert launcher.argvs == []
