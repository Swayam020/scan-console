"""T03 (pen 27 Nov; rulings 11:03 on Q1-Q3): the Advanced scan form inside the new console, at #/scan/advanced.

The page (app/static_analyst/scan/advanced.js, in the loopback bundle) asks for GET /scans/new through net.js. It copies
that answer's own <main> node by node through an allow-list and posts the form's own fields to POST /scans through
net.js. The allow-list fails closed: anything outside it shows none of the form, one line and a link to the classic page.
web_scans.py, new_scan.html and frame.js are unchanged, so every word, default, warning and the confirm step come from
the one template, and the server checks everything again exactly as it does for the classic page.

The tests come in three parts, following the inventory (.superpowers/sdd/ui-t03/inventory.md, items I1-I25):
- test_inv_*: each item, as the part the new page shows (the answer's <main>) carries it;
- the drift test: the template rendered in every state it has, with every tag and attribute checked against the lists
  read from advanced.js, so a template change those lists do not cover fails here and never quietly hides the form;
- static pins on advanced.js, net.js and page.js (the suite runs no JavaScript, so these read the files as text), and
  pins on the LAN shape (no route, no link, no file).
Fixtures: test_web_scans' sites over 192.0.2.0/24 and 198.51.100.0/24, *.example.com names, and a fake launcher.
"""
import inspect
import re
import shutil
from datetime import timedelta
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from app import security, web_scans
from app.manager import TOOL_LEFT_RUNNING, RunInProgress, ToolLeftRunning
from scanengine.run import RUN_ID_MAX, RUN_ID_RE
from scanengine.site import NAME_RE
from test_web_scans import (BROKEN, EID, EID_EXPIRED, EID_HOSTS_ONLY, EID_WIDE, GAPS_HEADING, HOST, NOW, RANGE,
                            REFUSAL_HEADING, SITE, WIDE_RANGE, build, post, write_engagement)

REPO = Path(__file__).resolve().parents[1]
ADV = REPO / "app" / "static_analyst" / "scan" / "advanced.js"
PAGE = REPO / "app" / "static_analyst" / "scan" / "page.js"
NET = REPO / "app" / "static" / "ui" / "net.js"
FRAME = REPO / "app" / "static" / "ui" / "frame.js"
UI_HTML = REPO / "app" / "templates" / "ui.html"
RUN = "20261127_101500"
ORIGIN = "http://127.0.0.1:8765"                 # the loopback console's own origin, as the page's requests carry it

# The words the new page adds: none is on /scans/new. Each is a plain line for a case the classic page leaves to the
# browser (inventory: "New words").
NEW_WORDS = ("Loading the form: the first load checks the scan tools, which can take up to 30 seconds.",
             "This form cannot be shown here: ", "open the classic form",
             "Sent: the console checks it all again before it starts.",
             "The console did not answer: the scan may have started. ", "Open Live",
             " to check; this page does not send it again.",
             "The answer was not a start; ", "open Live", " to check.",
             "The console answered with an error: the scan may not have started. ")   # NEXT 152 NIT-2 (review SHOULD-1)


def _adv() -> str:
    return ADV.read_text()


def _block(text: str, head: str) -> str:
    """From `head` to the brace that closes the first `{` after it (the file's regexes hold balanced braces)."""
    start = text.index(head)
    i, depth = text.index("{", start), 0
    while True:
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[start:i + 1]
        i += 1


def shown(resp) -> str:
    """The part the new page shows: the answer's one <main>, with whitespace folded as a browser folds it and
    entities read as a browser reads them."""
    html = resp if isinstance(resp, str) else resp.text
    assert html.count("<main>") == 1 and html.count("</main>") == 1
    return unescape(" ".join(html.split("<main>", 1)[1].split("</main>", 1)[0].split()))


def _clockless(page: str) -> str:
    """An engagement's problem line names the request's own clock ("now is <time>"): two requests differ only there."""
    return re.sub(r"now is \d{4}-\d\d-\d\dT[\d:.]+[+-]\d\d:\d\d", "now is <now>", page)


def _no_engagements(app, site=SITE):
    for f in (app.state.console.sites_root / site / "engagements").glob("*.yml"):
        f.unlink()


def _example_site(app):
    """A copy of the lab site named `example`, with no engagement: the site that is never told to quickstart."""
    sites = app.state.console.sites_root
    shutil.copytree(sites / SITE, sites / "example")
    yml = sites / "example" / "site.yml"
    yml.write_text(yml.read_text().replace(f"name: {SITE}", "name: example"))
    _no_engagements(app, "example")


def _refuse_with(monkeypatch, app, exc):
    def refuse(req):
        raise exc
    monkeypatch.setattr(app.state.manager, "start", refuse)


def _site_note(tmp_path, root="."):
    import yaml
    yml = tmp_path / root / "sites" / SITE / "site.yml"
    cfg = yaml.safe_load(yml.read_text())
    cfg["vulns"] = {"hide_low_nofix": True}
    yml.write_text(yaml.safe_dump(cfg))


# -- I1-I25: each item, in the part the new page shows ----------------------------------------------------------------

def test_inv_01_the_head_and_its_promise(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    for url in ("/scans/new", f"/scans/new?site={SITE}"):
        page = shown(client.get(url))
        assert '<div class="page-head"> <h1>New scan</h1>' in page
        assert ('<p class="lede">Everything is checked against the site, the engagement and the scope files before '
                "anything starts — the engine checks it all again when it runs.</p>") in page


def test_inv_02_a_refused_start_says_why_in_the_servers_own_lines(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    cases = {"give a range or at least one hostname": {"range": "", "hosts": ""},
             "choose at least one stage": {"stages": None},
             "unknown stage 'nope'": {"stages": ["nope"]},
             "profile 'nope' is not a known profile": {"profile": "nope"}}
    for words, change in cases.items():
        resp = post(client, app, **change)
        assert resp.status_code == 400, words
        page = shown(resp)
        assert f'<div class="notice notice-bad" role="alert"> <p class="notice-errors">{REFUSAL_HEADING}</p> <ul><li>' in page
        assert words in page, words
    assert launcher.argvs == []


def test_inv_02b_one_scan_at_a_time_and_a_failed_start_keep_their_lines(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    _refuse_with(monkeypatch, app, RunInProgress(None, RUN))
    resp = post(client, app)
    assert resp.status_code == 409 and "another console's scan is starting: one scan at a time" in shown(resp)
    _refuse_with(monkeypatch, app, RunInProgress(None, RUN, here=True))
    assert "<li>a scan is starting: one scan at a time</li>" in shown(post(client, app))
    _refuse_with(monkeypatch, app, OSError(28, "no space (test)"))
    resp = post(client, app)
    assert resp.status_code == 500 and resp.headers["cache-control"] == "no-store"
    assert "<li>the scan could not be started: see the console's log</li>" in shown(resp)
    assert launcher.argvs == []


def test_inv_02c_a_console_with_no_manager_says_so(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    app.state.console.manager = None
    resp = post(client, app)
    assert resp.status_code == 400
    assert "<li>this console has no scan manager, so it cannot start a run</li>" in shown(resp)


def test_inv_03_a_fresh_form_says_the_gaps_before_it_can_start(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch, missing=("nmap",))
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert f'<div class="notice notice-warn"> <p class="notice-errors">{GAPS_HEADING}</p> <ul><li>' in page
    assert REFUSAL_HEADING not in page


def test_inv_04_a_site_note_stays_outside_the_cannot_start_box(tmp_path, monkeypatch):
    from scanengine.site import HIDE_LOW_NOFIX_GONE
    app, _l, client = build(tmp_path, monkeypatch)
    _site_note(tmp_path)
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert ('<div class="notice notice-warn site-notices"> <p>Note about this site\'s settings:</p> '
            f"<ul><li>{HIDE_LOW_NOFIX_GONE}</li></ul>") in page


def test_inv_05_a_running_scan_is_named_with_its_link(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    _refuse_with(monkeypatch, app, RunInProgress(SITE, RUN))
    resp = post(client, app)
    assert resp.status_code == 409
    assert (f'A scan is already running: <a href="/runs/{SITE}/{RUN}">{SITE} · {RUN}</a>. One scan at a time — '
            "open it to watch or stop it.") in shown(resp)
    _refuse_with(monkeypatch, app, ToolLeftRunning(SITE, RUN))
    resp = post(client, app)
    assert resp.status_code == 409
    assert f'<p>{TOOL_LEFT_RUNNING}: <a href="/runs/{SITE}/{RUN}">{SITE} · {RUN}</a>.</p>' in shown(resp)
    assert launcher.argvs == []


def test_inv_06_step_one_picks_a_site_and_none_is_chosen_first(tmp_path, monkeypatch):
    """Q3: no site is preselected, as today; the authorisation is per site, so the site is a deliberate choice."""
    _app, _l, client = build(tmp_path, monkeypatch)
    page = shown(client.get("/scans/new"))
    assert '<h2><span class="step-no">1</span>Site</h2> <form method="get" action="/scans/new" class="filters">' in page
    assert '<label>Site <select name="site"> <option value="">Choose a site…</option>' in page
    assert f'<option value="{SITE}" >Lab Org ({SITE})</option>' in page and "selected" not in page
    assert '<button class="secondary" type="submit">Load site</button>' in page
    assert 'action="/scans"' not in page                         # the start form comes only with a site
    assert f'<option value="{SITE}" selected>Lab Org ({SITE})</option>' in shown(client.get(f"/scans/new?site={SITE}"))
    assert "load({ site: '', profile: '' });" in _adv()        # the page opens on that same no-site form


def test_inv_06b_the_one_url_the_page_asks_opens_the_form_as_the_bare_url_does(tmp_path, monkeypatch):
    """The page always asks /scans/new?site=…&profile=… (an empty value when there is none): the same form."""
    _app, _l, client = build(tmp_path, monkeypatch)
    assert shown(client.get("/scans/new")) == shown(client.get("/scans/new?site=&profile="))
    page = _clockless(shown(client.get(f"/scans/new?site={SITE}")))
    assert "now is <now>" in page and page == _clockless(shown(client.get(f"/scans/new?site={SITE}&profile=")))


def test_inv_07_broken_site_folders_are_listed_with_their_error(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    page = shown(client.get("/scans/new"))
    assert ('<p class="help">These site folders are listed but cannot be scanned:</p> '
            f'<ul class="help"><li><strong>{BROKEN}</strong>: ') in page
    assert f'<option value="{BROKEN}"' not in page


def test_inv_08_the_token_and_the_origin_check_stay_as_post_scans_needs_them(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert (f'<form method="post" action="/scans"> <input type="hidden" name="token" value="{app.state.console.token}"> '
            f'<input type="hidden" name="site" value="{SITE}">') in page
    for token in (None, "wrong"):
        resp = post(client, app, token=token)
        assert resp.status_code == 403 and security.TOKEN_ERROR in resp.text
    resp = client.post("/scans", data={"token": app.state.console.token, "site": SITE}, headers={"origin": "http://198.51.100.7:8765"})
    assert resp.status_code == 403
    assert launcher.argvs == []
    # what the page sends: the same urlencoded fields from its own origin, asking for a page; accepted as the classic form is
    data = {"token": app.state.console.token, "site": SITE, "engagement": EID, "range": RANGE, "profile": "quick",
            "stages": ["discover", "ports"]}
    resp = client.post("/scans", data=data, headers={"origin": ORIGIN, "accept": "text/html"}, follow_redirects=False)
    assert resp.status_code == 303 and len(launcher.argvs) == 1


def test_inv_09_step_two_offers_the_approved_engagements_in_window(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert ('<h2><span class="step-no">2</span>Engagement</h2> <div class="input"> <label for="engagement">Engagement '
            '(approved, in window)</label> <select id="engagement" name="engagement">') in page
    assert f'<option value="{EID}" selected>{EID}</option>' in page
    assert f'<option value="{EID_EXPIRED}"' not in page


def test_inv_10_an_engagement_that_cannot_be_chosen_says_why(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert re.search(rf'<p class="help">{re.escape(EID_EXPIRED)} is not selectable: [^<]+</p>', page)


def test_inv_11_no_engagement_says_how_to_approve_one_and_the_quickstart_only_where_it_applies(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    _no_engagements(app)
    assert (f'<p class="help">This site has no engagements. Approve one with <code>scan engagement new --site {SITE} …</code> '
            "and reload this page. A free/internal site is scanned from the command line: "
            f"<code>scan quickstart --site {SITE}</code>.</p>") in shown(client.get(f"/scans/new?site={SITE}"))
    _example_site(app)
    page = shown(client.get("/scans/new?site=example"))
    assert ('<p class="help">This site has no engagements. Approve one with <code>scan engagement new --site example …</code> '
            "and reload this page.</p>") in page and "A free/internal site is scanned from the command line" not in page


def test_inv_12_the_range_opens_on_the_engagements_first_range(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert ('<h2><span class="step-no">3</span>Range, hostnames and profile</h2> <div class="inputs"> <div class="input"> '
            f'<label for="range">Range (IPv4 CIDR)</label> <input id="range" name="range" value="{RANGE}" autocomplete="off"> '
            "<p class=\"help\">Must sit inside the engagement's approved ranges.</p>") in page
    # an approval of names alone, the one in window: its range is off with its own reason (NEXT 582:
    # a range typed there is refused by the engagement's own check, so the field offers none)
    (tmp_path / "sites" / SITE / "engagements" / f"{EID}.yml").unlink()
    write_engagement(tmp_path / "sites", EID_HOSTS_ONLY, ranges=(), hosts=(HOST,),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert f'<option value="{EID_HOSTS_ONLY}" selected>{EID_HOSTS_ONLY}</option>' in page
    assert '<input id="range" name="range" value="" autocomplete="off" disabled>' in page
    assert "This engagement approves hostnames only, so there is no range to type." in page


def test_inv_13_the_hostnames_open_on_the_engagements_names(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert (f'<label for="hosts">Hostnames</label> <input id="hosts" name="hosts" value="{HOST}" autocomplete="off"> '
            '<p class="help">Comma-separated, each one inside the engagement\'s approved hostnames. A name is resolved when '
            "the run starts.</p>") in page


def test_inv_14_the_profile_opens_on_the_first_or_the_one_asked_for(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert ('<label for="profile">Profile</label> <select id="profile" name="profile"> <option value="quick" selected>quick'
            '</option> <option value="standard" >standard</option>') in page
    page = shown(client.get(f"/scans/new?site={SITE}&profile=standard"))
    assert '<option value="quick" >quick</option> <option value="standard" selected>standard</option>' in page


def test_inv_15_the_preview_says_deny_wins_and_fragile_is_ports_only(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    monkeypatch.setattr("app.web_scans.local_ips", lambda: {"192.0.2.7"})
    write_engagement(tmp_path / "sites", EID_WIDE, ranges=(WIDE_RANGE,),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert f'<p class="help">252 in-scope targets in {WIDE_RANGE}</p>' in page
    assert '<p class="help">excluded, scope.deny: 192.0.2.250</p>' in page
    assert '<p class="help">excluded, this machine: 192.0.2.7</p>' in page
    assert '<p class="help">ports only, fragile: 192.0.2.50</p>' in page


def test_inv_16_the_stage_boxes_follow_the_profile(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert '<h2><span class="step-no">4</span>Stages</h2> <div class="choice">' in page
    allowed = web_scans._profile_stages("quick")
    shown_stages = web_scans._shown_stages()
    for stage in shown_stages:
        if stage in allowed:
            assert f'<input type="checkbox" name="stages" value="{stage}" checked>{stage}</label>' in page, stage
        else:
            assert f'<input type="checkbox" name="stages" value="{stage}" disabled>{stage} (not in quick)</label>' in page, stage
    # NEXT 343 T8 review r1 MF-A: the form offers only the stages shown today; since T11 the tiers are on, so the walk
    # above covers the `fragile` box too (disabled under quick)
    assert "fragile" in shown_stages
    assert '<input type="checkbox" name="stages" value="fragile" disabled>fragile (not in quick)</label>' in page


def test_inv_17_the_stage_help_and_its_profile_links(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert ("<p class=\"help\">Stages for profile <strong>quick</strong>: a run may only narrow its profile's stages. "
            f'Show the stages of <a href="/scans/new?site={SITE}&profile=standard">standard</a> (a page load: what you typed '
            "here is not kept); choosing another profile above without it keeps these boxes, and the start refuses a stage "
            "that profile does not run.</p>") in page


def test_inv_18_19_the_baseline_and_analyst_boxes_only_where_the_site_has_them_ticked(tmp_path, monkeypatch):
    from test_analyst_run import with_analyst
    _app, _l, client = build(tmp_path, monkeypatch, baseline_site=True)
    lab = shown(client.get(f"/scans/new?site={SITE}"))
    assert "triage baseline" not in lab and "AI analyst notes" not in lab
    with_analyst(tmp_path / "sites" / "base")
    page = shown(client.get("/scans/new?site=base"))
    assert ('<label class="check"><input type="checkbox" name="baseline" value="on" checked> Log the window to the triage '
            "baseline</label>") in page
    assert ('<label class="check"><input type="checkbox" name="analyst" value="on" checked> AI analyst notes in the report '
            "(advisory)</label>") in page


def test_inv_20_the_full_web_box_is_unticked(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    assert ('<label class="check"><input type="checkbox" name="full_web" value="on" > Full web check (re-scan every web '
            "service; by default a repeat run carries findings for services unchanged since the last run)</label>"
            ) in shown(client.get(f"/scans/new?site={SITE}"))


def test_inv_21_the_gaps_line_and_its_unticked_box(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch, missing=("nmap",))
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert re.search(r'<p class="help">This host cannot run this scan: (<code>[^<]+</code> )+— the run refuses until that '
                     r"is fixed\.</p>", page)
    assert ('<label class="check"><input type="checkbox" name="allow_gaps" value="on" > Start despite the gaps (the run '
            "records what this host could not do)</label>") in page


def test_inv_22_the_confirm_step_is_one_start_button_and_one_post_one_start(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    page = shown(client.get(f"/scans/new?site={SITE}"))
    assert page.count('<button class="primary" type="submit">Start scan</button>') == 1
    assert page.index('action="/scans"') < page.index("Start scan") < page.rindex("</form>")
    assert post(client, app).status_code == 303 and len(launcher.argvs) == 1


def test_inv_23_an_accepted_start_is_a_303_to_a_run_path_the_page_accepts(tmp_path, monkeypatch):
    """Rule 7: only a followed 303 whose path fully matches /runs/<NAME_RE>/<RUN_ID_RE> is a start (Q2: the page then opens
    that run on Live). The path the server answers with passes the page's test."""
    app, _l, client = build(tmp_path, monkeypatch)
    resp = client.post("/scans", data={"token": app.state.console.token, "site": SITE, "engagement": EID, "range": RANGE,
                                       "profile": "quick", "stages": ["discover"]}, headers={"origin": ORIGIN})
    assert [r.status_code for r in resp.history] == [303]          # the 303 is followed, as the page's request follows it
    assert _run_path(urlsplit(str(resp.url)).path) == (SITE, resp.history[0].headers["location"].rsplit("/", 1)[1])


def test_inv_24_a_refusal_carries_the_form_with_the_values_kept_and_a_token_refusal_does_not(tmp_path, monkeypatch):
    app, _l, client = build(tmp_path, monkeypatch)
    for resp in (post(client, app, stages=None), post(client, app, range="", hosts="")):
        assert resp.status_code == 400 and _carries_the_form(resp.text)
        assert 'name="profile"' in resp.text and f'<input type="hidden" name="site" value="{SITE}">' in resp.text
    assert f'value="{RANGE}"' in post(client, app, stages=None).text
    for accept in ("text/html", "*/*"):
        resp = client.post("/scans", data={"token": "wrong", "site": SITE}, headers={"origin": ORIGIN, "accept": accept})
        assert resp.status_code == 403 and not _carries_the_form(resp.text)    # the page says "not a start"


def test_inv_25_load_site_and_the_profile_links_ask_only_for_a_site_and_a_profile(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    page = client.get(f"/scans/new?site={SITE}").text
    hrefs = re.findall(r'<a href="(/scans/new\?[^"]*)"', page)
    assert hrefs and all({k for k, _ in parse_qsl(urlsplit(unescape(h)).query)} == {"site", "profile"} for h in hrefs)
    load = _block(_adv(), "async function load(q)")
    assert "getPage(`/scans/new?site=${encodeURIComponent(q.site)}&profile=${encodeURIComponent(q.profile)}`)" in load


def test_inv_not_carried_is_outside_main(tmp_path, monkeypatch):
    """The classic sidebar ("Scan in progress" too) and the tab title sit outside <main>: the page does not copy them."""
    app, _l, client = build(tmp_path, monkeypatch)
    post(client, app)
    html = client.get(f"/scans/new?site={SITE}").text
    assert "Scan in progress" in html and "Scan in progress" not in shown(html)
    assert "New scan · SecureWatch Scan" in html and "New scan · SecureWatch Scan" not in shown(html)


# -- rule 4: the lists against every state of the template ------------------------------------------------------------

def _lists():
    text = _adv()

    def arr(name):
        m = re.search(rf"^const {name} = \[([^\]]*)\];", text, re.M)
        assert m, name
        return re.findall(r"'([^']*)'", m.group(1))

    def obj(name):
        m = re.search(rf"^const {name} = \{{([^}}]*)\}};", text, re.M)
        assert m, name
        return m.group(1)

    tags = arr("TAGS")
    attrs = {k: (tags if v == "TAGS" else re.findall(r"'([^']*)'", v))
             for k, v in re.findall(r"(\w+): (TAGS|\[[^\]]*\])", obj("ATTRS"))}
    types = {k: re.findall(r"'([^']*)'", v) for k, v in re.findall(r"(\w+): (\[[^\]]*\])", obj("TYPES"))}
    forms = dict(re.findall(r"'([^']*)': '([^']*)'", obj("FORMS")))
    return {"tags": tags, "attrs": attrs, "ids": arr("IDS"), "names": arr("NAMES"), "types": types, "forms": forms}


def _run_path(path):
    """The page's success test, in Python: /runs/<site>/<run id> exactly, both by the server's own rules."""
    parts = path.split("/")
    if len(parts) != 4 or parts[:2] != ["", "runs"]:
        return None
    site, run = parts[2], parts[3]
    ok = NAME_RE.fullmatch(site) and RUN_ID_RE.fullmatch(run) and run.isascii() and len(run) <= RUN_ID_MAX
    return (site, run) if ok else None


def _kept_link(href):
    """A link the page keeps as a link (advanced.js linkOf): a /scans/new link with only site and profile, or a run path."""
    if href is None:
        return False
    u = urlsplit(href)
    if u.scheme or u.netloc or u.fragment:
        return False
    if u.path == "/scans/new":
        keys = [k for k, _ in parse_qsl(u.query, keep_blank_values=True)]
        return len(keys) == len(set(keys)) and set(keys) <= {"site", "profile"}
    return not u.query and _run_path(u.path) is not None


class _Main(HTMLParser):
    """Every start tag, comment and declaration inside <main>, and how many <main> there are."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.mains, self.inside, self.tags, self.other = 0, False, [], []

    def handle_starttag(self, tag, attrs):
        if tag == "main":
            self.mains += 1
            self.inside = True
        elif self.inside:
            self.tags.append((tag, attrs))

    def handle_endtag(self, tag):
        if tag == "main":
            self.inside = False

    def handle_comment(self, data):
        if self.inside:
            self.other.append(f"comment {data!r}")

    def handle_decl(self, decl):
        if self.inside:
            self.other.append(f"decl {decl!r}")

    def handle_pi(self, data):
        if self.inside:
            self.other.append(f"pi {data!r}")


def _problems(html, lists):
    """Why advanced.js would not show this answer (empty: it shows all of it, every link a link)."""
    walk = _Main()
    walk.feed(html)
    walk.close()
    out = list(walk.other) + ([] if walk.mains == 1 else [f"{walk.mains} <main>"])
    for tag, attrs in walk.tags:
        t, d = tag.upper(), dict(attrs)
        if t not in lists["tags"]:
            out.append(f"tag {tag}")
        if len(d) != len(attrs):
            out.append(f"a repeated attribute on {tag}")
        for name, value in attrs:
            if name not in lists["attrs"] or t not in lists["attrs"][name]:
                out.append(f"{name} on {tag}")
            if name in ("id", "for") and value not in lists["ids"]:
                out.append(f"{name}={value!r}")
            if name == "name" and value not in lists["names"]:
                out.append(f"name={value!r}")
        if t in lists["types"] and (d.get("type") or "") not in lists["types"][t]:
            out.append(f"type={d.get('type')!r} on {tag}")
        if t == "FORM" and lists["forms"].get(d.get("action")) != (d.get("method") or "").lower():
            out.append(f"form {d.get('action')!r} {d.get('method')!r}")
        if t == "A" and not _kept_link(d.get("href")):
            out.append(f"a link that would show as plain text: {d.get('href')!r}")
    return out


def _carries_the_form(html):
    """The page's own test that an answer is the new-scan page: one <main> holding exactly one site form."""
    walk = _Main()
    walk.feed(html)
    return walk.mains == 1 and sum(1 for t, a in walk.tags if t == "form" and dict(a).get("action") == "/scans/new") == 1


def _states(tmp_path, monkeypatch):
    """The template in every state it has (pen rule 4), each as the server answers it: label -> html."""
    from test_analyst_run import with_analyst
    out = {}
    app, _l, client = build(tmp_path / "a", monkeypatch, baseline_site=True)
    out["no site, broken sites listed"] = client.get("/scans/new").text
    out["a broken site asked for"] = client.get(f"/scans/new?site={BROKEN}").text
    out["engagements, one with problems; preview"] = client.get(f"/scans/new?site={SITE}").text
    out["another profile's stages"] = client.get(f"/scans/new?site={SITE}&profile=standard").text
    with_analyst(tmp_path / "a" / "sites" / "base")
    out["baseline and analyst shown"] = client.get("/scans/new?site=base").text
    out["refused 400"] = post(client, app, stages=None).text
    out["refused 400, bad stage"] = post(client, app, stages=["nope"]).text
    _refuse_with(monkeypatch, app, RunInProgress(SITE, RUN))
    out["running, no note"] = post(client, app).text
    _refuse_with(monkeypatch, app, ToolLeftRunning(SITE, RUN))
    out["running, with note"] = post(client, app).text
    _refuse_with(monkeypatch, app, RunInProgress(None, RUN))
    out["another console starting"] = post(client, app).text
    _refuse_with(monkeypatch, app, OSError(28, "no space (test)"))
    out["start failed 500"] = post(client, app).text
    monkeypatch.undo()

    app, _l, client = build(tmp_path / "b", monkeypatch)
    monkeypatch.setattr("app.web_scans.local_ips", lambda: {"192.0.2.7"})
    write_engagement(tmp_path / "b" / "sites", EID_WIDE, ranges=(WIDE_RANGE,),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    out["preview with deny, this machine and fragile"] = client.get(f"/scans/new?site={SITE}").text
    _site_note(tmp_path, "b")
    out["site note"] = client.get(f"/scans/new?site={SITE}").text
    out["site note, refused"] = post(client, app, stages=None).text
    _no_engagements(app)
    out["no engagements, quickstart"] = client.get(f"/scans/new?site={SITE}").text
    _example_site(app)
    out["no engagements, no quickstart"] = client.get("/scans/new?site=example").text
    monkeypatch.undo()

    app, _l, client = build(tmp_path / "c", monkeypatch, missing=("nmap",))
    out["gaps"] = client.get(f"/scans/new?site={SITE}").text
    out["gaps, refused"] = post(client, app).text
    out["gaps, refused with the box ticked once"] = post(client, app, allow_gaps="on", stages=None).text
    monkeypatch.undo()
    return out


def test_every_state_of_the_template_passes_the_lists_the_page_copies_with(tmp_path, monkeypatch):
    lists = _lists()
    states = _states(tmp_path, monkeypatch)
    for label, html in states.items():
        assert _carries_the_form(html), label
        assert _problems(html, lists) == [], (label, _problems(html, lists))
    every = "\n".join(states.values())
    for words in ("This scan cannot start:", "Before this scan can start:", "Note about this site's settings:",
                  "A scan is already running:", TOOL_LEFT_RUNNING, "These site folders are listed but cannot be scanned:",
                  "is not selectable:", "This site has no engagements.", "scan quickstart --site", "excluded, scope.deny",
                  "ports only, fragile", "Log the window to the triage baseline", "AI analyst notes in the report",
                  "This host cannot run this scan:", "Show the stages of", "the scan could not be started"):
        assert words in every, words                              # each state really was reached
    used_ids = set(re.findall(r'\bid="([^"]+)"', "".join(shown(h) for h in states.values())))
    assert used_ids == set(lists["ids"])                          # the id list is exactly the template's


def test_the_drift_test_catches_what_the_page_refuses():
    lists = _lists()
    page = '<main><form method="get" action="/scans/new"></form>{}</main>'
    assert _problems(page.format(""), lists) == []
    for bad in ('<script>x()</script>', '<style>p{}</style>', '<iframe src="/x"></iframe>', '<object></object>',
                '<embed>', '<img src="/x">', '<p onclick="x()">a</p>', '<p style="color:red">a</p>',
                '<a href="javascript:alert(1)">a</a>', '<a href="//198.51.100.9/runs/lab/20261127_101500">a</a>',
                '<a href="/runs/lab/../x">a</a>', '<a href="/scans/new?site=lab&next=/x">a</a>', '<form action="/scans/x" method="post"></form>',
                '<form action="/scans" method="get"></form>', '<input type="file" name="range">', '<input name="evil">',
                '<button type="submit" formaction="/x">a</button>', '<select id="main"></select>', '<label for="site">a</label>',
                '<!-- a comment -->', '<div data-dev="x"></div>', '<p hidden>a</p>', '<svg></svg>'):
        assert _problems(page.format(bad), lists), bad
    assert _problems("<main></main><main></main>", lists)
    assert not _carries_the_form("<main><p>Not found</p></main>")


def test_the_field_names_are_exactly_post_scans_fields():
    fields = set(inspect.signature(web_scans.create_scan).parameters) - {"request"}
    assert set(_lists()["names"]) == fields


def test_the_lists_hold_nothing_that_runs_loads_or_hides():
    lists = _lists()
    assert not set(lists["tags"]) & {"SCRIPT", "STYLE", "IFRAME", "FRAME", "OBJECT", "EMBED", "IMG", "LINK", "META", "BASE",
                                     "TEMPLATE", "SVG", "MATH", "NOSCRIPT", "VIDEO", "AUDIO", "SOURCE", "TEXTAREA", "DIALOG"}
    assert not [a for a in lists["attrs"] if a.startswith("on") or a in ("style", "src", "srcdoc", "formaction", "form",
                                                                          "target", "data", "hidden", "srcset", "ping")]
    assert lists["attrs"]["href"] == ["A"] and lists["attrs"]["action"] == ["FORM"] and lists["attrs"]["method"] == ["FORM"]
    assert lists["forms"] == {"/scans/new": "get", "/scans": "post"}          # rule 3: the two forms, nothing else
    assert lists["types"] == {"INPUT": ["", "hidden", "checkbox"], "BUTTON": ["submit"]}


def test_the_page_checks_site_and_run_by_the_servers_own_rules():
    text = _adv()
    assert f"const NAME = /{NAME_RE.pattern}/;" in text
    assert f"const RUN_ID = /{RUN_ID_RE.pattern}/;" in text
    assert f"runId.length <= {RUN_ID_MAX}" in text


# -- the page's code, read as text: the copy, fail closed ---------------------------------------------------------------

def _copy():
    return _block(_adv(), "function copyOf(node, kept)")


def test_adv_parses_with_domparser_and_never_hands_answer_text_to_html_sinks():
    text = _adv()
    assert "new DOMParser().parseFromString(r.html, 'text/html')" in text
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "createContextualFragment", "setHTML",
                 "importNode", "adoptNode", "cloneNode", "srcdoc", "eval(", "Function(", "setTimeout", "setInterval"):
        assert sink not in text, sink


def test_adv_copies_text_as_text_and_builds_every_element_fresh():
    copy = _copy()
    assert "if (node.nodeType === Node.TEXT_NODE) return document.createTextNode(node.nodeValue);" in copy
    assert "const el = document.createElement(tag === 'A' && !link ? 'span' : tag);" in copy
    assert copy.count("el.setAttribute(") == 2 and "el.append(c);" in copy


def test_adv_fail_closed_on_a_node_that_is_neither_text_nor_an_html_element():
    assert ("if (node.nodeType !== Node.ELEMENT_NODE || node.namespaceURI !== 'http://www.w3.org/1999/xhtml') return null;"
            in _copy())


def test_adv_fail_closed_on_a_tag_off_the_list():
    assert "if (!TAGS.includes(tag)) return null;" in _copy()


def test_adv_fail_closed_on_an_input_or_button_type_off_the_list():
    assert "if (Object.hasOwn(TYPES, tag) && !TYPES[tag].includes(node.getAttribute('type') ?? '')) return null;" in _copy()


def test_adv_fail_closed_on_a_form_other_than_the_two():
    copy = _copy()
    assert "const action = node.getAttribute('action') ?? '', method = (node.getAttribute('method') ?? '').toLowerCase();" in copy
    assert "if (tag === 'FORM' && (!Object.hasOwn(FORMS, action) || FORMS[action] !== method)) return null;" in copy


def test_adv_fail_closed_on_an_attribute_off_the_list_or_on_the_wrong_tag():
    assert "if (!Object.hasOwn(ATTRS, a.name) || !ATTRS[a.name].includes(tag)) return null;" in _copy()


def test_adv_fail_closed_on_an_id_or_label_target_off_the_list():
    assert "if ((a.name === 'id' || a.name === 'for') && !IDS.includes(a.value)) return null;" in _copy()


def test_adv_fail_closed_on_a_field_name_off_the_list():
    assert "if (a.name === 'name' && !NAMES.includes(a.value)) return null;" in _copy()


def test_adv_fail_closed_when_any_child_fails():
    copy = _copy()
    assert "const c = copyOf(child, kept);" in copy and "if (!c) return null;" in copy


def test_adv_a_link_off_the_rules_is_plain_text():
    copy = _copy()
    assert "const link = tag === 'A' ? linkOf(node.getAttribute('href')) : null;" in copy
    assert "if (a.name === 'href') { if (link) el.setAttribute('href', link.href); continue; }" in copy
    assert "if (link) kept.set(el, link);" in copy
    link = _block(_adv(), "function linkOf(href)")
    assert "if (u.origin !== location.origin || u.hash) return null;" in link
    assert "if (new Set(keys).size !== keys.length || !keys.every((k) => k === 'site' || k === 'profile')) return null;" in link


def test_adv_shows_an_answer_only_with_one_main_holding_the_site_form():
    show = _block(_adv(), "function showForm(r)")
    assert "if (!r.type.startsWith('text/html')) return false;" in show
    assert "if (mains.length !== 1) return false;" in show
    assert "if (copy.querySelectorAll('form[action=\"/scans/new\"]').length !== 1) return false;" in show
    assert show.index("return false;") < show.index("links = kept;") < show.index("box.replaceChildren(copy);")


def test_adv_a_throw_while_copying_shows_nothing_of_the_answer():
    assert "const shownOk = (r) => { try { return showForm(r); } catch { return false; } };" in _adv()


def test_adv_fail_closed_shows_one_line_and_a_link_to_the_classic_form():
    text = _adv()
    assert "const cannot = () => show('This form cannot be shown here: ', ['/scans/new', 'open the classic form'], '.');" in text
    line = _block(text, "function line(...parts)")
    assert "p.append(part)" in line and "a.textContent = part[1];" in line and "a.setAttribute('href', part[0]);" in line


def test_adv_the_run_path_test_is_strict():
    run = _block(_adv(), "function runOf(u)")
    assert ("if (!u || u.origin !== location.origin || u.search || u.hash || parts.length !== 4 || parts[0] !== '' "
            "|| parts[1] !== 'runs') return null;") in run
    assert "return NAME.test(site) && RUN_ID.test(runId) && runId.length <= 128 ? { site, run_id: runId } : null;" in run


# -- the requests: what is sent, once ---------------------------------------------------------------------------------

def test_adv_imports_only_the_two_new_net_helpers():
    imports = [l for l in _adv().splitlines() if l.startswith("import ")]
    assert imports == ["import { getPage, postPage } from '/static/ui/net.js';"]


def test_adv_load_sends_only_a_site_and_a_profile_and_drops_a_late_answer():
    load = _block(_adv(), "async function load(q)")
    assert "if (busy || gone) return;" in load and "if (q.site !== '' && !NAME.test(q.site)) { cannot(); return; }" in load
    assert load.count("getPage(") == 1 and "if (gone) return;" in load
    assert _adv().count("getPage(") == 1                                   # S1: the file's one GET, the form load
    # while the form reloads its buttons are disabled: a click then is never quietly dropped
    assert load.index("busy = true;") < load.index("for (const b of box.querySelectorAll('button')) b.disabled = true;") < load.index("getPage(")
    assert "if (!r || r.redirected || r.status !== 200 || !shownOk(r)) cannot();" in load


def test_adv_start_posts_the_forms_own_fields_once():
    start = _block(_adv(), "async function start(form)")
    assert "if (busy || gone) return;" in start
    assert start.index("busy = true;") < start.index("postPage(")
    assert "const body = new URLSearchParams(new FormData(form));" in start
    assert "const r = await postPage('/scans', body);" in start
    assert "for (const b of box.querySelectorAll('button')) b.disabled = true;" in start
    assert start.index("b.disabled = true") < start.index("postPage(")
    assert _adv().count("postPage(") == 1 and "token" not in start          # the token is the form's own field


def test_adv_no_answer_or_a_slow_one_says_it_may_have_started_and_offers_no_retry():
    start = _block(_adv(), "async function start(form)")
    branch = start[start.index("if (r === 'slow' || r === false)"):]
    branch = branch[:branch.index("\n")]
    assert ("show('The console did not answer: the scan may have started. ', [liveOf(site), 'Open Live'], ' to check; "
            "this page does not send it again.'); return; }") in branch
    assert "busy = false" not in branch and "start(" not in branch


def test_adv_a_start_counts_only_as_a_followed_303_to_a_run_path():
    start = _block(_adv(), "async function start(form)")
    assert "const run = r.redirected ? runOf(urlOf(r.url)) : null;" in start
    assert "if (run) { openRun(run); return; }" in start
    # N5: only a 4xx that carries the server's form shows it again; a 5xx (START_FAILED) or anything else is "not a start",
    # its buttons stay disabled (busy stays true), so a failed start never leaves Start enabled
    assert "if (!r.redirected && r.status >= 400 && r.status < 500 && shownOk(r)) { busy = false; return; }" in start
    assert "r.status >= 400 && shownOk" not in start and start.count("busy = false") == 1
    assert start.rstrip("}").rstrip().endswith("show('The answer was not a start; ', [liveOf(site), 'open Live'], ' to check.');")
    assert start.index("runOf(") < start.index("shownOk(") < start.index("The answer was not a start")
    # NEXT 152 NIT-2: a 5xx has its own line, after the 4xx branch, and returns with busy still true (buttons stay disabled)
    five = "if (!r.redirected && r.status >= 500) { show('The console answered with an error: the scan may not have started. ', [liveOf(site), 'Open Live'], ' to check; this page does not send it again.'); return; }"
    assert start.count(five) == 1 and start.index("shownOk(") < start.index(five) < start.index("The answer was not a start")


def test_adv_opens_a_run_on_live_with_encoded_parts():
    text = _adv()
    assert _block(text, "function openRun(st)").count("location.assign('/ui?site=' + encodeURIComponent(st.site) + "
                                                      "'&run=' + encodeURIComponent(st.run_id) + '#/dashboard');") == 1
    assert "const liveOf = (site) => (NAME.test(site) ? `/ui?site=${encodeURIComponent(site)}#/dashboard` : '/ui#/dashboard');" in text


def test_adv_the_browser_never_sends_a_form_and_links_go_through_the_checked_map():
    text = _adv()
    submit = text[text.index("box.addEventListener('submit'"):]
    assert submit.index("e.preventDefault();") < submit.index("load(") and submit.index("e.preventDefault();") < submit.index("start(form)")
    click = _block(text, "box.addEventListener('click'")
    assert "const link = a ? links.get(a) : undefined;" in click and "if (!link) return;" in click
    assert "if (link.run) openRun(link.run); else load(link.form);" in click


def test_adv_destroy_drops_every_late_answer():
    text = _adv()
    assert "return { destroy() { gone = true; } };" in text
    assert _block(text, "async function start(form)").count("if (gone) return;") == 1


def test_adv_new_words_are_the_listed_ones():
    text = _adv()
    for words in NEW_WORDS:
        assert f"'{words}'" in text, words
    assert "out of scope" not in text.lower()


# -- net.js: two helpers more, each with its timeout; nothing else changed ---------------------------------------------

def test_net_js_adds_only_the_two_page_helpers():
    net = NET.read_text()
    assert "Every other file calls one of these six helpers," in net and net.count("fetch(") == 6
    assert "export const getPage = (url) => withTimeout(30000, async (signal) =>" in net     # pen 11:39 (Q4)
    assert "export const postPage = (url, body) => withTimeout(120000, async (signal) =>" in net
    for kept in ("export const getJSON = (url) => withTimeout(12000, async (signal) => {",
                 "const r = await fetch(url, { headers: { Accept: 'application/json' }, signal });",
                 "export const headOk = (url) => withTimeout(8000, async (signal) => { try { return (await fetch(url, { method: 'HEAD', signal })).ok; } catch { return false; } });",
                 "export const postForm = (url, body) => withTimeout(120000, async (signal) => { try { const r = await fetch(url, { method: 'POST', body, signal, redirect: 'manual' }); if (r.ok) return true;",   # 458a: no follow
                 "export const postAnswer = (url, body, ms) => withTimeout(ms, async (signal) => { try { const r = await fetch(url, { method: 'POST', body, signal }); return { status: r.status, json: await r.json().catch(() => null) }; }"):
        assert kept in net, kept
    # S2: both new fetches carry the timer's signal, so the 30 s and 120 s waits abort them
    get_line = net[net.index("export const getPage"):].split("\n")[0]
    assert "fetch(url, { headers: { Accept: 'text/html' }, signal })" in get_line
    assert "fetch(url, { method: 'POST', body, headers: { Accept: 'text/html' }, signal })" in net[net.index("export const postPage"):].split("\n")[0]
    post_page = net[net.index("export const postPage"):].split("\n")[0]
    # default credentials and redirect handling: the same-origin request the Origin and token checks expect (pen rule 5)
    assert "method: 'POST', body," in post_page and "credentials:" not in post_page and "redirect:" not in post_page
    assert "return e && e.name === 'AbortError' ? 'slow' : false;" in post_page


def test_the_form_load_waits_30_seconds_and_the_loading_line_says_so():
    """Pen 11:39 (ledger Q4): the first GET /scans/new with a site probes the scan tools (web_scans.py _probed_inventory,
    ~13 s cold), so getPage, which serves only that call, waits 30 s, and the loading line names that wait. A timeout
    still fails closed to the classic link; postPage keeps its 120 s."""
    net = NET.read_text()
    get_page = net[net.index("export const getPage"):].split("\n")[0]
    ms = re.match(r"export const getPage = \(url\) => withTimeout\((\d+), ", get_page)
    assert ms and int(ms.group(1)) == 30000
    doc = net[:net.index("export const getPage")].rsplit("/**", 1)[1]
    assert "within 30 s" in doc and "12 s" not in doc
    load = _block(_adv(), "async function load(q)")
    assert "note.replaceChildren(line('Loading the form: the first load checks the scan tools, which can take up to 30 seconds.'));" in load
    assert load.index("Loading the form: the first load checks the scan tools, which can take up to 30 seconds.") < load.index("getPage(")
    assert f"up to {int(ms.group(1)) // 1000} seconds" in load        # the words and the wait agree
    assert "Loading the form…" not in _adv()
    assert "if (!r || r.redirected || r.status !== 200 || !shownOk(r)) cannot();" in load    # a timeout (false) fails closed


# -- page.js: the link and the hand-off; frame.js unchanged ------------------------------------------------------------

def test_the_scan_pages_advanced_link_opens_the_new_page():
    page = PAGE.read_text()
    assert '<a href="#/scan/advanced">Advanced: choose range, profile and stages</a>' in page
    assert "/scans/new" not in page
    mount = page[page.index("export function mount(host, ctx) {"):]
    assert mount.split("\n")[1].strip().startswith("if (location.hash === '#/scan/advanced') return advancedPage(host);")
    assert "export function mountAdvanced(host) {" in _adv()


def test_n8_page_js_loads_the_advanced_form_only_for_its_route():
    """T03 N8: advanced.js is a dynamic import, reached only from #/scan/advanced, and a failure to load it is caught there,
    so a broken advanced.js never takes the Scan page or the top-bar Scan button down (frame.js imports page.js)."""
    page = PAGE.read_text()
    assert not re.search(r"^import .*advanced", page, re.M)                    # no static import
    assert page.count("advanced.js") == 1 and page.count("import('/static/ui/analyst/scan/advanced.js')") == 1
    adv = _block(page, "function advancedPage(host)")
    assert "import('/static/ui/analyst/scan/advanced.js')" in adv
    assert ".then((m) => { if (!gone) handle = m.mountAdvanced(host); })" in adv and ".catch(" in adv
    assert "return { destroy() { gone = true; handle?.destroy(); } };" in adv
    assert "/scans/new" not in adv and "innerHTML" not in adv                 # the failure line is built with textContent
    # NEXT 152 NIT-1: a loading line, put in before the import starts (replaced by the form or the failure line)
    assert "waitLine.className = 'steel'; waitLine.textContent = 'Loading the Advanced form…';" in adv
    assert adv.index("host.replaceChildren(wait);") < adv.index("import('/static/ui/analyst/scan/advanced.js')")
    mount = _block(page, "export function mount(host, ctx)")
    assert mount.count("advancedPage(") == 1 and "mountAdvanced" not in mount
    assert page.count("advancedPage(") == 2                                    # its definition and the one call


def test_frame_js_reaches_the_page_only_through_the_scan_route():
    frame = FRAME.read_text()
    assert "scan/advanced" not in frame and "advanced.js" not in frame and "mountAdvanced" not in frame
    assert "route = (location.hash.replace(/^#\\/?/, '') || 'home').split('/')[0];" in frame    # #/scan/advanced is #/scan
    assert "(LAN && route === 'scan')" in frame and "if (!LAN) { try { scanMod = await import('/static/ui/analyst/scan/page.js'); }" in frame


# -- rule 10: the copied ids never collide with the console's ------------------------------------------------------------

def test_no_console_file_uses_the_forms_ids():
    files = [f for d in ("app/static/ui", "app/static_analyst") for f in (REPO / d).rglob("*")
             if f.suffix in (".js", ".css") and f != ADV] + [UI_HTML]
    for x in _lists()["ids"]:
        pat = re.compile(rf"""(?:id|for)\s*[=:]\s*\\?["'`]{x}\\?["'`]|#{x}(?![\w-])|getElementById\(\s*["'`]{x}["'`]"""
                         rf"""|\.id\s*=\s*["'`]{x}["'`]|htmlFor\s*=\s*["'`]{x}["'`]""")
        for f in files:
            assert not pat.search(f.read_text()), (x, f)
    assert not pat.search("x") and pat.search('<select id="profile">'.replace("profile", x))


# -- rule 11: the LAN shape has no route, no link and no file for it ---------------------------------------------------

def test_lan_has_no_route_no_link_and_no_file_for_the_advanced_page(tmp_path):
    from test_lan_readonly import PASSWORD, auth_header, lan_client
    _app, client = lan_client(tmp_path)
    h = auth_header(PASSWORD)
    assert client.get("/static/ui/analyst/scan/advanced.js", headers=h).status_code == 404
    resp = client.get("/scans/new", headers=h)                      # today's answer, pinned: T03 changes no LAN routing
    assert (resp.status_code, resp.text) == (404, security.NOT_FOUND)
    resp = client.post("/scans", headers=h, data={"token": "x"})
    assert (resp.status_code, resp.text) == (403, security.READ_ONLY)
    ui = client.get("/ui", headers=h)
    assert ui.status_code == 200
    for word in ("scan/advanced", "/scans/new", "advanced.js", "scan-btn"):
        assert word not in ui.text, word


def test_no_lan_reachable_file_names_the_advanced_page_or_its_routes():
    files = [f for f in (REPO / "app" / "static").rglob("*") if f.is_file()] + [UI_HTML]
    assert FRAME in files
    for f in files:
        raw = f.read_text(errors="replace")
        for word in ("scan/advanced", "/scans/new", "'/scans'", "advanced.js"):
            assert word not in raw, (f, word)


def test_loopback_serves_the_page_from_the_analyst_bundle(tmp_path, monkeypatch):
    _app, _l, client = build(tmp_path, monkeypatch)
    resp = client.get("/static/ui/analyst/scan/advanced.js")
    assert resp.status_code == 200 and resp.content == ADV.read_bytes()


def test_only_the_advanced_page_calls_the_two_page_helpers():
    files = [f for d in ("app/static/ui", "app/static_analyst") for f in (REPO / d).rglob("*.js") if f != NET]
    for name in ("getPage(", "postPage("):
        assert [f.name for f in files if name in f.read_text()] == ["advanced.js"], name
