"""The M3 compare page (Task 4): what changed between two finished runs of one site.

Runs are planted the way the analyse stage writes them — `run.json` and `inventory.json` in a run
folder under tmp_path, all on RFC 5737 addresses — so these tests cover what the page promises and
nothing else: which runs the two selects offer, which two it picks when it is asked for nothing,
what one planted pair says about new devices, gone devices, opened and closed ports, service
versions and agent coverage, what a pair that cannot be compared says instead of a table, and which
requests are a 404 rather than a page. The difference is the engine's own
`scanengine.diff.diff(prev=<a's inventory>, cur=<b's inventory>)`, so a device that moved between
runs reads as the same device having moved rather than as one gone and another new, and every
number on the page is counted from the files again on the next request. No scanner runs, no socket
is opened, and no site folder is needed: this page reads run files and nothing else.

Behaviour these tests pin, beyond the brief's one-line summary:

* a run the selects could not have offered is not a comparison: a run id that cannot be one, a run
  with no folder, a run whose run.json we cannot read and a run that never finished are all a 404,
  as everywhere else in the console. Two runs of one site that did finish but differ in range or
  profile are a 200: they are real runs, simply not comparable, and the page says so;
* a side left out of the URL picks its own partner — `a` is the newest run comparable with `b` (for
  the newest run of a site, the run before it), and when only `a` is given `b` is the newest run
  comparable with `a`; an empty `a=` or `b=` is the same as leaving that side out;
* a site with fewer than two finished runs of one range and profile still has the page: two
  selects, nothing to put in one of them, and a notice.

Hooks the template has to expose, because a test can only check what it can point at (the same kind
of hook `id="kpis"` is on the findings page):

* the picker is a GET form to `/sites/SITE/compare` holding `select name="a"` and `select
  name="b"`; every option's `value` is a run id of this site (write `value=`: a form cannot submit a
  missing one), every *finished* run of the site has an option in each select, an option's own text
  names that run's id, its range and its profile, and the chosen run's option carries the bare
  `selected` attribute — a placeholder may carry it when nothing is chosen;
* the diff view is an element with `id="diff"` and the reason a pair was not compared is an element
  with `id="notice"`: one or the other, never both, and the two selects are shown either way so
  another pair can be picked from the page itself;
* inside the diff view a new device is an element carrying `class="new"` and `data-device="<id>"`
  below an element with `id="new-devices"`, a gone device likewise `class="gone"` below
  `id="gone-devices"` (new first, then gone), and a changed device an element carrying
  `class="change"` and `data-device="<id>"`;
* in a change row an opened port is an element carrying `data-opened="<port>"`, a closed port
  `data-closed="<port>"`, and a version change an element carrying `data-version-port="<port>"`
  whose text holds the product string it ran before and the one it runs now;
* agent coverage is an element with `id="coverage"` carrying `data-before="N"` and `data-after="M"`
  and the word "agent", and where either run never looked for agents it carries neither attribute
  and says "not comparable" and "coverage not checked";
* a diff with nothing in it is an element with `id="no-diff"` that says "No differences";
* every device row links to that device's page in the run its row is read from — a new or changed
  device in the `b` run, a gone device in the `a` run — and the page names both runs it compared
  and links both of their run pages;
* a pair that cannot be compared puts the words `not comparable` in the notice with both run ids,
  the word that differs (`range`, `profile`) and what each of the two runs has for it, and a site
  with too few comparable runs puts the words `nothing to compare` in it;
* a finished run's own page links to this page with that run picked as `b`:
  `/sites/SITE/compare?b=RUN`.
"""
import json
import re

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from scanengine.run import RunState, StageState

SITE = "lab"
QUIET = "quiet"                         # a site with nothing finished to compare
ANNEX = "annex"                         # another site: its runs must not be on offer here
RANGE = "192.0.2.0/29"
OTHER_RANGE = "198.51.100.0/29"
PROFILE = "standard"
OTHER_PROFILE = "quick"
CUR_ID = "20261112_140000"              # the newer half of the planted pair, newest of the site
MID_ID = "20261111_100000"              # the run before CUR, so the default `a`
PREV_ID = "20261110_140000"             # the older half of the planted pair
SAME_ID = "20261112_120000"             # CUR's own inventory, written a second time
NOCOV_ID = "20261110_120000"            # a run whose agent state was never looked up
RANGE_ID = "20261112_110000"            # finished, but on another range
PROFILE_ID = "20261112_100000"          # finished, but on another profile
RUNNING_ID = "20261112_150000"          # still going: nothing finished to compare
ANNEX_RUN = "20261112_090000"           # another site's run
H_PREV_ID = "20261109_100000"           # the two runs whose product string is an attack
H_CUR_ID = "20261109_120000"
STARTED = "2026-11-12T13:58:00+05:30"
FINISHED = "2026-11-12T14:05:00+05:30"
COMPARE_URL = f"/sites/{SITE}/compare"

# The older run: a printer at .99, a server on 21 and 22, a laptop that will not come back, and a
# file server that will not change at all. One agent, the server's.
PREV_PRINTER = {"id": "192.0.2.99", "ips": ["192.0.2.99"], "macs": ["aa:00:00:00:00:0a"],
                "ports": [{"port": 443, "proto": "tcp", "service": "https",
                           "product": "Canon iR-ADV"},
                          {"port": 9100, "proto": "tcp", "service": "printer", "product": ""}],
                "wazuh": None, "wazuh_checked": True}
PREV_SRV = {"id": "192.0.2.20", "ips": ["192.0.2.20"], "macs": [],
            "ports": [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH 8.2"},
                      {"port": 21, "proto": "tcp", "service": "ftp", "product": "OpenBSD ftp"}],
            "wazuh": {"id": "4", "name": "SRV01", "os": "Linux"}, "wazuh_checked": True}
PREV_LAPTOP = {"id": "192.0.2.70", "ips": ["192.0.2.70"], "macs": ["aa:00:00:00:00:46"],
               "ports": [{"port": 445, "proto": "tcp", "service": "microsoft-ds",
                          "product": "Samba 4.15"}],
               "wazuh": None, "wazuh_checked": True}
PREV_ICE = {"id": "192.0.2.5", "ips": ["192.0.2.5"], "macs": ["aa:00:00:00:00:05"],
            "ports": [{"port": 445, "proto": "tcp", "service": "microsoft-ds",
                       "product": "Samba 4.15"}],
            "wazuh": None, "wazuh_checked": True}
PREV = [PREV_PRINTER, PREV_SRV, PREV_LAPTOP, PREV_ICE]

# The newer run: the same printer behind the same MAC at .10, with 9100 shut and 80 and 631 open;
# the server with FTP shut, 8080 open and a newer SSH; a new file server; and the unchanged one. Two
# agents now, so coverage goes from one to two.
CUR_PRINTER = dict(PREV_PRINTER, id="192.0.2.10", ips=["192.0.2.10"],
                   ports=[{"port": 443, "proto": "tcp", "service": "https",
                           "product": "Canon iR-ADV"},
                          {"port": 80, "proto": "tcp", "service": "http", "product": ""},
                          {"port": 631, "proto": "tcp", "service": "ipp", "product": "CUPS 2.4"}])
CUR_SRV = dict(PREV_SRV,
               ports=[{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH 8.9"},
                      {"port": 8080, "proto": "tcp", "service": "http-proxy",
                       "product": "nginx"}])
CUR_NEW = {"id": "192.0.2.30", "ips": ["192.0.2.30"], "macs": ["aa:00:00:00:00:1e"],
           "ports": [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH 9.1"}],
           "wazuh": {"id": "9", "name": "APP01", "os": "Linux"}, "wazuh_checked": True}
CUR = [CUR_PRINTER, CUR_SRV, CUR_NEW, PREV_ICE]
# The middle run: today's network without the new file server, so the default pair has one new
# device, nothing gone, and nothing else to report.
MID = [CUR_PRINTER, CUR_SRV, PREV_ICE]
NOCOV = [dict(d, wazuh_checked=False) for d in PREV]
HOSTILE = 'Canon <script>alert(1)</script>" onmouseover="alert(2)'
H_PREV = [dict(PREV_SRV, ports=[{"port": 22, "proto": "tcp", "service": "ssh",
                                 "product": HOSTILE}], wazuh_checked=False)]
H_CUR = [dict(PREV_SRV, ports=[{"port": 22, "proto": "tcp", "service": "ssh",
                                "product": "OpenSSH 8.9"}], wazuh_checked=False)]


def no_launch(argv, log_path, env):
    """The manager's launcher: this page launches nothing, so nothing may call it."""
    raise AssertionError(f"the compare page started something: {argv}")


def build(tmp_path):
    """A runs root to plant into, and a client over an app with nothing planted yet."""
    runs_root = tmp_path / "runs"
    (runs_root / SITE).mkdir(parents=True, exist_ok=True)
    sites_root = tmp_path / "sites"
    sites_root.mkdir(exist_ok=True)
    app = create_app(runs_root, sites_root, launcher=no_launch)
    return runs_root, TestClient(app, base_url="http://127.0.0.1:8765")


def plant(runs_root, run_id, *, devices, site=SITE, rng=RANGE, profile=PROFILE, state="done",
          stages=None, run_json=None):
    """One run as analyse leaves it: `run.json` and the inventory it was analysed into.
    `devices=None` writes no inventory, `stages` replaces the stage body so a test can plant a
    failed scan stage, and `run_json` replaces run.json's body, so a test can plant an unreadable
    one."""
    run_dir = runs_root / site / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    RunState(id=run_id, range=rng, profile=profile, started=STARTED, scanner_ip="192.0.2.6",
             privileged=False,
             stages=stages or {"analyse": StageState(
                 state="done", counts={"devices": len(devices or []), "findings": 0,
                                       "rule_errors": 0})},
             state=state, finished=None if state == "running" else FINISHED,
             site=site).save(run_dir)
    if run_json is not None:
        (run_dir / "run.json").write_text(run_json, encoding="utf-8")
    if devices is not None:
        (run_dir / "inventory.json").write_text(json.dumps(devices), encoding="utf-8")
    return run_dir


def pair(runs_root):
    """The one pair every diff test reads: the planted before and after, one range, one profile."""
    plant(runs_root, PREV_ID, devices=PREV)
    plant(runs_root, CUR_ID, devices=CUR)


@pytest.fixture
def client(tmp_path):
    """A client over the planted pair and nothing else, so the defaults land on it."""
    runs_root, made = build(tmp_path)
    pair(runs_root)
    return made


# --- reading the page -----------------------------------------------------------------------------

def select_html(body: str, name: str) -> str:
    """One named select's own markup, so a test can read its options and its echoed choice."""
    match = re.search(rf'<select\b[^>]*\bname="{name}"[^>]*>.*?</select>', body, re.S)
    assert match, f'no <select name="{name}"> on the page'
    return match.group(0)


def option_values(body: str, name: str) -> list[str]:
    """The run ids one select offers, in page order; a placeholder has no value of its own."""
    return [v for v in re.findall(r'<option\b[^>]*\bvalue="([^"]*)"', select_html(body, name)) if v]


def option_text(body: str, name: str, value: str) -> str:
    """What one option says about its run: the brief wants the id, the range and the profile."""
    match = re.search(rf'<option\b[^>]*\bvalue="{re.escape(value)}"[^>]*>(.*?)</option>',
                      select_html(body, name), re.S)
    assert match, f'select "{name}" offers no option for {value}'
    return visible(match.group(1))


def selected_option(body: str, name: str):
    """The run id one select marks `selected`, or None (or "" for a placeholder) when it marks
    nothing: a page that diffed a pair has to say which pair it diffed."""
    for tag in re.findall(r"<option\b[^>]*>", select_html(body, name)):
        if re.search(r"\bselected\b", tag):
            value = re.search(r'\bvalue="([^"]*)"', tag)
            return value.group(1) if value else None
    return None


def block_start(body: str, ident: str) -> int | None:
    """Where a block starts, or None when the page holds no such block."""
    match = re.search(rf'<[a-z]+\b[^>]*\bid="{ident}"', body)
    return match.start() if match else None


def block_html(body: str, ident: str) -> str:
    """The page from the element carrying this id to the end: what a test reads when it has to be
    that block saying it."""
    at = block_start(body, ident)
    assert at is not None, f'no element with id="{ident}" on the page'
    return body[at:]


def diff_slice(body: str) -> str:
    """The diff view and nothing above it: rows are only ever read from inside it."""
    return block_html(body, "diff")


def visible(html: str) -> str:
    """Markup with its tags gone: what the page actually says, so a test cannot pass on an
    attribute alone."""
    return re.sub(r"<[^>]+>", " ", html)


def device_rows(body: str, cls: str) -> list[str]:
    """The device ids of the diff rows of one kind, in page order: new, gone and change rows are
    the same shape to a test — an element carrying the class and `data-device`."""
    ids = []
    for tag in re.findall(r"<[a-z]+\b[^>]*>", diff_slice(body)):
        marked = re.search(r'\bdata-device="([^"]*)"', tag)
        klass = re.search(r'\bclass="([^"]*)"', tag)
        if marked and klass and cls in klass.group(1).split():
            ids.append(marked.group(1))
    return ids


def device_row(body: str, cls: str, device_id: str) -> str:
    """One diff row's own markup, up to the next row: so a port number or a product string can only
    mean the device it belongs to."""
    slice_ = diff_slice(body)
    at = None
    for match in re.finditer(r"<[a-z]+\b[^>]*>", slice_):
        if (f'data-device="{device_id}"' in match.group(0)
                and re.search(rf'\bclass="[^"]*\b{cls}\b', match.group(0))):
            at = match.start()
            break
    assert at is not None, f"the diff view has no {cls} row for {device_id}"
    nxt = re.search(r"<[a-z]+\b[^>]*\bdata-device=", slice_[at + 1:])
    return slice_[at:at + 1 + nxt.start()] if nxt else slice_[at:]


def marked_ports(row: str, attr: str) -> list[int]:
    """The ports a change row marks one way or the other, as numbers."""
    return [int(p) for p in re.findall(rf'\b{attr}="(\d+)"', row)]


def version_changes(row: str) -> list[tuple[str, str]]:
    """Every version change in a change row: the port, and the words around it — which have to hold
    both product strings, because a version change nobody can see changed nothing."""
    marks = [(m.group(1), m.start()) for m in
             re.finditer(r'<[a-z]+\b[^>]*\bdata-version-port="(\d+)"', row)]
    out = []
    for n, (port, at) in enumerate(marks):
        end = marks[n + 1][1] if n + 1 < len(marks) else len(row)
        out.append((port, visible(row[at:end])))
    return out


def diff_body(client, a=PREV_ID, b=CUR_ID) -> str:
    """The compare page for one pair, with the diff view asserted to be there."""
    resp = client.get(COMPARE_URL, params={"a": a, "b": b})
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert block_start(resp.text, "diff") is not None, "the pair showed no diff view"
    return resp.text


# --- the two selects ------------------------------------------------------------------------------

def test_each_select_offers_every_finished_run_of_this_site_by_id_range_and_profile(tmp_path):
    """Two runs of one site only mean something as a pair if they share a range and a profile, so
    the label carries all three; a run still going has no inventory to diff and is not offered, and
    another site's runs are nowhere near this page."""
    runs_root, made = build(tmp_path)
    pair(runs_root)
    plant(runs_root, RANGE_ID, devices=PREV, rng=OTHER_RANGE)
    plant(runs_root, PROFILE_ID, devices=PREV, profile=OTHER_PROFILE)
    plant(runs_root, RUNNING_ID, devices=CUR, state="running")
    plant(runs_root, ANNEX_RUN, devices=PREV, site=ANNEX)
    body = made.get(COMPARE_URL).text
    form = re.search(rf'<form\b[^>]*action="{COMPARE_URL}"[^>]*>', body)
    assert form, "no picker form pointing at this site's compare page"
    assert 'method="get"' in form.group(0)                            # read-only pages
    for name in ("a", "b"):
        assert set(option_values(body, name)) == {PREV_ID, CUR_ID, RANGE_ID, PROFILE_ID}, name
        for run_id, rng, profile in ((CUR_ID, RANGE, PROFILE), (RANGE_ID, OTHER_RANGE, PROFILE),
                                     (PROFILE_ID, RANGE, OTHER_PROFILE)):
            words = option_text(body, name, run_id)
            assert run_id in words and rng in words and profile in words, (name, run_id)
        assert RUNNING_ID not in select_html(body, name)               # still going
        assert ANNEX_RUN not in select_html(body, name)                # another site's run


def test_the_page_picks_the_newest_finished_run_and_the_run_before_it(client):
    """Nothing chosen, so `b` is the newest finished run of the site and `a` the run before it in
    `comparable_runs` — the pair that answers "what changed since last time" without a click."""
    body = client.get(COMPARE_URL).text
    assert selected_option(body, "b") == CUR_ID
    assert selected_option(body, "a") == PREV_ID
    assert device_rows(body, "new") == ["192.0.2.30"]


def test_the_page_picks_the_run_before_the_newest_and_not_the_one_before_that(tmp_path):
    """Three comparable runs: the neighbour, not the oldest — a run's worth of change is one page of
    differences, two is a week of them and a reader cannot tell which."""
    runs_root, made = build(tmp_path)
    plant(runs_root, PREV_ID, devices=PREV)
    plant(runs_root, MID_ID, devices=MID)
    plant(runs_root, CUR_ID, devices=CUR)
    body = made.get(COMPARE_URL).text
    assert selected_option(body, "b") == CUR_ID
    assert selected_option(body, "a") == MID_ID
    assert device_rows(body, "new") == ["192.0.2.30"]
    assert device_rows(body, "gone") == []                        # .70 went between the others


def test_a_run_side_left_out_falls_in_next_to_the_one_given(client):
    """`b` alone takes the newest run comparable with it, `a` alone likewise, and an empty side is a
    side left out rather than a 404."""
    for params, name, want in (({"b": PREV_ID}, "a", CUR_ID),
                               ({"a": PREV_ID}, "b", CUR_ID),
                               ({"a": "", "b": CUR_ID}, "a", PREV_ID)):
        body = client.get(COMPARE_URL, params=params).text
        assert block_start(body, "diff") is not None, params
        assert selected_option(body, name) == want, params


def test_a_site_with_one_finished_run_says_there_is_nothing_to_compare(tmp_path):
    """The page is still a page: it names the run it does have and says plainly that one run is not
    a comparison."""
    runs_root, made = build(tmp_path)
    plant(runs_root, CUR_ID, devices=CUR)
    resp = made.get(COMPARE_URL)
    assert resp.status_code == 200
    body = resp.text
    assert selected_option(body, "b") == CUR_ID
    assert not selected_option(body, "a")                              # nothing to put beside it
    assert set(option_values(body, "b")) == {CUR_ID}
    assert block_start(body, "diff") is None
    assert re.search(r"nothing to compare", visible(block_html(body, "notice")), re.I)


def test_a_site_with_no_finished_runs_at_all_still_has_the_page(tmp_path):
    """A site whose first run has not finished: two empty selects and a notice, not a crash and not
    a 404 — there is a site here, it just has nothing to compare yet."""
    runs_root, made = build(tmp_path)
    quiet = runs_root / QUIET
    quiet.mkdir(parents=True)
    (quiet / "audit.jsonl").write_text('{"result":"refused"}\n', encoding="utf-8")
    (quiet / "notes").mkdir()
    resp = made.get(f"/sites/{QUIET}/compare")
    assert resp.status_code == 200
    body = resp.text
    for name in ("a", "b"):
        assert option_values(body, name) == []
        assert not selected_option(body, name)
    assert block_start(body, "diff") is None
    assert re.search(r"nothing to compare", visible(block_html(body, "notice")), re.I)


# --- what one pair says ---------------------------------------------------------------------------

def test_a_device_the_newer_run_saw_and_the_older_did_not_is_listed_as_new(client):
    body = diff_body(client)
    assert device_rows(body, "new") == ["192.0.2.30"]
    assert "192.0.2.30" in visible(device_row(body, "new", "192.0.2.30"))
    assert "192.0.2.30" not in device_rows(body, "gone")


def test_a_device_the_newer_run_never_saw_is_listed_as_gone(client):
    body = diff_body(client)
    assert device_rows(body, "gone") == ["192.0.2.70"]
    assert "192.0.2.70" in visible(device_row(body, "gone", "192.0.2.70"))
    assert block_start(body, "new-devices") < block_start(body, "gone-devices")


def test_a_port_that_opened_and_a_port_that_closed_are_on_their_devices_row(client):
    """Both on the one row they belong to, and nowhere else: 21 shut and 8080 open on the server,
    and the file server that changed in no way at all has no row of its own."""
    body = diff_body(client)
    srv = device_row(body, "change", "192.0.2.20")
    assert set(marked_ports(srv, "data-opened")) == {8080}
    assert set(marked_ports(srv, "data-closed")) == {21}
    assert "8080" in visible(srv) and "21" in visible(srv)
    assert "192.0.2.5" not in device_rows(body, "change")


def test_the_ports_that_changed_on_a_device_that_moved_are_its_new_ones(client):
    """The printer kept its MAC and changed its address, so the engine matches it to itself and its
    two new open ports belong to the device it answers to now."""
    printer = device_row(diff_body(client), "change", "192.0.2.10")
    assert set(marked_ports(printer, "data-opened")) == {80, 631}
    assert set(marked_ports(printer, "data-closed")) == {9100}


def test_a_service_that_changed_version_shows_both_product_strings(client):
    """The whole point of the row: what it was running, and what it is running now."""
    body = diff_body(client)
    changes = version_changes(device_row(body, "change", "192.0.2.20"))
    assert {port for port, _ in changes} == {"22"}                      # the one port that changed
    assert "OpenSSH 8.2" in changes[0][1] and "OpenSSH 8.9" in changes[0][1]
    # the printer's 443 answered with the same string in both runs, so it changed nothing
    assert version_changes(device_row(body, "change", "192.0.2.10")) == []


def test_a_device_that_moved_between_the_runs_is_new_in_no_way_at_all(client):
    """Matched by MAC, as the engine matches it: .99 did not go away and .10 did not arrive. One
    printer moved, and the diff view says so once, against the address it has now."""
    body = diff_body(client)
    assert sorted(device_rows(body, "change")) == ["192.0.2.10", "192.0.2.20"]
    assert device_rows(body, "new") == ["192.0.2.30"]
    assert device_rows(body, "gone") == ["192.0.2.70"]


def test_agent_coverage_is_said_both_ways(client):
    """One agent before, two now — and both numbers from the two inventories and nothing else on
    the page."""
    coverage = block_html(diff_body(client), "coverage")
    assert 'data-before="1"' in coverage
    assert 'data-after="2"' in coverage
    assert re.search(r"agent", visible(coverage), re.I)


def test_a_pair_where_either_run_never_looked_for_agents_says_it_cannot_compare_them(tmp_path):
    """An unchecked agent state is not zero agents: the page refuses that half of the comparison
    rather than reporting a fall that never happened."""
    runs_root, made = build(tmp_path)
    plant(runs_root, NOCOV_ID, devices=NOCOV)
    plant(runs_root, CUR_ID, devices=CUR)
    coverage = block_html(diff_body(made, a=NOCOV_ID, b=CUR_ID), "coverage")
    words = visible(coverage)
    assert re.search(r"not comparable", words, re.I)
    assert re.search(r"coverage not checked", words, re.I)
    assert "data-before" not in coverage and "data-after" not in coverage


def test_two_runs_that_saw_the_same_network_say_there_is_no_difference(tmp_path):
    """A second import of one run, the acceptance case: a comparison that found nothing still says
    it looked, and still counts the coverage it found on both sides."""
    runs_root, made = build(tmp_path)
    plant(runs_root, SAME_ID, devices=CUR)
    plant(runs_root, CUR_ID, devices=CUR)
    body = diff_body(made, a=SAME_ID, b=CUR_ID)
    for cls in ("new", "gone", "change"):
        assert device_rows(body, cls) == [], cls
    assert re.search(r"no differences", visible(block_html(body, "no-diff")), re.I)
    coverage = block_html(body, "coverage")
    assert 'data-before="2"' in coverage and 'data-after="2"' in coverage
    assert block_start(body, "notice") is None                         # the pair was comparable


def test_every_device_the_diff_names_links_to_the_run_it_was_read_from(client):
    """A diff row is a lead, and the lead has to end at the run whose inventory it came from: a gone
    device is on the older run's page, not on the newer one, which never saw it."""
    body = diff_body(client)
    assert f'href="/runs/{SITE}/{CUR_ID}/hosts/192.0.2.30"' in device_row(body, "new", "192.0.2.30")
    assert f'href="/runs/{SITE}/{PREV_ID}/hosts/192.0.2.70"' \
        in device_row(body, "gone", "192.0.2.70")
    assert f'href="/runs/{SITE}/{CUR_ID}/hosts/192.0.2.20"' \
        in device_row(body, "change", "192.0.2.20")


def test_the_page_names_both_runs_it_compared_and_links_them(client):
    """Which two runs a page diffed has to be readable off the page, and openable from it."""
    body = diff_body(client)
    assert PREV_ID in visible(body) and CUR_ID in visible(body)
    assert f'href="/runs/{SITE}/{CUR_ID}"' in body
    assert f'href="/runs/{SITE}/{PREV_ID}"' in body


# --- a pair that cannot be compared ---------------------------------------------------------------

def test_two_runs_of_different_ranges_get_a_notice_and_no_table(tmp_path):
    """Two real runs of one site, and a comparison that would mean nothing: the page says which two
    it was asked for and what differs, and shows no diff view at all."""
    runs_root, made = build(tmp_path)
    pair(runs_root)
    plant(runs_root, RANGE_ID, devices=PREV, rng=OTHER_RANGE)
    body = made.get(COMPARE_URL, params={"a": RANGE_ID, "b": CUR_ID}).text
    assert block_start(body, "diff") is None
    notice = visible(block_html(body, "notice"))
    assert re.search(r"not comparable", notice, re.I)
    assert RANGE_ID in notice and CUR_ID in notice
    assert re.search(r"range", notice, re.I)
    assert RANGE in notice and OTHER_RANGE in notice
    assert selected_option(body, "a") == RANGE_ID                 # another pair from here
    assert selected_option(body, "b") == CUR_ID


def test_two_runs_of_different_profiles_get_a_notice_and_no_table(tmp_path):
    """The other way a pair stops meaning anything: the same addresses, a different depth of look."""
    runs_root, made = build(tmp_path)
    pair(runs_root)
    plant(runs_root, PROFILE_ID, devices=PREV, profile=OTHER_PROFILE)
    body = made.get(COMPARE_URL, params={"a": PROFILE_ID, "b": CUR_ID}).text
    assert block_start(body, "diff") is None
    notice = visible(block_html(body, "notice"))
    assert re.search(r"not comparable", notice, re.I)
    assert re.search(r"profile", notice, re.I)
    assert PROFILE_ID in notice and CUR_ID in notice
    assert PROFILE in notice and OTHER_PROFILE in notice


# --- junk, missing runs and the limits of a GET ----------------------------------------------------

@pytest.mark.parametrize("run_id", ["2026-11-12_140000", "notarunid", "..", ".", "192.0.2.10",
                                    "20261112_14000", "20261112_140000-1a"])
@pytest.mark.parametrize("side", ["a", "b"])
def test_a_run_id_that_cannot_be_one_is_a_404(client, side, run_id):
    """Checked before the disk is touched, as everywhere else: a URL can name neither a folder
    above the runs tree nor a run the engine could never have written."""
    assert client.get(COMPARE_URL).status_code == 200                   # a page to answer …
    params = {"a": PREV_ID, "b": CUR_ID}
    params[side] = run_id
    assert client.get(COMPARE_URL, params=params).status_code == 404


@pytest.mark.parametrize("params", [{"a": "20261112_160000", "b": CUR_ID},    # a valid id, no run
                                    {"a": ANNEX_RUN, "b": CUR_ID},            # another site's
                                    {"a": RUNNING_ID, "b": CUR_ID},           # never finished
                                    {"a": PREV_ID, "b": "20261112_160000"},
                                    {"a": PREV_ID, "b": RUNNING_ID}])
def test_a_run_there_is_nothing_to_compare_with_is_a_404(tmp_path, params):
    """Not a notice: the page can only compare runs it could have listed, and a run that is not a
    finished run of this site is not one of them."""
    runs_root, made = build(tmp_path)
    pair(runs_root)
    plant(runs_root, RUNNING_ID, devices=CUR, state="running")
    plant(runs_root, ANNEX_RUN, devices=PREV, site=ANNEX)
    assert made.get(COMPARE_URL).status_code == 200
    assert made.get(COMPARE_URL, params=params).status_code == 404, params


def test_a_run_folder_we_cannot_read_is_a_404(tmp_path):
    """A half-written run.json is not a run with nothing in it: a 404, as on the hosts and findings
    pages, rather than a page of empty tables."""
    runs_root, made = build(tmp_path)
    pair(runs_root)
    plant(runs_root, SAME_ID, devices=CUR, run_json="{ truncated")
    assert made.get(COMPARE_URL, params={"a": SAME_ID, "b": CUR_ID}).status_code == 404


@pytest.mark.parametrize("path", ["/sites/Lab/compare",                       # not a site name
                                  "/sites/%2e%2e/compare",                     # not a climb
                                  "/sites/-lab/compare", "/sites/lab_x/compare"])
def test_a_site_that_cannot_be_a_site_name_is_a_404(client, path):
    assert client.get(COMPARE_URL).status_code == 200
    assert client.get(path).status_code == 404, path


def test_a_hostile_product_string_is_escaped_on_the_compare_page(tmp_path):
    """A product string is text a tool parsed off a probe. On a page it is words, never markup —
    including when it is the very thing that changed."""
    runs_root, made = build(tmp_path)
    plant(runs_root, H_PREV_ID, devices=H_PREV)
    plant(runs_root, H_CUR_ID, devices=H_CUR)
    body = diff_body(made, a=H_PREV_ID, b=H_CUR_ID)
    assert "OpenSSH 8.9" in body
    assert "<script>alert(1)</script>" not in body                # the attack is text here …
    assert "&lt;script&gt;" in body                               # … shown, and it is escaped
    assert 'onmouseover="' not in body                            # never an attribute again


def test_the_compare_page_answers_get_only(client):
    """M3 pages read; nothing here may change a run, so there is no POST to allow."""
    assert client.get(COMPARE_URL).status_code == 200
    assert client.post(COMPARE_URL).status_code == 405


def test_the_page_diffs_the_files_as_they_are_now(client, tmp_path):
    """Nothing is remembered from the last request: take the new server out of the newer inventory
    and the next page no longer calls it new."""
    assert device_rows(diff_body(client), "new") == ["192.0.2.30"]
    path = tmp_path / "runs" / SITE / CUR_ID / "inventory.json"
    devices = [d for d in json.loads(path.read_text(encoding="utf-8")) if d["id"] != "192.0.2.30"]
    path.write_text(json.dumps(devices), encoding="utf-8")
    body = diff_body(client)
    assert device_rows(body, "new") == []
    assert set(marked_ports(device_row(body, "change", "192.0.2.20"), "data-opened")) == {8080}


def test_a_finished_runs_page_links_to_the_compare_page_with_that_run_picked(tmp_path):
    """Nothing else on the console gets from a run to its comparison, so the run page carries the
    link, with this run as the newer half of the pair."""
    runs_root, made = build(tmp_path)
    pair(runs_root)
    body = made.get(f"/runs/{SITE}/{CUR_ID}").text
    assert f'href="/sites/{SITE}/compare?b={CUR_ID}"' in body
    assert re.search(r">\s*Compare\s*<", body)


def test_comparing_an_imported_run_with_a_live_scan_warns_and_still_diffs(tmp_path):
    """An imported harness run is profile 'imported', not 'standard'. Comparing the two used
    to fail as 'not comparable' (or, when both were imported, to succeed silently). The page
    now diffs them and shows a warning that one side was imported."""
    runs_root, made = build(tmp_path)
    plant(runs_root, PREV_ID, devices=PREV, profile="imported")
    plant(runs_root, CUR_ID, devices=CUR, profile=PROFILE)
    resp = made.get(COMPARE_URL, params={"a": PREV_ID, "b": CUR_ID})
    assert resp.status_code == 200
    body = resp.text
    assert block_start(body, "diff") is not None
    assert block_start(body, "notice") is None              # they are comparable, with a warning
    warning = visible(block_html(body, "warning"))
    assert re.search(r"imported", warning, re.I)
    assert PREV_ID in warning
    assert device_rows(body, "new") == ["192.0.2.30"]       # the real differences are still shown
    assert selected_option(body, "a") == PREV_ID
    assert selected_option(body, "b") == CUR_ID


def test_comparing_two_imported_runs_warns_instead_of_comparing_silently(tmp_path):
    runs_root, made = build(tmp_path)
    plant(runs_root, PREV_ID, devices=PREV, profile="imported")
    plant(runs_root, CUR_ID, devices=CUR, profile="imported")
    body = diff_body(made, a=PREV_ID, b=CUR_ID)
    warning = visible(block_html(body, "warning"))
    assert re.search(r"imported", warning, re.I)
    assert PREV_ID in warning and CUR_ID in warning
    assert block_start(body, "notice") is None
    assert device_rows(body, "new") == ["192.0.2.30"]


def test_a_pair_of_live_scans_has_no_imported_warning(client):
    body = diff_body(client)
    assert block_start(body, "warning") is None
    assert block_start(body, "notice") is None


# --- a pair whose one side failed a stage (audit item 8) ------------------------------------------

def failed_stages_body(count: int, *failed: str) -> dict:
    """A stage body that finished with the named scan stages failed, as a `partial` run's does."""
    body = {"analyse": StageState(state="done", counts={"devices": count, "findings": 0,
                                                        "rule_errors": 0})}
    for name in failed:
        body[name] = StageState(state="failed", reason="the tool was not there")
    return body


def test_a_partial_baseline_is_offered_compared_and_named_in_a_warning(tmp_path):
    """A partial run finished and its artefacts are all there, so it is a run the page can compare —
    but the older side is the baseline, and a host it never looked at reads as gone. The page warns
    which stages did not run instead of letting the diff imply they disappeared."""
    runs_root, made = build(tmp_path)
    plant(runs_root, PREV_ID, devices=PREV, state="partial",
          stages=failed_stages_body(len(PREV), "discover"))
    plant(runs_root, CUR_ID, devices=CUR)
    body = made.get(COMPARE_URL, params={"a": PREV_ID, "b": CUR_ID}).text
    for name in ("a", "b"):
        assert PREV_ID in option_values(body, name), name        # finished: it is on offer
    assert block_start(body, "diff") is not None                 # comparable, with a warning
    assert block_start(body, "notice") is None
    warning = visible(block_html(body, "warning"))
    assert re.search(r"baseline has failed stages", warning, re.I)
    assert PREV_ID in warning and re.search(r"discover", warning, re.I)
    assert device_rows(body, "new") == ["192.0.2.30"]             # the real differences are shown


def test_a_partial_newer_run_is_named_in_the_warning_too(tmp_path):
    """Both sides owe the reader the same line: the newer run's failed stage is why a host or a port
    may look new when it was simply never looked at before — or looked at now and missed."""
    runs_root, made = build(tmp_path)
    plant(runs_root, PREV_ID, devices=PREV)
    plant(runs_root, CUR_ID, devices=CUR, state="partial",
          stages=failed_stages_body(len(CUR), "ports", "web"))
    body = diff_body(made, a=PREV_ID, b=CUR_ID)
    warning = visible(block_html(body, "warning"))
    assert re.search(rf"run {CUR_ID} has failed stages", warning, re.I)
    assert re.search(r"ports", warning) and re.search(r"web", warning)
    assert CUR_ID in warning


def test_both_sides_failing_stages_says_so_for_each_of_them(tmp_path):
    runs_root, made = build(tmp_path)
    plant(runs_root, PREV_ID, devices=PREV, state="partial",
          stages=failed_stages_body(len(PREV), "discover"))
    plant(runs_root, CUR_ID, devices=CUR, state="partial",
          stages=failed_stages_body(len(CUR), "ports"))
    warning = visible(block_html(diff_body(made, a=PREV_ID, b=CUR_ID), "warning"))
    assert re.search(r"baseline has failed stages", warning, re.I)
    assert re.search(rf"run {CUR_ID} has failed stages", warning, re.I)


def test_a_failed_advisory_post_stage_warnes_the_compare_page_nothing(tmp_path):
    """The two post stages are advisory (audit item 1): a run that only lost the analyst or the
    report still looked at the whole network, so there is nothing for the diff to be careful about."""
    runs_root, made = build(tmp_path)
    plant(runs_root, PREV_ID, devices=PREV, state="partial",
          stages=failed_stages_body(len(PREV), "analyst"))
    plant(runs_root, CUR_ID, devices=CUR)
    body = diff_body(made, a=PREV_ID, b=CUR_ID)
    assert block_start(body, "warning") is None
    assert block_start(body, "notice") is None
