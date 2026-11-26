"""The M3 hosts pages (Task 2): the device table over one finished run, and one device's page.

Runs are planted the way the analyse stage writes them — `run.json`, `inventory.json` and
`findings.json` in a run folder under tmp_path, all on RFC 5737 addresses — so these tests cover
what the two pages promise and nothing else: which rows and columns a table of synthetic devices
shows, how each filter narrows it and what the counts line says, what a device's own page tells
about its identity, agent, ports, web hits, findings, merge evidence and its history in the runs
this one can be compared with, and which requests are a 404 rather than a page. No scanner runs
and no socket is opened. Most tests plant no site folder at all — these pages read run files, and
a site that is not there says nothing about agents, so nothing is hidden — and the ones about the
agent column, the agent filter and the device page's agent block write one, with `siem:` set to
what that test is about.

Hooks the templates have to expose, because a test can only check what it can point at (the same
kind of hook `id="run"` is on the M2 run page):

* the table element carries `data-sortable`, and a sortable column is a `<th data-sort="text">`
  (or `"number"`) holding a `<button class="sort">` — exactly what app/static/app.js looks for;
* a device's row is the row carrying the link to `/runs/SITE/RUN/hosts/ID`;
* the filter block is a GET form to the hosts URL holding `select name="role"`, `select
  name="agent"` and `input type="search" name="q"`; the agent option *values* are the slugs
  `yes`, `no` and `not-checked` (a URL word with a space in it is a nuisance), while the agent
  *column* says the briefed words `yes`, `no` and `not checked`;
* a counted column's cell carries `data-value="N"`, which is what app.js sorts on;
* the counts line reads "N of M devices";
* a severity badge carries the class `sev-<severity>`;
* the device page's history block is an element with `id="history"`, one row per comparable run.
"""
import json
import re
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app.main import create_app
from scanengine.run import RunState, StageState

SITE = "lab"
RANGE = "192.0.2.0/29"
PROFILE = "standard"
RUN_ID = "20261112_140000"                  # the run every page here is opened on
MID_ID = "20261111_100000"                  # an older comparable run: the server only
PREV_ID = "20261110_140000"                 # an older one: the printer at another address
LEGACY_ID = "20261109_100000"               # a run whose inventory predates names/web/evidence
HOSTILE_ID = "20261109_120000"              # a run whose vendor string is a live attack
STARTED = "2026-11-12T13:58:00+05:30"
FINISHED = "2026-11-12T14:05:00+05:30"
HOSTS_URL = f"/runs/{SITE}/{RUN_ID}/hosts"
OTHER_RANGE = "198.51.100.0/29"

# Three devices: three roles, three agent states, three different port and finding counts. A's
# vendor is deliberately nothing like its product strings, so a `q` test can tell "matched the
# vendor" from "matched a product".
DEVICE_A = {"id": "192.0.2.10", "ips": ["192.0.2.10", "192.0.2.11"],
            "macs": ["aa:00:00:00:00:0a"], "vendor": "Apple, Inc.",
            "names": {"netbios": None, "rdp": None, "tls": ["printer-01.lab"]},
            "ports": [{"port": 443, "proto": "tcp", "service": "https",
                       "product": "Canon iR-ADV"},
                      {"port": 80, "proto": "tcp", "service": "http", "product": ""},
                      {"port": 631, "proto": "tcp", "service": "ipp", "product": "CUPS 2.4"}],
            "smb_signing": None,
            "wazuh": {"id": "3", "name": "PRINTER01", "os": "Linux"}, "wazuh_checked": True,
            "web": ["http-printer-default-creds", "http-title-site-login"],
            "fragile": False, "role": "printer",
            "evidence": ["192.0.2.11 merged with 192.0.2.10: same MAC aa:00:00:00:00:0a"]}
DEVICE_B = {"id": "192.0.2.20", "ips": ["192.0.2.20"], "macs": [], "vendor": "",
            "names": {"netbios": "SRV01", "rdp": None, "tls": ["srv01.lab"]},
            "ports": [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH 8.9"}],
            "smb_signing": "required", "wazuh": None, "wazuh_checked": True, "web": [],
            "fragile": False, "role": "server", "evidence": []}
# Ten ports, so the row has to stop at eight; its agent state was never looked up; fragile.
DEVICE_C = {"id": "192.0.2.30", "ips": ["192.0.2.30"], "macs": ["aa:00:00:00:00:0c"],
            "vendor": "HPE, Inc.", "names": {"netbios": None, "rdp": None, "tls": []},
            "ports": [{"port": 2222 + n, "proto": "tcp", "service": "tcpwrapped", "product": ""}
                      for n in range(10)],
            "smb_signing": None, "wazuh": None, "wazuh_checked": False, "web": [],
            "fragile": True, "role": "unknown", "evidence": []}
DEVICES = [DEVICE_A, DEVICE_B, DEVICE_C]

# findings.json as the rules engine writes it, worst first; nothing names DEVICE_C.
FINDINGS = [
    {"rule": "web-panel", "severity": "high", "title": "Web panel exposed",
     "action": "confirm it should be reachable", "evidence": ["443/tcp on 192.0.2.10"],
     "devices": [{"id": "192.0.2.10", "name": "printer-01.lab"}]},
    {"rule": "no-agent", "severity": "medium", "title": "No Wazuh agent",
     "action": "enrol the host", "evidence": [],
     "devices": [{"id": "192.0.2.20", "name": "SRV01"}]},
    {"rule": "http-management", "severity": "info", "title": "Management over HTTP",
     "action": "enable TLS", "evidence": [],
     "devices": [{"id": "192.0.2.10", "name": "printer-01.lab"}]},
]

# The same printer one run earlier: same MAC, another address, 9100 open and 631 not.
PREV_A = dict(DEVICE_A, id="192.0.2.99", ips=["192.0.2.99"], evidence=[],
              ports=[{"port": 443, "proto": "tcp", "service": "https",
                      "product": "Canon iR-ADV"},
                     {"port": 9100, "proto": "tcp", "service": "printer", "product": ""}])
PREV_B = dict(DEVICE_B, ports=[{"port": 22, "proto": "tcp", "service": "ssh",
                                "product": "OpenSSH 8.2"}])
# An inventory written before devices carried names, web hits or evidence, and before an agent
# register ever said anything about coverage.
LEGACY = {"id": "198.51.100.7", "ips": ["198.51.100.7"], "macs": [], "vendor": "",
          "ports": [{"port": 443, "proto": "tcp", "service": "https", "product": ""}],
          "role": "unknown", "wazuh": None, "fragile": False}
HOSTILE_VENDOR = 'Canon <script>alert(1)</script>" onmouseover="alert(2)'
HOSTILE = [dict(DEVICE_B, id="192.0.2.40", macs=["aa:00:00:00:00:0d"],
                names={"netbios": None, "rdp": None, "tls": []}, vendor=HOSTILE_VENDOR)]
# A device no rule labelled, whose one ping answered with a router's TTL: the hosts table shows the
# family the TTL hints at, labelled the guess it is (`scanengine/roles.py`: `role_or_guess`).
GUESSED = dict(DEVICE_C, id="192.0.2.60", ips=["192.0.2.60"], macs=[], role=None,
               vendor="", fragile=False, os_family_guess="network-device",
               ports=[{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH 8.9"}])


def no_launch(argv, log_path, env):
    """The manager's launcher: these pages launch nothing, so nothing may call it."""
    raise AssertionError(f"the hosts pages started something: {argv}")


def build(tmp_path):
    """A runs root to plant into, and a client over an app with nothing planted yet."""
    runs_root = tmp_path / "runs"
    (runs_root / SITE).mkdir(parents=True, exist_ok=True)
    sites_root = tmp_path / "sites"
    sites_root.mkdir(exist_ok=True)
    app = create_app(runs_root, sites_root, launcher=no_launch)
    return runs_root, TestClient(app, base_url="http://127.0.0.1:8765")


def plant(runs_root, run_id, *, devices, findings=(), site=SITE, rng=RANGE,
          profile=PROFILE, state="done", run_json=None, stages=None):
    """One finished run as analyse leaves it: run.json, `inventory.json`, `findings.json`.
    `devices=None` writes no inventory at all — a run that never reached analyse — and `run_json`
    replaces run.json's body, so a test can plant an unreadable one. `stages` replaces the stage
    list, so a test can plant a run with a failed stage or with no stage at all."""
    run_dir = runs_root / site / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    RunState(id=run_id, range=rng, profile=profile, started=STARTED, scanner_ip="192.0.2.6",
             privileged=False,
             stages=stages if stages is not None else
             {"analyse": StageState(state="done", counts={"devices": 3, "findings": 3,
                                                          "rule_errors": 0})},
             state=state, finished=None if state == "running" else FINISHED,
             site=site).save(run_dir)
    if run_json is not None:
        (run_dir / "run.json").write_text(run_json, encoding="utf-8")
    if devices is not None:
        (run_dir / "inventory.json").write_text(json.dumps(devices), encoding="utf-8")
    (run_dir / "findings.json").write_text(
        json.dumps({"findings": list(findings), "rule_errors": []}), encoding="utf-8")
    return run_dir


def history_runs(runs_root):
    """Plant the three comparable runs the history block has to walk: this one, one where only the
    server was seen, and one where the printer sat behind its own MAC at another address."""
    plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS)
    plant(runs_root, MID_ID, devices=[PREV_B])
    plant(runs_root, PREV_ID, devices=[PREV_A, PREV_B])


@pytest.fixture
def client(tmp_path):
    """A client over the standard run: the three devices, the three findings, nothing else."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS)
    return made


def row_html(body: str, device_id: str) -> str:
    """One device's row: the `<tr>` whose link names that device. A test reads a row, not the
    page, so a word like "fragile" or a port number can only mean one thing."""
    for row in re.findall(r"<tr\b.*?</tr>", body, re.S):
        if re.search(rf"/hosts/{re.escape(device_id)}['\"]", row):
            return row
    raise AssertionError(f"no row on the page links to {HOSTS_URL}/{device_id}")


def select_html(body: str, name: str) -> str:
    """One named select's own markup, so a test can read its options and its echoed choice."""
    match = re.search(rf'<select\b[^>]*\bname="{name}"[^>]*>.*?</select>', body, re.S)
    assert match, f'no <select name="{name}"> on the page'
    return match.group(0)


def input_html(body: str, name: str) -> str:
    """One named input's own tag."""
    match = re.search(rf'<input\b[^>]*\bname="{name}"[^>]*>', body)
    assert match, f'no <input name="{name}"> on the page'
    return match.group(0)


def history_slice(body: str) -> str:
    """The device page from its history block on: the rows are what these tests read, and what
    the page says above them is its own business."""
    match = re.search(r'<[a-z]+\b[^>]*\bid="history"', body)
    assert match, 'no element with id="history" on the device page'
    return body[match.start():]


# --- the table --------------------------------------------------------------------------------

def test_the_hosts_table_lists_every_device_once_with_a_counts_line(client):
    resp = client.get(HOSTS_URL)
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    body = resp.text
    assert f'href="{HOSTS_URL}/192.0.2.10"' in body
    assert f'href="{HOSTS_URL}/192.0.2.20"' in body
    assert f'href="{HOSTS_URL}/192.0.2.30"' in body
    assert "3 of 3 devices" in body                               # the counts line, always there
    assert re.search(r"<table\b[^>]*\bdata-sortable", body)       # app.js sorts it
    assert f'href="/runs/{SITE}/{RUN_ID}"' in body                # a way back to the run


def test_the_hosts_table_offers_only_the_filters_this_run_can_use(client):
    body = client.get(HOSTS_URL).text
    form = re.search(fr'<form\b[^>]*action="{HOSTS_URL}"[^>]*>', body)
    assert form, "no filter form pointing at this run's hosts table"
    assert 'method="get"' in form.group(0)                        # read-only pages
    roles, agents = select_html(body, "role"), select_html(body, "agent")
    for role in ("printer", "server", "unknown"):                 # the roles actually present
        assert f'value="{role}"' in roles
    assert 'value="workstation"' not in roles                     # a role this run never assigned
    assert 'value=""' in roles and 'value=""' in agents           # a way back to "everything"
    for value in ("yes", "no", "not-checked"):
        assert f'value="{value}"' in agents
    assert 'type="search"' in input_html(body, "q")


def test_a_sortable_column_is_a_data_sort_heading_holding_a_sort_button(client):
    body = client.get(HOSTS_URL).text
    assert re.search(r'<th\b[^>]*\bdata-sort="text"[^>]*>\s*<button\b[^>]*class="sort"', body)
    assert re.search(r'<th\b[^>]*\bdata-sort="number"', body)     # ports and findings count up


def test_each_row_shows_the_device_as_the_brief_lists_it(client):
    body = client.get(HOSTS_URL).text
    a, b, c = (row_html(body, i) for i in ("192.0.2.10", "192.0.2.20", "192.0.2.30"))
    assert "Apple, Inc." in a and "printer" in a                  # vendor and role
    assert "192.0.2.11" in a                                      # the other address, same device
    assert "printer-01.lab" in a                                  # name: only tls has one
    assert "SRV01" in b                                           # name: netbios comes first
    assert "srv01.lab" not in b                                   # so the tls name is not shown
    assert re.search(r">\s*yes\s*<", a)                           # agent: yes
    assert re.search(r">\s*no\s*<", b)                            # agent: looked for, no agent
    assert re.search(r">\s*not checked\s*<", c)                   # agent: never looked for
    assert not re.search(r"not checked", a, re.I)                  # .30 is the only device whose
    assert not re.search(r"not checked", b, re.I)                  # agent state was never looked up
    assert 'data-value="3"' in a and "443" in a and "631" in a    # three open ports, all listed
    assert "80" in a
    assert "22" in b                                              # the server's one open port
    assert 'data-value="10"' in c and 'data-value="0"' in c       # ten ports, nothing found
    assert re.search(r'class="[^"]*\bsev-high\b', a)               # 2 findings, the worst is high
    assert "sev-medium" in b and "sev-high" not in b               # 1 finding, medium
    assert "sev-" not in c                                        # nothing found, nothing to badge


def test_the_ports_column_gives_the_count_and_the_first_eight_ports_only(client):
    row = row_html(client.get(HOSTS_URL).text, "192.0.2.30")
    assert 'data-value="10"' in row                               # all ten of them counted
    for port in (2222, 2223, 2224, 2225, 2226, 2227, 2228, 2229):
        assert str(port) in row                                   # the first eight, listed
    for port in (2230, 2231):
        assert str(port) not in row                               # and never more than eight


def test_a_fragile_device_is_marked_and_another_is_not(client):
    body = client.get(HOSTS_URL).text
    assert "fragile" in row_html(body, "192.0.2.30")               # the marker, on the fragile one
    assert "fragile" not in row_html(body, "192.0.2.10")


# --- the filters ------------------------------------------------------------------------------

def test_the_role_filter_narrows_the_table_to_that_role(client):
    resp = client.get(HOSTS_URL, params={"role": "printer"})
    assert resp.status_code == 200
    body = resp.text
    assert "1 of 3 devices" in body
    assert "192.0.2.11" in body                                   # the printer's row is still here
    assert "/hosts/192.0.2.20" not in body and "/hosts/192.0.2.30" not in body
    assert re.search(r'<option\b[^>]*value="printer"[^>]*\bselected\b', select_html(body, "role"))


@pytest.mark.parametrize("value, shown, hidden", [
    ("yes", "192.0.2.10", "192.0.2.20"),
    ("no", "192.0.2.20", "192.0.2.30"),
    ("not-checked", "192.0.2.30", "192.0.2.10"),
])
def test_the_agent_filter_narrows_the_table_by_agent_state(client, value, shown, hidden):
    body = client.get(HOSTS_URL, params={"agent": value}).text
    assert "1 of 3 devices" in body
    assert f"/hosts/{shown}" in body
    assert f"/hosts/{hidden}" not in body


@pytest.mark.parametrize("q, device", [
    ("192.0.2.11", "192.0.2.10"),        # an address that is not the device's id
    ("printer-01", "192.0.2.10"),        # a name
    ("srv01", "192.0.2.20"),             # a name, matched case-insensitively
    ("apple", "192.0.2.10"),             # a vendor, matched case-insensitively
    ("OpenSSH", "192.0.2.20"),           # a product string off a port
])
def test_q_matches_addresses_names_vendors_and_product_strings(client, q, device):
    body = client.get(HOSTS_URL, params={"q": q}).text
    assert "1 of 3 devices" in body, q
    assert f"/hosts/{device}" in body, q
    for other in ("192.0.2.10", "192.0.2.20", "192.0.2.30"):
        if other != device:
            assert f"/hosts/{other}" not in body, f"{q} also matched {other}"


def test_filters_narrow_together_and_the_search_is_echoed_back(client):
    body = client.get(HOSTS_URL, params={"role": "server", "q": "OpenSSH"}).text
    assert "1 of 3 devices" in body and "/hosts/192.0.2.20" in body
    assert 'value="OpenSSH"' in input_html(body, "q")              # the box holds what was typed
    assert re.search(r'<option\b[^>]*value="server"[^>]*\bselected\b', select_html(body, "role"))
    gone = client.get(HOSTS_URL, params={"role": "printer", "q": "OpenSSH"}).text
    assert "0 of 3 devices" in gone                                # a role and a word nothing fits
    for device in ("192.0.2.10", "192.0.2.20", "192.0.2.30"):
        assert f"/hosts/{device}" not in gone


# --- the device page ---------------------------------------------------------------------------

def test_a_device_page_shows_identity_agent_ports_web_hits_and_evidence(client):
    resp = client.get(f"{HOSTS_URL}/192.0.2.10")
    assert resp.status_code == 200
    body = resp.text
    assert "192.0.2.10" in body and "192.0.2.11" in body           # every address it answers for
    assert "aa:00:00:00:00:0a" in body                             # and its hardware address
    assert "Apple, Inc." in body and "printer" in body             # vendor, role
    assert "printer-01.lab" in body                                # the name it is known by
    assert "PRINTER01" in body and "Linux" in body                 # the agent: name and OS
    assert "443" in body and "https" in body and "Canon iR-ADV" in body    # port, service, product
    assert "80" in body and "http" in body and "tcp" in body       # the next row, and its protocol
    assert "631" in body and "ipp" in body and "CUPS 2.4" in body
    assert "http-printer-default-creds" in body                    # the web templates it was hit on
    assert "http-title-site-login" in body
    assert "192.0.2.11 merged with 192.0.2.10: same MAC aa:00:00:00:00:0a" in body
    assert f'href="{HOSTS_URL}"' in body                           # back to the table


def test_the_ttl_guess_the_table_shows_is_the_guess_the_device_page_shows(tmp_path):
    """One device, no rule-given role, a ping whose TTL hints at a family: the table's cell and that
    device's own page say the same labelled guess, so clicking a row does not walk the reader off the
    hint the row just gave them. What the page shows is presentation only — the role filter still
    counts this device as the unknown its rules left it, and the select offers that word alone."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=[GUESSED, DEVICE_B])
    body = made.get(HOSTS_URL).text
    assert "Network device (TTL guess)" in row_html(body, "192.0.2.60")
    page = made.get(f"{HOSTS_URL}/192.0.2.60").text
    assert "Network device (TTL guess)" in page, "the device page says `unknown` instead"
    assert 'value="unknown"' in select_html(body, "role")     # the bucket this device stays in …
    assert "guess" not in select_html(body, "role"), "a guess was offered as a role to filter on"
    assert "192.0.2.60" in row_html(made.get(HOSTS_URL, params={"role": "unknown"}).text,
                                    "192.0.2.60")


def test_a_device_page_lists_the_findings_that_name_the_device(client):
    body = client.get(f"{HOSTS_URL}/192.0.2.10").text
    assert "Web panel exposed" in body and "confirm it should be reachable" in body
    assert "Management over HTTP" in body and "enable TLS" in body
    assert re.search(r'class="[^"]*\bsev-high\b', body)            # each with its severity
    assert "No Wazuh agent" not in body                            # another device's finding
    other = client.get(f"{HOSTS_URL}/192.0.2.20").text
    assert "No Wazuh agent" in other and "enrol the host" in other
    assert "Web panel exposed" not in other


def test_an_agent_that_was_never_checked_is_not_reported_as_no_agent(client):
    """`wazuh_checked` is the whole difference between "this device has no agent" and "nobody
    looked": a run that skipped the wazuh stage may not claim the first."""
    checked = client.get(f"{HOSTS_URL}/192.0.2.20").text           # looked for, not found
    assert re.search(r"no agent", checked, re.I)
    assert not re.search(r"not checked", checked, re.I)
    unchecked = client.get(f"{HOSTS_URL}/192.0.2.30").text         # never looked for at all
    assert re.search(r"not checked", unchecked, re.I)
    assert not re.search(r"no agent", unchecked, re.I)
    assert "fragile" in unchecked                                  # its own page marks it too


def test_a_device_whose_inventory_predates_names_web_and_evidence_still_opens(tmp_path):
    """An M1 run wrote none of those keys, and no device says its agent was looked up: the pages
    say what they can and show nothing for the rest, rather than failing."""
    runs_root, made = build(tmp_path)
    plant(runs_root, LEGACY_ID, devices=[LEGACY], rng=OTHER_RANGE)
    url = f"/runs/{SITE}/{LEGACY_ID}/hosts"
    body = made.get(url).text
    assert "1 of 1 device" in body                                # one device, one singular noun
    assert re.search(r">\s*not checked\s*<", row_html(body, "198.51.100.7"))
    detail = made.get(f"{url}/198.51.100.7")
    assert detail.status_code == 200
    assert "443" in detail.text and "https" in detail.text


def test_history_follows_a_device_that_changed_address_by_its_mac(tmp_path):
    """The printer sat at .99 a run earlier, behind the same MAC, with 9100 open and 631 shut: its
    page has to say so, newest comparable run first, and say it was absent from the run between
    the two."""
    runs_root, made = build(tmp_path)
    history_runs(runs_root)
    history = history_slice(made.get(f"{HOSTS_URL}/192.0.2.10").text)
    assert PREV_ID in history and MID_ID in history                # both comparable runs are named
    assert history.index(MID_ID) < history.index(PREV_ID)          # newest first
    then = history[history.index(PREV_ID):]
    assert "192.0.2.99" in then and "9100" in then                 # where it was, what was open
    between = history[history.index(MID_ID):history.index(PREV_ID)]
    assert re.search(r"not seen", between, re.I)                   # the run in between did not see it


def test_history_matches_a_device_with_no_mac_address_by_its_id(tmp_path):
    """The server has never shown a MAC, so the id is the only thing to go on — and it is in both
    of the older runs, so nothing on its page may claim it was missing from either."""
    runs_root, made = build(tmp_path)
    history_runs(runs_root)
    history = history_slice(made.get(f"{HOSTS_URL}/192.0.2.20").text)
    assert PREV_ID in history and MID_ID in history
    assert not re.search(r"not seen", history, re.I)               # present in every one of them
    assert "OpenSSH 8.2" in history[history.index(MID_ID):]        # what it ran then, too


# --- what is not there -------------------------------------------------------------------------

def test_a_device_this_run_never_saw_is_a_404(client):
    assert client.get(f"{HOSTS_URL}/192.0.2.10").status_code == 200     # the page does exist …
    assert client.get(f"{HOSTS_URL}/192.0.2.99").status_code == 404     # … for a device it has,
    assert client.get(f"{HOSTS_URL}/198.51.100.7").status_code == 404   # not another run's


@pytest.mark.parametrize("device_id", ["192.0.2", "192.0.2.10.local", "localhost", "10",
                                       "192.0.2.10%2f..", "%2e%2e"])
def test_a_device_id_that_is_not_a_dotted_quad_is_a_404(client, device_id):
    """Checked as a dotted quad before the inventory is read, so a smuggled `..` cannot name a
    folder and a name cannot name a device."""
    assert client.get(HOSTS_URL).status_code == 200            # there is a page to answer at all
    assert client.get(f"{HOSTS_URL}/{device_id}").status_code == 404


def test_a_run_with_no_inventory_is_an_empty_table_not_an_error(tmp_path):
    """A run whose analyse stage never ran wrote no inventory: the page opens, counts nothing, and
    still links back to the run it came from."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=None)
    body = made.get(HOSTS_URL).text
    assert "0 of 0 devices" in body
    assert "/hosts/192.0.2." not in body
    assert f'href="/runs/{SITE}/{RUN_ID}"' in body
    assert made.get(f"{HOSTS_URL}/192.0.2.10").status_code == 404


def test_hosts_pages_of_a_run_that_is_not_there_are_404(client):
    assert client.get(HOSTS_URL).status_code == 200                  # this run has a hosts page …
    assert client.get(f"/runs/{SITE}/20261112_160000/hosts").status_code == 404
    assert client.get(f"/runs/{SITE}/20261112_160000/hosts/192.0.2.10").status_code == 404
    assert client.get("/runs/Lab/20261112_160000/hosts").status_code == 404       # not a site name
    assert client.get("/runs/%2e%2e/20261112_160000/hosts").status_code == 404    # not a climb
    assert client.get(f"/runs/{SITE}/2026-11-12_140000/hosts").status_code == 404  # not a run id


def test_hosts_pages_of_a_run_folder_we_cannot_read_are_404(tmp_path):
    """A half-written run.json is not a run with nothing in it: a 404, as everywhere else."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, run_json="{ truncated")
    assert made.get(HOSTS_URL).status_code == 404
    assert made.get(f"{HOSTS_URL}/192.0.2.10").status_code == 404


def test_hosts_pages_of_a_run_of_a_newer_schema_major_are_404(tmp_path):
    """SCH1: a run.json a newer engine wrote (schema 2.0) is not this console's to render; its
    pages are a 404 like any run.json the console cannot read, never a page of misread keys."""
    runs_root, made = build(tmp_path)
    run_dir = plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS)
    raw = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    (run_dir / "run.json").write_text(json.dumps({**raw, "schema_version": "2.0"}),
                                      encoding="utf-8")
    assert made.get(HOSTS_URL).status_code == 404
    assert made.get(f"{HOSTS_URL}/192.0.2.10").status_code == 404


# The stage list of a run that finished but scanned part of the network only: the run page says
# which stage failed (item 1), and so do the pages that used to call every non-`done` run "still
# being written". `analyse` itself finished, so the devices listed are all there are.
PARTIAL_STAGES = {"analyse": StageState(state="done", counts={"devices": 3, "findings": 3,
                                                              "rule_errors": 0}),
                  "ports": StageState(state="failed", reason="nmap exited 2")}


def test_a_partial_run_names_its_failed_stage_on_both_hosts_pages(tmp_path):
    """Item 4: a partial run is over — its devices are not "what the analyse stage has finished with
    so far" — so the notice says which stage failed, the same words the run page uses."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS, state="partial",
          stages=PARTIAL_STAGES)
    for url in (HOSTS_URL, f"{HOSTS_URL}/192.0.2.10"):
        body = made.get(url).text
        assert "Partial run: ports failed" in body
        assert "finished with so far" not in body       # the "still being written" notice, absent
        assert "had finished with" not in body


def test_an_imported_run_shows_no_run_state_notice_on_both_hosts_pages(tmp_path):
    """An import (item 9's `imported`) wrote everything it will ever write and failed no stage, so
    these pages say nothing about its state at all."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS, state="imported",
          profile="imported", stages={})
    for url in (HOSTS_URL, f"{HOSTS_URL}/192.0.2.10"):
        body = made.get(url).text
        assert "3 of 3 devices" in body or "192.0.2.10" in body     # the page itself is unchanged
        assert "This run is" not in body
        assert "Partial run" not in body


def test_a_hostile_vendor_string_is_escaped_on_both_hosts_pages(tmp_path):
    """A vendor string is text a tool parsed out of an OUI lookup: text on a page, never markup."""
    runs_root, made = build(tmp_path)
    plant(runs_root, HOSTILE_ID, devices=HOSTILE)
    for body in (made.get(f"/runs/{SITE}/{HOSTILE_ID}/hosts").text,
                 made.get(f"/runs/{SITE}/{HOSTILE_ID}/hosts/192.0.2.40").text):
        assert "192.0.2.40" in body
        assert "<script>alert(1)</script>" not in body
        assert "&lt;script&gt;" in body                            # shown, as text
        assert 'onmouseover="' not in body                         # not rejoined into an attribute


def test_the_run_page_links_to_its_hosts_page(tmp_path):
    """Nothing else on the console gets you to a finished run's devices, so the run page carries
    the link (the dashboard may too, but this is the page that knows which run it is on)."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS)
    assert f'href="{HOSTS_URL}"' in made.get(f"/runs/{SITE}/{RUN_ID}").text


# --- M5 Task 8: the new stages' facts on a device's page ---------------------------------------
M5_DEVICE = dict(DEVICE_B, id="192.0.2.50", macs=["aa:00:00:00:00:50"],
                 smb={"domain": "lab.example", "os": "Windows Server 2019", "smbv1": True,
                      "null_auth": True, "dc": False},
                 http=[{"port": 8080, "url": "http://192.0.2.50:8080", "status": 401,
                        "title": "<b>Admin</b>", "webserver": "Jetty", "tech": ["Java"]}],
                 tls_issues=[{"port": 8443, "id": "SSLv3", "kind": "protocol", "severity": "HIGH",
                              "finding": "offered (NOT ok)", "cve": ""}],
                 ssh=[{"port": 22, "software": "OpenSSH_8.9p1", "fail": ["ssh-rsa"], "warn": 1,
                       "cves": ["CVE-2021-41617"]}])


def test_a_device_page_shows_smb_web_tls_and_ssh_facts(tmp_path):
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=[M5_DEVICE])
    body = made.get(f"{HOSTS_URL}/192.0.2.50").text
    for text in ("lab.example", "Windows Server 2019", "SMBv1", "enabled",
                 "http://192.0.2.50:8080", "401", "Jetty", "Java",
                 "SSLv3", "offered (NOT ok)", "OpenSSH_8.9p1", "ssh-rsa", "CVE-2021-41617"):
        assert text in body, text
    assert "<b>Admin</b>" not in body and "&lt;b&gt;Admin&lt;/b&gt;" in body


# --- a site with no SIEM: no agent column, filter, notice or block (brief item U6) --------------

SCOPE_FILES = {"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.250/32\n",
               "scope.fragile": "192.0.2.50/32\n"}
NOTICE = "This run read no register of agents"          # the hosts page's "nobody looked" notice
NO_SIEM = {"type": "none"}
WAZUH = {"type": "wazuh", "host": "192.0.2.5", "credential_file": "~/wazuh-cred"}


def make_site(sites_root: Path, siem: dict, *, name: str = SITE, break_config: bool = False):
    """A site folder the console can load, with the `siem:` block the test is about. Everything
    else is the same minimal site the other console tests write; `break_config` drops a required
    key, so the site is there but will not load."""
    d = sites_root / name
    d.mkdir(parents=True)
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "Asia/Kolkata", "siem": siem,
           "nuclei_templates": str(Path.home() / "nuclei-templates"),
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    if break_config:
        del cfg["display_name"]
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in SCOPE_FILES.items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


def client_for_site(tmp_path, siem: dict, *, break_config: bool = False, **plant_kw):
    """A client over the standard three devices, with a site folder whose `siem:` is `siem`."""
    runs_root, made = build(tmp_path)
    make_site(tmp_path / "sites", siem, break_config=break_config)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS, **plant_kw)
    return made


def test_a_site_with_no_siem_shows_no_agent_column_and_no_agent_filter(tmp_path):
    """`siem: {type: none}` is the site's own answer, so the hosts page asks no agent question at
    all: no column, no filter, and no notice about a register this site has never had."""
    body = client_for_site(tmp_path, NO_SIEM).get(HOSTS_URL).text
    assert "3 of 3 devices" in body                              # the table itself is unchanged
    assert re.search(r'<select\b[^>]*\bname="agent"', body) is None
    assert "SIEM agent" not in body                              # the filter's own label
    assert ">Agent</button>" not in body                         # and its column heading
    assert '<td class="status">' not in body                     # no cell in any row
    assert "no-agent" not in body                                # a finding naming a missing agent
    assert NOTICE not in body                                    # is counted like any other finding
    # the filters this site can still use are untouched
    assert re.search(r'<select\b[^>]*\bname="role"', body)
    assert input_html(body, "q")


def test_a_site_with_no_siem_hides_the_device_pages_agent_block(tmp_path):
    """The device page keeps its identity, ports and findings and drops the agent section: on this
    site "no agent" is not a fact about a device, it is a fact about the site."""
    body = client_for_site(tmp_path, NO_SIEM).get(f"{HOSTS_URL}/192.0.2.10").text
    assert "SIEM agent" not in body
    assert "Agent id" not in body
    assert "No agent" not in body                                # not one of the three states, nor
    assert "Agent state not checked" not in body                 # either of the reasons for it
    assert "Identity" in body and "192.0.2.10" in body            # the rest of the page is there
    assert "Open ports" in body and "printer-01.lab" in body


def test_a_site_with_no_siem_ignores_an_agent_filter_nobody_could_have_set(tmp_path):
    """An agent word can still arrive in a pasted URL. There is no column to filter, so it must
    filter nothing rather than quietly empty the table."""
    body = client_for_site(tmp_path, NO_SIEM).get(f"{HOSTS_URL}?agent=yes").text
    assert "3 of 3 devices" in body                              # all three rows, unfiltered
    assert "matching the filters" not in body                    # and no claim that any are on


def test_a_site_with_no_siem_has_one_less_column_for_its_empty_table_to_span(tmp_path):
    """The one place the table counts its own columns out loud: six without an agent column, seven
    with one, or the "no device fits" row sits under a table with a gap in it."""
    none = client_for_site(tmp_path, NO_SIEM).get(f"{HOSTS_URL}?q=nowhere").text
    assert 'colspan="6"' in none and 'colspan="7"' not in none
    siem = client_for_site(tmp_path / "siem", WAZUH).get(f"{HOSTS_URL}?q=nowhere").text
    assert 'colspan="7"' in siem


def test_a_site_with_a_siem_keeps_its_agent_column_and_its_not_checked_notice(tmp_path):
    """The same run, the same devices, a site that does name a SIEM: the column, the filter and the
    notice about the devices this run did not look up are all back."""
    body = client_for_site(tmp_path, WAZUH).get(HOSTS_URL).text
    agents = select_html(body, "agent")
    for value in ("yes", "no", "not-checked"):
        assert f'value="{value}"' in agents
    assert ">Agent</button>" in body
    assert '<td class="status">' in body
    assert "not checked" in body                                 # the state DEVICE_C was never looked
    assert NOTICE in body                                        # over: a SIEM site, one unchecked device


def test_a_device_page_of_a_site_with_a_siem_keeps_its_agent_block(tmp_path):
    """The register's own words, in the block this site is entitled to print."""
    body = client_for_site(tmp_path, WAZUH).get(f"{HOSTS_URL}/192.0.2.10").text
    assert "<h2>SIEM agent</h2>" in body
    assert "<dt>Agent id</dt><dd>3</dd>" in body
    assert "PRINTER01" in body and "Linux" in body


def test_a_site_that_is_there_but_will_not_load_keeps_todays_agent_column(tmp_path):
    """A site.yml that will not parse or validate is not an answer about what the site has got, so
    the page shows what it has always shown rather than guessing the site has no SIEM."""
    body = client_for_site(tmp_path, NO_SIEM, break_config=True).get(HOSTS_URL).text
    assert select_html(body, "agent")                            # the filter, as today
    assert ">Agent</button>" in body
    assert '<td class="status">' in body


def test_a_device_page_of_an_older_inventory_shows_none_of_the_new_blocks(client):
    body = client.get(f"{HOSTS_URL}/192.0.2.20").text
    assert "SMBv1" not in body and "ssh-audit" not in body


# --- M7 Task 18: the run's unclassified devices, and the row of links that reaches them -----------

UNCLASSIFIED_URL = f"/runs/{SITE}/{RUN_ID}/unclassified"


def test_the_run_page_links_to_its_unknowns_page(tmp_path):
    """The row of run links is what gets you from a run to everything it has, so it names the
    unclassified-device page too, the way it already names its devices, its findings and the
    compare — a run whose devices are half unlabelled is the run this page is for."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS)
    body = made.get(f"/runs/{SITE}/{RUN_ID}").text
    assert f'href="{UNCLASSIFIED_URL}"' in body
    assert "Unknowns" in body


def test_the_unknowns_page_lists_the_devices_the_role_filter_keeps(client):
    """Two pages, one rule (`scanengine/unclassified.py` is the hosts table's own): the devices a
    `role=unknown` filter keeps are the devices that page lists, and a device it drops is on
    neither, so a reader cannot be shown two different answers about the same inventory."""
    filtered = client.get(HOSTS_URL, params={"role": "unknown"}).text
    assert "/hosts/192.0.2.30" in filtered                       # the one device with no role …
    assert "/hosts/192.0.2.10" not in filtered                   # … and the two that have one
    unknowns = client.get(UNCLASSIFIED_URL).text
    assert "192.0.2.30" in unknowns
    for device in ("192.0.2.10", "192.0.2.20"):
        assert device not in unknowns, device
# --- a device reached through a name, and a device that is a CDN's edge (Task 11) ----------------

# Two web services on one address: the one the run reached BY NAME (Task 6 — the merged httpx row
# carries the name it answered for, and keeps the vetted IP as the device's address), and the
# service on the bare address, which is a service of its own and has no name.
NAME_HTTP = [{"port": 443, "url": "https://app.example.com:443", "status": 200, "title": "App",
              "webserver": "nginx", "tech": [], "name": "app.example.com"},
             {"port": 443, "url": "https://192.0.2.60:443", "status": 400, "title": "",
              "webserver": "nginx", "tech": []}]
# `ips` has to be restated beside `id`: DEVICE_B's copy brings its own address along, and an
# address that is another planted device's id would open THAT device's page (`_find` opens a
# merged address, app/web_hosts.py) — so /hosts/192.0.2.20 below would be this device and the
# "nothing labelled it" claim would be tested against the wrong page.
NAME_DEVICE = dict(DEVICE_B, id="192.0.2.60", ips=["192.0.2.60"], macs=[],
                   names={"netbios": None, "rdp": None, "tls": []}, http=NAME_HTTP)
# The same device, one of whose own answers said it is a CDN's edge (Task 9): the label, and the
# names that edge answered for.
EDGE_DEVICE = dict(NAME_DEVICE, cdn="cloudflare", cdn_names=["app.example.com"])


def web_row(body: str, url: str) -> str:
    """One Web services row: the `<tr>` that prints that URL."""
    for row in re.findall(r"<tr\b.*?</tr>", body, re.S):
        if url in row:
            return row
    raise AssertionError(f"no web-service row on the device page names {url}")


def test_a_device_reached_through_a_name_shows_the_name(tmp_path):
    """httpx answered this service for a NAME, pinned to this address: the device's page lists the
    name beside the URL, and invents none for the service it reached on the bare address."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=[NAME_DEVICE])
    body = made.get(f"{HOSTS_URL}/192.0.2.60").text
    named = web_row(body, "https://app.example.com:443")
    assert named.count("app.example.com") > 1               # named beside the URL, not instead of it
    assert "app.example.com" not in web_row(body, "https://192.0.2.60:443")


def test_an_edge_device_says_it_is_an_edge(tmp_path):
    """A device the response evidence labelled a CDN's edge says so, of each name that edge answered
    for — and a device nothing labelled says nothing of the kind."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=[EDGE_DEVICE, DEVICE_B])
    assert "CDN edge for app.example.com" in made.get(f"{HOSTS_URL}/192.0.2.60").text
    assert "CDN edge" not in made.get(f"{HOSTS_URL}/192.0.2.20").text


@pytest.mark.parametrize("port,shown", [(8443, 8443), ("443", "?"), (True, "?"), (None, "?"), ([], "?")])
def test_a_tls_issue_port_is_an_int_or_a_question_mark(port, shown):
    """NEXT 80: only a real int is passed on to the device page."""
    from app import web_hosts
    out = web_hosts._tls_issues({"tls_issues": [{"port": port, "id": "SSLv3", "finding": "x"}]})
    assert out[0]["port"] == shown and type(out[0]["port"]) is type(shown)
