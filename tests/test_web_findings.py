"""The M3 findings page (Task 3): everything this run's rules made of the network, worst first.

Runs are planted the way the analyse stage writes them — `run.json`, `inventory.json` and
`findings.json` in a run folder under tmp_path, all on RFC 5737 addresses — so these tests cover
what the page promises and nothing else: the KPI strip's five counts, the order the cards are shown
in, what one card holds, how the severity filter narrows the list, what a run that found nothing
still says (including a run that wrote no `findings.json`, or one nobody can parse), and which
requests are a 404 rather than a page. No scanner runs, no socket is opened, and no site folder is
needed: this page reads run files and nothing else.

Hooks the template has to expose, because a test can only check what it can point at (the same kind
of hook `id="history"` is on a device's page):

* the KPI strip is an element with `id="kpis"` holding one element per severity carrying
  `data-severity="<severity>"` and then `data-value="<count>"` in the same tag, the count repeated
  as the cell's own text;
* a finding's card is an element carrying `class="finding"` and `data-rule="<rule id>"`; its
  severity badge carries the class `sev-<severity>`, as in the hosts table, and the rule id, the
  title and the action appear as text inside the card;
* an affected device's link goes to `/runs/SITE/RUN/hosts/ID`, and the link's own text is the
  device's name where the finding carries one and its address where it does not;
* the severity filter is a GET form to the findings URL holding `select name="severity"` whose
  option values are `""` plus the five severities, the chosen one marked `selected`;
* the counts line reads "N of M findings" and is there even when M is 0;
* the malformed-rule list is an element with `id="rule-errors"` below the last card, headed with
  the words "rules skipped because they are malformed", and it is absent when there were none;
* the zero-findings panel is an element with `id="no-findings"` that says "No findings" and counts
  the findings it did not have: 0.
"""
import json
import re

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from scanengine.rules import SEVERITIES
from scanengine.run import RunState, StageState

SITE = "lab"
RANGE = "192.0.2.0/29"
PROFILE = "standard"
RUN_ID = "20261112_140000"                  # the run every page here is opened on
EMPTY_ID = "20261111_100000"                # a run whose rules matched nothing at all
JUNK_ID = "20261110_100000"                 # a findings.json with junk mixed into the list
NOFILE_ID = "20261110_090000"               # a run that wrote no findings.json
BROKEN_ID = "20261110_093000"               # a findings.json nobody can parse
HOSTILE_ID = "20261110_120000"              # a finding whose text is a live attack
STARTED = "2026-11-12T13:58:00+05:30"
FINISHED = "2026-11-12T14:05:00+05:30"
FINDINGS_URL = f"/runs/{SITE}/{RUN_ID}/findings"
# The engine's own words about rules it skipped. No quotes in them: an autoescaping template writes a
# quote as `&#39;`, and a test could then not match a rule error against the string it planted.
RULE_ERRORS = ["rules[3] (no-severity): missing severity",
               "site: disable: unknown rule id tier9-nothing"]

# Four devices, so every device link on the page names something this run really saw. The Vault is
# the interesting one: the rules found it, but nothing this run probed ever gave it a name.
DEVICE_DC = {"id": "192.0.2.5", "ips": ["192.0.2.5"], "macs": ["aa:00:00:00:00:05"],
             "vendor": "Dell, Inc.", "names": {"netbios": "DC01", "rdp": None, "tls": []},
             "ports": [{"port": 445, "proto": "tcp", "service": "microsoft-ds", "product": ""}],
             "role": "domain-controller", "wazuh": None, "wazuh_checked": True, "web": [],
             "fragile": False, "evidence": []}
DEVICE_VAULT = {"id": "192.0.2.30", "ips": ["192.0.2.30"], "macs": ["aa:00:00:00:00:1e"],
                "vendor": "", "names": {"netbios": None, "rdp": None, "tls": []},
                "ports": [{"port": 3389, "proto": "tcp", "service": "ms-wbt-server",
                           "product": ""}],
                "role": "cyberark-vault", "wazuh": {"id": "7", "name": "VAULT01", "os": "Windows"},
                "wazuh_checked": True, "web": [], "fragile": True, "evidence": []}
DEVICE_SRV = {"id": "192.0.2.20", "ips": ["192.0.2.20"], "macs": [], "vendor": "",
              "names": {"netbios": "SRV01", "rdp": None, "tls": ["srv01.lab"]},
              "ports": [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH 8.9"}],
              "role": "server", "wazuh": None, "wazuh_checked": True, "web": [],
              "fragile": False, "evidence": []}
DEVICE_PRINTER = {"id": "192.0.2.10", "ips": ["192.0.2.10"],
                  "macs": ["aa:00:00:00:00:0a"], "vendor": "Apple, Inc.",
                  "names": {"netbios": None, "rdp": None, "tls": ["printer-01.lab"]},
                  "ports": [{"port": 80, "proto": "tcp", "service": "http", "product": ""}],
                  "role": "printer", "wazuh": None, "wazuh_checked": True, "web": [],
                  "fragile": False, "evidence": []}
DEVICES = [DEVICE_DC, DEVICE_VAULT, DEVICE_SRV, DEVICE_PRINTER]

# findings.json as the rules engine writes it, deliberately NOT in severity order: the engine sorts
# worst first, but a page may not assume the file it was handed is sorted, and a file written by
# hand (or by a future engine that groups rules by stage) proves the sort is the page's job.
F_TITLE = {"rule": "http-title", "severity": "info", "title": "Management page over HTTP",
           "action": "enable TLS on the printer", "evidence": [],
           "devices": [{"id": "192.0.2.10", "name": "printer-01.lab"}]}
F_SMBV1 = {"rule": "smb-v1", "severity": "critical", "title": "SMBv1 still answers",
           "action": "disable SMBv1 on every server",
           "evidence": ["445/tcp on 192.0.2.5 negotiated SMBv1"],
           "devices": [{"id": "192.0.2.5", "name": "DC01"},
                       {"id": "192.0.2.20", "name": "SRV01"}]}
F_NO_AGENT = {"rule": "no-agent", "severity": "high", "title": "No Wazuh agent",
              "action": "enrol the host", "evidence": ["no register entry for 192.0.2.20"],
              "devices": [{"id": "192.0.2.20", "name": "SRV01"}]}
F_SIGNING = {"rule": "smb-signing", "severity": "medium", "title": "SMB signing not required",
             "action": "set the GPO, pilot it first", "evidence": [],
             "devices": [{"id": "192.0.2.5", "name": "DC01"}]}
F_RDP = {"rule": "rdp-on-vault", "severity": "critical", "title": "The Vault accepts RDP",
         "action": "block 3389 except from a jump host", "evidence": [],
         "devices": [{"id": "192.0.2.30", "name": ""}]}      # a device this run never named
F_TLS = {"rule": "tls-old", "severity": "low", "title": "TLS 1.0 is still offered",
         "action": "restrict the protocol list", "evidence": [],
         "devices": []}                                      # a rule keyed on a port probe
FINDINGS = [F_TITLE, F_SMBV1, F_NO_AGENT, F_SIGNING, F_RDP, F_TLS]
BY_RULE = {f["rule"]: f for f in FINDINGS}
# Sorted by severity, and in file order inside one severity, so the page is the same list every
# time it is loaded from the same files.
EXPECTED_ORDER = ["smb-v1", "rdp-on-vault", "no-agent", "smb-signing", "tls-old", "http-title"]
COUNTS = {"critical": 2, "high": 1, "medium": 1, "low": 1, "info": 1}

HOSTILE_TEXT = 'Canon <script>alert(1)</script>" onmouseover="alert(2)'
HOSTILE = [dict(F_SMBV1, rule="hostile", severity="high", title=HOSTILE_TEXT,
                action=HOSTILE_TEXT, devices=[{"id": "192.0.2.40", "name": HOSTILE_TEXT}])]
# findings.json with a string where a finding should be, a severity the rules engine has never
# heard of, and a finding with no `devices` at all and one whose `devices` is not a list.
JUNK = [F_SMBV1, dict(F_TLS, rule="junk-severity", severity="urgent"), "not a finding",
        {"rule": "no-device-key", "severity": "medium", "title": "Nothing to point at",
         "action": "look again"},
        dict(F_TLS, rule="devices-not-a-list", devices="192.0.2.5")]


def no_launch(argv, log_path, env):
    """The manager's launcher: this page launches nothing, so nothing may call it."""
    raise AssertionError(f"the findings page started something: {argv}")


def build(tmp_path):
    """A runs root to plant into, and a client over an app with nothing planted yet."""
    runs_root = tmp_path / "runs"
    (runs_root / SITE).mkdir(parents=True, exist_ok=True)
    sites_root = tmp_path / "sites"
    sites_root.mkdir(exist_ok=True)
    app = create_app(runs_root, sites_root, launcher=no_launch)
    return runs_root, TestClient(app, base_url="http://127.0.0.1:8765")


def plant(runs_root, run_id, *, devices, findings=(), rule_errors=(), site=SITE, rng=RANGE,
          profile=PROFILE, state="done", run_json=None, findings_json=None, stages=None):
    """One finished run as analyse leaves it: run.json, `inventory.json`, `findings.json`.
    `findings=None` writes no findings.json at all, `findings_json` replaces that file's body and
    `run_json` replaces run.json's, so a test can plant an unreadable one. `stages` replaces the
    stage list, so a test can plant a run with a failed stage or with no stage at all."""
    run_dir = runs_root / site / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    RunState(id=run_id, range=rng, profile=profile, started=STARTED, scanner_ip="192.0.2.6",
             privileged=False,
             stages=stages if stages is not None else {"analyse": StageState(
                 state="done", counts={"devices": len(devices or []),
                                       "findings": len(findings or []),
                                       "rule_errors": len(rule_errors)})},
             state=state, finished=None if state == "running" else FINISHED,
             site=site).save(run_dir)
    if run_json is not None:
        (run_dir / "run.json").write_text(run_json, encoding="utf-8")
    if devices is not None:
        (run_dir / "inventory.json").write_text(json.dumps(devices), encoding="utf-8")
    if findings_json is not None:
        (run_dir / "findings.json").write_text(findings_json, encoding="utf-8")
    elif findings is not None:
        (run_dir / "findings.json").write_text(
            json.dumps({"findings": list(findings), "rule_errors": list(rule_errors)}),
            encoding="utf-8")
    return run_dir


@pytest.fixture
def client(tmp_path):
    """A client over the standard run: the six findings, no rule errors, nothing else."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS)
    return made


def errors_client(tmp_path):
    """A client over the same run plus two malformed rules, the only difference the rule-error
    tests care about."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS, rule_errors=RULE_ERRORS)
    return made


def url_for(run_id: str) -> str:
    """This site's findings page for one run."""
    return f"/runs/{SITE}/{run_id}/findings"


def counts_shown(body: str) -> tuple[int, int]:
    """The page's "N of M findings" line, as numbers: how many cards it showed out of how many the
    run holds."""
    match = re.search(r"\b(\d+) of (\d+) findings\b", body)
    assert match, 'no "N of M findings" counts line on the page'
    return int(match.group(1)), int(match.group(2))


def kpi_values(body: str) -> dict[str, str]:
    """The KPI strip's counts by severity: each cell is one tag carrying `data-severity` and then
    `data-value`, so a test reads the numbers and not the markup around them."""
    strip = re.search(r'<[a-z]+\b[^>]*\bid="kpis"', body)
    assert strip, 'no element with id="kpis" on the findings page'
    return dict(re.findall(r'<[a-z]+\b[^>]*?\bdata-severity="([a-z]+)"[^>]*?\bdata-value="(\d+)"',
                           body[strip.start():]))


def kpi_value(body: str, severity: str) -> int:
    """What the strip says about one severity; every severity has a cell, zero-filled, so a page can
    say "none" as plainly as it says "four"."""
    values = kpi_values(body)
    assert severity in values, f"the KPI strip holds no cell for {severity}"
    return int(values[severity])


def cards_on_page(body: str) -> list[str]:
    """The rule id of every finding card, in the order the page shows them."""
    return re.findall(r'\bdata-rule="([^"]*)"', body)


def card_html(body: str, rule: str) -> str:
    """One finding card's own markup, up to the next card: so a title, an action or a device link can
    only mean one finding."""
    at = re.search(rf'<[a-z]+\b[^>]*\bdata-rule="{re.escape(rule)}"', body)
    assert at, f"no finding card for rule {rule} on the page"
    nxt = re.search(r'<[a-z]+\b[^>]*\bdata-rule="', body[at.start() + 1:])
    return body[at.start():at.start() + 1 + nxt.start()] if nxt else body[at.start():]


def visible(html: str) -> str:
    """Markup with its tags gone: what the page actually says, so a test cannot pass on an attribute
    alone."""
    return re.sub(r"<[^>]+>", " ", html)


def device_link_text(html: str, device_id: str) -> str:
    """The text of a card's link to one device's page — the brief wants the device's name in it, so
    a test reads the anchor and nothing around it."""
    match = re.search(rf'<a\b[^>]*href="[^"]*hosts/{re.escape(device_id)}"[^>]*>(.*?)</a>',
                      html, re.S)
    assert match, f'no link to the {device_id} device page'
    return match.group(1)


def select_html(body: str, name: str) -> str:
    """One named select's own markup, so a test can read its options and its echoed choice."""
    match = re.search(rf'<select\b[^>]*\bname="{name}"[^>]*>.*?</select>', body, re.S)
    assert match, f'no <select name="{name}"> on the page'
    return match.group(0)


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


# --- the KPI strip ------------------------------------------------------------------------------

def test_the_findings_page_carries_a_kpi_strip_counted_from_this_run(client):
    """All five counts, always: a strip that leaves a severity out because this run found none of it
    reads as a clean network rather than as a run that looked and did not find."""
    resp = client.get(FINDINGS_URL)
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    body = resp.text
    for severity in SEVERITIES:                          # zero-filled, so a page says "none" as
        assert kpi_value(body, severity) == COUNTS[severity], severity    # plainly as it says "two"
    assert counts_shown(body) == (len(FINDINGS), len(FINDINGS))    # nothing is filtered yet


def test_the_kpi_strip_counts_the_run_however_the_page_is_filtered(client):
    body = client.get(FINDINGS_URL, params={"severity": "high"}).text
    assert counts_shown(body) == (1, len(FINDINGS))                # one card of the run's six
    for severity in SEVERITIES:                          # the strip is the whole run, not the
        assert kpi_value(body, severity) == COUNTS[severity], severity    # filter's view of it


# --- the cards ----------------------------------------------------------------------------------

@pytest.mark.parametrize("rule", sorted(BY_RULE))
def test_every_finding_is_a_card_with_its_severity_title_rule_and_action(client, rule):
    """The card is the finding as the rules engine wrote it: badged, titled, with the action to take
    and the rule id it came from, so a finding stays traceable to the rule that made it."""
    card = card_html(client.get(FINDINGS_URL).text, rule)
    assert f'data-rule="{rule}"' in card
    assert f'sev-{BY_RULE[rule]["severity"]}' in card              # badged, as in the hosts table
    words = visible(card)
    for text in (BY_RULE[rule]["title"], BY_RULE[rule]["action"], rule):
        assert text in words, f"{text} is missing from the card"


def test_the_cards_are_ordered_worst_first_and_in_file_order_within_a_severity(client):
    """critical -> high -> medium -> low -> info, the order a reader works down a page in; two
    criticals stay in the order findings.json holds them, so the page is stable between loads."""
    assert cards_on_page(client.get(FINDINGS_URL).text) == EXPECTED_ORDER


def test_a_cards_devices_link_to_their_pages_and_show_their_names(client):
    body = client.get(FINDINGS_URL).text
    card = card_html(body, "smb-v1")
    for device in ("192.0.2.5", "192.0.2.20"):                     # both devices it names
        assert f'href="/runs/{SITE}/{RUN_ID}/hosts/{device}"' in card
    assert "DC01" in visible(device_link_text(card, "192.0.2.5"))  # the name the finding carries
    assert "SRV01" in visible(device_link_text(card, "192.0.2.20"))
    vault = card_html(body, "rdp-on-vault")                         # a device with no name at all
    assert "192.0.2.30" in visible(device_link_text(vault, "192.0.2.30"))


def test_a_finding_that_names_no_device_shows_no_device_link(client):
    """A rule can match on a port probe and carry an empty device list; the card is still the
    finding, and an empty link would read as a device with no address."""
    card = card_html(client.get(FINDINGS_URL).text, "tls-old")
    assert "TLS 1.0 is still offered" in visible(card)
    assert "/hosts/" not in card


def test_a_cards_evidence_lines_are_shown(client):
    """The lines that say why the rule fired, on the card they belong to: a finding with no evidence
    borrows none from its neighbour, or every card on the page would look proved."""
    body = client.get(FINDINGS_URL).text
    assert "445/tcp on 192.0.2.5 negotiated SMBv1" in visible(card_html(body, "smb-v1"))
    assert "no register entry for 192.0.2.20" in visible(card_html(body, "no-agent"))
    assert "no register entry" not in card_html(body, "smb-signing")


# --- the severity filter ------------------------------------------------------------------------

def test_the_page_offers_the_five_severities_as_a_get_filter(client):
    body = client.get(FINDINGS_URL).text
    form = re.search(fr'<form\b[^>]*action="{FINDINGS_URL}"[^>]*>', body)
    assert form, "no filter form pointing at this run's findings page"
    assert 'method="get"' in form.group(0)                          # read-only pages
    options = select_html(body, "severity")
    assert 'value=""' in options                                    # a way back to everything
    for severity in SEVERITIES:
        assert f'value="{severity}"' in options, severity


@pytest.mark.parametrize("severity", SEVERITIES)
def test_the_severity_filter_keeps_only_that_severity(client, severity):
    body = client.get(FINDINGS_URL, params={"severity": severity}).text
    assert counts_shown(body) == (COUNTS[severity], len(FINDINGS))
    assert cards_on_page(body) == [r for r in EXPECTED_ORDER
                                   if BY_RULE[r]["severity"] == severity]
    assert re.search(rf'<option\b[^>]*value="{severity}"[^>]*\bselected\b',
                     select_html(body, "severity"))                 # the page echoes the choice
    assert kpi_value(body, "critical") == COUNTS["critical"]        # the strip is still the run's


@pytest.mark.parametrize("severity", ["urgent", "criticals", "4"])
def test_a_filter_word_that_names_no_severity_shows_no_cards(client, severity):
    """Not a 404 and not a crash: a word that is not a severity simply names no finding, exactly as
    an unknown agent word names no device on the hosts table."""
    resp = client.get(FINDINGS_URL, params={"severity": severity})
    assert resp.status_code == 200
    assert cards_on_page(resp.text) == []
    assert counts_shown(resp.text) == (0, len(FINDINGS))


def test_a_severity_this_run_found_none_of_is_a_page_of_zeroes(tmp_path):
    """The same five counts, one of them honest about being nothing — a filter that matches nothing
    is a fact about the run, not an error."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES,
          findings=[f for f in FINDINGS if f["severity"] != "info"])
    body = made.get(FINDINGS_URL, params={"severity": "info"}).text
    assert counts_shown(body) == (0, len(FINDINGS) - 1)
    assert cards_on_page(body) == []
    assert kpi_value(body, "info") == 0
    assert kpi_value(body, "critical") == COUNTS["critical"]


# --- the rules that did not run -----------------------------------------------------------------

def test_malformed_rules_are_listed_below_the_cards(tmp_path):
    body = errors_client(tmp_path).get(FINDINGS_URL).text
    assert re.search(r"rules skipped because they are malformed", body, re.I)
    errors = block_html(body, "rule-errors")
    for line in RULE_ERRORS:
        assert line in errors                                       # the engine's own words
    cards = [m.start() for m in re.finditer(r'\bdata-rule="', body)]
    assert cards and max(cards) < block_start(body, "rule-errors")  # at the bottom, after the cards


def test_a_run_with_no_malformed_rules_says_nothing_about_them(client):
    """Zero rule errors is not a fact worth the space, and an empty list would read as a page that
    forgot to look."""
    body = client.get(FINDINGS_URL).text
    assert block_start(body, "rule-errors") is None
    assert not re.search(r"rules skipped because they are malformed", body, re.I)


# --- nothing found, nothing written -------------------------------------------------------------

def test_a_run_that_found_nothing_says_0_findings_and_lists_the_rules_that_broke(tmp_path):
    """How many rules ran is not in findings.json, so the page cannot promise a number it does not
    have: it counts its own nothing, and shows what broke."""
    runs_root, made = build(tmp_path)
    plant(runs_root, EMPTY_ID, devices=DEVICES, findings=(), rule_errors=RULE_ERRORS)
    resp = made.get(url_for(EMPTY_ID))
    assert resp.status_code == 200
    body = resp.text
    panel = block_html(body, "no-findings")
    assert "No findings" in visible(panel)
    assert re.search(r"\b0 findings\b", visible(panel))             # counted, not assumed
    assert counts_shown(body) == (0, 0)
    for severity in SEVERITIES:
        assert kpi_value(body, severity) == 0, severity
    errors = block_html(body, "rule-errors")                        # the rules that never ran
    for line in RULE_ERRORS:
        assert line in errors
    # a run that found nothing still has devices, so the page keeps its way to them
    assert f'href="/runs/{SITE}/{EMPTY_ID}/hosts"' in body


def test_a_run_that_wrote_no_findings_file_reads_as_no_findings(tmp_path):
    """A run that never reached analyse wrote no findings.json: that is a run with no findings on
    record, not a broken page."""
    runs_root, made = build(tmp_path)
    plant(runs_root, NOFILE_ID, devices=DEVICES, findings=None)
    resp = made.get(url_for(NOFILE_ID))
    assert resp.status_code == 200
    assert counts_shown(resp.text) == (0, 0)
    assert block_start(resp.text, "no-findings") is not None


def test_a_findings_file_we_cannot_read_reads_as_no_findings(tmp_path):
    """A half-written findings.json is a file this run never wrote, and the page says so instead of
    failing on a JSON error."""
    runs_root, made = build(tmp_path)
    plant(runs_root, BROKEN_ID, devices=DEVICES, findings_json="{ truncated")
    resp = made.get(url_for(BROKEN_ID))
    assert resp.status_code == 200
    assert counts_shown(resp.text) == (0, 0)
    assert cards_on_page(resp.text) == []


# --- junk, missing runs and the limits of a GET --------------------------------------------------

def test_junk_in_the_findings_list_costs_a_card_and_nothing_else(tmp_path):
    """findings.json is the engine's own output, but a page reads a file, not a promise: one entry
    that is not a finding costs its own card, every real finding is still shown — sorted, with the
    severity nobody has heard of in it somewhere — and the KPI strip counts only what it knows."""
    runs_root, made = build(tmp_path)
    plant(runs_root, JUNK_ID, devices=DEVICES, findings=JUNK)
    body = made.get(url_for(JUNK_ID)).text
    shown = cards_on_page(body)
    assert len(shown) == 4                                          # the string became no card
    assert counts_shown(body) == (4, 4)                             # four cards, four findings
    at = {rule: shown.index(rule) for rule in shown}
    assert at["smb-v1"] < at["no-device-key"] < at["devices-not-a-list"]  # the real ones, sorted
    assert "junk-severity" in shown                                 # the odd one, wherever it sorts
    assert kpi_value(body, "critical") == 1                         # three severities counted,
    assert kpi_value(body, "medium") == 1
    assert kpi_value(body, "low") == 1
    assert kpi_value(body, "high") == 0                             # and nothing invented


@pytest.mark.parametrize("path", [f"/runs/{SITE}/20261112_160000/findings",   # no such run, either
                                  "/runs/Lab/20261112_140000/findings",         # not a site name
                                  "/runs/%2e%2e/20261112_140000/findings",      # not a climb
                                  f"/runs/{SITE}/2026-11-12_140000/findings"])  # not a run id
def test_the_findings_page_of_a_run_that_is_not_there_is_a_404(client, path):
    """Site and run id are checked before the disk is touched, so a URL can name neither a folder
    above the runs tree nor a run the engine could never have written."""
    assert client.get(FINDINGS_URL).status_code == 200                # there is a page to answer …
    assert client.get(path).status_code == 404, path                  # … just not for this run


# A run that finished with one scan stage failed: the findings it wrote are all it will ever write,
# so the page names the stage that failed (as the run page does) rather than hinting that the list
# is still being written. `analyse` itself finished.
PARTIAL_STAGES = {"analyse": StageState(state="done", counts={"devices": 4, "findings": 6,
                                                              "rule_errors": 0}),
                  "ports": StageState(state="failed", reason="nmap exited 2")}


def test_a_partial_run_names_its_failed_stage_not_an_in_progress_notice(tmp_path):
    """Item 4: `partial` is a finished run, so "what its analyse stage had written when this page
    was read" is wrong — what is listed is everything the rest of the run saw."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS, state="partial",
          stages=PARTIAL_STAGES)
    body = made.get(FINDINGS_URL).text
    assert "6 of 6 findings" in body                              # every card is still there
    assert "Partial run: ports failed" in body
    assert "This run is" not in body
    assert "had written when this page was read" not in body


def test_an_imported_run_shows_no_run_state_notice(tmp_path):
    """An import (item 9's `imported`) ran no stage of its own and wrote everything it has."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=FINDINGS, state="imported",
          profile="imported", stages={})
    body = made.get(FINDINGS_URL).text
    assert "6 of 6 findings" in body
    assert "This run is" not in body
    assert "Partial run" not in body


def test_a_hostile_finding_is_escaped_on_the_findings_page(tmp_path):
    """A rule's title and a device name are text — text a site owner wrote into a rules.yml and text
    a probe answered with. On a page they are words, never markup."""
    runs_root, made = build(tmp_path)
    plant(runs_root, HOSTILE_ID, devices=DEVICES, findings=HOSTILE)
    body = made.get(url_for(HOSTILE_ID)).text
    assert "192.0.2.40" in body
    assert "<script>alert(1)</script>" not in body                # the attack is text on the page,
    assert "&lt;script&gt;" in body                               # shown, and it is escaped
    assert 'onmouseover="' not in body                            # never rejoined into an attribute


def test_the_findings_page_answers_get_only(client):
    """M3 pages read; nothing here may change a run, so there is no POST to allow."""
    assert client.get(FINDINGS_URL).status_code == 200
    assert client.post(FINDINGS_URL).status_code == 405


def test_the_findings_page_links_back_to_the_run_and_its_devices(client):
    """Nothing else on the console gets you from a finding to the device behind it and back out."""
    body = client.get(FINDINGS_URL).text
    assert f'href="/runs/{SITE}/{RUN_ID}"' in body
    assert f'href="/runs/{SITE}/{RUN_ID}/hosts"' in body


def test_the_page_counts_the_files_as_they_are_now(client, tmp_path):
    """No number is remembered from the last request: a finding written after the first load is on
    the next page and in its KPI strip."""
    assert kpi_value(client.get(FINDINGS_URL).text, "critical") == 2
    path = tmp_path / "runs" / SITE / RUN_ID / "findings.json"
    block = json.loads(path.read_text(encoding="utf-8"))
    block["findings"].append({"rule": "smbv1-share", "severity": "critical",
                              "title": "SMBv1 on the share server", "action": "disable it",
                              "evidence": [], "devices": [{"id": "192.0.2.20", "name": "SRV01"}]})
    path.write_text(json.dumps(block), encoding="utf-8")
    body = client.get(FINDINGS_URL).text
    assert kpi_value(body, "critical") == 3
    assert counts_shown(body) == (len(FINDINGS) + 1, len(FINDINGS) + 1)
    assert "smbv1-share" in cards_on_page(body)
