"""The M3 findings page (Task 3): everything this run's rules made of the network, worst first.

Runs are planted the way the analyse stage writes them — `run.json`, `inventory.json` and
`findings.json` in a run folder under tmp_path, all on RFC 5737 addresses — so these tests cover
what the page promises and nothing else: the KPI strip's five counts, the order the cards are shown
in, what one card holds, how the severity filter narrows the list, what a run that found nothing
still says (including a run that wrote no `findings.json`, or one nobody can parse), and which
requests are a 404 rather than a page. No scanner runs and no socket is opened: this page reads run
files, plus — from Task 13 — the one site file `scanengine/exceptions.py` reads, planted under
tmp_path and never written back.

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
  the findings it did not have: 0;
* a card the site has excepted on EVERY device its finding names carries
  `<span class="badge accepted">accepted until DATE</span>`, an ISO date; a finding excepted on only
  some of its devices puts no badge on its card and marks the excepted device's own link with
  `· accepted until DATE` instead;
* the accepted-count line reads "N of M findings are accepted for a date; an accepted finding is
  still listed." and is there exactly once whenever the run holds an accepted finding, whatever
  severity the page is filtered to, because the count is a fact about the run;
* a site `exceptions.yml` that could not be read is listed in that same block as the malformed
  rules, under its own heading, the words "Site exception files that could not be read", and the
  block is absent for a site that has written no such file or wrote one that read cleanly.
"""
import json
import re
from datetime import date
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app.main import create_app
from scanengine.exceptions import EXCEPTIONS_FILE, NOT_PARSEABLE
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

# The M7 exception fixtures. A site's `exceptions.yml` is checked against the rule ids this site can
# fire (`app/rundata.py:130-144`: `config/rules.yml`, the site's own `rules.yml`,
# `coverage.FLEET_RULES`) and an id it does not know costs the item a problem line of its own, so
# these two findings are keyed on two of the product's OWN ids — the ids in FINDINGS above are this
# file's made-up ones. One names the printer this run found, so one item excepts every device it has;
# the other names two of them, so one item cannot cover it.
EX_RULE = "printer-on-lan"                  # config/rules.yml:104
EX_PART = "ssh-weak-algorithms"             # config/rules.yml:99
UNTIL = date(2027, 3, 31)                   # the date every badge and marker on these pages shows
UNTIL_ISO = "2027-03-31"                    # ... shown as the day the site wrote, and no other way
EXPIRED = date(2000, 1, 1)                  # a day every day these tests can run on is past
F_PRINTER = {"rule": EX_RULE, "severity": "high", "title": "Printer management answers on the LAN",
             "action": "move it onto its own VLAN", "evidence": [],
             "devices": [{"id": "192.0.2.10", "name": "printer-01.lab"}]}
F_SSH = {"rule": EX_PART, "severity": "medium", "title": "SSH offers a weak algorithm",
         "action": "rewrite the algorithm list", "evidence": [],
         "devices": [{"id": "192.0.2.20", "name": "SRV01"}, {"id": "192.0.2.5", "name": "DC01"}]}
EX_FINDINGS = FINDINGS + [F_PRINTER, F_SSH]     # the run's six, plus this site's two signed-off ones
EX_TOTAL = len(EX_FINDINGS)
EX_ORDER = ["smb-v1", "rdp-on-vault", "no-agent", "printer-on-lan", "smb-signing",
            "ssh-weak-algorithms", "tls-old", "http-title"]          # the eight, worst first
EX_COUNTS = {"critical": 2, "high": 2, "medium": 2, "low": 1, "info": 1}
EXCEPTION_HEAD = "Site exception files that could not be read"
ACCEPTED_LINE = (f"1 of {len(EX_FINDINGS)} findings are accepted for a date; an accepted finding is "
                 f"still listed.")                     # the one line a non-zero count buys
BAD_FILE = "exceptions: [oops\n"            # a file no document can be read out of
BAD_LINE = f"{EXCEPTIONS_FILE}: {NOT_PARSEABLE}"        # named by file name, never by path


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


# --- the site's own exceptions --------------------------------------------------------------------

def sites_root_of(runs_root):
    """The sites tree `build` made beside that runs tree, for a test that has only the runs one."""
    return runs_root.parent / "sites"


def plant_exceptions(sites_root: Path, *items, text: str | None = None,
                     site: str = SITE) -> Path:
    """sites_root/<site>/exceptions.yml holding these items — or exactly this text, to plant a file
    that will not read — and the site folder back, the way `tests/test_rundata.py:144-153` does.
    Nothing else is written: a site folder with no `site.yml` and no `rules.yml` is still where this
    site's exceptions live."""
    site_dir = sites_root / site
    site_dir.mkdir(parents=True, exist_ok=True)
    body = text if text is not None else yaml.safe_dump({"exceptions": list(items)})
    (site_dir / EXCEPTIONS_FILE).write_text(body, encoding="utf-8")
    return site_dir


def ex_item(device: str, rule: str = EX_RULE, *, expires: date = UNTIL,
            decision: str = "accepted-risk") -> dict:
    """One exception item as a site writes it — signed, reasoned, dated — for one device of one rule,
    the same item `tests/test_exceptions.py:36-42` and `tests/test_rundata.py:156-163` build."""
    return {"rule": rule, "device": device, "decision": decision,
            "reason": "The owner accepts it: a box with nothing on it worth losing",
            "approver": "A. Reviewer", "expires": expires}


def exceptions_client(tmp_path, *items, text: str | None = None, findings=EX_FINDINGS,
                      rule_errors=()):
    """A client over the eight-finding run plus this site's `exceptions.yml` holding these items — or
    exactly this text, to plant a file that will not read. The eight findings stand in for a real
    run's: the page must annotate two cards out of eight and leave the other six alone."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=findings, rule_errors=rule_errors)
    plant_exceptions(sites_root_of(runs_root), *items, text=text)
    return made


def accepted_badges(html: str) -> list[str]:
    """The text of every accepted-exception badge in this markup. The hook is the one the brief
    fixes, `<span class="badge accepted">accepted until DATE</span>`, so a test reads the date the
    page gives and nothing around it."""
    return [visible(m.group(1)) for m in re.finditer(
        r'<span\b[^>]*\bclass="badge accepted"[^>]*>(.*?)</span>', html, re.S)]


def accepted_lines(body: str) -> list[str]:
    """Every accepted-count line on the page, its markup gone and its whitespace folded, so a test
    reads the sentence rather than the element holding it — and more than one is a page saying the
    same quiet thing twice."""
    return re.findall(r"\d+ of \d+ findings are accepted for a date;[^.]*\.",
                      re.sub(r"\s+", " ", visible(body)))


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


# --- the weak-key note ----------------------------------------------------------------------------
# A finding may carry `key_note` (scanengine/certs.py builds it for tls-cert-weak-key): the words the
# report prints as "Key: ..." in its Where cell. The console card shows the same words, escaped like
# every other finding string, and a finding without one shows no key line at all.

KEY_NOTE = "RSA key of 1024 bits; 2048 bits is the current minimum"
F_WEAK_KEY = {"rule": "tls-cert-weak-key", "severity": "low",
              "title": "A service showed a certificate with a weak key",
              "action": "Replace it with a stronger key, then scan again to confirm.",
              "where": "192.0.2.10:3389", "key_note": KEY_NOTE, "evidence": [],
              "devices": [{"id": "192.0.2.10", "name": "printer-01.lab"}]}


def key_note_client(tmp_path, *findings):
    """A client over one run holding these findings, so a key-note test plants exactly what it reads."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=list(findings))
    return made


def test_a_finding_with_a_key_note_shows_it_on_its_card(tmp_path):
    """The same words the scan report prints after "Key:", on the console card of the finding that
    carries them, so the two views of one run say the same thing about the key."""
    card = card_html(key_note_client(tmp_path, F_WEAK_KEY).get(FINDINGS_URL).text, "tls-cert-weak-key")
    assert f"Key: {KEY_NOTE}" in visible(card)


def test_a_finding_without_a_key_note_shows_no_key_line(tmp_path):
    """Most findings have no key note; the card shows nothing extra for them: no label, no blank line."""
    body = key_note_client(tmp_path, F_SMBV1).get(FINDINGS_URL).text
    card = card_html(body, "smb-v1")
    assert "SMBv1 still answers" in visible(card)             # the card is there
    assert "Key:" not in visible(body)                        # and no key line on this card


def test_a_key_note_with_html_special_characters_is_escaped(tmp_path):
    """key_note is a run-file string like the title and action: the template escapes it, so a
    key note can never carry markup onto the page (Jinja autoescape, as for every other field)."""
    hostile = '<script>alert(1)</script> & "rsa" \'1024\''
    finding = dict(F_WEAK_KEY, key_note=hostile)
    card = card_html(key_note_client(tmp_path, finding).get(FINDINGS_URL).text, "tls-cert-weak-key")
    assert hostile not in card
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in card
    assert "&amp;" in card and "&#34;" in card and "&#39;" in card


@pytest.mark.parametrize("shape", [None, ["RSA key of 1024 bits"], 1024, {"bits": 1024}],
                         ids=["null", "list", "int", "dict"])
def test_a_key_note_that_is_not_a_string_prints_nothing(tmp_path, shape):
    """findings.json is a file, not a promise: a hand-edited key_note of the wrong type is dropped by
    _text, exactly like a null or non-string title, so the card prints no key line rather than a
    Python repr of a list/dict."""
    finding = dict(F_WEAK_KEY, key_note=shape)
    body = key_note_client(tmp_path, finding).get(FINDINGS_URL).text
    assert "A service showed a certificate with a weak key" in visible(card_html(body, "tls-cert-weak-key"))
    assert "Key:" not in visible(body)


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


# --- M7, Task 13: what the site has accepted, on the card and nowhere else -------------------------
#
# An exception annotates (`app/rundata.py:245-265`): the finding keeps its card, its badge, its
# action, its place in the order and its severity count, and the only thing the site's file buys is
# the date the acceptance runs to, printed as the date and not as a word about how far off it is.

@pytest.mark.parametrize("decision", ["accepted-risk", "false-positive"])
def test_a_finding_excepted_on_every_device_keeps_its_card_and_says_until_when(tmp_path, decision):
    """Every device the finding names is excepted and in date, so the card says so — and it is still
    the card it was, badged, titled, with its action, its device link and its place in the order.
    Both decisions read the same way to someone working down the page: what matters is the date."""
    body = exceptions_client(tmp_path, ex_item("192.0.2.10", decision=decision)).get(
        FINDINGS_URL).text
    card = card_html(body, EX_RULE)
    assert accepted_badges(card) == [f"accepted until {UNTIL_ISO}"]  # one badge, holding a date
    assert re.fullmatch(r"accepted until \d{4}-\d{2}-\d{2}", accepted_badges(card)[0])
    assert f'sev-{F_PRINTER["severity"]}' in card                    # badged, as every card is
    words = visible(card)
    for text in (F_PRINTER["title"], F_PRINTER["action"], EX_RULE, "printer-01.lab",
                 f"accepted until {UNTIL_ISO}"):
        assert text in words, f"{text} is missing from the card"
    assert cards_on_page(body) == EX_ORDER                 # all eight cards, in the order they were
    assert counts_shown(body) == (EX_TOTAL, EX_TOTAL)      # nothing filtered, nothing deleted
    assert accepted_lines(body) == [ACCEPTED_LINE]         # said once, and it counts the run
    assert block_start(body, "rule-errors") is None        # a file that read cleanly says nothing


def test_an_accepted_finding_adds_no_cell_to_the_strip_and_still_counts_as_its_severity(tmp_path):
    """No new KPI tile: the strip keeps exactly its five severities, and an accepted finding is
    counted under its own severity as well as in the accepted line — an exception annotates a
    finding, it does not move it out of the run."""
    body = exceptions_client(tmp_path, ex_item("192.0.2.10")).get(FINDINGS_URL).text
    values = kpi_values(body)
    assert set(values) == set(SEVERITIES) and len(values) == len(SEVERITIES)
    for severity in SEVERITIES:
        assert kpi_value(body, severity) == EX_COUNTS[severity], severity


def test_the_accepted_line_is_the_runs_own_count_however_the_page_is_filtered(tmp_path):
    """`accepted_count` comes from the run's KPIs, like the five cells beside it: it is a fact about
    the run and not about the filter someone applied, so a page of criticals still says one of this
    run's findings is accepted — the card that says so is simply not on show here."""
    made = exceptions_client(tmp_path, ex_item("192.0.2.10"))
    whole, filtered = made.get(FINDINGS_URL).text, made.get(
        FINDINGS_URL, params={"severity": "critical"}).text
    assert accepted_lines(filtered) == accepted_lines(whole)     # the same sentence either way
    assert accepted_badges(filtered) == []                       # its own card is filtered away,
    assert cards_on_page(filtered) == ["smb-v1", "rdp-on-vault"]  # and only that card's badge


def test_a_finding_excepted_on_one_device_only_marks_that_device_and_no_card(tmp_path):
    """Some but not all (`app/rundata.py:245-265`): that is not an acceptance, so no badge goes on
    the card, the date rides on the link of the device the site did except, and the count line stays
    away: half a run signed off is not one finding accepted."""
    body = exceptions_client(tmp_path, ex_item("192.0.2.20", EX_PART)).get(FINDINGS_URL).text
    card = card_html(body, EX_PART)
    assert accepted_badges(body) == []                                   # no badge, on any card
    assert "sev-medium" in card                                          # the card is still a card
    assert "rewrite the algorithm list" in visible(card)                 # with its own action
    marked = visible(device_link_text(card, "192.0.2.20"))
    assert "SRV01" in marked                                             # the name is still the name
    assert re.search(r"·\s*accepted until 2027-03-31", marked), marked    # the marker, in its link
    assert "accepted until" not in visible(device_link_text(card, "192.0.2.5"))
    assert accepted_lines(body) == []                                    # a partial counts as none
    assert cards_on_page(body) == EX_ORDER                               # both cards, same order
    assert block_start(body, "rule-errors") is None


def test_an_expired_exception_prints_nowhere(tmp_path):
    """`expires >= today` (`scanengine/exceptions.py:124-135`): the morning after the date a site
    wrote, its findings are findings again — no badge, no device marker, no count line, and no
    mention of the file that used to cover them, because an expired item is no problem with it."""
    body = exceptions_client(tmp_path, ex_item("192.0.2.10", expires=EXPIRED),
                             ex_item("192.0.2.20", EX_PART, expires=EXPIRED),
                             ex_item("192.0.2.5", EX_PART, expires=EXPIRED)).get(FINDINGS_URL).text
    assert accepted_badges(body) == [] and accepted_lines(body) == []
    assert "accepted until" not in visible(body)
    assert cards_on_page(body) == EX_ORDER
    assert counts_shown(body) == (EX_TOTAL, EX_TOTAL)
    for severity in SEVERITIES:
        assert kpi_value(body, severity) == EX_COUNTS[severity], severity
    assert block_start(body, "rule-errors") is None


def test_a_site_with_no_exceptions_file_changes_no_byte_of_the_page(tmp_path):
    """No sites tree to ask — every caller that names no `sites_root` (`app/rundata.py:147-154`
    reads exceptions out of a file only when the file is there), and every site that has not written
    one yet — renders this page byte for byte as it did before exceptions existed. An empty line of
    its own would be a change on every run of every site. One client, because the form token is per
    app."""
    runs_root, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=DEVICES, findings=EX_FINDINGS)
    no_tree = made.get(FINDINGS_URL).text                        # no site folder in the tree at all
    (sites_root_of(runs_root) / SITE).mkdir(parents=True)        # the site folder, still no file
    body = made.get(FINDINGS_URL).text
    assert body == no_tree
    assert accepted_lines(body) == [] and accepted_badges(body) == []
    assert "accepted until" not in body
    assert block_start(body, "rule-errors") is None
    assert counts_shown(body) == (EX_TOTAL, EX_TOTAL)


def test_a_site_file_that_will_not_read_is_listed_and_changes_no_count(tmp_path):
    """A site's half-written `exceptions.yml` is not this run's unreadable `findings.json`
    (`app/rundata.py:71-91`): it gets one line under its own heading, below the cards, and it says
    nothing about the run's numbers, which are the run's own."""
    body = exceptions_client(tmp_path, text=BAD_FILE).get(FINDINGS_URL).text
    block = block_html(body, "rule-errors")
    assert re.search(EXCEPTION_HEAD, block, re.I)
    assert BAD_LINE in block                                     # the file's own words, named by name
    assert accepted_lines(body) == [] and accepted_badges(body) == []
    assert cards_on_page(body) == EX_ORDER                       # nothing annotated, nothing lost
    assert counts_shown(body) == (EX_TOTAL, EX_TOTAL)
    for severity in SEVERITIES:
        assert kpi_value(body, severity) == EX_COUNTS[severity], severity
    cards = [m.start() for m in re.finditer(r'\bdata-rule="', body)]
    assert cards and max(cards) < block_start(body, "rule-errors")     # at the bottom, after the cards


def test_the_sites_lines_and_the_rules_lines_keep_their_own_lists(tmp_path):
    """Both kinds of "this did not read" on one page: the rules the engine skipped keep their own
    heading and their own list, the site's exception files get their own beside them, and no line
    lands in the other's list."""
    body = exceptions_client(tmp_path, text=BAD_FILE, rule_errors=RULE_ERRORS).get(
        FINDINGS_URL).text
    block = block_html(body, "rule-errors")
    assert re.search(r"rules skipped because they are malformed", block, re.I)
    assert re.search(EXCEPTION_HEAD, block, re.I)
    for line in RULE_ERRORS:
        assert line in block                                     # the engine's own words, unedited
    head = block.lower().index(EXCEPTION_HEAD.lower())
    assert block.index(BAD_LINE) > head                          # the site's line, under its heading …
    assert all(line not in block[head:block.index(BAD_LINE)] for line in RULE_ERRORS)
    assert counts_shown(body) == (EX_TOTAL, EX_TOTAL)            # … and neither list is a count


@pytest.mark.parametrize("path", [f"/runs/{SITE}/20261112_160000/findings",   # no such run, either
                                  "/runs/Lab/20261112_140000/findings",         # not a site name
                                  "/runs/%2e%2e/20261112_140000/findings",      # not a climb
                                  f"/runs/{SITE}/2026-11-12_140000/findings"])  # not a run id
def test_a_sites_exceptions_file_changes_nothing_about_the_404s(tmp_path, path):
    """The site's file annotates a run this page found: it invents no run, rescues no name that
    cannot be one, and the run folder is still the only thing that makes a page."""
    made = exceptions_client(tmp_path, ex_item("192.0.2.10"))
    assert made.get(FINDINGS_URL).status_code == 200                # there is a page to answer …
    assert made.get(path).status_code == 404, path                  # … just not for this run
