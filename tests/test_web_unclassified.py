"""The unclassified-device page (M7 Task 18): the devices this run gave no role to, and what a
person could write for each of them.

Runs are planted the way the analyse stage writes them — `run.json`, `inventory.json` and
`findings.json` in a run folder under tmp_path, all on RFC 5737 addresses — so these tests cover what
the page promises and nothing else: which devices it lists, what one device's row says, which
suggestions it offers beside it, which two files it names as the ones to edit, what a run with
nothing unclassified says, and which requests are a 404 rather than a page. No scanner runs, no
socket is opened, and nothing is written back: the page reads this run's own `inventory.json` through
`app/rundata.py`, so it cannot disagree with the hosts table built from the same file, and the
suggestions are `scanengine/unclassified.py`'s own — deterministic, code-free, naming no role the
layers it is handed do not already contain. That is why the last test here is the loop closing: a
person pastes a block into the site's own `rules.yml`, the run is rebuilt, the device gains a role
and the page empties, with no product file touched.

Hooks the template has to expose, because a test can only check what it can point at (the same kind
of hook `id="history"` is on a device's page):

* a device's block is the part of the page from the element carrying `data-device="<device id>"` to
  the next one, so a word inside it can only mean this device. It links to that device's own page at
  `/runs/SITE/RUN/hosts/ID` and holds its other addresses, its hardware addresses, its vendor, every
  name this run has for it, and one row per open port giving the port, its protocol, the service and
  the product string;
* a device's suggestion block is the part of the page from the element carrying
  `data-suggestions="<device id>"` to the next one: that device's own suggestions, most specific
  answer first, each with the role it offers, the `evidence` and the `because`, and the lines a
  person pastes — `- role: <role>` and the `when:` mapping, as `unclassified.site_rule_stub` prints
  them — so what the page shows is what parses;
* below the rows, two lines naming the files that answer an unknown: `sites/lab/rules.yml` and
  `sites/lab/scope.fragile`;
* a run whose every device has a role holds the sentence `No device is unclassified in this run.`
  and no `<table>` at all;
* the row of run links (`run_links` in base.html) carries an entry labelled `Unknowns` pointing at
  this page, and on this page that entry is `<span class="label">Unknowns</span>`, not a link, as
  every other page's own entry is. The sidebar keeps its three entries: this page is reached from a
  run, not from the workspace.
"""
import json
import re
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app.main import create_app
from scanengine import rules, unclassified
from scanengine.run import RunState, StageState

REPO = Path(__file__).resolve().parents[1]
PRODUCT_RULES = REPO / "config" / "rules.yml"    # the shipped layer every suggestion is read from

SITE = "lab"
RANGE = "192.0.2.0/29"
PROFILE = "standard"
RUN_ID = "20261112_140000"                  # the run with the one device nothing recognised
EMPTY_ID = "20261111_100000"                # a run whose every device has a role
BROKEN_ID = "20261110_140000"               # a run whose run.json nobody can read
STARTED = "2026-11-12T13:58:00+05:30"
FINISHED = "2026-11-12T14:05:00+05:30"
UNCLASSIFIED_URL = f"/runs/{SITE}/{RUN_ID}/unclassified"
EMPTY_SENTENCE = "No device is unclassified in this run."
RULES_FILE = f"sites/{SITE}/rules.yml"      # the two files the page names, the edit and the excuse
FRAGILE_FILE = f"sites/{SITE}/scope.fragile"

SCOPE_FILES = {"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.250/32\n",
               "scope.fragile": "192.0.2.50/32\n"}

# The one device this run gave no role to. 554 is the port the shipped rules call a camera
# (config/rules.yml:22-23), so the page offers `camera`; 8081 (as 443 did before NEXT 344 named it in the esxi-host rule) belongs to no shipped role at all, so
# the page says that too rather than inventing one. Its vendor carries markup, because a vendor
# string is text a tool parsed and a page shows it as text.
UNKNOWN_CAM = {"id": "192.0.2.30", "ips": ["192.0.2.30", "192.0.2.31"],
               "macs": ["aa:00:00:00:00:1e"], "vendor": "Nexus <b>Security</b> Gateway",
               "names": {"netbios": "HOST-17", "rdp": None, "tls": ["host-17.lab"]},
               "ports": [{"port": 8081, "proto": "tcp", "service": "https", "product": "nginx"},
                         {"port": 554, "proto": "tcp", "service": "rtsp", "product": ""}],
               "smb_signing": None, "wazuh": None, "wazuh_checked": True, "web": [],
               "fragile": False, "role": "unknown", "evidence": []}
# Two devices the rules did label: neither may show up on a page about the devices they are not.
SERVER = {"id": "192.0.2.20", "ips": ["192.0.2.20"], "macs": [], "vendor": "",
          "names": {"netbios": "SRV01", "rdp": None, "tls": []},
          "ports": [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH 8.9"}],
          "smb_signing": "required", "wazuh": None, "wazuh_checked": True, "web": [],
          "fragile": False, "role": "server", "evidence": []}
PRINTER = {"id": "192.0.2.10", "ips": ["192.0.2.10"], "macs": ["aa:00:00:00:00:0a"],
           "vendor": "Apple, Inc.", "names": {"netbios": None, "rdp": None,
                                              "tls": ["printer-01.lab"]},
           "ports": [{"port": 631, "proto": "tcp", "service": "ipp", "product": "CUPS 2.4"}],
           "smb_signing": None, "wazuh": None, "wazuh_checked": True, "web": [],
           "fragile": False, "role": "printer", "evidence": []}
DEVICES = [SERVER, PRINTER, UNKNOWN_CAM]
NO_UNKNOWNS = [SERVER, PRINTER]

# Three of the domain-controller's four ports answered and 445 did not, so the shipped rules left it
# unclassified (config/rules.yml:12-13) and the page offers the rule it is one port short of. Its
# role is the null spelling of "no role", which the same rule reads the same way.
NEAR_MISS = {"id": "192.0.2.40", "ips": ["192.0.2.40"], "macs": ["aa:00:00:00:00:28"],
             "vendor": "", "names": {"netbios": None, "rdp": None, "tls": []},
             "ports": [{"port": port, "proto": "tcp", "service": service, "product": ""}
                       for port, service in ((53, "domain"), (88, "kerberos-sec"),
                                             (389, "ldap"))],
             "smb_signing": None, "wazuh": None, "wazuh_checked": True, "web": [],
             "fragile": False, "role": None, "evidence": []}


def no_launch(argv, log_path, env):
    """The manager's launcher: this page launches nothing, so nothing may call it."""
    raise AssertionError(f"the unclassified page started something: {argv}")


def build(tmp_path):
    """A runs root to plant into, a sites root for the site's own files, and a client over an app
    with nothing planted yet."""
    runs_root = tmp_path / "runs"
    (runs_root / SITE).mkdir(parents=True, exist_ok=True)
    sites_root = tmp_path / "sites"
    sites_root.mkdir(exist_ok=True)
    app = create_app(runs_root, sites_root, launcher=no_launch)
    return runs_root, sites_root, TestClient(app, base_url="http://127.0.0.1:8765")


def make_site(sites_root: Path) -> Path:
    """The site folder the paste goes into: a site.yml the console can load and the three scope
    files, under tmp_path — this repo's `sites/` is never opened by these tests."""
    d = sites_root / SITE
    d.mkdir(parents=True)
    cfg = {"name": SITE, "display_name": "Lab Org", "timezone": "Asia/Kolkata",
           "siem": {"type": "wazuh", "host": "192.0.2.5", "credential_file": "~/wazuh-cred"},
           "nuclei_templates": str(Path.home() / "nuclei-templates"),
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in SCOPE_FILES.items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


def plant(runs_root, run_id, *, devices, run_json=None):
    """One finished run as analyse leaves it: run.json, `inventory.json`, `findings.json`.
    `run_json` replaces run.json's body, so a test can plant an unreadable one."""
    run_dir = runs_root / SITE / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    RunState(id=run_id, range=RANGE, profile=PROFILE, started=STARTED, scanner_ip="192.0.2.6",
             privileged=False,
             stages={"analyse": StageState(state="done", counts={"devices": len(devices),
                                                                 "findings": 0,
                                                                 "rule_errors": 0})},
             state="done", finished=FINISHED, site=SITE).save(run_dir)
    if run_json is not None:
        (run_dir / "run.json").write_text(run_json, encoding="utf-8")
    (run_dir / "inventory.json").write_text(json.dumps(devices), encoding="utf-8")
    (run_dir / "findings.json").write_text(
        json.dumps({"findings": [], "rule_errors": []}), encoding="utf-8")
    return run_dir


@pytest.fixture
def client(tmp_path):
    """A client over two runs of one site: the standard three devices, one of them unlabelled, and
    a run whose every device carries a role."""
    runs_root, sites_root, made = build(tmp_path)
    make_site(sites_root)
    plant(runs_root, RUN_ID, devices=DEVICES)
    plant(runs_root, EMPTY_ID, devices=NO_UNKNOWNS)
    return made


def marked_slice(body: str, attribute: str, device_id: str) -> str:
    """One device's own text between two markers of the same kind — its own, and up to the next
    device's or the end of the page — so a word in the slice can only be about this device."""
    marker = f'{attribute}="'
    for part in body.split(marker)[1:]:
        if part.startswith(f'{device_id}"'):
            return part
    raise AssertionError(f'nothing on the page carries {attribute}="{device_id}"')


def device_slice(body: str, device_id: str) -> str:
    """One device's row: where it answers, what it is called, what is open on it."""
    return marked_slice(body, "data-device", device_id)


def suggestion_slice(body: str, device_id: str) -> str:
    """One device's suggestions, and the lines a person can paste for it."""
    return marked_slice(body, "data-suggestions", device_id)


def rebuild(sites_root: Path, run_dir: Path) -> None:
    """`scan rebuild`, as far as this page is concerned: the roles re-assigned off the product layer
    with this site's own on top, exactly as `scanengine/analyse.py:58` does it, and the inventory
    rewritten. Nothing else in the run folder changes, and no product file is opened for writing."""
    path = run_dir / "inventory.json"
    devices = json.loads(path.read_text(encoding="utf-8"))
    own = sites_root / SITE / "rules.yml"
    rules.assign_roles(devices, rules.load_layers(PRODUCT_RULES, own).roles)
    path.write_text(json.dumps(devices), encoding="utf-8")


# --- the page -------------------------------------------------------------------------------------

def test_the_page_lists_the_unclassified_device_with_its_ports_and_its_suggestion(client):
    """One row per device nothing recognised: how to reach it, how to spot it on the LAN, and what
    answered on it — the same words the device's own page uses, from the same inventory."""
    resp = client.get(UNCLASSIFIED_URL)
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    body = resp.text
    block = device_slice(body, "192.0.2.30")
    assert f'href="/runs/{SITE}/{RUN_ID}/hosts/192.0.2.30"' in block     # to the device itself
    assert "192.0.2.31" in block                                         # its other address
    assert "aa:00:00:00:00:1e" in block                                  # its hardware address
    assert "Nexus" in block and "HOST-17" in block                       # vendor, and its name
    assert "8081" in block and "tcp" in block                             # port, protocol, service
    assert "https" in block and "nginx" in block                         # and what answers on it
    assert "554" in block and "rtsp" in block                            # the other open port
    assert "192.0.2.20" not in body and "192.0.2.10" not in body         # the two that have roles
    assert "<b>Security</b>" not in body                             # a vendor string is shown as
    assert "&lt;b&gt;Security&lt;/b&gt;" in body                     # text, never as markup


def test_the_page_offers_the_shipped_camera_rule_and_names_the_port_no_rule_explains(client):
    """The suggestion block is this run's own `suggest` output, most specific answer first, with the
    lines a person pastes shown as they parse: the shipped `camera` rule for 554, then 8081, which
    no role in either layer mentions, asked about instead of being given a role of its own."""
    body = client.get(UNCLASSIFIED_URL).text
    offers = suggestion_slice(body, "192.0.2.30")
    assert "camera" in offers
    assert "- role: camera" in offers and "ports_any: [554]" in offers  # paste-ready, as it parses
    assert "554" in offers and "8081" in offers                         # both ports, by number
    assert offers.index("- role: camera") < offers.index("- role: unknown")   # near miss first


def test_the_page_names_the_two_files_that_answer_an_unknown(client):
    """A page about devices nobody recognised is only useful if it says which two files a person can
    change: the site's own `rules.yml`, and `scope.fragile` for a host that must not be probed."""
    body = client.get(UNCLASSIFIED_URL).text
    assert RULES_FILE in body and FRAGILE_FILE in body
    assert f"sites/{SITE}/" in body                       # this site's, not a path in the abstract
    assert body.index(RULES_FILE) < body.index(FRAGILE_FILE)   # the edit first, the excuse second


def test_a_run_with_nothing_unclassified_says_so_and_shows_no_table(client):
    """Every device labelled is the good answer, and it is said once: no empty table, no headings
    over nothing, and no suggestion block left hanging under it."""
    resp = client.get(f"/runs/{SITE}/{EMPTY_ID}/unclassified")
    assert resp.status_code == 200
    body = resp.text
    assert EMPTY_SENTENCE in body
    assert "<table" not in body
    assert "data-device=" not in body and "data-suggestions=" not in body


# --- what is not there ----------------------------------------------------------------------------

@pytest.mark.parametrize("path", [
    f"/runs/{SITE}/20261112_160000/unclassified",       # a run this console never recorded
    f"/runs/Lab/{RUN_ID}/unclassified",                 # not a site name, whatever the run id says
    f"/runs/%2e%2e/{RUN_ID}/unclassified",              # not a climb out of the runs tree
    f"/runs/{SITE}/2026-11-12_140000/unclassified",     # not a run id the engine could have written
])
def test_the_route_404s_for_a_run_or_a_name_that_cannot_be_one(client, path):
    """Checked before the disk is touched, exactly as the findings page does it
    (app/web_findings.py:42-46), so a URL can name neither a folder above the runs tree nor a run
    the engine never wrote."""
    assert client.get(UNCLASSIFIED_URL).status_code == 200    # there is a page at this path …
    assert client.get(path).status_code == 404


def test_the_page_of_a_run_whose_run_json_cannot_be_read_is_a_404(tmp_path):
    """A half-written run.json is not a run with nothing unclassified in it: the page cannot say
    anything about a run it cannot read, so it says nothing, at 404."""
    runs_root, _sites, made = build(tmp_path)
    plant(runs_root, BROKEN_ID, devices=DEVICES, run_json="{ truncated")
    assert made.get(f"/runs/{SITE}/{BROKEN_ID}/unclassified").status_code == 404


# --- reached from every other page of the run ------------------------------------------------------

def test_the_page_names_its_own_run_link_as_a_label(client):
    """The row of run links is the same wherever you are on one of them, and the page you are on is
    named rather than linked — so `Unknowns` stands in that row as this page's own label."""
    body = client.get(UNCLASSIFIED_URL).text
    assert '<span class="label">Unknowns</span>' in body
    assert f'href="{UNCLASSIFIED_URL}"' not in body              # not a link to the page you are on
    for other in (f"/runs/{SITE}/{RUN_ID}", f"/runs/{SITE}/{RUN_ID}/hosts",
                  f"/runs/{SITE}/{RUN_ID}/findings"):
        assert f'href="{other}"' in body, f"no way back to {other}"


def test_the_sidebar_keeps_its_three_entries(client):
    """An unknowns page belongs to a run, so it is reached from a run's own row of links and not
    from the workspace: the sidebar is what it has always been, three entries, plus the new console's
    preview (P1, UI-MOVE)."""
    nav = re.search(r'<nav id="nav".*?</nav>', client.get(UNCLASSIFIED_URL).text, re.S).group(0)
    assert nav.count("<a ") == 4
    assert "Unknowns" not in nav


# --- the loop closes -------------------------------------------------------------------------------

def test_a_device_that_gains_a_role_after_a_rules_yml_paste_leaves_the_page(tmp_path):
    """The whole point of the page: a suggestion, pasted into the SITE's own `rules.yml` with the
    port this run never saw dropped, then a `scan rebuild`, and the device has a role — so this page
    has nothing left to say about it and the hosts table calls it what the site now says it is. The
    product's own `config/rules.yml` is not touched, and the run folder gains no file."""
    runs_root, sites_root, made = build(tmp_path)
    site_dir = make_site(sites_root)
    run_dir = plant(runs_root, RUN_ID, devices=[SERVER, NEAR_MISS])
    before = sorted(p.name for p in run_dir.iterdir())
    product_rules = PRODUCT_RULES.read_bytes()

    offers = suggestion_slice(made.get(UNCLASSIFIED_URL).text, "192.0.2.40")
    assert "domain-controller" in offers                         # the rule it is one port short of
    assert "445" in offers                                       # named as the port not seen
    assert unclassified.suggest(NEAR_MISS, rules.load(PRODUCT_RULES).roles)[0]["role"] == \
        "domain-controller"                            # the page's own source, read the same way

    site_dir.joinpath("rules.yml").write_text(
        "roles:\n"
        "- role: domain-controller\n"
        "  when: { ports_all: [53, 88, 389] }\n", encoding="utf-8")
    assert rules.load(site_dir / "rules.yml").errors == []       # a person can paste this as it is
    rebuild(sites_root, run_dir)

    body = made.get(UNCLASSIFIED_URL).text
    assert EMPTY_SENTENCE in body                                # nothing unclassified left to show
    assert "<table" not in body and "192.0.2.40" not in body
    hosts = made.get(f"/runs/{SITE}/{RUN_ID}/hosts").text
    assert "domain-controller" in hosts                     # the same inventory, the same answer
    assert PRODUCT_RULES.read_bytes() == product_rules           # no product file was touched
    assert sorted(p.name for p in run_dir.iterdir()) == before   # and the run folder gained nothing
