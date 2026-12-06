"""NEXT 319 (pen 1 Dec, from reviews 7307158a / 81987ce0): the remaining places a role reads as its raw id. RFC 5737 only.

F: the analyst pages (hosts.html table + role filter's option text, host.html lede + Role row) say the role in words (report_main
role_word, the twin of feed.js roleWords); every filter value, count and URL keeps the id. B: the map's search matches the raw role id
as well as the words. H: a run of separators reads as one space on both twins, so "linux--server" takes the "(site role)" marker."""
import json
import pytest
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import test_web_hosts as wh                                            # noqa: E402
from node_timeout import NODE_TIMEOUT                                   # noqa: E402
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node     # noqa: E402
from scanengine import report_main                                     # noqa: E402

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
SITE_ROLE = {"id": "192.0.2.90", "ips": ["192.0.2.90"], "mac": None, "vendor": None, "names": {"netbios": None, "rdp": None, "tls": []},
             "ports": [], "fragile": False, "role": "linux-server", "evidence": [], "wazuh": None}


def _client(tmp_path):
    runs_root, client = wh.build(tmp_path)
    wh.plant(runs_root, wh.RUN_ID, devices=[*wh.DEVICES, SITE_ROLE], findings=wh.FINDINGS)
    return client


# --- F --------------------------------------------------------------------------------------------------------------------------

def test_the_hosts_table_says_each_role_in_words(tmp_path):
    body = _client(tmp_path).get(wh.HOSTS_URL).text
    assert re.search(r"<td>\s*Linux server \(site role\)\s*</td>", wh.row_html(body, "192.0.2.90"))
    assert re.search(r"<td>\s*Printer\s*</td>", wh.row_html(body, "192.0.2.10"))
    assert re.search(r"<td>\s*Not identified yet\s*</td>", wh.row_html(body, "192.0.2.30"))
    assert not re.search(r"<td>\s*(linux-server|printer|unknown)\s*</td>", body)


def test_the_role_filter_keeps_ids_as_values_and_shows_words(tmp_path):
    client = _client(tmp_path)
    roles = wh.select_html(client.get(wh.HOSTS_URL).text, "role")
    assert re.search(r'<option value="linux-server"\s*>\s*Linux server \(site role\)\s*</option>', roles)
    assert re.search(r'<option value="unknown"\s*>\s*Not identified yet\s*</option>', roles)
    body = client.get(wh.HOSTS_URL, params={"role": "linux-server"}).text
    assert "/hosts/192.0.2.90" in body and "/hosts/192.0.2.10" not in body          # the filter still reads the id


def test_the_device_page_says_the_role_in_words(tmp_path):
    body = _client(tmp_path).get(f"{wh.HOSTS_URL}/192.0.2.90").text
    assert re.search(r'<p class="lede">\s*Linux server \(site role\)', body)
    assert re.search(r"<dt>Role</dt><dd>Linux server \(site role\)</dd>", body)
    assert "linux-server" not in re.sub(r'href="[^"]*"', "", body)


# --- B --------------------------------------------------------------------------------------------------------------------------

def _map_words(roles):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    js = (UI / "pages" / "map.js").read_text()
    line = next(x for x in js.splitlines() if x.lstrip().startswith("const hay = (v) =>"))
    events = [{"type": "device", "id": f"192.0.2.{50 + i}", "t": 1, "record": {"id": f"192.0.2.{50 + i}", "role": r}}
              for i, r in enumerate(roles)]
    path, env = NODE
    src = f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const {{ createFeed }} = await import({json.dumps((UI / "feed.js").as_uri())});
const M = await import({json.dumps((UI / "model.js").as_uri())});
{line}
const f = createFeed({{ snapshot: {{ events: {json.dumps(events)} }} }});
console.log(JSON.stringify([...f.state.devices.values()].map(hay)));"""
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_the_map_search_finds_a_site_role_by_its_id_and_its_words():
    site, linux, unknown = _map_words(["linux-server", "linux", "unknown"])
    assert "linux-server" in site and "linux server (site role)" in site
    assert "linux server" in linux and "linux-server" not in linux
    assert "not identified yet" in unknown and "unknown" not in unknown            # 'unknown' is a key, not a word to search


# --- H --------------------------------------------------------------------------------------------------------------------------

RUNS = ["linux--server", "linux-_server", "network--equipment", "not--identified--yet", "a__b--c", "linux-server--"]


def test_a_run_of_separators_reads_as_one_space():
    assert report_main.role_word("linux--server") == "Linux server (site role)"
    assert report_main.role_word("network--equipment") == "Network equipment (site role)"
    assert report_main.role_word("a__b--c") == "A b c"


@needs_node
def test_the_console_reads_a_run_the_same_way():
    from test_uip_a3_one_stop_source_node import _node
    out = _node(f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
(async () => {{ const f = await import({json.dumps((UI / "feed.js").as_uri())});
console.log(JSON.stringify({json.dumps(RUNS)}.map(f.roleWords))); }})();""")
    assert out == [report_main.role_word(r) for r in RUNS]


def test_the_role_filter_lists_its_options_by_their_words(tmp_path):
    """Review 9f8e272a NIT-1 (pen 1 Dec yes): the options read as words, so they are in the order of their words."""
    runs_root, client = wh.build(tmp_path)
    extra = [{**SITE_ROLE, "id": f"192.0.2.{91 + i}", "ips": [f"192.0.2.{91 + i}"], "role": r}
             for i, r in enumerate(["access-point", "camera", "zz-site"])]
    wh.plant(runs_root, wh.RUN_ID, devices=[*wh.DEVICES, SITE_ROLE, *extra], findings=wh.FINDINGS)
    roles = wh.select_html(client.get(wh.HOSTS_URL).text, "role")
    shown = [t.strip() for t in re.findall(r'<option value="[^"]+"[^>]*>([^<]*)</option>', roles)]
    assert shown == sorted(shown, key=str.casefold) and "Wi-fi access point" not in shown and len(shown) == 7, shown
