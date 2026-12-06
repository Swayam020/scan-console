"""Swayam 29 Nov note 2 (the Vulnerabilities page): a short plain title per CVE built ONLY from the product the device shows and
the KB's CVSS 3.x vector (never the NVD prose, never invented); one short product + version per device; what to do names the
product, the version seen, the first fixed version in NVD when the KB has it, and the devices; a confirmed (distribution
package) row says install the distribution's update, then re-scan. Made-up values."""
import json
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"


def _model(expr):
    js = ("globalThis.document = { querySelector: () => null };"
          f"Promise.all([import('{(UI / 'model.js').as_uri()}'), import('{(UI / 'feed.js').as_uri()}')]).then(([m, f]) => "
          f"console.log(JSON.stringify({expr})));")
    path, env = NODE
    out = subprocess.run([path, "--input-type=module", "-e", js], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@needs_node
def test_vector_words_say_reach_login_action_and_effect_and_refuse_anything_else():
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    got = _model("""[m.vectorWords('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), m.vectorWords('CVSS:3.0/AV:L/AC:H/PR:L/UI:R/S:U/C:N/I:L/A:N'),
      m.vectorWords('CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:C/C:N/I:N/A:N'), m.vectorWords('AV:N/AC:L/Au:N/C:P/I:P/A:P'), m.vectorWords('CVSS:3.1/AV:X/PR:N'),
      m.vectorWords(null)]""")
    assert got[0] == "reachable over the network, no login needed; can read data, change data and stop the service"
    assert got[1] == "needs local access to the device, needs a user login, a user must take an action, hard to pull off; can change some data"
    assert got[2] == "reachable from the same network segment, needs an admin login"
    assert got[3:] == [None, None, None]                         # CVSS 2 and junk: no words (the title falls back to the level)


@needs_node
def test_short_product_cuts_the_banner_at_the_version_and_the_title_uses_only_run_and_kb_data():
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    got = _model("""(() => { const p = { product: 'ExampleSSH 8.7 protocol 2.0', version: '8.7', service: 'ssh' },
      q = { product: 'ExampleSSH 9.6p1 Example 3example13 Example Linux; protocol 2.0', version: '9.6p1 Example 3example13', service: 'ssh' },
      r = { product: 'Example HTTPd', version: '2.4.52', service: 'http' }, s = { product: '', version: '', service: 'telnet' };
      f.cveFacts.set('CVE-2000-0001', { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', fixed: '2.4.55' });
      return [[p, q, r, s].map(m.shortProduct), [p, q, r, s].map(m.productName),
        m.cvePlainTitle('CVE-2000-0001', ['Example HTTPd'], 7.5), m.cvePlainTitle('CVE-2000-0002', ['ExampleSSH', 'Example HTTPd', 'X'], 9.8),
        m.cvePlainTitle('CVE-2000-0003', [], null), m.cveInfo('CVE-2000-0001').fixed]; })()""")
    assert got[0] == ["ExampleSSH 8.7", "ExampleSSH 9.6p1", "Example HTTPd 2.4.52", "telnet"]
    assert got[1] == ["ExampleSSH", "ExampleSSH", "Example HTTPd", "telnet"]
    assert got[2] == "Example HTTPd: reachable over the network, no login needed; can read data"
    assert got[3] == "ExampleSSH and Example HTTPd and 1 more: a published flaw, rated critical"
    assert got[4] == "Affected software: a published flaw"
    assert got[5] == "2.4.55"


def test_the_panel_says_what_to_do_with_the_facts_it_has_and_keeps_the_nvd_text_apart():
    frame = (UI / "frame.js").read_text()
    assert "${fixed ? `${fixed} or later, the first fixed version in NVD` : \"a version that fixes this CVE; the maker's security notice names it\"}" in frame
    assert "out.push(`Install the distribution's security update for ${name(sure)} on ${devs(sure)}, then re-scan.`);" in frame
    # review 0456ef20 MUST 1: a confirmed row with no fix released is never told to install an update
    assert "sure = conf1.filter((r) => r.status !== NOFIX), nofix = conf1.filter((r) => r.status === NOFIX)" in frame
    assert "out.push(`No fix is released yet for ${name(nofix)} on ${devs(nofix)}: ${model.NOFIX_WATCH}`);" in frame   # NEXT 325
    assert "const NOFIX = 'vulnerable, no fix released'" in frame
    assert "<h3>Technical description</h3><p class=\"steel cv-nvd\">${esc(clientText(ci.title))}</p>" in frame
    vulns = (UI / "pages" / "vulns.js").read_text()
    assert vulns.count("esc(model.cvePlainTitle(x.id, [...x.names], x.cvss))") == 2 and "esc(ci.title)" not in vulns   # never the NVD prose in the list
    css = (UI / "css" / "app.css").read_text()
    assert ".drawer { top: var(--top, 60px); }" in css            # item 5: below the header, never over the network picker


def test_review_a1b89f0f_nit3_fragile_paragraph_branches():
    frame = (UI / "frame.js").read_text()
    assert "if (r && !r.site && r.fallback) return `<p class=\"steel\">Found, but not probed on purpose. ${esc(r.why)}. It is listed so that nothing is hidden.</p>`;" in frame
    assert "` The scanner's reason: ${esc(r.type ? r.why : r.raw)}.`" in frame


def test_hunt_drawer_and_map_show_the_plain_title_and_a_product_once():
    """Fresh-eyes hunt (pen 29 Nov, real run): the device drawer and the map panel printed the raw NVD text per CVE (cut
    mid-sentence on the map), and the drawer and Services printed a version the product already names ("OpenSSH 8.7
    protocol 2.0 8.7"). Note 2 item 2 holds there too: the plain title; the NVD text stays in the CVE panel."""
    frame = (UI / "frame.js").read_text()
    od = frame[frame.index("function openDevice(id) {"):frame.index("\n}\n", frame.index("function openDevice(id) {"))]
    assert "const cveLine = (v, r) => `<p>${esc(model.cvePlainTitle(r.cve, [model.productName(portOf(v, r.port))], r.cvss))}</p>`;" in frame
    assert frame.count("${cveLine(v, r)}") == 2 and "ci.title !== r.cve" not in frame       # the done list and the fragile list
    # NEXT 461 (review r1 MUST-1): the one shared helper names every row's product, header rows included
    assert "const productOf = (v, row) => model.rowProduct(row, portOf(v, row.port), 'text');" in frame
    assert "export function rowProduct(row, port, form = 'text')" in (UI / "model.js").read_text()
    # FIX 2 (ef2f4fac) adds the version-not-exact note inside the same cell, after the product; the product still shows once
    cell = ('<td class="steel">${esc(model.productText(p) || \'—\')}${((note) => (note ? `<br><span class="muted">${esc(note)}</span>` : \'\'))'
            '(model.portVersionNote(p, feed.state, v))}</td>')
    assert cell in od and od.count('model.productText(p)') == 1
    mapjs = (UI / "pages" / "map.js").read_text()
    assert "text: `${r.cve}: ${M.cvePlainTitle(r.cve, [M.productName(v.ports.find((p) => p.port === r.port))], r.cvss)}`" in mapjs
    assert "M.cveInfo(r.cve).title" not in mapjs
    sv = (UI / "pages" / "services.js").read_text()
    assert "r.product.toLowerCase().includes(r.version.toLowerCase()) ? '' : ` <span class=\"mono sv-ver\">${esc(r.version)}</span>`" in sv
