"""NEXT 325 (1 Dec, from the NEXT 317 spec section 5 a-c): a confirmed CVE whose status says no fix is released yet was told to
"Update the affected product to a version that fixes this CVE" on the report's p3 plan, the console's Fix page and the Patching
page (only the device drawer, frame.js cveFixLines, handled it). Now one sentence, a py/js twin (report_plan.fix_line ==
model.js fixLine), says what to do for a plan group from its rows:
  - no no-fix row: the old FIX_LINE / FIX_LINE_MANY, unchanged;
  - every row no-fix: NOFIX_LINE / NOFIX_LINE_MANY (watch the vendor's notices, limit who can reach the service);
  - some: update where a fix is released, and name how many CVEs have no fix released yet on at least one device.
b: rules.yml vuln-kev-confirmed's action no longer promises "the fixed version" when none exists. c: README's tier definitions
match VULN-ACCURACY-29N and the 317 words. Documentation addresses only."""
import json
import re
from pathlib import Path

import yaml

from test_uip_a3_one_stop_source_node import UI, _node

from scanengine import report_plan
from scanengine.vulnkb.model import NOFIX

ROOT = Path(__file__).resolve().parent.parent
WATCH = "watch the operating system vendor's security notices, and limit who can reach the service until a fix is out."
FIX1 = "Update the affected product to a version that fixes this CVE."
FIXN = "Update the affected product to a version that fixes these CVEs."
NOFIX1 = f"No fix is released yet for this CVE: {WATCH}"
NOFIXN = f"No fix is released yet for these CVEs: {WATCH}"


def _row(cve, status="vulnerable", confidence="distro", device="192.0.2.20"):
    return {"device": device, "port": 22, "cve": cve, "cvss": 7.5, "kev": False, "confidence": confidence, "status": status}


# (rows, the one sentence both sides must say)
CASES = [
    ([_row("CVE-2026-0001")], FIX1),
    ([_row("CVE-2026-0001"), _row("CVE-2026-0002")], FIXN),
    ([_row("CVE-2026-0001", NOFIX)], NOFIX1),
    ([_row("CVE-2026-0001", NOFIX), _row("CVE-2026-0001", NOFIX, device="192.0.2.21")], NOFIX1),     # one CVE, two devices
    ([_row("CVE-2026-0001", NOFIX), _row("CVE-2026-0002", NOFIX)], NOFIXN),
    # some: k of n CVEs have no fix released yet
    ([_row("CVE-2026-0001"), _row("CVE-2026-0002", NOFIX), _row("CVE-2026-0003")],
     f"Update the affected product where a fix is released; 1 of these 3 CVEs has no fix released yet on at least one device: {WATCH}"),
    ([_row("CVE-2026-0001"), _row("CVE-2026-0002", NOFIX), _row("CVE-2026-0003", NOFIX)],
     f"Update the affected product where a fix is released; 2 of these 3 CVEs have no fix released yet on at least one device: {WATCH}"),
    # one CVE: fixed on one device's release, no fix on another's
    ([_row("CVE-2026-0001"), _row("CVE-2026-0001", NOFIX, device="192.0.2.21")],
     f"Update the affected product where a fix is released; this CVE has no fix released yet on at least one device: {WATCH}"),
    # every CVE has a no-fix row, one of them is also fixable elsewhere
    ([_row("CVE-2026-0001"), _row("CVE-2026-0001", NOFIX, device="192.0.2.21"), _row("CVE-2026-0002", NOFIX)],
     f"Update the affected product where a fix is released; each of these CVEs has no fix released yet on at least one device: {WATCH}"),
    # a likely row (product build) is never a no-fix row, whatever its status says: only a confirmed row is (frame.js cveFixLines)
    ([_row("CVE-2026-0001", NOFIX, confidence="product-build")], FIX1),
]


def test_fix_line_says_what_the_rows_allow():
    for rows, want in CASES:
        assert report_plan.fix_line(rows) == want, rows
    assert report_plan.NOFIX_LINE == NOFIX1 and report_plan.NOFIX_LINE_MANY == NOFIXN
    assert report_plan.FIX_LINE == FIX1 and report_plan.FIX_LINE_MANY == FIXN


def test_the_console_says_the_same_sentence():
    src = (f"const m = await import({json.dumps((UI / 'model.js').as_uri())});\n"
           f"const cases = {json.dumps([c[0] for c in CASES])};\n"
           "console.log(JSON.stringify({ lines: cases.map((rs) => m.fixLine(rs)), one: m.NOFIX_LINE, many: m.NOFIX_LINE_MANY }));")
    out = _node("globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };\n(async () => {\n" + src + "\n})();")
    assert out["lines"] == [c[1] for c in CASES]
    assert out["one"] == report_plan.NOFIX_LINE and out["many"] == report_plan.NOFIX_LINE_MANY


def test_a_no_fix_plan_group_is_not_told_to_update():
    """The report's plan (p3) through build_plan: a product whose only CVE has no fix released says so."""
    dev = {"id": "192.0.2.20", "ports": [{"port": 22, "product": "OpenSSH", "version": "8.9p1", "service": "ssh"}]}
    plan = report_plan.build_plan([dev], [], [_row("CVE-2026-0001", NOFIX)])
    (it,) = plan.items
    assert it.text == NOFIX1 and "version that fixes" not in it.text
    plan = report_plan.build_plan([dev], [], [_row("CVE-2026-0001", NOFIX), _row("CVE-2026-0002")])
    assert plan.items[0].text.startswith("Update the affected product where a fix is released; 1 of these 2 CVEs has")


def test_plan_and_patching_read_the_one_sentence():
    pl = (UI / "pages" / "plan.js").read_text()
    assert "if (it.text === FIX_LINE) it.text = fixLine(it.rows);" in pl
    assert "FIX_LINE_MANY" not in pl
    pt = (UI / "pages" / "patching.js").read_text()
    assert "${esc(ctx.model.fixLine(g.rows))}" in pt and "FIX_LINE" not in pt
    py = (ROOT / "scanengine" / "report_plan.py").read_text()
    assert "if it.text == FIX_LINE:" in py and "it.text = fix_line(it.rows)" in py


def test_kev_confirmed_action_does_not_promise_a_fixed_version():
    rules = yaml.safe_load((ROOT / "config" / "rules.yml").read_text())
    rule = next(r for r in rules["rules"] if r["id"] == "vuln-kev-confirmed")
    assert "see the CVE section for the fixed version" not in rule["action"]
    assert "no fix is released yet" in rule["action"] and "limit who can reach the service" in rule["action"]


def test_readme_tiers_match_the_engine():
    text = re.sub(r"\s+", " ", (ROOT / "README.md").read_text())
    for stale in ("`likely` (a banner no distro data answers)", "`possible` (a distro-patched, unverified banner)",
                  "`distro` (exact Ubuntu package version)", "a critical rule cannot list `banner`"):
        assert stale not in text, stale
    assert "`product-build`" in text                                     # the likely tier's evidence (vmsa)
    assert "a critical or a high rule cannot list `banner`" in text      # rules.py BANNER_NOT_CRITICAL
    assert "the exact package build the service reports" in text         # NEXT 317's words, never "installed"
    # r1 (review 5ef64058 NIT-3/NIT-4): rules.py VULN_CONFIDENCES and _vuln_row_ok; mixed groups still say "update where a fix is"
    assert "never `product-build`" in text and "reads only `distro` and `authenticated` rows" in text
    assert "never to update to a fixed version" in text


# r1 (review 5ef64058): SHOULD-1 Patching, SHOULD-2 drawer lede, NIT-1 cve key, NIT-7 parity, NIT-8 one wording
def test_a_missing_and_a_null_cve_are_one_key_on_both_sides():
    rows = [{k: v for k, v in _row("x").items() if k != "cve"}, {**_row("x"), "cve": None}]
    src = (f"const m = await import({json.dumps((UI / 'model.js').as_uri())});\n"
           f"console.log(JSON.stringify(m.fixLine({json.dumps(rows)})));")
    out = _node("globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };\n(async () => {\n" + src + "\n})();")
    assert out == report_plan.fix_line(rows) == FIX1


PATCHING = r"""
globalThis.document = { querySelector: () => null, querySelectorAll: () => [], createElement: () => ({ remove() {} }), head: { appendChild() {} } };
const m = await import(MODEL);
const { mount } = await import(PAGE);
const devs = { '192.0.2.20': { id: '192.0.2.20', ports: [{ port: 22, product: 'OpenSSH', version: '8.9p1', service: 'ssh' }] },
               '192.0.2.21': { id: '192.0.2.21', ports: [{ port: 443, product: 'nginx', version: '1.18.0', service: 'https' }] } };
const feed = { state: { headline: ROWS }, device: (id) => devs[id], devices: () => Object.values(devs), on: () => () => {} };
const id = (s) => String(s ?? '');
const ctx = { model: m, ui: { esc: id, svgIcon: () => '', head: (a) => a, fmt: id, sevMark: (l) => l, kevTag: () => '', soonBanner: () => '' } };
const host = { innerHTML: '', addEventListener() {}, removeEventListener() {}, querySelector: () => null };
mount(host, feed, ctx);
console.log(JSON.stringify(host.innerHTML));
"""


def test_patching_never_offers_a_patch_for_a_no_fix_group():
    rows = [_row("CVE-2026-0001", NOFIX), _row("CVE-2026-0002", NOFIX),                       # OpenSSH: no fix released
            {**_row("CVE-2026-0003"), "device": "192.0.2.21", "port": 443}]                   # nginx: fixable
    src = (PATCHING.replace("MODEL", json.dumps((UI / "model.js").as_uri()))
           .replace("PAGE", json.dumps((UI / "pages" / "patching.js").as_uri())).replace("ROWS", json.dumps(rows)))
    html = _node("(async () => {\n" + src + "\n})();")
    # NEXT 325b: a group with no fix released is left out of the list (tests/test_next325b_no_fix_counts.py)
    assert "OpenSSH 8.9p1" not in html[html.index("<tbody>"):html.index("</tbody>")] and "Not listed: 1 product" in html
    web = html[html.index("nginx 1.18.0"):]
    web = web[:web.index("</tr>")]
    assert FIX1 in web and '<td class="num pt-cvecol">1</td>' in web and ">Patch<" in web
    assert "<b>1</b> CVE it clears" in html                                 # the page total: the fixable CVE only


def test_the_drawer_says_where_a_fix_is_released_in_the_plans_words():
    fr = (UI / "frame.js").read_text()
    assert "To fix one, update the software it names where a fix is released;" in fr
    assert "out.push(`No fix is released yet for ${name(nofix)} on ${devs(nofix)}: ${model.NOFIX_WATCH}`);" in fr
    assert "has not released a fix" not in fr
    # the fallback Patching view counts only the CVEs a fix clears
    assert "${new Set(g.rows.filter((r) => !model.isNoFix(r)).map((r) => r.cve)).size}" in fr
