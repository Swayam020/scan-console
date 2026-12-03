"""UI-POLISH-28N item 4 (ui-3): page fixes found on the real office run of 28 Nov, read as text (no node on the VM; each
was also checked in the browser on a fakes-only kit holding a copy of that run)."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_product_text_adds_the_version_only_when_missing():
    """#5: "OpenSSH for_Windows_9.5 protocol 2.0" + version "for_Windows_9.5" printed the version twice."""
    cat = _code((UI / "catalog.js").read_text())
    fn = cat[cat.index("export function productText(p) {"):cat.index("export const SEVERITIES")]
    assert "if (!prod) return ver;" in fn and "const prod = tidy(p?.product), ver = tidy(p?.version);" in fn
    assert "const tidy = (s) => String(s ?? '').replace(/_/g, ' ').replace(/\\s+/g, ' ').trim();" in cat   # sweep 3: no raw underscores
    assert "return !ver || prod.toLowerCase().includes(ver.toLowerCase()) ? prod : `${prod} ${ver}`;" in fn
    model = _code((UI / "model.js").read_text())
    # VULN-ACCURACY-29N merge (3c2c6260): the same lines also carry the possible-reason helpers
    helpers = "possibleWhy, possibleSort, possibleSplit, possibleReasons, POSSIBLE_WHY"
    assert f"import {{ tierOf, productText, {helpers} }} from './catalog.js';" in model
    assert f"export {{ tierOf, productText, {helpers} }};" in model


def test_pages_print_products_through_product_text():
    for rel, call in (("feed.js", "v.ports.map(productText)"), ("pages/plan.js", "model.productText(p) || `Service on port ${model.portText(p.port)}`"),   # NEXT 397: never nmap's port guess
                      ("pages/vulns.js", "model.rowProduct(r, portOfRow(r), 'text')"), ("pages/patching.js", "ctx.model.productText(p) || p.service")):
        src = _code((UI / rel).read_text())
        assert call in src, rel
        assert "[p.product, p.version]" not in src, rel
    # NEXT 461 r2: rowProduct is the one helper that picks a row's product; its last line keeps NEXT 397's rule
    md = _code((UI / "model.js").read_text())
    fn = md[md.index("export function rowProduct(row, port, form = 'text') {"):]
    body = fn[fn.index("{\n") + 2:fn.index("\n}\n")]
    assert [ln.strip() for ln in body.splitlines() if ln.strip()][-1] == "return productText(port) || port.service || '';"


def test_fix_first_fragile_note_names_fragile_devices_in_the_plan():
    """#6: the note said no fixes are listed for fragile devices right above a finding for nine fragile cameras."""
    fix = _code((UI / "pages" / "fix.js").read_text())
    assert "const fragileInPlan = fragileIds.filter((id) => all.has(id)).length;" in fix
    note = fix[fix.index("export function fragileNote("):fix.index("\n}\n", fix.index("export function fragileNote("))]   # NEXT 262: its own function
    assert note.index("if (!vuln && !banner && !port)") < note.index("so no fixes are listed for")
    assert "so no vulnerability fixes are listed for" not in note and "in the plan only through findings that needed no probe of" in note
    assert "confirmed problems first" not in fix
    assert "known-exploited first, then by level, confirmed before not confirmed" in fix


def test_history_first_ticks_wait_for_the_first_slot_read_on_every_view():
    """History mounted before the first slot read ticked the two older scans (the newest held 'checking') and never again,
    while its head compared the newest (real run, 28 Nov). redo() ticks again once the hold signal changes."""
    hi = _code((UI / "pages" / "history.js").read_text())
    assert hi.count("const tick = () => {") == 1
    # NEXT S1: the default ticks follow the two newest until the user ticks by hand (behaviour: test_uip_history_s1_node.py)
    assert "const tick = () => { if (byHand || runs.some((r) => r.hold === 'checking')) return; picked.clear(); for (const r of done.slice(0, 2)) picked.add(r.id); };" in hi
    assert "byHand = true;" in hi[hi.index("const onChange = (e) => {"):hi.index("host.addEventListener('change', onChange);")]
    # redo() ticks again once the hold signal moves (NEXT 201 put its reread() between: pin the order, not the exact line)
    redo = hi[hi.index("const redo = () => {"):]
    redo = redo[:redo.index("\n")]
    assert "if (gone || holdSig() === sig) return; sig = holdSig();" in redo
    assert redo.index("sig = holdSig();") < redo.index("compute();") < redo.index("tick();")


def test_history_phone_table_wraps_how_it_ended():
    """review SHOULD (8d1f2d39): a long 'How it ended' (stop not confirmed + reason) must wrap on a phone, never widen the table."""
    css = (UI / "pages" / "history.css").read_text()
    phone = css[css.index("@media (max-width: 560px)"):]
    assert ".pg-history .hi-t td:nth-child(3)" in phone and "white-space: normal;" in phone
    assert "td:nth-child(3) { display: none" not in phone and "td:nth-child(3), .pg-history .hi-t th:nth-child(7)" not in phone


def test_devices_table_fits_a_phone():
    """item 4 (390 wide): the Devices table ran past the screen (real run: 494 px in 358). Under 560 px the Address column goes;
    a named device shows its address under its name, an unnamed one is named by it already; long names break; under 860 px
    (Flags hidden) the known-exploited tag sits under the name."""
    js = (UI / "pages" / "devices.js").read_text()
    css = (UI / "pages" / "devices.css").read_text()
    assert '<th class="dv-addr">Address</th>' in js and '<td class="mono steel dv-addr">${esc(v.ip)}</td>' in js
    assert "${view.small(v, { model, ui }, mk)}</td>" in js
    assert "const ip = ui.nameOf(v) !== v.ip ? `<span class=\"mono steel dv-sm-ip\">${ui.esc(v.ip)}</span>` : ''" in js
    assert "kev = model.hasKev(v) ? ui.kevTag(model.kevWord(v.vulns, mk.level)) : ''" in js   # NEXT 248 r3: its qualifier too
    base = css[:css.index("@media (max-width: 860px) {")]
    assert ".pg-devices .dv-sm { display: none;" in base and ".pg-devices .dv-sm-ip { display: none; }" in base
    tab = css[css.index("@media (max-width: 860px) {"):]
    assert ".pg-devices .dv-sm { display: flex; }" in tab[:tab.index("\n}\n")]
    phone = css[css.index("@media (max-width: 560px) {"):]
    for rule in (".pg-devices .t .dv-addr { display: none; }", ".pg-devices .dv-sm-ip { display: inline; }",
                 ".pg-devices .devcell .name { overflow-wrap: anywhere; min-width: 0; }", ".pg-devices .t th { white-space: normal; }"):
        assert rule in phone, rule


def test_services_table_fits_a_phone():
    """item 4 (390 wide): the services table ran 40-50 px past the screen (real run 396 in 356, lab 406); under 560 px its
    cells wrap and pad less, and a long service name breaks."""
    css = (UI / "pages" / "services.css").read_text()
    phone = css[css.index("@media (max-width: 560px) {"):]
    assert ".pg-services .sv-t th, .pg-services .sv-t td { padding-left: 6px; padding-right: 6px; white-space: normal; }" in phone
    assert ".pg-services .sv-t td:first-child { overflow-wrap: anywhere; }" in phone


def test_changes_no_baseline_points_to_history():
    """item 4 #4 (real run): Changes said no earlier scan could be used while History listed and compared the two 26 Nov scans
    (the engine's baseline rule refused them: a failed report stage). The page points to History's compare when an earlier
    finished scan is listed; it claims no reason (the run list carries none)."""
    ch = (UI / "pages" / "changes.js").read_text()
    assert "const listed = earlier.some((r) => ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'].includes(r.state));" in ch
    assert "${listed ? ' History lists the earlier scans and compares two finished ones: <a href=\"#/history\">open History</a>.' : ''}" in ch
    hi = (UI / "pages" / "history.js").read_text()
    assert "const FINISHED = ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'];" in hi   # same list as History's


def test_empty_view_scan_button_copies_the_top_button():
    """SAFETY (review NEXT on 50b05f76): before the first scan the frame writes the empty view straight into #main; its Scan
    button was on while the top read 'Checking…'. scanmirror.js copies #scan-btn's off state and words (text node only, the
    icon stays); no top button: off. The frame mounts it as the view (destroyed by render() like any page) and nothing else."""
    sm = (UI / "scanmirror.js").read_text()
    code = re.sub(r"(^|\s)//[^\n]*", r"\1", sm)
    assert "b.disabled = !top || top.disabled;" in code and code.count("b.disabled =") == 1 and "= false" not in code
    assert "const label = [...b.childNodes].reverse().find((n) => n.nodeType === Node.TEXT_NODE && n.nodeValue.trim());" in code
    assert "else if (label.nodeValue !== say) label.nodeValue = say;" in code and "textContent =" not in code and "innerHTML" not in code
    assert "mirror();\n  const watch = top ? new MutationObserver(mirror) : null;" in code
    assert "watch?.observe(top, { attributes: true, attributeFilter: ['disabled'], childList: true, characterData: true, subtree: true });" in code
    assert "return { destroy() { watch?.disconnect(); } };" in code
    fr = (UI / "frame.js").read_text()
    assert "import { mirrorScan } from './scanmirror.js';" in fr and fr.count("mirrorScan(") == 1
    assert "$('#main').innerHTML = emptyHTML(route, { lan: LAN }); viz = mirrorScan($('#main')); updateStatus();" in fr
    assert "viz?.destroy?.(); viz = null;" in fr                       # render() ends the mirror before the next view
    em = (UI / "empty.js").read_text()
    assert "data-scan-now>${svgIcon('search')}Scan this network</button>" in em   # icon then one text node: the label it sets


def test_a_fix_for_many_cves_never_says_this_cve():
    """item 4 #23 (real run): Fix first and Patching said 'a version that fixes this CVE' on a fix clearing 76 CVEs. A plan
    group or Patching row with more than one CVE says 'these CVEs'; FIX_LINE stays for one CVE (the drawer, one row)."""
    md = (UI / "model.js").read_text()
    assert "export const FIX_LINE = 'Update the affected product to a version that fixes this CVE.';" in md
    assert "export const FIX_LINE_MANY = 'Update the affected product to a version that fixes these CVEs.';" in md
    pl = (UI / "pages" / "plan.js").read_text()
    # NEXT 325: both read model.fixLine, which keeps FIX_LINE / FIX_LINE_MANY for a group with no no-fix row
    # (tests/test_next325_no_fix_words.py pins the sentence, py == js)
    assert "fixFor, fixTarget, clientText, nameOf, FIX_LINE, fixLine } = model;" in pl
    assert "if (it.text === FIX_LINE) it.text = fixLine(it.rows);" in pl
    pt = (UI / "pages" / "patching.js").read_text()
    assert "${esc(ctx.model.fixLine(g.rows))}" in pt
    assert "if (!k) return n > 1 ? FIX_LINE_MANY : FIX_LINE;" in md


def test_analyst_skipped_stages_show_no_time_and_vulns_reads_matches():
    """item 4 #28 (real run): skipped stages read 'Skipped · 0.0 s' and 'Skipped · at 0:00'; the vulns stage read the raw keys
    'services 3 · services without product 33' (it looked for `rows`; the engine counts `matches`, vulns.py STAGE_TOTALS)."""
    ap = (UI.parent.parent / "static_analyst" / "pipeline" / "main.js").read_text()
    assert "const time = s.state === 'skipped' ? '' : s.state === 'running' ? dur(d ?? 0) :" in ap
    assert "const m = h('matches') ? c.matches : h('rows') ? c.rows : null;" in ap
    assert "not_confirmed" not in ap   # NEXT 252: always 0 (banner rows are tier possible); the engine key left in NEXT 263
    eng = (UI.parent.parent.parent / "scanengine" / "vulns.py").read_text()
    assert 'STAGE_TOTALS = ("matches", "kev", "likely", "possible", "ruled_out")' in eng   # the keys the page reads (NEXT 263)


def test_reports_preview_authorisation_wraps_never_cut():
    """item 4 #27 (real run, 390): the preview cut every value with an ellipsis, so the sentence read 'Authorised by a one-time ac…'."""
    css = (UI / "pages" / "reports.css").read_text()
    assert ".pg-reports .rp-sh-meta b.rp-sh-wrap { white-space: normal; overflow-wrap: anywhere; }" in css
    phone = css[css.index("@media (max-width: 760px) {"):]
    assert ".pg-reports .rp-t td a { display: inline-block; padding: 4px 0; min-height: 24px; min-width: 24px; }" in phone[:phone.index("\n}")]   # sweep 3 #38, sweep 4 #41 (PDF 23px wide)
    assert css.index(".pg-reports .rp-sh-meta b {") < css.index(".pg-reports .rp-sh-meta b.rp-sh-wrap {")   # after the nowrap rule


def test_reports_scans_list_wraps_its_date_and_state_on_a_phone():
    """item 4 sweep 2 #36 (lab kit, a stop not confirmed, 390): the held row ran 62px past the screen (all cells nowrap)."""
    css = (UI / "pages" / "reports.css").read_text()
    m760 = css[css.index("@media (max-width: 760px) {"):]
    m760 = m760[:m760.index("\n}\n") if "\n}\n" in m760 else len(m760)]
    assert ".pg-reports .rp-t td:nth-child(-n+2) { white-space: normal; }" in m760


def test_home_and_history_phone_tap_targets():
    """sweep 3 #39 (390): Home's "Open its dashboard" was 20px tall and History's compare tick 17px; both 24px on a phone."""
    home = (UI / "pages" / "home.css").read_text()
    block = home[home.index("@media (max-width: 860px) {"):]
    assert ".pg-home .hm-go { display: inline-block; padding: 2px 0; min-height: 24px; }" in block[:block.index("\n}")]
    hist = (UI / "pages" / "history.css").read_text()
    block = hist[hist.index("@media (max-width: 560px) {"):]
    assert '.pg-history .hi-t input[type="checkbox"] { width: 24px; height: 24px; } }' in block[:block.index("} }") + 3]
    assert hist.index('.pg-history .hi-t input[type="checkbox"] { width: 17px;') < hist.index('{ width: 24px; height: 24px; }')


def test_fix_chips_and_services_link_phone_tap_targets():
    """sweep 4 #41 (real copy, 390): Fix's CVE/address chips were 19px tall and Services' "Show them in Devices" 20px."""
    fix = (UI / "pages" / "fix.css").read_text()
    block = fix[fix.index("@media (max-width: 860px) {"):]
    assert ".pg-fix .chip { min-height: 24px; }" in block[:block.index("\n}")]
    assert fix.index(".pg-fix .chip { background: none;") < fix.index(".pg-fix .chip { min-height: 24px; }")   # after the base rule
    sv = (UI / "pages" / "services.css").read_text()
    block = sv[sv.index("@media (max-width: 560px) {"):]
    assert ".pg-services .sv-frag a { display: inline-block; padding: 2px 0; min-height: 24px; }" in block[:block.index("\n}")]


def test_changes_phone_tap_targets():
    """sweep 4 #42 (LAN + lab, 390): Changes' device-name buttons and its History link were 21px tall."""
    css = (UI / "pages" / "changes.css").read_text()
    block = css[css.index("@media (max-width: 860px) {"):]
    assert ".pg-changes .who .linkish, .pg-changes .ch-kv-h a { display: inline-block; min-height: 24px; }" in block[:block.index("\n}")]
