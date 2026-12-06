"""app/static/ui: the approved UI moved into the product (P1 Task 5).

Every file under app/static/ui is reachable from the LAN, so these tests read the files as a LAN
client could fetch them: no mockup-only code, no real-data hooks, no tool names, no vulnerability
total counted in the browser. The analyst bundle is in app/static_analyst/, never under static/.
"""
import re
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
APP_DIR = REPO / "app"
UI = APP_DIR / "static" / "ui"
FORBIDDEN = ["SCAN_DATA", "sample-rates", "data.js", "?data=", "setSpeed", "three.module", "three/addons", "Mockup", "data-mock",
             "realdata", "REAL_HOST", "real.js"]
TOOLS = ("nmap", "naabu", "httpx", "nuclei", "nxc", "testssl", "ssh-audit", "arp-scan", "sslscan", "netexec")


def _ui_files(*suffixes):
    return [f for f in UI.rglob("*") if f.is_file() and f.suffix in suffixes]


def test_the_ui_files_exist():
    for name in ("frame.js", "model.js", "icons.js", "ledger.js", "feed.js", "catalog.js", "tokens.css", "css/app.css",
                 "dash/flow-2d/main.js", "dash/flow-2d/style.css", "dash/atlas/main.js", "dash/atlas/style.css", "dash/atlas/scene.js",
                 "pages/map.js", "pages/map.css", "pages/plan.js",
                 "fonts/OFL-sora.txt"):
        assert (UI / name).is_file(), name
    assert len(list((UI / "pages").glob("*.js"))) >= 10


def test_the_kept_dashboard_designs_stay():
    """UI-PICK-1 (Swayam 24 Nov, "dont delete the previous"): earlier designs are kept for the future. Live mounts
    dash/<VERSION>/main.js with VERSION the constant 'atlas'; flow-2d (the Signal flow 2D he picked) stays for NEXT 241."""
    frame = (UI / "frame.js").read_text()
    assert "\nconst VERSION = 'atlas';\n" in frame and frame.count("import(`./dash/") == 1 and "import(`./dash/${VERSION}/main.js`)" in frame
    assert {"atlas", "flow-2d"} <= {p.name for p in (UI / "dash").iterdir() if p.is_dir()}


def test_no_mockup_only_code_ships():
    for f in UI.rglob("*.js"):
        assert not [w for w in FORBIDDEN if w in f.read_text()], f


def _normalised(text):
    """The text with string pieces glued back together, so splitting a name cannot hide it."""
    low = text.lower()
    low = re.sub(r"""['"`]\s*\+\s*['"`]""", "", low)             # 'nm' + 'ap'
    low = re.sub(r"""['"`]\s*,\s*['"`]""", "", low)                # J('nm', 'ap')
    return low


def test_lan_reachable_static_carries_no_tool_names():
    for f in _ui_files(".js", ".css", ".html"):          # every file under app/static/ui is LAN-reachable
        raw = f.read_text().lower()
        assert not [t for t in TOOLS if t in raw or t in _normalised(f.read_text())], f
        assert not re.search(r"\bJ\(", f.read_text()), f   # the old splitting helper
        assert not re.search(r"""['"](?:nm|ap|nu|clei|na|abu|xc|ssh|-audit)['"]\s*[,+]""", f.read_text()), f


def test_the_tool_words_live_in_the_analyst_bundle():
    words = APP_DIR / "static_analyst" / "toolwords.js"
    assert words.is_file() and "nmap" in words.read_text()
    model = (UI / "model.js").read_text()
    assert "meta[name=\"scan-shape\"]" in model and "import('/static/ui/analyst/toolwords.js')" in model
    assert "export let clientText = (s) => String(s ?? '');" in model       # identity on LAN


def test_no_js_counts_vuln_rows_for_a_total():
    model = (UI / "model.js").read_text()
    assert "rows.filter((r) => r.kev).length" not in model and "state.totals" in model
    assert "rows.length" not in model.split("export function totals")[1].split("export const NOT_CHECKED")[0]


def test_the_analyst_bundle_is_not_under_static():
    assert (APP_DIR / "static_analyst" / "pipeline" / "main.js").is_file()
    assert not (UI / "analyst").exists() and not list((APP_DIR / "static").rglob("pipeline"))
    assert "/static/ui/analyst/" not in "".join(f.read_text() for f in _ui_files(".css"))


def test_the_frame_imports_analyst_only_on_loopback():
    frame = (UI / "frame.js").read_text()
    assert "analyst/pipeline/main.js" in frame and "route === 'analyst' && !LAN" in frame
    plat = frame[frame.index("const PLATFORM = { group: 'platform'"):frame.index("const NAV = [")]
    assert "tab('analyst', 'Analyst portal', { team: true })" in plat and "...(LAN ? [] : [PLATFORM])," in frame   # T06b: the portal sits in the Platform group, left out of the LAN nav
    assert frame.count("tab('analyst'") == 1
    assert "feed.play" not in frame and "feed.seek" not in frame and "feed.restart" not in frame


def test_module_imports_resolve_inside_the_ui():
    """Every relative import and dynamic import in the UI points at a file that exists."""
    for f in UI.rglob("*.js"):
        for ref in re.findall(r"""(?:from\s+|import\s*\(\s*)['"](\.{1,2}/[^'"]+)['"]""", f.read_text()):
            assert (f.parent / ref).resolve().is_file(), (f, ref)


def test_the_fix_line_is_the_one_sentence():
    assert "Update the affected product to a version that fixes this CVE." in (UI / "model.js").read_text()


def test_the_wheel_carries_the_static_ui():
    cfg = tomllib.loads((REPO / "pyproject.toml").read_text())["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert "app" in cfg["packages"] and not any("static" in x for x in cfg.get("exclude", []))


# -- M6: every request in the UI goes through net.js, and every URL argument is on the allow-list ---------
REQUEST_API = re.compile(
    r"""\b(?:fetch|XMLHttpRequest|EventSource|WebSocket|sendBeacon|importScripts|Worker|SharedWorker|Reflect|defaultView)\b"""
    r"""|\bnew\s+Image\b|\.src\s*=|setAttribute\(\s*['"`]src|\[[^\]]*['"`]\s*\+|\b(?:window|globalThis|self|top|parent|frames)\s*\[""")
REQUEST_API = re.compile(REQUEST_API.pattern + r"""|\bnew\s+Audio\b|\blocation\s*(?:\.\s*(?:href|assign|replace)\b)?\s*(?:=(?!=)|\()|\[[^\]]*\.concat\(|\.submit\s*\(""")
# A UI file that really needs one of these gets its name here, with the reason. None does today.
REQUEST_API_ALLOWED = {}
# Exact statements a file may keep although the scan would flag them, with the reason.
ALLOWED_SNIPPETS = {"frame.js": ["location.href = u.toString();",      # the site picker reloads the page on the same origin with ?site=
                                 # demo walk item 3: followRun opens a new run, same origin /ui, a GET, a top-level tab only
                                 "location.assign(`/ui?site=${encodeURIComponent(st.site)}&run=${encodeURIComponent(id)}${tab}`);",
                                 # Swayam 29 Nov 17:2x: watchNewer opens a newer run once, same origin /ui, a GET, a top-level tab only
                                 # the target URL itself is pinned in test_ui_tonight_home_newest_run.py (its `const url = ` line)
                                 "if (new URL(url, location.href).href.split('#')[0] === location.href.split('#')[0]) location.reload(); else location.assign(url);"],
                    # P2-AFTER-START-26N, P2b: the Scan page opens this console's own run on the live dashboard once (same origin, a GET)
                    "page.js": ["location.assign('/ui?site=' + encodeURIComponent(st.site) + '&run=' + encodeURIComponent(st.run_id) + '#/dashboard');"],
                    # T03 (pen Q2): the Advanced form opens the run it started on the live dashboard, the same statement
                    "advanced.js": ["location.assign('/ui?site=' + encodeURIComponent(st.site) + '&run=' + encodeURIComponent(st.run_id) + '#/dashboard');"]}
# postAnswer: P2's run-page Stop; getPage, postPage: T03's Advanced form (all three loopback bundle only)
HELPERS = ("getJSON", "headOk", "postForm", "postAnswer", "getPage", "postPage")
# the exact URL templates a helper may be called with (loopback-only ones are the report POST and the analyst imports)
URL_OK = (r"'/api/sites'",
          r"`/api/runs/\$\{encodeURIComponent\(boot\.site\.site\)\}/\$\{encodeURIComponent\(boot\.run\.id\)\}/feed`",
          # P2b: the live poll, with its cursor (sinceQuery: '' or ?since=<the encoded cursor>, pinned in test_ui_live_static.py)
          r"`/api/runs/\$\{encodeURIComponent\(boot\.site\.site\)\}/\$\{encodeURIComponent\(boot\.run\.id\)\}/feed\$\{sinceQuery\(\)\}`",
          # P2b Home: each network's finished scans (pages/home.js)
          r"`/api/runs/\$\{encodeURIComponent\(site\)\}/\$\{encodeURIComponent\(run\.id\)\}/feed`",
          r"`/api/runs/\$\{encodeURIComponent\(ctx\.site\)\}/\$\{encodeURIComponent\(run\.id\)\}/feed`",     # P2b History
          # B9 item 4: the Scan page's mini map reads its own running scan's feed (app/static_analyst/scan/minimap.js, a GET)
          r"`/api/runs/\$\{encodeURIComponent\(st\.site\)\}/\$\{encodeURIComponent\(st\.run_id\)\}/feed`",
          r"`\$\{runBase\(\)\}/report`", r"`\$\{runBase\(\)\}/report\.pdf`",
          r"`\$\{runBase\(\)\}/annex`",               # NEXT 168: the annex page's HEAD probe (frame.js, loopback only: !LAN)
          r"`/runs/\$\{encodeURIComponent\(ctx\.site\)\}/\$\{encodeURIComponent\(ctx\.runId\)\}/report`",
          r"'/ui/scan'", r"'/api/scan/state'",             # P3: only in app/static_analyst/scan/ (loopback only; see the test below)
          # T03: the Advanced form (app/static_analyst/scan/advanced.js): the classic page with only a site and a profile, and its POST
          r"`/scans/new\?site=\$\{encodeURIComponent\(q\.site\)\}&profile=\$\{encodeURIComponent\(q\.profile\)\}`", r"'/scans'")
# T03 S1 (safety review fa05582c): the two page templates each belong to one helper, and the two page helpers take only them
# (pen Q4: the 30 s wait is for GET /scans/new only; '/scans' is the start's POST only). URL_OK alone accepts any listed
# template for any helper.
SCANS_NEW = URL_OK[-2]
URL_ONLY_FOR = {SCANS_NEW: "getPage", r"'/scans'": "postPage"}
HELPER_ONLY = {"getPage": (SCANS_NEW,), "postPage": (r"'/scans'",)}
IMPORT_OK = (r"'\./[A-Za-z0-9_./-]+\.js'", r"'\.\./[A-Za-z0-9_./-]+\.js'", r"`\./pages/\$\{route\}\.js`", r"`\./dash/\$\{VERSION\}/main\.js`",
             r"'/static/ui/analyst/pipeline/main\.js'", r"'/static/ui/analyst/toolwords\.js'", r"'/static/ui/analyst/scan/page\.js'",
             r"'/static/ui/analyst/scan/uistop\.js'",                # P2b: the new console's Stop (loopback bundle)
             r"'/static/ui/analyst/scan/slotstate\.js'",             # T06b-2: the scan slot at boot (loopback bundle; frame.js, never on LAN)
             r"'/static/ui/analyst/scan/stopslot\.js'",              # T08b r2: a stop out anywhere (loopback bundle; pages/unconfirmed.js, never on LAN)
             r"'/static/ui/analyst/scan/advanced\.js'")              # T03 N8: page.js loads the Advanced form only for its route
SCAN_PAGE_DIR = APP_DIR / "static_analyst" / "scan"      # P3 Task 4: the scan page, loopback only, scanned like the UI


def _call_args(text, name):
    """The argument text up to the first top-level comma or the closing paren, for every `name(` call."""
    out = []
    for m in re.finditer(r"(?<![\w.])" + name + r"\s*\(", text):
        depth, i, start = 1, m.end(), m.end()
        while i < len(text) and depth:
            c = text[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "," and depth == 1:
                break
            i += 1
        out.append(text[start:i].strip() if i < len(text) else "")
        if depth == 0:
            out[-1] = text[start:i - 1].strip()
    return out


IMPORT_LINE = re.compile(r"^\s*import\s*\{\s*([A-Za-z, ]+?)\s*\}\s*from\s*'(?:\./|\.\./|/static/ui/)net\.js';?\s*$", re.M)


def _helper_misuse(text):
    """Why this file uses the net.js helpers other than as direct calls with an allow-listed URL (empty = fine)."""
    problems = []
    if re.search(r"net\.js", text):
        lines = [l for l in text.splitlines() if "net.js" in l]
        for line in lines:
            m = IMPORT_LINE.match(line)
            if not m or not {n.strip() for n in m.group(1).split(",")} <= set(HELPERS):
                problems.append(f"import form: {line.strip()}")
    rest = IMPORT_LINE.sub("", text)
    for name in HELPERS:
        for m in re.finditer(r"\b" + name + r"\b", rest):
            before, after = rest[max(0, m.start() - 1):m.start()], rest[m.end():m.end() + 1]
            if before in (".", "$", "_") or not re.match(r"\s*\(", rest[m.end():m.end() + 20]):
                problems.append(f"{name} used other than as a direct call")
    for name in HELPERS:
        for arg in _call_args(rest, name):
            ok = [p for p in URL_OK if re.fullmatch(p, arg)]
            if not ok or any(URL_ONLY_FOR.get(p, name) != name for p in ok) or (name in HELPER_ONLY and not set(ok) & set(HELPER_ONLY[name])):
                problems.append(f"{name}({arg})")
    return problems


def test_the_audit_holds_each_page_template_to_its_own_helper():
    """T03 S1: the misuses the safety review names are caught, and the two real calls pass."""
    q = "`/scans/new?site=${encodeURIComponent(q.site)}&profile=${encodeURIComponent(q.profile)}`"
    assert assert_ok(f"const r = await getPage({q});") and assert_ok("const r = await postPage('/scans', body);")
    for bad in ("getPage('/api/sites')", "getPage('/ui/scan')", "postPage('/api/scan/state', b)", "postForm('/scans', b)",
                f"getJSON({q})", f"postPage({q}, b)", "getPage('/scans')"):
        assert _helper_misuse(bad), bad


def assert_ok(text):
    return not _helper_misuse(text)


def test_every_request_goes_through_net_js_with_an_allow_listed_url():
    scan_files = list(SCAN_PAGE_DIR.rglob("*.js"))
    assert SCAN_PAGE_DIR / "page.js" in scan_files                  # the scan page is scanned too (P3 Task 4)
    for f in list(UI.rglob("*.js")) + scan_files:
        text = f.read_text()
        scan_page = f.parent == SCAN_PAGE_DIR
        if f.name == "net.js":
            assert text.count("fetch(") == 6, "net.js holds exactly the six helpers' fetch calls"
            continue
        if f.name not in REQUEST_API_ALLOWED:
            scanned = text
            for snip in ALLOWED_SNIPPETS.get(f.name, []):
                assert scanned.count(snip) == 1, (f, snip)
                scanned = scanned.replace(snip, "")
            assert not REQUEST_API.search(scanned), (f, "a request API outside net.js")
        assert not _helper_misuse(text), (f, _helper_misuse(text))
        for arg in re.findall(r"\bimport\(\s*([^)]+)\)", text):
            assert any(re.fullmatch(p, arg.strip()) for p in IMPORT_OK), (f, arg)
        for lit in re.findall(r"""['"`](/(?:api|runs|static|brand)[^'"`\s]*)""", text):
            allowed = ("/api/sites", "/api/runs/", "/runs/", "/static/ui/analyst/")
            if scan_page:                                            # the state route and the two shared UI modules it imports
                allowed += ("/api/scan/state", "/static/ui/net.js", "/static/ui/model.js")
            if scan_page and f.name == "minimap.js":                 # B9 item 4: the mini map draws the shared scene of the run's feed
                allowed += ("/static/ui/feed.js", "/static/ui/dash/atlas/scene.js", "/static/ui/dash/atlas/style.css")
            assert lit.startswith(allowed), (f, lit)


def test_lan_reachable_files_carry_no_scan_urls():
    """P3 pinned 9: nothing the LAN can fetch names the scan routes; they live in app/static_analyst/scan/ only."""
    files = [f for f in (APP_DIR / "static").rglob("*") if f.is_file()]
    assert UI / "frame.js" in files
    for f in files:
        raw = f.read_text(errors="replace")
        assert "/ui/scan" not in raw and "/api/scan" not in raw, f
    page = (SCAN_PAGE_DIR / "page.js").read_text()
    assert "postAnswer('/ui/scan'" in page and "getJSON('/api/scan/state')" in page


def test_frame_imports_the_scan_page_only_on_loopback():
    frame = (UI / "frame.js").read_text()
    assert frame.count("import('/static/ui/analyst/scan/page.js')") == 1
    assert "if (!LAN) { try { scanMod = await import('/static/ui/analyst/scan/page.js'); }" in frame
    assert "(LAN && route === 'scan')" in frame                     # LAN: #/scan is the dashboard, as #/analyst is
    body = frame.split("async function render() {")[1].split("\nfunction wireTop")[0]
    assert body.index("if (route === 'scan')") < body.index("if (!boot.snapshot)")   # a fresh machine has no finished scan
    assert "scanMod.mount(host, PAGE_CTX)" in body
    top = frame.split("function wireTop() {")[1].split("\n}\n")[0]
    assert "scanMod.wireButton(scan, { ...PAGE_CTX, onState: showScanState, callRefused: () => { endTabCall(); stopBox?.update(); }, stopAsked: () => { stopBox?.update(); } })" in top   # NEXT 468 r1: the refusal also has the top bar's Stop read again
    assert "Starting a scan from this page comes with a later release." not in frame   # the P1 Soon handler is gone
    assert "scanMod.runCard(scanState)" in frame and "scanState?.phase === 'running'" in frame


def test_the_request_scan_itself_catches_the_dodges():
    for bad in ('fetch("/x")', "fetch ('/x')", "window['fetch']('/x')", "new EventSource('/x')", "navigator.sendBeacon('/x')", "globalThis.fetch",
                "Reflect.get(globalThis,'fe'+'tch')", "new Audio('/x')", "location = '/x'", "location.href = '/x'", "location.assign('/x')", "window.location.assign('/x')", "w[a.concat(b)]('/x')", "form.submit()", "document.defaultView['fe'+'tch']", "new Image().src='/x'", "img.src = '/x'", "new Worker('/x')"):
        assert REQUEST_API.search(bad), bad
    imp = "import { getJSON } from './net.js';\n"
    assert not _helper_misuse(imp + "await getJSON('/api/sites');")
    for bad in ("getJSON(url)", "net.getJSON('/api/sites')", "ctx.getJSON('/api/sites')", "getJSON.call(null, '/api/sites')", "const g = getJSON;",
                "getJSON('/x')", "headOk(u)"):
        assert _helper_misuse(imp + bad), bad
    for bad in ("import * as net from './net.js';", "import { getJSON as g } from './net.js';", "import net from './net.js';"):
        assert _helper_misuse(bad + "\n"), bad
    assert _call_args("a = getJSON(url, 1)", "getJSON") == ["url"]
    assert _call_args("await getJSON(`/x/${f(a, b)}`)", "getJSON") == ["`/x/${f(a, b)}`"]


def test_net_js_gives_every_request_a_timeout():
    net = (UI / "net.js").read_text()
    assert net.count("new AbortController()") == 1 and net.count("signal") >= 3
    # NEXT 152 NIT-3: the exact body, so the abort timer and its clear cannot drift
    assert ("const withTimeout = async (ms, run) => {\n"
            "  const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), ms);\n"
            "  try { return await run(ctl.signal); } finally { clearTimeout(timer); }\n"
            "};\n") in net and net.count("withTimeout = ") == 1


def test_csv_and_analyst_urls_are_loopback_only():
    assert "${ctx.lan ? '' : `<a class=\"btn small\" href=\"/runs/" in (UI / "pages" / "vulns.js").read_text()
    for f in UI.rglob("*.js"):
        if f.name != "frame.js" and f.name != "model.js" and f != UI / "pages" / "unconfirmed.js":
            assert "/static/ui/analyst/" not in f.read_text(), f
    assert "!LAN" in (UI / "frame.js").read_text()
    # T08b r2 (MUST-1): pages/unconfirmed.js names one analyst module, the loopback slot read, only behind its LAN return
    u = (UI / "pages" / "unconfirmed.js").read_text()
    assert u.count("/static/ui/analyst/") == 1 and u.count("import('/static/ui/analyst/scan/stopslot.js')") == 1
    rs = u[u.index("export function readSlot(ctx, then) {"):]
    assert rs.index("  if (!ctx || ctx.lan) return stop;\n") < rs.index("import('/static/ui/analyst/scan/stopslot.js')")


# -- pins for the fix round (C1, I1-I5, M4) ----------------------------------------------------------------------
def test_pin_c1_report_word_follows_the_probe_and_head_routes_exist():
    frame = (UI / "frame.js").read_text()
    assert "headOk(`${runBase()}/report`)" in frame and "report.html === null ? ''" in frame and "'No report yet'" in frame
    routes = (APP_DIR / "web_runs.py").read_text()
    assert routes.count('methods=["GET", "HEAD"]') == 4         # report, report.pdf, annex, annex.pdf (NEXT 168)
    assert "ctx.report" in (UI / "pages" / "reports.js").read_text()


def test_pin_i1_lan_never_routes_to_analyst():
    frame = (UI / "frame.js").read_text()
    assert "(LAN && route === 'analyst')" in frame and "|| {}).label || 'Overview');" in frame       # T06: tabLabel never throws on a route without a tab
    assert frame.count("NAV.find((n) => n.id === route).label") == 0


def test_pin_i2_possible_rows_never_count_with_the_headline():
    vulns = (UI / "pages" / "vulns.js").read_text()
    assert "rows = feed.state.headline" in vulns
    # VULN-ACCURACY-29N: a possible KEV row is a banner-only or unverified one, listed apart, checked first
    assert "more possible: known exploited, version banner only or not confirmed; check these first" in vulns and "T.possibleKev" in vulns
    assert "Possible</span>" in vulns
    assert "possible, listed apart and not counted${t.possibleWhy ? `: ${esc(t.possibleWhy)}` : ''}</small>" in (UI / "frame.js").read_text()   # VULN-ACCURACY-29N


def test_pin_i3_ports_need_the_ports_area_checked():
    model = (UI / "model.js").read_text()
    assert "portsChecked(state) ?" in model and "coverage?.ports?.word" in model
    assert "not checked in this scan" in (UI / "frame.js").read_text()
    assert "lan.ports == null" in (UI / "pages" / "reports.js").read_text()


def test_pin_i4_the_scene_end_word_follows_the_run_state():
    flow = (UI / "dash" / "atlas" / "main.js").read_text()          # T07: the Live scene is dash/atlas
    assert "interrupted: 'Interrupted'" in flow and "failed: 'Failed'" in flow and "imported: 'Imported'" in flow
    assert "'interrupted', 'failed', 'imported'" in (UI / "model.js").read_text()
    assert "198.51.100.11" not in flow


def test_pin_i5_import_notes_have_their_own_label():
    reports = (UI / "pages" / "reports.js").read_text()
    assert "Recorded by an import" in reports and "part imp" in reports and "said('checked')" in reports


def test_pin_m4_a_missing_time_reads_a_dash():
    assert "if (!iso || Number.isNaN(new Date(iso).getTime())) return '—'" in (UI / "frame.js").read_text()


def test_pin_m2_the_fetch_times_out_and_the_shell_has_a_watchdog():
    assert "AbortController" in (UI / "net.js").read_text()
    assert "The console could not load this page. Reload to try again." in (APP_DIR / "templates" / "ui.html").read_text()


# -- fix round 2 ---------------------------------------------------------------------------------------------
def test_pin_r2_the_end_word_is_sized_for_its_slot():
    flow = (UI / "dash" / "atlas" / "main.js").read_text()          # T07: the big word takes the largest size that fits its slot
    assert "measure(word, c) <= room" in flow and "const room = gateText.clientWidth" in flow


def test_pin_r4_area_words_keep_their_capitals():
    for name in ("pages/reports.js", "frame.js"):
        text = (UI / name).read_text()
        assert "(AREA_WORDS[a] || a).toLowerCase()" not in text and "checked.join(', ').toLowerCase()" not in text, name


def test_pin_r5_the_run_picker_links_the_date_and_words_every_state():
    frame = (UI / "frame.js").read_text()
    for pair in ("done: 'Finished'", "partial: 'Partly finished'", "stopped: 'Stopped'", "failed: 'Failed'", "interrupted: 'Interrupted'",
                 "imported: 'Imported'", "unreadable: 'Could not be read'"):
        assert pair in frame, pair
    assert ">${esc(fmtTime(r.started))}</a>" in frame and 'class="muted mono run-id"' in frame


def test_pin_r6_a_possible_cve_drawer_has_no_severity_and_no_patch():
    frame = (UI / "frame.js").read_text()
    assert '<p class="steel">Possible: ${esc(model.possibleReasons(possible))}.</p>' in frame   # each reason, VULN-ACCURACY-29N
    assert "model.tierOf(r) !== 'possible'" in frame and "firm.length ? `<div" in frame and "Patch all ${nDev(firm)}" in frame


def test_pin_r7_the_subtitle_when_every_row_is_possible():
    vulns = (UI / "pages" / "vulns.js").read_text()
    assert "d.possible.length ? `No known vulnerability matched with confidence." in vulns


def test_pin_r8_the_watchdog_never_overwrites_a_rendered_page():
    html = (APP_DIR / "templates" / "ui.html").read_text()
    assert "window.__draft.ready) return" in html and "!m.firstElementChild" in html


def test_pin_r9_an_unchecked_area_is_not_headed_none_matched():
    flow = (UI / "dash" / "atlas" / "main.js").read_text()
    assert "Not checked for known vulnerabilities" in flow and "M.matchingRan(s) && !(yet && !checked.length) ?" in flow


def test_pin_r10_per_device_ports_need_the_ports_area_checked():
    for name in ("pages/devices.js", "frame.js"):
        assert "model.portsChecked(feed.state) ? v.open_ports : '—'" in (UI / name).read_text(), name


def test_pin_r11_the_bands_live_sign_shows_only_on_a_live_run():
    """P2 R11 [H], re-anchored at T12 (pen ruling 27 Nov): since T06 every working tab carried a fixed "Live" tag (removed by NEXT 296,
    NOLIVE-30N; no title or aria text said so, none added), so the live-run sign is the band's pulsing dot. It is drawn only on
    feed.state.phase.live; the failed and stopping lines never draw it. The tab tag names no scan. ("Live" on idle tabs: G3.)"""
    frame = (UI / "frame.js").read_text()
    upd = frame[frame.index("function updateStatus() {"):]
    upd = upd[:upd.index("\n}\n")]
    assert "  const s = feed.state," in upd
    assert upd.count("live-dot") == 1
    assert "${s.phase.live ? '<span class=\"live-dot\"></span>' : statusDot(s.run.state)}" in upd
    # r11 b (fix-reader SHOULD): the band's other dot, statusDot, never returns the live sign for any state: one fixed span of the
    # still stat-dot class, its colour from DOT, whose values are colour keys only (the pulse is .live-dot's alone)
    assert "const statusDot = (state) => `<span class=\"stat-dot ${DOT[state] || 'idle'}\"></span>`;" in frame
    dots = next(l for l in frame.splitlines() if l.startswith("const DOT = {"))
    assert set(re.findall(r":\s*'([^']*)'", dots)) <= {"ok", "warn", "bad", "signal"} and "live" not in dots
    assert frame.count("const statusDot") == 1 and frame.count("const DOT =") == 1
    assert frame.count("$('#status-text').innerHTML") == upd.count("$('#status-text').innerHTML") == 4   # the band is written only here
    tag = next(l for l in frame.splitlines() if l.startswith("const tagOf = "))
    # NEXT 296 (NOLIVE-30N, Swayam 30 Nov): no "Live" tag on the nav tabs any more; a working tab carries only Team (loopback), a
    # planned one its Planned tag
    assert tag == "const tagOf = (t) => (t.planned ? plannedTag(t.phase) : (t.team ? '<span class=\"nv-s team\">Team</span>' : ''));", tag
    assert "Live" not in tag and not re.search(r"(?i)scan|running|in progress|looking", tag)
    assert 'nv-s live' not in frame and '.nv-s.live' not in (UI / "css" / "app.css").read_text()        # the tag and its look are gone
    assert 'class="tag live"' not in frame
    assert 'aria-label="Map of your network"' in frame and "Live view of your networks" not in frame


# -- fix round 3 -------------------------------------------------------------------------------------------
import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.mark.parametrize("lan", [False, True])
def test_n1_static_files_revalidate_and_answer_304(tmp_path, lan):
    (tmp_path / "sites").mkdir()
    if lan:
        c = TestClient(create_app(tmp_path / "runs", tmp_path / "sites", lan_addr="192.0.2.50", lan_password="pw", port=8765),
                       base_url="http://192.0.2.50:8765")
        c.auth = ("x", "pw")
    else:
        c = TestClient(create_app(tmp_path / "runs", tmp_path / "sites", port=8765), base_url="http://127.0.0.1:8765")
    paths = ["/static/ui/frame.js", "/static/ui/fonts/" + next((UI / "fonts").glob("*.woff2")).name]
    if not lan:
        paths.append("/static/ui/analyst/pipeline/main.js")
    for path in paths:
        r = c.get(path)
        assert r.status_code == 200 and r.headers["cache-control"] == "no-cache", path
        r2 = c.get(path, headers={"If-None-Match": r.headers["etag"]})
        assert r2.status_code == 304 and r2.headers["cache-control"] == "no-cache", path


def test_n2_one_helper_words_why_the_check_did_not_run():
    model = (UI / "model.js").read_text()
    assert "this scan did not check for known vulnerabilities" in model and "this scan ended before the check for known vulnerabilities ran" in model
    assert "['done', 'partial', 'imported'].includes(state.run?.state)" in model and "the check for known vulnerabilities could not finish" in model
    for name in ("pages/devices.js", "pages/vulns.js", "pages/fix.js", "ledger.js", "frame.js", "dash/atlas/main.js"):
        t = (UI / name).read_text()   # T08b: a page may reach it through pages/unconfirmed.js whyNot, which calls it unless the stop was not confirmed
        assert "uncheckedWhy" in t or "whyNot(ctx, model, s)" in t or (name == "ledger.js" and "whyNot(ctx, model.forDevice(model, v), feed.state)" in t), name   # T07d: the ledger too


# The only places the three phrases may appear: the helper's own body, and these exemptions (file, a substring of the exact line, why).
PHRASE_EXEMPT = (
    ("model.js", " *  A run that finished or was imported simply did not check", "the helper's doc comment"),
    ("model.js", '// "Scan complete", "… did not finish", "Scan stopped"', "a code comment quoting the feed's phase words"),
    ("feed.js", "one or more checks did not finish", "the partial run's own phase word: true of a really partial run"),
    ("feed.js", "The scan was stopped before it finished", "the note of a run that really was stopped"),
    ("pages/changes.js", "This scan stopped before it could be compared", "gated on run state stopped or partial in the same expression"),
    ("pages/monitoring.js", "Did not finish: not a full baseline", "said only for a failed or unreadable run (gated on its state)"),
    ("dash/flow-2d/main.js", "a run that did not finish on its own: the gate fills", "a code comment"),
    ("model.js", "export const VERSIONS_UNFINISHED_WHY = 'the version check did not finish'",
     "the version step's own end (pen 30 Nov 3b R2): model.noVersionWhy gives it only when coverage.services is stopped, failed, partly done or unread"),
)


def test_i_a_no_client_visible_file_says_the_scan_stopped_or_ended_before():
    for f in _ui_files(".js", ".css", ".html"):
        rel = f.relative_to(UI).as_posix()
        in_helper = False
        for no, line in enumerate(f.read_text().splitlines(), 1):
            if rel == "model.js" and line.startswith("export const uncheckedWhy = "):
                in_helper = True                                 # the one helper body: from here to the line that closes it
            helper_line, in_helper = in_helper, in_helper and not line.rstrip().endswith("');")
            if not re.search(r"stopped before|ended before|did not finish", line, re.I):   # "Ended before…" at a sentence start too
                continue
            if helper_line:
                continue
            assert any(rel == r and sub in line for r, sub, _why in PHRASE_EXEMPT), (rel, no, line.strip()[:120])


def test_i_a_the_run_again_halves_are_loopback_only():
    assert "model.ON_LAN || actionsOff(ctx) ? '' : ' Run the scan again to get a plan.'" in (UI / "pages" / "fix.js").read_text()   # T08b: nor while a Stop is out
    assert "M.ON_LAN ? '' : ' Run a full scan to see them.'" in (UI / "dash" / "flow-2d" / "main.js").read_text()
    assert "${M.ON_LAN ? '' : ' Run a full scan to see them.'}" in (UI / "dash" / "atlas" / "main.js").read_text()   # SAFETY T07: back on Live


def test_n3_the_status_dot_pulses_only_while_live():
    frame = (UI / "frame.js").read_text()
    assert "s.phase.live ? '<span class=\"live-dot\"></span>' : statusDot(s.run.state)" in frame
    assert "done: 'ok', partial: 'warn', stopped: 'warn', interrupted: 'warn', failed: 'bad', unreadable: 'bad', imported: 'signal'" in frame
    assert '#status-text\').innerHTML = `<span class="live-dot"></span>' not in frame
    css = (UI / "css" / "app.css").read_text()
    assert ".stat-dot.bad { background: var(--bad); }" in css and "animation" not in css.split(".stat-dot {")[1].split("\n")[0]


def test_n4_the_run_id_is_secondary():
    assert ".run-pick .run-id { color: var(--steel); font-size: var(--fs-xs); }" in (UI / "css" / "app.css").read_text()


# -- fix round 4 -----------------------------------------------------------------------------------------------
def test_r4_still_dots_and_longer_timeouts():
    assert '<span class="stat-dot idle"></span>' in (UI / "pages" / "devices.js").read_text()
    html = (APP_DIR / "templates" / "ui.html").read_text()
    assert '<b id="status-text"><span class="stat-dot idle"></span>Starting</b>' in html and "}, 30000);" in html
    net = (UI / "net.js").read_text()
    assert "withTimeout(120000" in net and "'slow'" in net
    assert "The report is taking longer than usual." in (UI / "pages" / "reports.js").read_text()


def test_r4_a_possible_only_drawer_has_its_own_advice_and_heading():
    frame = (UI / "frame.js").read_text()
    assert "Check the installed version against the vendor's or the distribution's security notice. Update it only if the notice says it is not yet fixed." in frame
    assert "`Devices where this may apply (${nDev(possible)})`" in frame and "${firm.length ? cveFixLines(id, firm).map(" in frame   # note 2: the fix line names product, version, devices


# -- fix round 5 ----------------------------------------------------------------------------------------------
SUBST_STRING_ALLOWED = {}      # file name -> reason, for a real quoted literal that needs ${ (none today)


def _scan_js(text):
    """(lines where `${` sits in a quoted string, True when quotes, templates, ( [ { and regex literals all balance)."""
    return _quoted_with_substitution(text, balance=True)


_REGEX_AFTER_WORD = ("return", "typeof", "in", "of", "case", "else", "do", "yield", "await", "void", "delete", "instanceof", "new")


def _quoted_with_substitution(text, balance=False):
    """Line numbers where `${` sits inside a '...' or "..." string. A small scanner that follows comments, quotes, regex
    literals and template literals (with ${ } nesting), so a quote inside a template, a regex or a comment is not mistaken
    for a string. With balance=True it also returns whether every quote closes on its line, every template closes, and
    every ( [ { is closed by its own kind. A `/` is a regex literal where an expression may start: after an operator,
    `(`, `,`, `=`, `:`, `[`, `!`, `&`, `|`, `?`, `{`, `}`, `;`, `=>`, at the start of a `${`, or after return, typeof and the like."""
    out, i, n, line = [], 0, len(text), 1
    stack = []                                   # open ( [ { and ${ (the template substitution): the closer each expects
    mode, quote, ok = "code", "", True
    prev, word = "", ""                          # the last significant character, and the last identifier when prev ends one
    while i < n:
        c, two = text[i], text[i:i + 2]
        if c == "\n":
            line += 1
        if mode == "code":
            if two == "//":
                j = text.find("\n", i); i = n if j < 0 else j; continue
            if two == "/*":
                j = text.find("*/", i + 2); j = n if j < 0 else j + 2
                line += text.count("\n", i, j); i = j; continue
            if c == "/" and (prev == "" or prev in "(,=:[!&|?{};+-*%<>~^" or (word in _REGEX_AFTER_WORD and (prev.isalnum() or prev == "_"))):
                j, inclass = i + 1, False
                while j < n and text[j] != "\n" and (text[j] != "/" or inclass):
                    if text[j] == "\\":
                        j += 1
                    elif text[j] == "[":
                        inclass = True
                    elif text[j] == "]":
                        inclass = False
                    j += 1
                if j < n and text[j] == "/":                           # a closed regex literal
                    line += text.count("\n", i, j)
                    i, prev, word = j + 1, "x", ""
                    continue
            if c in "'\"":
                mode, quote = "str", c
            elif c == "`":
                mode = "tpl"
            elif c in "([{":
                stack.append({"(": ")", "[": "]", "{": "}"}[c])
            elif c in ")]}":
                if stack and stack[-1] == c:
                    stack.pop()
                elif stack and stack[-1] == "tpl}" and c == "}":
                    stack.pop(); mode = "tpl"
                else:
                    ok = False
            if c.isalnum() or c == "_":
                k = i
                while k < n and (text[k].isalnum() or text[k] == "_"):
                    k += 1
                word, prev, i = text[i:k], "x", k
                continue
            if not c.isspace():
                prev, word = c, ""
        elif mode == "str":
            if c == "\\":
                i += 2; continue
            if c == quote:
                mode, prev, word = "code", "x", ""
            elif c == "\n":
                mode = "code"; ok = False                        # a quote that never closed on its line
            elif two == "${":
                out.append(line)
        else:                                     # template literal
            if c == "\\":
                i += 2; continue
            if c == "`":
                mode, prev, word = "code", "x", ""
            elif two == "${":
                stack.append("tpl}"); mode, prev, word = "code", "", ""; i += 2; continue
        i += 1
    if balance:
        return out, ok and mode == "code" and not stack
    return out


def test_no_quoted_string_holds_a_template_substitution():
    for f in list((UI).rglob("*.js")) + list((APP_DIR / "static_analyst").rglob("*.js")):
        if f.name in SUBST_STRING_ALLOWED:
            continue
        assert not _quoted_with_substitution(f.read_text()), (f, _quoted_with_substitution(f.read_text()))
    assert _quoted_with_substitution("a = 'x ${y} z';") == [1]
    assert _quoted_with_substitution('a = "x ${y} z";') == [1]
    assert not _quoted_with_substitution("a = `x ${y ? 'a' : 'b'} z`;")
    assert _quoted_with_substitution("a = `${q ? 'x' : 'y ${z}'}`;") == [1]
    assert not _quoted_with_substitution("// it's ${x}\nb = `${f(`${g}`)}`;")


# -- Task 5b -----------------------------------------------------------------------------------------------------
def test_5b_the_three_notes_use_the_one_helper():
    for name in ("pages/fix.js", "pages/vulns.js", "pages/devices.js"):
        text = (UI / name).read_text()
        assert "did not finish" not in text and ("uncheckedWhy" in text or "whyNot(ctx, model, s)" in text), name   # T08b: whyNot wraps it
    assert "model.capFirst(whyNot(ctx, model, s))}, so only findings are ranked here" in (UI / "pages" / "fix.js").read_text()   # T08b: whyNot wraps it


def test_5b_a_fixture_kind_without_vulns_data_plants_no_vuln_finding(tmp_path):
    import json
    import ui_fixture
    for kind in ui_fixture.KINDS:
        root = tmp_path / kind
        run_dir, _ = ui_fixture.plant(root, kind)
        has_vulns = (run_dir / "vulns.json").exists()
        fnd = run_dir / "findings.json"
        rules = [f["rule"] for f in json.loads(fnd.read_text())["findings"]] if fnd.exists() else []
        rows = has_vulns and json.loads((run_dir / "vulns.json").read_text())["vulns"]
        if not rows:            # no vulns data, or a lookup that matched nothing (kind "noversion", pen 30 Nov 3b): no vuln finding
            assert not [r for r in rules if r.startswith("vuln-")], (kind, rules)
        elif fnd.exists():
            assert "vuln-kev-banner" in rules, kind


# -- Task 5c ---------------------------------------------------------------------------------------------------
def test_5c_the_how_sure_tiers_are_the_totals():
    vulns = (UI / "pages" / "vulns.js").read_text()
    assert "confirmed: T.confirmed, likely: T.likely, possible: T.possible" in vulns   # NEXT 263; review 3b336c8f MUST-1: model.totals confirmed
    assert "for (const r of rows) tier[tierOf(r)]++" not in vulns
    assert "{ confirmed: null, likely: null, possible: null }" in vulns          # a check that did not run reads "—", never 0


def test_5c_device_counts_in_the_text_are_the_totals():
    assert "ui.fmt(model.totals(s).devices)} ${model.pl(model.totals(s).devices, 'device', 'devices')}<small>" in (UI / "pages" / "fix.js").read_text()
    assert "ui.fmt(model.totals(feed.state).devices)} device" in (UI / "pages" / "devices.js").read_text()
    assert "fmt(totals(feed.state).devices)} ${model.pl(totals(feed.state).devices, 'device', 'devices')} found. Select" in (UI / "frame.js").read_text()


def test_5c_known_exploited_fixes_read_a_dash_when_the_check_did_not_run():
    fix = (UI / "pages" / "fix.js").read_text()
    # NEXT 354 M2: a KB with no CISA list reads the same dash with its own words (test_ui_fix_static.py pins the same)
    assert "<b>${ranRan && !kevOff ? kevN : '—'}</b>" in fix and "ranRan ? 'on the CISA list' : 'not checked in this scan'" in fix
    assert "fx-big${ranRan && !kevOff ? ' kev' : ''}" in fix


def test_5c_the_helper_names_the_check():
    assert "this scan ended before the check for known vulnerabilities ran" in (UI / "model.js").read_text()


def test_5c_the_prefix_does_not_repeat_the_area():
    assert "`<p class=\"steel\">Not checked: ${esc(held ? held.why : model.deviceWhy(v, feed.state, model.uncheckedWhy(feed.state)))}." in (UI / "frame.js").read_text()   # T07d: a Stop out says its words
    assert "Not checked: ${esc(whyNot(ctx, model.forDevice(model, v), feed.state))}</span>`" in (UI / "ledger.js").read_text()
    assert "lan = feed.devices()" not in (UI / "pages" / "fix.js").read_text()


# -- Task 5d: the pen's XSS audit (F1-F4): scalars from the wire never land raw in HTML --------------------------
ANALYST_MAIN = APP_DIR / "static_analyst" / "pipeline" / "main.js"


def test_5d_f1_sevmark_takes_only_a_level_key():
    frame, model = (UI / "frame.js").read_text(), (UI / "model.js").read_text()
    assert "export const levelClass = (l) => (typeof l === 'string' && Object.hasOwn(LEVEL_LABEL, l) ? l : 'unknown');" in model
    mark = re.search(r"^const sevMark = .*$", frame, re.M).group(0)
    assert "levelClass(s)" in mark and "class=\"sev ${k}\"" in mark and "${s}" not in mark
    assert "LEVEL_LABEL[s]" not in mark                             # the label is the key's, never the raw value's


def test_5d_f1_the_feed_closes_the_finding_severity():
    feed = (UI / "feed.js").read_text()
    assert "const severityKey = (s) => (SEVERITIES.includes(s) ? s : 'unknown');" in feed
    case = re.search(r"case 'finding': .*$", feed, re.M).group(0)
    assert "severity: severityKey(e.finding?.severity)" in case and case.index("...e.finding") < case.index("severity:")


def test_5d_f1_the_plan_level_classes_are_level_keys():
    fix = (UI / "pages" / "fix.js").read_text()
    assert "lv-${it.level}" not in fix and "lv-${st.it.level}" not in fix
    assert fix.count("lv-${levelClass(") == 2


def test_5d_f2_model_totals_keeps_finite_numbers_only():
    model = (UI / "model.js").read_text()
    assert "const num = (x) => (typeof x === 'number' && Number.isFinite(x) ? x : null);" in model
    body = model[model.index("export function totals(state)"):]
    body = body[:body.index("\n}\n")]
    reads = re.findall(r"(?<![\w.])(?:T|bs)\.\w+", body)
    assert reads and all(re.search(rf"num\({re.escape(r)}\)", body) for r in reads if r != "T.by_severity"), reads
    assert len(re.findall(r"num\((?:T|bs)\.\w+\)", body)) == len([r for r in reads if r != "T.by_severity"])


def test_5d_f2_every_totals_read_goes_through_model_totals():
    for f in _ui_files(".js"):
        if f.name == "model.js" and f.parent == UI:
            continue
        if f.name == "feed.js" and f.parent == UI:
            continue                                             # feed.js only hands snapshot.totals to the state
        hits = re.findall(r"\.totals\s*(?:\??\.|\[)", f.read_text())        # any alias: s.totals.kev, feed.state.totals?.x
        assert not hits, (f, hits)


def test_5d_f3_ports_are_numbers_in_html():
    model = (UI / "model.js").read_text()
    assert "export const portText = (p) => (Number.isInteger(p) && p >= 0 ? String(p) : '—');" in model
    for f in _ui_files(".js"):
        assert not re.findall(r"\$\{[\w.?]*\.port\}", f.read_text()), f
    assert (UI / "frame.js").read_text().count("${portText(p.port)}") == 3
    assert (UI / "frame.js").read_text().count("${portText(r.port)}") == 4   # + a fragile device's CVE rows (fragileCves) + the CVE panel's device rows (note 2)
    # NEXT 512: opened, closed and filtered port rows each go through portText
    assert (UI / "pages" / "changes.js").read_text().count("${portText(p.port)}") == 3


def test_5d_f4_stage_and_run_states_in_attributes_are_known_words():
    main = ANALYST_MAIN.read_text()
    assert "const stKey = (st) => (typeof st === 'string' && STATE_KEYS.has(st) ? st : 'unknown');" in main
    assert not re.findall(r"\$\{(?:s\.state|st)\}|: s\.state\}", main)
    for want in ('data-s="${stKey(st)}"', 'class="ap-br ${stKey(s.state)}"', 'class="ap-br0 ${stKey(s.state)}"',
                 'data-s="${stKey(s.state)}"', "data-s=\"${s.skipPending != null ? 'skipped' : stKey(s.state)}\""):
        assert want in main, want


# -- Task 5d follow-up ------------------------------------------------------------------------------------------
def test_5d_reports_numbers_go_through_the_dash_formatter():
    """A live run with vulns not yet run has null totals: the Reports page prints "—", never "null"."""
    rp = (UI / "pages" / "reports.js").read_text()
    assert "const fmtN = (n) => (n == null ? '—' : String(n));" in rp
    assert "live ? `${fmtN(lan.kev)} <span class=\"muted\">so far</span>`" in rp
    assert not re.findall(r"\$\{(?:lan|st|T|t)\.[\w.\[\]]+\}", rp), re.findall(r"\$\{(?:lan|st|T|t)\.[\w.\[\]]+\}", rp)
    assert "${lan.cves == null ? '—' : lan.cves}" not in rp and "${ran ? lan.rows :" not in rp


def test_5e_every_ui_file_balances_its_quotes_templates_and_braces():
    for f in list(UI.rglob("*.js")) + list((APP_DIR / "static_analyst").rglob("*.js")):
        _, ok = _scan_js(f.read_text())
        assert ok, f
    assert _scan_js("a = `x ${y` + 1;")[1] is False and _scan_js("a = {b: 1;")[1] is False
    for broken in ("x = 'It's broken';", "x = 'abc\ny = 1;", "f(a, b;", "f(a));", "a = [1, 2);"):
        assert _scan_js(broken)[1] is False, broken
    for fine in ("x = a => /['\"]/.test(a);", "function f(s) { return /'/.test(s); }", "f(/\"/, 1);", "t = `${/\"/.test(s)}`;", "y = a ? /'/ : /\"/;",
                 "x = /['\"]/.test(y);", "f(a, `${g(b)}`);", "x = a / b / c;", "y = s.replace(/\\s+/g, '');"):
        assert _scan_js(fine)[1] is True, fine


# -- Task 5e -----------------------------------------------------------------------------------------------------
import ast as _ast                       # noqa: E402  (kept next to the tests that use it)

SPLIT_READERS = {                       # who may read the raw rows `state.vulns`, and why
    "feed.js": "makes the split",
    "pages/vulns.js": "the page lists possible rows apart, from the same rows",
    "frame.js": "the CVE drawer lists every row of one CVE, possible ones under their own mark",
}


def test_5e_i1_only_the_split_reads_raw_vuln_rows():
    for f in UI.rglob("*.js"):
        rel = f.relative_to(UI).as_posix()
        hits = re.findall(r"\b(?:state|s)\.vulns\b", f.read_text())
        assert not hits or rel in SPLIT_READERS, (rel, "reads raw rows; use state.headline or v.vulns")
    feed = (UI / "feed.js").read_text()
    assert "tierOf(r)" in feed and "v.possible.push(row)" in feed and "t !== 'ruled_out'" in feed
    assert "export function tierOf" in (UI / "catalog.js").read_text() and "'fixed by distro backport'" in (UI / "catalog.js").read_text()
    for name in ("pages/plan.js", "pages/patching.js"):
        assert "headline" in (UI / name).read_text(), name
    assert "v.possible.length ? `<h3>Possible, listed apart and not counted (${v.possible.length})</h3>" in (UI / "frame.js").read_text()


def test_5e_i1_the_full_fixture_headline_counts_agree_with_the_totals():
    import ui_fixture
    from scanengine.report_vulns import tier, vuln_totals
    rows = ui_fixture.VULNS
    headline = [r for r in rows if tier(r) in ("confirmed", "likely")]
    # VULN-ACCURACY-29N: the fixture's banner KEV row (2002) is possible too, version banner only
    assert [r["cve"] for r in rows if tier(r) == "possible"] == ["CVE-2026-2002", "CVE-2026-2004"]
    assert sum(1 for r in headline if r["kev"]) == vuln_totals(rows, [], ui_fixture.RULED_OUT_ROWS)["kev"] == 0
    assert "CVE-2026-2004" not in [r["cve"] for r in headline]               # so no plan item and no KEV mark for it
    assert [d["id"] for f in ui_fixture.FINDINGS["findings"] if f["rule"] == "vuln-kev-banner" for d in f["devices"]] == ["192.0.2.20"]


def test_5e_i2_no_device_list_reads_not_checked():
    assert "noDevs ? (halting || checkingSlot() ? 'Not checked yet' : 'Not checked in this scan') : halting || checkingSlot() ? 'None found yet in this scan.' : 'None found'" in (UI / "dash" / "atlas" / "main.js").read_text()
    frame = (UI / "frame.js").read_text()
    assert "totals(s).devices == null ? (heldNow() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in frame   # F3 (pen 30 Nov, N3 ruling a): a stop out or the slot not read is no end: 'not checked yet'
    reports = (UI / "pages" / "reports.js").read_text()
    assert "n: t.devices," in reports and "t.devices ?? devices.length" not in reports and "lan.n == null" in reports
    assert "model.totals(feed.state).devices == null ? (he?.() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in (UI / "pages" / "vulns.js").read_text()   # F3 (pen 30 Nov): a hold says 'not checked yet'
    assert "t.devices == null ? (ctx && heldEnd(ctx) ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in (UI / "ledger.js").read_text()   # F3 (pen 30 Nov): a hold says 'not checked yet'


def test_5e_i3_partial_is_a_finished_run():
    model = (UI / "model.js").read_text()
    body = model[model.index("export const uncheckedWhy"):model.index("export const capFirst")]
    assert "state.run?.state === 'partial' && (state.coverage?.vulns?.state === 'failed'" in body
    assert "['done', 'partial', 'imported']" in body
    assert "['stopped', 'interrupted'].includes(s.run.state) ? 'This scan stopped before" in (UI / "pages" / "changes.js").read_text()


def test_5e_m1_device_counts_are_the_totals():
    for name, needle in (("frame.js", "fmt(totals(s).devices)} ${model.pl(totals(s).devices, 'device', 'devices')} found"), ("pages/vulns.js", "fmt(model.totals(feed.state).devices)} ${model.pl(model.totals(feed.state).devices, 'device was', 'devices were')} found"),
                         ("pages/changes.js", "This scan: ${ui.fmt(nDev)}"), ("pages/settings.js", "fmt(ctx.model.totals(st).devices)"),
                         ("pages/devices.js", "fmt(model.totals(feed.state).devices)} ${model.pl(")):
        assert needle in (UI / name).read_text(), name


def test_5e_m2_tool_names_are_banned_in_every_lan_served_static_file():
    for f in (APP_DIR / "static").rglob("*"):
        if f.is_file() and f.suffix in (".js", ".css", ".html", ".json", ".svg", ".txt", ".map"):
            raw = f.read_text(errors="replace")
            assert not [t for t in TOOLS if t in raw.lower() or t in _normalised(raw)], f


def test_5e_m2_no_totals_read_outside_model_and_feed_even_through_an_alias():
    for f in _ui_files(".js"):
        if f.name in ("model.js", "feed.js") and f.parent == UI:
            continue
        code = "\n".join(re.sub(r"\s//\s.*$", "", l) for l in f.read_text().splitlines() if not l.lstrip().startswith(("//", "*", "/*")))
        hits = re.findall(r"\.totals\b(?!\s*\()", code)             # `const t = s.totals` and `x.totals = ...`, not model.totals(s)
        assert not hits, (f, hits)


def test_5e_m3_unmatched_lan_devices_are_other_addresses():
    model = (UI / "model.js").read_text()
    assert "label: 'Other addresses'" in model and "else other.devices.push(v)" in model and "else ext.devices.push(v)" not in model
    assert "Other addresses" in (UI / "pages" / "settings.js").read_text()


def test_5e_m4_a_ruled_out_row_is_a_tier_and_counts_nowhere():
    assert "if (row.status === 'fixed by distro backport') return 'ruled_out';" in (UI / "catalog.js").read_text()


def test_5e_m5_live_wording_is_gated_on_phase_live():
    assert "feed.state.phase.live ? 'Devices appear here the moment they answer.'" in (UI / "ledger.js").read_text()
    assert "s.phase.live && !halting && !noDevs ? ' · looking' : ''" in (UI / "dash" / "atlas" / "main.js").read_text()   # SAFETY T07: and never while stopping (pen item 5: the card's headline)
    settings = (UI / "pages" / "settings.js").read_text()
    assert "found${st.phase.live ? ' so far' : ''}" in settings and "st.phase.live ? 'No networks found yet." in settings


def test_5e_c_no_decision_id_in_visible_text():
    for f in _ui_files(".js", ".html"):
        for no, line in enumerate(f.read_text().splitlines(), 1):
            code = re.sub(r"\s//\s.*$", "", line)                             # a trailing code comment stays
            if code.lstrip().startswith(("//", "*", "/*")):
                continue
            ids = [m for m in re.findall(r"\b[A-Z]{2,}-\d+\b", code) if not m.startswith(("CVE-", "UTF-", "ISO-"))]
            assert not ids, (f, no, ids)
    assert "(PATCH-1)" not in "".join(f.read_text() for f in _ui_files(".js"))


# -- T6 sweep: S1, P1, L-CSV, plurals --------------------------------------------------------------------------
def test_5e_s1_a_run_without_a_report_makes_no_report_request():
    frame = (UI / "frame.js").read_text()
    assert "report.html = flag.html === true ? await headOk(" in frame and "report.pdf = flag.pdf === true ? await headOk(" in frame
    assert "markReport," in frame and "ctx.markReport(" in (UI / "pages" / "reports.js").read_text()


def test_next87_m2_make_report_rereads_which_files_the_run_has():
    # NEXT 87 m2: "Make report" no longer assumes a PDF was written (a failed print leaves report.html only): the page asks the
    # feed again, whose run.report says which files the run folder holds now, and probes only those
    frame = (UI / "frame.js").read_text()
    assert "report: { html: true, pdf: true }" not in frame
    mark = frame[frame.index("async function markReport(made)"):]
    mark = mark[:mark.index("\n}\n")]
    assert "await getJSON(`/api/runs/${encodeURIComponent(boot.site.site)}/${encodeURIComponent(boot.run.id)}/feed`)" in mark
    assert "report: fresh?.run?.report || {}" in mark and "return probeReport();" in mark
    reports = (UI / "pages" / "reports.js").read_text()
    assert "ctx.probeReport()" not in reports        # every outcome re-reads the files: a 503 after report.html was written included


def test_next87_m1_possible_reads_as_the_client_report_says():
    # NEXT 87 m1: one wording for the possible tier, the client report's; VULN-ACCURACY-29N: the
    # possible tier now holds four reasons, each in the same words in the report and the console
    from scanengine.report_vulns import POSSIBLE_REASONS
    catalog = (UI / "catalog.js").read_text().replace("\\'", "'")   # JS escapes an apostrophe inside '...'
    for code, words in POSSIBLE_REASONS.items():
        assert f"{code}: '{words}'" in catalog, code
    assert "the distribution has most likely patched" in POSSIBLE_REASONS["unverified"]
    files = _ui_files(".js")
    assert not [f for f in files if "maker may already" in f.read_text().lower()]
    assert "possible: 'Possible: listed apart, not confirmed'" in (UI / "model.js").read_text()
    assert "`Possible: ${POSSIBLE_WHY[possibleWhy(row)]}`" in (UI / "model.js").read_text()
    assert "hint: \"Listed apart, not counted: version banner only (or a version seen in the web server's response), distro-patched, client-side or disputed\"" in (UI / "pages" / "vulns.js").read_text()


def test_5e_p1_a_level_row_reads_a_dash_when_the_check_did_not_run():
    devices = (UI / "pages" / "devices.js").read_text()
    assert "const noCheck = !model.matchingRan(s) && model.matchingDone(s);" in devices and "<b>${noCheck ? '—' : fmt(o.n)}</b>" in devices


def test_5e_l_csv_is_not_offered_on_lan():
    # B1 Reports (ui-3): the CSV is a real link now (/runs/{site}/{run}/cves.csv), still never on LAN, and only for a run that checked
    assert "const csv = !ctx.lan && ran ? `<a class=\"btn rp-btn\" href=\"${base}/cves.csv\" download>CSV</a>` : '';" in (UI / "pages" / "reports.js").read_text()


def test_5e_plurals_use_the_one_helper():
    assert "export const pl = (n, one, many) => (n === 1 ? one : many);" in (UI / "model.js").read_text()
    frame = (UI / "frame.js").read_text()
    assert "known-exploited ${model.pl(t.kev, 'match', 'matches')}" in frame and "different ${model.pl(t.unique, 'CVE', 'CVEs')}" in frame
    assert "${model.pl(T.kev, 'match', 'matches')} on ${fmt(kevDevs)}" in (UI / "pages" / "vulns.js").read_text()


# -- Task 5e review round (5e-2) ----------------------------------------------------------------------------------
def test_5e2_the_dashboard_picture_reads_not_checked_on_a_no_device_run():
    flow = (UI / "dash" / "atlas" / "main.js").read_text()          # T07: the Live scene is dash/atlas
    assert "const noDevs = ended && M.totals(s).devices == null;" in flow
    assert "const dash = ended && !n && (noDevs || halting || unconfirmed || checking);" in flow and "fitBig(`${n ? fmt(n) : 'None'}`, true)" in flow   # demo walk item 9: the dash with its reason                        # the big device count after the run
    # pen item 5 (29 Nov): the levels line is gone; a no-device run heads the card "Devices not checked" and shows no numbers
    assert ": noDevs ? 'Devices not checked'" in flow and "const head = !all.length || noDevs ?" in flow
    assert "const nums = all.length && !noDevs ?" in flow
    assert "found${nets ? ` on ${fmt(nets)} network${nets > 1 ? 's' : ''}` : ''}.`" in flow   # the network count: the sub line after the run
    assert "filter((n) => n.id !== 'external' && n.id !== 'other').length" in flow                  # item 13


def test_5e2_the_devices_page_on_a_no_device_run():
    devices = (UI / "pages" / "devices.js").read_text()
    assert "Devices: not checked in this scan." in devices and "noDev ? 'Not checked in this scan.' : 'No device found yet.'" in devices
    assert "noDev ? 'not checked' :" in devices and "<b>${noDev ? '—' : fmt(st[x.id])}</b>" in devices
    assert "[...v.vulns, ...v.possible].map((r) => r.cve)" in devices


def test_5e2_the_top_bar_word_for_a_partial_run_is_short():
    frame = (UI / "frame.js").read_text()
    assert "'Scan complete, partly'" in frame and "$('#status-text').title = own(clientPhase(s))" in frame


def test_5e2_the_cve_drawer_counts_each_group():
    frame = (UI / "frame.js").read_text()
    assert "Devices with this vulnerability (${nDev(firm)})" in frame and "Possible on ${nDev(possible)} ${model.pl(" in frame


def test_5e2_plurals_at_the_listed_sites():
    for name, needle in (("frame.js", "model.pl(totals(s).devices, 'device', 'devices')} found`, 'found'"),
                         ("pages/vulns.js", "model.pl(list.length, 'CVE', 'CVEs')} shown"), ("ledger.js", "model.pl(t.matches, 'match', 'matches')"),
                         ("pages/settings.js", "ctx.model.pl(ctx.model.totals(st).devices, 'device', 'devices')} found"),
                         ("pages/patching.js", "ctx.model.pl(kevFix, 'fix', 'fixes')"), ("pages/patching.js", "ctx.model.pl(selCves.size, 'CVE', 'CVEs')"),
                         ("pages/services.js", "model.pl(withPorts, 'device', 'devices')} with open ports"),   # T11b: the catalogue's site became the head figure
                         ("pages/fix.js", "model.pl(all.size, 'device', 'devices')} that need attention")):
        assert needle in (UI / name).read_text(), (name, needle)


def test_5e2_the_lan_failed_sentence_is_the_one_the_model_matches():
    import sys
    from app import feedview
    assert feedview.PLAIN_REASON["failed"] in (UI / "model.js").read_text()
    assert "read in two places only: model.uncheckedWhy" in (UI / "feed.js").read_text()   # + main.js stepStrip (review 34ca2095 NIT 3)


def test_5e2_the_scanner_catches_what_the_reviewer_showed_passing():
    for broken in ("x = 'It's broken';", "x = 'abc", "f(a, b;", "f(a));"):
        assert _scan_js(broken)[1] is False, broken
    for f in list(UI.rglob("*.js")) + list((APP_DIR / "static_analyst").rglob("*.js")):
        assert _scan_js(f.read_text())[1] is True, f


def test_5e2_monitoring_baseline_words_follow_the_run_state():
    mon = (UI / "pages" / "monitoring.js").read_text()
    assert "['stopped', 'interrupted'].includes(rs) ? 'Stopped part way: not a full baseline'" in mon


def test_5e2_a_possible_only_device_says_no_confirmed_or_likely_vulnerability():
    frame = (UI / "frame.js").read_text()
    assert "v.possible.length ? 'No confirmed or likely vulnerability'" in frame and frame.count("No confirmed or likely vulnerability") == 3


def test_5e2_the_fallback_stubs_follow_the_page_rules():
    frame = (UI / "frame.js").read_text()
    assert "LAN || heldWords(PAGE_CTX) ? '' : '<button class=\"btn small\" data-soon=\"Exports every match as a CSV file" in frame   # SAFETY sweep B1
    assert "${fmt(totals(feed.state).devices)}</td>" in frame and "!model.matchingRan(feed.state) ? 'Not checked' : v.possible.length" in frame


# -- Task 5e fix round 3 (5e-3) ------------------------------------------------------------------------------------
def test_5e3_the_baseline_words_for_each_end_state():
    mon = (UI / "pages" / "monitoring.js").read_text()
    assert "['stopped', 'interrupted'].includes(rs) ? 'Stopped part way: not a full baseline'" in mon
    assert "['failed', 'unreadable'].includes(rs) ? 'Did not finish: not a full baseline' : ctx.model.noneChecked(feed.state) ? 'No device was fully checked: not a full baseline' : 'This scan is the baseline'" in mon   # NEXT 261 (2)
    assert "${esc(baseWord)}" in mon and "stopped ? 'Stopped" not in mon


def test_5e3_the_small_fixes():
    frame, ledger, devices = (UI / "frame.js").read_text(), (UI / "ledger.js").read_text(), (UI / "pages" / "devices.js").read_text()
    assert "'Devices: not checked in this scan.') : `${fmt(totals(feed.state).devices)}" in frame           # the stub head
    assert "Patch all ${nDev(firm)}" in frame
    assert "with known vulnerabilities ·" in ledger and "model.pl(t.devicesWithCve" not in ledger
    assert "'Not checked in this scan.') : 'No device matches. Clear the filters or the search.'" in devices
    assert "${noDev ? 'not checked' : ST.map(" in devices and "(noDev ? '' : chip('all', 'All'" in devices
    assert "v.possible.length ? 'No confirmed or likely vulnerability' : 'None found'" in devices
    assert "v.possible.length ? 'No confirmed or likely vulnerability' : 'None found'}" in frame            # the minibar of the stub list
    live = (UI / "dash" / "atlas" / "main.js").read_text()   # pen item 5 (29 Nov): the per-level line is gone; "yet" while not ended
    assert "(yet ? 'No problem known yet.' : `${checked.length === all.length ? `No device has a ${what}`" in live and "${yet ? ' so far' : ''}." in live   # b9 honesty 10


def test_next94_ma_a_made_report_shows_even_when_the_re_read_fails():
    # NEXT 94 m-a: after a 2xx "Make report", a failed feed re-read still shows the report (report.html exists): {html: true}
    frame = (UI / "frame.js").read_text()
    mark = frame[frame.index("async function markReport(made)"):]
    mark = mark[:mark.index("\n}\n")]
    assert "catch { if (made) feed.meta.run = { ...feed.meta.run, report: { ...reportFlag(), html: true, pdf: true } }; }" in mark
    reports = (UI / "pages" / "reports.js").read_text()
    assert "await ctx.markReport(ok === true);" in reports


def test_next94_mb_the_slow_toast_promises_only_what_the_page_does():
    # NEXT 94 m-b: after a 120 s abort the page re-reads once a minute later, and the toast says exactly that
    reports = (UI / "pages" / "reports.js").read_text()
    assert "It appears here when it is ready" not in reports
    assert "The report is taking longer than usual.</b> This page checks again in a minute." in reports
    assert "if (ok === 'slow') setTimeout(() => ctx.markReport(false), 60000);" in reports


def test_next95_b1_make_report_is_disabled_while_a_print_runs_and_comes_back_on_every_end():
    # NEXT 95 m-b1: during the slow wait the button stayed live, so a second click started a second print
    reports = (UI / "pages" / "reports.js").read_text()
    assert "last = '', making = false" in reports and "data-make-report${making ? ' disabled' : ''}" in reports
    make = reports[reports.index("async function makeReport()"):]
    make = make[:make.index("\n  }\n")]
    assert "if (making) return;" in make and "making = true;" in make
    assert "try {" in make and "} finally { making = false;" in make          # success, failure and abort all re-enable it
    assert make.index("making = true;") < make.index("await postForm")


def test_next95_a1_the_2xx_fallback_also_says_a_pdf_exists():
    # NEXT 95 m-a1: a 2xx means render_pdf succeeded (it raises on a missing or empty PDF, report.py:1037-1038)
    frame = (UI / "frame.js").read_text()
    mark = frame[frame.index("async function markReport(made)"):]
    mark = mark[:mark.index("\n}\n")]
    assert "html: true, pdf: true" in mark


def test_next101_m3_a_409_is_its_own_toast_not_could_not_be_made():
    # NEXT 101 M3: a print already under way (a second tab, the 'slow' re-enable) is 409; say so
    net = (UI / "net.js").read_text()
    post = net[net.index("export const postForm"):]
    # only the being-made 409 is 'busy': a purge, a still-running run or a ReportError 409 is a failure, which since NEXT 458a
    # carries the server's own detail ({detail}: tests/test_next458a_reports_links_node.py runs it)
    assert "r.json().catch(() => null)" in post
    assert "if (r.status === 409 && d !== null && d.startsWith('a report is being made')) return 'busy';" in post
    assert post.index("r.json()") < post.index("'busy'")
    reports = (UI / "pages" / "reports.js").read_text()
    make = reports[reports.index("async function makeReport()"):]
    make = make[:make.index("\n  }\n")]
    assert "ok === 'busy' ? '<b>A report is already being made for this run.</b>" in make
    assert make.index("ok === 'busy'") < make.index("could not be made")          # before the generic failure line
    assert "if (ok === 'busy') setTimeout(() => ctx.markReport(false)" in make


def test_the_narrow_nav_strip_scrolls_without_a_drawn_scrollbar():
    """T6 fix wave 1 item 11 (pen ruling): at 390 px Firefox drew a white scrollbar under the sideways nav strip. The
    narrow-width `.side` rule hides it (scrollbar-width: none) and still scrolls (overflow-x: auto)."""
    css = (UI / "css" / "app.css").read_text()
    narrow = css[css.index("@media (max-width: 860px) {"):]
    side = re.search(r"\n\s*\.side \{([^}]*)\}", narrow)
    assert side, "the narrow-width .side rule"
    assert "overflow-x: auto;" in side.group(1) and "scrollbar-width: none;" in side.group(1), side.group(1)


def test_dashboard_card_links_to_the_live_dashboard():
    """P2 R7, P2b: the dashboard's card for this console's own run is its live dashboard's link (never the classic run page): no call button, no POST from it;
    another console's run keeps the outside card. postAnswer (the stop's helper) is the loopback bundle's only."""
    frame = (UI / "frame.js").read_text()
    draw = next(l for l in frame.splitlines() if l.startswith("const drawScanCard"))
    assert "scanMod.runCard(scanState)" in draw and "postForm" not in draw and "postAnswer" not in draw
    assert "scanState.run_id !== boot.run?.id" in draw                 # P2b: never over the run the page shows
    page = (SCAN_PAGE_DIR / "page.js").read_text()
    run_card = page[page.index("export function runCard(st, page = false)"):]      # B1: page = true only on the Scan page itself
    run_card = run_card[:run_card.index("\n}\n")]
    assert "st && st.here === true && st.site ? (page ? ownRunScreen(st) : ownRunLine(st)) : scanningCard(st)" in run_card
    own = page[page.index("function ownRunLine(st)"):]
    own = own[:own.index("\n}\n")]
    assert "Your scan is running" in own and '<a class="btn small" href="/ui?site=' in own and "/runs/" not in own
    assert "data-call" not in own and "callBtn" not in own and "send(" not in own
    users = [f.name for f in list(UI.rglob("*.js")) + list(SCAN_PAGE_DIR.rglob("*.js"))
             if "postAnswer(" in f.read_text() and f.name != "net.js"]
    assert sorted(users) == ["page.js", "uistop.js"], users   # the /ui Stop (the run page's runstop.js went, 458a) and the Scan page's click (item 9)


# -- T06A review (27 Nov): print keeps the run-state words; every font carries its licence; the CSS fetches nothing outside ----------
def _css_block(css, head):
    start = css.index(head)
    depth = 0
    for i in range(start, len(css)):
        if css[i] == "{":
            depth += 1
        elif css[i] == "}":
            depth -= 1
            if depth == 0:
                return css[start:i + 1]
    raise AssertionError(f"{head} is not closed")


def test_t06a_print_never_hides_the_run_state_words():
    """MUST-1: the top bar is the only place some pages say how the run ended (stopped, partly finished, the failed-stop line),
    so print keeps it as a plain header and hides only its controls."""
    block = _css_block((UI / "css" / "app.css").read_text(), "@media print {")
    for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", block):
        if "display: none" not in body and "visibility: hidden" not in body:
            continue
        for one in (re.sub(r"\s*([>+~])\s*", r" \1 ", x.strip()) for x in sel.split(",")):   # ".top>*" reads as ".top > *" (T07 review NIT-3)
            last = one.split()[-1]
            assert last not in (".top", "header", ".status", "#status", ".ui-stop"), one
            assert not (".top" in one and last.lstrip(">") in ("*", "")), one      # no blanket hide of the bar's children
            assert "status-row" not in one and "status-text" not in one and not last.startswith(".ui-stop-line"), one
    assert ".top { display: flex !important;" in block
    html = (APP_DIR / "templates" / "ui.html").read_text()
    top = html[html.index('<header class="top">'):html.index("</header>")]
    assert 'id="status-text"' in top


def test_t06a_every_font_has_its_licence_and_the_css_fetches_nothing_outside():
    """SHOULD-4: a woff2 never ships without its OFL file, every @font-face url exists, and no stylesheet imports or loads a URL."""
    fonts = UI / "fonts"
    woffs = sorted(fonts.glob("*.woff2"))
    assert woffs
    for f in woffs:
        family = f.stem.split("-")[0].lower()
        assert (fonts / f"OFL-{family}.txt").is_file(), f.name
    tokens = (UI / "tokens.css").read_text()
    faces = re.findall(r"@font-face\s*\{[^}]*\}", tokens)
    assert len(faces) >= 7
    for face in faces:
        urls = re.findall(r"url\(\s*['\"]?([^'\")]+)", face)
        assert urls, face
        for u in urls:
            assert (UI / u).is_file(), u
    for f in _ui_files(".css"):
        text = f.read_text()
        assert "@import" not in text, f
        assert not re.search(r"url\(\s*['\"]?(?:https?:)?//", text), f
