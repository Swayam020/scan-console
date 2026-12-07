"""T06 SAFETY (27 Nov): the suite nav (b3 nav-1..4, card.md "Suite nav"; the pen's 11:27 tab list; Swayam's pick for the LAN view).
Static pins: the LAN gates (no Scan this network, no Stop, no Platform group), every planned tab opens the one shared planned page
with card.md's words, every page has its surface, counts only through model.totals, and the band keeps the Scan button's gate."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app/static/ui"
FRAME = UI / "frame.js"
PLANNED = UI / "pages/planned.js"
SHELL = REPO / "app/templates/ui.html"


def _code(js: str) -> str:
    return re.sub(r"(^|\s)//[^\n]*", r"\1", js)


def _nav(frame: str) -> str:
    return frame[frame.index("const PLATFORM = {"):frame.index("let route = ")]           # T06b: the Platform group is built before NAV


def test_overview_and_seven_groups_in_the_approved_order():
    nav = _nav(_code(FRAME.read_text()))
    nav = nav[nav.index("const NAV = ["):].replace("...(LAN ? [] : [PLATFORM]),", "{ group: 'platform', label: 'Platform' }")
    groups = re.findall(r"\{ group: '(\w+)', label: '(\w+)'", nav)
    assert groups == [("scan", "Scan"), ("results", "Results"), ("fix", "Fix"), ("prove", "Prove"), ("monitor", "Monitor"),
                      ("report", "Report"), ("platform", "Platform")]
    assert "More" not in nav                                            # nothing behind "More"


def test_the_lan_view_has_no_scan_no_stop_and_no_platform_group():
    frame = _code(FRAME.read_text())
    nav = _nav(frame)
    assert "...(LAN ? [] : [tab('scan', 'Scan this network')])" in nav and nav.count("tab('scan'") == 1
    assert "const PLATFORM = { group: 'platform', label: 'Platform', tabs: [tab('settings', 'Settings'), tab('scope', 'Scope & fragile devices'), tab('analyst'," in nav
    assert "...(LAN ? [] : [PLATFORM])," in nav
    # T06b (review SHOULD-1, fails closed): on LAN every Platform tab's route lands on the dashboard, its planned pages included,
    # with PAGES.scope present; the gate runs on the typed route, before anything maps scope to settings
    r = frame[frame.index("async function render() {"):]
    gate = "|| (LAN && PLATFORM.tabs.some((t) => t.id === hereId()))) route = 'dashboard';"
    assert gate in r and "(LAN && route === 'scan')" in r and "(LAN && route === 'analyst')" in r
    assert "scope: () => '<div class=\"page\"></div>'," in frame and "'settings', 'scope'];" in frame
    assert "route === 'scope' ? import('./pages/settings.js')" in r and r.index(gate) < r.index("route === 'scope' ? import('./pages/settings.js')")
    assert "if (route === 'scope' && !PAGES.scope)" not in frame
    assert "const hereId = () => (route === 'planned' ? `planned/${location.hash.replace(/^#\\/?/, '').split('/')[1] || ''}` : route);" in frame
    assert "(!Object.hasOwn(PAGES, route) && route !== 'scan')" in r                    # NIT-3: #/toString is no page
    assert "if (LAN || !boot.site || !boot.run || !$('#scan-btn')) return;" in frame          # Stop: loopback only, unchanged
    shell = SHELL.read_text()
    assert '{% if not readonly %}<button class="btn primary" id="scan-btn" disabled>' in shell   # NEXT 162: off until page.js reads
    assert '{% else %}<span class="cv">Client view<i>read only</i></span>{% endif %}' in shell


def test_every_planned_tab_opens_the_shared_page_with_cards_words():
    frame, planned = _code(FRAME.read_text()), PLANNED.read_text()
    keys = re.findall(r"planned\('([\w-]+)'\)", _nav(frame))
    assert len(keys) == 18 and len(set(keys)) == 18          # Scan 4, Results 1, Fix 2, Prove 3, Monitor 3, Report 1, Platform 4
    for k in keys:
        assert re.search(rf"^  '?{re.escape(k)}'?: \{{ name: ", planned, re.M), k
    assert "href: `#/planned/${key}`" in frame
    # the compliance line, word for word (test_ui_words_static pins the same sentence on Reports)
    assert "Not set up yet. A compliance pack maps this scan's findings to a framework you follow; none is mapped today, so this report makes no compliance claim." in planned
    assert "never prompts or keys" in planned and "no password guessing" in planned
    assert "<button" not in planned and "data-soon" not in planned and "fetch(" not in planned and "getJSON" not in planned   # no control, no request
    assert "Dashed lines hold the places; nothing on this page is a result." in planned


def test_planned_page_opens_without_a_scan_and_the_typed_old_routes_keep_working():
    frame = _code(FRAME.read_text())
    r = frame[frame.index("async function render() {"):]
    assert r.index("if (route === 'planned') {") < r.index("if (!boot.snapshot && noRun() && !boot.problem)")
    assert "'patching', 'monitoring'" in frame                                 # #/patching and #/monitoring still draw when typed
    assert ".catch((err) => (route === 'scope' ? import('./pages/settings.js') : Promise.reject(err)));" in frame   # Scope shows Settings until ui-2's page lands


def test_every_page_has_its_surface():
    frame = FRAME.read_text()
    sur = frame[frame.index("const SURFACE = {"):frame.index("};", frame.index("const SURFACE = {"))]
    want = {"home": "paper", "fix": "paper", "reports": "paper", "history": "paper", "changes": "paper", "dashboard": "night", "map": "night",
            "internet": "night", "devices": "carbon", "vulns": "carbon", "services": "carbon", "settings": "carbon", "scope": "carbon",
            "analyst": "carbon", "planned": "carbon", "scan": "carbon"}
    for k, v in want.items():
        assert f"{k}: '{v}'" in sur, k
    assert '<body data-surface="carbon">' in SHELL.read_text()                # NIT-2: a surface before frame.js paints one


def test_counts_only_through_totals_and_never_for_an_area_not_checked():
    frame = _code(FRAME.read_text())
    c = frame[frame.index("const countOf = (t) => {"):frame.index("};", frame.index("const countOf = (t) => {"))]
    assert "const tt = totals(feed.state);" in c
    assert "t.count === 'devices' ? tt.devices : model.matchingRan(feed.state) && tt.matches != null && !model.noneChecked(feed.state) ? tt.matches : null" in c
    assert "${n != null ? `<em>${fmt(n)}</em>` : ''}" in frame                 # no count drawn, never a 0, when it is null


def test_one_menu_at_a_time_and_it_closes():
    frame = _code(FRAME.read_text())
    assert "aria-expanded=\"${openGroup === g.group}\" aria-controls=\"nv-menu\"" in frame
    for close in ("if (e.key === 'Escape' && openGroup) closeMenu(true);", "window.addEventListener('hashchange', () => closeMenu());",
                  "menu.addEventListener('click', (e) => { if (e.target.closest('a')) closeMenu(); });"):
        assert close in frame, close
    assert '<div class="nv-menu" id="nv-menu" hidden></div>' in SHELL.read_text()     # outside the band, so its overflow never clips it
    assert "esc(t.label)" in frame and "esc(on.label)" in frame


def test_t06b_q1_a_fresh_load_shows_the_live_run_and_its_stop():
    frame = FRAME.read_text()
    assert ("boot.site = (slotRun && slotSite) || boot.sites.find((s) => s.site === want) || boot.sites.find((s) => (s.runs || []).some((r) => LIVE.includes(r.state)))\n"
            "    || newestShown(boot.sites) || boot.sites[0] || null;") in frame   # NEXT 193 B7: the newest scanned site, not the first by name


def test_t06b2_boot_opens_on_the_slots_running_or_unconfirmed_run_on_loopback_only():
    """Pen ruling on b36176c5: on loopback, boot reads the existing state route once (the analyst bundle's slotstate.js) and, when the
    slot is running or its stop did not confirm, shows that site and run over the /api/sites choice. LAN never reads it; a failed,
    odd or slow read keeps the old choice (fail open to it, never to no Stop); ?run= and a ?site= naming another site still win."""
    frame = FRAME.read_text()
    slot = (REPO / "app/static_analyst/scan/slotstate.js").read_text()
    # the module: one GET of the existing route through net.js, running or stop_failed only, both names checked, else null
    assert "import { getJSON } from '/static/ui/net.js';" in slot and slot.count("getJSON(") == 1
    assert slot.count("'/api/scan/state'") == 1 and "postAnswer" not in slot and "postForm" not in slot
    assert "if (!st || typeof st !== 'object' || !(st.phase === 'running' || st.stop_failed === true)) return null;" in slot
    assert "return named(st.site) && named(st.run_id) ? { site: st.site, runId: st.run_id } : null;" in slot
    # the frame: the read is the analyst bundle's import, bounded, and any failure is null
    assert "/api/scan" not in frame                                            # LAN-reachable: names no scan route (P3 pinned 9)
    assert "const BOOT_SLOT_MS = 3000;" in frame
    assert ("const slotScan = () => Promise.race([import('/static/ui/analyst/scan/slotstate.js').then((m) => m.slotScan()),\n"
            "  new Promise((done) => setTimeout(done, BOOT_SLOT_MS, null))]).catch(() => null);") in frame
    assert frame.count("slotScan()") == 2                                      # the import's call and boot's one await
    assert "const slot = LAN || Q.get('run') ? null : await slotScan();" in frame   # LAN never reads; ?run= is the analyst's own pick
    assert "const slotSite = slot && (!want || want === slot.site) ? boot.sites.find((s) => s.site === slot.site) || null : null;" in frame
    assert "const slotRun = (slotSite && (slotSite.runs || []).find((r) => r.id === slot.runId)) || null;" in frame
    assert "boot.run = slotRun || (boot.site.runs || []).find((r) => r.id === Q.get('run')) || runs[0] || null;" in frame
    b = frame[frame.index("const boot = { sites: []"):frame.index("const NO_SCAN = {")]
    assert b.index("await getJSON('/api/sites')") < b.index("await slotScan()") < b.index("boot.site = (slotRun && slotSite)")


def test_t06b_q2_the_bar_never_says_stopped_while_the_stop_is_not_confirmed():
    frame, css = FRAME.read_text(), (UI / "css/app.css").read_text()
    assert "const STOP_FAILED = UNCONF;" in frame
    stop = (REPO / "app/static_analyst/scan/uistop.js").read_text()
    assert '<span class="ui-stop-line bad" data-stop-line="failed" hidden>The scan did not confirm it stopped</span>' in stop   # the one source, word for word
    assert ("const stopFailed = () => [...document.querySelectorAll('.ui-stop [data-stop-line=\"failed\"], .ui-stop [data-stop-note]')]"
            ".some((l) => !l.hidden)\n  || (slotHeld() && slotFailed({ lan: LAN })) || lanUnconfirmed();") in frame   # T06b-3: the note counts too; T07d: the slot too
    u = frame[frame.index("function updateStatus() {"):]
    assert u.index("if (stopFailed()) {") < u.index("const word = own(!s.phase.live && s.run.state === 'partial'")      # before any feed word ("Scan stopped")
    assert "$('#status-text').innerHTML = `${statusDot('failed')}${STOP_FAILED}`;" in u
    assert "new MutationObserver(() => { stopSignal(); if (stopMoved()) ledger?.stopChanged?.(); }).observe(box, { subtree: true, attributes: true, attributeFilter: ['hidden'] });" in frame   # SAFETY T07: Live's card too
    assert "function stopSignal() {\n  updateStatus(); viz?.stopChanged?.(); if (route === 'dashboard' && (!feed.state.devices.size || evHeldSeen !== (stopping() || stopFailed()))) seedFeed();" in frame   # T07d: the observer's work, one function
    assert ".top .status.failed #status-text { color: var(--bad); }" in css
    # the site stays named (T07 NIT): no failed-band rule hides it. item 31 d: the brand words hide on the failed band below 1900 px only
    assert "@media (max-width: 1899px) { .top:has(.status.failed) .brand b { display: none; } }" in css
    assert css.count(".top:has(.status.failed) .brand b") == 1
    assert not re.search(r"\.top:has\(\.status\.failed\) \.site-pick \{[^}]*display: none", css)   # drawer review S2: it may narrow, never hide
    assert "@media (min-width: 861px) { .top .status.failed { flex-basis: 170px; min-width: 140px; } }" in css   # room for the site at 1440; full row at <=860


def test_t06b_the_stop_pop_stays_a_bottom_sheet_on_narrow_screens_and_no_menu_covers_it():
    css, frame = (UI / "css/app.css").read_text(), _code(FRAME.read_text())
    assert "@media (min-width: 861px) { .ui-stop-pop { top: 68px; } }" in css
    assert re.search(r"^\.ui-stop-pop \{ top: 68px; \}", css, re.M) is None
    # UI-POLISH-28N item 1: the hover opens after a wait; the Stop pop is checked on the way in and again when the wait ends
    assert "const hoverOpen = (k) => { if (openGroup !== k && !stopPop()) openMenu(k); };" in frame
    assert "if (!stopPop()) openTimer = setTimeout(() => hoverOpen(k), openGroup ? NAV_SWITCH_MS : NAV_OPEN_MS); });" in frame
    assert "document.addEventListener('click', (e) => { if (e.target.closest('[data-stop-open]')) closeMenu(); }, true);" in frame


def test_t06b_no_menu_count_while_the_run_is_live():
    assert "if (!t.count || !boot.snapshot || feed.state.phase.live) return null;" in FRAME.read_text()


def test_t06b_a_null_scope_is_unknown_never_empty():
    """Pen 16:41 (ui-2's T11c review MUST 1): feedview sends scope null when it is unknown, which is not an empty scope; the feed
    keeps its empty-list fallback for other readers and says scope_known, so the Scope page never reads "deny 0" for an unreadable site."""
    feed = (UI / "feed.js").read_text()
    assert "scope: snap.scope || { allow: [], fragile: [] }, scope_known: snap.scope != null," in feed
    assert "meta.scope = snap.scope || { allow: [], fragile: [] }; meta.scope_known = snap.scope != null;" in feed


def test_t06b3_a_failed_stop_settled_to_idle_keeps_the_bar_red():
    """Review MUST-1 on 192f6105: once the engine exits and a tool lives on, the state route reads {phase idle, site null, run_id null,
    here false, stop_failed true, stop_note "..."}. uistop then hides its failed line (own is null) but shows its note: the bar
    keys on either one, so it never says "Scan stopped" beside the red note (frame only; the server listing is NEXT 156)."""
    frame = FRAME.read_text()
    stop = (REPO / "app/static_analyst/scan/uistop.js").read_text()
    # uistop, unchanged: in that idle state own is null, so the failed line hides, while the note follows stop_note alone
    assert "const own = st && st.here === true && st.site === site && st.run_id === runId ? st : null;" in stop
    assert "const text = st && typeof st.stop_note === 'string' && st.stop_note ? st.stop_note : '';" in stop
    assert "note.hidden = !text;" in stop and "if (!own) { show(slotFailed ? 'failed' : slotStopping ? 'stopping' : null); return; }" in stop   # T07d
    assert "const slotFailed = !own && Boolean(st) && st.stop_failed === true && !text;" in stop   # with its note, the note stands in
    assert '<div class="ui-stop-pop bad" data-stop-note role="status" hidden>' in stop
    assert "<b>The scan did not confirm it stopped.</b>" in stop                 # the note says the bar's words
    # the frame: the note alone makes the bar red, and the observer already sees the note's hidden flag (it is inside .ui-stop)
    assert ".ui-stop [data-stop-note]')].some((l) => !l.hidden)\n  ||" in frame
    assert "observe(box, { subtree: true, attributes: true, attributeFilter: ['hidden'] })" in frame


def test_t06b3_the_platform_group_is_named_three_times_and_holds_every_platform_planned_page():
    """Review NIT-5: PLATFORM is defined once, spread once (loopback nav) and gated once (LAN); every planned page whose group is
    platform is one of its tabs, so the LAN gate (PLATFORM.tabs) closes each of them."""
    frame = FRAME.read_text()
    assert _code(frame).count("PLATFORM") == 3                                 # code only: a comment naming it never counts (T07 NIT)
    plat = frame[frame.index("const PLATFORM = {"):frame.index("const NAV = [")]
    ids = set(re.findall(r"planned\('([a-z-]+)'\)", plat))
    planned = (UI / "pages/planned.js").read_text()
    keys = set(re.findall(r"^  ([a-z-]+): \{ name: '[^']*', group: 'platform'", planned, re.M))
    assert keys and keys <= ids, (keys, ids)


def test_safety_t07_lives_card_never_says_stopped_while_the_stop_is_not_confirmed():
    """Pen ruling 2 on T06b: Live's step card follows the Stop's own failed line (frame.js stopFailed, passed in ctx; the same
    one source as the bar), and the frame tells Live when that line changes, since a failed stop changes no feed field."""
    frame, live = FRAME.read_text(), (UI / "dash/atlas/main.js").read_text()
    css = (UI / "dash/atlas/style.css").read_text()
    assert ("viz = mod.mount(host, feed, { openDevice, tip: $('#tip'), model, stopFailed, stopping, slotRead: () => slotRead({ lan: LAN }) });"
            in frame)   # NEXT 162: + slotRead
    assert "new MutationObserver(() => { stopSignal(); if (stopMoved()) ledger?.stopChanged?.(); })" in frame
    assert "function stopSignal() {\n  updateStatus(); viz?.stopChanged?.(); if (route === 'dashboard' && (!feed.state.devices.size || evHeldSeen !== (stopping() || stopFailed()))) seedFeed();" in frame   # T07d: the observer's work, one function
    assert "const unconfirmed = Boolean(ctx.stopFailed?.()), halting = !unconfirmed && Boolean(ctx.stopping?.());" in live
    assert "set(hud.pillText, esc(unconfirmed ? END_UNCONF : halting ? 'Stopping' : checking ? CHECKING : isLive ?" in live   # + NEXT 162
    assert "set(hud.ttl, esc(unconfirmed ? UNCONF : halting ? 'Stopping, finishing what was found' : checking ? CHECKING : M.clientPhase(s)));" in live
    assert "hud.pill.classList.toggle('on', isLive && !unconfirmed && !halting && !checking);" in live      # no live pulse beside a failed stop or while stopping
    assert "hud.pill.classList.toggle('bad', unconfirmed); hud.pill.classList.toggle('warn', halting);" in live   # T07 NIT-1
    assert "stopChanged() { emptyLine(); stepCard(); stepStrip(); sc.redrawTwin(); sc.schedule(); }," in live
    assert ".at-pill.bad { color: var(--bad); } .at-pill.bad i { background: var(--bad); }" in css


def test_safety_t07_the_run_again_line_is_back_on_live_loopback_only():
    live = (UI / "dash/atlas/main.js").read_text()
    assert live.count("Run a full scan") == 1 and "${M.ON_LAN ? '' : ' Run a full scan to see them.'}" in live


def test_safety_t07_rehearsal_q6_stopping_and_one_source_for_the_vulnerability_step():
    """ui-3's rehearsal Q6: while the Stop shows its stopping lines, Live's card says it is stopping (never "Live" / "looking");
    a vulnerability step the feed calls done whose check left no result (coverage not checked) says "no result", never "done in",
    so the strip and the card's "not checked" line agree; the step strip names no score."""
    frame, live = FRAME.read_text(), (UI / "dash/atlas/main.js").read_text()
    stop = (REPO / "app/static_analyst/scan/uistop.js").read_text()
    assert 'data-stop-line="stopping" hidden>Stopping…</span>' in stop and 'data-stop-line="finishing" hidden>Stopping… finishing the report' in stop
    assert ("const stopping = () => [...document.querySelectorAll(`.ui-stop [data-stop-line=\"stopping\"], .ui-stop [data-stop-line=\"finishing\"]"
            "${feed.state.phase.live ? ', .ui-stop [data-stop-line=\"stopped\"]' : ''}`)].some((l) => !l.hidden)\n  || (slotHeld() && slotStopping({ lan: LAN }));") in frame   # T07b: the stopped line leads the feed; T07d: the slot
    assert "halting = !unconfirmed && Boolean(ctx.stopping?.());" in live
    assert "s.phase.live && !halting && !noDevs ? ' · looking' : ''" in live
    assert "isLive && !halting ? 'Looking for devices. Each one shows here as it answers.' : isLive ? 'None found yet in this scan.'" in live
    assert ("const noResult = st.name === 'vulns' && ['done', 'partial'].includes(st.state) && Boolean(s.coverage?.vulns) && M.matchingDone(s) && !M.matchingRan(s)\n        || (['done', 'partial'].includes(st.state) && ['missing', 'unreadable'].includes(s.coverage?.[area]?.state));") in live
    assert "const word = noResult ? (s.phase.live && s.coverage?.[area]?.state === 'unreadable' ? 'not read yet' : 'no result') : st.state === 'done' ?" in live and "const k = noResult || deadRun ? 'wait' :" in live   # NEXT 205
    assert "analyse: 'Findings'" in live and "'Scoring'" not in live
    assert ".at-pill.warn { color: var(--warn); } .at-pill.warn i { background: var(--warn); }" in (UI / "dash/atlas/style.css").read_text()


def test_safety_t07b_no_ended_or_run_again_words_and_no_looking_while_the_stop_is_unconfirmed_or_stopping():
    """T07 review MUST-1, SHOULD-1, SHOULD-2, NIT-4/5/6: under the red "Stop not confirmed" alarm the card's stub names no "ended"
    clause and offers no run again, and a stopped stage reads "stop not confirmed"; the Happening-now rail and the Network map never
    say "Looking for devices" while the Stop says stopping or not confirmed; a vulnerability step "partial" with no result says so."""
    frame, live = FRAME.read_text(), (UI / "dash/atlas/main.js").read_text()
    mapjs, model = (UI / "pages/map.js").read_text(), (UI / "model.js").read_text()
    css = (UI / "dash/atlas/style.css").read_text()
    # MUST-1: the stub and the strip follow the same source as the pill (frame.js stopFailed through ctx)
    assert ("if (showStub) set(hud.stub, M.matchingRan(s) && !(yet && !checked.length) ? (t.possible > 0 ? `<b>No confirmed or likely vulnerability matched${checked.length < all.length ? (checked.length ? ` on the ${fmt(checked.length)} ${M.pl(checked.length, 'device', 'devices')} checked` : all.every((r) => r.status === 'fragile') ? ': every device was left alone' : `: no device was fully checked (${esc(M.noneCheckedWhy(s))})`) : ''}${yet ? ' so far' : ''}; ${fmt(t.possible)} possible ${M.pl(t.possible, 'match', 'matches')} to check first.</b>`   // b9 S5\n"
            "      : checked.length === all.length ? (yet ? '<b>No known vulnerabilities matched so far.</b>' : '<b>No known vulnerabilities matched in this run.</b>')   // b9 honesty 12: as the headline\n"
            "      : checked.length ? `<b>No known vulnerabilities matched on the ${fmt(checked.length)} ${M.pl(checked.length, 'device', 'devices')} checked${yet ? ' so far' : ''}.</b>` : all.every((r) => r.status === 'fragile') ? '<b>No known vulnerabilities matched: every device was left alone, so there was little to match.</b>' : `<b>Not checked for known vulnerabilities: no device was fully checked (${esc(M.noneCheckedWhy(s))}).</b>`) : ctx.stopFailed?.() || ctx.stopping?.() || checkingSlot() ? '<b>Not checked for known vulnerabilities.</b>'\n"
            "      : `<b>Not checked for known vulnerabilities.</b> ${esc(M.capFirst(M.uncheckedWhy(s)))}.${M.ON_LAN ? '' : ' Run a full scan to see them.'}`);") in live
    assert "const s = feed.state, ended = !s.phase.live && s.run.state !== 'idle', unconfirmed = Boolean(ctx.stopFailed?.());" in live
    # review a7f80fd8 SHOULD-2: the stub's hold rests on yet (a Stop out, not confirmed, the slot not read)
    assert "const yet = isLive || halting || unconfirmed || checking;" in live
    assert ": st.state === 'stopped' ? (unconfirmed ? STEP_UNCONF : checking ? 'checking…' : 'stopped') :" in live   # + NEXT 162
    # SHOULD-2
    assert "const noResult = st.name === 'vulns' && ['done', 'partial'].includes(st.state) && Boolean(s.coverage?.vulns) && M.matchingDone(s) && !M.matchingRan(s)\n        || (['done', 'partial'].includes(st.state) && ['missing', 'unreadable'].includes(s.coverage?.[area]?.state));" in live
    # SHOULD-1: the rail, re-seeded when the Stop's line changes and no device is in
    assert "feedPush(s.phase.live && !stopping() && !stopFailed() ? 'Looking for devices. Each one shows here as it answers.' : s.phase.live ? 'None found yet in this scan.' :" in frame
    assert frame.count("'Looking for devices.") == 1
    # review 98d74d46 MUST-2: the feed reads ended before the Stop answers: never the final "no devices" while a stop is out
    assert (": totals(s).devices == null ? (heldNow() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : stopping() || stopFailed() || !slotRead({ lan: LAN }) ? 'None found yet in this scan.'"
            " : 'No devices were found in this scan.'); return; }") in frame
    assert ": noDevs ? (halting || checkingSlot() ? 'Not checked yet' : 'Not checked in this scan') : halting || checkingSlot() ? 'None found yet in this scan.' : 'None found'}</p>`);" in live
    # NIT-5: the Network map gets both readers in its ctx and redraws its words on a stop change
    assert "const PAGE_CTX = { model, openDevice, openCve, stopFailed, stopping," in frame
    assert "const halting = Boolean(ctx.stopFailed?.() || ctx.stopping?.());" in mapjs
    assert "isLive && !halting ? 'Looking for devices. Each one shows here as it answers.' : isLive ? 'None found yet in this scan.'" in mapjs
    assert "stopChanged() { words2(); sc.redrawTwin(); sc.schedule(); inetCard.again(); }," in mapjs and mapjs.count("'Looking for devices.") == 1
    # NIT-4: a step that ran and left no file says so, on every page that uses the one wording
    assert "export const uncheckedWhy = (state) => (['missing', 'unreadable'].includes(state.coverage?.vulns?.state) || state.coverage?.vulns?.reason === FILE_WHY ? 'the results of the check for known vulnerabilities could not be read'" in model   # item C
    # NIT-6: each pill rule carries its own comment
    assert ".at-pill.warn { color: var(--warn); } .at-pill.warn i { background: var(--warn); }   /* SAFETY T07: stopping (rehearsal Q6) */\n" in css


def test_drawer_restyle_and_rehearsal_q5_platform_stays_whole():
    """Drawer page commit (pen 17:2x: no drawer frame; restyled to design-3 tokens, CSS only, words and markup unchanged) and
    ui-3's rehearsal Q5: with the site, the status and the Stop's own line all showing, the band's tabs tighten below 1500 px and
    the brand words hide below 1400 px (the mark and the site stay), so the Platform group label stays whole at 1440/1366/1280."""
    css = (UI / "css/app.css").read_text()
    assert ("@media (max-width: 1500px) { .nav .nv-g .cur { display: none; } .nav .nv-ov, .nav .nv-g { padding: 0 6px; } "
            ".nav .nv-caret { margin-left: 5px; } .top .site-pick { flex-basis: 104px; max-width: 104px; } }") in css
    assert "@media (max-width: 1400px) { .top .brand b { display: none; } }" in css
    assert "padding: 0 10px; } }" not in css and "padding: 0 9px; } .top .brand b" not in css     # no later rule widens the tabs back
    assert ".top .site-pick select { width: 100%; text-overflow: ellipsis; }" in css               # the site is cut with an ellipsis, never hidden
    for rule in (".drawer-b .kv { padding: var(--s3) var(--s4); border: 1px solid var(--rule); border-radius: var(--r); background: var(--glass); }",
                 ".drawer-b h3 { font: 650 .75rem/1.4 var(--text); color: var(--faint);",
                 ".drawer-b .t { border: 1px solid var(--rule); border-radius: var(--r);"):
        assert rule in css


def test_drawer_review_s2_the_failed_band_keeps_its_site_at_every_width():
    """Drawer review S2 (pen 18:06): below 1200 px the site picker hides only outside the red failed band; in it the site stays,
    narrow and ellipsised, so the alarm always names its network. N2: long drawer cells wrap; N3: no dead repeat in the 1280 rule."""
    css = (UI / "css/app.css").read_text()
    assert ("@media (max-width: 1200px) { .top:not(:has(.status.failed)) .site-pick { display: none; } "
            ".top:has(.status.failed) .site-pick { flex: 0 0 90px; max-width: 90px; } }") in css
    assert "{ .top .site-pick { display: none; } }" not in css
    assert ".drawer-b .t td { padding-block: 9px; overflow-wrap: anywhere; }" in css
    assert "@media (max-width: 1280px) { .top { gap: 10px; padding: 0 16px; } .top .status:not(.live) .status-row > span { display: none; } }" in css


def test_safety_t07c_the_caveat_list_never_says_stopped_while_the_stop_is_unconfirmed_or_stopping():
    """ui-2's T08b read SHOULD-1 (pen 18:39): the Dashboard's caveat list (frame.js coverageHTML, feed.js notes) said "Not checked: The
    scan was stopped before it finished." under a failed stop. While the Stop says it did not confirm, that note takes the bar's words;
    while it says stopping, the note is left out; the Stop observer redraws the list. Same one source (uistop's lines via frame.js)."""
    frame, css = FRAME.read_text(), (UI / "css/app.css").read_text()
    cov = frame[frame.index("function coverageHTML() {"):frame.index("// build-out (24 Nov)")]
    assert "const unconfirmed = stopFailed(), halting = !unconfirmed && (stopping() || !slotRead({ lan: LAN }));" in cov
    assert "const s = feed.state, notes = s.notes.filter((n) => !(halting && (n.kind === 'stopped' || n.kind === 'failed')));" in cov
    assert ("(n.kind === 'stopped' || n.kind === 'failed') && unconfirmed ? `<span class=\"unconfirmed\"><b>${STOP_FAILED}:</b> what it did not reach is not checked.</span>`") in cov
    assert "const STOP_FAILED = UNCONF;" in frame
    assert "const cov = document.querySelector('[data-testid=\"coverage\"]'); if (cov) { const was = covDrawn; if (coverageHTML() !== was) cov.outerHTML = covDrawn; }" in frame   # T07d NIT-2
    assert ".coverage .unconfirmed b { color: var(--bad); }" in css


def test_safety_t07c_b_no_raw_stage_reason_in_the_caveat_list_while_the_stop_is_unconfirmed_or_stopping():
    """Pen 18:5x (T07c item b): under a failed stop the area notes said "Finding devices: not checked in this scan. killed by console"
    (the stage's raw reason). While the Stop says not confirmed or stopping, an area note shows its area and word only."""
    cov = FRAME.read_text()
    cov = cov[cov.index("function coverageHTML() {"):cov.index("// build-out (24 Nov)")]
    assert "const bare = (n) => { const why = (unconfirmed || halting) && n.area ? (typeof n.why === 'string' ? n.why : s.coverage?.[n.area]?.reason) : null;" in cov
    assert "return typeof why === 'string' && why && n.text.endsWith(` ${why}`) ? n.text.slice(0, -(why.length + 1)) : n.text; };" in cov
    assert "${esc(clientText(bare(n)))}" in cov and "esc(clientText(n.text))}</span>`).join('')" not in cov
    assert "notes() {" in (UI / "feed.js").read_text()                          # feed.js (LAN-shared) is unchanged: the frame strips it


def _fn(src: str, head: str) -> str:
    return src[src.index(head):src.index("\n}\n", src.index(head))]


def test_safety_t07d_the_frame_reads_the_managers_slot_so_another_tab_or_a_reload_in_the_gap_still_fails_closed():
    """T07c review SHOULD-1 (pen 20:29): a stop from another tab, or a reload in the ~2 s idle gap before stop_failed lands, left this
    tab's Stop with no line and no poll, so the bar and the caveat list read "stopped before it finished" until a reload. The frame's
    stopFailed / stopping now also hold the manager's slot (ui-2's pages/unconfirmed.js readSlot; never on LAN) for a run a Stop out may
    be about; the slot is read on through the gap, and a change asks this tab's Stop to read its note too."""
    frame = FRAME.read_text()
    code = _code(frame)
    unc = (UI / "pages/unconfirmed.js").read_text()
    # the one signal, by ui-2's names (5b8e8681): read, unconfirmed, stopping; readSlot never reads on LAN
    assert ("import { readSlot, feedEndedBy, shownRunBy, stoppedHere, said, words as heldWords, unconfirmed as slotFailed, stopping as slotStopping, slotRead, END_STOPPING, "
            "CHECKING } from './pages/unconfirmed.js';") in frame
    assert "export function readSlot(ctx, then) {" in unc and "if (!ctx || ctx.lan) return stop;" in unc
    assert "export const unconfirmed = (ctx) =>" in unc and "export const stopping = (ctx) =>" in unc
    # r4 (review f8c867ab SHOULD-1): the reader reads every SLOT_MS for as long as it is mounted; again() reads at once
    # (T08b r6: one shared read for every reader in the tab, the frame's included; every mounted reader's then() fires on a change)
    assert "const later = () => { if (readers.size && !timer) timer = setTimeout(read, SLOT_MS); };" in unc
    assert "stop.again = () => { if (me.gone) return; clearTimeout(timer); timer = 0; read(); };" in unc
    # ORed into the frame's own tests, whatever the shown run's state (T07d c), and never on LAN
    assert "const slotHeld = () => !LAN;" in frame
    assert ".some((l) => !l.hidden)\n  || (slotHeld() && slotFailed({ lan: LAN })) || lanUnconfirmed();" in frame
    assert ".some((l) => !l.hidden)\n  || (slotHeld() && slotStopping({ lan: LAN }));" in frame
    assert code.count("slotFailed(") == 2 and code.count("slotStopping(") == 2   # the two tests and the tick (T07d c)
    # mounted on loopback with a shown run, after the Stop; read at mount; a tick looks at the signal itself (the reading is shared)
    mount = _fn(frame, "function mountSlot() {")
    assert mount.split("\n")[1] == "  if (LAN || !boot.site || !boot.run) return;"
    assert "slotWatch = readSlot({ lan: LAN }, slotMoved); stopMoved();" in mount
    assert ("const tick = () => { slotMoved(); if (slotFailed({ lan: LAN }) || slotStopping({ lan: LAN })) stopBox?.update(); setTimeout(tick, SLOT_TICK_MS); };"
            "\n  setTimeout(tick, SLOT_TICK_MS);") in mount
    assert "mountStop(); mountSlot();" in frame and code.count("mountSlot()") == 2   # its one call and its definition
    # read on through the gap: the reader reads every 2 s while mounted (r4, above); the feed reading ended reads it at once
    after = _fn(frame, "function afterLoad(first) {")
    assert after.index("if (!feed.state.phase.live) slotWatch?.again();") < after.index("if (first) { render(); return; }")
    moved = _fn(frame, "function stopMoved() {")
    assert "const was = stopKey; stopKey = `${stopFailed()}|${stopping()}|${slotRead({ lan: LAN })}`;" in moved   # NEXT 162
    # a change redraws what follows the Stop and asks this tab's Stop to read the state route now (its by-hand note)
    assert "function slotMoved() { if (stopMoved()) { stopSignal(); ledger?.stopChanged?.(); stopBox?.update(); } }" in frame
    stop = (REPO / "app/static_analyst/scan/uistop.js").read_text()
    assert "update() { if (gone) return; if (inflight) { again = true; return; } if (!timer) poll(); }," in stop
    # the reads and the tick are 2 s apart at most, so the gap after the engine exits is read through (r3's hold covers it)
    tick = int(re.search(r"const SLOT_TICK_MS = (\d+);", frame).group(1))
    slot_ms = int(re.search(r"const SLOT_MS = (\d+), HOLD_MS = (\d+);", unc).group(1))
    assert tick <= 2000 and slot_ms <= 2000, (tick, slot_ms)


def test_t07d_nit2_the_caveat_list_is_rebuilt_only_when_its_words_change():
    """T07c review NIT-2: the observer rebuilt [data-testid=coverage] with outerHTML on every Stop poll (2 s live, 10 s with a note),
    taking keyboard focus off its link. It is rebuilt only when coverageHTML() differs from the list last built."""
    frame = FRAME.read_text()
    code = _code(frame)
    assert "let covDrawn = '';" in frame and "  return covDrawn = `<div class=\"coverage\" data-testid=\"coverage\">" in frame
    assert code.count("cov.outerHTML = ") == 1 and code.count("covDrawn = ") == 2   # its declaration and the one build
    sig = _fn(frame, "function stopSignal() {")
    assert "if (cov) { const was = covDrawn; if (coverageHTML() !== was) cov.outerHTML = covDrawn; }" in sig
    assert "new MutationObserver(() => { stopSignal(); if (stopMoved()) ledger?.stopChanged?.(); })" in frame


def test_safety_t07d_uistop_polls_on_while_the_state_route_says_a_stop_is_out_and_update_restarts_it():
    """Pen 20:36 (T08b r2 read; NEXT 158): uistop's timer was never reset to 0, so update() was a no-op after the first scheduled poll,
    and it stopped asking once the feed read ended although the state route still said stopping (finishing the report, or, after T08b
    r3, the idle gap while the stop's answer is still coming). It now asks every 2 s while the last answer says stopping; one timer."""
    stop = _code((REPO / "app/static_analyst/scan/uistop.js").read_text())
    poll = stop[stop.index("async function poll() {"):stop.index("\n  }\n", stop.index("async function poll() {"))]
    assert poll.split("\n")[1] == "    clearTimeout(timer); timer = 0;"
    assert "const out = Boolean(last && (last.stopping === true || last.stop_failed === true));" in poll
    # NEXT 468: while the state route offers the dead run's Stop (stop_ready) too
    assert "const ms = live() || pending || out || ready ? LIVE_POLL_MS : !note.hidden ? NOTE_POLL_MS : 0;" in poll
    assert "if (ms) { clearTimeout(timer); timer = setTimeout(poll, ms); }" in poll
    assert poll.index("fromOwn(await getJSON('/api/scan/state'))") < poll.index("const out = ")   # read from this answer
    assert "last = st;" in stop[stop.index("const fromOwn = (st) => {"):]
    assert stop.count("timer = setTimeout(") == 1 and "update() { if (gone) return; if (inflight) { again = true; return; } if (!timer) poll(); }," in stop
    # the idle reply (here false, site and run_id null) still shows a stop that is out: its line, and no other-console line beside it
    own = stop[stop.index("const fromOwn = (st) => {"):stop.index("\n  };", stop.index("const fromOwn = (st) => {"))]
    assert "const slotStopping = !own && Boolean(st) && st.stopping === true;" in own
    assert "const outside = own === null && !pending && !answered && live() && !text && !slotStopping && !slotFailed;" in own
    assert own.index("const slotFailed") < own.index("const outside") < own.index("if (answered || confirming) return;") < own.index("if (!own) { show(slotFailed ?")
    assert own.index("if (pending) {") < own.index("if (!own) {")          # this tab's own POST keeps its own stopping lines first


def test_safety_t07d_the_drawer_and_the_ledger_say_the_stops_words_while_a_stop_is_out():
    """T08b r2 read SHOULD-1 (pen 20:36): the device drawer (Devices / Vulns rows, ctx.openDevice) and the dashboard ledger called
    model.uncheckedWhy unwrapped: "this scan ended before the check ... ran. The next full scan will check it." under a Stop out. Both
    take ui-2's words (pages/unconfirmed.js said / whyNot), and the drawer drops its scan hint then; the ledger repaints on a change."""
    frame, ledger = FRAME.read_text(), (UI / "ledger.js").read_text()
    dev = frame[frame.index("function openDevice(id) {"):frame.index("\n}\n", frame.index("function openDevice(id) {"))]
    assert "const held = heldWords(PAGE_CTX);" in dev          # NEXT 162: r7's words(): said(), else CHECKING before the first slot read
    assert "Not checked: ${esc(held ? held.why : model.deviceWhy(v, feed.state, model.uncheckedWhy(feed.state)))}.${LAN || held || model.noVersionRead(v, feed.state) ? '' : ' The next full scan will check it.'}</p>" in dev   # 3b: the device's reason after the Stop's
    assert "model.uncheckedWhy(" not in _code(dev).replace("held ? held.why : model.deviceWhy(v, feed.state, model.uncheckedWhy(feed.state))", "")
    assert ("import { readSlot, feedEndedBy, shownRunBy, stoppedHere, said, words as heldWords, unconfirmed as slotFailed, stopping as slotStopping, slotRead, END_STOPPING, "
            "CHECKING } from './pages/unconfirmed.js';") in frame
    assert "import { whyNot, heldEnd } from './pages/unconfirmed.js';" in ledger   # F3 (pen 30 Nov): a hold says 'not checked yet'
    assert "export function mountLedger(host, feed, ctx = null) {" in ledger and "uncheckedWhy" not in _code(ledger)
    assert "Not checked: ${esc(whyNot(ctx, model.forDevice(model, v), feed.state))}</span>`" in ledger   # 3b: forDevice keeps whyNot (Stop words first)
    assert "stopChanged() { rebuild(); } };" in ledger
    assert "ledger = mountLedger($('#ledger'), feed, PAGE_CTX);" in frame
    assert "new MutationObserver(() => { stopSignal(); if (stopMoved()) ledger?.stopChanged?.(); })" in frame
    assert "function slotMoved() { if (stopMoved()) { stopSignal(); ledger?.stopChanged?.(); stopBox?.update(); } }" in frame
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert "export const said = (ctx) =>" in unc and "export const whyNot = (ctx, model, state) => words(ctx)?.why ?? model.uncheckedWhy(state);" in unc   # T08b r7: the checking why before the first slot read


def test_safety_t07d_b_the_bar_says_stopping_while_a_stop_has_not_answered():
    """Pen 21:1x: while stopping() (this tab's Stop lines or the slot) the bar reads "Stopping…", the words of uistop's stopping line
    and the pages' END_STOPPING, never the feed's "Scan stopped" or a live step: a stop that has not answered is not confirmed.
    The failed test comes first (red wins), the feed's words only after both."""
    frame = FRAME.read_text()
    u = frame[frame.index("function updateStatus() {"):frame.index("\n}\n", frame.index("function updateStatus() {"))]
    held = "const held = stopping() ? END_STOPPING : slotRead({ lan: LAN }) ? '' : CHECKING;"   # NEXT 162: one branch, two holds
    assert u.index("if (stopFailed()) {") < u.index(held) < u.index("if (held) {") < u.index("const word = own(!s.phase.live && s.run.state === 'partial'")
    blk = u[u.index("if (held) {"):u.index("const word = ")]
    assert "$('#status-text').innerHTML = `${statusDot(held === CHECKING ? 'idle' : 'stopped')}${held}`;" in blk
    assert "$('#status-text').title = held; $('#status-text').setAttribute('aria-label', held);" in blk
    assert "$('#status-pct').textContent = ''; $('#status-bar').style.width = `${model.barShare(s) * 100}%`; return;" in blk
    unc = (UI / "pages/unconfirmed.js").read_text()
    stop = (REPO / "app/static_analyst/scan/uistop.js").read_text()
    assert "export const END_STOPPING = 'Stopping…';" in unc
    assert 'data-stop-line="stopping" hidden>Stopping…</span>' in stop               # one word, three places


def test_safety_t07d_c_a_stop_out_holds_the_shown_run_whatever_its_state_and_uistop_reads_one_at_a_time():
    """Bundle review (21:29) SHOULD-1: a stop can fail after run.json reads done or partial (B1 r3 MUST-1); the frame ignored the slot
    for those runs, and nothing asked this tab's Stop to read its note (the feed does not follow a finished run). Now the slot holds
    the shown run whatever its state, and while it says a stop is out the 2 s tick asks the Stop each time. NIT-1: update() never
    starts a second read while one is in flight. NIT-4: the settle window is gone (r4 reads every 2 s while mounted)."""
    frame = FRAME.read_text()
    code = _code(frame)
    assert "const slotHeld = () => !LAN;" in frame
    for gone in ("HELD", "SLOT_SETTLE_MS", "slotUntil", "watchSlot", "feed.state.run.state)) && slot"):
        assert gone not in code, gone
    mount = _fn(frame, "function mountSlot() {")
    tick = mount[mount.index("const tick = () => {"):mount.index("};", mount.index("const tick = () => {"))]
    assert tick.index("slotMoved();") < tick.index("if (slotFailed({ lan: LAN }) || slotStopping({ lan: LAN })) stopBox?.update();") < tick.index("setTimeout(tick, SLOT_TICK_MS);")
    stop = (REPO / "app/static_analyst/scan/uistop.js").read_text()
    assert "let last = null, timer = 0, gone = false, inflight = 0;" in stop
    poll = _fn(stop, "  async function poll() {")
    assert ("    inflight += 1;\n    try { fromOwn(await getJSON('/api/scan/state')); } catch { /* keep what shows; the next ask tries again */ }"
            " finally { inflight -= 1; }\n") in poll
    assert stop.count("inflight += 1;") == 1 and stop.count("inflight -= 1;") == 1
    assert "update() { if (gone) return; if (inflight) { again = true; return; } if (!timer) poll(); }," in stop


def test_safety_t07d_d_an_update_while_a_read_is_out_reads_once_more_when_it_lands():
    """Review dc2c8226 SHOULD-1 (probe_uistop.mjs): T07d c's one-read guard dropped an update() that came mid-read; the read's answer
    could predate the change (the run ended), say stoppable, and end the poll with "Stop scan" on a finished run. The ask is kept
    (again) and read once when the read lands; one read still in flight at a time."""
    stop = (REPO / "app/static_analyst/scan/uistop.js").read_text()
    assert "  let again = false;" in stop
    assert "update() { if (gone) return; if (inflight) { again = true; return; } if (!timer) poll(); }," in stop
    poll = stop[stop.index("  async function poll() {"):stop.index("\n  }\n", stop.index("  async function poll() {"))]
    lands = poll.index("finally { inflight -= 1; }")
    reread = poll.index("    if (again && !inflight) { again = false; poll(); return; }\n")
    assert lands < poll.index("    if (gone) return;", lands) < reread < poll.index("const out = ")   # after the read, before the schedule
    assert stop.count("again = true;") == 1 and stop.count("again = false;") == 2   # its declaration and the re-read


def test_safety_next162_the_lan_view_reads_the_feeds_stop_flag_and_follows_the_feed_through_the_gap():
    """NEXT 162 (pen 22:01): the client's LAN view read a failed stop as "Scan stopped" (no Stop, no slot there). Its feed now
    carries stop_unconfirmed (feedview, from the loopback console's marker); feed.js keeps it in meta, false when missing; the frame's
    stopFailed ORs it on LAN only, so the bar and every page that honours stopFailed/said say the stop was not confirmed. No by-hand
    note (LAN mounts no uistop). The LAN frame follows the feed for LAN_SETTLE_MS after it first sees the run ended (on the change
    or at load), so a flag landing in the stop's tail is read; a flag change redraws the pages once. Loopback polling is unchanged."""
    frame = FRAME.read_text()
    code = _code(frame)
    feedjs = (UI / "feed.js").read_text()
    assert "    stop_unconfirmed: snap.stop_unconfirmed === true," in feedjs
    assert "    meta.stop_unconfirmed = snap.stop_unconfirmed === true;" in feedjs
    assert "const lanUnconfirmed = () => LAN && feed.meta.stop_unconfirmed === true;" in frame
    assert code.count("lanUnconfirmed()") == 4            # stopFailed, afterLoad (twice), boot
    # loopback: `LAN &&` keeps following() exactly as before; LAN: the settle window
    # NEXT 162 b (L99 re-anchor): the settle is set in lanEnded (with the slow follow's window), called on the change and at load
    assert ("const following = () => Boolean(boot.site && boot.run) && (boot.snapshot ? lanFast() || lanSlow() "
            ": LIVE.includes(boot.run.state));") in frame
    assert "const lanFast = () => feed.state.phase.live || (LAN && Date.now() < lanSettleUntil);" in frame
    assert code.count("lanSettleUntil = Date.now() + LAN_SETTLE_MS") == 1 and code.count("lanEnded()") == 2
    assert "const lanEnded = () => { lanSettleUntil = Date.now() + LAN_SETTLE_MS; lanSlowUntil = Date.now() + LAN_SLOW_FOR_MS; };" in frame
    after = _fn(frame, "function afterLoad(first) {")
    lan = after[after.index("  if (LAN) {"):after.index("  stopBox?.update();")]
    assert "const live = feed.state.phase.live; if (lanWasLive && !live) lanEnded(); lanWasLive = live;" in lan
    assert "if (lanUnconfirmed() !== lanFlag) { lanFlag = lanUnconfirmed(); render(); if (!feed.state.phase.live) probeReport(); return; }" in lan
    boot = frame[frame.index("mountStop(); mountSlot();\n"):]
    assert boot.index("if (LAN && boot.snapshot) {") < boot.index("if (following()) setTimeout(poll, POLL_MS);")
    assert "lanWasLive = feed.state.phase.live; lanFlag = lanUnconfirmed(); if (!lanWasLive) lanEnded();" in boot
    # the window outlasts the stop sequence's tail after the engine exits (proc.wait 10 s + TOOLS_GONE_WAIT) by two polls
    settle = int(re.search(r"const LAN_SETTLE_MS = (\d+);", frame).group(1))
    poll_ms = int(re.search(r"const POLL_MS = (\d+),", frame).group(1))
    mgr = (REPO / "app/manager.py").read_text()
    gone = float(re.search(r"^TOOLS_GONE_WAIT = ([\d.]+)", mgr, re.M).group(1))
    assert "proc.wait(timeout=10)" in mgr and settle / 1000 >= 10 + gone + 2 * poll_ms / 1000, (settle, gone, poll_ms)
    # no by-hand note on LAN: the note lives in uistop (the analyst bundle LAN never mounts); the bar's red line is STOP_FAILED
    assert "kill -INT" not in frame and "engine.pid" not in frame


def test_safety_next162_b_the_bar_says_checking_until_the_first_slot_read_answers():
    """Pen 22:35 (ui-2's r7 browser check, t08b-r7/r7-never-analyst.png): on a stopped run, before the first slot read, the bar said
    "Scan stopped": slotFailed read the unread slot as false. Off LAN, until slotRead() the bar says r6's CHECKING ("Checking…"),
    never stopped, ended or complete; red (stopFailed) still wins, then "Stopping…", then the hold, then the feed's words. A read that
    never answers or always errs keeps answered false (r6: set only on a good answer), so the bar stays held. LAN: slotRead is
    true there, so the bar is unchanged. The first answer moves stopKey, so slotMoved redraws the bar at once. Still four band
    writes (the r11 pin's count): the hold shares the stopping write, with statusDot, never the live-dot."""
    frame = FRAME.read_text()
    u = _fn(frame, "function updateStatus() {")
    assert "const held = stopping() ? END_STOPPING : slotRead({ lan: LAN }) ? '' : CHECKING;" in u
    assert frame.count("$('#status-text').innerHTML") == 4 == u.count("$('#status-text').innerHTML")   # all in updateStatus (r11)
    assert u.index("if (stopFailed()) {") < u.index("const held = ") < u.index("<span class=\"live-dot\"></span>")
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert "export const CHECKING = 'Checking…';" in unc
    assert "export const slotRead = (ctx) => Boolean(ctx && (ctx.lan || answered));" in unc
    rd = unc[unc.index("function read() {"):unc.index("\n}\n", unc.index("function read() {"))]
    assert rd.index("if (!next) { after(); return; }") < rd.index("const first = !answered; answered = true;")   # an unread answer: still unread
    assert "}, () => { busy = false; after(); });" in rd and rd.count("answered = true") == 1                    # an error: still unread
    assert "stopKey = `${stopFailed()}|${stopping()}|${slotRead({ lan: LAN })}`;" in frame


def test_safety_next162_c_the_scan_button_ships_off_and_only_its_first_good_read_frees_it():
    """Pen 22:5x: for ~0.8 s while the modules load, the template's Scan button read enabled (no handler yet, inert). It ships
    disabled; page.js's wireButton holds it (disabled = true) and paint() frees it only from a good read of the state route. If the
    scan page fails to load, the frame frees it only to say so (its toast), never to start a scan."""
    shell = (REPO / "app/templates/ui.html").read_text()
    assert shell.count('id="scan-btn"') == 1 and '<button class="btn primary" id="scan-btn" disabled>' in shell
    # ui-1 item 1 (with page.js's TOP_WORD and paint() at wiring, one commit: ui-1 review f280e668 MUST-1): the shipped word is
    # "Checking…", never the start word on a button that cannot start yet
    assert '<path d="m20 20-3.5-3.5"/></svg>Checking…</button>{% else %}' in shell and "Scan this network</button>" not in shell
    page = (REPO / "app/static_analyst/scan/page.js").read_text()
    wire = page[page.index("export function wireButton(btn, ctx) {"):page.index("\n}\n", page.index("export function wireButton(btn, ctx) {"))]
    assert "  btn.disabled = true;" in wire
    assert "  topBtn.disabled = !ready || pending || unread || running || starting || failed || stopping;" in page
    assert "const TOP_WORD = 'Scan this network';" in page and "topWord" not in page
    assert wire.index("btn.addEventListener('click', onTopClick);") < wire.index("  paint();") < wire.index("  readButton();")
    frame = FRAME.read_text()
    assert ("    scan.disabled = false; scan.addEventListener('click', () => toast('<b>The scan page could not be loaded.</b> "
            "Reload to try again.')); }") in frame
    assert frame.count("scan.disabled = false") == 1 and "scan-btn').disabled = false" not in frame
    # demo walk item 1 (28 Nov): the frame's load-failure fallback renames the label before it frees it, so whatever the template's
    # words ("Checking…" ships in ui-2's page.js commit, with the topWord constant), a clickable button never reads as the hold word
    assert ("  else if (scan) { const w = [...scan.childNodes].reverse().find((n) => n.nodeType === 3 && n.nodeValue.trim()); "
            "if (w) w.nodeValue = 'Scan page not loaded';\n    scan.disabled = false;") in frame


def test_safety_next162_d_lives_card_and_strip_say_checking_until_the_first_slot_read():
    """Pen 23:1x (ui-3's Phase F, b1/r5/fbffedad-baseline): before the first slot read, Live's HUD showed "Finished" and "Scan
    complete" (it read only stopFailed/stopping). Off LAN the frame passes slotRead; until it is true the pill and the title say
    CHECKING ("Checking…"), the pill is not 'on', and a stopped step reads "checking…", never Finished/Stopped/complete. Red and
    Stopping still win. LAN: slotRead is true there. The frame's stopKey moves on the first answer, so stopChanged() redraws it."""
    live = (UI / "dash/atlas/main.js").read_text()
    assert "import { CHECKING } from '../../pages/unconfirmed.js';" in live
    assert "  const checkingSlot = () => typeof ctx.slotRead === 'function' && !ctx.slotRead();" in live
    card = live[live.index("  function stepCard() {"):live.index("  function stepStrip() {")]
    assert "const checking = !unconfirmed && !halting && checkingSlot();" in card
    assert "hud.pill.classList.toggle('on', isLive && !unconfirmed && !halting && !checking);" in card
    assert ("set(hud.pillText, esc(unconfirmed ? END_UNCONF : halting ? 'Stopping' : checking ? CHECKING : isLive ? "
            in card)
    assert "set(hud.ttl, esc(unconfirmed ? UNCONF : halting ? 'Stopping, finishing what was found' : checking ? CHECKING : M.clientPhase(s)));" in card
    strip = live[live.index("  function stepStrip() {"):]
    assert "    const checking = !unconfirmed && checkingSlot();" in strip
    assert "stopChanged() { emptyLine(); stepCard(); stepStrip(); sc.redrawTwin(); sc.schedule(); }," in live
    assert "slotRead: () => slotRead({ lan: LAN }) });" in FRAME.read_text()


def test_safety_next162_e_the_lan_note_never_says_stopped_ended_or_by_hand():
    """Pen 22:03: on LAN, a failed stop's note (Home's lede, said(ctx).note) said "stop it by hand, as the note at the top says"; the
    client's view has no note at the top and no Stop. On ctx.lan said() gives UL: U with only its note changed. The note never says
    stopped, ended, finished or by hand; the loopback note is unchanged."""
    unc = (UI / "pages/unconfirmed.js").read_text()
    lan_note = "Its tools may still be running. What it found so far is shown; anything it did not reach reads not checked."
    assert f"export const NOTE_UNCONF_LAN = '{lan_note}';" in unc
    assert not re.search(r"stopped|ended|finish|by hand|kill|engine\.pid|note at the top", lan_note, re.I)
    assert "export const NOTE_UNCONF = 'Its tools may still be running: stop it by hand, as the note at the top says." in unc
    assert "const UL = { ...U, note: NOTE_UNCONF_LAN };" in unc
    assert "export const said = (ctx) => (unconfirmed(ctx) ? (ctx?.lan ? UL : U) : stopping(ctx) ? S : null);" in unc
    assert unc.count("NOTE_UNCONF_LAN") == 2
    for key in ("head", "end", "why", "step", "first", "how", "change"):      # the rest of U carries no by-hand words either
        m = re.search(r"const U = \{(.*?)\};", unc, re.S)
        assert m and "by hand" not in m.group(1).replace("note: NOTE_UNCONF", ""), key
    home = (UI / "pages/home.js").read_text()
    assert "${W().note}" in home                       # Home's lede reads the note through said(): LAN gets UL's


def test_safety_next162_f_the_drawer_the_map_card_and_lives_stub_hold_before_the_first_read():
    """Bundle read (pen 23:4x): three more sites said "this scan ended before the check ... ran" from model.uncheckedWhy with no
    first-read hold: the device drawer (said() only, so before the slot's first read it also added "The next full scan will check
    it."), the Network map's device card (unwrapped M.uncheckedWhy, so also under a slot-only failed Stop), and Live's
    vulnerability stub (atlas: held only on ctx.stopFailed). Drawer: r7's words() (CHECKING's why, and no scan hint). Map card:
    whyNot(ctx, M, s) on PAGE_CTX (lan: LAN, so the LAN view is never held). Atlas: also on stopping and checkingSlot()."""
    frame = FRAME.read_text()
    dev = frame[frame.index("function openDevice(id) {"):frame.index("\n}\n", frame.index("function openDevice(id) {"))]
    assert "const held = heldWords(PAGE_CTX);" in dev and "said(" not in _code(dev)
    assert "${LAN || held || model.noVersionRead(v, feed.state) ? '' : ' The next full scan will check it.'}" in dev          # held is truthy before the read: no hint
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert "export const words = (ctx) => said(ctx) ?? (slotRead(ctx) ? null : C);" in unc
    assert "const C = { end: CHECKING, why: CHECKING_WHY," in unc
    mp = (UI / "pages/map.js").read_text()
    assert "import { whyNot } from './unconfirmed.js';" in mp
    assert "probs = `<p class=\"steel\">Not checked: ${esc(whyNot(ctx, M.forDevice(M, v), s))}.</p>`;" in mp   # 3b: forDevice keeps whyNot
    assert "uncheckedWhy" not in _code(mp)
    assert "viz = mod.mount(host, feed, PAGE_CTX);" in frame and "const PAGE_CTX = { model, openDevice, openCve, stopFailed, stopping, slotRead: () => slotRead({ lan: LAN }), lan: LAN," in frame
    at = (UI / "dash/atlas/main.js").read_text()
    assert ("'<b>No known vulnerabilities matched: every device was left alone, so there was little to match.</b>' : `<b>Not checked for known vulnerabilities: no device was fully checked (${esc(M.noneCheckedWhy(s))}).</b>`) : ctx.stopFailed?.() || ctx.stopping?.() || checkingSlot() ? "
            "'<b>Not checked for known vulnerabilities.</b>'") in at
    assert _code(at).count("M.uncheckedWhy(") == 1                                  # only the stub's own last branch
    assert "const checkingSlot = () => typeof ctx.slotRead === 'function' && !ctx.slotRead();" in at


def test_uip_item1_the_menu_is_forgiving():
    """UI-POLISH-28N item 1 (Swayam 28 Nov: "The tabs close up very fast which makes it difficult to navigate"). Found on the
    kit: a click after the hover toggled the menu shut, the leave grace was 250 ms, and a label grazed on the way into the wide
    menu took it over at once. Now: hover intent, a switch wait, a 600 ms leave grace, a click or the keyboard pins the menu."""
    frame = _code(FRAME.read_text())
    assert "const NAV_OPEN_MS = 120, NAV_SWITCH_MS = 220, NAV_CLOSE_MS = 600;" in frame
    w = frame[frame.index("function wireNav() {"):frame.index("window.addEventListener('hashchange', () => closeMenu());")]
    # a click on a hover-opened menu pins it; only a pinned menu's own label closes it
    assert ("if (openGroup === b.dataset.group && pinned) closeMenu(); else { openMenu(b.dataset.group); pinned = true; } });") in w
    assert "openMenu(b.dataset.group, true); pinned = true; } });" in w                       # ArrowDown pins too
    # back on the open menu's label: the pending close is dropped; another label waits (no open on a pass over the band)
    assert "clearTimeout(openTimer); clearTimeout(closeTimer); if (openGroup === k) return;" in w
    over = w[w.index("nav.addEventListener('pointerover'"):w.index("document.addEventListener('click', (e) => { if (e.target.closest('[data-stop-open]'))")]
    assert "openMenu(" not in over and over.count("hoverOpen(") == 1                    # the hover opens only through the wait
    # leaving: off every label drops a pending open; a pinned menu, or one the pointer went into, stays
    assert "if (to && to.closest?.('.nv-g')) return; clearTimeout(openTimer);" in w
    assert ("if (!openGroup || pinned || (to && menu.contains(to))) return; clearTimeout(closeTimer); "
            "closeTimer = setTimeout(() => closeMenu(), NAV_CLOSE_MS); };") in w
    assert "menu.addEventListener('pointerover', () => clearTimeout(closeTimer));" in w
    assert ", 250)" not in w
    # every close (Escape, pick, outside click, resize, route change) unpins and drops both timers
    c = frame[frame.index("function closeMenu(refocus = false) {"):frame.index("function wireNav() {")]
    assert "clearTimeout(closeTimer); clearTimeout(openTimer); if (!openGroup) return;" in c
    assert "openGroup = null; pinned = false;" in c
    for close in ("document.addEventListener('click', (e) => { if (openGroup && !menu.contains(e.target) && !e.target.closest('.nv-g')) closeMenu(); });",
                  "window.addEventListener('resize', () => closeMenu());"):
        assert close in frame, close
    # a redraw of the open menu (renderNav on every live poll) keeps the keyboard on its link
    o = frame[frame.index("function openMenu(k, focusFirst = false, redraw = false) {"):frame.index("function closeMenu(refocus = false) {")]
    # review fde177a6 MUST-2: the poll's redraw leaves the timers and the pin alone; MUST-1: a new group opens unpinned
    assert "if (openGroup) openMenu(openGroup, false, true);\n}" in frame
    assert "if (!redraw) { clearTimeout(closeTimer); clearTimeout(openTimer); if (k !== openGroup) pinned = false; }" in o
    assert o.count("clearTimeout(") == 2 and o.count("pinned") == 1
    assert "openMenu(" not in frame[frame.index("function renderNav() {"):frame.index("function openMenu(")].replace("openMenu(openGroup, false, true)", "")
    # SHOULD-2: the keyboard stays on the same link by its href, and only when it was in the menu
    assert ("const keep = k === openGroup && menu.contains(document.activeElement) ? document.activeElement.getAttribute('href') : null; "
            "openGroup = k;") in o
    assert "else if (keep) [...menu.querySelectorAll('a')].find((a) => a.getAttribute('href') === keep)?.focus({ preventScroll: true });" in o


def test_uip_item4_ui1_picker_rail_stamps_and_device_drawer():
    """UI polish (ui-3's sweep, findings.md #12 #17 #19 #20, 28 Nov)."""
    frame, css = _code(FRAME.read_text()), (UI / "css/app.css").read_text()
    # #12: the label names the kind, the picker the name (a network's without "Network "), the title the full name
    w = frame[frame.index("function wireTop() {"):frame.index("const scan = $('#scan-btn');", frame.index("function wireTop() {"))]
    assert "short = (x) => full(x).replace(/^Network (?=[\\d.:a-fA-F]+\\/\\d+$)/, '');" in w
    assert "$('#site-name').textContent = boot.site && short(boot.site) !== full(boot.site) ? 'Network' : 'Site';" in w
    assert 'title="${esc(full(x))}"' in w and "${esc(short(x))}</option>" in w and "display_name || x.site)}</option>" not in w
    assert "@media (max-width: 1500px) { .top:not(:has(.status.failed)) .site-pick { flex-basis: 132px; max-width: 132px; } }" in css
    # #17: the rail's stamp is time into the scan, said so
    assert '<time title="${m} min ${s} s into the scan" aria-label="${m} min ${s} s into the scan">+${m}:' in frame
    # #19: a device whose matching is not done shows its findings' worst level as partial, never "Not known yet" beside a finding
    d = frame[frame.index("function openDevice(id) {"):frame.index("function openCve(id) {")]
    assert ": worstNotDone(st, v)}</dd>" in d and "'<span class=\"muted\">Not known yet</span>'}</dd>" not in d
    # the level is the findings' own: a CVE row (fragile devices can carry them, unlisted here) never sets it
    assert "const worstNotDone = (st, v) => { const mk = deviceMark({ ...v, vulns: [] });" in frame
    assert "return mk.level !== 'none' ? `${sevMark(mk.level)} <span class=\"muted\">${NOT_DONE_WORDS[st] || 'so far'}</span>`" in frame
    assert "fragile: 'from its findings; never probed', checking: 'so far; still being checked'" in frame
    assert "const NOT_DONE_NONE = { fragile: 'Not probed, on purpose', checking: 'Not known yet', 'not-checked': 'Not checked' };" in frame
    # #20: the merged addresses show; the address line never repeats a title that is the address
    assert "const also = [...new Set((v.record?.ips || []).filter((ip) => typeof ip === 'string' && ip && ip !== v.ip))];" in d
    assert "const addr = [nameOf(v) !== v.ip ? v.ip : '', also.length ? `also ${also.join(', ')}` : ''].filter(Boolean).join(' · ');" in d
    assert "${addr ? `<div class=\"mono steel\" style=\"font-size:var(--fs-sm)\">${esc(addr)}</div>` : ''}</div>" in d
    assert "${esc(v.ip)}</div></div>" not in d


def test_uip_item4_40_the_brand_link_is_a_24px_tap_target():
    """item 4 sweep 3 #40 (ui-3, 390 wide): the brand link "Scan Console" (Home) was 23 px tall, under the 24 px tap target."""
    css = (UI / "css" / "app.css").read_text()
    assert (".top .brand { flex: none; display: flex; align-items: center; gap: 10px; padding: 0; margin-right: 8px; min-height: 24px; }"
            in css)


def test_uip_item4_43_the_map_search_input_fills_its_36px_pill():
    """item 4 #43, the map half (sweep 4, 390 wide; pen notes called it the map's range input): the Network map's search input was
    21.5 px tall inside its 36 px pill, under the 24 px tap target; it now stretches to the pill's height."""
    css = (UI / "pages" / "map.css").read_text()
    assert ".mp-search input { flex: 1; align-self: stretch; min-width: 0; min-height: 24px;" in css
