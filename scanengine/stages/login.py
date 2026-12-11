"""login: one vendor-default login try per known-maker web device (NEXT 409, CAM-DEFLOGIN-1N).

The check the review approved: a camera or printer whose maker this run knows (its MAC's IEEE
vendor, or what its own web answer says) gets exactly ONE authenticated plain-HTTP GET of its own
root page, with the vendor's shipped default pair from the pinned table (scanengine/vulnkb/
defaults.yml). The call is the guard's `loginread` door, the sibling of the hypervisor read: the
guard re-pins the row to its own table copy, the port to the row's ports, the address to the run's
scope and the fragile set, refuses a second try per (address, port), refuses while the hand-off
flag is held or the run is stopped or the window ended, caps the run at loginread.MAX_LOGIN_READS
tries, and audits everything except the pair itself (the row's sha256 prefix only, so an audit line
can never leak a credential).

Targets come from what the web stage already saw (httpx rows in httpx.json): a device with no
answered web service gets no entry and no note, exactly as an unanswered host gets no SMB note.
A maker-known device whose web answer is https-only is a skipped entry (the read speaks plain
HTTP only, so a shared secret never goes over a channel it cannot pin). A device a rule skipped
gets a `skipped` entry naming why, and analyse turns those into the report's not-checked words (the
honesty rule: a check that never ran says so, never shrugs). A failed login is never retried and
never followed by a second pair: a wrong pair costs the device one 401 and the run one line. No
settings are read, nothing is written to the device, nothing reboots.
"""
import json

from scanengine import loginread, oui
from scanengine.parsers import httpx_pairs
from scanengine.scope import ip_key
from scanengine.grammar import Refused
from scanengine.stages import (QUIET, StageContext, StageResult, note_not_checked,
                              quiet_snapshot)

CHECK_OFF = "the default-login check is off for this site (site.yml default_login_read)"
TABLE_UNREADABLE = "the default-login check is on but its table could not be read: {}"
TABLE_UNPINNED = ("the default-login check is on but no table row is verified yet: nothing was "
                  "checked (a reviewer must pin each row to its vendor document first)")
# SFH-9D ST3: the web stage's answers exist but could not be read: the check never ran, so it is no "nothing works"
WEB_UNREADABLE = ("no web results to read: the web stage's answers could not be read, so no default "
                  "login was checked")


def _hints(ctx: StageContext) -> tuple[dict[str, list[str]], bool]:
    """(ip -> vendor-name hints, whether hosts.json read): from the run's own facts, the IEEE table on
    the MAC hosts.json recorded. Hints, not verdicts: only a table maker matching one of them lets a
    read run. A hosts.json missing, unreadable or not a JSON list gives no hints (fail closed: no
    hint, no read) and False, which the stage records (SFH-9D ST4): discover always writes it."""
    table = oui.load_oui()
    hints: dict[str, list[str]] = {}
    try:
        hosts = json.loads((ctx.run_dir / "hosts.json").read_text())
    except (OSError, ValueError, RecursionError):
        hosts = None
    readable = isinstance(hosts, list)
    for h in hosts if isinstance(hosts, list) else []:
        if isinstance(h, dict) and isinstance(h.get("ip"), str) and h.get("mac"):
            v = oui.vendor(h["mac"], table)
            if v and v != "Unknown vendor":
                hints.setdefault(h["ip"], []).append(v)
    return hints, readable


def _candidates(ctx: StageContext, rows: list[dict]):
    """(ip, web_row, row, skip_why) per web-answered device with a maker hint, in address order:
    the lowest httpx row on a port the maker's table row names. skip_why is set when a rule
    skipped the device before any read (fragile by list or by this run, https-only answer, the
    run's cap); a device with no row-ported web answer at all is no entry, not a note. Returned with
    whether hosts.json read (_hints); None when httpx.json exists but cannot be read (SFH-9D ST3: the
    caller skips, never "0 candidates"). A missing httpx.json is no rows (httpx wrote nothing)."""
    hints, hints_read = _hints(ctx)
    try:
        pairs, _dropped = httpx_pairs(ctx.run_dir / "httpx.json")
    except OSError:
        return None
    by_ip: dict[str, list[dict]] = {}
    for row, _raw in pairs:
        by_ip.setdefault(row["ip"], []).append(row)
    # NEXT 624b (§4.5): a quiet device gets no default-login read, recorded why "quiet"; an unreadable set counts as
    # quiet for every device (fail closed).
    quiet = quiet_snapshot(ctx.guard)
    out, tried = [], 0
    for ip in sorted(by_ip, key=ip_key):
        maker_hints = list(hints.get(ip, [])) + [r.get("webserver", "") for r in by_ip[ip]]
        trow = loginread.row_for(maker_hints, rows)
        if trow is None:
            continue                                   # no maker hint: the check never applied
        ported = sorted((r for r in by_ip[ip] if r["port"] in trow["ports"]),
                        key=lambda r: (r["port"], r["scheme"]))
        if not ported:
            continue                                   # maker known, but nothing on the row's ports answered
        # review r1 nit 13: fragile first, to match the guard's order (m2) — a device that is both reads
        # "fragile", and a quiet device is never asked for a login either way.
        if ctx.scope.is_fragile(ip):
            why = "auto-fragile" if ip in getattr(ctx.scope, "auto_fragile", ()) else "fragile"
        elif quiet is None or ip in quiet:
            why = QUIET                                # §4.5: a quiet device is never asked for a login
        elif all(r["scheme"] != "http" for r in ported):
            why = "no-web"                             # https-only: plain HTTP has nothing to ask
        elif tried >= loginread.MAX_LOGIN_READS:
            why = "cap"
        else:
            why, tried = None, tried + 1
        out.append((ip, next((r for r in ported if r["scheme"] == "http"), ported[0]), trow, why))
    return out, hints_read


def run(ctx: StageContext) -> StageResult:
    if not getattr(ctx, "login_read", False):
        return StageResult("skipped", reason=CHECK_OFF)
    door = getattr(ctx.guard, "loginread", None)
    table = getattr(ctx.guard, "login_table", None)
    if door is None or table is None:
        return StageResult("skipped", reason=CHECK_OFF)
    if table.get("load_error"):
        return StageResult("skipped", reason=TABLE_UNREADABLE.format(table["load_error"]))
    if not table["rows"]:
        return StageResult("skipped", reason=TABLE_UNPINNED)
    entries = []
    works = answered = refused = 0
    found = _candidates(ctx, table["rows"])
    if found is None:
        return StageResult("skipped", reason=WEB_UNREADABLE)
    candidates, hints_read = found
    for ip, web_row, trow, skip_why in candidates:
        base = {"id": ip, "maker": trow["maker"], "url": web_row["url"], "port": web_row["port"],
                "table_sha": table["table_sha256"][:12], "row_sha": trow["sha"]}
        if skip_why:
            entries.append({**base, "verdict": "skipped", "why": skip_why})
            continue
        try:
            _answer, verdict = door(ip, web_row["port"], "http", trow)
        except Refused:                    # a door refusal after the stage's own checks: a named not-checked
            entries.append({**base, "verdict": "skipped", "why": "error"})
            refused += 1
            continue
        entries.append({**base, "verdict": verdict})
        answered += 1
        works += verdict == loginread.WORKS
    counts = {"candidates": len(entries), "tried": answered, "works": works,
              "skipped": len(entries) - answered, "refused": refused,
              "table_errors": len(table.get("errors", []))}
    if not hints_read:
        counts["hints_unreadable"] = True          # SFH-9D ST4: the MAC maker hints were missing, not "no maker"
    note_not_checked(counts, [{"item": ip, "why": QUIET} for ip, _w, _t, why in candidates
                              if why == QUIET])
    (ctx.run_dir / "login.json").write_text(json.dumps(
        {"table_sha256": table.get("table_sha256", ""), "entries": entries}, indent=1))
    return StageResult("done", counts=counts)
