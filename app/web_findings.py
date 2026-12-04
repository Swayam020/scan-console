"""The findings page: what one run's rules made of the network, worst first.

The page reads the run through app/rundata.py and counts everything itself on every request, so the
KPI strip, the cards and the counts line cannot fall out of step with `findings.json`: a finding
written while a page was open is on the next page, and a page two people opened at once says the
same thing twice. Nothing here writes, launches or caches.

The order is the rules engine's own — critical, high, medium, low, info — but derived here rather
than trusted from the file. findings.json happens to be written sorted, and a page that reads a file
cannot assume the shape it would like: a hand-edited file, or an engine that later groups rules by
stage, arrives unsorted, and the page still reads worst first. Inside one severity the file's order
stands, so the same files give the same list every time.

One card per finding, and one card per entry that is a finding at all: a run whose findings.json
holds a string where a finding should be loses that entry's card and keeps the rest of the page. The
KPI strip counts the whole run however the page is filtered, because "two critical" is a fact about
the run and not about the filter someone applied, and a severity the rules engine never heard of is
shown on its card and counted in no cell — a cell holding a number is a count of something.

`severity` is a filter word and nothing else: a word that names no severity is neither a 404 nor a
crash, it simply names no finding, exactly as an unknown agent word names no device on the hosts
table. The rules that did not run are the engine's own words from `findings.json`; zero of them is
not a fact worth the space, so that block appears only when there is at least one to show.

A site's `exceptions.yml` annotates this page and shortens it by nothing: a finding the site has
accepted on every device it names keeps its card, its badge, its action and its severity count and
gains the date the acceptance runs to, printed as that date and not as a word about how far off it
is (`scanengine/exceptions.py`); one accepted on some of its devices puts nothing on the card and
marks the excepted device's own link instead. How many findings are accepted is the run's own count,
like the five cells beside it, so a filtered page says it too, and a site file that will not read is
one line under a heading of its own below the cards — a different fact from this run's own
unreadable artefact, which is why it joins that list and never the other one. An expired exception
annotates nothing at all.

Site and run id are checked before the disk is touched, as everywhere else in the console, and every
string a card shows — a rule's title, its action, a device name a probe answered with — is text the
template escapes.
"""
from datetime import date

from fastapi import APIRouter, HTTPException, Request

from app import rundata, views
from app.console import Console, console
from scanengine import exceptions as site_exceptions
from scanengine.rules import SEVERITIES

router = APIRouter()

# An unknown severity sorts after info: the card is still shown, and a reader sees the word the run
# used rather than the finding being dropped for a vocabulary it has outgrown.
UNKNOWN_RANK = len(SEVERITIES)


def _run(c: Console, site: str, run_id: str) -> rundata.RunData:
    """The run's files, or a 404: a name that cannot be one, no folder, an unreadable run.json."""
    rd = rundata.load_run(c.runs_root, site, run_id, sites_root=c.sites_root)
    if rd is None:
        raise HTTPException(status_code=404, detail=f"no run {site}/{run_id} on record")
    return rd


def _text(item: dict, key: str) -> str:
    """A run file's string field, or "": a finding may hold a null, a list or nothing at all."""
    value = item.get(key)
    return value if isinstance(value, str) else ""


def _str_list(item: dict, key: str) -> list[str]:
    """A run file's list-of-strings field, junk and all: only the strings survive."""
    values = item.get(key)
    return [v for v in values if isinstance(v, str)] if isinstance(values, list) else []


def _devices(finding: dict) -> list[dict]:
    """The devices one finding names, each as its page link and the words to put on it: the name the
    finding carries, or the address where this run never named it. A finding keyed on a port probe
    names no device, and a `devices` that is not a list names none either — a card with no link says
    less than a card with a link to nothing. `until` starts empty for every device and is filled in
    by `_card` for the ones the site's exceptions cover, because on a partly excepted finding the
    date is a fact about one device and not about the card."""
    hits = finding.get("devices")
    if not isinstance(hits, list):
        return []
    devices = []
    for hit in hits:
        ident = _text(hit, "id") if isinstance(hit, dict) else ""
        if ident:
            devices.append({"id": ident, "name": _text(hit, "name") or ident, "until": None})
    return devices


def _card(finding: dict, rd: rundata.RunData, today: date) -> dict:
    """One finding as its card shows it, with the sort rank beside its severity so the order is
    decided once, here, and not by a template. `accepted` is what this site's exceptions say of the
    finding as a whole (`app/rundata.py:245-265`), or None; a partial one puts no badge on this card
    and lends its date to each excepted device's own link instead, since half a finding signed off
    is not one finding accepted."""
    severity = _text(finding, "severity")
    devices = _devices(finding)
    accepted = rundata.accepted(rd, finding, today)
    if accepted is not None and accepted["partial"]:
        rule = _text(finding, "rule")
        for device in devices:
            held = site_exceptions.status(rd.exceptions, rule, device["id"], today)
            device["until"] = held["until"] if held else None
    # NEXT 455: a tls-cert-weak-key finding carries the report's "Key: ..." words in key_note; the card
    # shows the same text, a non-string or missing one is "" and prints nothing.
    return {"rule": _text(finding, "rule"), "severity": severity,
            "rank": SEVERITIES.index(severity) if severity in SEVERITIES else UNKNOWN_RANK,
            "title": _text(finding, "title"), "action": _text(finding, "action"),
            "key_note": _text(finding, "key_note"),
            "evidence": _str_list(finding, "evidence"), "devices": devices,
            "accepted": accepted, "agents": rundata.agent_rows(finding)}


def _cards(rd: rundata.RunData, today: date) -> list[dict]:
    """One card per finding this run recorded, worst first and in file order within a severity.
    Anything in the list that is not a finding — a bare string, a number — costs its own card. One
    `today` for the whole page, so no two cards disagree about what has lapsed."""
    cards = [_card(f, rd, today) for f in rd.findings if isinstance(f, dict)]
    return sorted(cards, key=lambda card: card["rank"])


@router.get("/runs/{site}/{run_id}/findings")
def findings_page(request: Request, site: str, run_id: str, severity: str = ""):
    """This run's findings, worst first, all of them or the ones `severity` names. The KPI strip
    holds the run's five counts whatever the filter, the counts line says how many cards are shown
    out of how many the run holds, the accepted line is the run's own count of what its site has
    signed off for a date, and a run with nothing to show says so and lists the rules that never ran
    — beside the site's exception files that would not read, which are not this run's fault."""
    c = console(request)
    rd = _run(c, site, run_id)
    from app.web_hosts import _versions_held, held_page
    if _versions_held(c, site, run_id, rd):         # NEXT 255 r4 SHOULD-2: the notice in place of the cards
        return held_page(c, request, site, run_id, rd, "Findings")
    today = date.today()                    # an exception lapses on a date, not on a count
    cards = _cards(rd, today)
    kpis = rundata.kpis(rd)
    return c.render(request, "findings.html", {
        "site": site, "run_id": run_id, "run": rd.state, **views.run_notice(rd.state),
        "cards": [card for card in cards if not severity or card["severity"] == severity],
        "total": len(cards), "severities": SEVERITIES, "severity": severity,
        "filtered": bool(severity),
        "kpis": kpis["findings_by_severity"], "accepted_count": kpis["accepted"],
        "rule_errors": rd.rule_errors, "exception_problems": rd.exception_problems,
        "likely_role_errors": rd.likely_role_errors})
