"""The compare page: what changed between two finished runs of one site.

The page reads both runs through app/rundata.py and diffs them with the engine's own
`scanengine.diff.diff` — the same function the pipeline writes `diff.json` with, and pure code that
opens nothing — so a device that moved between runs reads as the same device having moved, matched
by MAC when it shows one, and every number on the page is counted from the two inventories again on
the next request. Nothing here writes, launches or caches.

Two runs of one site only mean something as a pair if they share a range and a profile: a
difference between them should read as a change on the network, not as a different scan. The
selects therefore offer every finished run of the site with its range and its profile in the label,
and a chosen pair that differs on either is a 200 with a notice naming both runs, the word that
differs and what each run has for it — two real runs, simply not comparable. A run id that cannot
be one, a run with no folder, a run whose run.json we cannot read and a run that never finished are
none of them a comparison at all: they are a 404, as everywhere else in the console. A site with
fewer than two runs that could be compared still has the page: two selects, and a notice that says
there is nothing to compare.

With nothing chosen the page answers "what changed since last time": `b` is the newest finished run
of the site and `a` the run before it in `comparable_runs` — and a side given on its own takes the
newest run comparable with it. Agent coverage is the engine's own answer, `None` and all: a run
that never looked for agents is not a run with zero agents, and the page refuses that half of the
comparison rather than reporting a fall that never happened.

Every string a row shows — an address, a product string a probe parsed — is text the template
escapes, and every device row links to that device's page in the run its row was read from.
"""
from fastapi import APIRouter, HTTPException, Request

from app import rundata, views
from app.console import Console, console
from scanengine.diff import IMPORTED, diff, profiles_comparable
from scanengine.run import RUN_ID_RE
from scanengine.site import NAME_RE

router = APIRouter()

NOTHING_TO_COMPARE = ("Nothing to compare: this page needs two finished runs of this site on one "
                      "range and one profile, and there are not two such runs here yet.")


def _text(item: dict, key: str) -> str:
    """A run file's string field, or "": a run.json may hold a null or nothing at all."""
    value = item.get(key)
    return value if isinstance(value, str) else ""


def _finished(c: Console, site: str) -> list[rundata.RunData]:
    """Every finished run of this site, newest first: a run id starts with its start time, so the
    names sort in the order we want. A folder that is not a run id, a run.json we cannot read and a
    run that never finished are not runs this page could have listed; a `partial` run is listed, and
    the page names the stages that failed. The dummy run id is only there to lean on `run_dir_for`'s
    name checks; what is listed is its parent, the site folder."""
    site_dir = rundata.run_dir_for(c.runs_root, site, "00000000_000000")
    if site_dir is None:
        return []
    site_dir = site_dir.parent
    if not site_dir.is_dir():
        return []
    runs = []
    for folder in sorted(site_dir.iterdir(), reverse=True):
        if not RUN_ID_RE.fullmatch(folder.name):
            continue                                # audit.jsonl, a notes folder, junk
        rd = rundata.load_run(c.runs_root, site, folder.name, sites_root=c.sites_root)
        if rd is not None and rd.state.get("state") in rundata.COMPLETE:
            runs.append(rd)
    return runs


def _summary(rd: rundata.RunData) -> dict:
    """One run as the selects and the diff header show it: an id, a range and a profile — the
    three words a pair is chosen, and checked, on — and the scan stages that failed, which the
    warning line names."""
    return {"id": rd.run_id, "range": _text(rd.state, "range") or "unknown",
            "profile": _text(rd.state, "profile") or "unknown",
            "failed": views.failed_stages(rd.state.get("stages"))}


def _for_diff(devices: list) -> list[dict]:
    """One inventory in the shape the engine's `diff` reads, junk and all: a thing that is not a
    device, or a port that is not a port, costs its own entry and not the page. Agent states are
    kept as they stand, because the difference between no agent and nobody looked is the whole
    point of the coverage line."""
    kept = []
    for device in devices:
        if not isinstance(device, dict) or not isinstance(device.get("id"), str):
            continue
        raw_ports = device.get("ports") if isinstance(device.get("ports"), list) else []
        ports = [{"port": p.get("port"), "proto": _text(p, "proto"), "product": _text(p, "product")}
                 for p in raw_ports if isinstance(p, dict)]
        # NEXT 512: the filtered ports ride along so the diff can say "no longer answers
        # (filtered)" for a port the newer run saw filtered; they are never targets.
        raw_filtered = device.get("filtered_ports") if isinstance(device.get("filtered_ports"), list) else []
        filtered = [{"port": p.get("port"), "proto": _text(p, "proto"), "product": _text(p, "product")}
                    for p in raw_filtered if isinstance(p, dict)]
        raw_macs = device.get("macs") if isinstance(device.get("macs"), list) else []
        kept.append({"id": device["id"], "ports": ports, "filtered_ports": filtered,
                     "macs": [m for m in raw_macs if isinstance(m, str)],
                     "wazuh": device.get("wazuh"),
                     "wazuh_checked": bool(device.get("wazuh_checked"))})
    return kept


def _require(site: str, run_id: str, by_id: dict) -> rundata.RunData:
    """A run the URL names on one side, or a 404: an id that cannot be one, or one this site has
    no finished run of. The selects could not have offered it, so it is not a comparison."""
    if not RUN_ID_RE.fullmatch(run_id) or run_id not in by_id:
        raise HTTPException(status_code=404, detail=f"no run {site}/{run_id} on record")
    return by_id[run_id]


def _partner(c: Console, site: str, rd: rundata.RunData, by_id: dict) -> rundata.RunData | None:
    """The run to put beside this one when the URL left the other side out: the newest run
    `comparable_runs` offers — finished, of this site, same range and profile — or nothing."""
    for run_id in rundata.comparable_runs(c.runs_root, site, rd.run_id):
        if run_id in by_id:
            return by_id[run_id]
    return None


def _pair_notice(a_run: dict, b_run: dict, fields: list[str]) -> str:
    """One line naming both runs and every field that differs, with what each of the two has for
    it: the notice has to answer why, not just say no."""
    whys = "; ".join(f"{field} differs — {a_run['id']} ran {a_run[field]}, {b_run['id']} ran "
                     f"{b_run[field]}" for field in fields)
    return f"Runs {a_run['id']} and {b_run['id']} are not comparable: {whys}."


def _imported_warning(a_run: dict, b_run: dict) -> str | None:
    """A warning, not a refusal: an imported harness run can still be compared on the same
    range, but it may not have used the same stages as a live scan."""
    a_imp, b_imp = a_run["profile"] == IMPORTED, b_run["profile"] == IMPORTED
    if not a_imp and not b_imp:
        return None
    if a_imp and b_imp:
        return (f"Runs {a_run['id']} and {b_run['id']} were imported from a harness, so they "
                "may not have used the same stages as a live scan: treat differences with care.")
    which, other = (a_run, b_run) if a_imp else (b_run, a_run)
    return (f"Run {which['id']} is an imported harness run, so it may not have used the same "
            f"stages as {other['id']}: treat differences with care.")


def _partial_warning(a_run: dict, b_run: dict) -> str | None:
    """Audit item 8: a pair that may be compared but whose one side failed a stage. The older side is
    the baseline, and a host or a port it never looked at then reads as gone in the newer run, so the
    page names the stages rather than letting the diff imply they disappeared."""
    lines = []
    if a_run["failed"]:
        lines.append(f"baseline has failed stages: {', '.join(a_run['failed'])} ({a_run['id']})")
    if b_run["failed"]:
        lines.append(f"run {b_run['id']} has failed stages: {', '.join(b_run['failed'])}")
    return "; ".join(lines) or None


def _warnings(a_run: dict, b_run: dict) -> str | None:
    """Everything a comparable pair still owes its reader, in one line: an imported side, and any
    side whose stages did not all run."""
    return " ".join(w for w in (_imported_warning(a_run, b_run),
                                _partial_warning(a_run, b_run)) if w) or None


@router.get("/sites/{site}/compare")
def compare_page(request: Request, site: str, a: str = "", b: str = ""):
    """Two of this site's finished runs and what changed between them. Chosen sides are checked
    first and the pair is resolved around them; a pair, once held, either diffs or explains itself,
    and a page that cannot hold a pair at all says there is nothing to compare."""
    c = console(request)
    if not NAME_RE.fullmatch(site):
        raise HTTPException(status_code=404, detail=f"no site {site} on record")
    finished = _finished(c, site)
    by_id = {rd.run_id: rd for rd in finished}
    chosen_a = _require(site, a, by_id) if a else None
    chosen_b = _require(site, b, by_id) if b else None
    if chosen_a is None and chosen_b is None and finished:
        chosen_b = finished[0]                      # b is always the newer half of the pair
    if chosen_b is not None and chosen_a is None:
        chosen_a = _partner(c, site, chosen_b, by_id)
    elif chosen_a is not None and chosen_b is None:
        chosen_b = _partner(c, site, chosen_a, by_id)
    notice, pair, warning = None, None, None
    if chosen_a is not None and chosen_b is not None:
        a_run, b_run = _summary(chosen_a), _summary(chosen_b)
        fields = []
        if a_run["range"] != b_run["range"]:
            fields.append("range")
        if a_run["profile"] != b_run["profile"] and not profiles_comparable(
                a_run["profile"], b_run["profile"]):
            fields.append("profile")
        if fields:
            notice = _pair_notice(a_run, b_run, fields)
        else:
            pair = {"a": a_run, "b": b_run,
                    "diff": diff(_for_diff(chosen_a.devices), _for_diff(chosen_b.devices))}
            warning = _warnings(a_run, b_run)
    if notice is None and pair is None:
        notice = NOTHING_TO_COMPARE
    return c.render(request, "compare.html", {
        "site": site, "runs": [_summary(rd) for rd in finished],
        "a": chosen_a.run_id if chosen_a is not None else "",
        "b": chosen_b.run_id if chosen_b is not None else "",
        "notice": notice, "pair": pair, "warning": warning})
