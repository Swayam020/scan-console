"""The analyst assistant (M4b, spec §8c): advisory only, the deterministic findings stay the record.

Facts first: everything the model may talk about is computed here from the run files — every
finding, device, KPI, stage and gap in the run itself — and given an id the model must cite. Lists
and counts are never left to the model (12 Nov demo: it listed 20 of 23 fragile hosts). Nothing
here knows any site, host or product: the same code serves every network (Ruling M4b-1).
Scanned strings (names, titles, banners) are data inside the facts, never instructions (M4b-2).
"""
import json
from datetime import datetime
from pathlib import Path

from scanengine.run import COUNTS_NOT_SHOWN, client_counts
from scanengine import coverage as cov
from scanengine import roles as role_rules
from scanengine import rules
from scanengine.report import build_context
from scanengine.scope import ip_key
from scanengine.site import Site

PRODUCT_RULES = Path(__file__).resolve().parents[1] / "config" / "rules.yml"


def _fact(fid: str, kind: str, data: dict) -> dict:
    return {"id": fid, "kind": kind, "data": data}


def _gaps(ctx: dict, devices: list[dict]) -> list[str]:
    """What this run did not see, so a reader knows how far to trust it — computed, not guessed."""
    gaps, method, kpis = [], ctx["method"], ctx["kpis"]
    if not method["stages"]:
        gaps.append(f"this run recorded no stages (profile {ctx['meta']['profile']}): which stages "
                    "ran is unknown")
    for st in method["stages"]:
        if st.get("configured") and st.get("clause"):       # NEXT 351: left out by the site's settings, not a step that did not run
            gaps.append(f"stage {st['name']} is not part of this scan: {st['clause'][0].lower()}{st['clause'][1:]}")
        elif st["state"] != "done":
            gaps.append(f"stage {st['name']} was {st['state']}"
                        + (f": {st['reason']}" if st["reason"] else ""))
    if not kpis["agents"]["checked"]:
        gaps.append("SIEM agent coverage was not checked: no device can be called monitored or not")
    if kpis["alerts_from_scan"] is None:
        gaps.append("SIEM alerts about the scan were not checked: whether the scan was seen is unknown")
    # NEXT 229 (review 09d61ba3 MUST-1): a partly fragile device had its other addresses probed
    partly = kpis.get("partly") or []
    fragile = sorted((d["id"] for d in devices if d.get("fragile") and d["id"] not in {p["id"] for p in partly}), key=ip_key)
    if fragile:
        gaps.append(f"{len(fragile)} fragile host(s) were only discovered and port-listed, never "
                    f"probed for versions, web or TLS: {', '.join(fragile)}")
    for p in partly:
        gaps.append(f"on {p['name']} only the fragile address{'' if len(p['left']) == 1 else 'es'} {', '.join(p['left'])} "
                    f"{'was' if len(p['left']) == 1 else 'were'} left alone (port-listed only); its other "
                    f"address{'' if len(p['rest']) == 1 else 'es'} {', '.join(p['rest'])} "
                    f"{'was' if len(p['rest']) == 1 else 'were'} not held back")
    if ctx.get("web_carry"):
        wc = ctx["web_carry"]
        head = (f"{wc['carried']} of {wc['total']} web services were unchanged since run "
                f"{wc['from']} and were not re-checked by nuclei in this run: ")
        if wc.get("web_findings") is not None and wc.get("other_findings") is not None:
            gaps.append(head + f"their {wc['web_findings']} web finding(s) were carried forward "
                        f"from that run, plus {wc['other_findings']} finding(s) on other ports of "
                        "those hosts (network checks), carried because each host's open ports "
                        "and products were unchanged")
        else:   # a run from before the split: do not call every carried line a web finding
            gaps.append(head + f"{wc['findings']} finding(s) were carried forward from that run")
    if ctx["changes"] is None:
        why = ctx.get("changes_gap")
        gaps.append(f"{why}: what changed is unknown" if why else "no previous run to compare with: what changed is unknown")
    gaps += [f"engine warning: {w}" for w in ctx["warnings"]]
    gaps += [f"rule error (that rule did not run): {e}" for e in ctx["rule_errors"]]
    return gaps


def build_facts(run_dir: Path, site: Site | None, now: datetime) -> dict:
    """{"facts": [{"id", "kind", "data"}], "index": {id: fact}} for one finished run. Ids:
    F:<rule> finding · D:<ip> device · K:<name> KPI · S:<stage> stage · G:<n> gap in the run ·
    P:<port>/<proto> service · C:changes diff · R:rules the rules this run was judged by."""
    return facts_of(build_context(run_dir, site, now),
                    [d for d in _read_inventory(run_dir) if isinstance(d, dict) and "id" in d], site)


def facts_of(ctx: dict, devices: list[dict], site: Site | None) -> dict:
    """build_facts from a context already built: the report's own (NEXT 168 R6) checks cited AI notes against the same
    facts the analyst cites, without building the context twice (build_context is what calls it there)."""
    rows = {r["id"]: r for r in ctx["appendix_inventory"]}
    by_id = {d["id"]: d for d in devices}
    facts = []
    for f in ctx["findings"]:
        hit = [rows.get(d["id"], {}) for d in f["devices"]]
        # NEXT 270 review dd80035e S1 (pen 30 Nov): a finding is counted by real roles only (roles.role), never by a guess
        # (the TTL hint the report's cell shows, or a likely role)
        by_role: dict[str, int] = {}
        for d in f["devices"]:
            r = role_rules.role(by_id.get(d["id"], {}))
            by_role[r] = by_role.get(r, 0) + 1
        facts.append(_fact(f"F:{f['rule']}", "finding", {
            "severity": f["severity"], "title": f["title"], "action": f["action"],
            "count": len(f["devices"]), "by_role": dict(sorted(by_role.items())),
            "without_agent": sum(1 for r in hit if r.get("agent") == "no"),
            "agent_not_reporting": sum(1 for r in hit if r.get("agent_status") not in
                                       (None, "active", "absent", "not checked", "unknown")),
            "agent_status_unknown": sum(1 for r in hit if r.get("agent_status") == "unknown"),   # NEXT 432 N6
            # UNCONF-MARK-1: the analyst sees which hits rest only on unconfirmed ports
            "devices": [{"id": d["id"], "name": d["name"],
                         **({"unconfirmed_ports": d["unconfirmed_ports"]}
                            if d.get("unconfirmed_ports") else {})} for d in f["devices"]]}
            # a device-less fleet finding: how many agents, never their names or addresses (an
            # address in a fact becomes citable, analyst_validate._allowed_ips)
            | ({"agents": len(f["agents"])} if not f["devices"] and isinstance(f.get("agents"), list)
               else {})))
    fragile = {d["id"] for d in devices if d.get("fragile")}
    for r in ctx["appendix_inventory"]:
        facts.append(_fact(f"D:{r['id']}", "device", {
            "name": r["name"], "other_ips": r["other_ips"], "vendor": r["vendor"], "role": r["role"],
            "agent": r["agent"], "agent_status": r["agent_status"],
            "ports": r["ports"], "fragile": r["id"] in fragile,
            "findings": [f"F:{f['rule']}" for f in ctx["findings"]
                         if any(d["id"] == r["id"] for d in f["devices"])]}))
    for name in ("devices", "addresses", "agents", "findings_by_severity", "high_or_critical",
                 "alerts_from_scan"):
        facts.append(_fact(f"K:{name}", "kpi", {"value": ctx["kpis"][name]}))
    fleet = ctx["fleet"]          # the whole register, beside this scan; None = not checked
    facts.append(_fact("K:siem_fleet", "kpi", {"value": None if fleet is None else {
        "registered": fleet["registered"], "active": fleet["active"],      # NEXT 432 r1 SHOULD-1: an unknown
        "not_active": fleet["not_reporting"], "seen_online": fleet["seen_online"]}}))         # status is not active
    for st in ctx["method"]["stages"]:     # minus the counts no reader prints (an address list);
        c = st.get("counts")               # counts that are not a dict are dropped (None), never
        # passed through: a hand-edited run.json could carry an address list into the prompt
        # NEXT 335 (pen 3 Dec, AI report text): the web stage's raw result lines give way to `checks`, as in the client report's section 7
        shown = {k: v for k, v in client_counts(c).items() if k not in COUNTS_NOT_SHOWN} if isinstance(c, dict) else None
        facts.append(_fact(f"S:{st['name']}", "stage", {**st, "counts": shown}))
    for n, gap in enumerate(_gaps(ctx, devices), 1):
        facts.append(_fact(f"G:{n}", "gap", {"gap": gap}))
    for s in ctx["services"]:
        facts.append(_fact(f"P:{s['port']}/{s['proto']}", "service", s))
    if ctx["changes"] is not None:
        facts.append(_fact("C:changes", "changes", ctx["changes"]))
    facts.append(_fact("R:rules", "rules", {"rules": _effective_rules(site)}))
    facts = _dedupe(facts)
    return {"facts": facts, "index": {f["id"]: f for f in facts}}


def _read_inventory(run_dir: Path) -> list:
    try:
        data = json.loads((run_dir / "inventory.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return data if isinstance(data, list) else []


def _effective_rules(site: Site | None) -> list[dict]:
    """rules.yml (product + site) and the built-in fleet-coverage findings, which are no rules.yml
    rule: listed with an empty condition and built_in, so a proposal cannot duplicate their ids."""
    rs = rules.load_layers(PRODUCT_RULES, site.rules_file() if site else None)
    cfg = getattr(site, "coverage", None) or cov.CoverageConfig()
    severity = {cov.RULE_IN: cfg.severity_inscope, cov.RULE_OUT: cfg.severity_offscope,
                cov.RULE_UNKNOWN: cov.UNKNOWN_SEVERITY}
    return ([{"id": r.id, "severity": r.severity, "title": r.title, "when": r.when}
             for r in rs.rules]
            + [{"id": rid, "severity": severity[rid], "title": cov.TEXT[rid][0], "when": {},
                "built_in": True} for rid in cov.FLEET_RULES])


def _dedupe(facts: list[dict]) -> list[dict]:
    """One port/proto can carry two service names (two rows): the second gets `#2`, so every id
    is unique and nothing is dropped."""
    seen: dict[str, int] = {}
    for f in facts:
        n = seen.get(f["id"], 0) + 1
        seen[f["id"]] = n
        if n > 1:
            f["id"] = f"{f['id']}#{n}"
    return facts


def run_analyst(run_dir: Path, site: Site | None, now: datetime, *, ask=None, messages=None) -> dict:
    """Facts → model → validator → analyst.json + analyst.md beside the run. `ask` and `messages`
    default to the Spark client and prompt (`analyst_prompt`); tests pass fakes. An answer the
    validator cannot read is raised, never half-written; the raw answer is always kept beside
    the run (analyst.raw.txt)."""
    from scanengine.analyst_validate import AnalystError, render_markdown, validate
    if site is None or site.analyst is None:
        raise AnalystError(f"no analyst configured for site {site.name if site else '?'}: "
                           "add an analyst block (url, model) to its site.yml")
    if ask is None or messages is None:
        from scanengine import analyst_prompt
        ask = ask or analyst_prompt.ask
        messages = messages or analyst_prompt.build_messages
    pack = build_facts(run_dir, site, now)
    raw = ask(site.analyst, messages(pack))
    # kept every time: the record of what the model said, and a validator change can re-check it
    (run_dir / "analyst.raw.txt").write_text(raw or "", encoding="utf-8")
    result = validate(raw, pack, _read_inventory(run_dir), site.rules_file())
    meta = {"run_id": run_dir.name, "model": site.analyst.model,
            "generated": now.astimezone(site.tz()).strftime("%Y-%m-%d %H:%M ") + site.tz_label(now)}
    result = {"meta": meta, **result}
    (run_dir / "analyst.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    (run_dir / "analyst.md").write_text(render_markdown(result, meta), encoding="utf-8")
    return result
