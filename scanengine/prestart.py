"""The ports stage's figure before Start (NEXT 272; scan time is a hard limit, Swayam 20 Nov).

Before discovery, how many devices will answer is the one thing not known. This module does not guess it: one
network's share of live addresses says nothing about the next (UNKNOWN-ENV-30N). It gives two figures, both from
estimate.estimate("ports"), with the inputs the ports stage itself uses:
- the upper bound: the stage's estimate if every address the sweep would touch answered, which is true on any network;
- the per-device figure: that bound divided by the count, so "about N s for each device found", in whole seconds;
- the floor: the stage's estimate at one host (review b3fd9efe MINOR-3: a sparse network costs more per device, so the
  words say "at least F if only one answers" and the reader does not multiply the per-device figure alone).

The count is the one the discover sweep touches (discover._sweep_list → scope.hosts): the network's hosts, minus this
machine (address_count already leaves it out), minus every scope.deny address. The extra ports come from
autofragile.extra_ports_or_why, the helper the stage calls (Z4), so a broken ruleset bills the stage's fallback list and
says so in `ports_estimate_basis`. naabu is the caller's PATH lookup, and nothing here runs a tool. A naabu that is
found but fails the run's identity check makes the bound low; the console then shows the stage's own figure.
"""
from __future__ import annotations

import ipaddress
from pathlib import Path

from scanengine import autofragile, engagement, estimate
from scanengine.intensity import Intensity, resolve_intensity

CONFIG = Path(__file__).resolve().parents[1] / "config"
PROFILE = "standard"                   # cli.QUICKSTART_PROFILE: the profile the proposal's Start runs


def sweep_count(cidr: str, scanner_ip: str | None, address_count: int, deny) -> int:
    """address_count less the network's hosts a deny entry holds, this machine aside (it is out already)."""
    net = ipaddress.IPv4Network(cidr)
    hits = [d for d in deny if d.overlaps(net)]
    if not hits:
        return address_count
    me = ipaddress.IPv4Address(scanner_ip) if scanner_ip else None
    taken = sum(1 for ip in net.hosts() if ip != me and any(ip in d for d in hits))
    return max(0, address_count - taken)


def ports_bound(networks, *, deny, intensity: Intensity, ports_extra, site_rules: Path | None, naabu: bool,
                config_dir: Path = CONFIG, profile: str = PROFILE,
                engagement_intensity: Intensity | None = None) -> dict:
    """The proposal's ports keys for `networks` [(cidr, scanner_ip, address_count), ...], summed as the discover line
    is. `ports_estimate_max_s` None ("unknown") when the profile cannot be read; `ports_s_per_device` None with no
    address to touch."""
    targets = sum(sweep_count(cidr, ip, count, deny) for cidr, ip, count in networks)
    out = {"ports_estimate_targets": targets, "ports_estimate_profile": profile, "ports_estimate_basis": None,
           "ports_estimate_max_s": None, "ports_estimate_max": "unknown", "ports_s_per_device": None,
           "ports_estimate_floor": None}
    try:
        prof = engagement.load_profiles(Path(config_dir) / "profiles.yml")[profile]
    except (engagement.ProfileError, KeyError, OSError):
        return out
    extra, why = autofragile.extra_ports_or_why(prof, ports_extra, config_dir, site_rules, naabu)
    if why:
        out["ports_estimate_basis"] = "signature_ports_failed"
    resolved, _ = resolve_intensity(intensity, engagement_intensity)     # the run's own: `scan run` adds the approval's cap
    def at(hosts):
        return estimate.estimate("ports", {"hosts": hosts, "naabu": naabu, "ports": prof.get("top_ports", 100),
                                           "extra": len(extra)}, resolved)
    seconds = at(targets)
    if seconds is None:
        return out
    floor = at(1) if targets else None
    # NIT-4: whole seconds in the words (the model bounds probes, not time to the tenth)
    out.update(ports_estimate_max_s=seconds, ports_estimate_max=estimate.duration_text(round(seconds)),
               ports_s_per_device=max(1, round(seconds / targets)) if targets else None,
               ports_estimate_floor=estimate.duration_text(round(floor)) if floor is not None else None)
    return out


def words(bound: dict) -> str:
    """The CLI's line: the per-device figure and the bound, never a share of live devices."""
    if bound["ports_estimate_max_s"] is None:
        return "unknown"
    tail = f" ({bound['ports_estimate_profile']} profile)"
    if bound["ports_s_per_device"] is None:
        return f"no address to list{tail}"
    floor = f" (at least {bound['ports_estimate_floor']} if only one answers)" if bound.get("ports_estimate_floor") else ""
    return (f"about {bound['ports_s_per_device']} s for each device found{floor}, at most about "
            f"{bound['ports_estimate_max']} if all {bound['ports_estimate_targets']} addresses answer{tail}")


def budget_words(bound: dict, discover_s, budget_s) -> dict:
    """NEXT 277: the run's time budget beside 272's figure, before Start. The budget passed in is the run's
    effective_time_budget (the smaller of site and engagement, never the larger). {} with no budget. Otherwise
    `time_budget_s` and one sentence: over (discover + the ports bound if every address answers is more than the budget),
    within, or not known. It never says the scan fits (nothing before discovery knows the device count) and never names
    the AI notes, which the budget leaves out (BUDGET-NO-AI-CUT-30N). The budget never blocks Start."""
    if budget_s is None:
        return {}
    budget = estimate.duration_text(budget_s)
    ports_s = bound.get("ports_estimate_max_s") if isinstance(bound, dict) else None
    if ports_s is None or discover_s is None:
        text = f"The time budget is {budget}; the time before Start is not known."
    elif discover_s + ports_s > budget_s:
        text = (f"If every address answers, finding devices and listing their ports alone could take up to "
                f"{estimate.duration_text(round(discover_s + ports_s))}, more than the time budget of {budget}. The scan "
                f"keeps to the budget by leaving out later checks that do not fit; each one will be marked as left out to keep to "
                f"the time budget.")
    else:
        text = (f"Within the time budget of {budget} for finding devices and listing ports; the later checks depend on "
                f"how many devices answer.")
    return {"time_budget_s": budget_s, "time_budget_words": text}


# The new-scan page's figures (P5 G1). The page knows the range's target count (the preview's) and nothing about how many
# devices answer, so every later figure is "if every address answered" and says so: an estimate, never a share of live devices.
RATE_LABELS = (("web_rps", "Web requests per second"), ("web_concurrency", "Web requests at once"),
               ("tls_parallel", "TLS checks at once"), ("port_rate", "Port-scan packets per second"))
# the stages after ports, in pipeline.STAGE_ORDER's order (mirrored: the pipeline pulls in the guard; a test keeps them equal)
LATER_STAGES = ("versions", "smb", "winreg", "web", "login", "tls", "ssh", "fragile", "wazuh")


def rates_of(resolved: Intensity) -> list[tuple[str, int]]:
    """The four rates a run would use, labelled, from the intensity `resolve_intensity` returned (ceiling already applied)."""
    return [(label, getattr(resolved, key)) for key, label in RATE_LABELS]


def form_estimate(targets: int | None, stages, *, site_intensity: Intensity, engagement_intensity: Intensity | None,
                  profile_name: str, ports_extra, site_rules: Path | None, naabu: bool,
                  config_dir: Path = CONFIG, budget_s: int | None = None) -> dict:
    """What the new-scan page shows before Start, for the ticked `stages` of `profile_name` over `targets` addresses (the
    count the preview gives, this machine and link edges already out; None when there is no range or it cannot be read).
    Always "known", "rates" and "notes" (the run's resolved intensity and the resolve notes). With a count:
      discover: the discover estimate in words, when discover is ticked;
      ports: `words()` of ports_bound (per-device figure, floor, bound), when ports is ticked;
      later: [(stage, words)] for each other ticked stage the model prices with every address answering and having an open
             port; a stage with no model, or one whose inputs are only known during the run, is named in `no_estimate`;
      budget: budget_words' sentence when the site has a budget.
    Pure: every input is passed in (no clock, no tool lookup, no site read)."""
    resolved, notes = resolve_intensity(site_intensity, engagement_intensity)
    out = {"known": targets is not None, "rates": rates_of(resolved), "notes": list(notes), "targets": targets,
           "discover": None, "ports": None, "later": [], "no_estimate": [], "budget": ""}
    if targets is None:
        return out
    ticked = set(stages)
    discover_s = estimate.estimate("discover", {"targets": targets}, resolved)
    if "discover" in ticked and discover_s is not None:
        out["discover"] = estimate.duration_text(discover_s)
    # the count is already the sweep's (deny, this machine and link edges out), so no deny list and no network address here
    bound = ports_bound([("0.0.0.0/0", None, targets)], deny=[], intensity=site_intensity, ports_extra=ports_extra,
                        site_rules=site_rules, naabu=naabu, config_dir=config_dir, profile=profile_name,
                        engagement_intensity=engagement_intensity)
    if "ports" in ticked:
        out["ports"] = words(bound)
    try:
        prof = engagement.load_profiles(Path(config_dir) / "profiles.yml")[profile_name]
    except (engagement.ProfileError, KeyError, OSError):
        prof = {}
    # every address answered with a service: the exact keys (hosts, services, targets = the address count) win over the
    # model's office shares (estimate._share); this assumes one web service and one TLS target per address (a host with 6
    # TLS ports takes 6x the TLS time). web_split False is the slower of web's two request counts.
    counts = {"hosts": targets, "services": targets, "targets": targets, "with_open": targets,
              "nuclei": bool(prof.get("nuclei", False)), "web_split": False}
    for stage in (s for s in LATER_STAGES if s in ticked):
        seconds = estimate.estimate(stage, counts, resolved)
        if seconds is None:
            out["no_estimate"].append(stage)
        else:
            out["later"].append((stage, estimate.duration_text(seconds)))
    if budget_s is not None:
        out["budget"] = budget_words(bound, discover_s, budget_s).get("time_budget_words", "")
    return out
