"""NEXT 343 T10 (FRAGILE-TIERS-1N, spec v6 5.3 and 6): the report's words for tier reads, from run.json `fragile` (the record
scanengine.tierfind reads). Every sentence is true for any network: it says what this run recorded, never what a device is.
`block(rec)` is None when the run has no tier record (every run before T11 switched the stage on, every run since whose
fragile mode builds no tier plan, or a plan error: pen ruling, fix 2, kept after T11: no words without a tier record), else a `data` block with one row per tiered device. Engine and device text is scrubbed and bounded."""
from __future__ import annotations

from scanengine import estimate, tierfind
from scanengine.textscrub import scrub

LIGHT_STEPS = (tierfind.LIGHT_READS_STEP,)           # the one step that is not deeper than a light read; any other step run is a deeper check
# The four tier names as plain text (pen ruling T10-PIN-4D, option B: only the guard and the pinned readers import the
# tiers module); tests/test_fragile_tier_*.py pins them equal to that module's names and TIER_WORDS' keys to its TIERS.
INFRASTRUCTURE, EMBEDDED, TRULY_FRAGILE, LEAVE_ALONE = "infrastructure", "embedded", "truly_fragile", "leave_alone"
TIER_WORDS = {
    INFRASTRUCTURE: "network or management equipment: light reads, then slow one-connection-at-a-time checks",
    EMBEDDED: "embedded device: light reads and make-and-model checks only",
    TRULY_FRAGILE: "sensitive device: light read only",
    LEAVE_ALONE: "left alone: not read",
}
TEXT_MAX = 200
STEPS_MAX = 12


def bound_words(budget_minutes=estimate.FRAGILE_BUDGET_MINUTES) -> str:
    """The phase's worst case as the spec words it: 416 s is "6 min 56 s" (never rounded to a minute)."""
    minutes, seconds = divmod(estimate.fragile_bound_s(budget_minutes), 60)
    return f"{minutes} min {seconds} s" if seconds else f"{minutes} min"


def _steps(raw) -> list[str]:
    return [s for s in (scrub(x, 60) for x in (raw if isinstance(raw, list) else [])[:STEPS_MAX] if isinstance(x, str)) if s]


def _skipped(raw) -> list[str]:
    out = []
    for x in (raw if isinstance(raw, list) else [])[:STEPS_MAX]:
        if isinstance(x, dict) and isinstance(x.get("step"), str):
            step, why = scrub(x["step"], 60), scrub(x.get("reason"), TEXT_MAX)
            if step:
                out.append(f"{step} ({why})" if why else step)
    return out


def _lightly(d: dict) -> bool:
    ran = _steps(d.get("steps_run"))
    # the light reads must have run (an empty list, or light reads skipped, is "not read", never "looked at lightly")
    return (d["tier"] != LEAVE_ALONE and tierfind.LIGHT_READS_STEP in ran and all(s in LIGHT_STEPS for s in ran))


def block(rec) -> dict | None:
    tiered = tierfind.devices(rec)
    if not tiered:
        return None
    frag = rec["fragile"]
    rows = [{"ips": [scrub(i, 45) for i in d["ips"]], "tier": TIER_WORDS[d["tier"]], "why": scrub(d.get("why"), TEXT_MAX),
             "ran": ", ".join(_steps(d.get("steps_run"))) or "nothing", "skipped": ", ".join(_skipped(d.get("steps_skipped")))}
            for d in tiered]
    n = sum(1 for d in tiered if _lightly(d))
    sentence = (f"{n} {'device was' if n == 1 else 'devices were'} only looked at lightly because "
                f"{'it' if n == 1 else 'they'} could be sensitive; switch on deeper checks if you want them.") if n else None
    return {"state": "data", "sentence": sentence, "rows": rows,
            "phase": f"This phase is capped: it can add up to {bound_words(frag.get('budget_minutes'))} to a scan."}
