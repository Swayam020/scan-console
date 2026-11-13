"""Per-run nuclei intensity: site default, optional engagement cap, product ceiling.

The guard is the last word: callers can never pass -rl/-c, and values above the
product ceiling are clamped here and in the guard, never forwarded as-is.
"""
from __future__ import annotations

from dataclasses import dataclass

WEB_RPS_DEFAULT = 50
WEB_CONCURRENCY_DEFAULT = 10
WEB_RPS_CEILING = 150
WEB_CONCURRENCY_CEILING = 25


@dataclass(frozen=True)
class Intensity:
    web_rps: int
    web_concurrency: int


DEFAULT_INTENSITY = Intensity(WEB_RPS_DEFAULT, WEB_CONCURRENCY_DEFAULT)


def _positive_int(value, field: str, where: str) -> int:
    # bool is a subclass of int; True must not become web_rps 1
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{where}: {field}: must be a positive integer, got {value!r}")
    return value


def parse_intensity(block, where: str, *, required: bool) -> Intensity | None:
    """Read an intensity mapping. required=False and block is None → no value (engagement).

    When required is True (site.yml), a missing block yields the product defaults.
    A present mapping may omit a key (site defaults apply). On an engagement both
    keys are required if the block is present.
    """
    if block is None:
        return DEFAULT_INTENSITY if required else None
    if not isinstance(block, dict):
        raise ValueError(f"{where}: intensity must be a mapping of web_rps and web_concurrency")
    unknown = set(block) - {"web_rps", "web_concurrency"}
    if unknown:
        key = sorted(unknown)[0]
        raise ValueError(f"{where}: intensity.{key}: unknown key")
    if required:
        rps = (WEB_RPS_DEFAULT if "web_rps" not in block
               else _positive_int(block["web_rps"], "intensity.web_rps", where))
        conc = (WEB_CONCURRENCY_DEFAULT if "web_concurrency" not in block
                else _positive_int(block["web_concurrency"], "intensity.web_concurrency", where))
        return Intensity(rps, conc)
    if "web_rps" not in block or "web_concurrency" not in block:
        missing = "web_rps" if "web_rps" not in block else "web_concurrency"
        raise ValueError(f"{where}: intensity.{missing}: missing required key")
    return Intensity(_positive_int(block["web_rps"], "intensity.web_rps", where),
                     _positive_int(block["web_concurrency"], "intensity.web_concurrency", where))


def resolve_intensity(site: Intensity, engagement: Intensity | None = None
                      ) -> tuple[Intensity, list[str]]:
    """min(site, engagement if present, product ceiling). Notes describe every clamp."""
    rps, conc = site.web_rps, site.web_concurrency
    notes: list[str] = []
    if engagement is not None:
        if engagement.web_rps < rps or engagement.web_concurrency < conc:
            notes.append(
                f"engagement intensity web_rps {engagement.web_rps}, "
                f"web_concurrency {engagement.web_concurrency} caps the site "
                f"web_rps {rps}, web_concurrency {conc}")
        rps, conc = min(rps, engagement.web_rps), min(conc, engagement.web_concurrency)
    if rps > WEB_RPS_CEILING:
        notes.append(f"web_rps {rps} exceeds product ceiling {WEB_RPS_CEILING}; "
                     f"clamped to {WEB_RPS_CEILING}")
        rps = WEB_RPS_CEILING
    if conc > WEB_CONCURRENCY_CEILING:
        notes.append(f"web_concurrency {conc} exceeds product ceiling {WEB_CONCURRENCY_CEILING}; "
                     f"clamped to {WEB_CONCURRENCY_CEILING}")
        conc = WEB_CONCURRENCY_CEILING
    return Intensity(rps, conc), notes


def clamp_to_ceiling(intensity: Intensity) -> tuple[Intensity, list[str]]:
    """The guard's last cap: never inject above the product ceiling."""
    return resolve_intensity(intensity, None)
