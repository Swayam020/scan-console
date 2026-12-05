"""NEXT 343 T5 (FRAGILE-TIERS-1N, spec v6 §3, §7 I8): the pure judge of the guard's health checks. It imports only math
(a static test pins it to math and dataclasses): no socket, process, file or clock; it reads a check answer duck-typed (the
wire's CheckAnswer: ok, error, seconds), so it never imports the wire. Only the guard imports it (a static test pins
the importers). Never raises: anything it cannot read gives the cautious answer (FAILED, None, or "stopped answering
entirely").

- clean_seconds(check): the seconds of a clean answer (ok exactly True, error None, seconds a finite int or float >= 0,
  not a bool), else None.
- baseline(samples): the larger of exactly BASELINE_SAMPLES (2) clean samples; None when the count is not 2 (a list or
  tuple only) or either sample is not clean.
- verdict(baseline, check): FAILED for a check that is not clean (refused, timed out, the wrong kind of answer) or a
  baseline that is not a finite number >= 0; SLOW when the check's seconds > max(SLOW_FACTOR x baseline, baseline +
  SLOW_FLOOR_S) (exactly equal is not slow); else PASS.
- final_verdict(ports, ping): ENTIRELY ("stopped answering entirely") when every port's result is lost and the ping is
  lost; else ANSWERING. A port answered only as PASS or SLOW (FAILED, NOT_CHECKED and anything else are lost); the ping
  answered only as ANSWERED (LOST, NOT_CHECKED, NOT_CHECKED_ERROR, PING_NOT_SENT, PING_NO_BASELINE and anything else
  are lost: a ping not sent because the baseline ping got no answer, or because the address was never pinged at
  baseline, reads exactly as a lost one). ports must be a non-empty dict, else ENTIRELY.

- slow_cutoff(wall_s) (T7b, v6.1 B6): the slowest baseline a check inside a wall of `wall_s` seconds can still judge as
  slow, wall_s / SLOW_FACTOR, derived, never a literal (the guard passes lightwire's own walls: WALL_S for ssh and
  http(s), HANDSHAKE_S for tls); None for a wall that is not a finite number > 0 (the guard then reads the baseline as
  slow: fail closed).

The constants FINAL_DELAY_S, FINAL_WALL_S (the final check) and CHECK_MAX_AGE_S (T7b's precondition on deep calls) are
the guard's; they live here so every number of §3 is in one place."""
import math

BASELINE_SAMPLES = 2          # §3 N1: 2 samples per port and kind; the larger is the baseline
SLOW_FACTOR = 3               # slow = seconds > max(3 x baseline, baseline + 0.1)
SLOW_FLOOR_S = 0.1            # [J] the 100 ms floor
FINAL_DELAY_S = 10            # the final check starts 10 s after the device's last deep step [J]
FINAL_WALL_S = 30             # one per-device wall over the final check, the ping's slot wait included
CHECK_MAX_AGE_S = 30          # T7b: a deep call needs the guard's own passing check at most this old [J]

PASS, SLOW, FAILED = "pass", "slow", "failed"
NOT_CHECKED = "not checked: time"
ANSWERED, LOST = "answered", "lost"
PING_NOT_SENT = "ping not sent: no answer at baseline"
PING_NO_BASELINE = "ping not sent: no baseline ping"    # the address was never pinged at baseline (r1 N5)
NOT_CHECKED_ERROR = "not checked: internal error"       # cut by an error, e.g. a failed audit write (r1 S1); T7b B4:
#                                                         also the record's verdict, counted as "stopped answering entirely"
ANSWERING, ENTIRELY = "answering", "stopped answering entirely"
VERDICTS = (PASS, SLOW, FAILED)


def _number(value) -> bool:
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def clean_seconds(check):
    """The seconds of a clean check answer, or None (module doc)."""
    try:
        if getattr(check, "ok", None) is not True or getattr(check, "error", "") is not None:
            return None
        seconds = getattr(check, "seconds", None)
        return seconds if _number(seconds) else None
    except Exception:  # broad: never raises: an unreadable check gives no seconds
        return None


def baseline(samples):
    """The larger of exactly two clean samples, or None."""
    try:
        if type(samples) not in (list, tuple) or len(samples) != BASELINE_SAMPLES:
            return None
        seconds = [clean_seconds(s) for s in samples]
        if any(s is None for s in seconds):
            return None
        return max(seconds)
    except (TypeError, ValueError):  # the shapes above are checked; a broken sample stays None
        return None


def verdict(base, check) -> str:
    """PASS, SLOW or FAILED for one check against its baseline (module doc)."""
    try:
        if not _number(base):
            return FAILED
        seconds = clean_seconds(check)
        if seconds is None:
            return FAILED
        if seconds > max(SLOW_FACTOR * base, base + SLOW_FLOOR_S):
            return SLOW
        return PASS
    except (TypeError, ValueError, OverflowError):  # the shapes are checked; a broken comparison is FAILED
        return FAILED


def final_verdict(ports, ping) -> str:
    """ANSWERING, or ENTIRELY when every port and the ping are lost (module doc)."""
    try:
        if type(ports) is not dict or not ports:
            return ENTIRELY
        port_answered = any(type(v) is str and v in (PASS, SLOW) for v in ports.values())
        ping_answered = type(ping) is str and ping == ANSWERED
        return ANSWERING if port_answered or ping_answered else ENTIRELY
    except (TypeError, ValueError):  # ports is a plain dict here; a broken value is ENTIRELY
        return ENTIRELY


def slow_cutoff(wall_s):
    """v6.1 B6: wall_s / SLOW_FACTOR, or None (module doc). A baseline at or above it gets no deep step."""
    try:
        if type(wall_s) not in (int, float) or not math.isfinite(wall_s) or wall_s <= 0:
            return None
        return wall_s / SLOW_FACTOR
    except (TypeError, ValueError, OverflowError):  # a non-number is checked above; a broken cutoff is None
        return None
