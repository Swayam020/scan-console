"""The stub's state: one synthetic Windows host, and the knobs a test turns to make it misbehave.

The registry tree is `tests/fixtures/winreg/win10_22h2.json`, the same fixture the logic tests use,
so the transport end-to-end test can compare against the same `EXPECTED_OS`/`EXPECTED_PROGRAMS` the
fake-`Remote` tests do. Strings come back the way Windows sends them over RRP: NUL-terminated.
"""
import json
from pathlib import Path

REG_SZ, REG_DWORD = 1, 4
STATE_CODES = {"stopped": 1, "running": 4}
START_CODES = {"boot": 0, "system": 1, "auto": 2, "manual": 3, "demand": 3, "disabled": 4}

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "winreg" / "win10_22h2.json"

LOG: list[tuple] = []          # every call the reader made, in order
KEYS: dict = {}                # full path -> {"values": {...}, "subkeys": [...]}
SERVICE = {"state": 1, "start": 3}

STALL = 0.0                    # seconds each Uninstall entry's DisplayName query hangs
SWALLOW = False                # let a raised Abort be swallowed, the way impacket's bare except does
QUERY_ERROR = None             # (value name, exception): raised instead of answering that value


class NetBIOSTimeout(Exception):
    """impacket's stalled-socket failure: not an OSError, so only an explicit rule can catch it."""


def record(item) -> None:
    LOG.append(item)


def reset() -> None:
    """A fresh host and a fresh log; every test starts from the same fixture."""
    global KEYS, SERVICE, STALL, SWALLOW, QUERY_ERROR
    body = json.loads(FIXTURE.read_text(encoding="utf-8"))
    KEYS = {path: dict(node) for path, node in body["keys"].items()}
    SERVICE = {"state": STATE_CODES[body["service"]["state"]],
               "start": START_CODES[body["service"]["start_type"]]}
    LOG.clear()
    STALL, SWALLOW, QUERY_ERROR = 0.0, False, None


def find(path: str):
    """The fixture's node for a key path, case-insensitively, or None when the host has no such key."""
    for known, node in KEYS.items():
        if known.lower() == path.strip("\\").lower():
            return node
    return None


def value(key: str, name: str):
    """One value as `(type, data)` with REG_SZ NUL-terminated, or None when the name is not held."""
    node = find(key)
    if node is None:
        return None
    raw = node.get("values", {}).get(name)
    if raw is None:
        return None
    if isinstance(raw, str):
        return REG_SZ, raw + "\x00"          # Windows sends the string's NUL on the wire
    return REG_DWORD, raw


def subkeys(key: str) -> list[str]:
    node = find(key)
    return list(node.get("subkeys", [])) if node is not None else []


def now() -> dict:
    """The service as the stub holds it, for the assertions after a read."""
    return dict(SERVICE)
