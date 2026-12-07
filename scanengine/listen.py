"""NEXT 495b: the passive listener's run-time half (spec docs/superpowers/specs/2026-12-06-passive-listener-design.md).

The door in scanengine/guard.py (495a) builds, vets and ends one capture chunk; this module is the thread that asks it
for chunks, the merge of what the decoder found into the device table, the listen.json document (§7.2) and the short
run.json summary, and the seen-hints table (§8.4). It starts after `_apply_recorded` and ends before analyse (§6.4);
the pipeline owns the try/finally that calls `finish()`.

The listener never raises into the scan: its body ends in one `except Exception`, and every outcome reaches listen.json
by a fixed state and reason id (§6.3, §6.5). Names, TXT and SERVER words are matched against the rules at decode time
and dropped with each packet, so they never wait for the chunk's merge (NIT 7): listen.json holds only addresses,
service types, counts and a rule's class and id (§7.1, §8.4). The decoder (scanengine/listendecode.py) turns hostile
bytes into dropped packets; this module treats a decode failure as a dropped chunk, by type name only.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import yaml

from scanengine import guard as guard_mod
from scanengine import listendecode, textscrub
from scanengine.grammar import Refused

HINTS_FILE = "seen-hints.yml"
MAX_ROWS = 200                       # listen.json keeps at most this many chunk rows, then counts the rest
JOIN_S = 15                          # §6.4: how long finish() waits for the thread

# §8.4: the closed class vocabulary a rule may name and the `when` keys it may use. An unknown value is a load error,
# so a rule table cannot smuggle in a word the readers do not know.
SEEN_CLASSES = frozenset({"phone", "tablet", "computer", "printer", "camera", "tv", "speaker", "network",
                          "appliance", "other"})
WHEN_KEYS = frozenset({"service_any", "ssdp_device_any", "netbios_suffix_any", "browser_flags_any",
                       "name_token_any", "server_token_any", "txt_token_any"})
_FULL_KEYS = ("service_any", "ssdp_device_any")
_TOKEN_KEYS = ("name_token_any", "server_token_any", "txt_token_any")
_DROP_KEYS = ("dropped_off_t", "dropped_malformed", "dropped_third_party", "dropped_proxy")
_IFF_PROMISC = 0x100
_PAUSED = "paused: the hand-off did not complete"
_REFUSED = "the listener's capture was refused"
_MULTICAST = {"mdns": "FB0000E0", "llmnr": "FC0000E0", "ssdp": "FAFFFFEF"}   # 224.0.0.251/.252, 239.255.255.250


# --- the seen-hints table (§8.4) -------------------------------------------------------------------------------------

@dataclass(frozen=True)
class HintRule:
    """One ordered rule of config/seen-hints.yml, its `when` compiled: the first matching rule gives a device its
    `class_hint` and its id becomes `hint_reason`. No condition on a fact gives no hint, and absence says nothing."""
    id: str
    cls: str
    words: str
    when: dict


def load_hints(path) -> tuple[tuple[HintRule, ...], tuple[str, ...]]:
    """The table at `path`: (rules, errors). A missing or unreadable file is an error and no hints (the listener still
    runs); the table loads strictly, so one bad rule gives no hints at all, as likely_roles does."""
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return (), (f"the seen-hints table is missing: {path}",)
    except Exception as exc:  # noqa: BLE001  # broad: a bad byte, deep nesting or a YAML error is a hints error (MINOR 1)
        return (), (f"the seen-hints table could not be read ({type(exc).__name__}): {path}",)
    return parse_hints(raw)


def parse_hints(raw) -> tuple[tuple[HintRule, ...], tuple[str, ...]]:
    """Parse a loaded table strictly (§8.4): a mapping holding exactly `seen`, a list of rules with exactly id, class,
    words and when. Any error gives no hints at all, with every error found in the returned tuple."""
    if not isinstance(raw, dict):
        return (), ("the hints table must be a mapping with a 'seen' list",)
    errors: list[str] = []
    unknown = sorted(str(key) for key in raw if key != "seen")
    if unknown:
        errors.append(f"the hints table has an unknown key {unknown[0]!r} (only 'seen')")
    if "seen" not in raw:
        errors.append("the hints table needs a 'seen' list")
    elif not isinstance(raw["seen"], list):
        errors.append("'seen' must be a list of rules")
        return (), tuple(errors)
    rules: list[HintRule] = []
    ids: set[str] = set()
    for index, item in enumerate(raw.get("seen") or []):
        rule, bad = _rule(item, index, ids)
        errors.extend(bad)
        if rule is not None:
            rules.append(rule)
            ids.add(rule.id)
    if errors:
        return (), tuple(errors)
    return tuple(rules), ()


def _rule(item, index: int, ids: set[str]) -> tuple[HintRule | None, list[str]]:
    """One rule, or the errors it has. Nothing partial is returned: a rule with any error is no rule."""
    if not isinstance(item, dict):
        return None, [f"hint rule {index}: not a mapping"]
    rid = item.get("id")
    label = f"hint rule {rid!r}" if isinstance(rid, str) and rid else f"hint rule {index}"
    errors: list[str] = []
    unknown = sorted(str(key) for key in item if key not in ("id", "class", "words", "when"))
    if unknown:
        errors.append(f"{label}: unknown key {unknown[0]!r}")
    if not isinstance(rid, str) or not rid:
        errors.append(f"{label}: 'id' must be a non-empty string")
    elif rid in ids:
        errors.append(f"{label}: duplicate id")
    cls = item.get("class")
    if not isinstance(cls, str) or cls not in SEEN_CLASSES:     # MINOR 1: a list or map is an error, not a TypeError
        errors.append(f"{label}: unknown class {cls!r} (known: {', '.join(sorted(SEEN_CLASSES))})")
    words = item.get("words")
    if not isinstance(words, str) or not words.strip():
        errors.append(f"{label}: 'words' must be a non-empty string")
    when, bad = _when(item.get("when"), label)
    errors.extend(bad)
    if errors:
        return None, errors
    return HintRule(rid, cls, words, when), []


def _when(when, label: str) -> tuple[dict, list[str]]:
    """A rule's `when` compiled: fullmatch patterns for service types and SSDP URNs, whole-word case-folded patterns
    for every token rule, integer lists for the two numeric ones. An empty or unknown `when` is an error."""
    if not isinstance(when, dict) or not when:
        return {}, [f"{label}: 'when' must name at least one condition"]
    errors: list[str] = []
    out: dict = {}
    for key, value in when.items():
        if key not in WHEN_KEYS:
            errors.append(f"{label}: unknown 'when' key {key!r}")
        elif not isinstance(value, list) or not value:
            errors.append(f"{label}: {key} must be a non-empty list")
        else:
            compiled, bad = _condition(key, value, label)
            errors.extend(bad)
            out[key] = compiled
    return out, errors


def _condition(key: str, value: list, label: str) -> tuple[tuple, list[str]]:
    if key in _FULL_KEYS or key in _TOKEN_KEYS:
        return _patterns(key, value, label)
    return _numbers(key, value, label)


def _patterns(key: str, value: list, label: str) -> tuple[tuple, list[str]]:
    """A service/SSDP fullmatch pattern or a whole-word token pattern, compiled case-folded."""
    errors: list[str] = []
    patterns = []
    for pattern in value:
        if not isinstance(pattern, str):
            errors.append(f"{label}: {key} holds a non-string {pattern!r}")
            continue
        text = pattern if key in _FULL_KEYS else r"(?<![A-Za-z0-9])(?:" + pattern + r")(?![A-Za-z0-9])"
        try:
            patterns.append(re.compile(text, re.IGNORECASE))
        except re.error as exc:
            errors.append(f"{label}: {key} has a bad regex: {exc}")
    return tuple(patterns), errors


def _numbers(key: str, value: list, label: str) -> tuple[tuple, list[str]]:
    """One of the two numeric conditions: every entry a plain int within the field's range."""
    top = 255 if key == "netbios_suffix_any" else 0xFFFFFFFF
    errors: list[str] = []
    numbers = []
    for number in value:
        if type(number) is not int or not 0 <= number <= top:  # noqa: E721  # bool must not pass as 1
            errors.append(f"{label}: {key} must be a list of integers 0..{top}")
            break
        numbers.append(number)
    return tuple(numbers), errors


def match_hint(rules, fact) -> HintRule | None:
    """The first rule whose `when` the fact satisfies, or None (§8.4). Token rules match whole words, case-folded, on
    the fact's text after textscrub."""
    for rule in rules:
        if _matches(rule.when, fact):
            return rule
    return None


def _matches(conditions: dict, fact) -> bool:
    for key, value in conditions.items():
        if key == "service_any":
            ok = _any_full(value, fact.services)
        elif key == "ssdp_device_any":
            ok = _any_full(value, fact.ssdp_device)
        elif key == "netbios_suffix_any":
            ok = fact.netbios_suffix in value
        elif key == "browser_flags_any":
            ok = fact.browser_flags is not None and any(fact.browser_flags & mask == mask for mask in value)
        elif key == "name_token_any":
            ok = _any_token(value, fact.names)
        elif key == "server_token_any":
            ok = _any_token(value, fact.server)
        elif key == "txt_token_any":
            ok = _any_token(value, fact.txt)
        else:                                    # unreachable: the loader admits only WHEN_KEYS
            ok = False
        if not ok:
            return False
    return True


def _any_full(patterns, values) -> bool:
    return any(pattern.fullmatch(textscrub.scrub(value, 64)) for pattern in patterns for value in values)


def _any_token(patterns, values) -> bool:
    return any(pattern.search(textscrub.scrub(value)) for pattern in patterns for value in values)


# --- the listener's thread and document (§6, §7.2) -------------------------------------------------------------------

class Listener:
    """One run's passive listener (§6). `begin()` decides off / skipped / running; a running listener owns a plain,
    non-daemon thread that asks the door for one chunk at a time, merges what it decoded and rewrites listen.json.
    Every state and reason id is one of §6.3's; the thread's exception path and `begin()`'s catch-all (a start that
    raises) are the only `internal-error` exits."""

    def __init__(self, state, ctx):
        self.state = state
        self.ctx = ctx
        self.guard = getattr(ctx, "guard", None)
        self.setup = None
        self.hints: tuple[HintRule, ...] = ()
        self.hint_errors: tuple[str, ...] = ()
        self.finish_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.doc: dict | None = None
        self._rows: dict[str, dict] = {}     # ip -> the row in doc["devices"]: an O(1) merge (MINOR 2)
        self._best: dict[str, int] = {}      # ip -> the lowest matching rule index seen (NIT 6)
        self._paused = False                 # the hand-off failed: paused for the rest of the run (§6.5)
        self._handoff_counted = False        # one skipped_handoff record for the cause, never one per poll
        self._caps = 0                       # full caps in a row; three are a packet storm (§6.3)

    # -- start and stop ----------------------------------------------------------------------------------------------

    def start(self) -> None:
        ctx = self.ctx
        if not bool(getattr(getattr(ctx, "site", None), "listen", False)):
            self._summary()                  # §2: off is recorded in run.json and nothing is written
            return
        self.hints, self.hint_errors = load_hints(Path(ctx.config_dir) / HINTS_FILE)
        self.setup = getattr(ctx, "listen_setup", None)
        skip = getattr(ctx, "listen_skip", None)
        if self.hint_errors:                 # §8.4, MINOR 1: a bad table is one audit line and the listener stays off
            self._hints_refused()
            self._skip("hints", "the seen-hints table could not be loaded")
            return
        if self.setup is None:
            rid, text = skip if skip else ("filter", "listen filter check failed")
            self._skip(rid, text)
            return
        ok, rid, text = self.guard.listen_ready()
        if not ok:
            self._skip(rid or "filter", text or "listen filter check failed")
            return
        self.doc = self._document()
        self._summary()
        self.thread = threading.Thread(target=self._body, name="passive-listener", daemon=False)
        self.thread.start()

    def finish(self, timeout: float = JOIN_S) -> None:
        """§6.4: no new chunk starts and the door ends the running one at once (and decodes it). The join has a 15 s
        timeout; a thread still alive after it is recorded stopped and its own writes stay the last word."""
        self.finish_event.set()
        thread = self.thread
        if thread is None or thread.ident is None:   # None, or a start that was refused: nothing to join (carry b)
            return
        thread.join(timeout)
        if thread.is_alive():
            self._set("stopped", "join-timeout", "the listener did not stop in time")
            return
        if self.doc is not None and self.doc["state"] == "listening":
            self._set("done")

    def handoff_done(self, failed: bool) -> None:
        """The pipeline's hand-off ended: a failed one pauses the listener for the run (§6.5). No other outcome is
        the listener's business, and this writes no audit line."""
        if failed:
            self._paused = True

    @property
    def running(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    # -- the thread --------------------------------------------------------------------------------------------------

    def _body(self) -> None:
        try:
            self._run_loop()
        except Exception as exc:  # broad: nothing ever re-raises into the scan (§6.1, R2-M2 4)
            try:
                self._set("failed", "internal-error", f"internal error: {type(exc).__name__}")
            except OSError:
                pass                 # the run folder itself is gone: there is nowhere left to record it
        finally:
            try:
                self._write()
            except OSError:
                pass                 # same: a vanished run folder must not turn the thread's exit into a traceback
            self._summary()

    def _run_loop(self) -> None:
        while not self.finish_event.is_set():
            if self._paused:
                self._set("paused", "paused", _PAUSED)
                return
            if self._window_low():
                self._set("stopped", "window", guard_mod.LISTEN_SHORT_WINDOW)
                return
            if self.guard.handoff_held:      # §6.5: one skip, counted once, then the next boundary
                self._hold_once()
                self.finish_event.wait(guard_mod.CHUNK_S)
                continue
            action, at = self._one_chunk()
            if action == "end":
                return
            if action == "retry":            # a hold that began between the read and the vet
                self.finish_event.wait(guard_mod.CHUNK_S)
            elif action == "pace":           # §6.3: after a full cap, no new chunk before start + CHUNK_S
                self._wait_to(at + guard_mod.CHUNK_S)

    def _one_chunk(self) -> tuple[str, float]:
        """Ask the door for one chunk and fold it in: ('next' | 'retry' | 'pace' | 'end', the chunk's start)."""
        started, at = _stamp(), time.monotonic()
        try:
            outcome = self.guard.listen_chunk(self._decode, self.finish_event)
        except guard_mod.WindowEnded:
            self._set("stopped", "window", guard_mod.LISTEN_SHORT_WINDOW)
            return "end", at
        except guard_mod.Stopped:
            self.doc["chunks"]["dropped_stop"] += 1
            self._set("stopped", "stop", "the run was stopped")
            return "end", at
        except Refused as exc:
            return self._refused(exc), at
        return self._finish_chunk(outcome, started, at), at

    def _refused(self, exc) -> str:
        """The door's Refused, by class: a hold is a retry, a closed window is the end, anything else failed (§6.3)."""
        reason = str(exc)
        if reason == guard_mod.HANDOFF_REFUSAL:
            self._hold_once()
            return "retry"
        if reason in (guard_mod.LISTEN_SHORT_WINDOW, guard_mod.WINDOW_ENDED):
            self._set("stopped", "window", guard_mod.LISTEN_SHORT_WINDOW)
            return "end"
        self._set("failed", "refused", _REFUSED)         # by class only, never the refusal's text
        return "end"

    def _finish_chunk(self, outcome, started: str, at: float) -> str:
        """Merge and record one chunk that ran, and say how the loop goes on. NIT 2: a chunk the door never started
        counts nowhere; one that ran but was not decoded counts `undecoded`; `decode_failed` is only a decoded chunk
        whose decode raised."""
        end, rc = outcome.get("end"), outcome.get("rc")
        decoded = bool(outcome.get("decoded"))
        if rc is None and not decoded:
            return "end"                     # the door saw finish already set: no chunk ran, no line (r2 F10)
        chunks = self.doc["chunks"]
        chunks["run"] += 1
        result = outcome.get("result")
        if not decoded:
            chunks["undecoded"] += 1
        elif result is None:
            chunks["decode_failed"] += 1
        self._merge(result)
        self._record(at, started, end, rc, result)
        self._write()
        if end == "finish":
            self._set("done")
            return "end"
        if end == "failed":
            exited = rc if rc is not None else "early"
            self._set("failed", "capture-failed", f"the listener's capture exited {exited}")
            return "end"
        if end == "cap":
            self._caps += 1
            if self._caps >= 3:              # §6.3: three full caps in a row are a packet storm
                self._set("stopped", "packet-storm", "packet storm")
                return "end"
            return "pace"
        self._caps = 0
        if end != "timer":                   # an end the door does not make; never a reason to spin
            self._set("failed", "capture-failed", "the listener's capture ended")
            return "end"
        return "next"

    def _window_low(self) -> bool:
        """§6.5: no new chunk once the window has less than MIN_CHUNK_S + 15 s left (the door refuses as backstop)."""
        left = self.guard.window_left()
        return left is not None and left < guard_mod.MIN_CHUNK_S + 15

    def _hold_once(self) -> None:
        if self._handoff_counted:
            return
        self._handoff_counted = True
        self.doc["chunks"]["skipped_handoff"] += 1
        self._write()

    def _wait_to(self, deadline: float) -> None:
        left = deadline - time.monotonic()
        if left > 0:
            self.finish_event.wait(left)

    # -- one chunk's facts -------------------------------------------------------------------------------------------

    def _decode(self, fd: int):
        """The door's decode callable: the decoder over the chunk's fd, with this run's T, the scanner's own addresses
        and the hint matcher, so every fact's names, TXT and SERVER words die with its packet (NIT 7). Its exception
        is the door's to audit by type and this listener's to count as a dropped chunk."""
        return listendecode.decode_fd(fd, targets=frozenset(self.setup.targets), local_ips=self.setup.local_ips,
                                      match=self._hint)

    def _hint(self, fact):
        """(rule index, class, id) for the first rule the fact satisfies, or None (§8.4). The index is what the merge
        keeps the lowest of, so a device's class is the earliest rule that ever matched it (NIT 6)."""
        for index, rule in enumerate(self.hints):
            if _matches(rule.when, fact):
                return index, rule.cls, rule.id
        return None

    def _merge(self, result) -> None:
        """Fold one decoded chunk into the document (§7.2): counts, the decoder's deadline, and one device row per ip of
        T heard. A Fact arrives with its hint already matched and its text dropped (NIT 7)."""
        doc = self.doc
        if doc is None or result is None:    # a decode that raised was counted in _finish_chunk; the door audited it
            return
        counts = doc["counts"]
        for source, value in (result.counts.get("kept") or {}).items():
            if source in counts["kept"]:
                counts["kept"][source] += int(value)
        for key in _DROP_KEYS:
            counts[key] += int(result.counts.get(key, 0))
        if result.ended_by == "deadline":
            doc["chunks"]["decode_cut"] += 1
        now = _stamp()
        for fact in result.facts:
            self._merge_fact(fact, now)

    def _merge_fact(self, fact, now: str) -> None:
        """One fact into its device row: the row index is a dict beside the list, so a /16 of facts merges in O(1)
        each (MINOR 2), and the class is the lowest matching rule index seen for the device (NIT 6)."""
        row = self._rows.get(fact.ip)
        if row is None:
            row = {"ip": fact.ip, "mac": None, "sources": [], "first_seen": now, "last_seen": now,
                   "services": [], "class_hint": None, "hint_reason": None}
            self._rows[fact.ip] = row
            self.doc["devices"].append(row)
        row["last_seen"] = now
        if fact.source not in row["sources"]:
            row["sources"].append(fact.source)
        if fact.arp_sender and fact.mac and row["mac"] is None:     # §7.2: the mac is the ARP sender's
            row["mac"] = fact.mac
        for service in fact.services:
            if len(row["services"]) >= listendecode.MAX_SERVICES:
                break
            if service not in row["services"]:
                row["services"].append(service)
        if fact.hint_index is not None:
            best = self._best.get(fact.ip)
            if best is None or fact.hint_index < best:             # §8.4: the lowest rule index wins, not the first heard
                self._best[fact.ip] = fact.hint_index
                row["class_hint"], row["hint_reason"] = fact.hint_cls, fact.hint_id

    def _record(self, at: float, started: str, end: str | None, rc, result) -> None:
        """One row per chunk (§7.2), bounded at MAX_ROWS; the chunk counters by how it ended."""
        chunks = self.doc["chunks"]
        key = {"timer": "ended_timer", "finish": "ended_finish", "cap": "ended_cap", "failed": "failed"}.get(end)
        if key is not None:
            chunks[key] += 1
        row = {"k": chunks["run"], "start": started, "seconds": round(max(0.0, time.monotonic() - at), 3),
               "ended_by": end, "rc": rc,
               "records": result.records if result is not None else None,
               "bytes": result.bytes if result is not None else None,
               "decode_ms": result.decode_ms if result is not None else None}
        if len(chunks["rows"]) < MAX_ROWS:
            chunks["rows"].append(row)
        else:
            chunks["chunks_dropped"] += 1

    # -- the document and the summary --------------------------------------------------------------------------------

    def _document(self) -> dict:
        setup = self.setup
        iface = getattr(setup, "iface", None)
        self._rows, self._best = {}, {}
        return {
            "setting": True,
            "state": "listening",
            "reason": None,
            "promiscuous": _promiscuous(iface) if iface else None,
            "multicast_joined": _multicast_joined(iface),
            "targets_on_link": len(setup.targets) if setup is not None else 0,
            "blocks": _block_count(setup) if setup is not None else 0,
            "chunk_s": guard_mod.CHUNK_S,
            "tools": self._tools(),
            "hints_error": list(self.hint_errors),
            "counts": listendecode.empty_counts(),
            "chunks": {"run": 0, "ended_timer": 0, "ended_finish": 0, "ended_cap": 0, "failed": 0,
                       "skipped_handoff": 0, "dropped_stop": 0, "decode_cut": 0, "decode_failed": 0,
                       "undecoded": 0, "chunks_dropped": 0, "rows": []},
            "devices": [],
        }

    def _tools(self) -> dict:
        """The two pinned binaries as §4.4 records them: path, the version its own probe printed, and sha256."""
        if self.setup is None:
            return {}
        versions = getattr(self.guard, "_listen_versions", {}) or {}
        return {
            "tcpdump": {"path": guard_mod.LISTEN_BIN, "version": versions.get(guard_mod.LISTEN_TOOL),
                        "sha256": _sha256(guard_mod.LISTEN_BIN)},
            "timeout": {"path": guard_mod.LISTEN_TIMEOUT_BIN, "version": versions.get(guard_mod.LISTEN_TIMER_TOOL),
                        "sha256": _sha256(guard_mod.LISTEN_TIMEOUT_BIN)},
        }

    def _hints_refused(self) -> None:
        """One audit line for a table that could not be loaded (§8.4, MINOR 1). The line holds fixed words only: no
        rule text and no path. An audit write that fails never turns the skip into a crash."""
        try:
            self.guard.audit_listen_hints()
        except Exception:  # noqa: BLE001  # broad: an audit failure is not the scan's to see
            pass

    def _skip(self, rid: str, text: str) -> None:
        self.doc = self._document()
        self.doc["state"] = "skipped"
        self.doc["reason"] = {"id": rid, "text": text}
        self._write()
        self._summary()

    def _set(self, state: str, rid: str | None = None, text: str | None = None) -> None:
        if self.doc is None:
            return
        self.doc["state"] = state
        self.doc["reason"] = {"id": rid, "text": text} if rid is not None else None
        self._write()
        self._summary()

    def _summary(self) -> None:
        """run.json's short summary (§7.2): never a name, never an address. Written into the state in memory; the
        pipeline's own next save records it, so the listener never writes run.json beside a stage's save."""
        doc = self.doc
        if doc is None:
            self.state.listen = {"setting": False, "state": "off", "reason": None, "devices": 0, "chunks": 0}
            return
        reason = (doc["reason"] or {}).get("id")
        self.state.listen = {"setting": True, "state": doc["state"], "reason": reason,
                             "devices": len(doc["devices"]), "chunks": doc["chunks"]["run"]}

    def _write(self) -> None:
        """listen.json through a fresh temp file and os.replace, so a crash keeps what was learned (§7.2); mkstemp's
        0600 is the file's mode. No name is ever in it."""
        if self.doc is None:
            return
        text = json.dumps(self.doc, indent=1) + "\n"
        fd, tmp = tempfile.mkstemp(prefix=".listen-", suffix=".json.tmp", dir=self.ctx.run_dir)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, Path(self.ctx.run_dir) / "listen.json")


def begin(state, ctx) -> Listener:
    """Start this run's listener (§6.1): off, a skip, or a non-daemon thread. Never raises (MINOR 1): a start that
    fails for any other reason is recorded as skipped/internal-error and the scan goes on."""
    listener = Listener(state, ctx)
    try:
        listener.start()
    except Exception as exc:  # noqa: BLE001  # broad: begin's own docstring; run_pipeline's try has only a finally
        listener.thread = None   # a Thread whose start() was refused was never running: finish() must not join it (carry b)
        try:
            listener._skip("internal-error", f"internal error: {type(exc).__name__}")
        except Exception:  # noqa: BLE001  # broad: there may be no run folder to write to
            pass
    return listener


# --- the host facts and the small readers ----------------------------------------------------------------------------

def _stamp() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _sha256(path: str) -> str | None:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
        return digest.hexdigest()
    except OSError:
        return None


def _block_count(setup) -> int:
    try:
        return len(guard_mod._listen_blocks(setup.targets))
    except (ValueError, TypeError):
        return 0


def _promiscuous(iface: str) -> bool | None:
    """IFF_PROMISC (0x100) as /sys/class/net/<iface>/flags reads at the start (§4.3); None when it cannot be read."""
    try:
        flags = int((Path("/sys/class/net") / iface / "flags").read_text().strip(), 16)
    except (OSError, ValueError):
        return None
    return bool(flags & _IFF_PROMISC)


def _igmp_text() -> str | None:
    try:
        return Path("/proc/net/igmp").read_text()
    except OSError:
        return None


_IGMP_DEVICE = re.compile(r"^\s*\d+\s+(\S+?)\s*:")
_IGMP_GROUP = re.compile(r"^\s+([0-9A-Fa-f]{8})\b")


def _multicast_joined(iface: str | None) -> dict:
    """Whether the scan interface joined mDNS, LLMNR and SSDP, from /proc/net/igmp (§4.3). A group is listed as its
    address's bytes in hex, little-endian: 224.0.0.251 is FB0000E0. NIT 3: every device's block is read on its own, so
    a group another device joined (lo and virbr0 hold FB0000E0 on this VM) never says the scan NIC joined it."""
    text = _igmp_text()
    if text is None:
        return {name: False for name in _MULTICAST}
    groups: set[str] = set()
    device = None
    for line in text.splitlines():
        header = _IGMP_DEVICE.match(line)
        if header:
            device = header.group(1)
            continue
        group = _IGMP_GROUP.match(line)
        if group and device == iface:
            groups.add(group.group(1).upper())
    return {name: group in groups for name, group in _MULTICAST.items()}
