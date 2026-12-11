"""NEXT 343 T8 (FRAGILE-TIERS-1N; spec v6 §2.2, §3, §5.1-5.4, §6; v6.1 §A, §B): the `fragile` stage. It calls only the
guard's own tier doors (`lightread`, `baseline`, `tiernuclei`, `final_check`) and reads only what the guard says (its tier
record, its planned reads, a device's template basis, its run list of tier templates). The guard decides every tier, every
read, every port and every template: this stage only orders the asks, narrows the templates (tierselect, which the guard
checks again path by path) and records what happened. A stage bug can make it ask for less, never for more.

Order (v6 §5.1): first every planned light read of every tiered device (each device's reads in the plan's order, one after
another; devices longest first, up to `fragile_devices_parallel` at once), then the deep steps of each device the guard
gives a template basis (baseline of each port whose http(s) light read answered clean, then the tier template batches,
KEV first as tierselect orders them, over those ports), then that device's final check, in the device's own worker, right
after its last deep step. A leave_alone device gets nothing; a truly_fragile one light reads only (the guard refuses it a
basis).

Fail closed, every path (one test each):
- a quiet device (the guard's grow-only quiet set §4.5, NEXT 624b; a device is quiet when ANY of its addresses is,
  main's rule): no step of it is asked (light reads, baselines, template calls), its record says why quiet, and
  `note_not_checked` records every one of its addresses; a mark between steps is caught by a re-read before each
  step, a `QuietRefused` is recorded "quiet" (never "refused"), an unreadable set leaves every device out, and a
  final check owed for a call that may have started still runs (B1(A));
- tiers off (`guard.tiers_on` not exactly True, read at call time): "skipped", SHADOW, and not one door is called, nothing
  capped, nothing audited by this stage (v6 §5.4; the pipeline checks first, this is the stage's own second wall);
- no tier sources (exactly None): "skipped", NO_SOURCES (the pipeline's gate says why first); tier sources but no tier
  plan (the guard's record is {"error": ...}): "failed" with that error, run.json `fragile` the error record (lane r1
  sfh MINOR-1);
- a fragile_budget_minutes the stage cannot read (anything but an int 1..15; absent = DEFAULT_BUDGET_MIN): "skipped", the
  guard's plan capped to leave_alone;
- a refused light read: that device's remaining reads are not asked (the guard's N10 or a move to leave_alone or held);
- a refused basis: light reads only; a run list the guard refuses (no nuclei, no -omit-raw, a list error): no template
  step on any device, recorded once; no template fits: none;
- a baseline that keeps none (a failed sample stops the device, a slow one skips the port): that port gets no template
  step; a refused baseline: the device's deep steps end;
- a refused template call (the door's own health check failed, the run-wide stop, a health-stopped device, ...): the
  device's deep steps end; a Refused never started a process (the door's contract), so a device whose every call was
  refused gets no final check; any other error from the door may have started one, so it gets its final check;
- anything else that raises inside a device's work: that device stops ("internal error"), the others go on, the stage is
  "partial"; an error outside the device workers (a worker thread that cannot start): "failed", every step so far kept
  in the record, each step left out says why (never "run stopped"), and a final check owed still runs (MINOR-4).
Stop (v6 §5.2): every door refuses after Stop and Stop shuts the guard's sockets and process groups; a Stopped or
WindowEnded from any door, or `guard.stopped` seen between steps, halts every worker before its next step; each step not
run is recorded ("skipped: run stopped" / "skipped: authorised window ended"), every worker is joined, and the Stopped is
raised again with the counts, so the pipeline marks the stage stopped.
Phase budget (v6 §5.3): no new step (read, baseline, template call) starts once `fragile_budget_minutes` have passed since
the stage started (`_clock`, monotonic); a running step finishes (the guard caps every tier call at 60 s); a final check
still runs (it is the device's safety, bounded by the guard's 30 s wall); each step left out is "not part of this scan:
time" and the stage is "partial".
T7b r0 N5: a template call waits for no nuclei slot, because at most `slots_of(intensity, "nuclei")` template calls run
at once (this stage is the only nuclei caller while it runs), so the door's health check (at most 30 s valid) is never
spent waiting for a slot.

The record (v6 §5.3; the shape T10's report and finding rules read): {"budget_minutes", "devices": [...]}, one device per
entry of the guard's plan: `ips`, its `tier` and `why` at the end (the guard's record), `steps_run` (the step names in the
order first run: "light reads", "baseline", "templates", "final check"), `steps_skipped` ({step, target, reason}),
`step_log` ({step, target, result} per step run) and `reads` (each light read: {ip, port, kind, ok} with an ssh banner, a
web Server header or a tls certificate's not_after, key_type and key_bits). The pipeline moves it from the counts (RECORD)
to run.json `fragile` (it is no count). Scan time: none while tiers are off; live, bounded by the phase budget plus one
template call (guard cap 60 s + its health check <= 10.5 s) plus the final check (10 s pause + 30 s wall) and its kill
grace (5 s): 115.5 s, spec §6."""
import threading
import time

from scanengine import tierselect
from scanengine.grammar import Refused
from scanengine.guard import TIER_PHASE_OVERHEAD_S, TIER_TIMEOUTS, QuietRefused, Stopped, WindowEnded
from scanengine.intensity import slots_of
from scanengine.stages import QUIET, StageResult, note_not_checked, quiet_snapshot

DEFAULT_BUDGET_MIN = 5                  # v6 §5.3: site.yml fragile_budget_minutes when absent (T9 site.FRAGILE_BUDGET_DEFAULT)
BUDGET_MAX_MIN = 15                     # T9 site.FRAGILE_BUDGET_MAX: a larger value is not one load_site lets through
BOUND_EXTRA_S = TIER_PHASE_OVERHEAD_S   # v6 §5.3/§6 review r0 MINOR-a: the guard's own worst case, derived (115.5 s)
PARALLEL_DEFAULT = 8                    # v6 §2.5: fragile_devices_parallel when absent
PARALLEL_CEILING = 16
SHADOW = "fragile tiers are off (shadow mode): no fragile device was touched"
BAD_BUDGET = ("fragile_budget_minutes cannot be read (a whole number of minutes, 1 to 15): no fragile device was "
              "touched, every one left alone")
TIME = "not part of this scan: time"
STOPPED = "skipped: run stopped"
WINDOW = "skipped: authorised window ended"
WORKER_FAILED = "skipped: a fragile worker thread could not start (nobody stopped the run)"   # lane r1 sfh MINOR-4
LEAVE_ALONE = "leave_alone"
NO_SOURCES = "no tier plan: the guard was given no tier sources"     # pipeline._tier_build's own words for today's runs
# lane r1 sfh MINOR-3: why the guard has no tier sources, from run.json fragile_settings (the pipeline's gate picks one; the
# site's own leave-alone choice is area_words.FRAGILE_LEFT_ALONE, a "not part of this scan" reason):
SETTINGS_UNREAD = "no tier plan: the fragile settings did not read"                 # + ": <the settings' error>"
NO_PLAN_BUILD = "no tier plan: the guard's tier sources could not be built"         # + ": <the CLI's build error>"
UNEXPLAINED = "no tier plan: the guard was given no tier sources and the run's fragile settings do not say why"
LIGHT = "light reads"                   # the light step's name in the record (T10's report reads it)
TEXT_CAP = 255                          # a banner or Server header kept in the record, at most (T10 scrubs it again)
EC_BITS = {"P-256": 256, "P-384": 384, "P-521": 521}
RECORD = "fragile_record"               # the counts key the pipeline moves to run.json `fragile` (it is no count)
_clock = time.monotonic                 # the phase budget's clock (tests replace it)


def budget_minutes(ctx) -> int | None:
    """The phase budget in minutes: T9's `ctx.site.fragile.budget_minutes` (site.yml fragile_budget_minutes, read by
    load_site) when it is an int from 1 to BUDGET_MAX_MIN; the default when the run has no site or its site has no
    `fragile` settings (a site object from before T9); None (fail closed) for anything else, a `fragile` without a
    budget and a site that raises included."""
    _absent = object()
    try:
        site = getattr(ctx, "site", None)
        settings = getattr(site, "fragile", _absent) if site is not None else _absent
        if settings is _absent:
            return DEFAULT_BUDGET_MIN
        value = getattr(settings, "budget_minutes", None)
    except Exception:  # broad: fail closed: a site object it cannot read has no budget (no fragile device is touched)
        return None
    return value if type(value) is int and 1 <= value <= BUDGET_MAX_MIN else None


def phase_bound_s(minutes: int) -> float:
    """v6 §5.3 R3-MF-2: what the pipeline asks the site's time budget for: the phase plus the guard's own worst case
    (health check gap and wall, one tier call, the final check's pause and wall: guard.TIER_PHASE_OVERHEAD_S)."""
    return minutes * 60 + BOUND_EXTRA_S


def _parallel(ctx) -> int:
    """fragile_devices_parallel from the run's intensity: absent the default, an int clamped to 1..16, anything else 1."""
    value = getattr(getattr(ctx, "intensity", None), "fragile_devices_parallel", None)
    if value is None:
        return PARALLEL_DEFAULT
    return max(1, min(PARALLEL_CEILING, value)) if type(value) is int else 1


def _nuclei_slots(ctx) -> int:
    """The nuclei family's slots, the fewer of the guard's and the context's intensity (at least 1)."""
    found = []
    for intensity in (getattr(ctx.guard, "intensity", None), getattr(ctx, "intensity", None)):
        try:
            n = slots_of(intensity, "nuclei")
        except Exception:  # broad: fail closed: an intensity that cannot be read adds no slots; the fewer real one wins
            continue
        if type(n) is int and n >= 1:
            found.append(n)
    return min(found) if found else 1


def cap(guard) -> str | None:
    """Narrow-only: every device leave_alone from now on (Guard.cap_tiers, audited by the guard). None when it was asked;
    a guard with no such door, or one that raises, changes nothing (no door is called after a skip anyway) and gives the
    exception's type name, which the caller records as `cap_failed` (SFH-9D ST1: the type only, never its text)."""
    try:
        guard.cap_tiers(LEAVE_ALONE)
    except Exception as exc:  # broad: fail closed: a cap that raises changes nothing; no door is called after a skip
        return type(exc).__name__
    return None


def left_out(guard, reason: str, minutes: int | None) -> dict:
    """run.json `fragile` when the stage does not start (the pipeline's budget skip, a budget it cannot read): every device
    of the guard's plan, its tier and why now, no step run, every probe skipped for `reason`; {"error": ...} when the
    guard has no plan or its record cannot be read."""
    try:
        record = guard.tier_record()
        devices = record.get("devices") if isinstance(record, dict) else None
        if not isinstance(devices, list):
            error = record.get("error") if isinstance(record, dict) else None
            return {"error": error if isinstance(error, str) and error else "no tier plan"}
        return {"budget_minutes": minutes,
                "devices": [{"ips": list(d["ips"]), "tier": d.get("tier"), "why": d.get("why"), "steps_run": [],
                             "steps_skipped": [{"step": "every probe", "target": None, "reason": reason}],
                             "step_log": [], "reads": []} for d in devices]}
    except Exception as exc:  # broad: fail closed: a record it cannot make is the error record
        return {"error": f"no fragile record: {type(exc).__name__}: {exc}"}


class _Device:
    def __init__(self, entry: dict, reads: tuple):
        self.ips = tuple(entry["ips"])
        self.tier = entry.get("tier")
        self.reads = reads
        self.answers: dict = {}
        self.names: list = []
        self.run: list = []
        self.skipped: list = []
        self.error = False
        self.timed_out = False

    def web_ports(self) -> list:
        """(ip, port) of every http light read that answered clean, in the plan's order."""
        return [(ip, port) for (ip, port, kind), a in self.answers.items()
                if kind == "http" and getattr(a, "error", "x") is None and getattr(a, "answered", False) is True]

    def ran(self, step, target, result) -> None:
        self.run.append({"step": step, "target": target, "result": result})
        if step not in self.names:
            self.names.append(step)

    def skip(self, step, target, reason) -> None:
        self.skipped.append({"step": step, "target": target, "reason": reason})


class _Phase:
    def __init__(self, ctx, minutes: int):
        self.guard = ctx.guard
        self.deadline = _clock() + minutes * 60
        self.halt = threading.Event()
        self.stop_exc: Stopped | None = None
        self.halt_why: str | None = None            # lane r1 sfh MINOR-4: a halt that is no Stop says its own why
        self.lock = threading.Lock()
        self.nuclei = threading.BoundedSemaphore(_nuclei_slots(ctx))
        self.entries = None
        self.entries_error = None
        self.entries_asked = False
        self.time_cut = False
        self.quiet_rows: list = []                  # §4.5: each address left out, {"item": ip, "why": "quiet"}

    def quiet_row(self, ip) -> None:
        """§4.5: record `ip` not checked (one row, deduplicated) for the stage's own not_checked list. The step
        workers run in threads, so the check and append are taken under the phase lock (the list is read once, on
        the main thread, after every worker has joined)."""
        row = {"item": ip, "why": QUIET}
        with self.lock:
            if row not in self.quiet_rows:
                self.quiet_rows.append(row)

    def stopped(self, exc: Stopped) -> None:
        with self.lock:
            if self.stop_exc is None:
                self.stop_exc = exc
        self.halt.set()

    def why_not(self) -> str | None:
        """Why no new step may start now: a Stop (seen or raised), else the phase budget; None when one may."""
        if not self.halt.is_set() and getattr(self.guard, "stopped", False) is True:
            self.stopped(Stopped("run was stopped"))
        if self.halt.is_set():
            if self.stop_exc is None and self.halt_why is not None:     # MINOR-4: a halt nobody's Stop set
                return self.halt_why
            return WINDOW if isinstance(self.stop_exc, WindowEnded) else STOPPED
        if _clock() >= self.deadline:
            with self.lock:
                self.time_cut = True
            return TIME
        return None

    def run_list(self):
        """The guard's run list, asked once for the whole stage (Refused: recorded, None)."""
        with self.lock:
            if self.entries_asked:
                return self.entries
            self.entries_asked = True
            try:
                made = self.guard.tier_entries()
                self.entries = tuple(made) if type(made) is tuple else None
                if self.entries is None:
                    self.entries_error = "the guard's tier list cannot be read"
            except Refused as exc:
                self.entries_error = str(exc)
            return self.entries


def _target(ip, port, kind=None) -> str:
    return f"{ip}:{port}" + (f" {kind}" if kind else "")


def _quiet_now(ph: _Phase, dev: _Device) -> bool:
    """NEXT 624b §4.5, read again before each step: a device is quiet when ANY of its addresses is in the set (main's
    rule, pipeline.py:775-780); an unreadable set counts as quiet (fail closed, never probe)."""
    quiet = quiet_snapshot(ph.guard)
    return quiet is None or bool(set(dev.ips) & quiet)


def _quiet_rows(ph: _Phase, dev: _Device) -> None:
    """§4.5: one row for every address of a device left out as quiet, as the hv reads write them (pipeline.py:775-780;
    an unreadable set included: fail closed)."""
    for ip in dev.ips:
        ph.quiet_row(ip)


def _quiet_filter(ph: _Phase, tiered: list) -> list:
    """§4.5 (NEXT 624b): the plan's devices with no quiet address (a device is quiet when ANY of its addresses is,
    main's rule), every left-out device recorded "every probe: quiet" with a row for each of its addresses. A stopped
    run records its stop instead (never a quiet skip), and an unreadable set leaves every device out (fail closed).
    Only ever removes a device."""
    if ph.why_not() is not None:
        return tiered
    quiet = quiet_snapshot(ph.guard)
    todo = []
    for d in tiered:
        if quiet is not None and not set(d.ips) & quiet:
            todo.append(d)
            continue
        _quiet_rows(ph, d)
        d.skip("every probe", None, QUIET)
    return todo


def _reads(ph: _Phase, dev: _Device) -> None:
    for n, (ip, port, kind) in enumerate(dev.reads):
        why = ph.why_not()
        if why is not None:
            for r in dev.reads[n:]:
                dev.skip(LIGHT, _target(*r), why)
            return
        if _quiet_now(ph, dev):                     # §4.5: a mark that landed after the stage's own read
            _quiet_rows(ph, dev)
            for r in dev.reads[n:]:
                dev.skip(LIGHT, _target(*r), QUIET)
            return
        try:
            answer = ph.guard.lightread(ip, port, kind)
        except Stopped:
            raise
        except QuietRefused:                        # the gate refused this device: not checked, never "refused"
            _quiet_rows(ph, dev)
            for r in dev.reads[n:]:
                dev.skip(LIGHT, _target(*r), QUIET)
            return
        except Refused as exc:
            dev.skip(LIGHT, _target(ip, port, kind), f"refused: {exc}")
            for r in dev.reads[n + 1:]:
                dev.skip(LIGHT, _target(*r), "skipped: an earlier light read of this device was refused")
            return
        dev.answers[(ip, port, kind)] = answer
        ok = getattr(answer, "error", "x") is None and getattr(answer, "answered", False) is True
        dev.ran(LIGHT, _target(ip, port, kind), "answered" if ok else f"no clean answer ({answer.error})")


def _deep(ph: _Phase, dev: _Device) -> None:
    guard = ph.guard
    why = ph.why_not()
    if why is not None:
        dev.skip("deep steps", None, why)
        return
    if _quiet_now(ph, dev):                         # §4.5: a mark that landed after the light phase
        _quiet_rows(ph, dev)
        dev.skip("deep steps", None, QUIET)
        return
    try:
        basis = guard.tier_template_basis(dev.ips[0])
    except QuietRefused:                            # the gate refused this device: not checked, never "refused"
        _quiet_rows(ph, dev)
        dev.skip("deep steps", None, QUIET)
        return
    except Refused as exc:
        dev.skip("deep steps", None, f"light reads only: {exc}")
        return
    entries = ph.run_list()
    if entries is None:
        dev.skip("template steps", None, f"no tier templates: {ph.entries_error}")
        return
    tier, maker, product_ids, earned = basis
    batches = tierselect.select(entries, tier=tier, maker=maker, product_ids=product_ids, earned=earned)
    if not batches:
        dev.skip("template steps", None, "no tier template fits this device")
        return
    ports = dev.web_ports()
    if not ports:
        dev.skip("template steps", None, "no clean http(s) light read, so no port a template step may use")
        return
    based, quiet = _baselines(ph, dev, ports)
    if quiet:                                       # a mark landed during the baselines: no deep step goes out
        dev.skip("template steps", None, QUIET)
        return
    # KEV batches first, over every port
    _templates(ph, dev, guard, [(batch, ip, port) for batch in batches for ip, port in based])


def _baselines(ph: _Phase, dev: _Device, ports: list) -> tuple[list, bool]:
    """A clean baseline per port; a refused baseline ends the device's deep steps (break: never ask the later ports,
    the guard would refuse them again), a slow or failed one skips only that port. Returns (based, quiet): quiet is
    True once the quiet set holds the port's address, so the caller asks for no template step either (§4.5)."""
    guard = ph.guard
    based = []
    for n, (ip, port) in enumerate(ports):
        why = ph.why_not()
        if why is not None:
            for p in ports[n:]:
                dev.skip("baseline", _target(*p), why)
            break
        if _quiet_now(ph, dev):                     # §4.5: before every step
            _quiet_rows(ph, dev)
            for p in ports[n:]:
                dev.skip("baseline", _target(*p), QUIET)
            return based, True
        try:
            base = guard.baseline(ip, port)
        except Stopped:
            raise
        except QuietRefused:                        # the gate refused this device: not checked, never "refused"
            _quiet_rows(ph, dev)
            for p in ports[n:]:
                dev.skip("baseline", _target(*p), QUIET)
            return based, True
        except Refused as exc:
            dev.skip("baseline", _target(ip, port), f"refused: {exc}")
            for p in ports[n + 1:]:
                dev.skip("baseline", _target(*p), "skipped: an earlier baseline of this device was refused")
            break
        if base is None:
            dev.skip("template steps", _target(ip, port), "skipped: no baseline (a failed or slow baseline)")
            continue
        dev.ran("baseline", _target(ip, port), f"{base.seconds:.3f} s")
        based.append((ip, port))
    return based, False


def _templates(ph: _Phase, dev: _Device, guard, steps: list) -> None:
    """The device's template calls, one nuclei slot at a time; its final check runs in the finally when any call may
    have started (a refusal never started one, so it alone gets none), unless a Stop or the window end was seen (the
    guard refuses every door then). Lane r1 sfh MINOR-4: a halt that is no Stop (a worker that could not start) still
    lets the owed final check run."""
    probed = None
    try:
        for n, (batch, ip, port) in enumerate(steps):
            paths = [e.path for e in batch]
            why = ph.why_not()
            if why is None:
                ph.nuclei.acquire()
                try:
                    why = ph.why_not()      # the budget again once a slot is ours: the wait counts (n-6)
                    if why is None and _quiet_now(ph, dev):   # §4.5: re-read after the slot wait, before the call
                        _quiet_rows(ph, dev)
                        for _b, i, p in steps[n:]:
                            dev.skip("templates", _target(i, p), QUIET)
                        return
                    if why is None:
                        try:
                            rc, _out = guard.tiernuclei(ip, port, paths)
                        except QuietRefused:     # the gate refused this device: not checked, never "refused"
                            _quiet_rows(ph, dev)
                            for _b, i, p in steps[n:]:
                                dev.skip("templates", _target(i, p), QUIET)
                            return
                        except Refused as exc:
                            dev.skip("templates", _target(ip, port), f"refused: {exc}")
                            for _b, i, p in steps[n + 1:]:
                                dev.skip("templates", _target(i, p),
                                         "skipped: an earlier template step of this device was refused")
                            return
                        except BaseException:       # broad: fail closed: any exit may have started the call
                            probed = ip             # it may have started: the final check decides
                            raise
                        probed = ip
                        dev.ran("templates", _target(ip, port), f"{len(paths)} template(s), exit {rc}")
                        continue
                finally:
                    ph.nuclei.release()
            for _b, i, p in steps[n:]:
                dev.skip("templates", _target(i, p), why)
            return
    finally:
        if probed is not None and ph.stop_exc is None and getattr(guard, "stopped", False) is not True:
            _final(ph, dev, probed)


def _final(ph: _Phase, dev: _Device, ip) -> None:
    """The device's final check, after its last deep step or its stop (the guard waits the pause; the phase budget does not
    stop it: it is the device's own safety). §4.5 (B1(A)): it is never filtered by the quiet set either: a check owed
    for a call that may have started still runs, so a mark landing after that call never drops the device's safety."""
    try:
        record = ph.guard.final_check(ip)
    except Stopped:
        raise
    except Refused as exc:
        dev.skip("final check", ip, f"refused: {exc}")
        return
    dev.ran("final check", ip, getattr(record, "verdict", None))


def _workers(ph: _Phase, devices: list, work, n: int) -> None:
    """`work(ph, device)` for each device, at most `n` at once; every thread joined before it returns. Lane r1 sfh MINOR-4:
    a start that fails halts with its own why (WORKER_FAILED, never "run stopped"), and every device no worker took is
    recorded with it before the start's error is raised again."""
    queue = list(devices)
    lock = threading.Lock()

    def worker():
        while True:
            with lock:
                if not queue:
                    return
                dev = queue.pop(0)
            try:
                work(ph, dev)
            except Stopped as exc:
                ph.stopped(exc)
                dev.skip("the rest", None, WINDOW if isinstance(exc, WindowEnded) else STOPPED)
            except Exception as exc:  # broad: fail closed: this device stops, the others go on
                dev.error = True
                # review r0 nit 3: a call cut at its cap is a timeout, not an internal error (the guard's own tuple);
                # its final check already ran, and the stage is partial either way
                if isinstance(exc, TIER_TIMEOUTS):
                    dev.timed_out = True
                    why = f"timed out ({type(exc).__name__}): this device's later steps were not started"
                else:
                    why = f"internal error ({type(exc).__name__}): this device was stopped"
                dev.skip("the rest", None, why)

    threads = [threading.Thread(target=worker, name="fragile", daemon=True) for _ in range(min(n, len(devices)))]
    started = []
    try:
        for t in threads:
            t.start()
            started.append(t)
    finally:
        # review r0 MINOR-c: a start that failed (RuntimeError) must not leave the workers that did start running on after
        # the stage has returned. Halt them, then join every one that started; on the normal path nothing is halted and the
        # join waits for the work to finish as before.
        failed = len(started) != len(threads)
        if failed:
            with ph.lock:
                ph.halt_why = ph.halt_why or WORKER_FAILED
            ph.halt.set()
        for t in started:
            t.join()
        if failed:
            with lock:
                for dev in queue:                   # no worker took it: its whole step is left out, said why
                    dev.skip("the rest", None, WORKER_FAILED)
                queue.clear()


def run(ctx) -> StageResult:
    guard = ctx.guard
    try:
        on = getattr(guard, "tiers_on", False) is True
    except Exception:  # broad: a flag it cannot read is off
        on = False
    if not on:
        return StageResult("skipped", reason=SHADOW)
    minutes = budget_minutes(ctx)
    if minutes is None:
        failed = cap(guard)
        return StageResult("skipped", {"cap_failed": failed} if failed else {}, BAD_BUDGET)
    if getattr(guard, "tier_sources", None) is None:
        return StageResult("skipped", reason=NO_SOURCES)
    record = guard.tier_record()
    if not isinstance(record, dict) or not isinstance(record.get("devices"), list):
        # lane r1 sfh MINOR-1: the guard was given tier sources (the site asked for tier checks) and has no plan: no
        # fragile device was touched, and that is a failed step (the run partial), with the guard's why in run.json
        error = record.get("error") if isinstance(record, dict) else None
        why = error if isinstance(error, str) and error else "no tier plan"
        return StageResult("failed", {RECORD: {"error": why}}, why)
    planned = guard.tier_reads()
    if not isinstance(planned, dict):
        planned = {}
    devices = []
    for entry in record["devices"]:
        ips = tuple(entry.get("ips") or ())
        reads = planned.get(ips, ()) if entry.get("tier") != LEAVE_ALONE else ()
        devices.append(_Device(entry, tuple(reads) if type(reads) is tuple else ()))
    ph = _Phase(ctx, minutes)
    tiered = [d for d in devices if d.reads]
    todo = _quiet_filter(ph, tiered)                # NEXT 624b §4.5: a quiet device is left out whole
    failure = _phases(ph, todo, _parallel(ctx))
    counts = _counts(guard, devices, ph, minutes)
    note_not_checked(counts, ph.quiet_rows)
    if ph.stop_exc is not None:
        exc = ph.stop_exc
        exc.counts = counts
        raise exc
    if failure is not None:                         # MINOR-4: a stage error after work keeps every device's record
        return StageResult("failed", counts, failure)
    errors = [d for d in devices if d.error]
    if errors:
        timed = sum(1 for d in errors if d.timed_out)     # review r0 nit 3: a cut call is a timeout, not a bug
        if timed == len(errors):
            why = f"{len(errors)} device(s) timed out"
        elif timed:
            why = f"{len(errors)} device(s) stopped by an error ({timed} timed out)"
        else:
            why = f"{len(errors)} device(s) stopped by an internal error"
        return StageResult("partial", counts, why)
    if ph.time_cut:
        return StageResult("partial", counts, f"the phase budget ({minutes} min) ended: steps left out, "
                                              f"{TIME}")
    return StageResult("done", counts)


def _phases(ph: _Phase, todo: list, n: int) -> str | None:
    """The light phase, then the deep phase (devices longest first). Lane r1 sfh MINOR-4: an error outside the per-device
    workers (a worker thread that cannot start) ends the stage, returned as the failure's why, so the caller still makes
    the record of every step run so far; a device left with no deep step says why. None when both phases ended."""
    deep_started = False
    try:
        longest = sorted(todo, key=lambda d: -len(d.reads))        # stable: the plan's address order within a length
        _workers(ph, longest, _reads, n)
        if ph.stop_exc is None:
            # review r0 MINOR-b: a device whose light phase hit an internal error has stopped (the module doc); it gets
            # no deep steps, whatever its reads recorded.
            deep = sorted((d for d in todo if not d.error), key=lambda d: -len(d.web_ports()))
            deep_started = True
            _workers(ph, deep, _deep, n)
        else:
            for d in todo:
                d.skip("deep steps", None, WINDOW if isinstance(ph.stop_exc, WindowEnded) else STOPPED)
    except Stopped as exc:                          # never raised past a worker today; if it is, the Stop path
        ph.stopped(exc)
        return None
    except Exception as exc:  # broad: fail closed: the stage ends, failed, and keeps what it recorded
        why = f"{type(exc).__name__}: {exc}"
        if not deep_started:
            for d in todo:
                d.skip("deep steps", None, f"skipped: the stage stopped on an error ({why})")
        return why
    return None


def _counts(guard, devices: list, ph: _Phase, minutes: int) -> dict:
    unreadable = None
    try:
        final = guard.tier_record()
        now = {tuple(d["ips"]): d for d in final.get("devices", [])} if isinstance(final, dict) else {}
    except Exception as exc:  # broad: fail closed: a plan record it cannot read leaves each device's own tier and why
        now, unreadable = {}, f"tier record unreadable ({type(exc).__name__})"     # SFH-9D ST2: the record says so
    out = []
    for d in devices:
        e = now.get(d.ips) or {}
        tier, why = e.get("tier", d.tier), e.get("why")
        skipped = list(d.skipped)
        if not d.reads:
            skipped.append({"step": "every probe", "target": None, "reason": why})
        out.append({"ips": list(d.ips), "tier": tier, "why": why, "steps_run": list(d.names), "steps_skipped": skipped,
                    "step_log": d.run, "reads": [_read(guard, key, a) for key, a in d.answers.items()]})
    steps = [s for d in devices for s in d.run]
    counts = {"devices": len(devices), "tiered": sum(1 for d in devices if d.reads),
              "light_reads": sum(1 for s in steps if s["step"] == LIGHT),
              "baselines": sum(1 for s in steps if s["step"] == "baseline"),
              "template_calls": sum(1 for s in steps if s["step"] == "templates"),
              "final_checks": sum(1 for s in steps if s["step"] == "final check"),
              "steps_skipped": sum(len(d.skipped) for d in devices),
              "phase_budget_min": minutes}
    if ph.entries_asked:
        counts["tier_templates"] = len(ph.entries) if ph.entries is not None else ph.entries_error
    counts[RECORD] = {"budget_minutes": minutes, "devices": out}
    if unreadable:
        counts[RECORD]["error"] = unreadable
    return counts


def _text(value) -> str | None:
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    return value[:TEXT_CAP] if isinstance(value, str) else None


def _read(guard, key: tuple, answer) -> dict:
    """One light read as the record keeps it (T10's finding rules read it): {ip, port, kind, ok}, with an ssh read's banner,
    a web read's Server header, a tls read's certificate facts (parsed by the guard's own accessor, Guard.light_facts:
    not_after as ISO 8601, key_type, key_bits). Anything it cannot read is left out; never raises."""
    ip, port, kind = key
    out = {"ip": ip, "port": port, "kind": kind, "ok": False}
    try:
        out["ok"] = getattr(answer, "error", "x") is None and getattr(answer, "answered", False) is True
        if kind == "ssh" and (banner := _text(getattr(answer, "banner", None))):
            out["banner"] = banner
        elif kind == "http" and (server := _text(getattr(answer, "server", None))):
            out["server"] = server
        elif kind == "tls" and (facts := guard.light_facts(getattr(answer, "cert_der", None))) is not None:
            bits = facts.key_bits if facts.key_type == "rsa" else EC_BITS.get(facts.curve)
            out["cert"] = {"not_after": facts.not_after.isoformat(), "key_type": facts.key_type, "key_bits": bits}
    except Exception:  # broad: fail closed: anything it cannot read is left out of the record
        out = {"ip": ip, "port": port, "kind": kind, "ok": False}
    return out
