"""The only way a stage may start a tool: vet the call against its allow-only grammar, append
it to the audit log, and run it in its own process group so Stop kills it and every child.

Stopping the parent alone is not enough. A child already scanning keeps going
(the 12 Nov §7.1 lesson), so stop() signals the whole group. Every group started is listed in the
run folder's tool-pgids as it starts, so a caller that has to kill this engine can still reach the
tools it left behind.

Every tool inherits the engine's environment except where a tool would otherwise write outside the
run folder: nxc keeps a host database under $NXC_PATH (default ~/.nxc), so it is pointed into the
run folder, where the run's other raw output lives and nothing persists between runs.
testssl-mass (one testssl.sh over the tls stage's targets file) gets its concurrency caps the same
way: MAX_PARALLEL from the run's tls_parallel (never above the product ceiling) and MAX_WAIT_TEST,
testssl's per-child timeout. Its children stay in its process group, so Stop reaches them all.
"""
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from scanengine.grammar import GRAMMARS, TESTSSL_MASS_MAX_WAIT, Ctx, Grammar, Refused
from scanengine.intensity import DEFAULT_INTENSITY, Intensity, clamp_to_ceiling, tls_parallel_of


class Stopped(Exception):
    """The run was stopped; no further tool may start."""


class Guard:
    def __init__(self, ctx: Ctx, audit_path: Path, tool_paths: dict[str, str],
                 grammars: dict[str, Grammar] | None = None, audit_extra: dict | None = None,
                 intensity: Intensity | None = None):
        self.ctx = ctx
        self.audit_path = audit_path
        self.tool_paths = tool_paths
        self.grammars = GRAMMARS if grammars is None else grammars
        self.audit_extra = dict(audit_extra or {})   # site / engagement, on every record
        self.intensity = intensity or DEFAULT_INTENSITY
        self.stopped = False
        self._procs: set[subprocess.Popen] = set()
        self._lock = threading.Lock()

    def vet(self, tool: str, args: list[str]) -> list[str]:
        try:
            grammar = self.grammars.get(tool)
            if grammar is None:
                raise Refused(f"tool {tool!r} is not on the allow-list")
            path = self.tool_paths.get(tool)
            if not path:
                raise Refused(f"tool {tool!r} is not installed")
            final, targets = grammar.vet(list(args), self.ctx)
            if tool == "nuclei":
                final = self._nuclei_limits(final)
        except Refused as exc:
            self._audit({"result": "REFUSED", "tool": tool, "args": list(args), "reason": str(exc)})
            raise
        self._audit({"result": "ALLOWED", "tool": tool, "args": final, "targets": targets})
        return [path, *final]

    def _nuclei_limits(self, final: list[str]) -> list[str]:
        """Append the run's -rl/-c, always capped by the product ceiling. Callers never pass them."""
        capped, notes = clamp_to_ceiling(self.intensity)
        for note in notes:
            print(f"scan: warning: {note}", file=sys.stderr)
        # belt: refuse to stack a second copy if a grammar change ever put them back
        if "-rl" in final or "-c" in final:
            raise Refused("nuclei rate limits are injected by the guard and cannot appear in the call")
        return [*final, "-rl", str(capped.web_rps), "-c", str(capped.web_concurrency)]

    def mass_parallel(self) -> int:
        """The MAX_PARALLEL this guard injects for testssl-mass: the one value the tls stage also
        sizes its batch budget and counts from, so the two can never disagree."""
        return tls_parallel_of(self.intensity)

    def env(self, tool: str) -> dict[str, str] | None:
        """The environment a tool starts with; None = inherit the engine's unchanged."""
        if tool == "nxc":
            home = self.ctx.run_dir / ".nxc"
            home.mkdir(exist_ok=True)
            return {**os.environ, "NXC_PATH": str(home)}
        if tool == "testssl-mass":
            # Checked against testssl.sh 3.2.5 (the reviewer 20:54, re-read 13 Nov): `--mode parallel` is a
            # mass-testing option (l.24613); MAX_PARALLEL and MAX_WAIT_TEST are read from the
            # environment as defaults, ${MAX_PARALLEL:-20} / ${MAX_WAIT_TEST:-1200} (l.442-443); a child
            # over MAX_WAIT_TEST is killed (l.23801-23804); children are started with a plain `&`
            # (l.23759-23762, no setsid), so they share this call's process group and Stop's group
            # kill reaches them. tests/test_tls_parallel.py re-checks this against an installed copy.
            return {**os.environ, "MAX_PARALLEL": str(self.mass_parallel()),
                    "MAX_WAIT_TEST": str(TESTSSL_MASS_MAX_WAIT)}
        return None

    def call(self, tool: str, args: list[str], log_name: str, timeout: float | None = None) -> int:
        with self._lock:
            stopped = self.stopped
        if stopped:
            self._audit({"result": "REFUSED", "tool": tool, "args": list(args),
                         "reason": "run was stopped"})
            raise Stopped("run was stopped")
        argv = self.vet(tool, args)
        with open(self.ctx.run_dir / log_name, "ab") as log:
            proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, start_new_session=True,
                                    env=self.env(tool))
            # the pid is also the process group (start_new_session=True): the console reads
            # tool-pgids to kill what this engine left behind, so every started tool is recorded
            # and no line is ever removed.
            with open(self.ctx.run_dir / "tool-pgids", "a") as pgids:
                pgids.write(f"{proc.pid}\n")
            with self._lock:
                self._procs.add(proc)
                raced = self.stopped
            if raced:
                _kill_group(proc)
            try:
                rc = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                _kill_group(proc)
                raise
            finally:
                with self._lock:
                    self._procs.discard(proc)
        if self.stopped:
            raise Stopped("run was stopped")
        return rc

    def stop(self) -> None:
        with self._lock:
            self.stopped = True
            procs = list(self._procs)
        for proc in procs:
            _kill_group(proc)

    def _audit(self, record: dict) -> None:
        record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "run": self.ctx.run_dir.name,
                  **self.audit_extra, **record}
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.audit_path, "a") as f:
            f.write(json.dumps(record) + "\n")


def _kill_group(proc: subprocess.Popen, grace: float = 5.0) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
    try:   # the leader is gone; make sure no child of it survives
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
