"""NEXT 265 (pen 30 Nov): a render kit stopped with a plain `kill <pid>` (SIGTERM) left its fakes alive. uvicorn 0.54 catches
SIGTERM, shuts down, restores the previous handler (the default) and re-raises it, so the process died before render_kit's
`finally: kit.close()`. The kit now maps SIGTERM to KeyboardInterrupt (its Ctrl-C path), so a TERM'd kit closes like kit-stop.sh's
SIGINT. Fakes only: the kit's --elsewhere plant (tests/fake_quickstart.py in its own session, the leaked processes' shape).

NEXT 482: the kit had no parent watch, so a killed test run left the kit and the plant alive. The test's Popen now sets
PR_SET_PDEATHSIG (tests/parent_watch.py), and a test kills a middle parent the way a killed pytest would. Review r1: the middle
process has the watch too and refuses to start a kit without it (M1); its kit's root lands in tmp_path (M2).

NEXT 573k: the signal test waits on the event it is about (the plant dead while the kit lives at its exit gate), never on how
fast the kit answers: a 120 s hang ceiling, and SIGUSR1 names a stuck kit's threads (RENDER_KIT_FAULTHANDLER). The twice case's
2 s close pause is a close gate the test opens once its second stop has been sent."""
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from parent_watch import die_with_parent, parent_death_signal

TESTS = Path(__file__).resolve().parent
KIT = TESTS / "render_kit.py"


def _alive(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def _children(pid):
    out = []
    for task in Path(f"/proc/{pid}/task").iterdir():
        out += [int(c) for c in (task / "children").read_text().split()]
    return out


def _start_kit(out: Path, env: dict | None = None, *, deathsig: bool = True) -> subprocess.Popen:
    env = {**os.environ, "PYTHONUNBUFFERED": "1", **(env or {})}
    env.pop("PYTEST_CURRENT_TEST", None)
    with out.open("w") as fh:
        return subprocess.Popen(
            [sys.executable, str(KIT), "--port", "0", "--elsewhere"],
            cwd=str(TESTS.parent),
            stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
            env=env, preexec_fn=die_with_parent() if deathsig else None,
        )


def _wait_for_plant(kit: subprocess.Popen, out: Path, timeout: float = 60) -> list[int]:
    deadline = time.monotonic() + timeout
    while "render kit: console" not in out.read_text() and time.monotonic() < deadline:
        assert kit.poll() is None, out.read_text()
        time.sleep(0.2)
    fakes = [c for c in _children(kit.pid)
             if b"fake_quickstart.py" in Path(f"/proc/{c}/cmdline").read_bytes()]
    assert len(fakes) == 1, out.read_text()          # the --elsewhere plant, in its own session
    assert os.getsid(fakes[0]) == fakes[0]
    return fakes


def _stop_leftovers(*pids: int) -> None:
    for pid in pids:
        if not pid or not _alive(pid):
            continue
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            pass


HANG_S = 120          # a hang ceiling on the kit's own steps (the kit's gate give-ups are 120 s too), never a speed
                     # bound: a starved kit (a full suite plus the Spark backup, a host at load 50+) may take minutes


def _wait_line(kit: subprocess.Popen, out: Path, line: str, limit: float = HANG_S) -> bool:
    """True once the kit wrote `line` (or died). A hang ceiling on the kit's own output, never a speed bound."""
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if line in out.read_text():
            return True
        if kit.poll() is not None:
            return line in out.read_text()
        time.sleep(0.05)
    return line in out.read_text()


def _dump_threads(kit: subprocess.Popen, out: Path, limit: float = 10.0) -> str:
    """NEXT 573k: with RENDER_KIT_FAULTHANDLER=1 the kit's faulthandler writes every thread's stack to its output on
    SIGUSR1. Send it before giving up, so a kit that never reached its finally says where it is."""
    if kit.poll() is None:
        try:
            kit.send_signal(signal.SIGUSR1)
        except OSError:
            pass
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline and "most recent call first" not in out.read_text() and kit.poll() is None:
            time.sleep(0.05)
    return out.read_text()


def _proc_stat(pid: int) -> str:
    """r1 M2: the kit's scheduler state and CPU time from /proc, so a stopped or starved kit (which cannot run its own
    faulthandler) is told apart from a code wait (state S, and the SIGUSR1 dump then says where). Field 3 is the state;
    fields 14+15 are utime+stime in clock ticks. The comm can contain spaces and ')', so parse after the last ')'."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except OSError as exc:
        return f"/proc/{pid}/stat unreadable ({exc.__class__.__name__})"
    fields = raw[raw.rfind(")") + 2:].split()
    if len(fields) < 13:
        return f"/proc/{pid}/stat short ({raw!r})"
    utime, stime = int(fields[11]), int(fields[12])
    return f"/proc/{pid}/stat: state={fields[0]} utime={utime} stime={stime} cpu_ticks={utime + stime}"


def _wait_for_plant_death(kit: subprocess.Popen, out: Path, plant: int, limit: float = HANG_S) -> tuple[str, str]:
    """The event this test is about (NEXT 573k): close() kills the plant while the kit is alive at its exit gate.
    Wait for it with a hang ceiling, never a speed bound, so a correct kit that a loaded box delays by tens of seconds
    passes (board543: the old 30 s bound failed exactly such a kit). Returns (state, text): "plant-dead";
    "stopped-plant-alive" (close() returned without killing it: the K1 pin); "kit-dead" (the plant's death could be
    its orphan watch); "no-close" (the ceiling passed)."""
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        text = out.read_text()
        if kit.poll() is not None:
            return "kit-dead", text
        if not _alive(plant):
            return "plant-dead", text
        if "render kit: stopped" in text:
            return "stopped-plant-alive", text
        time.sleep(0.05)
    return "no-close", out.read_text()


@pytest.mark.parametrize("sig, twice", [(signal.SIGTERM, False), (signal.SIGINT, False), (signal.SIGTERM, True)],
                         ids=["TERM", "INT", "TERM twice"])
def test_a_signalled_kit_closes_and_takes_its_fakes(sig, twice, tmp_path):
    """Review 2b: a second stop while the kit closes is ignored (its finally sets TERM and INT to SIG_IGN first).
    Re-review SHOULD-2: the second TERM goes only once the kit says "closing", held there by RENDER_KIT_CLOSE_GATE
    until this test has sent it, and is asserted sent to a live kit. Without the SIG_IGN line it lands in that close
    window, raises KeyboardInterrupt and close() never runs (RED).
    NEXT 573: after close() the kit is held at RENDER_KIT_EXIT_GATE, so the plant is checked while the kit lives and
    its death can only be close()'s, never its orphan watch.
    NEXT 573k: the wait is on that event (the plant dead, the kit alive), never on how fast the kit answers. In
    board543 the text ended at the console line with no "closing" (most likely a kit alive but not running for over
    30 s: a full suite at load 50+ with the Spark backup; the 40 s SIGSTOP render reproduces it exactly), and a
    correct close failed the old 30 s bound; the bound is now a named 120 s hang ceiling (the kit's own gate give-up),
    and on it the test sends SIGUSR1 so the kit's faulthandler writes every thread's stack into the failure."""
    env = {"RENDER_KIT_FAULTHANDLER": "1"}
    close_gate = None
    if twice:
        close_gate = tmp_path / "kit-close"               # NEXT 573k: the close window is an event, not a 2 s pause
        env["RENDER_KIT_CLOSE_GATE"] = str(close_gate)
    gate = tmp_path / "kit-exit"                          # NEXT 573: the kit waits here after close(), so the checks
    env["RENDER_KIT_EXIT_GATE"] = str(gate)               # below always see it alive, however the suite is loaded
    out = tmp_path / "kit.out"
    kit = _start_kit(out, env)
    fakes = []
    try:
        fakes = _wait_for_plant(kit, out)
        kit.send_signal(sig)
        if twice:
            assert _wait_line(kit, out, "render kit: closing"), (out.read_text(), kit.poll())   # closing, still alive
            assert kit.poll() is None, (out.read_text(), kit.poll())
            assert "RENDER_KIT_CLOSE_GATE was never opened" not in out.read_text(), out.read_text()
            kit.send_signal(sig)                          # the second stop, inside the close window (the gate holds it)
            close_gate.write_text("")                     # open the close gate: close() runs now
        # NEXT 384a: a fake that outlives its parent kills itself (its orphan watch), so a check after the kit exits would
        # pass with close() not killing the plant at all (review MUST-2). close() kills and reaps its children while the
        # kit is held at RENDER_KIT_EXIT_GATE, so the plant's death here can only be close()'s.
        state, text = _wait_for_plant_death(kit, out, fakes[0])
        if state == "no-close":
            # r1 M2: a stopped or starved kit cannot run its faulthandler, so its /proc state and CPU time name it.
            text = f"kit {_proc_stat(kit.pid)}\n" + _dump_threads(kit, out)
        assert state == "plant-dead", (state, text, kit.poll())
        assert kit.poll() is None, (text, kit.poll())     # the kit lived while its plant died (and lives now)
        gate.write_text("")                               # NEXT 573: release the held kit; it exits now
        try:
            kit.wait(timeout=HANG_S)
        except subprocess.TimeoutExpired:
            raise AssertionError(f"the kit did not exit within {HANG_S} s of its exit gate opening: "
                                 f"{_dump_threads(kit, out)}")
        text = out.read_text()
        assert "RENDER_KIT_CLOSE_GATE was never opened" not in text, text   # r1 N1: the final text too, not only :158
        assert "render kit: stopped" in text, (text, kit.poll())
        assert "render kit: stopped; its folder removed" in text, text
        root = next(l.split("root ", 1)[1] for l in text.splitlines() if l.startswith("render kit: root "))
        assert not Path(root).exists(), root
    finally:
        if kit.poll() is None:
            kit.kill()
            kit.wait(timeout=30)
        _stop_leftovers(*fakes)                            # RED or a failure: never leave the plant behind


def _start_hold(tmp_path: Path, out: Path, *, watched: bool = True) -> subprocess.Popen:
    """Review M1: the middle process dies with this one (a killed test run takes it too), and its kit's mkdtemp root lands
    in tmp_path (M2)."""
    with out.open("w") as fh:
        return subprocess.Popen(
            [sys.executable, "-u", str(Path(__file__)), "--hold-kit", str(tmp_path / "kit")],
            cwd=str(TESTS.parent), stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
            env={**os.environ, "PYTHONUNBUFFERED": "1", "PYTEST_CURRENT_TEST": "", "TMPDIR": str(tmp_path)},
            preexec_fn=die_with_parent() if watched else None,
        )


def test_an_unwatched_hold_kit_starts_nothing(tmp_path):
    """Review M1, the refusal path: a middle process with no parent watch exits before it starts a kit."""
    out = tmp_path / "hold.out"
    mid = _start_hold(tmp_path, out, watched=False)
    try:
        assert mid.wait(timeout=60) == HOLD_REFUSED, out.read_text()
    finally:
        if mid.poll() is None:
            mid.kill()
            mid.wait(timeout=5)
    assert "hold-kit refused: no parent watch" in out.read_text()
    assert not (tmp_path / "kit").exists()                 # no kit folder, so no kit was started


def test_a_killed_test_run_takes_the_kit_and_the_plant(tmp_path):
    """NEXT 482: SIGKILL the parent the way a killed pytest would; the kit and the plant are both gone within 5 s."""
    hold_out = tmp_path / "hold.out"
    mid = _start_hold(tmp_path, hold_out)
    kit_pid = plant_pid = 0
    try:
        deadline = time.monotonic() + 60
        while mid.poll() is None and time.monotonic() < deadline:
            if any(l.startswith("ready ") for l in hold_out.read_text().splitlines()):
                break
            time.sleep(0.1)
        text = hold_out.read_text()
        assert mid.poll() is None, text
        line = next(l for l in text.splitlines() if l.startswith("ready "))
        kit_pid, plant_pid = (int(x) for x in line.split()[1:])
        assert _alive(kit_pid) and _alive(plant_pid), text
        os.kill(mid.pid, signal.SIGKILL)
        mid.wait(timeout=5)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and (_alive(kit_pid) or _alive(plant_pid)):
            time.sleep(0.05)
        assert not _alive(kit_pid) and not _alive(plant_pid), (
            f"kit alive={_alive(kit_pid)} plant alive={_alive(plant_pid)} after parent SIGKILL"
        )
        # review M2: the SIGKILLed kit runs neither its finally nor its atexit, so its mkdtemp root stays; it must be
        # under pytest's pruned basetemp, never in the shared temp dir (the NEXT 239 leak)
        kit_text = (tmp_path / "kit" / "kit.out").read_text()
        root = Path(next(l.split("root ", 1)[1] for l in kit_text.splitlines() if l.startswith("render kit: root ")))
        assert root.is_relative_to(tmp_path), (root, tmp_path)
    finally:
        if mid.poll() is None:
            mid.kill()
            mid.wait(timeout=5)
        _stop_leftovers(kit_pid, plant_pid)


HOLD_REFUSED = 3


def _hold_kit(root: Path) -> None:
    """The middle process: holds a kit as a pytest would. Fail closed: with no SIGKILL parent watch of its own, a killed
    test run would leave it (and so the kit and the plant) alive, so it starts nothing (review M1)."""
    if parent_death_signal() != signal.SIGKILL:
        print("hold-kit refused: no parent watch (start it with preexec_fn=die_with_parent())", flush=True)
        sys.exit(HOLD_REFUSED)
    root.mkdir(parents=True, exist_ok=True)
    out = root / "kit.out"
    kit = _start_kit(out)
    fakes: list[int] = []
    try:
        fakes = _wait_for_plant(kit, out)
        print(f"ready {kit.pid} {fakes[0]}", flush=True)
        while kit.poll() is None:
            time.sleep(0.2)
    finally:
        if kit.poll() is None:
            kit.kill()
            kit.wait(timeout=30)
        _stop_leftovers(*fakes)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--hold-kit":
        _hold_kit(Path(sys.argv[2]))
        sys.exit(0)
    raise SystemExit("usage: test_next265_kit_term.py --hold-kit DIR")
