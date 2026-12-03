"""NEXT 265 (pen 30 Nov): a render kit stopped with a plain `kill <pid>` (SIGTERM) left its fakes alive. uvicorn 0.54 catches
SIGTERM, shuts down, restores the previous handler (the default) and re-raises it, so the process died before render_kit's
`finally: kit.close()`. The kit now maps SIGTERM to KeyboardInterrupt (its Ctrl-C path), so a TERM'd kit closes like kit-stop.sh's
SIGINT. Fakes only: the kit's --elsewhere plant (tests/fake_quickstart.py in its own session, the leaked processes' shape).

NEXT 482: the kit had no parent watch, so a killed test run left the kit and the plant alive. The test's Popen now sets
PR_SET_PDEATHSIG, and a test kills a middle parent the way a killed pytest would."""
import ctypes
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
KIT = TESTS / "render_kit.py"
PR_SET_PDEATHSIG = 1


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


def _die_with_parent():
    """Linux: the kernel signals this process when its parent dies (cleared in the child of a fork, so this
    runs in preexec_fn, after fork and before exec). SIGKILL, as a killed pytest would not leave a chance to close."""
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    if libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_PDEATHSIG)")
    if os.getppid() == 1:
        os.kill(os.getpid(), signal.SIGKILL)


def _start_kit(out: Path, env: dict | None = None, *, deathsig: bool = True) -> subprocess.Popen:
    env = {**os.environ, "PYTHONUNBUFFERED": "1", **(env or {})}
    env.pop("PYTEST_CURRENT_TEST", None)
    with out.open("w") as fh:
        return subprocess.Popen(
            [sys.executable, str(KIT), "--port", "0", "--elsewhere"],
            cwd=str(TESTS.parent),
            stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
            env=env, preexec_fn=_die_with_parent if deathsig else None,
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


@pytest.mark.parametrize("sig, twice", [(signal.SIGTERM, False), (signal.SIGINT, False), (signal.SIGTERM, True)],
                         ids=["TERM", "INT", "TERM twice"])
def test_a_signalled_kit_closes_and_takes_its_fakes(sig, twice, tmp_path):
    """Review 2b: a second stop while the kit closes is ignored (its finally sets TERM and INT to SIG_IGN first). Re-review
    SHOULD-2: the second TERM goes only once the kit says "closing" (held there by RENDER_KIT_CLOSE_PAUSE), and is asserted sent
    to a live kit. Without the SIG_IGN line it lands in that pause, raises KeyboardInterrupt and close() never runs (RED)."""
    env = {}
    if twice:
        env["RENDER_KIT_CLOSE_PAUSE"] = "2"
    env["RENDER_KIT_EXIT_PAUSE"] = "5"                   # NEXT 384a review MUST-2: the plant is checked while the kit still lives
    out = tmp_path / "kit.out"
    kit = _start_kit(out, env)
    fakes = []
    try:
        fakes = _wait_for_plant(kit, out)
        kit.send_signal(sig)
        if twice:
            deadline = time.monotonic() + 30
            while "render kit: closing" not in out.read_text() and kit.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            assert "render kit: closing" in out.read_text() and kit.poll() is None, out.read_text()   # closing, still alive
            kit.send_signal(sig)                          # the second stop, inside the close window
        # NEXT 384a: a fake that outlives its parent kills itself (its orphan watch), so a check after the kit exits would pass
        # with close() not killing the plant at all (review MUST-2). close() kills and reaps its children before the kit says
        # "stopped", and the kit then waits RENDER_KIT_EXIT_PAUSE: the plant is checked there, its parent alive.
        deadline = time.monotonic() + 30
        while "render kit: stopped" not in out.read_text() and kit.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        text = out.read_text()
        assert "render kit: stopped" in text and kit.poll() is None, text      # closed, still alive: no orphan watch yet
        assert not _alive(fakes[0]), text
        kit.wait(timeout=30)
        text = out.read_text()
        assert "render kit: stopped; its folder removed" in text, text
        root = next(l.split("root ", 1)[1] for l in text.splitlines() if l.startswith("render kit: root "))
        assert not Path(root).exists(), root
    finally:
        if kit.poll() is None:
            kit.kill()
            kit.wait(timeout=30)
        _stop_leftovers(*fakes)                            # RED or a failure: never leave the plant behind


def test_a_killed_test_run_takes_the_kit_and_the_plant(tmp_path):
    """NEXT 482: SIGKILL the parent the way a killed pytest would; the kit and the plant are both gone within 5 s."""
    hold_out = tmp_path / "hold.out"
    with hold_out.open("w") as fh:
        mid = subprocess.Popen(
            [sys.executable, "-u", str(Path(__file__)), "--hold-kit", str(tmp_path / "kit")],
            cwd=str(TESTS.parent), stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
            env={**os.environ, "PYTHONUNBUFFERED": "1", "PYTEST_CURRENT_TEST": ""},
        )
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
    finally:
        if mid.poll() is None:
            mid.kill()
            mid.wait(timeout=5)
        _stop_leftovers(kit_pid, plant_pid)


def _hold_kit(root: Path) -> None:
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
