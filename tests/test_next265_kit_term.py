"""NEXT 265 (pen 30 Nov): a render kit stopped with a plain `kill <pid>` (SIGTERM) left its fakes alive. uvicorn 0.54 catches
SIGTERM, shuts down, restores the previous handler (the default) and re-raises it, so the process died before render_kit's
`finally: kit.close()`. The kit now maps SIGTERM to KeyboardInterrupt (its Ctrl-C path), so a TERM'd kit closes like kit-stop.sh's
SIGINT. Fakes only: the kit's --elsewhere plant (tests/fake_quickstart.py in its own session, the leaked processes' shape)."""
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
KIT = TESTS / "render_kit.py"


def _free_port():
    for port in range(18790, 18700, -1):                  # kit-stop's range; the first free one
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    pytest.skip("no free kit port in 18700-18799")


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


@pytest.mark.parametrize("sig, twice", [(signal.SIGTERM, False), (signal.SIGINT, False), (signal.SIGTERM, True)],
                         ids=["TERM", "INT", "TERM twice"])
def test_a_signalled_kit_closes_and_takes_its_fakes(sig, twice, tmp_path):
    """Review 2b: a second stop while the kit closes is ignored (its finally sets TERM and INT to SIG_IGN first). Re-review
    SHOULD-2: the second TERM goes only once the kit says "closing" (held there by RENDER_KIT_CLOSE_PAUSE), and is asserted sent
    to a live kit. Without the SIG_IGN line it lands in that pause, raises KeyboardInterrupt and close() never runs (RED)."""
    port = _free_port()
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    if twice:
        env["RENDER_KIT_CLOSE_PAUSE"] = "2"
    env.pop("PYTEST_CURRENT_TEST", None)
    out = tmp_path / "kit.out"
    with out.open("w") as fh:
        kit = subprocess.Popen([sys.executable, str(KIT), "--port", str(port), "--elsewhere"], cwd=TESTS.parent,
                               stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT, env=env)
    fakes = []
    try:
        deadline = time.monotonic() + 60
        while "render kit: console" not in out.read_text() and time.monotonic() < deadline:
            assert kit.poll() is None, out.read_text()
            time.sleep(0.2)
        fakes = [c for c in _children(kit.pid)
                 if b"fake_quickstart.py" in Path(f"/proc/{c}/cmdline").read_bytes()]
        assert len(fakes) == 1, out.read_text()          # the --elsewhere plant, in its own session
        assert os.getsid(fakes[0]) == fakes[0]
        kit.send_signal(sig)
        if twice:
            deadline = time.monotonic() + 30
            while "render kit: closing" not in out.read_text() and kit.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            assert "render kit: closing" in out.read_text() and kit.poll() is None, out.read_text()   # closing, still alive
            kit.send_signal(sig)                          # the second stop, inside the close window
        kit.wait(timeout=30)
        deadline = time.monotonic() + 10
        while _alive(fakes[0]) and time.monotonic() < deadline:
            time.sleep(0.2)
        text = out.read_text()
        assert not _alive(fakes[0]), text
        assert "render kit: stopped; its folder removed" in text, text
        root = next(l.split("root ", 1)[1] for l in text.splitlines() if l.startswith("render kit: root "))
        assert not Path(root).exists(), root
    finally:
        if kit.poll() is None:
            kit.kill()
            kit.wait(timeout=30)
        for pid in fakes:                                # RED or a failure: never leave the plant behind
            if _alive(pid):
                os.killpg(pid, signal.SIGKILL)
