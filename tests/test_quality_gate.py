"""Gate: the tree must pass the code-quality ratchet (tools/quality_ratchet.py, check mode).

The gate covers scanengine/ and app/ only: ruff E9/F/B findings and LONG-FUNC (any function
longer than 100 lines). tests/ and every other folder are NOT covered. The ratchet compares
against quality-baseline.json: a new file/rule or a risen count fails the suite; a fall only
prints "may lower baseline".
"""
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RATCHET = REPO_ROOT / "tools" / "quality_ratchet.py"
TIMEOUT_S = 60
COVERAGE = (
    "the gate covers scanengine/ and app/ only: ruff E9/F/B findings, ruff C901 "
    "(functions with mccabe complexity above 15) and LONG-FUNC "
    "(any function longer than 100 lines); tests/ and every other folder are NOT covered"
)


def test_quality_ratchet_gate(tmp_path):
    """Run the ratchet in check mode and fail the suite on a nonzero exit.

    Check mode is the tool's default (it takes no positional "check" argument). The explicit
    --paths pin the coverage above: the ratchet refuses when they differ from the baseline's
    paths. The subprocess runs in tmp_path, never the caller's cwd, so the gate cannot depend
    on where pytest was started; it makes no network call.
    """
    argv = [sys.executable, str(RATCHET), "--root", str(REPO_ROOT),
            "--paths", "scanengine", "app"]
    try:
        proc = subprocess.run(argv, cwd=tmp_path, capture_output=True, text=True,
                              timeout=TIMEOUT_S, check=False)
    except subprocess.TimeoutExpired:
        pytest.fail(
            f"quality gate: {' '.join(argv)} did not finish within {TIMEOUT_S}s; {COVERAGE}. "
            "A hang means the gate cannot run; nothing was asserted."
        )
    except OSError as exc:
        pytest.fail(f"quality gate: could not start {' '.join(argv)}: {exc!r}; {COVERAGE}.")
    assert proc.returncode == 0, (
        f"quality gate failed (rc {proc.returncode}): the ratchet rejects this tree; "
        f"{COVERAGE}.\ncommand: {' '.join(argv)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
