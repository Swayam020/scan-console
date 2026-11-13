"""Suite-wide isolation: no test reads the machine's real vulnerability KB.

The vulns step (scanengine/vulns.py) defaults to ~/.local/share/scan-console/vulnkb.sqlite; every
test gets SCAN_VULNKB pointed at a path that does not exist, so a rebuild, an import or a pipeline
run skips the step unless the test builds a synthetic KB and points SCAN_VULNKB (or ctx.vulnkb) at it.
"""
import pytest


@pytest.fixture(autouse=True)
def _no_real_vulnkb(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("SCAN_VULNKB", str(tmp_path_factory.getbasetemp() / "no-real-vulnkb.sqlite"))
