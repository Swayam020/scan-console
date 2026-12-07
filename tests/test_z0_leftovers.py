"""Z0 leftovers (NEXT 52): the CLI's stage lines hide the counts no reader prints (the console's run-page script
that hid the same keys went with that page, NEXT 458a), the report's fallback sentences
count addresses as addresses, and the doctor's vendor-table line says the whole run loses its deep
probes (the laptop's second read). Documentation addresses only."""
from pathlib import Path

from scanengine import analyse, cli
from scanengine.run import StageState

REPO = Path(__file__).resolve().parents[1]


def test_the_cli_stage_line_hides_the_fallback_list():
    s = StageState("partial", reason="extra port call failed",
                   counts={"open": 3, "auto_fragile_fallback": [{"ip": "192.0.2.9", "reason": "x"}],
                           "auto_fragile_fallback_count": 1, "estimate_extra_error": "e",
                           "estimate_basis": "b"})
    line = cli.stage_line("ports", s)
    assert "192.0.2.9" not in line and "estimate_basis" not in line
    assert "auto_fragile_fallback_count" in line and "'open': 3" in line


def test_the_doctor_line_says_the_whole_run_loses_its_deep_probes():
    text = analyse.NO_VENDOR_TABLE_RUN
    assert "every live host with an open port" in text and "on the local network" in text
