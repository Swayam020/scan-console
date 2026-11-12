from datetime import datetime
from types import SimpleNamespace

from scanengine.run import (RunState, StageState, local_ips, new_run_dir, parse_route_src,
                            scanner_ip_for)


def test_save_load_round_trip(tmp_path):
    state = RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                     started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.83",
                     privileged=False, stages={"discover": StageState(state="done", counts={"live": 3})})
    state.save(tmp_path)
    loaded = RunState.load(tmp_path)
    assert loaded == state and not (tmp_path / "run.json.tmp").exists()


def test_new_run_dir_adds_suffix_on_clash(tmp_path):
    now = datetime(2026, 11, 12, 14, 50, 0)
    assert new_run_dir(tmp_path, now).name == "20261112_145000"
    assert new_run_dir(tmp_path, now).name == "20261112_145000-2"


def test_parse_route_src():
    assert parse_route_src("192.0.2.1 dev wlo1 src 192.0.2.83 uid 1000\n    cache") == "192.0.2.83"
    assert parse_route_src("RTNETLINK answers: Network is unreachable") is None


def test_scanner_ip_for_uses_ip_route():
    fake = lambda cmd, **kw: SimpleNamespace(stdout="192.0.2.5 dev eth0 src 192.0.2.83 uid 1000")  # noqa: E731
    assert scanner_ip_for("192.0.2.5", run=fake) == "192.0.2.83"


def test_local_ips_parses_ip_addr_and_leaves_out_loopback():
    out = ("1: lo    inet 127.0.0.1/8 scope host lo\n"
           "3: wlo1    inet 192.0.2.83/24 brd 192.0.2.255 scope global wlo1\n")
    fake = lambda cmd, **kw: SimpleNamespace(stdout=out)  # noqa: E731
    assert local_ips(run=fake) == {"192.0.2.83"}     # loopback is governed by scope.allow alone
