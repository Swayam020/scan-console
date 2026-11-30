"""GIVEUP-1 task 6: the scanner's source link, the naabu mode, and the wireless SYN line (spec §4, S3, SM2)."""
import types

import pytest

from scanengine import environment
from scanengine.run import RunState, StageState, parse_route_dev, scanner_route_for

ROUTE = "192.0.2.5 via 192.0.2.1 dev wlan0 src 192.0.2.83 uid 0\n    cache\n"


def probes(files: dict) -> environment.Probes:
    def read(path):
        if path not in files:
            raise FileNotFoundError(path)
        return files[path]
    return environment.Probes(read, lambda argv: "", {})


BARE = {"/proc/cpuinfo": "model name : Some CPU\nflags : fpu vme sse\n"}
GUEST = {"/proc/cpuinfo": "flags : fpu vme hypervisor sse\n"}


def iface(name, *, devtype=None, driver=None, base=BARE):
    files = dict(base)
    files[f"/sys/class/net/{name}/uevent"] = f"INTERFACE={name}\n" + (f"DEVTYPE={devtype}\n" if devtype else "")
    if driver:
        files[f"/sys/class/net/{name}/device/uevent"] = f"DRIVER={driver}\n"
    return files


def test_route_dev_and_src_come_from_one_call():
    assert parse_route_dev(ROUTE) == "wlan0"
    calls = []
    fake = lambda argv, **kw: calls.append(argv) or types.SimpleNamespace(stdout=ROUTE)   # noqa: E731
    assert scanner_route_for("192.0.2.5", run=fake) == ("192.0.2.83", "wlan0")
    assert len(calls) == 1                                   # SS3: no second process


def test_wlan_uevent_is_wireless():
    assert environment.link_is_wireless(probes(iface("wlan0", devtype="wlan")), "wlan0") is True


def test_physical_wired_bare_metal_is_false():
    assert environment.link_is_wireless(probes(iface("eth0", driver="e1000e")), "eth0") is False


def test_emulated_nic_in_guest_is_null():            # PM2 / SM2: e1000e / e1000 are emulated in QEMU, VMware, VirtualBox
    for drv in ("e1000e", "e1000"):
        assert environment.link_is_wireless(probes(iface("eth0", driver=drv, base=GUEST)), "eth0") is None


def test_hypervisor_sysfs_also_marks_a_guest():
    files = iface("eth0", driver="e1000e") | {"/sys/hypervisor/type": "xen\n"}
    assert environment.link_is_wireless(probes(files), "eth0") is None


@pytest.mark.parametrize("driver", ["virtio_net", "vmxnet3", "hv_netvsc", "xen-netfront"])
def test_paravirtual_drivers_are_null(driver):
    assert environment.link_is_wireless(probes(iface("eth0", driver=driver)), "eth0") is None


@pytest.mark.parametrize("driver", ["cdc_ether", "cdc_ncm", "rndis_host", "ipheth"])
def test_usb_tether_drivers_are_null(driver):
    assert environment.link_is_wireless(probes(iface("usb0", driver=driver)), "usb0") is None


def test_veth_tun_without_device_dir_are_null():
    assert environment.link_is_wireless(probes(iface("veth1")), "veth1") is None
    assert environment.link_is_wireless(probes(iface("tun0")), "tun0") is None


def test_unreadable_is_null():
    assert environment.link_is_wireless(probes({}), "eth0") is None
    assert environment.link_is_wireless(probes(BARE), "") is None


def test_scan_link_helper_builds_the_run_json_value():
    assert environment.scan_link("wlan0", probes(iface("wlan0", devtype="wlan"))) == {"iface": "wlan0", "wireless": True}
    assert environment.scan_link(None, probes({})) is None


def test_run_state_round_trips_scan_link(tmp_path):
    s = RunState(id="r", range="r", profile="p", started="x", scanner_ip=None, privileged=False,
                 stages={"ports": StageState()}, scan_link={"iface": "eth0", "wireless": False})
    s.save(tmp_path)
    assert RunState.load(tmp_path).scan_link == {"iface": "eth0", "wireless": False}


# --- the report line and the ports counts -----------------------------------------------------

from test_report_context import NOW, SITE, make_site, plant    # noqa: E402
from scanengine.report import build_context, render_main       # noqa: E402
from scanengine.site import load_site                          # noqa: E402


def gap_section(tmp_path, link, mode):
    make_site(tmp_path)
    ports = StageState("done", counts={"scanner": "naabu+nmap"} | ({"naabu_mode": mode} if mode else {}))
    run_dir = plant(tmp_path, stages={"discover": StageState("done"), "ports": ports,
                                      "analyse": StageState("done")})
    state = RunState.load(run_dir)
    state.scan_link = link
    state.save(run_dir)
    page = render_main(build_context(run_dir, load_site(SITE, root=tmp_path), NOW))
    return page.split("What the scan could not check", 1)[1].split("<h", 1)[0] \
        if "could not check" in page else ""


def test_wireless_syn_line_shown(tmp_path):
    s = gap_section(tmp_path, {"iface": "wlan0", "wireless": True}, "syn")
    assert "SYN probes over a wireless link" in s and "A wired link gives a more complete count" in s
    assert "at this rate" not in s


def test_no_line_when_wired_or_connect_mode(tmp_path):
    assert "wireless" not in gap_section(tmp_path / "a", {"iface": "eth0", "wireless": False}, "syn")
    assert "SYN probes over a wireless link" not in gap_section(tmp_path / "b", {"iface": "wlan0", "wireless": True}, "connect")


def test_unknown_link_is_said_once_in_the_appendix_never_as_wired(tmp_path):
    s = gap_section(tmp_path, {"iface": "eth0", "wireless": None}, "syn")
    assert s.count("The scanner's link type was not known, so this report cannot say whether the port sweep ran over a wireless link.") == 1 and "wired" not in s.replace("a wired link", "")


def test_no_scan_link_recorded_says_nothing(tmp_path):
    assert gap_section(tmp_path, None, "syn") == ""


def test_pipeline_records_naabu_mode_from_the_tool_record(tmp_path):
    import json
    import shutil
    from pathlib import Path
    from helpers import make_ctx
    from scanengine.pipeline import run_pipeline
    from scanengine.stages import StageResult
    run = tmp_path / "20261112_145000"
    run.mkdir()
    shutil.copy(Path(__file__).resolve().parents[1] / "config" / "rules.yml", run / "rules.yml")
    (run / "hosts.json").write_text("[]")
    (run / "ports.json").write_text("{}")
    for priv, mode in ((True, "syn"), (False, "connect")):
        state = RunState(id=run.name, range="192.0.2.0/29", profile="standard", started="2026-11-12T14:50:00+05:30",
                         scanner_ip="192.0.2.6", privileged=False,
                         tools={"naabu": {"privileged": priv}},
                         stages={"discover": StageState(), "ports": StageState(), "analyse": StageState()})
        out = run_pipeline(state, make_ctx(run), {}, {"discover": lambda ctx: StageResult("done"),
                                                       "ports": lambda ctx: StageResult("done", counts={"scanner": "naabu+nmap"})})
        assert out.stages["ports"].counts["naabu_mode"] == mode
    out = run_pipeline(state, make_ctx(run), {}, {"discover": lambda ctx: StageResult("done"),
                                                  "ports": lambda ctx: StageResult("done", counts={"scanner": "nmap"})})
    assert "naabu_mode" not in out.stages["ports"].counts


def test_a_host_that_will_not_answer_gives_no_scan_link_and_never_stops_a_run(monkeypatch):
    from scanengine import cli

    def no_host():
        raise OSError("this host will not say what it is")
    monkeypatch.setattr(cli, "_host_probes", no_host)
    assert cli._scan_link("eth0") is None
