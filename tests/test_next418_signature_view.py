"""NEXT 418 (343 T2 r0 safety PRE-1, fix C; the pen 2 Dec): FIX 1's stripped view takes off every port the extra calls
send, signature ports too (round 2 (c)). A ports_only signature with a ports_any (embedded-unknown-maker) then loses its
own positive port: an on-link unknown-maker device with {443, 9443} under standard is judged on {} and is NOT fragile, so
-sV, web and TLS reach it. FIX 1's invariant test stripped extra_call_only_ports, the pipeline strips extra_ports, so no
test saw it. Fix C, F form (the pen 2 Dec): a third view per signature strips only the extra-call ports that signature
does not name, and runs ONLY for a device neither the listed nor the bare view marks under any signature, so a marked
device keeps exactly its entry (the hypervisor plan and the tiers read it). The bare view stays (a ports_none port that
only the extra call listed is cleared only there).
Synthetic RFC 5737 addresses; OUI test prefixes."""
import pytest
import yaml

import test_autofragile as ta
from scanengine import autofragile, rules
from scanengine.autofragile import classify

PROFILES = yaml.safe_load((ta.CONFIG_RULES.parent / "profiles.yml").read_text())
RULESET = rules.load_layers(ta.CONFIG_RULES, None)
IP = "192.0.2.10"
RUNS = [("quick", True), ("quick", False), ("standard", True), ("standard", False), ("full", False), ("full", True)]
RUN_IDS = [f"{p}-{'naabu' if n else 'nmap'}" for p, n in RUNS]


def pipeline_strip(profile, naabu, site=()):
    """What the pipeline passes classify (pipeline._classified, guard.hv_plan): every port the extra calls send."""
    return autofragile.extra_ports(PROFILES[profile], site, RULESET, naabu)


def mac_n(key, n):
    """A distinct MAC per n for any key, n up to 65535 (ta.mac's one byte would grow a third hex digit past 255: an
    unreadable MAC, judged as no maker; review r0 MINOR-3)."""
    p = "002000" if key == "unlisted" else ta.PREFIX[key]
    return f"{p[0:2]}:{p[2:4]}:{p[4:6]}:00:{n // 256:02x}:{n % 256:02x}"


@pytest.mark.parametrize("n", [1, 255, 256, 4000])
def test_mac_n_keeps_every_makers_name(n):
    from scanengine import oui
    for key, name in ta.VENDORS.items():
        assert oui.vendor(mac_n(key, n), ta.OUI) == name
    assert oui.vendor(mac_n("unlisted", n), ta.OUI) == "Unknown vendor"


def judged(tmp_path, key, ports, strip):
    ta.write_run(tmp_path, [{"ip": IP, "mac": ta.mac_of(key), "family": "unix-like"}], {IP: ports})
    return classify(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=strip).get(IP)


# --- PRE-1: the hole on main ------------------------------------------------------------------------------------------

HOLES = [[443, 9443], [443, 11434], [443, 6443], [443, 2375], [80, 443, 9443], [8443, 443, 10250]]


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
@pytest.mark.parametrize("ports", HOLES, ids=lambda p: "+".join(map(str, p)))
def test_pre1_an_unknown_maker_https_device_with_a_standard_extra_port_is_fragile(tmp_path, ports, naabu):
    strip = pipeline_strip("standard", naabu)
    added = [p for p in ports if p not in (21, 23, 53, 80, 443, 8000, 8080, 8443)]
    assert set(added) <= set(strip) and 443 in strip          # the shape PRE-1 names: a listed own port + an extra one
    got = judged(tmp_path, "unlisted", ports, strip)
    assert got is not None and got["signature"] == "embedded-unknown-maker"
    left_out = got["why"].rsplit("(judged without the extra-call ports ", 1)[1].rstrip(")").split(", ")
    assert {str(p) for p in added} <= set(left_out)          # 80 / 8443 alone mark in bare; 443 alone needs the own view


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_pre1_an_unconfirmed_443_with_a_confirmed_extra_port_is_fragile(tmp_path, naabu):
    """Review r0 MINOR-1: the own view goes through fragile_hit's second pass (an unconfirmed port counts) too."""
    got = judged(tmp_path, "unlisted", [("u", 443), 9443], pipeline_strip("standard", naabu))
    assert got is not None and got["signature"] == "embedded-unknown-maker"
    assert "(an unconfirmed port counts)" in got["why"]
    assert got["why"].endswith("(judged without the extra-call ports 9443)")


def test_pre1_the_why_names_the_ports_the_device_was_judged_on(tmp_path):
    """The per-signature view keeps 443 (the signature names it): the why says 443 and leaves out only 9443."""
    got = judged(tmp_path, "unlisted", [443, 9443], pipeline_strip("standard", True))
    assert "only TCP 443 " in got["why"] and got["why"].endswith("(judged without the extra-call ports 9443)")


# --- the invariant, on the pipeline's real strip list ----------------------------------------------------------------

# every ports_only signature, fragile on its own ports with nothing stripped (FIX 1's CASES plus the single-port shapes)
CASES = [("printer-maker", "hpinc", [80, 443]), ("printer-maker", "brother", [80]), ("printer-maker", "hpinc", [443]),
         ("printer-maker", "hpinc", []),
         ("bmc-maker", "supermicro", [22, 80, 443, 5900]), ("bmc-maker", "dell", [22, 443]), ("bmc-maker", "dell", [443]),
         ("embedded-unknown-maker", "unlisted", [80, 443]), ("embedded-unknown-maker", "unlisted", [8000]),
         ("embedded-unknown-maker", "unlisted", [443]), ("embedded-unknown-maker", "unlisted", [8443]),
         ("embedded-unknown-maker", "unlisted", [21, 8080]), ("embedded-unknown-maker", "unlisted", [53])]
CASE_IDS = [f"{s}-{k}-{'+'.join(map(str, p)) or 'none'}" for s, k, p in CASES]


PORTS_ONLY = {s.id for s in RULESET.fragile if "ports_only" in s.when}


def test_the_cases_cover_every_ports_only_signature():
    assert PORTS_ONLY == {s for s, _, _ in CASES}


@pytest.mark.parametrize("sig, key, ports", CASES, ids=CASE_IDS)
def test_each_case_is_fragile_on_its_own_ports(tmp_path, sig, key, ports):
    got = judged(tmp_path, key, ports, ())
    assert got is not None and sig in got["signatures"]


@pytest.mark.parametrize("profile, naabu", RUNS, ids=RUN_IDS)
@pytest.mark.parametrize("sig, key, ports", CASES, ids=CASE_IDS)
def test_no_port_the_extra_calls_send_takes_a_ports_only_mark_away(tmp_path, sig, key, ports, profile, naabu):
    """The pen's sweep: every profile x naabu, every ports_only case, each port of the pipeline's strip list added (one
    device per added port, one run): the case's own signature is still recorded."""
    strip = pipeline_strip(profile, naabu, (23456,) if PROFILES[profile]["top_ports"] != "full" or not naabu else ())
    added = [p for p in strip if p not in ports]
    if not added:
        pytest.skip("this run sends no extra call (full with naabu lists every port)")
    hosts, table = [], {}
    for n, port in enumerate(added):
        ip = f"192.0.2.{n + 1}" if n < 250 else f"198.51.100.{n - 249}"
        hosts.append({"ip": ip, "mac": mac_n(key, n + 1), "family": "unix-like"})
        table[ip] = [*ports, port]
    hosts.append({"ip": "198.51.100.254", "mac": ta.mac("intel", 200), "family": "unix-like"})   # one known maker:
    ta.write_run(tmp_path, hosts, table)                     # _check_oui refuses a run whose every on-link MAC is unknown
    hosts.pop()
    got = classify(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=strip)
    lost = [table[h["ip"]][-1] for h in hosts if got.get(h["ip"]) is None]
    assert lost == [], f"not fragile: {sig}'s {ports} + one of {lost} ({profile}, naabu={naabu})"
    # the own view runs only when no other view marks the device: then the case's own signature is the mark
    alone = [table[h["ip"]][-1] for h in hosts
             if any(s.id == sig for s in RULESET.fragile) and sig not in got[h["ip"]]["signatures"]
             and set(got[h["ip"]]["signatures"]) <= PORTS_ONLY]
    assert alone == [], f"{sig} not recorded on {ports} + one of {alone} ({profile}, naabu={naabu})"


@pytest.mark.parametrize("naabu", [True, False], ids=["naabu", "nmap"])
def test_the_invariant_strips_what_the_pipeline_strips(naabu):
    """Round 2 (c): signature ports are in the strip list, so the invariant above is tested on them too."""
    strip = pipeline_strip("standard", naabu)
    assert {443, 902, 179} <= set(strip) and {9443, 11434} <= set(strip)
    assert set(autofragile.extra_call_only_ports(PROFILES["standard"], (), naabu)) < set(strip)


# --- the bare view stays: a ports_none port only the extra call listed --------------------------------------------------

def test_bare_view_still_clears_a_ports_none_port_only_the_extra_call_listed(tmp_path):
    """network-maker: any ports, unless 135 or 3389 is open. A strip list that holds 3389 (a site extra) and a router
    card: bare judges it without 3389, so the mark holds (FIX 1). The per-signature view keeps 3389 (the row names it in
    ports_none) and would clear it: bare is what keeps the mark."""
    got = judged(tmp_path, "ubiquiti", [22, 443, 3389], [3389])
    assert got is not None and got["signature"] == "network-maker"
    assert "without the extra-call ports 3389" in got["why"]


def test_network_bgp_kubernetes_exception_is_unchanged(tmp_path):
    """NEXT 339, FIX 1's one exception: 179 with 6443 open and confirmed is no router. Every view keeps that: bare has no
    179 (a signature port), the per-signature view keeps 179 and 6443 (network-bgp names both)."""
    strip = pipeline_strip("standard", True)
    got = judged(tmp_path, "intel", [22, 179, 6443], strip)
    assert got is None or "network-bgp" not in got["signatures"]


# --- the guard's hypervisor plan reads the same judgement -------------------------------------------------------------

def test_judged_devices_gives_the_guard_the_same_marks(tmp_path):
    strip = pipeline_strip("standard", True)
    ta.write_run(tmp_path, [{"ip": IP, "mac": ta.mac_of("unlisted"), "family": "unix-like"}], {IP: [443, 9443]})
    devices = autofragile.judged_devices(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=strip)
    assert [(ips, e["signatures"]) for ips, e in devices] == [((IP,), ["embedded-unknown-maker"])]


# --- the pen's pin: the guard's hypervisor plan is what it was (no probe is added or taken away) ------------------------

HV_GRID_PORTS = [443, 902, 427, 5480, 8006, 80, 22, 8443, 9443, 11434, 6443, 5060, 179, 9100, 23456, 5988]
HV_GRID_KEYS = ["unlisted", "intel", "dell", "supermicro", "hpe", "hpinc", "ubiquiti"]


def _grid():
    import itertools
    sets = [list(c) for k in (1, 2, 3) for c in itertools.combinations(HV_GRID_PORTS, k)]
    return [(key, ports) for ports in sets for key in HV_GRID_KEYS]      # keys interleaved: every run has known makers


def _hv_candidate(entry):
    from scanengine import hvread
    sigs = autofragile.recorded_signatures(entry) or ()
    return bool(sigs) and all(s in hvread.HYPERVISOR_SIGNATURES for s in sigs) and not hvread.slp_only(sigs)


@pytest.mark.parametrize("profile, naabu", RUNS, ids=RUN_IDS)
def test_the_own_view_changes_no_hypervisor_plan_and_no_marked_device(tmp_path, monkeypatch, profile, naabu):
    """Each grid device judged twice, as classify does and with the own view off (FIX 1's two views, as on 866886e1):
    a device marked without it keeps exactly its entry; a device it marks gets only ports_only rows (no hypervisor
    row); the hypervisor plan's candidates are the same set."""
    strip = pipeline_strip(profile, naabu)
    grid = _grid()
    found = {}
    for chunk in range(0, len(grid), 250):
        part = grid[chunk:chunk + 250]
        run = tmp_path / f"r{chunk}"
        run.mkdir()
        hosts, table = [], {}
        for n, (key, ports) in enumerate(part):
            ip = f"192.0.2.{n + 1}"
            hosts.append({"ip": ip, "mac": mac_n(key, n + 1 + chunk % 256), "family": "unix-like"})
            table[ip] = ports
        ta.write_run(run, hosts, table)
        now = dict(autofragile.judged_devices(run, ta.OUI, ta.SCOPE, ta.RULES, extra_only=strip))
        with monkeypatch.context() as m:
            m.setattr(autofragile, "_own_view", lambda *a: None)
            ref = dict(autofragile.judged_devices(run, ta.OUI, ta.SCOPE, ta.RULES, extra_only=strip))
        assert now.keys() == ref.keys()
        for ips in now:
            found[(part[int(ips[0].rsplit(".", 1)[1]) - 1][0], tuple(table[ips[0]]))] = (ref[ips], now[ips])
    changed = {k: v for k, v in found.items() if v[0] != v[1]}
    assert all(old is None and set(new["signatures"]) <= PORTS_ONLY for old, new in changed.values()), changed
    assert {k for k, v in found.items() if _hv_candidate(v[0])} == {k for k, v in found.items() if _hv_candidate(v[1])}
    if profile != "full" or not naabu:
        assert changed, "the grid holds a PRE-1 shape: the own view must mark something here"


def test_the_own_view_never_runs_for_a_device_another_view_marks(tmp_path, monkeypatch):
    """The pen's pin: a device the listed or the bare view marks is never judged on the own view, so its recorded
    signatures stay what they were (the hypervisor plan and the tiers read them). An unmarked device is."""
    calls = []
    real = autofragile._own_view

    def spy(judged, dropped, when):
        calls.append(tuple(judged["ips"]))
        return real(judged, dropped, when)
    monkeypatch.setattr(autofragile, "_own_view", spy)
    strip = pipeline_strip("standard", True)
    marked = {"192.0.2.1": ("unlisted", [443, 902]),        # hypervisor-esxi-auth on the listed view
              "192.0.2.2": ("hpinc", [80, 443, 9443]),      # printer-maker on the bare view
              "192.0.2.3": ("unlisted", [80, 9443])}        # embedded-unknown-maker on the bare view
    unmarked = {"192.0.2.4": ("unlisted", [443, 9443])}     # PRE-1: only the own view marks it
    both = {**marked, **unmarked}
    ta.write_run(tmp_path, [{"ip": ip, "mac": mac_n(k, n + 1), "family": "unix-like"}
                            for n, (ip, (k, _)) in enumerate(both.items())], {ip: p for ip, (_, p) in both.items()})
    got = dict(autofragile.judged_devices(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=strip))
    assert all(got[(ip,)] is not None for ip in both)
    assert {ips[0] for ips in calls} == set(unmarked)
    assert got[("192.0.2.1",)]["signatures"] == ["hypervisor-esxi-auth"]


def test_a_site_signature_gets_the_own_view_too(tmp_path):
    """Review r0 MINOR-2: a site rules.yml row (rules.load_layers) of the PRE-1 shape is judged on its own view as well."""
    site = tmp_path / "site-rules.yml"
    site.write_text(yaml.safe_dump({"fragile": [{"id": "site-acme-cam", "when": {
        "on_link": True, "vendor_regex": "(?i)acme switching", "ports_only": [443, 8443], "ports_any": [443, 8443]}}]}))
    ruleset = rules.load_layers(ta.CONFIG_RULES, site)
    assert not ruleset.fragile_errors and "site-acme-cam" in {s.id for s in ruleset.fragile}
    run = tmp_path / "run"
    run.mkdir()
    ta.write_run(run, [{"ip": IP, "mac": ta.mac("acme-switch"), "family": "unix-like"}], {IP: [443, 9443]})
    strip = autofragile.extra_ports(PROFILES["standard"], (), ruleset, True)
    got = classify(run, ta.OUI, ta.SCOPE, ruleset, extra_only=strip).get(IP)
    assert got is not None and "site-acme-cam" in got["signatures"]
    assert classify(run, ta.OUI, ta.SCOPE, ruleset, extra_only=()).get(IP) is None   # listed alone: not marked
