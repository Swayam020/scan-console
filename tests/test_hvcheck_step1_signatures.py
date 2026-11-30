"""HYPERVISOR-CHECK-30N step 1 (plan v4, /data/agentic/briefs/hypervisor-check-plan.md §4/§10; Swayam "Yes, all 4" 30 Nov):
classify records EVERY signature a device matches (`signatures`, in the ruleset's order), keeping `signature` (the first
match) and `why` for every existing reader. The read (step 2-3) is only for a device whose signatures are all hypervisor ones;
`recorded_signatures` reads a run.json entry's list strictly and gives None for anything odd (absent, not a list, blank, a
first entry that is not `signature`), so a bad record never makes a candidate (fail closed). Fragility itself never depends
on the list: an entry present is fragile, as today. Documentation addresses only."""
import copy
from pathlib import Path

import pytest
import yaml

from scanengine import autofragile
from scanengine.autofragile import classify, recorded_signatures
from scanengine.rules import fragile_hit, load_layers
from scanengine.pipeline import run_pipeline
from test_autofragile import CONFIG_RULES, OUI, RULES, SCOPE, write_run
import test_autofragile_handoff as th

IP = "192.0.2.10"


def _entry(tmp_path, ports):
    write_run(tmp_path, [{"ip": IP, "family": "unix-like"}], {IP: ports})
    return classify(tmp_path, OUI, SCOPE, RULES, extra_only=()).get(IP)


def test_a_hypervisor_only_device_records_its_hypervisor_signatures(tmp_path):
    e = _entry(tmp_path, [902, 443, 427])
    assert e["signature"] == "hypervisor-esxi-auth" and e["signatures"] == ["hypervisor-esxi-auth", "hypervisor-esxi-slp"], e


def test_a_camera_and_hypervisor_device_records_both_camera_first(tmp_path):
    e = _entry(tmp_path, [554, 902, 443])
    assert e["signature"] == "camera-ports" and e["signatures"][0] == "camera-ports", e
    assert "hypervisor-esxi-auth" in e["signatures"], e


def test_one_signature_still_gives_a_one_item_list(tmp_path):
    e = _entry(tmp_path, [8006, 22])
    assert e == {"signature": "hypervisor-proxmox", "why": e["why"], "signatures": ["hypervisor-proxmox"]}, e


def test_every_address_of_a_device_carries_the_same_list(tmp_path):
    mac = "00:20:00:00:00:01"
    write_run(tmp_path, [{"ip": IP, "mac": mac, "family": "unix-like"}, {"ip": "192.0.2.11", "mac": mac, "family": "unix-like"}],
              {IP: [902, 443], "192.0.2.11": [5480]})
    out = classify(tmp_path, OUI, SCOPE, RULES, extra_only=())
    assert out[IP]["signatures"] == out["192.0.2.11"]["signatures"], out
    assert set(out[IP]["signatures"]) == {"hypervisor-esxi-auth", "hypervisor-vcenter"}, out


def test_a_general_host_is_still_not_fragile(tmp_path):
    assert _entry(tmp_path, [22, 80]) is None


@pytest.mark.parametrize("entry, want", [
    ({"signature": "a", "why": "w", "signatures": ["a", "b"]}, ("a", "b")),
    ({"signature": "a", "why": "w", "signatures": ["a"]}, ("a",)),
    ({"signature": "a", "why": "w"}, None),                                   # older run / PORTS_FALLBACK / CLASSIFY_FAILED
    ({"signature": "a", "why": "w", "signatures": "a"}, None),
    ({"signature": "a", "why": "w", "signatures": []}, None),
    ({"signature": "a", "why": "w", "signatures": ["b", "a"]}, None),        # first is not `signature`
    ({"signature": "a", "why": "w", "signatures": ["a", " "]}, None),
    ({"signature": "a", "why": "w", "signatures": ["a", 5]}, None),
    ({"signature": "a", "why": "w", "signatures": ["a", "a"]}, None),        # a repeat: not what classify writes
    ("not a mapping", None), (None, None),
], ids=["two", "one", "absent", "string", "empty", "first-differs", "blank", "not-text", "repeat", "not-mapping", "none"])
def test_recorded_signatures_reads_strictly(entry, want):
    assert recorded_signatures(entry) == want


def test_the_rules_comment_says_what_is_recorded():
    body = (Path(autofragile.__file__).resolve().parents[1] / "config" / "rules.yml").read_text()
    assert "the first match is recorded as `signature`, every match in `signatures`" in body


# --- review 1158d70c SHOULD 1: the real producers of a list-less entry read as None ------------------------------------
def test_a_ports_fallback_entry_from_the_hand_off_has_no_list(tmp_path):
    run, seen = th.setup(tmp_path), {}
    fallback = [{"ip": th.GOOD2, "reason": "signature ports not listed"}]
    stage = th.ports_writer(state="partial", reason="signature ports not listed (x)",
                            counts={"auto_fragile_fallback": fallback, "auto_fragile_fallback_count": 1})
    state = run_pipeline(th.new_state(th.ALL), th.make_ctx(run), {}, th.registry(seen, stage))
    assert recorded_signatures(state.auto_fragile[th.GOOD2]) is None
    assert recorded_signatures(state.auto_fragile[th.PRINTER]) == ("printer-ports",)


def test_a_classify_failed_entry_has_no_list(tmp_path, monkeypatch):
    def broken(*a, **k):
        raise autofragile.AutoFragileError("synthetic")
    monkeypatch.setattr(autofragile, "classify", broken)
    run, seen = th.setup(tmp_path), {}
    state = run_pipeline(th.new_state(th.ALL), th.make_ctx(run), {}, th.registry(seen))
    assert state.auto_fragile and all(recorded_signatures(e) is None for e in state.auto_fragile.values())


def test_an_entry_recorded_before_the_hand_off_keeps_no_list_even_when_classify_finds_one(tmp_path):
    """setdefault keeps the recorded entry: a hypervisor match found now never replaces it, so it is no candidate."""
    run, seen = th.setup(tmp_path), {}
    st = th.new_state(th.ALL)
    st.auto_fragile = {th.PRINTER: {"signature": "camera-ports", "why": "TCP 554 open"}}
    state = run_pipeline(st, th.make_ctx(run), {}, th.registry(seen))
    assert state.auto_fragile[th.PRINTER] == {"signature": "camera-ports", "why": "TCP 554 open"}
    assert recorded_signatures(state.auto_fragile[th.PRINTER]) is None


# --- review 1158d70c SHOULD 2: built-in first, then site, in the list too ------------------------------------------------
def test_a_built_in_and_a_site_match_are_listed_built_in_first(tmp_path):
    site = tmp_path / "site-rules.yml"
    site.write_text(yaml.safe_dump({"fragile": [{"id": "site-lab-plc", "when": {"ports_any": [8888]}}]}))
    rules = load_layers(CONFIG_RULES, site)
    run = tmp_path / "run"
    run.mkdir()
    write_run(run, [{"ip": IP, "family": "unix-like"}], {IP: [9100, 8888]})
    e = classify(run, OUI, SCOPE, rules, extra_only=())[IP]
    assert e["signature"] == "printer-ports" and e["signatures"] == ["printer-ports", "site-lab-plc"], e


# --- the pen's check: fragile_hit now runs for every signature, so it must not change the device ----------------------
def test_fragile_hit_never_changes_the_device_it_reads():
    device = {"ips": [IP], "macs": ["00:20:00:00:00:01"], "vendor": "", "ttl_families": ["unix-like"],
              "ports": [{"port": p, "proto": "tcp"} for p in (902, 443, 554, 9100)] + [{"port": 8006, "proto": "tcp", "unconfirmed": True}]}
    before = copy.deepcopy(device)
    for sig in RULES.fragile:
        fragile_hit(device, sig.when)
    assert device == before
