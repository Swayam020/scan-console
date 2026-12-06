"""NEXT 511 (pen condition 1): the fragile reason is text only. This table pins the fragile DECISION
— which hosts are fragile and the signature(s) they carry — on made-up devices, as recorded by
running classify() on base train-4d 2c06c4ae. `why` is deliberately not pinned: it is the text
NEXT 511 changes. The same file runs on base and head; both must pass.

Made-up data only (RFC 5737 addresses, made-up OUIs)."""
import json
from pathlib import Path

import pytest

import test_autofragile as ta
from scanengine import autofragile

DECISIONS = [
    # ip, mac, ports (("u", p) = unconfirmed), expected (signature, all signatures) or None.
    ("192.0.2.10", "00:20:00:00:00:01", [80], ("embedded-unknown-maker", ("embedded-unknown-maker",))),
    ("192.0.2.11", "tplink", [445], ("network-maker", ("network-maker",))),
    ("192.0.2.12", "", [179], ("network-bgp", ("network-bgp",))),
    ("192.0.2.13", "00:20:00:00:00:01", [("u", 80)], ("embedded-unknown-maker", ("embedded-unknown-maker",))),
    ("192.0.2.14", "hpinc", [], ("printer-maker", ("printer-maker",))),
    ("192.0.2.15", "", [22], None),
    ("192.0.2.16", "hpinc", [80, 443], ("printer-maker", ("printer-maker", "embedded-unknown-maker"))),
    ("192.0.2.17", "", [179, 6443], None),
]


@pytest.mark.parametrize("ip, who, ports, expected", DECISIONS, ids=[d[0] for d in DECISIONS])
def test_the_decision_is_identical_on_base_and_head(tmp_path, ip, who, ports, expected):
    mac = who if not who or ":" in who else ta.mac(who)
    ta.write_run(tmp_path, [{"ip": ip, "mac": mac, "family": "unix-like"}], {ip: ports})
    entry = autofragile.classify(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=()).get(ip)
    got = None if entry is None else (entry["signature"], tuple(entry["signatures"]))
    assert got == expected


def test_all_real_signature_decisions_match_the_recorded_base(tmp_path):
    """Every built-in signature, each on its own row's shape, on the made-up fixtures of
    test_autofragile: base 2c06c4ae recorded which devices it marks; head must mark the same ones."""
    recorded = json.loads((Path(__file__).parent / "fixtures" / "next511-base-decisions.json").read_text())
    assert isinstance(recorded, dict) and len(recorded) >= 20
    for name, case in recorded.items():
        host = {"ip": "192.0.2.10", "mac": case["mac"]}
        if case.get("family") != "absent":
            host["family"] = case.get("family", "unix-like")
        work = tmp_path / name
        work.mkdir()
        ports = [tuple(p) if isinstance(p, list) else p for p in case["ports"]]   # json keeps no tuple
        ta.write_run(work, [host], {"192.0.2.10": ports})
        entry = autofragile.classify(work, ta.OUI, ta.SCOPE, ta.RULES, extra_only=()).get("192.0.2.10")
        got = None if entry is None else [entry["signature"], list(entry["signatures"])]
        assert got == case["expected"], name
