"""NEXT 376 (339 r2 N2 + final minor 2): a ports_none fact says "no confirmed TCP ... open". The check reads only the
confirmed ports (RZ-9, rules.py fragile_hit), and under quick (the scan run default) or full without naabu 6443/10250/2379/
2380 are never asked, so "no TCP ... open" claimed more than the scan saw. Client text: the report's auto-fragile table and
the console print this `why` as the engine wrote it."""
import re
from pathlib import Path

from scanengine.rules import fragile_hit
from test_next339_bgp_k8s import entry
from test_rules_fragile import dev

ON = {"macs": ["m"], "vendor": "Acme"}
MAKER = {"on_link": True, "vendor_regex": "Acme", "ports_none": [135, 3389]}


def test_ports_none_says_confirmed():
    assert fragile_hit({**dev(ports=[445]), **ON}, MAKER).endswith("; no confirmed TCP 135, 3389 open")


def test_an_unconfirmed_port_in_the_list_still_reads_as_not_confirmed_open():
    """135 seen but not confirmed: still fragile, and the words do not say 135 is closed."""
    got = fragile_hit({**dev(ports=[445], unconfirmed=[135]), **ON}, MAKER)
    assert "no confirmed TCP 135, 3389 open" in got and "no TCP" not in got


def test_network_bgp_end_to_end_through_autofragile(tmp_path):
    got = entry(tmp_path, [179])
    assert got["signature"] == "network-bgp"
    assert got["why"] == "TCP 179 open; no confirmed TCP 6443, 10250, 2379, 2380 open"


def test_no_generator_writes_the_bare_no_tcp_claim():
    """NEXT 386 (376 review N1): the ports_only literals too; the behaviour is pinned in test_next386_ports_only_confirmed."""
    src = (Path(__file__).resolve().parents[1] / "scanengine" / "rules.py").read_text(encoding="utf-8")
    assert not re.search(r'f"no TCP \{', src)
    assert '"no TCP port open"' not in src and 'only TCP {\', \'.join(map(str, sorted(open_ports)))} open"' not in src
    assert 'seen = "confirmed open" if confirmed else "open"' in src
