"""NEXT 386 (376 review SHOULD-1): a ports_only fact says what the scan confirmed. fragile_hit's first pass reads the
confirmed ports only, so its words are "only TCP 80, 443 confirmed open" / "no TCP port confirmed open" (an unconfirmed
port seen there is left out, and quick never asks most ports: "no TCP port open" claimed more than the scan saw). The
second pass reads every port seen, unconfirmed ones included, and already says "(an unconfirmed port counts)": its words
stay "only TCP 80 open", never "confirmed". Client text: printer-maker, bmc-maker, embedded-unknown-maker."""
from pathlib import Path

from scanengine.rules import fragile_hit, load
from test_rules_fragile import CONFIG_RULES, dev

ON = {"macs": ["m"], "vendor": "Acme"}


def sig(sid):
    return next(s for s in load(CONFIG_RULES).fragile if s.id == sid).when


def test_confirmed_ports_only():
    when = {"on_link": True, "ports_only": [80, 443]}
    assert fragile_hit({**dev(ports=[443, 80]), **ON}, when) == "on the local network; only TCP 80, 443 confirmed open"


def test_no_confirmed_port():
    when = {"on_link": True, "ports_only": [80, 443]}
    assert fragile_hit({**dev(ports=[]), **ON}, when) == "on the local network; no TCP port confirmed open"


def test_an_unconfirmed_port_seen_does_not_make_the_confirmed_words_wrong():
    """443 seen but not confirmed: the first pass holds on 80 alone and says so; 443 is not claimed either way."""
    when = {"on_link": True, "ports_only": [80, 443]}
    got = fragile_hit({**dev(ports=[80], unconfirmed=[443]), **ON}, when)
    assert got == "on the local network; only TCP 80 confirmed open"


def test_the_second_pass_never_says_confirmed():
    """embedded-unknown-maker's ports_any needs a port: with 80 only unconfirmed, the first pass fails and the second
    (every port seen) holds. Its words name 80 as seen, with the suffix, never as confirmed."""
    when = {"on_link": True, "ports_only": [80, 443], "ports_any": [80, 443]}
    got = fragile_hit({**dev(ports=[], unconfirmed=[80]), **ON}, when)
    assert got == "on the local network; only TCP 80 open; TCP 80 open (an unconfirmed port counts)"
    assert "confirmed open" not in got


def test_the_real_printer_maker_row():
    when = sig("printer-maker")
    got = fragile_hit({**dev(ports=[443]), "macs": ["m"], "vendor": "HP Inc."}, when)
    assert got is not None and "only TCP 443 confirmed open" in got


def test_the_real_embedded_unknown_maker_row_on_an_unconfirmed_port():
    when = sig("embedded-unknown-maker")
    got = fragile_hit({**dev(ports=[], unconfirmed=[80]), **ON}, when)
    assert got is not None and got.endswith("(an unconfirmed port counts)") and "confirmed open" not in got
