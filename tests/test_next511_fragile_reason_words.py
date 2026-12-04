"""NEXT 511 (4 Dec scan check, D9): the fragile reason reads raw rule text in the report and on the
host page: "(on the local network; only TCP 80 confirmed open; TCP 80 open; network card maker 'X'
is not a known PC or server maker)" repeats the port and uses rule jargon "no confirmed TCP 135, 3389
open" (rules.py:524, report.py:672). Render from facts in plain words, each fact once.

Pen conditions: fragile_hit, the two-pass logic and every condition evaluation are byte-identical
to base (condition 1; tests/test_next511_decision_unchanged.py + tests/fixtures/
next511-base-decisions.json, 108 cases recorded on base 2c06c4ae, run on base and head). The plain
words are a render-time function of the recorded `why` (report.plain_fragile_reason), so old runs
and old text read plainly too.

Made-up data only (RFC 5737 addresses, made-up OUIs)."""
import pytest

from scanengine import report as report_mod
from scanengine.report import fragile_reason
from scanengine.scope import Net


def plain_fragile_reason(why):
    """NEXT 511's renderer. On a base without it (the RED run) this fails per test, not at import,
    so the end-to-end pins below still run and show the old words."""
    fn = getattr(report_mod, "plain_fragile_reason", None)
    assert fn is not None, "plain_fragile_reason is not on this base"
    return fn(why)


@pytest.mark.parametrize("why, plain", [
    # D9's exact shape: repeated port gone, jargon gone, facts once
    ("on the local network; only TCP 80 confirmed open; TCP 80 open; "
     "network card maker 'Acme' is not a known PC or server maker",
     "on the local network; only TCP 80 confirmed open; "
     "network card maker 'Acme' is not a known PC or server maker"),
    # an old run: the pre-511 ports_none jargon, and a duplicated ports_any beside ports_only
    ("on the local network; network card maker 'Example Networks'; no confirmed TCP 135, 3389 open",
     "on the local network; network card maker 'Example Networks'; "
     "the port check did not confirm TCP 135, 3389 open"),
    ("TCP 179 open; no confirmed TCP 6443, 10250, 2379, 2380 open",
     "TCP 179 open; the port check did not confirm TCP 6443, 10250, 2379, 2380 open"),
    # an unconfirmed pass keeps its meaning, once
    ("TCP 179 open; no confirmed TCP 6443, 10250, 2379, 2380 open (an unconfirmed port counts)",
     "TCP 179 open; the port check did not confirm TCP 6443, 10250, 2379, 2380 open "
     "(an unconfirmed port counts)"),
    ("on the local network; only TCP 80 open; TCP 80 open (an unconfirmed port counts)",
     "on the local network; only TCP 80 open (an unconfirmed port counts)"),
    # extra-call suffixes stay, in order, after the facts
    ("on the local network; only TCP 443 open (an unconfirmed port counts) "
     "(judged without the extra-call ports 9443)",
     "on the local network; only TCP 443 open (an unconfirmed port counts) "
     "(judged without the extra-call ports 9443)"),
    # ports_all's plus form stays, and a no-port fact stays true
    ("TCP 902 + 443 open", "TCP 902 + 443 open"),
    ("on the local network; no TCP port confirmed open", "on the local network; no TCP port confirmed open"),
    # facts we do not know are kept as written, never dropped
    ("ping TTL family network-device", "ping TTL family network-device"),
    ("<i>zz</i>", "<i>zz</i>"),
    ("", ""),
    (None, ""),
])
def test_the_plain_renderer_reads_old_and_new_text(why, plain):
    assert plain_fragile_reason(why) == plain


def test_the_plain_renderer_is_idempotent():
    once = plain_fragile_reason(
        "on the local network; only TCP 80 confirmed open; TCP 80 open; "
        "network card maker 'Acme' is not a known PC or server maker")
    assert plain_fragile_reason(once) == once


def test_the_host_page_reason_reads_plainly():
    nets = (Net("192.0.2.50/32"),)
    auto = {"192.0.2.30": {"signature": "embedded-unknown-maker",
                           "why": "on the local network; only TCP 80 confirmed open; TCP 80 open; "
                                  "network card maker 'Acme' is not a known PC or server maker"}}
    assert fragile_reason(auto, nets, ["192.0.2.30"]) == (
        "judged fragile by the scanner: embedded device (on the local network; "
        "only TCP 80 confirmed open; network card maker 'Acme' is not a known PC or server maker)")


def test_the_report_table_row_reads_plainly(tmp_path):
    """auto_rows is section 7's "Treated as fragile automatically" table (report-main.html)."""
    from test_report_auto_fragile import build
    auto = {"192.0.2.9": {"signature": "embedded-unknown-maker",
                          "why": "on the local network; only TCP 80 confirmed open; TCP 80 open; "
                                 "network card maker 'Acme' is not a known PC or server maker"}}
    ctx, page = build(tmp_path, auto=auto)
    row = ctx["method"]["auto_fragile"]["rows"][0]
    assert row["why"] == ("on the local network; only TCP 80 confirmed open; "
                          "network card maker 'Acme' is not a known PC or server maker")
    assert row["raw_why"] is None                       # not a fallback: no raw copy kept
    assert "only TCP 80 confirmed open; TCP 80 open" not in page
    assert "no confirmed TCP" not in page
