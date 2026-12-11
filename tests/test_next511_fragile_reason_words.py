"""NEXT 511 (4 Dec scan check, D9): the fragile reason reads raw rule text in the report and on the
host page: "(on the local network; only TCP 80 confirmed open; TCP 80 open; network card maker 'X'
is not a known PC or server maker)" repeats the port and uses rule jargon "no confirmed TCP 135, 3389
open" (rules.py:524, report.py:672). Render from facts in plain words, each fact once.

Pen conditions: fragile_hit, the two-pass logic and every condition evaluation are byte-identical
to base (condition 1; tests/test_next511_decision_unchanged.py + tests/fixtures/
next511-base-decisions.json, 108 cases recorded on base 2c06c4ae, run on base and head). The plain
words are a render-time function of the recorded `why` (report.plain_fragile_reason), so runs
recorded before NEXT 511 read plainly too. The engine still writes its own rule text in run.json;
only the renderer is new (pen ruling 1).

Made-up data only (RFC 5737 addresses, made-up OUIs)."""
import pytest

import test_autofragile as ta
from scanengine import autofragile
from scanengine import report as report_mod
from scanengine.report import fragile_reason
from scanengine.scope import Net


def engine_why(tmp_path, key, ports, extra_only):
    """The real `why` autofragile.classify records for one made-up device (the engine's text
    builders, including both suffix forms); never hand-typed, so the stacked shapes are the
    shapes the engine really emits."""
    ip = "192.0.2.10"
    ta.write_run(tmp_path, [{"ip": ip, "mac": ta.mac_of(key) if key else "", "family": "unix-like"}],
                 {ip: ports})
    entry = autofragile.classify(tmp_path, ta.OUI, ta.SCOPE, ta.RULES, extra_only=extra_only).get(ip)
    assert entry is not None
    return entry["signature"], entry["why"]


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
    # stacked engine suffixes: both are stripped, in either order (r1 must-fix 1)
    ("on the local network; only TCP 443 open (an unconfirmed port counts) "
     "(judged without the extra-call ports 9443)",
     "on the local network; only TCP 443 open (an unconfirmed port counts) "
     "(judged without the extra-call ports 9443)"),
    ("on the local network; only TCP 443 open; TCP 443 open (an unconfirmed port counts) "
     "(judged without the extra-call ports 9443)",
     "on the local network; only TCP 443 open (an unconfirmed port counts) "
     "(judged without the extra-call ports 9443)"),
    # C2 (r2): stacked NodePort range suffixes - report._SUFFIXES must match the range form.
    # The second case has a duplicate "TCP 443 open" fact that plain_fragile_reason removes.
    # If the regex doesn't match the NodePort suffix, the algorithm fails to strip and restore
    # it properly, leaving the duplicate unprocessed.
    ("on the local network; only TCP 443 open (an unconfirmed port counts) "
     "(judged without the extra-call ports 6443 and 27 NodePorts in 30000-32767)",
     "on the local network; only TCP 443 open (an unconfirmed port counts) "
     "(judged without the extra-call ports 6443 and 27 NodePorts in 30000-32767)"),
    ("on the local network; only TCP 443 open; TCP 443 open (an unconfirmed port counts) "
     "(judged without the extra-call ports 5 NodePorts in 30000-32767)",
     "on the local network; only TCP 443 open (an unconfirmed port counts) "
     "(judged without the extra-call ports 5 NodePorts in 30000-32767)"),
    # Port facts that need deduplication after stripping a pure NodePort suffix (no regular ports)
    ("on the local network; only TCP 80 confirmed open; TCP 80 open "
     "(judged without the extra-call ports 2 NodePorts in 30000-32767)",
     "on the local network; only TCP 80 confirmed open "
     "(judged without the extra-call ports 2 NodePorts in 30000-32767)"),
    ("TCP 179 open; no confirmed TCP 6443, 10250, 2379, 2380 open "
     "(an unconfirmed port counts) (judged without the extra-call ports 6443)",
     "TCP 179 open; the port check did not confirm TCP 6443, 10250, 2379, 2380 open "
     "(an unconfirmed port counts) (judged without the extra-call ports 6443)"),
    ("TCP 179 open; no confirmed TCP 6443, 10250, 2379, 2380 open "
     "(judged without the extra-call ports 6443)",
     "TCP 179 open; the port check did not confirm TCP 6443, 10250, 2379, 2380 open "
     "(judged without the extra-call ports 6443)"),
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


@pytest.mark.parametrize("key, ports, extra_only, signature, plain", [
    # FIX 1's second pass and the extra-call suffix: the engine stacks both suffixes
    ("unlisted", [("u", 443), 9443], (9443,), "embedded-unknown-maker",
     "on the local network; only TCP 443 open; network card maker 'Unknown vendor' is not a known "
     "PC or server maker (an unconfirmed port counts) "
     "(judged without the extra-call ports 9443)"),
    ("unlisted", [443, 9443], (9443,), "embedded-unknown-maker",
     "on the local network; only TCP 443 confirmed open; network card maker 'Unknown vendor' is not "
     "a known PC or server maker (judged without the extra-call ports 9443)"),
    ("", [("u", 179), 6443], (6443,), "network-bgp",
     "TCP 179 open; the port check did not confirm TCP 6443, 10250, 2379, 2380 open "
     "(an unconfirmed port counts) (judged without the extra-call ports 6443)"),
    ("", [179, 6443], (6443,), "network-bgp",
     "TCP 179 open; the port check did not confirm TCP 6443, 10250, 2379, 2380 open "
     "(judged without the extra-call ports 6443)"),
], ids=["embedded-unconfirmed-extra", "embedded-confirmed-extra", "bgp-unconfirmed-extra",
        "bgp-confirmed-extra"])
def test_the_real_engines_stacked_suffixes_read_plainly(tmp_path, key, ports, extra_only, signature,
                                                          plain):
    """r1 must-fix 1: inputs come from autofragile.classify, not from this renderer's own idea of
    the engine's text. The stacked shape used to keep its suffix and its raw facts."""
    sig, why = engine_why(tmp_path, key, ports, extra_only)
    assert sig == signature
    assert why.endswith("(judged without the extra-call ports "
                         f"{', '.join(map(str, extra_only))})"), why
    assert plain_fragile_reason(why) == plain
    assert plain_fragile_reason(plain) == plain          # idempotent on the rendered text


def test_a_fallback_or_unknown_reason_is_kept_verbatim():
    """r1 minor 4: the renderer leaves a classifier failure's words alone, and feedview carries
    fallback text verbatim; neither is rule text."""
    for why in ("classification failed: AutoFragileError: no OUI table, and on-link hosts exist",
                "extra port call failed", "zz-maker"):
        assert plain_fragile_reason(why) == why


def test_the_host_page_reason_reads_plainly():
    nets = (Net("192.0.2.50/32"),)
    auto = {"192.0.2.30": {"signature": "embedded-unknown-maker",
                           "why": "on the local network; only TCP 80 confirmed open; TCP 80 open; "
                                  "network card maker 'Acme' is not a known PC or server maker"}}
    assert fragile_reason(auto, nets, ["192.0.2.30"]) == (
        "judged fragile by the scanner: embedded device (on the local network; "
        "only TCP 80 confirmed open; network card maker 'Acme' is not a known PC or server maker)")


def test_the_report_table_row_reads_plainly(tmp_path):
    """The one fragile table (NEXT 581: "Left alone on purpose" in Your network) reads the same plain why."""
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
