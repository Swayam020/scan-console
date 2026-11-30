"""NEXT 168 r9 (pen 1 Dec, ahead of NEXT 308's network-device role): the client report's role words.

The p7 line for devices with no SIEM agent and no grouped role no longer says they are hosts with no role worth grouping, since
network equipment lands there once 308 puts it in OTHER_ROLES. RFC 5737 addresses only."""
import re

import pytest
import sys
from html import unescape
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import test_report_context as t                                       # noqa: E402
from scanengine.report import build_context, render_main              # noqa: E402
from scanengine.site import load_site                                  # noqa: E402

OTHER_LINE = "Other devices without an agent, listed one at a time:"


def text(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<style.*?</style>", " ", html, flags=re.S))).split())


def page(tmp_path):
    t.make_site(tmp_path)
    return render_main(build_context(t.plant(tmp_path), load_site(t.SITE, root=tmp_path), t.NOW))


def test_the_ungrouped_no_agent_line_says_other_devices(tmp_path):
    words = text(page(tmp_path))
    assert f"{OTHER_LINE} 192.0.2.7." in words
    assert "No role worth grouping" not in words and "these are hosts" not in words


# == role words (pen DECIDE-NIGHT-30N item 19, option A): every role reads in the console's words, display only ====================

from scanengine import earlier_roles, report, report_main                # noqa: E402

SITE_ROLE = "my-site-role"


def section(page_html: str, sid: str) -> str:
    m = re.search(rf'<section class="page" id="{sid}">(.*?)</section>', page_html, re.S)
    assert m, sid
    return m.group(1)


def roles_page(tmp_path, roles):
    t.make_site(tmp_path)
    ctx = build_context(t.plant(tmp_path), load_site(t.SITE, root=tmp_path), t.NOW)
    ctx["network"]["roles"] = [(r, 1) for r in roles]
    ctx["coverage"]["without_agent_by_role"] = {r: ["192.0.2.9"] for r in roles}
    return render_main(ctx)


def test_every_console_role_reads_in_the_consoles_words_on_p6_and_p7(tmp_path):
    roles = [*earlier_roles.ROLE_LABEL, SITE_ROLE]
    html = roles_page(tmp_path, roles)
    p6, p7 = text(section(html, "network")), text(section(html, "changes"))
    for role, label in earlier_roles.ROLE_LABEL.items():
        assert label in p6 and f"{label}: 192.0.2.9" in p7, role
    assert "My site role" in p6 and "My site role: 192.0.2.9" in p7
    for role in roles:
        if "-" in role:                                              # a raw id is never printed (a one-word id is its own word)
            assert role not in p6 and role not in p7, role


def test_unknown_still_reads_not_identified_yet():
    assert report_main.role_word("unknown") == report_main.NOT_IDENTIFIED


def test_the_words_are_display_only_the_counts_key_on_the_role_id(tmp_path):
    t.make_site(tmp_path)
    ctx = build_context(t.plant(tmp_path), load_site(t.SITE, root=tmp_path), t.NOW)
    assert all(r == r.lower() and " " not in r for r, _ in ctx["network"]["roles"])     # ids, never words, in the context


def _needs_308():
    if "network-device" not in earlier_roles.ROLE_LABEL:
        pytest.skip("NEXT 308 (network-device role) not on this base yet")


def test_network_device_reads_network_equipment(tmp_path):
    _needs_308()
    assert report_main.role_word("network-device") == "Network equipment"
    assert "Network equipment" in text(section(roles_page(tmp_path, ["network-device"]), "network"))


def test_network_device_is_listed_one_at_a_time_not_grouped():
    _needs_308()
    assert "network-device" in report.OTHER_ROLES


def test_no_report_figure_reads_the_server_roles():
    """308 drops network-device from likely_roles.SERVER_ROLES; the report counts no servers at all, so nothing there can count it."""
    root = Path(report.__file__).parent
    for p in [*root.glob("report*.py"), *root.glob("templates/report-*.html")]:
        assert "SERVER_ROLES" not in p.read_text(), p.name
