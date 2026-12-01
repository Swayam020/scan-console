"""Report role follow-ups (review next168-r9-f6f4c2f7; pen 1 Dec, DECIDE-NIGHT-30N item 20). RFC 5737 addresses only.

NIT-3: the p7 line drops "Other" when no role group stands before it. NIT-5: the coverage split reads roles.role (one reader of the
field). NIT-1: a site role whose words equal a console label reads "... (site role)". NIT-2: the console says a site role id as
words too, the same function on both sides (earlier_roles.label_of == feed.js roleWords), so report and console say one thing."""
import json
import re
import sys
from html import unescape
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import test_report_context as t                                       # noqa: E402
from test_l98_js_modules_parse import needs_node                      # noqa: E402
from scanengine import earlier_roles, report, report_main             # noqa: E402
from scanengine.report import build_context, render_main              # noqa: E402
from scanengine.site import load_site                                  # noqa: E402


def text(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<style.*?</style>", " ", html, flags=re.S))).split())


def ctx_of(tmp_path, devices=None):
    t.make_site(tmp_path)
    over = {"inventory.json": devices} if devices is not None else None
    return t.build_ctx(tmp_path, load_site(t.SITE, root=tmp_path), over=over) if over else \
        build_context(t.plant(tmp_path), load_site(t.SITE, root=tmp_path), t.NOW)


# --- NIT-3 ----------------------------------------------------------------------------------------------------------------------

def test_with_role_groups_the_line_says_other_devices(tmp_path):
    words = text(render_main(ctx_of(tmp_path)))
    assert "Other devices without an agent, listed one at a time: 192.0.2.7." in words


def test_with_no_role_group_the_line_says_devices(tmp_path):
    ctx = ctx_of(tmp_path)
    ctx["coverage"]["without_agent_by_role"] = {}
    words = text(render_main(ctx))
    assert "Devices without an agent, listed one at a time: 192.0.2.7." in words and "Other devices without" not in words


# --- NIT-5 ----------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [["switch"], 5, "", None, {"x": 1}])
def test_a_malformed_role_counts_as_unknown_in_the_coverage_split(bad):
    devices = [{"id": "192.0.2.40", "role": bad}, {"id": "192.0.2.41", "role": "linux"}]
    cov = report._coverage(devices, {"agents": {"checked": True}}, None, None)
    assert cov["without_agent_other"] == ["192.0.2.40"] and cov["without_agent_by_role"] == {"linux": ["192.0.2.41"]}


# --- NIT-1 ----------------------------------------------------------------------------------------------------------------------

def test_a_site_role_that_reads_like_a_console_role_says_site_role():
    assert earlier_roles.label_of("linux-server") == "Linux server (site role)"
    assert earlier_roles.label_of("linux") == "Linux server"
    assert earlier_roles.label_of("my-site-role") == "My site role"
    assert report_main.role_word("linux-server") == "Linux server (site role)"
    assert report_main.role_word("not-identified-yet") == "Not identified yet (site role)"     # SHOULD-1: never unknown's words


def test_two_rows_on_p6_are_told_apart(tmp_path):
    ctx = ctx_of(tmp_path)
    ctx["network"]["roles"] = [("linux", 2), ("linux-server", 1)]
    words = text(render_main(ctx))
    assert "Linux server 2" in words and "Linux server (site role) 1" in words


# --- NIT-2 ----------------------------------------------------------------------------------------------------------------------

IDS = ["linux", "linux-server", "my-site-role", "x_y", "network-device", "unknown", "Windows family (TTL guess)", "camera",
       "not-identified-yet", "not_identified_yet"]     # review 7307158a SHOULD-1: JS also holds unknown's label


@needs_node                       # review 7307158a NIT-C: a node that does not run is a failure (house rule), never a skip
def test_the_console_says_a_role_as_the_report_does():
    from test_uip_a3_one_stop_source_node import UI, _node
    out = _node(f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
(async () => {{ const f = await import({json.dumps((UI / "feed.js").as_uri())});
console.log(JSON.stringify({json.dumps(IDS)}.map(f.roleWords))); }})();""")
    assert out == [report_main.role_word(r) for r in IDS]


@needs_node
def test_the_consoles_device_row_says_the_role_that_way_too():
    """Mutant N6: the device view's role_label (what model.roleLabel shows on every page) goes through roleWords."""
    from test_uip_a3_one_stop_source_node import UI, _node
    ids = ["linux", "linux-server", "my-site-role", "network-device"]
    events = [{"type": "device", "id": f"192.0.2.{50 + i}", "t": 1, "record": {"id": f"192.0.2.{50 + i}", "role": r}}
              for i, r in enumerate(ids)]
    out = _node(f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
(async () => {{ const {{ createFeed }} = await import({json.dumps((UI / "feed.js").as_uri())});
const M = await import({json.dumps((UI / "model.js").as_uri())});
const f = createFeed({{ snapshot: {{ events: {json.dumps(events)} }} }});
console.log(JSON.stringify([...f.state.devices.values()].map((v) => M.roleLabel(v)))); }})();""")
    assert out == [report_main.role_word(r) for r in ids]
