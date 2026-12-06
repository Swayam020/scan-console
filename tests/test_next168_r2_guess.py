"""NEXT 168 R2 (NEXT 270 in the report, with the NEXT 299 words; Swayam LIKELY-IN-REPORT-30N "Yes, client report"; pen 1 Dec
00:14, DECIDE-NIGHT-30N 8/8b): a device no role rule named, that config/likely-roles.yml gave a likely role, shows on p6 and Annex A
under "Partially identified" with a plain short name (the console's GUESS_NAMES, singular) and its reason, and the page's one
caption says what such a type is. No "Likely", no "?", no rule id, no source. A real role is unchanged; a device with no guess reads
as today. Every count reads roles.role, so a guessed device stays an unknown one. One switch (report.SHOW_LIKELY_ON_MAIN): off,
the main report is byte-identical to the same run without role_likely.

Fixture addresses are RFC 5737 only."""
import re
import sys
from html import unescape
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parent))
import test_report_context as t                                       # noqa: E402

from scanengine import report, report_main                             # noqa: E402
from scanengine.report import build_context, render_annex, render_main  # noqa: E402
from scanengine.site import load_site                                  # noqa: E402

PC_WHY = "its network card was made by a maker of PC, laptop and server network cards"
PC = {"rule": "oui-pc-maker", "label": "PC, laptop or server", "why": PC_WHY, "source": "IEEE OUI registry (the MAC's maker)"}
PERSONAL = {"rule": "private-mac", "why": "it uses a private (randomised) MAC address, as phones and laptops do on Wi-Fi",
            "label": "Personal device (phone or laptop with a private Wi-Fi address) or a virtual machine",
            "source": "IEEE 802 locally administered bit"}
CAPTION = "Type read from the network card's maker, its open ports or an earlier scan, not confirmed"   # pen 13.2 (302c)
TABLE = Path(report.__file__).parent.parent / "config" / "likely-roles.yml"


def text(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


def section(page: str, sid: str) -> str:
    m = re.search(rf'<section class="page" id="{sid}">(.*?)</section>', page, re.S)
    assert m, sid
    return m.group(1)


def devices(likely: dict | None = PC, personal: dict | None = PERSONAL, on_role: dict | None = PC) -> list[dict]:
    guessed = t.device("192.0.2.11", macs=["aa:00:00:00:00:11"], netbios="DESK11")
    phone = t.device("192.0.2.12", macs=["da:00:00:00:00:12"], netbios="PHONE12")
    bare = t.device("192.0.2.13", macs=["aa:00:00:00:00:13"], netbios="BARE13")
    named = dict(t.WORKSTATION)
    for d, lk in ((guessed, likely), (phone, personal), (named, on_role)):
        if lk is not None:
            d["role_likely"] = lk
    return [t.AGENTED, t.CAMERA, named, guessed, phone, bare]


def ctx_of(tmp_path, devs):
    t.make_site(tmp_path)
    run = t.plant(tmp_path, artefacts=t.run_files({"inventory.json": devs}))
    return build_context(run, load_site(t.SITE, root=tmp_path), t.NOW)


def p6_row(page: str, name: str) -> list[str]:
    for row in re.findall(r"<tr>(.*?)</tr>", section(page, "network"), re.S):
        if f"<b>{name}</b>" in row:
            return [text(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]
    raise AssertionError(name)


def annex_row(annex: str, ip: str) -> list[str]:
    for row in re.findall(r"<tr>(.*?)</tr>", annex, re.S):
        if row.startswith(f'<td class="mono">{ip}</td>'):
            return [text(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]
    raise AssertionError(ip)


def test_a_guessed_device_reads_partially_identified_with_its_short_name_and_why_on_p6(tmp_path):
    page = render_main(ctx_of(tmp_path, devices()))
    cell = p6_row(page, "DESK11")[2]
    assert cell == f"Partially identified PC, laptop or server {PC_WHY}"
    assert p6_row(page, "PHONE12")[2].startswith("Partially identified Personal device it uses a private")


def test_the_main_report_says_no_likely_no_question_mark_no_rule_and_no_source(tmp_path):
    page = render_main(ctx_of(tmp_path, devices()))
    net = text(section(page, "network"))
    assert "Likely" not in net and "likely" not in net and "?" not in net
    assert "<i>" not in section(page, "network") and "<em>" not in section(page, "network")
    for raw in ("oui-pc-maker", "private-mac", "IEEE", "(phone or laptop", "virtual machine"):
        assert raw not in text(page), raw


def test_the_caption_shows_once_on_p6_and_says_the_guess_is_counted_unknown(tmp_path):
    net = text(section(render_main(ctx_of(tmp_path, devices())), "network"))
    assert net.count(CAPTION) == 1
    assert f"Partially identified: {CAPTION}. These devices are counted as Not identified yet in What the devices are." in net


def test_no_guess_no_caption(tmp_path):
    page = render_main(ctx_of(tmp_path, devices(likely=None, personal=None, on_role=None)))
    assert CAPTION not in page and "Partially identified" not in page


def test_a_real_role_wins_over_any_guess(tmp_path):
    page = render_main(ctx_of(tmp_path, devices()))
    assert p6_row(page, "ADMIN")[2] == "Workstation"            # r9 (pen 19 A): a role id in the console's words
    assert annex_row(render_annex(ctx_of(tmp_path / "a", devices())), "192.0.2.9")[4] == "Workstation"


def test_a_device_with_no_guess_reads_as_today(tmp_path):
    page = render_main(ctx_of(tmp_path, devices()))
    assert p6_row(page, "BARE13")[2] == "Not identified yet"


@pytest.mark.parametrize("torn", [{"label": ""}, {"label": None, "why": "x"}, "PC", ["PC"], {"why": PC_WHY}])
def test_a_torn_guess_reads_as_no_guess(tmp_path, torn):
    page = render_main(ctx_of(tmp_path, devices(likely=torn, personal=None, on_role=None)))
    assert p6_row(page, "DESK11")[2] == "Not identified yet" and CAPTION not in page


def test_counts_and_kpis_are_those_of_the_same_run_without_a_guess(tmp_path):
    with_g = ctx_of(tmp_path / "g", devices())
    without = ctx_of(tmp_path / "n", devices(likely=None, personal=None, on_role=None))
    assert with_g["network"]["roles"] == without["network"]["roles"]
    assert ("unknown", 3) in with_g["network"]["roles"]
    assert with_g["kpis"] == without["kpis"]
    assert with_g["glance"] == without["glance"]
    g, n = render_main(with_g), render_main(without)
    assert re.search(r"<h3>What the devices are</h3>.*?</div></div>", g, re.S).group(0) \
        == re.search(r"<h3>What the devices are</h3>.*?</div></div>", n, re.S).group(0)


def test_the_switch_off_gives_the_main_report_of_the_run_without_a_guess(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "SHOW_LIKELY_ON_MAIN", False)
    a = render_main(ctx_of(tmp_path / "g", devices()))
    b = render_main(ctx_of(tmp_path / "n", devices(likely=None, personal=None, on_role=None)))
    strip = lambda s: re.sub(r"\d{8}_\d{6}|" + re.escape(str(tmp_path)) + r"/[gn]", "X", s)   # noqa: E731
    assert strip(a) == strip(b)


def test_the_switch_is_on(tmp_path):
    assert report.SHOW_LIKELY_ON_MAIN is True                      # LIKELY-IN-REPORT-30N


def test_annex_a_shows_the_guess_and_its_why_with_the_caption_once(tmp_path):
    annex = render_annex(ctx_of(tmp_path, devices()))
    assert annex_row(annex, "192.0.2.11")[4] == f"Partially identified PC, laptop or server {PC_WHY}"
    assert annex_row(annex, "192.0.2.13")[4] == "Not identified yet"
    a = re.search(r'<section[^>]*id="annex-a".*?</section>', annex, re.S).group(0)
    assert text(a).count(CAPTION) == 1


def test_the_annex_shows_the_guess_with_the_switch_off(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "SHOW_LIKELY_ON_MAIN", False)
    annex = render_annex(ctx_of(tmp_path, devices()))
    assert annex_row(annex, "192.0.2.11")[4] == f"Partially identified PC, laptop or server {PC_WHY}"


def test_hostile_guess_text_is_escaped(tmp_path):
    hostile = {**PC, "label": "<script>x</script>", "why": "<img src=x onerror=1>"}
    page = render_main(ctx_of(tmp_path, devices(likely=hostile, personal=None, on_role=None)))
    assert "<script>x" not in page and "<img src=x" not in page


def test_every_table_label_has_a_plain_short_name():
    """The table's labels (config/likely-roles.yml) each give a name with no bracket, no "?" and no "Likely"."""
    labels = [r["label"] for r in yaml.safe_load(TABLE.read_text(encoding="utf-8"))["likely"]]
    assert labels
    for label in labels:
        name = report.guess_one(label)
        assert name and "(" not in name and ")" not in name and "?" not in name and "ikely" not in name, label
    assert report.guess_one(PERSONAL["label"]) == "Personal device"
    assert report.guess_one("Network equipment or IP phone (switch, router, access point or desk phone)") == "Network gear"
    assert report.guess_one("Apple device (Mac, iPhone, iPad, Apple TV, HomePod or Watch)") == "Apple device"
    assert report.guess_one("Phone or TV") == "Phone or TV"
    assert report.guess_one("Google Cast device (Chromecast, TV or speaker)") == "Google Cast device"


def test_the_words_are_the_consoles():
    """Twin of next299's app/static/ui/model.js GUESS_NAMES (singular) and GUESS_CAPTION: change both together (tell ui-4)."""
    assert report.GUESS_CAPTION == CAPTION
    assert report.GUESS_HEADING == "Partially identified"
    assert [(p, one) for p, _, one in report.GUESS_NAMES] == [
        ("Personal device", "Personal device"), ("PC, laptop or server", "PC, laptop or server"),
        ("Network equipment", "Network gear"), ("Apple device", "Apple device"), ("Phone or TV", "Phone or TV")]


@pytest.mark.parametrize("errs,shown", [(["a: x"], "1 entry of the device type table could not be read"),
                                         ([f"e{i}" for i in range(25)], "25 entries of the device type table could not be read"),
                                         ("not a list", None), ([3, None], None)])
def test_refused_table_entries_are_a_count_on_main_and_listed_capped_in_the_annex(tmp_path, errs, shown):
    t.make_site(tmp_path)
    fs = {"findings": t.FINDINGS, "rule_errors": [], "likely_role_errors": errs}
    ctx = build_context(t.plant(tmp_path, artefacts=t.run_files({"inventory.json": devices(), "findings.json": fs})),
                        load_site(t.SITE, root=tmp_path), t.NOW)
    main = text(section(render_main(ctx), "network"))
    annex = text(re.search(r'<section[^>]*id="annex-a".*?</section>', render_annex(ctx), re.S).group(0))
    if shown is None:
        assert "device type table" not in main and "device type table" not in annex
        return
    assert shown in main and "a: x" not in main and "e24" not in main
    if len(errs) > 20:
        assert "e19" in annex and "e20" not in annex and "… and 5 more" in annex
    else:
        assert "a: x" in annex


def test_the_switch_off_says_nothing_of_the_table_on_main(tmp_path, monkeypatch):
    """Off, main says nothing of guesses at all, refused table entries included (the annex still lists them)."""
    monkeypatch.setattr(report, "SHOW_LIKELY_ON_MAIN", False)
    t.make_site(tmp_path)
    fs = {"findings": t.FINDINGS, "rule_errors": [], "likely_role_errors": ["a: x"]}
    ctx = build_context(t.plant(tmp_path, artefacts=t.run_files({"inventory.json": devices(), "findings.json": fs})),
                        load_site(t.SITE, root=tmp_path), t.NOW)
    assert "device type table" not in render_main(ctx) and "a: x" in text(render_annex(ctx))


def test_a_hostile_label_costs_linear_time():
    """r2c (review e173e520 MINOR-1): 32,000 "(" or spaces took seconds; the label is cut before any pattern reads it."""
    import time
    for label in ("(" * 32000, " " * 32000, "a (" * 20000, "(" * 16000 + ")" * 16000):
        start = time.thread_time()                  # NEXT 326: thread CPU, not the wall clock
        for _ in range(20):
            report.guess_one(label)
        assert time.thread_time() - start < 0.5, label[:10]
    assert report.guess_one("Google Cast device (Chromecast, TV or speaker)") == "Google Cast device"
    assert report.guess_one("Windows (a) computer (b)") == "Windows computer"


def test_refused_entries_are_listed_in_the_annex_when_the_inventory_is_empty(tmp_path):
    """r2c (MINOR-2): main points to Appendix A, so Appendix A lists the entries with no device too."""
    t.make_site(tmp_path)
    fs = {"findings": [], "rule_errors": [], "likely_role_errors": ["likely-roles.yml entry 3: no label"]}
    ctx = build_context(t.plant(tmp_path, artefacts=t.run_files({"inventory.json": [], "findings.json": fs})),
                        load_site(t.SITE, root=tmp_path), t.NOW)
    assert "1 entry of the device type table could not be read" in text(section(render_main(ctx), "network"))
    a = text(re.search(r'<section[^>]*id="annex-a".*?</section>', render_annex(ctx), re.S).group(0))
    assert "this run's inventory is empty" in a and "likely-roles.yml entry 3: no label" in a


@pytest.mark.parametrize("err", ["likely-roles.yml: not valid YAML (ScannerError); no likely roles",
                                 "likely-roles.yml: no `likely:` list; no likely roles"])
def test_a_whole_table_refused_says_so_not_one_entry(tmp_path, err):
    """r2c (NIT-2): likely_roles.load's two whole-file reasons read as the table, not as "1 entry"."""
    t.make_site(tmp_path)
    fs = {"findings": t.FINDINGS, "rule_errors": [], "likely_role_errors": [err]}
    ctx = build_context(t.plant(tmp_path, artefacts=t.run_files({"inventory.json": devices(None, None, None),
                                                                 "findings.json": fs})), load_site(t.SITE, root=tmp_path), t.NOW)
    net = text(section(render_main(ctx), "network"))
    assert "The device type table could not be read, so no device shows a type read from it" in net
    assert "1 entry" not in net and "ScannerError" not in net and "likely-roles" not in net


def test_the_whole_table_reasons_are_the_loaders():
    src = (Path(report.__file__).parent / "likely_roles.py").read_text(encoding="utf-8")
    assert src.count('; no likely roles"]') == 2


def test_a_long_label_is_cut_before_it_is_read():
    assert len(report.guess_one("x" * 500)) == report_main.GUESS_LABEL_MAX


@pytest.mark.parametrize("err", ["likely-roles.yml: no `likely:` list; no likely roles", "likely-roles.yml entry 2: no label"])
def test_the_switch_off_says_nothing_of_a_refused_table_on_main(tmp_path, monkeypatch, err):
    monkeypatch.setattr(report, "SHOW_LIKELY_ON_MAIN", False)
    t.make_site(tmp_path)
    fs = {"findings": t.FINDINGS, "rule_errors": [], "likely_role_errors": [err]}
    ctx = build_context(t.plant(tmp_path, artefacts=t.run_files({"inventory.json": devices(), "findings.json": fs})),
                        load_site(t.SITE, root=tmp_path), t.NOW)
    assert "device type table" not in render_main(ctx)


def test_a_per_entry_reason_ending_like_the_whole_table_is_one_entry(tmp_path):
    """r2d (review 929f7620 NIT-A): a `when` key named "zz; no likely roles" ends a per-entry reason the same way."""
    t.make_site(tmp_path)
    spoof = "likely-roles.yml entry 2: unknown condition(s): zz; no likely roles"
    fs = {"findings": t.FINDINGS, "rule_errors": [], "likely_role_errors": [spoof]}
    ctx = build_context(t.plant(tmp_path, artefacts=t.run_files({"inventory.json": devices(), "findings.json": fs})),
                        load_site(t.SITE, root=tmp_path), t.NOW)
    net = text(section(render_main(ctx), "network"))
    assert "1 entry of the device type table could not be read" in net and "no device shows a type" not in net


def test_nested_and_multiline_brackets():
    """r2d (NIT-B): the innermost bracket goes; a bracket over two lines goes whole."""
    assert report.guess_one("Printer (HP (LaserJet) series)") == "Printer (HP series)"
    assert report.guess_one("NAS (a\nb)") == "NAS"


# ---- pen 1 Dec (DECIDE-NIGHT-30N 13): the console's words, and the twin that cannot drift ---------------------------------

def test_a_device_no_rule_named_reads_not_identified_yet(tmp_path):
    """13.1: "unknown" prints as "Not identified yet" (p6 cell, What the devices are, p7's no-agent list, Annex A); the key and
    every count stay roles.UNKNOWN."""
    ctx = ctx_of(tmp_path, devices(None, None, None))
    page = render_main(ctx)
    net = section(page, "network")
    assert p6_row(page, "BARE13")[2] == "Not identified yet"
    # NEXT 496: the total, then one count per reason
    assert re.search(r"<div>Not identified yet</div><div class=\"mono\">3</div>", net)
    assert re.search(r"<div>no open ports</div><div class=\"mono\">3</div>", net)
    assert not re.search(r"<td>unknown</td>|<div>unknown</div>", page)
    assert ("unknown", 3) in ctx["network"]["roles"]
    assert "unknown" not in ctx["coverage"]["without_agent_by_role"]     # OTHER_ROLES lists these host by host, never by role
    assert annex_row(render_annex(ctx), "192.0.2.13")[4] == "Not identified yet"


def test_a_ttl_hint_and_a_real_role_print_as_they_are():
    assert report_main.role_word("workstation") == "Workstation"     # r9 (pen 19 A)
    assert report_main.role_word("Windows family (TTL guess)") == "Windows family (TTL guess)"
    assert report_main.role_word("unknown") == "Not identified yet"


MODEL_JS = Path(report.__file__).parent.parent / "app" / "static" / "ui" / "model.js"


def test_the_caption_twin_equals_the_consoles():
    """13.2: report_main.GUESS_CAPTION is model.js's GUESS_CAPTION, read from the JS file. This branch's base predates NEXT 299
    (model.js has no GUESS_CAPTION yet): skipped until the base holds it (R8 / the merge with main runs it)."""
    src = MODEL_JS.read_text(encoding="utf-8")
    if "GUESS_CAPTION" not in src:
        pytest.skip("base predates NEXT 299: model.js has no GUESS_CAPTION yet (runs once 299 is on this branch)")
    m = re.search(r"""export const GUESS_CAPTION = (["'])(.*?)\1;""", src)
    assert m, "GUESS_CAPTION's shape in model.js changed: read it again here"
    assert report.GUESS_CAPTION == m.group(2).replace("\\'", "'")
    names = re.findall(r"\[/\^([^/]+)/, '([^']+)', '([^']+)'\]", src)
    assert [(p, one) for p, _, one in names] == [(p, one) for p, _, one in report.GUESS_NAMES]


def test_the_loaders_whole_table_reasons_match_the_report(tmp_path):
    """r2d review (not graded): likely_roles.load's real output for a broken and a list-less table reads as the whole table."""
    from scanengine import likely_roles
    from scanengine.report import _WHOLE_TABLE
    (tmp_path / "bad.yml").write_text("likely: [\n", encoding="utf-8")
    (tmp_path / "nolist.yml").write_text("other: 1\n", encoding="utf-8")
    (tmp_path / "entry.yml").write_text("likely:\n  - id: x\n    label: X\n", encoding="utf-8")
    for name in ("bad.yml", "nolist.yml"):
        rules, errs = likely_roles.load(tmp_path / name)
        assert not rules and len(errs) == 1 and _WHOLE_TABLE.fullmatch(errs[0]), (name, errs)
    _, errs = likely_roles.load(tmp_path / "entry.yml")
    assert errs and not any(_WHOLE_TABLE.fullmatch(e) for e in errs)


def test_a_ttl_hint_prints_through_the_page_as_it_is(tmp_path):
    """Review 455c096e NIT-4: the registered filter passes a TTL hint (role_or_guess) unchanged on Annex A."""
    hinted = {**t.device("192.0.2.14", macs=["aa:00:00:00:00:14"], netbios="TTL14"), "os_family_guess": "windows"}
    annex = render_annex(ctx_of(tmp_path, [*devices(None, None, None), hinted]))
    assert annex_row(annex, "192.0.2.14")[4] == "Windows family (TTL guess)"
