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

from scanengine import report                                          # noqa: E402
from scanengine.report import build_context, render_annex, render_main  # noqa: E402
from scanengine.site import load_site                                  # noqa: E402

PC_WHY = "its network card was made by a maker of PC, laptop and server network cards"
PC = {"rule": "oui-pc-maker", "label": "PC, laptop or server", "why": PC_WHY, "source": "IEEE OUI registry (the MAC's maker)"}
PERSONAL = {"rule": "private-mac", "why": "it uses a private (randomised) MAC address, as phones and laptops do on Wi-Fi",
            "label": "Personal device (phone or laptop with a private Wi-Fi address) or a virtual machine",
            "source": "IEEE 802 locally administered bit"}
CAPTION = "Type read from the network card's maker or open ports, not confirmed"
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
    assert f"Partially identified: {CAPTION}. These devices are counted as unknown in What the devices are." in net


def test_no_guess_no_caption(tmp_path):
    page = render_main(ctx_of(tmp_path, devices(likely=None, personal=None, on_role=None)))
    assert CAPTION not in page and "Partially identified" not in page


def test_a_real_role_wins_over_any_guess(tmp_path):
    page = render_main(ctx_of(tmp_path, devices()))
    assert p6_row(page, "ADMIN")[2] == "workstation"
    assert annex_row(render_annex(ctx_of(tmp_path / "a", devices())), "192.0.2.9")[4] == "workstation"


def test_a_device_with_no_guess_reads_as_today(tmp_path):
    page = render_main(ctx_of(tmp_path, devices()))
    assert p6_row(page, "BARE13")[2] == "unknown"


@pytest.mark.parametrize("torn", [{"label": ""}, {"label": None, "why": "x"}, "PC", ["PC"], {"why": PC_WHY}])
def test_a_torn_guess_reads_as_no_guess(tmp_path, torn):
    page = render_main(ctx_of(tmp_path, devices(likely=torn, personal=None, on_role=None)))
    assert p6_row(page, "DESK11")[2] == "unknown" and CAPTION not in page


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
    assert annex_row(annex, "192.0.2.13")[4] == "unknown"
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
