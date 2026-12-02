"""NEXT 343 T12: scanengine/tierfilter.py, the tier template filter and the guard's per-run allowlist (spec v6 §2.3 as
changed by v6.1 §D.1, §D.4, §G). Fixture templates only: the two PAN-OS templates under tests/fixtures/next343-t12 are
byte copies of the pinned tree's; every other template here is made up. No network, no scan."""
from __future__ import annotations

import hashlib
import os
import stat
import time
import types
from pathlib import Path

import pytest
import yaml

from scanengine import template_safety, tierfilter as tf
from scanengine.tierfilter import TierListError

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "next343-t12"
LIST = ROOT / "config" / "tier-templates.txt"
NOTES = ROOT / "config" / "tier-templates-notes.txt"
PINNED_TREE = Path("/root/nuclei-templates")
R0108 = "http/cves/2025/CVE-2025-0108.yaml"
R0012 = "http/cves/2024/CVE-2024-0012.yaml"
SHA0108 = "dc4dd01a34c109802eb213b8c6cb013f6d0954d7575dd9740bb92ca6e608e444"
SHA0012 = "0c96f2ca2d0a003b2e9557530a67bbd115c96241e8ff83cec513a50cc0ecb3dd"
NOTE = tf.FIVE + ". Seen: one GET of /status; the matcher needs the product name in the title and 200"


@pytest.fixture(autouse=True)
def tables(monkeypatch, request):
    """tiers.py's maker and product tables (they move there at T6 r1): a stand-in naming the vendors the tests use. A test
    named *_real_tables gets tiers.py as it is (r0 SHOULD-2)."""
    from scanengine import tiers
    if request.function.__name__.endswith("_real_tables"):
        return
    monkeypatch.setattr(tiers, "MAKER_VENDORS", {"palo alto networks": maker_row(frozenset({"paloaltonetworks"})),
                                                 "example maker": maker_row(frozenset({"examplevendor"}))},
                        raising=False)
    monkeypatch.setattr(tiers, "PRODUCTS", {"net-example": types.SimpleNamespace(
        cls="network", pairs=frozenset({("exampleproduct-vendor", "router")}))}, raising=False)


class maker_row(tuple):
    """T6 r1's shape (3dd40b9a tiers.Maker): a tuple (class, vendors, by_vendor) read by field; iterating it yields the
    class string and the flag, never vendor names."""
    __slots__ = ()
    cls = property(lambda self: self[0])
    vendors = property(lambda self: self[1])
    by_vendor = property(lambda self: self[2])

    def __new__(klass, vendors, cls="network", by_vendor=True):
        return tuple.__new__(klass, (cls, vendors, by_vendor))


def doc_text(*, tid="CVE-2099-0001", tags="cve,kev,examplevendor", severity="critical", vendor="examplevendor",
             block=None, top="") -> str:
    block = block if block is not None else (
        "  - method: GET\n"
        "    path:\n"
        "      - \"{{BaseURL}}/status\"\n"
        "    matchers:\n"
        "      - type: word\n"
        "        words:\n"
        "          - \"Example\"\n")
    return (f"id: {tid}\n"
            "info:\n"
            "  name: Example\n"
            "  author: test\n"
            f"  severity: {severity}\n"
            "  metadata:\n"
            f"    vendor: {vendor}\n"
            "    product: router\n"
            f"  tags: {tags}\n"
            f"{top}"
            "http:\n"
            f"{block}")


def check(text: str) -> str | None:
    raw = text.encode()
    return tf.passes(tf.strict_load(raw), raw)


def tree_with(tmp_path, files: dict[str, str | bytes]) -> Path:
    tree = tmp_path / "tree"
    for rel, body in files.items():
        p = tree / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body if isinstance(body, bytes) else body.encode())
    return tree


def lists_for(tmp_path, tree: Path, rels, note=NOTE) -> tuple[Path, Path]:
    rows = [(hashlib.sha256((tree / r).read_bytes()).hexdigest(), r) for r in sorted(rels, key=str.encode)]
    lp, np_ = tmp_path / "list.txt", tmp_path / "notes.txt"
    lp.write_text("".join(f"{s}  {r}\n" for s, r in rows))
    np_.write_text("".join(f"{s}  {r}  {note}\n" for s, r in rows))
    return lp, np_


def fresh(tmp_path, name="dest") -> Path:
    d = tmp_path / name
    d.mkdir(mode=0o700)
    os.chmod(d, 0o700)
    return d


def build(tmp_path, files, rels=None, note=NOTE):
    tree = tree_with(tmp_path, files)
    lp, np_ = lists_for(tmp_path, tree, rels if rels is not None else list(files), note)
    return tf.build_allowlist(lp, np_, tree, fresh(tmp_path))


GOOD = "http/cves/2099/CVE-2099-0001.yaml"


# --- the pins: the office firewall's CVE and the §G raw GET --------------------------------------------------------

def test_cve_2025_0108_passes_and_is_not_cut():
    raw = (FIX / R0108).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA0108
    doc = tf.strict_load(raw)
    assert tf.passes(doc, raw) is None
    assert tf.cut_reason(doc) is None
    e = tf.entry(R0108, raw, doc)
    assert (e.template_id, e.severity, e.kev, e.vendor, e.product) == (
        "CVE-2025-0108", "critical", True, "paloaltonetworks", "pan-os")
    assert tf.in_scope(e, tf.scope_vendors())


def test_cve_2024_0012_passes_only_through_the_raw_allow_list(monkeypatch):
    raw = (FIX / R0012).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA0012
    doc = tf.strict_load(raw)
    assert tf.passes(doc, raw) is None
    assert tf.cut_reason(doc) is None
    monkeypatch.setattr(tf, "RAW_ALLOWED", {})
    assert tf.passes(doc, raw) == "raw"


def test_the_raw_allow_list_is_cve_2024_0012_alone_with_its_pinned_request():
    assert tf.RAW_ALLOWED == {("CVE-2024-0012", SHA0012):
                              "GET /php/ztp_gate.php/.js.map HTTP/1.1\nHost: {{Hostname}}\nX-PAN-AUTHCHECK: off\n"}


@pytest.mark.skipif(not PINNED_TREE.is_dir(), reason="the pinned templates tree is not on this machine")
def test_the_fixtures_are_the_pinned_tree_s_bytes():
    for rel in (R0108, R0012):
        assert (FIX / rel).read_bytes() == (PINNED_TREE / rel).read_bytes()


def test_the_shipped_list_builds_from_the_pinned_files(tmp_path):
    out = tf.build_allowlist(LIST, NOTES, FIX, fresh(tmp_path))
    assert [(e.path, e.sha256, e.template_id) for e in out] == [
        (R0012, SHA0012, "CVE-2024-0012"), (R0108, SHA0108, "CVE-2025-0108")]
    assert all(e.kev and e.severity == "critical" and e.vendor == "paloaltonetworks" for e in out)
    assert isinstance(out, tuple) and all(isinstance(e.tags, frozenset) for e in out)
    for e in out:
        copy = tmp_path / "dest" / e.path
        assert copy.read_bytes() == (FIX / e.path).read_bytes()
        assert stat.S_IMODE(copy.stat().st_mode) == 0o600
        assert tf.vet(e, tmp_path / "dest")


def test_the_shipped_list_is_what_the_scan_of_the_fixture_tree_finds():
    assert tf.parse_list(LIST.read_text()) == tf.scan_tree(FIX, tf.scope_vendors())


def test_cve_2022_0342_is_dropped_by_the_row_read():
    """T12 row read [J]: it fetches startup-config.conf through export-cgi; the proof is the config handed over."""
    assert "CVE-2022-0342" in tf.CUT_IDS


# --- D.4: the 26 seeded ids and the 17 tags, each dropped ------------------------------------------------------------

SEEDED = ["CVE-2018-13379", "CVE-2019-11510", "CVE-2017-5521", "CVE-2024-5910", "CVE-2020-25078", "CVE-2019-1653",
          "CVE-2001-0537", "CVE-2022-22954", "CVE-2021-22054", "CVE-2024-3273", "CVE-2021-21315", "CVE-2022-33891",
          "CVE-2022-24990", "CVE-2017-7921", "CVE-2017-12542", "CVE-2023-35078", "CVE-2023-35082", "CVE-2021-20021",
          "CVE-2019-12583", "CVE-2014-2321", "CVE-2024-7332", "CVE-2017-7925", "CVE-2018-0127", "CVE-2019-19822",
          "CVE-2020-3187", "CVE-2021-33221"]
TAGS = ["lfi", "lfr", "traversal", "ssti", "ssrf", "rce", "injection", "exposure", "default-login", "backdoor",
        "disclosure", "information-disclosure", "leak", "debug", "config", "unauth", "intrusive"]


def test_the_cut_lists_are_the_spec_s():
    assert len(SEEDED) == 26 and set(SEEDED) <= tf.CUT_IDS and tf.CUT_IDS - set(SEEDED) == {"CVE-2022-0342"}
    assert tf.CUT_TAGS == frozenset(TAGS) and len(TAGS) == 17


@pytest.mark.parametrize("tid", SEEDED + ["CVE-2022-0342"])
def test_each_reviewed_id_is_refused(tmp_path, tid):
    text = doc_text(tid=tid)
    assert check(text) is None
    assert tf.cut_reason(tf.strict_load(text.encode())) == f"id {tid}"
    with pytest.raises(TierListError, match="not a tier template"):
        build(tmp_path, {GOOD: text})


@pytest.mark.parametrize("tag", TAGS)
def test_each_cut_tag_is_refused(tmp_path, tag):
    text = doc_text(tags=f"cve,kev,{tag.upper()} ")      # tags are read lowercased and stripped
    assert tf.cut_reason(tf.strict_load(text.encode())) == f"tag {tag}"
    with pytest.raises(TierListError, match="not a tier template"):
        build(tmp_path, {GOOD: text})


def test_a_tag_list_in_yaml_list_form_is_cut_too():
    assert tf.cut_reason({"id": "x", "info": {"tags": ["cve", "rce"]}}) == "tag rce"


# --- §2.3: every rule names itself ------------------------------------------------------------------------------------

def blk(lines: str) -> str:
    return lines


GET_STATUS = "  - method: GET\n    path:\n      - \"{{BaseURL}}/status\"\n"
MATCH = "    matchers:\n      - type: status\n        status:\n          - 200\n"


@pytest.mark.parametrize("text, rule", [
    ("- a\n- b\n", "yaml"),
    ("id: ''\nhttp: []\n", "yaml"),
    (doc_text(top="flow: http(1)\n"), "keys"),
    (doc_text(top="code: []\n"), "keys"),
    (doc_text(top="javascript: []\n"), "keys"),
    (doc_text(top="headless: []\n"), "keys"),
    (doc_text(top="self-contained: true\n"), "keys"),
    (doc_text(top="tcp: []\n"), "keys"),
    (doc_text(block=GET_STATUS + "    matchers:\n      - type: word\n        part: interactsh_protocol\n"
                     "        words:\n          - dns\n"), "oast"),
    (doc_text(block=GET_STATUS + MATCH + GET_STATUS + MATCH), "blocks"),
    (doc_text(block="  []\n"), "blocks"),
    (doc_text(block=GET_STATUS + "    body: x=1\n" + MATCH), "block-keys"),
    (doc_text(block=GET_STATUS + "    unsafe: true\n" + MATCH), "block-keys"),
    (doc_text(block=GET_STATUS + "    payloads:\n      a:\n        - 1\n" + MATCH), "block-keys"),
    (doc_text(block=GET_STATUS + "    attack: batteringram\n" + MATCH), "block-keys"),
    (doc_text(block=GET_STATUS + "    fuzzing: []\n" + MATCH), "block-keys"),
    (doc_text(block=GET_STATUS + "    redirects: true\n" + MATCH), "block-keys"),
    (doc_text(block=GET_STATUS + "    host-redirects: true\n" + MATCH), "block-keys"),
    (doc_text(block=GET_STATUS + "    max-redirects: 3\n" + MATCH), "block-keys"),
    (doc_text(block=GET_STATUS + "    max-size: 100\n" + MATCH), "block-keys"),
    (doc_text(block=GET_STATUS + "    cookie-reuse: true\n" + MATCH), "block-keys"),
    (doc_text(block="  - method: GET\n    path:\n      - \"{{BaseURL}}/a\"\n      - \"{{BaseURL}}/b\"\n" + MATCH),
     "paths"),
    (doc_text(block="  - method: GET\n" + MATCH), "paths"),
    (doc_text(block="  - method: POST\n    path:\n      - \"{{BaseURL}}/a\"\n" + MATCH), "method"),
    (doc_text(block="  - method: OPTIONS\n    path:\n      - \"{{BaseURL}}/a\"\n" + MATCH), "method"),
    (doc_text(block="  - method: GET\n    path:\n      - \"http://198.51.100.7/a\"\n" + MATCH), "path"),
    (doc_text(block="  - method: GET\n    path:\n      - \"/{{BaseURL}}\"\n" + MATCH), "path"),
    (doc_text(block="  - method: GET\n    path:\n      - \"{{Hostname}}/a\"\n" + MATCH), "path"),
    (doc_text(block="  - method: GET\n    path:\n      - \"{{BaseURL}}//example.com/a\"\n" + MATCH), "path"),
    (doc_text(block="  - method: GET\n    path:\n      - \"{{BaseURL}}@example.com\"\n" + MATCH), "path"),
    (doc_text(block="  - method: GET\n    path:\n      - \"{{BaseURL}}/a@example.com\"\n" + MATCH), "path"),
    (doc_text(block="  - method: GET\n    path:\n      - \"{{BaseURL}}/{{BaseURL}}\"\n" + MATCH), "path"),
    (doc_text(block="  - method: GET\n    path:\n      - \"{{BaseURL}}/{{rand_text_alpha(100000)}}\"\n" + MATCH),
     "path"),
    (doc_text(block="  - method: GET\n    path:\n      - \"{{BaseURL}}\\\\example.com\"\n" + MATCH), "path"),
    (doc_text(block=GET_STATUS + "    headers:\n      Host: example.com\n" + MATCH), "headers"),
    (doc_text(block=GET_STATUS + "    headers:\n      X-A: \"{{rand_text_alpha(100000)}}\"\n" + MATCH), "headers"),
    (doc_text(block=GET_STATUS + "    headers:\n      X-A: \"a\\r\\nHost: example.com\"\n" + MATCH), "headers"),
    (doc_text(block=GET_STATUS + "    headers:\n      \"X A\": b\n" + MATCH), "headers"),
    (doc_text(top="variables:\n  p: /x\n",
              block="  - method: GET\n    path:\n      - \"{{BaseURL}}/{{p}}\"\n" + MATCH), "variables"),
    (doc_text(top="variables:\n  h: example.com\n",
              block=GET_STATUS + "    headers:\n      X-A: \"{{h}}\"\n" + MATCH), "variables"),
    (doc_text(block="  - method: GET\n    path:\n      - \"{{BaseURL}}/" + "a" * 4100 + "\"\n" + MATCH), "size"),
    (doc_text(block=GET_STATUS + MATCH + "    extractors:\n      - type: regex\n        internal: true\n"
                     "        regex:\n          - x\n"), "extractor"),
])
def test_each_rule_refuses_its_case(text, rule):
    assert rule in tf.RULES
    assert check(text) == rule


@pytest.mark.parametrize("text", [
    doc_text(),
    doc_text(block="  - path:\n      - \"{{BaseURL}}/status\"\n" + MATCH),              # no method is nuclei's GET
    doc_text(block="  - method: HEAD\n    path:\n      - \"{{RootURL}}?a=1\"\n" + MATCH),
    doc_text(block="  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n" + MATCH),
    doc_text(block="  - method: GET\n    path:\n      - \"{{BaseURL}}/{{randstr}}.js\"\n" + MATCH),
    doc_text(top="variables:\n  word: Example\n",
             block=GET_STATUS + "    matchers:\n      - type: dsl\n        dsl:\n          - contains(body, word)\n"),
    doc_text(block=GET_STATUS + "    headers:\n      Accept: text/html\n" + MATCH
             + "    extractors:\n      - type: regex\n        regex:\n          - v[0-9]+\n"),
])
def test_a_plain_one_get_passes(text):
    assert check(text) is None


def test_the_safety_rule_is_template_safety_s(monkeypatch):
    monkeypatch.setattr(template_safety, "unsafe_reasons", lambda doc, *a, **k: {"burst"})
    assert check(doc_text()) == "safety"


def test_a_template_on_the_pinned_denylist_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(template_safety, "denied", lambda *a: {GOOD: "test"})
    with pytest.raises(TierListError, match="denylist"):
        build(tmp_path, {GOOD: doc_text()})


# --- §G: the r0 raw probes, each refused --------------------------------------------------------------------------------

PINNED_RAW = "GET /php/ztp_gate.php/.js.map HTTP/1.1\nHost: {{Hostname}}\nX-PAN-AUTHCHECK: off\n"


def raw_doc(raws, extra=None, tid="CVE-2024-0012"):
    block = {"raw": raws, "matchers": [{"type": "status", "status": [200]}]}
    block.update(extra or {})
    return {"id": tid, "info": {"name": "x", "severity": "critical", "tags": "cve,kev,panos"}, "http": [block]}


def allow(monkeypatch, raw: bytes, tid="CVE-2024-0012"):
    """Put this exact file on RAW_ALLOWED with the pinned request, so each probe below differs only in what it tests."""
    monkeypatch.setattr(tf, "RAW_ALLOWED", {(tid, hashlib.sha256(raw).hexdigest()): PINNED_RAW})


def test_the_pinned_raw_on_an_allowed_sha_passes(monkeypatch):
    raw = b"fixture-bytes"
    allow(monkeypatch, raw)
    assert tf.passes(raw_doc([PINNED_RAW]), raw) is None


@pytest.mark.parametrize("raws, extra", [
    ([PINNED_RAW.replace("X-PAN-AUTHCHECK: off\n", "X-PAN-AUTHCHECK: off\n  folded: x\n")], None),   # folded header
    ([PINNED_RAW.replace("X-PAN-AUTHCHECK: off\n", "X-PAN-AUTHCHECK: off\n\tHost: example.com\n")], None),
    (["@Host: https://example.com\n" + PINNED_RAW], None),
    (["@tls-sni: example.com\n" + PINNED_RAW], None),
    ([PINNED_RAW.replace("GET /php", "GET /{{BaseURL}}/php")], None),
    ([PINNED_RAW.replace(".js.map", "{{rand_text_alpha(100000)}}")], None),
    ([PINNED_RAW.replace("off", "{{rand_text_alpha(100000)}}")], None),
    ([PINNED_RAW.replace("off", "on")], None),                                       # another header value
    ([PINNED_RAW + "\nGET /second HTTP/1.1\nHost: {{Hostname}}\n"], None),            # a second request after the blank
    ([PINNED_RAW.replace("GET", "POST")], None),
    ([PINNED_RAW.replace("GET /php", "GET http://example.com/php")], None),
    ([PINNED_RAW + "\n"], None),                                                      # not normalised: one more byte
    ([PINNED_RAW, PINNED_RAW], None),
    ([PINNED_RAW], {"headers": {"X-A": "b"}}),
    ([PINNED_RAW], {"cookie-reuse": True}),
    ([PINNED_RAW], {"digest-username": "u"}),
    ([PINNED_RAW], {"unsafe": True}),
    ([PINNED_RAW], {"payloads": {"a": [1]}}),
    ([PINNED_RAW], {"attack": "pitchfork"}),
    ([PINNED_RAW], {"extractors": [{"type": "regex", "internal": True, "regex": ["x"]}]}),
])
def test_each_raw_probe_is_refused(monkeypatch, raws, extra):
    raw = b"fixture-bytes"
    allow(monkeypatch, raw)
    assert tf.passes(raw_doc(raws, extra), raw) == "raw"


def test_the_pinned_raw_under_another_id_or_sha_is_refused(monkeypatch):
    raw = b"fixture-bytes"
    allow(monkeypatch, raw)
    assert tf.passes(raw_doc([PINNED_RAW], tid="CVE-2099-0002"), raw) == "raw"
    assert tf.passes(raw_doc([PINNED_RAW]), raw + b" ") == "raw"


def test_a_changed_byte_in_the_cve_2024_0012_file_drops_it(tmp_path):
    raw = (FIX / R0012).read_bytes() + b"# changed\n"
    assert tf.passes(tf.strict_load(raw), raw) == "raw"


# --- D.4 scope ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kw", [
    {"vendor": "othervendor"},                                     # vendor in no table
    {"severity": "medium", "tags": "cve,examplevendor"},           # neither KEV nor high/critical
    {"severity": "low", "tags": "cve"},
])
def test_a_row_outside_the_scope_is_refused(tmp_path, kw):
    with pytest.raises(TierListError, match="outside the tier scope"):
        build(tmp_path, {GOOD: doc_text(**kw)})


def test_high_non_kev_with_a_product_table_vendor_is_in_scope(tmp_path):
    out = build(tmp_path, {GOOD: doc_text(vendor="exampleproduct-vendor", severity="high", tags="cve")})
    assert out[0].vendor == "exampleproduct-vendor" and not out[0].kev


def test_scope_reads_a_maker_row_by_its_vendors_field(tmp_path, monkeypatch):
    """T6's Maker is a tuple: iterating it gives "network" and True, so scope must read .vendors (else nothing listed)."""
    from scanengine import tiers
    monkeypatch.setattr(tiers, "MAKER_VENDORS", {"example maker": maker_row(frozenset({"examplevendor"}))})
    monkeypatch.setattr(tiers, "PRODUCTS", {})
    assert tf.scope_vendors() == frozenset({"examplevendor"})
    assert build(tmp_path, {GOOD: doc_text()})[0].vendor == "examplevendor"


@pytest.mark.parametrize("bad", ["maker-plain-set", "maker-vendors-list", "product-no-pairs", "product-pairs-list",
                                 "maker-vendor-not-str", "product-pair-not-two-str"])
def test_a_table_row_of_another_shape_means_no_list(tmp_path, monkeypatch, bad):
    """Fail closed: a row not shaped as T6's (frozenset vendors of str; frozenset pairs of (str, str)) is no scope."""
    from scanengine import tiers
    ns = types.SimpleNamespace
    makers = {"example maker": maker_row(frozenset({"examplevendor"}))}
    products = {"net-example": ns(cls="network", pairs=frozenset({("exampleproduct-vendor", "router")}))}
    if bad == "maker-plain-set":
        makers = {"example maker": frozenset({"examplevendor"})}
    elif bad == "maker-vendors-list":
        makers = {"example maker": maker_row(["examplevendor"])}
    elif bad == "maker-vendor-not-str":
        makers = {"example maker": maker_row(frozenset({1}))}
    elif bad == "product-no-pairs":
        products = {"net-example": ns(cls="network")}
    elif bad == "product-pairs-list":
        products = {"net-example": ns(cls="network", pairs=[("exampleproduct-vendor", "router")])}
    else:
        products = {"net-example": ns(cls="network", pairs=frozenset({("exampleproduct-vendor",)}))}
    monkeypatch.setattr(tiers, "MAKER_VENDORS", makers)
    monkeypatch.setattr(tiers, "PRODUCTS", products)
    with pytest.raises(TierListError, match="table row"):
        build(tmp_path, {GOOD: doc_text()})


def test_no_tables_in_tiers_means_no_list(tmp_path, monkeypatch):
    from scanengine import tiers
    monkeypatch.delattr(tiers, "MAKER_VENDORS")
    with pytest.raises(TierListError, match="no maker or product table"):
        build(tmp_path, {GOOD: doc_text()})


# --- notes (D.1, D.4) -------------------------------------------------------------------------------------------------

def test_a_row_without_a_note_is_refused(tmp_path):
    tree = tree_with(tmp_path, {GOOD: doc_text()})
    lp, np_ = lists_for(tmp_path, tree, [GOOD])
    np_.write_text("")
    with pytest.raises(TierListError, match="one note per list row"):
        tf.build_allowlist(lp, np_, tree, fresh(tmp_path))


def test_a_note_without_a_row_is_refused(tmp_path):
    other = "http/cves/2099/CVE-2099-0009.yaml"
    tree = tree_with(tmp_path, {GOOD: doc_text(), other: doc_text(tid="CVE-2099-0009")})
    lp, np_ = lists_for(tmp_path, tree, [GOOD, other])
    lp.write_text(lp.read_text().splitlines(keepends=True)[0])
    with pytest.raises(TierListError, match="one note per list row"):
        tf.build_allowlist(lp, np_, tree, fresh(tmp_path))


def test_a_note_for_another_sha_is_refused(tmp_path):
    tree = tree_with(tmp_path, {GOOD: doc_text()})
    lp, np_ = lists_for(tmp_path, tree, [GOOD])
    np_.write_text("0" * 64 + np_.read_text()[64:])
    with pytest.raises(TierListError, match="one note per list row"):
        tf.build_allowlist(lp, np_, tree, fresh(tmp_path))


def test_notes_out_of_order_are_refused(tmp_path):
    other = "http/cves/2099/CVE-2099-0009.yaml"
    tree = tree_with(tmp_path, {GOOD: doc_text(), other: doc_text(tid="CVE-2099-0009")})
    lp, np_ = lists_for(tmp_path, tree, [GOOD, other])
    np_.write_text("".join(reversed(np_.read_text().splitlines(keepends=True))))
    with pytest.raises(TierListError, match="one note per list row"):
        tf.build_allowlist(lp, np_, tree, fresh(tmp_path))


@pytest.mark.parametrize("note", [
    NOTE + "\tx",                                   # a tab
    NOTE + " \u00e9",                               # not ASCII
    NOTE + "x" * (tf.NOTE_MAX + 1 - len(NOTE)),     # over 400 characters
    "Seen: one GET of /status; the matcher needs the title",          # not the five-part sentence
    tf.FIVE,                                        # only the sentence: a stamp, names nothing seen
    tf.FIVE + ". ok",
    "",
])
def test_a_note_breaking_the_grammar_is_refused(tmp_path, note):
    with pytest.raises(TierListError, match="note"):
        build(tmp_path, {GOOD: doc_text()}, note=note)


def test_a_note_of_exactly_400_characters_is_fine(tmp_path):
    note = NOTE + "x" * (tf.NOTE_MAX - len(NOTE))
    assert len(note) == tf.NOTE_MAX
    assert build(tmp_path, {GOOD: doc_text()}, note=note)[0].path == GOOD


@pytest.mark.parametrize("which", ["list", "notes"])
def test_a_crlf_file_is_refused_through_build(tmp_path, which):
    """Read as bytes: read_text's universal newlines would hide the CR."""
    tree = tree_with(tmp_path, {GOOD: doc_text()})
    lp, np_ = lists_for(tmp_path, tree, [GOOD])
    f = lp if which == "list" else np_
    f.write_bytes(f.read_bytes().replace(b"\n", b"\r\n"))
    with pytest.raises(TierListError, match="LF"):
        tf.build_allowlist(lp, np_, tree, fresh(tmp_path))


def test_the_shipped_notes_hold_the_sentence_and_what_was_seen():
    notes = tf.parse_notes(NOTES.read_text())
    assert [(s, r) for s, r, _n in notes] == tf.parse_list(LIST.read_text())
    assert all(n.startswith(tf.FIVE + ". Seen: ") for _s, _r, n in notes)


# --- the list's own grammar -----------------------------------------------------------------------------------------

SHA = "a" * 64


@pytest.mark.parametrize("text", [
    f"# a comment\n{SHA}  {GOOD}\n",
    f"\n{SHA}  {GOOD}\n",
    f"{SHA}  {GOOD}\r\n",
    f"{SHA}  {GOOD}",                                              # the last line not ended
    f"{SHA} {GOOD}\n",                                             # one space
    f"{SHA.upper()}  {GOOD}\n",
    f"{SHA[:-1]}  {GOOD}\n",
    f"{SHA}  /{GOOD}\n",
    f"{SHA}  http/../etc/x.yaml\n",
    f"{SHA}  http/./x.yaml\n",
    f"{SHA}  http/a b.yaml\n",
    f"{SHA}  http/x.txt\n",
    f"{SHA}  http/b.yaml\n{SHA}  http/a.yaml\n",                  # not sorted
    f"{SHA}  http/a.yaml\n{SHA}  http/a.yaml\n",                  # twice
    f"{SHA}  http/B.yaml\n{SHA}  http/a.yaml\n{SHA}  http/_.yaml\n",   # bytewise: B < _ < a, so this is unsorted
])
def test_a_list_breaking_its_grammar_is_refused(text):
    with pytest.raises(TierListError):
        tf.parse_list(text)


def test_bytewise_order_is_the_list_s_order():
    assert tf.parse_list(f"{SHA}  http/B.yaml\n{SHA}  http/_.yaml\n{SHA}  http/a.yaml\n")


# --- the files: regular, no link anywhere, the listed sha, at most 64 KiB, strict YAML ---------------------------------

def test_a_changed_file_is_refused(tmp_path):
    tree = tree_with(tmp_path, {GOOD: doc_text()})
    lp, np_ = lists_for(tmp_path, tree, [GOOD])
    (tree / GOOD).write_text(doc_text() + "# changed\n")
    with pytest.raises(TierListError, match="sha256"):
        tf.build_allowlist(lp, np_, tree, fresh(tmp_path))


def test_a_symlinked_template_is_refused(tmp_path):
    tree = tree_with(tmp_path, {"elsewhere/real.yaml": doc_text()})
    (tree / "http/cves/2099").mkdir(parents=True)
    (tree / GOOD).symlink_to(tree / "elsewhere/real.yaml")
    with pytest.raises(TierListError, match="not a regular file"):
        tf.read_plain(tree, GOOD)


def test_a_symlinked_folder_on_the_way_is_refused(tmp_path):
    tree = tree_with(tmp_path, {"real/2099/CVE-2099-0001.yaml": doc_text()})
    (tree / "http/cves").mkdir(parents=True)
    (tree / "http/cves/2099").symlink_to(tree / "real/2099")
    with pytest.raises(TierListError, match="not a regular file"):
        tf.read_plain(tree, GOOD)


def test_a_file_over_64_kib_is_refused(tmp_path):
    tree = tree_with(tmp_path, {GOOD: doc_text() + "#" + "x" * tf.COPY_MAX + "\n"})
    lp, np_ = lists_for(tmp_path, tree, [GOOD])
    with pytest.raises(TierListError, match="size|over"):
        tf.build_allowlist(lp, np_, tree, fresh(tmp_path))


@pytest.mark.parametrize("text", [
    doc_text() + "id: CVE-2099-0002\n",                                         # a duplicate key
    "id: !!str CVE-2099-0001\n" + doc_text().split("\n", 1)[1],                 # a tag
    doc_text().replace("  name: Example\n", "  name: &n Example\n  author2: *n\n"),   # anchor and alias
    doc_text().replace("  name: Example\n", "  <<: {name: Example}\n"),          # a merge key
    doc_text() + "---\nid: second\n",                                           # two documents
    "id: [unclosed\n",
])
def test_strict_yaml_refuses(text):
    with pytest.raises(ValueError):
        tf.strict_load(text.encode())


def test_strict_yaml_refuses_through_build(tmp_path):
    with pytest.raises(TierListError, match="strict YAML|duplicate|tag|anchor|alias|merge"):
        build(tmp_path, {GOOD: doc_text() + "id: CVE-2099-0002\n"})


# --- all or nothing, dest, vet --------------------------------------------------------------------------------------

def test_one_bad_row_fails_the_whole_list_and_writes_nothing(tmp_path):
    bad = "http/cves/2099/CVE-2099-0009.yaml"
    tree = tree_with(tmp_path, {GOOD: doc_text(), bad: doc_text(tid="CVE-2099-0009", tags="cve,kev,rce")})
    lp, np_ = lists_for(tmp_path, tree, [GOOD, bad])
    dest = fresh(tmp_path)
    with pytest.raises(TierListError):
        tf.build_allowlist(lp, np_, tree, dest)
    assert os.listdir(dest) == []


def test_an_unreadable_list_is_a_tier_list_error(tmp_path):
    tree = tree_with(tmp_path, {GOOD: doc_text()})
    with pytest.raises(TierListError):
        tf.build_allowlist(tmp_path / "missing.txt", tmp_path / "missing-notes.txt", tree, fresh(tmp_path))


@pytest.mark.parametrize("make", ["missing", "not-empty", "open-mode", "link", "file"])
def test_dest_must_be_a_fresh_empty_private_folder(tmp_path, make):
    tree = tree_with(tmp_path, {GOOD: doc_text()})
    lp, np_ = lists_for(tmp_path, tree, [GOOD])
    dest = tmp_path / "dest"
    if make == "not-empty":
        fresh(tmp_path)
        (dest / "x").write_text("x")
    elif make == "open-mode":
        fresh(tmp_path)
        os.chmod(dest, 0o755)
    elif make == "link":
        fresh(tmp_path, "real")
        dest.symlink_to(tmp_path / "real")
    elif make == "file":
        dest.write_text("x")
    with pytest.raises(TierListError, match="folder"):
        tf.build_allowlist(lp, np_, tree, dest)


def test_vet_reads_the_copy_and_refuses_a_change_or_a_link(tmp_path):
    out = build(tmp_path, {GOOD: doc_text()})
    dest = tmp_path / "dest"
    assert tf.vet(out[0], dest)
    copy = dest / GOOD
    os.chmod(copy, 0o600)
    copy.write_text(doc_text() + "# changed\n")
    assert not tf.vet(out[0], dest)
    copy.unlink()
    (tmp_path / "same.yaml").write_text(doc_text())
    copy.symlink_to(tmp_path / "same.yaml")
    assert not tf.vet(out[0], dest)                 # same bytes, but through a link


def test_vet_refuses_a_copy_over_64_kib(tmp_path):
    big = (doc_text() + "#" + "x" * tf.COPY_MAX + "\n").encode()
    entry = tf.TierTemplate(path=GOOD, sha256=hashlib.sha256(big).hexdigest(), template_id="x", severity="high",
                            tags=frozenset(), vendor=None, product=None, kev=False)
    (tmp_path / "d" / "http/cves/2099").mkdir(parents=True)
    (tmp_path / "d" / GOOD).write_bytes(big)
    assert not tf.vet(entry, tmp_path / "d")


def test_vet_refuses_a_path_that_is_not_plain(tmp_path):
    entry = tf.TierTemplate(path="../x.yaml", sha256=SHA, template_id="x", severity="high", tags=frozenset(),
                            vendor=None, product=None, kev=False)
    assert not tf.vet(entry, tmp_path)


def test_template_safety_is_imported_not_changed():
    """T12 imports NEXT 352's template_safety and never edits it: its rules' version string is unchanged."""
    assert template_safety.DETECTOR == "safety/3"
    assert yaml.__name__ == "yaml"


# --- r1 (r0 safety review 25c769dd) ------------------------------------------------------------------------------------

def _get(path: str, top: str = "", headers: str = "") -> str:
    return doc_text(top=top, block="  - method: GET\n    path:\n      - '" + path + "'\n" + headers + MATCH)


VAR_P = "variables:\n  p: '{{rand_text_alpha(100000)}}'\n"


@pytest.mark.parametrize("text, rule", [
    # MUST-1: a call, a variable or nuclei's other marker in the request (each was passes() None at 25c769dd)
    (_get('{{BaseURL}}/{{rand_text_alpha(100000,"}")}}'), "path"),
    (_get("{{BaseURL}}/status", headers="    headers:\n      X-A: '{{rand_text_alpha(100000,\"}\")}}'\n"), "headers"),
    (_get('{{BaseURL}}/{{concat(p,"}")}}', top=VAR_P), "path"),
    (_get("{{BaseURL}}/§p§", top=VAR_P), "variables"),
    (_get("{{BaseURL}}/status", top=VAR_P, headers="    headers:\n      X-A: '§p§'\n"), "variables"),
    (_get('{{BaseURL}}/{{replace(base64_decode("Ly8xOTIuMC4yLjk5L3g="),"}","")}}'), "path"),
    (_get("{{BaseURL}}/status", top="variables:\n  BaseURL: 'http://192.0.2.99'\n"), "variables"),
    (_get("{{RootURL}}/status", top="variables:\n  rooturl: 'http://192.0.2.99'\n"), "variables"),
    (_get("{{BaseURL}}/status", top="variables:\n  Hostname: 192.0.2.99\n"), "variables"),
    (_get("{{BaseURL}}/status", top="variables:\n  1: x\n"), "variables"),
    (_get("{{BaseURL}}/{{Hostname}}"), "path"),
    (_get("{{BaseURL}}/a}b"), "path"),
    (_get("{{BaseURL}}/a{b"), "path"),
    (_get("{{BaseURL}}/{{randstr}"), "path"),
    (_get("{{BaseURL}}/status", headers="    headers:\n      X-A: 'a}'\n"), "headers"),
    (_get("{{BaseURL}}/" + "{{randstr}}" * 70), "size"),           # helpers count at their sent width
    (_get("{{BaseURL}}/a\\b"), "path"),                               # NIT-2: the backslash check itself
])
def test_r1_each_way_into_the_request_is_refused(text, rule):
    assert check(text) == rule


@pytest.mark.parametrize("path", ["{{BaseURL}}/{{randstr}}.js", "{{BaseURL}}/{{randstr_1}}", "{{RootURL}}?a={{randstr}}",
                                  "{{BaseURL}}/" + "{{randstr}}" * 60])
def test_r1_a_helper_marker_still_passes(path):
    assert check(_get(path)) is None


def test_r1_a_run_of_braces_is_refused_in_linear_time():
    text = _get("{{BaseURL}}/" + "{" * 20000)
    t0 = time.monotonic()
    assert check(text) == "path"
    assert time.monotonic() - t0 < 1.0          # NIT-5: 6.3 s at 25c769dd


# MUST-2: any failure is a TierListError (build), False (vet), a skipped row (scan_tree)
NEST = "id: CVE-2099-0002\ninfo: " + "[" * 30000 + "\n"
COMPLEX = doc_text() + "? [a]\n: b\n"


@pytest.mark.parametrize("body", [NEST, COMPLEX])
def test_r1_odd_yaml_is_a_value_error_at_once(body):
    t0 = time.monotonic()
    with pytest.raises(ValueError):
        tf.strict_load(body.encode())
    assert time.monotonic() - t0 < 2.0           # the nest was a RecursionError after 30 s


@pytest.mark.parametrize("body", [NEST, COMPLEX])
def test_r1_odd_yaml_in_a_listed_row_is_a_list_error(tmp_path, body):
    with pytest.raises(TierListError):
        build(tmp_path, {GOOD: body})


def test_r1_scan_tree_skips_odd_yaml(tmp_path):
    tree = tree_with(tmp_path, {GOOD: doc_text(), "http/a.yaml": NEST, "http/b.yaml": COMPLEX})
    assert [r for _s, r in tf.scan_tree(tree, frozenset({"examplevendor"}))] == [GOOD]


def test_r1_any_other_failure_in_the_build_is_a_list_error(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise KeyError("x")
    monkeypatch.setattr(tf, "entry", boom)
    with pytest.raises(TierListError, match="KeyError"):
        build(tmp_path, {GOOD: doc_text()})


def test_r1_scan_tree_skips_a_row_that_fails_any_other_way(tmp_path, monkeypatch):
    monkeypatch.setattr(tf, "entry", lambda *a, **k: (_ for _ in ()).throw(IndexError("x")))
    assert tf.scan_tree(tree_with(tmp_path, {GOOD: doc_text()}), frozenset({"examplevendor"})) == []


class _Raises:
    @property
    def vendors(self):
        raise IndexError("x")


@pytest.mark.parametrize("makers", [[maker_row(frozenset({"a"}))], {"m": _Raises()}, 7])
def test_r1_tables_of_any_other_shape_are_a_list_error(monkeypatch, makers):
    from scanengine import tiers
    monkeypatch.setattr(tiers, "MAKER_VENDORS", makers, raising=False)
    with pytest.raises(TierListError):
        tf.scope_vendors()


def test_r1_vet_is_false_on_any_failure(tmp_path):
    item = tf.TierTemplate(None, "0" * 64, "x", "high", frozenset(), None, None, False)
    assert tf.vet(item, tmp_path) is False
    assert tf.vet(tf.TierTemplate(GOOD, "0" * 64, "x", "high", frozenset(), None, None, False), None) is False


def test_r1_an_empty_list_is_a_list_error(tmp_path):
    with pytest.raises(TierListError, match="no rows"):
        build(tmp_path, {GOOD: doc_text()}, rels=[])


# NIT-2: the two checks no test caught
def test_r1_the_copy_is_hashed_again_after_writing(tmp_path, monkeypatch):
    monkeypatch.setattr(tf, "vet", lambda *a: False)
    with pytest.raises(TierListError, match="does not hash"):
        build(tmp_path, {GOOD: doc_text()})


def test_r1_a_folder_of_another_user_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(tf.os, "getuid", lambda: os.stat(tmp_path).st_uid + 1)
    with pytest.raises(TierListError, match="private folder of ours"):
        build(tmp_path, {GOOD: doc_text()})


# NIT-1: an id is cut whatever its case or spacing, and under another id by its classification
@pytest.mark.parametrize("tid, top", [
    ("cve-2022-0342", ""), (" CVE-2022-0342 ", ""),
    ("other-id", "  classification:\n    cve-id: CVE-2022-0342\n"),
    ("other-id", "  classification:\n    cve-id:\n      - cve-2022-0342\n"),
])
def test_r1_a_cut_id_is_cut_however_written(tid, top):
    text = doc_text(tid=tid).replace("  tags:", top + "  tags:")
    assert tf.cut_reason(tf.strict_load(text.encode())) == "id CVE-2022-0342"


# NIT-3: the note states the five, then ". Seen: " and what was seen
@pytest.mark.parametrize("note, ok", [
    (tf.FIVE + ". xxxxxxxxxxxxxxxxxxxxxxxxx", False),
    (tf.FIVE + ". Seen: short", False),
    (tf.FIVE + ". " + "x" * 30, False),                           # r1 mutant "note seen": no "Seen:" at all
    ("x " + tf.FIVE + ". Seen: one GET of /status, matcher 200", False),   # the five must open the note
    (tf.FIVE + ". Seen: one GET of /status, matcher 200", True),
])
def test_r1_the_note_says_what_was_seen(note, ok):
    line = f"{'0' * 64}  {GOOD}  {note}\n"
    if ok:
        assert tf.parse_notes(line)[0][2] == note
    else:
        with pytest.raises(TierListError):
            tf.parse_notes(line)


# SHOULD-2 (r1 SHOULD-A: no fail-closed branch now T6 is the base): the shipped list against tiers.py as it is, no
# stand-in; a T6 table or field rename turns this red.
def test_r1_the_shipped_list_against_the_real_tables(tmp_path):
    out = tf.build_allowlist(LIST, NOTES, FIX, fresh(tmp_path))
    assert [t.template_id for t in out] == ["CVE-2024-0012", "CVE-2025-0108"]
    assert "paloaltonetworks" in tf.scope_vendors()


# r1 critical NIT-A: a stray closer first is refused at once, not after PyYAML's quadratic scan of the openers after it
def test_r2_a_closer_first_is_refused_at_once():
    import time
    start = time.monotonic()
    with pytest.raises(ValueError):
        tf.strict_load(("id: x\ninfo: " + "]" * 30000 + "[" * 32000 + "\n").encode())
    assert time.monotonic() - start < 2.0


# r1 critical NIT-D: a cut id inside one comma-separated cve-id string is still cut
@pytest.mark.parametrize("value", ["CVE-2099-0001,CVE-2022-0342", " cve-2099-0001 , cve-2022-0342 "])
def test_r2_a_cut_id_in_a_comma_list_is_cut(value):
    text = doc_text(tid="other-id").replace("  tags:", f"  classification:\n    cve-id: '{value}'\n  tags:")
    assert tf.cut_reason(tf.strict_load(text.encode())) == "id CVE-2022-0342"
