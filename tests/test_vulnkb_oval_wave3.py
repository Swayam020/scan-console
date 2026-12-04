"""m5b fix wave 3 (the reviewer 21:13 IST), OVAL items 1, 3, 4, 5, 9. Synthetic fixtures only, no network."""
from __future__ import annotations

import io
import xml.etree.ElementTree as ET

import pytest

import scanengine.vulnkb.oval as oval
from scanengine.vulnkb.match_distro import decide_ubuntu
from scanengine.vulnkb.oval import stream_import_oval_xml
from scanengine.vulnkb.store import VulnStore

# getattr so each test is RED on its own on the code before the wave (it had no stats object)
OvalImportStats = getattr(oval, "OvalImportStats", lambda: None)

NS = ('xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" '
      'xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"')


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")
    monkeypatch.setattr("socket.socket", blocked)


def _store(tmp_path):
    s = VulnStore(tmp_path / "vulnkb.sqlite")
    s.initialize()
    return s


def doc(definitions="", tests="", objects="", states="", variables=""):
    return (f'<?xml version="1.0"?><oval_definitions {NS}>'
            f"<definitions>{definitions}</definitions><tests>{tests}</tests>"
            f"<objects>{objects}</objects><states>{states}</states>"
            f"<variables>{variables}</variables></oval_definitions>").encode()


def defn(n, cves, criteria, cls="vulnerability", usn=None, extra_meta="", attrs=""):
    refs = "".join(f'<reference source="CVE" ref_id="{c}"/>' for c in cves)
    if usn:
        refs += f'<reference source="USN" ref_id="{usn}"/>'
    return (f'<definition id="oval:t:def:{n}" class="{cls}" version="1"{attrs}>'
            f"<metadata><title>t{n}</title>{refs}{extra_meta}</metadata>"
            f"<criteria>{criteria}</criteria></definition>")


def crit(t):
    return f'<criterion test_ref="oval:t:tst:{t}"/>'


def tst(t, obj, state=None):
    st = f'<linux:state state_ref="oval:t:ste:{state}"/>' if state else ""
    return (f'<linux:dpkginfo_test id="oval:t:tst:{t}" version="1" check="at least one">'
            f'<linux:object object_ref="oval:t:obj:{obj}"/>{st}</linux:dpkginfo_test>')


def obj(o, name):
    return (f'<linux:dpkginfo_object id="oval:t:obj:{o}" version="1">'
            f"<linux:name>{name}</linux:name></linux:dpkginfo_object>")


def state(s, *evrs):
    body = "".join(f'<linux:evr datatype="debian_evr_string" operation="less than">{e}</linux:evr>'
                   for e in evrs)
    return f'<linux:dpkginfo_state id="oval:t:ste:{s}" version="1">{body}</linux:dpkginfo_state>'


def load(store, xml, kind="cve", release="jammy", stats=None):
    kw = {} if stats is None else {"stats": stats}
    return stream_import_oval_xml(io.BytesIO(xml), store, release=release, kind=kind, **kw)


ONE = doc(defn(1, ["CVE-0000-0001"], crit(1)), tst(1, 1, 1), obj(1, "widgetd"),
          state(1, "0:1.0-1ubuntu0.1"))


# --- item 1: RSS bounded, abort at 1.5 GiB, cap 512 MiB only with the abort ----------------------

def test_item1_cap_is_512_mib_and_rss_limit_is_1_5_gib():
    assert oval.OVAL_MAX_UNCOMPRESSED_BYTES == 512 * 1024 * 1024
    assert oval.RSS_LIMIT_BYTES == 1536 * 1024 * 1024


def test_item1_processed_elements_are_detached_from_the_root(tmp_path, monkeypatch):
    seen = []
    real = ET.iterparse

    def spy(source, events=None, *a, **k):
        for item in real(source, events=events, *a, **k):
            event, elem = item
            seen.append(elem)
            yield item
    monkeypatch.setattr(oval.ET, "iterparse", spy)
    many = doc("".join(defn(i, [f"CVE-0000-{i:04d}"], crit(i)) for i in range(50)),
               "".join(tst(i, i, i) for i in range(50)), "".join(obj(i, f"p{i}") for i in range(50)),
               "".join(state(i, "1.0-1") for i in range(50)))
    store = _store(tmp_path)
    assert load(store, many) == 50
    root = next(e for e in seen if oval._local(e.tag) == "oval_definitions")
    left = [oval._local(e.tag) for e in root.iter()]
    # root and its five section containers stay; no definition/test/object/state remains attached
    assert len(left) <= 6, left


def test_item1_rss_over_the_limit_aborts_and_rolls_back(tmp_path, monkeypatch):
    store = _store(tmp_path)
    monkeypatch.setattr(oval, "rss_bytes", lambda: 2 * 1024 ** 3)
    with pytest.raises(MemoryError):
        load(store, ONE)
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0001") is None


def test_item1_rss_limit_is_a_parameter(tmp_path):
    store = _store(tmp_path)
    with pytest.raises(MemoryError):
        stream_import_oval_xml(io.BytesIO(ONE), store, release="jammy", kind="cve",
                               rss_limit_bytes=1)


# --- item 3: the highest fixed version wins ----------------------------------------------------

@pytest.mark.parametrize("order", [("0.5", "0.10"), ("0.10", "0.5")])
def test_item3_two_thresholds_for_one_package_keep_the_highest(tmp_path, order):
    a, b = order
    xml = doc(defn(1, ["CVE-0000-0003"], f'<criteria operator="OR">{crit(1)}{crit(2)}</criteria>'),
              tst(1, 1, 1) + tst(2, 1, 2), obj(1, "widgetd"),
              state(1, f"1:9.9p9-1ubuntu{a}") + state(2, f"1:9.9p9-1ubuntu{b}"))
    store = _store(tmp_path)
    load(store, xml)
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0003").fixed_version == "1:9.9p9-1ubuntu0.10"


@pytest.mark.parametrize("evrs", [("0:2.0-1ubuntu0.5", "0:2.0-1ubuntu0.10"),
                                  ("0:2.0-1ubuntu0.10", "0:2.0-1ubuntu0.5")])
def test_item3_a_state_with_several_evr_keeps_the_highest(tmp_path, evrs):
    xml = doc(defn(1, ["CVE-0000-0004"], crit(1)), tst(1, 1, 1), obj(1, "widgetd"),
              state(1, *evrs))
    store = _store(tmp_path)
    load(store, xml)
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0004").fixed_version == "2.0-1ubuntu0.10"


def test_item3_two_definitions_for_one_package_cve_keep_the_highest(tmp_path):
    xml = doc(defn(1, ["CVE-0000-0005"], crit(1)) + defn(2, ["CVE-0000-0005"], crit(2)),
              tst(1, 1, 1) + tst(2, 1, 2), obj(1, "widgetd"),
              state(1, "3.0-1ubuntu0.9") + state(2, "3.0-1ubuntu0.2"))
    store = _store(tmp_path)
    load(store, xml)
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0005").fixed_version == "3.0-1ubuntu0.9"


# --- item 4: no version evidence is never a distro-confidence "vulnerable" -----------------------

class _Svc:
    device, port = "192.0.2.5", 22
    product = "OpenSSH"
    banner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"
    distro_release = "jammy"


@pytest.mark.parametrize("st", [state(1)])   # a state with no <evr> (no-state_ref: see Q2 below)
def test_item4_no_evr_is_unverified_and_counted(tmp_path, st, monkeypatch):
    xml = doc(defn(1, ["CVE-0000-0006"], crit(1)), tst(1, 1, 1 if st else None),
              obj(1, "openssh-server"), st)
    store = _store(tmp_path)
    stats = OvalImportStats()
    load(store, xml, stats=stats)
    row = store.get_oval("jammy", "openssh-server", "CVE-0000-0006")
    assert row is not None and row.status == "unverified" and row.fixed_version is None
    assert stats.unverified_rows == 1
    import scanengine.vulnkb.match_distro as md
    monkeypatch.setattr(md, "resolve_ubuntu_package", lambda svc: "openssh-server")
    assert decide_ubuntu(_Svc(), "CVE-0000-0006", store).decision == "unverified"


@pytest.mark.parametrize("cls,extra,attrs", [
    ("inventory", "", ""), ("compliance", "", ""), ("miscellaneous", "", ""),
    ("vulnerability", "<oval_repository><status>DEPRECATED</status></oval_repository>", ""),
    ("vulnerability", "<status>rejected</status>", ""),
    ("patch", "", ' deprecated="true"'),
])
def test_item4_wrong_class_or_deprecated_or_rejected_definitions_are_skipped(tmp_path, cls, extra,
                                                                            attrs):
    good = defn(2, ["CVE-0000-0006"], crit(2))
    xml = doc(defn(1, ["CVE-0000-0007"], crit(1), cls=cls, extra_meta=extra, attrs=attrs) + good,
              tst(1, 1, 1) + tst(2, 2, 2), obj(1, "widgetd") + obj(2, "gadget"),
              state(1, "1.0-1") + state(2, "1.0-1"))
    store = _store(tmp_path)
    stats = OvalImportStats()
    assert load(store, xml, stats=stats) == 1
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0007") is None
    assert store.get_oval("jammy", "gadget", "CVE-0000-0006") is not None
    assert stats.skipped_definitions == 1


def test_item4_an_extend_definition_that_is_not_an_inventory_check_is_uninterpretable(tmp_path):
    other = defn(9, ["CVE-0000-0009"], crit(9))
    xml = doc(defn(1, ["CVE-0000-0008"],
                   '<extend_definition definition_ref="oval:t:def:9"/>' + crit(1)) + other,
              tst(1, 1, 1) + tst(9, 9, 9), obj(1, "widgetd") + obj(9, "gadget"),
              state(1, "1.0-1") + state(9, "1.0-1"))
    store = _store(tmp_path)
    stats = OvalImportStats()
    load(store, xml, stats=stats)
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0008") is None
    assert store.get_oval("jammy", "gadget", "CVE-0000-0009") is not None
    assert stats.dropped_uninterpretable == 1


def test_item4_the_release_applicability_extend_definition_stays_interpretable(tmp_path):
    inv = ('<definition id="oval:t:def:100" class="inventory" version="1"><metadata><title>jammy'
           '</title></metadata><criteria><criterion test_ref="oval:t:tst:100"/></criteria>'
           '</definition>')
    xml = doc(inv + defn(1, ["CVE-0000-0010"], '<extend_definition applicability_check="true" '
                         'definition_ref="oval:t:def:100"/>' + crit(1)),
              tst(1, 1, 1), obj(1, "widgetd"), state(1, "1.0-1"))
    store = _store(tmp_path)
    assert load(store, xml) == 1


# --- item 5: rows replaced per (release, kind) in one transaction ------------------------------

def test_item5_a_withdrawn_definition_disappears_on_the_next_import(tmp_path):
    store = _store(tmp_path)
    load(store, ONE)
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0001") is not None
    other = doc(defn(2, ["CVE-0000-0002"], crit(2)), tst(2, 2, 2), obj(2, "gadget"),
                state(2, "1.0-1"))
    load(store, other)
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0001") is None
    assert store.get_oval("jammy", "gadget", "CVE-0000-0002") is not None


def test_item5_a_changed_fix_replaces_the_old_one(tmp_path):
    store = _store(tmp_path)
    load(store, ONE)
    newer = ONE.replace(b"0:1.0-1ubuntu0.1", b"0:1.0-1ubuntu0.0")   # the fix was re-scoped lower
    load(store, newer)
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0001").fixed_version == "1.0-1ubuntu0.0"


def test_item5_replacing_one_kind_keeps_the_other_kind_and_other_releases(tmp_path):
    store = _store(tmp_path)
    usn = doc(defn(3, ["CVE-0000-0001"], crit(3), cls="patch", usn="USN-0001-1"), tst(3, 3, 3),
              obj(3, "widgetd"), state(3, "0:1.0-1ubuntu0.1"))
    load(store, ONE, kind="cve")
    load(store, usn, kind="usn")
    load(store, ONE, kind="cve", release="noble")
    replacement = doc(defn(2, ["CVE-0000-0002"], crit(2)), tst(2, 2, 2), obj(2, "widgetd"),
                      state(2, "0:1.0-1ubuntu0.2"))
    load(store, replacement, kind="cve")    # jammy cve replaced: CVE-0000-0001 is withdrawn
    row = store.get_oval("jammy", "widgetd", "CVE-0000-0001")
    assert row is not None and row.usn_id == "USN-0001-1"           # still there from the usn feed
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0002") is not None   # the cve feed's new row
    assert store.get_oval("noble", "widgetd", "CVE-0000-0001") is not None
    # NEXT 479 (452 nit 3): get_oval merges the kinds, so it cannot show the withdrawal (the usn
    # feed still carries CVE-0000-0001 either way). The cve feed itself must have lost it.
    def feed_rows(kind):
        return {r[0] for r in store._db.execute(
            "SELECT cve_id FROM oval_feed_rows WHERE release = ? AND kind = ?", ("jammy", kind))}
    assert feed_rows("cve") == {"CVE-0000-0002"}
    assert "CVE-0000-0001" in feed_rows("usn")


def test_item5_a_failed_import_keeps_the_previous_rows(tmp_path, monkeypatch):
    store = _store(tmp_path)
    load(store, ONE)
    with pytest.raises(ET.ParseError):
        load(store, b"<oval_definitions><definitions><defin")
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0001") is not None


def test_item5_the_merged_usn_and_cve_rows_keep_the_highest_fix(tmp_path):
    store = _store(tmp_path)
    usn = doc(defn(3, ["CVE-0000-0001"], crit(3), cls="patch", usn="USN-0001-1"), tst(3, 3, 3),
              obj(3, "widgetd"), state(3, "0:1.0-1ubuntu0.7"))
    load(store, ONE, kind="cve")
    load(store, usn, kind="usn")
    row = store.get_oval("jammy", "widgetd", "CVE-0000-0001")
    assert row.fixed_version == "1.0-1ubuntu0.7" and row.usn_id == "USN-0001-1"


# --- item 9: dropped definitions are counted per release ----------------------------------------

def test_item9_uninterpretable_definitions_are_counted(tmp_path):
    xml = doc(defn(1, ["CVE-0000-0011"], crit(1)) + defn(2, ["CVE-0000-0012"], crit(77)),
              tst(1, 1, 1), obj(1, "widgetd"), state(1, "1.0-1"))
    store = _store(tmp_path)
    stats = OvalImportStats()
    assert load(store, xml, stats=stats) == 1
    assert stats.dropped_uninterpretable == 1 and stats.rows == 1
    assert stats.release == "jammy" and stats.kind == "cve"


# --- Q2 (the reviewer 22:10 IST): "affected, no fix yet" is a real positive -----------------------------
# A test with an object and NO state_ref in a class="vulnerability" definition is an existence check:
# status "vulnerable-nofix", distro confidence, "vulnerable, no fix released". A state with no <evr>
# (or any other shape we cannot evaluate) stays "unverified". Stats count them apart.

NOFIX = doc(defn(1, ["CVE-0000-0020"], crit(1)), tst(1, 1), obj(1, "openssh-server"))


def test_q2_no_state_ref_in_a_vulnerability_definition_is_vulnerable_nofix(tmp_path, monkeypatch):
    store = _store(tmp_path)
    stats = OvalImportStats()
    load(store, NOFIX, stats=stats)
    row = store.get_oval("jammy", "openssh-server", "CVE-0000-0020")
    assert row is not None and row.status == "vulnerable-nofix" and row.fixed_version is None
    assert (stats.nofix_rows, stats.unverified_rows) == (1, 0)
    import scanengine.vulnkb.match_distro as md
    monkeypatch.setattr(md, "resolve_ubuntu_package", lambda svc: "openssh-server")
    d = decide_ubuntu(_Svc(), "CVE-0000-0020", store)
    assert d.decision == "vulnerable-nofix" and d.fixed_version is None and d.release == "jammy"


def test_q2_no_state_ref_in_a_patch_definition_stays_unverified(tmp_path):
    xml = doc(defn(1, ["CVE-0000-0021"], crit(1), cls="patch", usn="USN-0021-1"), tst(1, 1),
              obj(1, "openssh-server"))
    store = _store(tmp_path)
    stats = OvalImportStats()
    load(store, xml, kind="usn", stats=stats)
    assert store.get_oval("jammy", "openssh-server", "CVE-0000-0021").status == "unverified"
    assert (stats.nofix_rows, stats.unverified_rows) == (0, 1)


def test_q2_a_state_without_evr_stays_unverified_and_is_counted_apart(tmp_path):
    xml = doc(defn(1, ["CVE-0000-0022"], crit(1)) + defn(2, ["CVE-0000-0023"], crit(2)),
              tst(1, 1, 1) + tst(2, 2), obj(1, "widgetd") + obj(2, "gadgetd"), state(1))
    store = _store(tmp_path)
    stats = OvalImportStats()
    load(store, xml, stats=stats)
    assert store.get_oval("jammy", "widgetd", "CVE-0000-0022").status == "unverified"
    assert store.get_oval("jammy", "gadgetd", "CVE-0000-0023").status == "vulnerable-nofix"
    assert (stats.nofix_rows, stats.unverified_rows) == (1, 1)


def test_q2_a_known_fix_beats_nofix_and_nofix_beats_unverified(tmp_path):
    store = _store(tmp_path)
    usn_fix = doc(defn(3, ["CVE-0000-0020"], crit(3), cls="patch", usn="USN-0020-1"), tst(3, 3, 3),
                  obj(3, "openssh-server"), state(3, "1:8.9p1-3ubuntu0.10"))
    load(store, NOFIX, kind="cve")
    load(store, usn_fix, kind="usn")
    row = store.get_oval("jammy", "openssh-server", "CVE-0000-0020")
    assert row.status == "vulnerable" and row.fixed_version == "1:8.9p1-3ubuntu0.10"
    store2 = _store(tmp_path / "b")
    no_evr = doc(defn(4, ["CVE-0000-0020"], crit(4), cls="patch"), tst(4, 4, 4),
                 obj(4, "openssh-server"), state(4))
    load(store2, NOFIX, kind="cve")
    load(store2, no_evr, kind="usn")
    assert store2.get_oval("jammy", "openssh-server", "CVE-0000-0020").status == "vulnerable-nofix"


def test_q2_the_finding_says_vulnerable_no_fix_released_at_distro_confidence(tmp_path):
    from scanengine.vulnkb.model import analyse_vulns
    from scanengine.vulnkb.observe import ObservedService
    from scanengine.vulnkb.store import CpeMatch, CveRecord
    store = _store(tmp_path)
    store.upsert_cve(CveRecord("CVE-0000-0020", None, None, "synthetic", 7.5, "3.1", None))
    store.replace_cpe_matches("CVE-0000-0020", [CpeMatch(
        cve_id="CVE-0000-0020", config_index=0, node_index=0, operator="OR", negate=False,
        parent_operator=None, criteria="cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", vulnerable=True,
        version_end_including="9.9p9")])
    nofix = doc(defn(1, ["CVE-0000-0020"], crit(1)), tst(1, 1), obj(1, "widgetd"))
    load(store, nofix)
    svc = ObservedService(device="192.0.2.21", port=22, banner="WidgetD 9.9p9 Ubuntu-1ubuntu0.5",
                          cpe=None, cpes=("cpe:/a:acme:widget:9.9p9",), version="9.9p9",
                          package="widgetd", distro_release="jammy")
    [f] = [f for f in analyse_vulns([svc], store) if f.cve == "CVE-0000-0020"]
    assert (f.source, f.confidence, f.status) == ("oval", "distro", "vulnerable, no fix released")
