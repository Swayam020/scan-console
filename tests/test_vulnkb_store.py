"""VulnStore tests. Synthetic fixtures only; no network, no 12 Nov data."""
from pathlib import Path

from scanengine.vulnkb.store import (
    CpeMatch,
    CveRecord,
    EpssRecord,
    FeedMeta,
    KevRecord,
    OvalPackageState,
    VulnStore,
)


def _store(tmp_path: Path) -> VulnStore:
    return VulnStore(tmp_path / "vulnkb.sqlite")


def test_initialize_is_idempotent(tmp_path):
    path = tmp_path / "vulnkb.sqlite"
    with VulnStore(path) as store:
        store.initialize()
        store.initialize()
        tables = {
            row[0]
            for row in store._conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            )
        }
    expected = {
        "meta",
        "cves",
        "nvd_cpe_matches",
        "oval_package_states",
        "kev",
        "epss",
        "nuclei_hints",
    }
    assert expected <= tables
    # one set of tables — no duplicated names
    assert path.is_file()


def test_upsert_and_get_cve_roundtrip(tmp_path):
    rec = CveRecord(
        cve_id="CVE-0000-0001",
        published="2026-01-02T00:00:00.000",
        last_modified="2026-02-03T00:00:00.000",
        description="Synthetic widget flaw.",
        cvss_score=7.5,
        cvss_version="3.1",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        rejected=False,
    )
    with _store(tmp_path) as store:
        store.initialize()
        store.upsert_cve(rec)
        got = store.get_cve("CVE-0000-0001")
        missing = store.get_cve("CVE-0000-9999")
    assert got == rec
    assert missing is None


def test_replace_cpe_matches_replaces_not_appends(tmp_path):
    first = [
        CpeMatch(
            cve_id="CVE-0000-0002",
            config_index=0,
            node_index=0,
            operator="OR",
            negate=False,
            parent_operator=None,
            criteria="cpe:2.3:a:acme:widgetd:1.0:*:*:*:*:*:*:*",
            vulnerable=True,
        ),
        CpeMatch(
            cve_id="CVE-0000-0002",
            config_index=0,
            node_index=0,
            operator="OR",
            negate=False,
            parent_operator=None,
            criteria="cpe:2.3:a:acme:widgetd:1.1:*:*:*:*:*:*:*",
            vulnerable=True,
        ),
    ]
    replacement = [
        CpeMatch(
            cve_id="CVE-0000-0002",
            config_index=0,
            node_index=0,
            operator="AND",
            negate=False,
            parent_operator="AND",
            criteria="cpe:2.3:a:acme:gadgetd:2.0:*:*:*:*:*:*:*",
            vulnerable=True,
            version_start_including="2.0",
            version_end_excluding="3.0",
        ),
    ]
    with _store(tmp_path) as store:
        store.initialize()
        store.replace_cpe_matches("CVE-0000-0002", first)
        got = list(store.iter_cpe_matches_for_product("acme", "widgetd"))
        assert len(got) == 2
        store.replace_cpe_matches("CVE-0000-0002", replacement)
        leftover = list(store.iter_cpe_matches_for_product("acme", "widgetd"))
        new = list(store.iter_cpe_matches_for_product("acme", "gadgetd"))
        assert leftover == []
        assert len(new) == 1
        assert new[0] == replacement[0]


def test_kev_and_epss_join_keys(tmp_path):
    with _store(tmp_path) as store:
        store.initialize()
        store.upsert_kev(
            KevRecord(
                cve_id="CVE-0000-0003",
                date_added="2026-03-01",
                vendor_project="Acme",
                product="widgetd",
                known_ransomware="Known",
            )
        )
        store.upsert_epss(
            EpssRecord(
                cve_id="CVE-0000-0003",
                score=0.42,
                percentile=0.9,
                model_version="v2026.01",
                score_date="2026-03-02",
            )
        )
        assert store.is_kev("CVE-0000-0003") is True
        assert store.is_kev("CVE-0000-0004") is False
        epss = store.get_epss("CVE-0000-0003")
        assert epss is not None
        assert epss.score == 0.42
        assert epss.percentile == 0.9
        assert store.get_epss("CVE-0000-0004") is None


def test_meta_attribution_stored_verbatim(tmp_path):
    attribution = (
        'This product uses the NVD API but is not endorsed or certified by the NVD.\n'
        'Punctuation: "quotes", dashes — and a trailing blank line.\n'
    )
    meta = FeedMeta(
        feed="nvd-0000",
        source_url="https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-0000.json.gz",
        retrieved_at="2026-11-13T00:00:00+00:00",
        last_modified="2026-11-12T23:00:00+00:00",
        content_sha256="0" * 64,
        byte_size=12,
        license_name="public domain (Title 17 U.S.C.)",
        attribution=attribution,
    )
    with _store(tmp_path) as store:
        store.initialize()
        store.set_meta(meta)
        got = store.get_meta("nvd-0000")
        assert got == meta
        assert got.attribution == attribution
        listed = list(store.iter_meta())
        assert listed == [meta]


def test_store_file_created_at_explicit_path_only(tmp_path, monkeypatch):
    repo = Path(__file__).resolve().parents[1]
    before = {p for p in repo.rglob("vulnkb.sqlite") if ".venv" not in p.parts and ".git" not in p.parts}
    dest = tmp_path / "nested" / "vulnkb.sqlite"
    with VulnStore(dest) as store:
        store.initialize()
    assert dest.is_file()
    after = {p for p in repo.rglob("vulnkb.sqlite") if ".venv" not in p.parts and ".git" not in p.parts}
    assert after == before


def test_releases_with_package_version_unique_ambiguous_and_none(tmp_path):
    with _store(tmp_path) as store:
        store.initialize()
        store.upsert_oval(
            OvalPackageState(
                release="jammy",
                package="widgetd",
                cve_id="CVE-0000-0101",
                fixed_version="9.9.9-1ubuntu0.1",
                usn_id="USN-0001-1",
                status="fixed",
            )
        )
        store.upsert_oval(
            OvalPackageState(
                release="jammy",
                package="widgetd",
                cve_id="CVE-0000-0102",
                fixed_version="9.9.9-2ubuntu0.1",
                usn_id=None,
                status="fixed",
            )
        )
        store.upsert_oval(
            OvalPackageState(
                release="noble",
                package="widgetd",
                cve_id="CVE-0000-0102",
                fixed_version="9.9.9-2ubuntu0.1",
                usn_id=None,
                status="fixed",
            )
        )
        assert store.releases_with_package_version("widgetd", "9.9.9-1ubuntu0.1") == ["jammy"]
        assert store.releases_with_package_version("widgetd", "9.9.9-2ubuntu0.1") == ["jammy", "noble"]
        assert store.releases_with_package_version("widgetd", "0.0.0-0ubuntu0") == []
        assert store.get_oval("jammy", "widgetd", "CVE-0000-0101") is not None
        packages = list(store.iter_oval_for_package("jammy", "widgetd"))
        assert {r.cve_id for r in packages} == {"CVE-0000-0101", "CVE-0000-0102"}
        all_rel = list(store.iter_oval_for_package_all_releases("widgetd"))
        assert {r.release for r in all_rel} == {"jammy", "noble"}
