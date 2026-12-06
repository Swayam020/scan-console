"""update-kb orchestration, attribution and offline bundle tests. Fixtures only; no network."""
from __future__ import annotations

import bz2
import gzip
import hashlib
import json
from pathlib import Path

import pytest

import scanengine.vulnkb.nvd as nvd
import scanengine.vulnkb.update as update
from scanengine.vulnkb import __main__ as cli
from scanengine.vulnkb.http import (
    EPSS_CURRENT,
    KEV_JSON,
    KEV_LICENSE,
    NVD_FEED_GZ,
    NVD_FEED_META,
    OVAL_CVE_BZ2,
    OVAL_LICENSE,
    OVAL_USN_BZ2,
    HttpGetResult,
    NetworkDisabledError,
)
from scanengine.vulnkb.kev import KEV_LICENSE_PARAGRAPH
from scanengine.vulnkb.store import FeedMeta, VulnStore

FX = Path(__file__).resolve().parent / "fixtures" / "m5b"
SECRET = "nvd-key-for-tests-0123456789"


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")

    monkeypatch.setattr("socket.socket", blocked)


@pytest.fixture(autouse=True)
def _no_rate_limit_sleep(monkeypatch):
    class Instant:
        def __init__(self, **_k):
            pass

        def wait(self):
            pass

    monkeypatch.setattr(nvd, "NvdRateLimiter", Instant)


@pytest.fixture(autouse=True)
def _real_https_get_forbidden(monkeypatch):
    def forbidden(*_a, **_k):
        raise AssertionError("the real https_get must not be called in tests")

    monkeypatch.setattr(update, "https_get", forbidden)


def _files(releases=("jammy",)) -> dict[str, bytes]:
    files = {
        KEV_JSON: (FX / "kev" / "known_exploited_vulnerabilities.synthetic.json").read_bytes(),
        KEV_LICENSE: (KEV_LICENSE_PARAGRAPH + "\n\nCC0 legal code\n").encode(),
        EPSS_CURRENT: gzip.compress((FX / "epss" / "epss_scores-synthetic.csv").read_bytes()),
        OVAL_LICENSE: b"Attribution-ShareAlike 4.0 International\n",
        NVD_FEED_META.format(name="2024"): (FX / "nvd" / "nvdcve-2.0-synthetic.meta").read_bytes(),
        NVD_FEED_GZ.format(name="2024"): gzip.compress(
            (FX / "nvd" / "nvdcve-2.0-synthetic.json").read_bytes()),
    }
    for r in releases:
        files[OVAL_CVE_BZ2.format(release=r)] = bz2.compress(
            (FX / "oval" / "com.ubuntu.jammy.cve.synthetic.xml").read_bytes())
        files[OVAL_USN_BZ2.format(release=r)] = bz2.compress(
            (FX / "oval" / "com.ubuntu.jammy.usn.synthetic.xml").read_bytes())
    return files


def _server(files: dict[str, bytes], calls: list):
    def http_get(url, *, dest, max_bytes, **kwargs):
        calls.append((url, kwargs.get("api_key")))
        body = files[url]
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
        return HttpGetResult(final_url=url, status=200, last_modified=None,
                             sha256=hashlib.sha256(body).hexdigest(), byte_size=len(body))
    return http_get


def _run(tmp_path, calls, **kw):
    kw.setdefault("feeds", None)
    kw.setdefault("ubuntu_releases", ("jammy",))
    kw.setdefault("nvd_names", ["2024"])
    kw.setdefault("nvd_key_path", tmp_path / "absent-key")
    return update.update_kb(store_path=tmp_path / "kb" / "vulnkb.sqlite", allow_network=True,
                            http_get=_server(kw.pop("files", None) or _files(), calls), **kw)


def test_update_kb_default_allow_network_false_makes_no_http(tmp_path):
    calls: list = []
    with pytest.raises(NetworkDisabledError):
        update.update_kb(store_path=tmp_path / "kb.sqlite", http_get=_server({}, calls))
    assert calls == []
    assert not (tmp_path / "kb.sqlite").exists()


def test_update_kb_with_injected_fixtures_writes_attribution(tmp_path):
    calls: list = []
    result = _run(tmp_path, calls)
    assert result.ok, result.notes
    assert {m.feed for m in result.feeds} == {"kev", "epss", "oval-jammy-cve", "oval-jammy-usn",
                                              "nvd-2024"}
    text = result.attribution_path.read_text(encoding="utf-8")
    assert not text.startswith("PARTIAL")
    assert nvd.NVD_NOTICE_TOU in text and nvd.NVD_NOTICE_START_HERE in text
    assert KEV_LICENSE_PARAGRAPH in text
    assert "Attribution-ShareAlike 4.0 International" in text
    assert "Attribution is requested when EPSS data is used in publications or products." in text
    assert result.attribution_path == tmp_path / "kb" / "ATTRIBUTION.txt"
    # every download is recorded with its size and sha256
    assert {d.url for d in result.downloads} == {u for u, _ in calls}
    for d in result.downloads:
        assert len(d.sha256) == 64 and d.byte_size > 0
    with VulnStore(result.store_path) as store:
        assert store.is_kev("CVE-0000-3001")
        assert store.get_epss("CVE-0000-3001") is not None
        assert store.get_oval("jammy", "widgetd", "CVE-0000-2001") is not None
        assert store.get_cve("CVE-0000-1001") is not None
    # the temporary download directory is removed
    assert [p.name for p in (tmp_path / "kb").iterdir()
            if p.name.startswith("vulnkb-download-")] == []


def test_update_kb_runs_in_order_kev_epss_oval_nvd(tmp_path):
    calls: list = []
    _run(tmp_path, calls)
    order = []
    for url, _ in calls:
        kind = ("kev" if "cisa" in url else "epss" if "epss" in url
                else "oval" if "canonical" in url else "nvd")
        if not order or order[-1] != kind:
            order.append(kind)
    assert order == ["kev", "epss", "oval", "nvd"]


def test_attribution_not_paraphrased(tmp_path):
    store = VulnStore(tmp_path / "vulnkb.sqlite")
    store.initialize()
    exact = "The KEV database is distributed under the Creative Commons 0 1.0 License.\n  Odd, spacing!"
    store.set_meta(FeedMeta(feed="kev", source_url=KEV_JSON, retrieved_at="t", last_modified=None,
                            content_sha256=None, byte_size=None, license_name="CC0",
                            attribution=exact))
    update.write_attribution(store, tmp_path / "ATTRIBUTION.txt")
    store.close()
    assert exact in (tmp_path / "ATTRIBUTION.txt").read_text(encoding="utf-8")


def test_api_key_not_written_to_store_or_attribution(tmp_path):
    key = tmp_path / "nvd-api-key"
    key.write_text(SECRET + "\n", encoding="utf-8")
    calls: list = []
    result = _run(tmp_path, calls, nvd_key_path=key)
    assert any(k == SECRET for _, k in calls)          # the key reached the NVD requests
    assert all(k is None for u, k in calls if "nist.gov" not in u)
    assert SECRET.encode() not in result.store_path.read_bytes()
    assert SECRET not in result.attribution_path.read_text(encoding="utf-8")
    assert SECRET not in repr(result)


def test_update_kb_feeds_subset_skips_others(tmp_path):
    calls: list = []
    result = _run(tmp_path, calls, feeds=["kev", "epss"])
    assert result.ok
    assert all(("cisa" in u or "epss" in u) for u, _ in calls)
    assert {m.feed for m in result.feeds} == {"kev", "epss"}


def test_update_kb_ubuntu_releases_passed_through(tmp_path, monkeypatch):
    seen = {}

    def fake_oval(store, *, allow_network, http_get, work_dir, releases, import_stats=None):
        seen["releases"] = releases
        return []

    monkeypatch.setattr(update, "fetch_ubuntu_oval", fake_oval)
    _run(tmp_path, [], feeds=["oval"], ubuntu_releases=("noble",))
    assert seen["releases"] == ("noble",)


def test_next485_an_empty_epss_file_is_refused_and_keeps_the_old_feed(tmp_path):
    """NEXT 485 (452's twin at the EPSS feed): a header-only file is a failed feed, not a fresh one.
    The old rows, meta and score date stay; no new score date, no stamp, no validator; the note says so."""
    first = _run(tmp_path, [], feeds=["epss"])
    assert first.ok, first.notes
    path = tmp_path / "kb" / "vulnkb.sqlite"
    store = VulnStore.open_readonly(path)
    try:
        old_meta = store.get_meta("epss")
        old_row = store.get_epss("CVE-0000-3001")
        old_stamp = store.feed_checks()["epss"]
        assert old_meta is not None and old_meta.last_modified == "0000-01-01T00:00:00Z"
        assert old_row is not None and old_row.score_date == "0000-01-01T00:00:00Z"
        assert old_stamp
    finally:
        store.close()

    files = _files()
    files[EPSS_CURRENT] = gzip.compress(
        b"#model_version:v9999.99.99,score_date:9999-01-01T00:00:00Z\ncve,epss,percentile\n")
    result = _run(tmp_path, [], feeds=["epss"], files=files)
    assert result.failed == ["epss"] and not result.ok
    failure = [n for n in result.notes if n.startswith("epss failed:")]
    assert len(failure) == 1, result.notes
    assert "usable score rows" in failure[0]
    text = result.attribution_path.read_text(encoding="utf-8")
    assert text.startswith("PARTIAL") and "epss" in text.splitlines()[0]
    assert {m.feed for m in result.feeds} == {"epss"}      # the old meta is still the feed's meta

    store = VulnStore.open_readonly(path)
    try:
        assert store.get_epss("CVE-0000-3001") == old_row
        new_meta = store.get_meta("epss")
        assert new_meta is not None
        for field in ("feed", "source_url", "retrieved_at", "last_modified", "content_sha256",
                      "byte_size", "license_name", "attribution"):
            assert getattr(new_meta, field) == getattr(old_meta, field), field
        assert new_meta.last_modified == "0000-01-01T00:00:00Z"
        assert store.feed_checks()["epss"] == old_stamp
    finally:
        store.close()


def test_one_failing_feed_marks_attribution_partial(tmp_path):
    files = _files()
    del files[EPSS_CURRENT]
    calls: list = []
    result = _run(tmp_path, calls, files=files)
    assert not result.ok
    assert result.failed == ["epss"]
    assert any(n.startswith("epss failed") for n in result.notes)
    text = result.attribution_path.read_text(encoding="utf-8")
    assert text.startswith("PARTIAL") and "epss" in text.splitlines()[0]
    assert {m.feed for m in result.feeds} >= {"kev", "nvd-2024"}


def test_parse_feeds_and_releases():
    assert update.parse_feeds(None) == ["nvd", "oval", "kev", "epss"]
    assert update.parse_feeds("kev, epss,kev") == ["kev", "epss"]
    with pytest.raises(ValueError):
        update.parse_feeds("kev,ghsa")
    assert update.parse_releases("jammy,noble") == ("jammy", "noble")
    with pytest.raises(ValueError):
        update.parse_releases("jammy,../x")


def _kb(tmp_path) -> Path:
    result = _run(tmp_path, [])
    assert result.ok
    return result.store_path


def test_export_kb_writes_manifest_and_import_kb_roundtrip(tmp_path):
    store_path = _kb(tmp_path)
    bundle = update.export_kb(store_path, tmp_path / "bundle")
    manifest = (bundle / "MANIFEST.sha256").read_text().splitlines()
    assert sorted(line.split("  ")[1] for line in manifest) == ["ATTRIBUTION.txt", "vulnkb.sqlite"]
    for line in manifest:
        digest, name = line.split("  ")
        assert hashlib.sha256((bundle / name).read_bytes()).hexdigest() == digest
    target = tmp_path / "vm" / "vulnkb.sqlite"
    update.import_kb(bundle, target)
    assert (tmp_path / "vm" / "ATTRIBUTION.txt").read_bytes() == (bundle / "ATTRIBUTION.txt").read_bytes()
    with VulnStore(target) as store:
        assert store.is_kev("CVE-0000-3002")
        assert store.get_oval("jammy", "widgetd", "CVE-0000-2001") is not None


def test_import_kb_moves_an_existing_store_aside(tmp_path):
    bundle = update.export_kb(_kb(tmp_path), tmp_path / "bundle")
    target = tmp_path / "vm" / "vulnkb.sqlite"
    target.parent.mkdir()
    target.write_bytes(b"old store")
    update.import_kb(bundle, target)
    backups = list(target.parent.glob("vulnkb.sqlite.bak-*"))
    assert len(backups) == 1 and backups[0].read_bytes() == b"old store"


def test_export_kb_refuses_non_empty_dest(tmp_path):
    store_path = _kb(tmp_path)
    (tmp_path / "bundle").mkdir()
    (tmp_path / "bundle" / "x").write_text("x")
    with pytest.raises(FileExistsError):
        update.export_kb(store_path, tmp_path / "bundle")


@pytest.mark.parametrize("tamper", ["hash", "traversal", "extra", "missing-manifest", "symlink"])
def test_import_kb_rejects_hash_mismatch_and_path_traversal(tmp_path, tamper):
    bundle = update.export_kb(_kb(tmp_path), tmp_path / "bundle")
    manifest = bundle / "MANIFEST.sha256"
    if tamper == "hash":
        with (bundle / "ATTRIBUTION.txt").open("a") as fh:
            fh.write("tampered\n")
    elif tamper == "traversal":
        manifest.write_text(manifest.read_text() + f"{'0' * 64}  ../evil\n")
    elif tamper == "extra":
        (bundle / "extra.bin").write_bytes(b"x")
    elif tamper == "missing-manifest":
        manifest.unlink()
    elif tamper == "symlink":
        real = tmp_path / "real-attr"
        real.write_bytes((bundle / "ATTRIBUTION.txt").read_bytes())
        (bundle / "ATTRIBUTION.txt").unlink()
        (bundle / "ATTRIBUTION.txt").symlink_to(real)
    target = tmp_path / "vm" / "vulnkb.sqlite"
    target.parent.mkdir()
    target.write_bytes(b"old store")
    with pytest.raises(ValueError):
        update.import_kb(bundle, target)
    assert target.read_bytes() == b"old store"
    assert list(target.parent.iterdir()) == [target]


def test_main_without_download_flag_exits_nonzero_and_makes_no_http(tmp_path, monkeypatch, capsys):
    def boom(**_k):
        raise AssertionError("update_kb must not be called")

    monkeypatch.setattr(cli, "update_kb", boom)
    assert cli.main(["update", "--store", str(tmp_path / "kb.sqlite")]) == 2
    assert "no network call" in capsys.readouterr().err
    assert cli.main(["update", "--download", "--store", str(tmp_path / "kb.sqlite")]) == 2
    out = capsys.readouterr()
    assert KEV_JSON in out.out and cli.CONFIRM_FLAG in out.err
    assert not (tmp_path / "kb.sqlite").exists()


def test_main_with_both_flags_prints_download_stats(tmp_path, monkeypatch, capsys):
    real = update.update_kb

    def injected(**kw):
        return real(http_get=_server(_files(), []), nvd_names=["2024"],
                    nvd_key_path=tmp_path / "absent", **kw)

    monkeypatch.setattr(cli, "update_kb", injected)
    rc = cli.main(["update", "--download", cli.CONFIRM_FLAG, "--releases", "jammy",
                   "--store", str(tmp_path / "kb" / "vulnkb.sqlite"), "--measure-memory"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "peak RSS" in out and "duration:" in out
    sha = hashlib.sha256(_files()[KEV_JSON]).hexdigest()
    assert sha in out


def test_wave3_item9_oval_import_stats_are_in_the_notes_per_release(tmp_path):
    """Fix wave 3 item 9: definitions dropped as uninterpretable are counted per (release, kind)
    and reported, with unverified rows, skipped definitions and the import's peak RSS."""
    result = _run(tmp_path, [], feeds=["oval"])
    assert result.ok, result.notes
    cve = [n for n in result.notes if n.startswith("oval-jammy-cve:")]
    assert len(cve) == 1, result.notes
    # the synthetic cve feed has one good definition and one whose test is missing
    assert "1 rows" in cve[0] and "1 uninterpretable definitions dropped" in cve[0]
    assert "0 unverified rows" in cve[0] and "0 skipped (class/status)" in cve[0]
    assert "peak RSS" in cve[0]
    assert any(n.startswith("oval-jammy-usn:") for n in result.notes)


def _refused_cve_files() -> dict[str, bytes]:
    """The normal fixture set, with an empty (definition-less) jammy cve feed."""
    files = _files()
    files[OVAL_CVE_BZ2.format(release="jammy")] = bz2.compress(
        b'<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"/>')
    return files


def test_next479_a_refused_oval_feed_still_adds_its_import_note(tmp_path):
    """NEXT 479 (452 nits 1 and 2): a refused feed still reports its import ("0 rows
    (refused: ...)") and the refusal reaches update_kb as failed == ["oval"], a PARTIAL
    attribution file and ok False; the good feed in the same run still lands."""
    result = _run(tmp_path, [], feeds=["oval"], files=_refused_cve_files())
    assert result.failed == ["oval"] and not result.ok
    import_notes = [n for n in result.notes if n.startswith("oval-jammy-cve:")]
    assert len(import_notes) == 1, result.notes
    assert "0 rows (refused:" in import_notes[0], import_notes[0]
    assert any(n.startswith("oval-jammy-usn:") and " rows," in n for n in result.notes), result.notes
    assert any(n.startswith("oval failed: OvalFormatError") for n in result.notes), result.notes
    text = result.attribution_path.read_text(encoding="utf-8")
    assert text.startswith("PARTIAL") and "oval" in text.splitlines()[0]


def test_next479_the_oval_failure_note_names_the_legitimately_empty_case(tmp_path):
    """NEXT 479 (452 nit 4): a brand-new release's feed may be legitimately empty; the failure
    note has to say so, so an expected empty feed does not look like a broken download."""
    result = _run(tmp_path, [], feeds=["oval"], files=_refused_cve_files())
    failure = [n for n in result.notes if n.startswith("oval failed:")]
    assert len(failure) == 1, result.notes
    assert "a brand-new release's feed may be legitimately empty" in failure[0]


def test_item19_the_nvd_note_counts_the_items_it_walked_past(tmp_path):
    """Item 19: an item with no `id` is skipped, and the count is printed with the rest of that
    feed's stats — a publisher format change has to show as a number, not a quiet fall in the
    CVE count."""
    doc = json.loads((FX / "nvd" / "nvdcve-2.0-synthetic.json").read_text(encoding="utf-8"))
    doc["vulnerabilities"].append({"cve": {"data_type": "CVE"}})          # no id at all
    payload = json.dumps(doc).encode("utf-8")
    files = _files()
    files[NVD_FEED_GZ.format(name="2024")] = gzip.compress(payload)
    files[NVD_FEED_META.format(name="2024")] = (                           # sha256: uncompressed
        b"lastModifiedDate:2026-01-15T00:00:00.000+00:00\nsha256:"
        + hashlib.sha256(payload).hexdigest().encode() + b"\n")
    result = _run(tmp_path, [], feeds=["nvd"], files=files)
    assert result.ok, result.notes
    note = [n for n in result.notes if n.startswith("nvd-2024:")]
    assert len(note) == 1, result.notes
    assert "1 items skipped (no id)" in note[0]
    assert "3 CVEs" in note[0] and "1 rejected skipped" in note[0]         # the rest is unchanged


# fix wave 3 item 12: file: URIs from Path.as_uri(), sqlite3 errors reach the CLI as a message,
# and import_kb refuses a SQLite file without the vulnkb tables
def _manual_bundle(tmp_path, body_path):
    bundle = tmp_path / "manual"
    bundle.mkdir()
    data = body_path.read_bytes()
    (bundle / "vulnkb.sqlite").write_bytes(data)
    (bundle / "MANIFEST.sha256").write_text(
        f"{hashlib.sha256(data).hexdigest()}  vulnkb.sqlite\n")
    return bundle


@pytest.mark.parametrize("dirname", ["a#1", "b?mode=rw", "c%41"])
def test_wave3_item12_export_from_a_path_with_uri_characters(tmp_path, dirname):
    src = _kb(tmp_path)
    odd = tmp_path / dirname / "vulnkb.sqlite"
    odd.parent.mkdir()
    for suffix in ("", "-wal", "-shm"):
        part = Path(str(src) + suffix)
        if part.exists():
            Path(str(odd) + suffix).write_bytes(part.read_bytes())
    bundle = update.export_kb(odd, tmp_path / "bundle")
    with VulnStore(bundle / "vulnkb.sqlite") as store:
        assert store.is_kev("CVE-0000-3002")


def test_wave3_item12_a_bundle_that_is_not_sqlite_is_a_cli_message(tmp_path, capsys):
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"this is not a sqlite database" * 100)
    bundle = _manual_bundle(tmp_path, junk)
    rc = cli.main(["import", "--from", str(bundle), "--store", str(tmp_path / "vm" / "kb.sqlite")])
    assert rc == 1
    assert capsys.readouterr().err.startswith("vulnkb: ")
    assert not (tmp_path / "vm" / "kb.sqlite").exists()


def test_wave3_item12_a_sqlite_file_without_the_vulnkb_tables_is_refused(tmp_path):
    import sqlite3
    other = tmp_path / "other.sqlite"
    con = sqlite3.connect(other)
    con.execute("CREATE TABLE notes (x TEXT)")
    con.commit()
    con.close()
    bundle = _manual_bundle(tmp_path, other)
    target = tmp_path / "vm" / "kb.sqlite"
    with pytest.raises(ValueError, match="vulnkb tables"):
        update.import_kb(bundle, target)
    assert not target.exists()
