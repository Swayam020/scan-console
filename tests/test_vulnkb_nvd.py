"""NVD stream-import and fetcher tests. Fixtures only — no real network."""
from __future__ import annotations

import gzip
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from scanengine.vulnkb.extract import DecompressedSizeLimitError
from scanengine.vulnkb.http import HttpGetResult, HttpError
from scanengine.vulnkb.nvd import (
    NVD_FEED_GZ,
    NVD_FEED_META,
    fetch_nvd_feeds,
    parse_nvd_meta,
    stream_import_nvd_json,
)
from scanengine.vulnkb.store import FeedMeta, VulnStore

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m5b" / "nvd"
SYNTHETIC = FIXTURES / "nvdcve-2.0-synthetic.json"
SYNTHETIC_META = FIXTURES / "nvdcve-2.0-synthetic.meta"


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")

    monkeypatch.setattr("socket.socket", blocked)


def _store(tmp_path: Path) -> VulnStore:
    store = VulnStore(tmp_path / "vulnkb.sqlite")
    store.initialize()
    return store


def test_stream_import_nvd_json_from_fixture(tmp_path):
    store = _store(tmp_path)
    with SYNTHETIC.open("rb") as fp:
        stats = stream_import_nvd_json(fp, store, feed="synthetic")
    assert stats.cves_upserted == 3
    assert stats.cves_rejected_skipped == 1
    rec = store.get_cve("CVE-0000-1001")
    assert rec is not None
    assert rec.cvss_score == 5.3
    assert rec.cvss_version == "3.1"
    matches = list(store.iter_cpe_matches_for_product("acme", "widgetd"))
    assert len(matches) == 1
    assert matches[0].version_start_including == "1.0"
    assert matches[0].version_end_excluding == "2.0"
    and_or = list(store.iter_cpe_matches_for_product("acme", "gadgetd"))
    assert len(and_or) == 1
    assert and_or[0].parent_operator == "AND"
    assert and_or[0].operator == "OR"
    os_matches = list(store.iter_cpe_matches_for_product("acme", "widgetos"))
    assert len(os_matches) == 1
    assert os_matches[0].vulnerable is False
    # fix wave 3 item 2: a rejected record is kept as rejected=True with no matches
    assert store.get_cve("CVE-0000-1002").rejected is True
    # rejected CVE must not leave vulnerable matches
    rejected_left = [
        m for m in store.iter_cpe_matches_for_product("acme", "widgetd") if m.cve_id == "CVE-0000-1002"
    ]
    assert rejected_left == []


def test_item19_a_feed_item_with_no_id_is_counted_not_vanished(tmp_path):
    """Item 19: an item with no `id` is walked past, and a publisher format change would otherwise
    show up only as a lower `cves_upserted` — a number that never says why it fell."""
    doc = {"vulnerabilities": [
        {"cve": {"id": "CVE-0000-3001", "data_type": "CVE", "vulnStatus": "Analyzed",
                 "descriptions": [{"lang": "en", "value": "a thing"}]}},
        {"cve": {"id": "CVE-0000-3002", "data_type": "CVE", "vulnStatus": "Analyzed",
                 "descriptions": [{"lang": "en", "value": "another thing"}]}},
        {"cve": {"data_type": "CVE", "descriptions": [{"lang": "en", "value": "no id at all"}]}},
        {"cve": {}},
    ]}
    feed = tmp_path / "nvdcve-2.0-item19.json"
    feed.write_text(json.dumps(doc), encoding="utf-8")
    store = _store(tmp_path)
    with feed.open("rb") as fp:
        stats = stream_import_nvd_json(fp, store, feed="item19")
    assert stats.cves_upserted == 2
    assert stats.cves_rejected_skipped == 0
    assert stats.items_skipped_malformed == 2                # counted, not silently gone
    assert store.get_cve("CVE-0000-3001") is not None


def test_item19_a_feed_with_nothing_malformed_counts_none(tmp_path):
    store = _store(tmp_path)
    with SYNTHETIC.open("rb") as fp:
        stats = stream_import_nvd_json(fp, store, feed="synthetic")
    assert stats.items_skipped_malformed == 0


def test_cvss_preference_v31_over_v2(tmp_path):
    store = _store(tmp_path)
    with SYNTHETIC.open("rb") as fp:
        stream_import_nvd_json(fp, store, feed="synthetic")
    rec = store.get_cve("CVE-0000-1001")
    assert rec is not None
    assert rec.cvss_version == "3.1"
    assert rec.cvss_score == 5.3
    v4 = store.get_cve("CVE-0000-1003")
    assert v4 is not None
    assert v4.cvss_version == "4.0"
    assert v4.cvss_score == 9.3
    v2 = store.get_cve("CVE-0000-1004")
    assert v2 is not None
    assert v2.cvss_version == "2.0"
    assert v2.cvss_score == 2.1


def test_stream_import_never_calls_json_loads_on_whole_document(tmp_path, monkeypatch):
    whole = SYNTHETIC.read_bytes()
    store = _store(tmp_path)
    real_loads = json.loads
    real_load = json.load

    def loads(s, *a, **k):
        if isinstance(s, (bytes, bytearray, str)) and len(s) >= len(whole):
            raise AssertionError("json.loads called on the whole NVD document")
        return real_loads(s, *a, **k)

    def load(fp, *a, **k):
        pos = fp.tell() if hasattr(fp, "tell") else 0
        data = fp.read() if hasattr(fp, "read") else fp
        if hasattr(fp, "seek"):
            fp.seek(pos)
        if isinstance(data, (bytes, bytearray, str)) and len(data) >= len(whole):
            raise AssertionError("json.load called on the whole NVD document")
        return real_load(fp, *a, **k)

    monkeypatch.setattr(json, "loads", loads)
    monkeypatch.setattr(json, "load", load)
    with SYNTHETIC.open("rb") as fp:
        stream_import_nvd_json(fp, store, feed="synthetic")
    assert store.get_cve("CVE-0000-1001") is not None


#: NEXT 614: the bound is the import's own growth over the same child's empty-feed baseline (VmHWM after an
#: import of a feed with no records, measured in that child before the real import), never an absolute peak.
#: Measured on the 16 MiB feed (33,157 records): baseline 24.76-24.84 MB. The streaming import grows
#: 3,280,896 B (3.13 MiB, peak 28.04-28.12 MB). Mutant V1 (read the whole feed into BytesIO) grows
#: 18.8-19.0 MiB (peak 44.6-44.7 MB); mutant V2 (read the whole feed, free it, then stream: NEXT 500 r2)
#: grows 15.93-15.94 MiB (peak 41.5 MB). 6 MiB (6,291,456 B) sits 1.92x above the streaming growth and both
#: non-streaming mutants clear it by more than 2x (V2 2.65x, V1 3.14x), and it does not move with the
#: child's baseline on a Python or ijson upgrade. Re-measure and re-derive if the feed or the importer's
#: batching changes materially.
PEAK_RSS_GROWTH_BOUND_BYTES = 6 * 1024 * 1024
#: The product's own hard abort (scanengine.vulnkb.nvd.RSS_LIMIT_BYTES): a sanity ceiling.
HARD_RSS_LIMIT_BYTES = 1536 * 1024 * 1024


def _import_in_fresh_process(feed: Path, store_path: Path) -> dict:
    """NEXT 500: run the import in a fresh interpreter so the measured peak is the import's own.

    The old assertion read the xdist worker's whole-process RSS high-water mark, which includes
    every earlier test's retained heap in that worker (411.6 MB in the 4 Dec suite, 428-480 MB in
    the 3 Dec logs) even though the import itself adds only a few MiB. A fresh child's peak is the
    import alone.

    The child reports its kernel high-water mark (VmHWM), not the importer's sampled
    peak_rss_bytes: the sampled figure misses memory that is allocated and freed between the
    1000-CVE samples, so a read-the-whole-feed-then-free importer passed a 400 MiB bound at
    28 MiB. VmHWM sees it (measured 108.0 MiB) and resets at exec, so it starts at the child's
    own baseline even under a suite-warmed parent (ru_maxrss does not reset; see
    tests/nvd_import_child.py).

    NEXT 614: the asserted number is `growth_bytes`, the peak after the real import minus the
    VmHWM the same child had after importing an empty feed. The empty-feed import warms the
    fixed machinery (store, ijson parser, its buffers), so a Python or ijson upgrade that shifts
    the child's baseline no longer moves the bound, and the bound is what this feed added (a
    whole-feed read is about the feed size; streaming is a few MiB).
    """
    child = Path(__file__).resolve().parent / "nvd_import_child.py"
    proc = subprocess.run(
        [sys.executable, str(child), str(feed), str(store_path)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, (
        f"child import failed rc={proc.returncode}\nstdout:\n{proc.stdout[-2000:]}\n"
        f"stderr:\n{proc.stderr[-4000:]}"
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_stream_import_peak_memory_stays_bounded(tmp_path):
    feed = tmp_path / "nvdcve-2.0-large.json"
    target = 16 * 1024 * 1024
    template = {
        "cve": {
            "id": "CVE-2099-0000000",
            "published": "2026-01-01T00:00:00.000",
            "lastModified": "2026-01-01T00:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "Synthetic bulk record."}],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                            "baseScore": 5.3,
                        },
                    }
                ]
            },
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "OR",
                            "negate": False,
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:acme:bulkd:1.0:*:*:*:*:*:*:*",
                                }
                            ],
                        }
                    ]
                }
            ],
        }
    }
    # NEXT 614: serialize the one record once and repeat it with a new id. A json.dump of the
    # nested dict per record cost 13 s for the old 80 MiB feed; this writes the same records in
    # ~0.35 s. Only the id differs record to record, as before.
    record = json.dumps(template, separators=(",", ":"))
    id_token = '"id":"CVE-2099-0000000"'
    assert record.count(id_token) == 1
    with feed.open("w", encoding="utf-8") as fh:
        fh.write('{"vulnerabilities":[')
        first = True
        n = 0
        while fh.tell() < target:
            if not first:
                fh.write(",")
            first = False
            n += 1
            fh.write(record.replace(id_token, f'"id":"CVE-2099-{n:07d}"'))
        fh.write("]}")
    size = feed.stat().st_size
    assert 16 * 1024 * 1024 <= size <= 17 * 1024 * 1024
    stats = _import_in_fresh_process(feed, tmp_path / "nvd-large.sqlite")
    assert stats["cves_upserted"] == n
    assert stats["sampled_peak_rss_bytes"] > 0
    # No `VmHWM >= sampled` assertion: the kernel updates its high-water mark lazily, so a sample
    # can read a few hundred KB above it (seen: 111.95 vs 111.65 MB), which would be a flake.
    assert stats["growth_bytes"] > 0 and stats["peak_rss_bytes"] >= stats["baseline_rss_bytes"]
    assert stats["growth_bytes"] < PEAK_RSS_GROWTH_BOUND_BYTES
    assert stats["peak_rss_bytes"] < HARD_RSS_LIMIT_BYTES


def test_fetch_nvd_feeds_refuses_network_when_disallowed(tmp_path):
    store = _store(tmp_path)
    called = []

    def http_get(url, *, dest, max_bytes, **_k):
        called.append(url)
        raise AssertionError("http_get must not be called when allow_network is False")

    with pytest.raises(Exception):
        fetch_nvd_feeds(
            store,
            allow_network=False,
            http_get=http_get,
            api_key=None,
            work_dir=tmp_path / "work",
        )
    assert called == []
    store.close()


def test_fetch_nvd_feeds_skips_gz_when_meta_matches_store(tmp_path):
    store = _store(tmp_path)
    meta_text = SYNTHETIC_META.read_text(encoding="utf-8")
    parsed = parse_nvd_meta(meta_text)
    store.set_meta(
        FeedMeta(
            feed="nvd-2024",
            source_url=NVD_FEED_GZ.format(name="2024"),
            retrieved_at="2026-01-15T00:00:00+00:00",
            last_modified=parsed["lastModifiedDate"],
            content_sha256=parsed["sha256"],
            byte_size=int(parsed["size"]),
            license_name="public domain (Title 17 U.S.C.)",
            attribution="test",
        )
    )
    calls: list[str] = []

    def http_get(url, *, dest, max_bytes, **_k):
        calls.append(url)
        dest.write_text(meta_text, encoding="utf-8")
        data = dest.read_bytes()
        return HttpGetResult(
            final_url=url,
            status=200,
            last_modified=parsed["lastModifiedDate"],
            sha256=hashlib.sha256(data).hexdigest(),
            byte_size=len(data),
        )

    stats = fetch_nvd_feeds(
        store,
        allow_network=True,
        http_get=http_get,
        api_key=None,
        work_dir=tmp_path / "work",
        names=["2024"],
    )
    assert any(u.endswith(".meta") for u in calls)
    assert all(not u.endswith(".json.gz") for u in calls)
    assert stats == [] or all(s.cves_upserted == 0 for s in stats)
    store.close()


def test_decompressed_limit_cleans_up(tmp_path, monkeypatch):
    import scanengine.vulnkb.nvd as nvd

    store = _store(tmp_path)
    # a tiny gz whose uncompressed payload exceeds a patched 1 KiB cap
    payload = json.dumps(
        {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-0000-1999",
                        "vulnStatus": "Analyzed",
                        "descriptions": [{"lang": "en", "value": "x" * 4000}],
                        "configurations": [],
                    }
                }
            ]
        }
    ).encode()
    gz_bytes = gzip.compress(payload, mtime=0)
    meta_text = (
        "lastModifiedDate:2026-01-15T00:00:00.000+00:00\n"
        f"size:{len(payload)}\n"
        "sha256:00\n"
    )
    dest_holder: dict[str, Path] = {}

    def http_get(url, *, dest, max_bytes, **_k):
        dest.parent.mkdir(parents=True, exist_ok=True)
        if url.endswith(".meta"):
            dest.write_text(meta_text, encoding="utf-8")
        else:
            dest.write_bytes(gz_bytes)
            dest_holder["gz"] = dest
        data = dest.read_bytes()
        return HttpGetResult(
            final_url=url,
            status=200,
            last_modified="2026-01-15T00:00:00.000+00:00",
            sha256=hashlib.sha256(data).hexdigest(),
            byte_size=len(data),
        )

    monkeypatch.setattr(nvd, "NVD_MAX_UNCOMPRESSED_BYTES", 1024)
    with pytest.raises(DecompressedSizeLimitError):
        fetch_nvd_feeds(
            store,
            allow_network=True,
            http_get=http_get,
            api_key=None,
            work_dir=tmp_path / "work",
            names=["2024"],
        )
    gz = dest_holder.get("gz")
    assert gz is not None
    assert not gz.exists()
    assert store.get_meta("nvd-2024") is None
    assert store.get_cve("CVE-0000-1999") is None
    store.close()


def test_parse_nvd_meta_keys():
    parsed = parse_nvd_meta(SYNTHETIC_META.read_text(encoding="utf-8"))
    assert "lastModifiedDate" in parsed
    assert "size" in parsed
    assert "sha256" in parsed
    assert parsed["sha256"] == hashlib.sha256(SYNTHETIC.read_bytes()).hexdigest().upper()


# fix wave 3 item 2 (Spark review #2): a CVE REJECTED in a later feed must update the store
def test_wave3_item2_a_cve_rejected_later_is_marked_and_loses_its_matches(tmp_path):
    from scanengine.vulnkb.match_banner import match_banner_layer
    from scanengine.vulnkb.observe import ObservedService
    store = _store(tmp_path)
    with SYNTHETIC.open("rb") as fp:
        stream_import_nvd_json(fp, store, feed="2026")
    svc = ObservedService(device="192.0.2.10", port=8080, banner="Acme WidgetD 1.5", cpe=None,
                          cpes=("cpe:/a:acme:widgetd:1.5",), version="1.5")
    assert "CVE-0000-1001" in {b.cve_id for b in match_banner_layer([svc], store)}
    doc = json.loads(SYNTHETIC.read_text())
    later = [v for v in doc["vulnerabilities"] if v["cve"]["id"] == "CVE-0000-1001"]
    later[0]["cve"]["vulnStatus"] = "Rejected"
    later[0]["cve"]["descriptions"] = [{"lang": "en", "value": "** REJECT ** Not a vulnerability."}]
    modified = dict(doc, vulnerabilities=later)
    import io
    stats = stream_import_nvd_json(io.BytesIO(json.dumps(modified).encode()), store,
                                   feed="modified")
    assert stats.cves_rejected_skipped == 1
    rec = store.get_cve("CVE-0000-1001")
    assert rec is not None and rec.rejected is True
    assert list(store.iter_cpe_matches_for_cve("CVE-0000-1001")) == []
    assert "CVE-0000-1001" not in {b.cve_id for b in match_banner_layer([svc], store)}


def test_wave3_item2_a_rejected_cve_never_seen_before_leaves_a_rejected_row(tmp_path):
    store = _store(tmp_path)
    with SYNTHETIC.open("rb") as fp:
        stream_import_nvd_json(fp, store, feed="synthetic")
    rec = store.get_cve("CVE-0000-1002")
    assert rec is None or rec.rejected is True
    assert list(store.iter_cpe_matches_for_cve("CVE-0000-1002")) == []


def _nvd_server(payload: bytes, shas: list[str], calls: list):
    """Serves nvdcve-2.0-2024: each .meta GET pops the next sha256 from shas."""
    gz_bytes = gzip.compress(payload, mtime=0)

    def http_get(url, *, dest, max_bytes, **_k):
        calls.append(url.rsplit("/", 1)[-1])
        dest.parent.mkdir(parents=True, exist_ok=True)
        if url.endswith(".meta"):
            dest.write_text("lastModifiedDate:2026-01-15T00:00:00.000+00:00\n"
                            f"size:{len(payload)}\nsha256:{shas.pop(0)}\n", encoding="utf-8")
        else:
            dest.write_bytes(gz_bytes)
        data = dest.read_bytes()
        return HttpGetResult(final_url=url, status=200, last_modified=None,
                             sha256=hashlib.sha256(data).hexdigest(), byte_size=len(data))
    return http_get, gz_bytes


def _fetch_2024(store, tmp_path, http_get):
    from unittest import mock
    import scanengine.vulnkb.nvd as nvd_mod
    with mock.patch.object(nvd_mod.NvdRateLimiter, "wait", lambda self: None):
        return _fetch(store, tmp_path, http_get)


def _fetch(store, tmp_path, http_get):
    return fetch_nvd_feeds(store, allow_network=True, http_get=http_get, api_key=None,
                           work_dir=tmp_path / "work", names=["2024"])


# fix wave 3 item 8b: on a sha256 mismatch refetch .meta + .gz once, then mark it incomplete
def test_wave3_item8b_a_mismatch_refetches_meta_and_gz_once(tmp_path):
    payload = SYNTHETIC.read_bytes()
    good = hashlib.sha256(payload).hexdigest()
    calls: list = []
    http_get, _ = _nvd_server(payload, ["00" * 32, good], calls)
    store = _store(tmp_path)
    stats = _fetch_2024(store, tmp_path, http_get)
    assert calls == ["nvdcve-2.0-2024.meta", "nvdcve-2.0-2024.json.gz"] * 2
    assert len(stats) == 1 and store.get_meta("nvd-2024").content_sha256 == good


def test_wave3_item8b_a_second_mismatch_leaves_the_feed_incomplete(tmp_path):
    payload = SYNTHETIC.read_bytes()
    calls: list = []
    http_get, _ = _nvd_server(payload, ["00" * 32, "11" * 32], calls)
    store = _store(tmp_path)
    store.set_meta(FeedMeta(feed="nvd-2024", source_url=NVD_FEED_GZ.format(name="2024"),
                            retrieved_at="2026-01-01T00:00:00+00:00", last_modified="old",
                            content_sha256="22" * 32, byte_size=1, license_name="x",
                            attribution="x"))
    with pytest.raises(HttpError, match="sha256 mismatch"):
        _fetch_2024(store, tmp_path, http_get)
    assert len(calls) == 4
    assert store.get_meta("nvd-2024") is None       # incomplete: the next update re-imports it


# fix wave 3 item 14: byte_size is the size of the file as downloaded, for every feed
def test_wave3_item14_nvd_byte_size_is_the_downloaded_gz_size(tmp_path):
    payload = SYNTHETIC.read_bytes()
    calls: list = []
    http_get, gz_bytes = _nvd_server(payload, [hashlib.sha256(payload).hexdigest()], calls)
    store = _store(tmp_path)
    _fetch_2024(store, tmp_path, http_get)
    assert store.get_meta("nvd-2024").byte_size == len(gz_bytes) != len(payload)
