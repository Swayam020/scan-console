"""NEXT 56 (PEN-RECS-24N-3 a): update-oui sends an honest User-Agent and fails in one line;
`scan import-oui FILE` installs a table fetched by hand. No network: urlopen is mocked."""
import http.client
import io
import os
import urllib.error
import urllib.request
from importlib import metadata

import pytest

from scanengine import cli, oui

HEADER = "Registry,Assignment,Organization Name,Organization Address\n"


def table(n: int) -> str:
    return HEADER + "".join(f"MA-L,{i:06X},Vendor {i},Example Street\n" for i in range(n))


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def dest(tmp_path, monkeypatch):
    path = tmp_path / "share" / "oui.csv"
    monkeypatch.setattr(oui, "DEFAULT_OUI", path)
    return path


def test_update_oui_sends_an_honest_user_agent(dest, monkeypatch, capsys):
    monkeypatch.setattr(oui, "MIN_MAL_ROWS", 3)
    seen = []

    def fake(req, timeout=None):
        seen.append(req)
        return FakeResp(table(3).encode())
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    assert cli.main(["update-oui"]) == 0
    req = seen[0]
    assert isinstance(req, urllib.request.Request)
    assert req.full_url == oui.OUI_URL
    assert req.get_header("User-agent") == f"scan-console/{metadata.version('scan-console')}"
    assert "3 vendors" in capsys.readouterr().out


def test_update_oui_http_418_is_one_line_and_exit_1(dest, monkeypatch, capsys):
    def fake(req, timeout=None):
        raise urllib.error.HTTPError(oui.OUI_URL, 418, "I'm a teapot", {}, None)
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    assert cli.main(["update-oui"]) == 1
    err = capsys.readouterr().err.strip()
    assert len(err.splitlines()) == 1
    assert "418" in err and "scan import-oui FILE" in err and oui.OUI_URL in err
    assert not dest.exists()


def test_update_oui_network_failure_is_one_line(dest, monkeypatch, capsys):
    def fake(req, timeout=None):
        raise urllib.error.URLError("name resolution failed")
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    assert cli.main(["update-oui"]) == 1
    err = capsys.readouterr().err.strip()
    assert len(err.splitlines()) == 1 and "scan import-oui FILE" in err


def test_import_oui_good_file_is_installed_atomically(dest, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(oui, "MIN_MAL_ROWS", 5)
    src = tmp_path / "in.csv"
    src.write_text(table(7))
    assert cli.main(["import-oui", str(src)]) == 0
    assert capsys.readouterr().out.strip() == f"7 vendors -> {dest}"
    assert len(oui.load_oui(dest)) == 7
    assert not dest.with_suffix(".tmp").exists()


def test_import_oui_empty_file_refused_and_old_table_kept(dest, tmp_path, capsys):
    dest.parent.mkdir(parents=True)
    dest.write_text("old")
    src = tmp_path / "empty.csv"
    src.write_text(HEADER)
    assert cli.main(["import-oui", str(src)]) == 1
    assert "no MA-L rows" in capsys.readouterr().err
    assert dest.read_text() == "old"


def test_import_oui_under_the_floor_refused_and_old_table_kept(dest, tmp_path, capsys):
    dest.parent.mkdir(parents=True)
    dest.write_text("old")
    src = tmp_path / "small.csv"
    src.write_text(table(oui.MIN_MAL_ROWS - 1))
    assert cli.main(["import-oui", str(src)]) == 1
    assert str(oui.MIN_MAL_ROWS) in capsys.readouterr().err
    assert dest.read_text() == "old"


def test_import_oui_missing_file_is_one_line(dest, tmp_path, capsys):
    assert cli.main(["import-oui", str(tmp_path / "nope.csv")]) == 1
    assert len(capsys.readouterr().err.strip().splitlines()) == 1


def mal(n, kind="MA-L"):
    return HEADER + "".join(f"{kind},{i:06X},Vendor {i},Example Street\n" for i in range(n))


def planted(dest, data=b"old"):
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return data


def serve(monkeypatch, body):
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=None: FakeResp(body))


@pytest.mark.parametrize("body", [
    table(3).encode(),                                   # truncated: under the floor
    mal(20000, "MA-M").encode(),                         # the wrong registry, right header
    b"\xff\xfe" + table(20000).encode("latin-1", "replace"),   # not UTF-8
], ids=["truncated", "ma-m", "non-utf8"])
def test_update_oui_refuses_a_bad_download_and_keeps_the_old_table(dest, monkeypatch, capsys, body):
    old = planted(dest)
    serve(monkeypatch, body)
    assert cli.main(["update-oui"]) == 1
    err = capsys.readouterr().err.strip()
    assert len(err.splitlines()) == 1 and "kept the old table" in err
    assert dest.read_bytes() == old
    assert [p.name for p in dest.parent.iterdir()] == ["oui.csv"]


def test_update_oui_incomplete_read_is_one_line(dest, monkeypatch, capsys):
    old = planted(dest)

    class Broken(FakeResp):
        def read(self, *a):
            raise http.client.IncompleteRead(b"abc", 100)
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=None: Broken(b""))
    assert cli.main(["update-oui"]) == 1
    err = capsys.readouterr().err.strip()
    assert len(err.splitlines()) == 1 and "interrupted" in err and "scan import-oui FILE" in err
    assert dest.read_bytes() == old


def test_update_oui_disk_error_is_not_called_a_network_error(dest, monkeypatch, capsys):
    serve(monkeypatch, mal(20000).encode())
    monkeypatch.setattr(oui, "import_table", lambda *a, **k: (_ for _ in ()).throw(PermissionError("denied")))
    assert cli.main(["update-oui"]) == 1
    err = capsys.readouterr().err
    assert "network" not in err and len(err.strip().splitlines()) == 1


def test_user_agent_without_metadata_has_no_invented_version(monkeypatch):
    def boom(name):
        raise metadata.PackageNotFoundError(name)
    monkeypatch.setattr(metadata, "version", boom)
    assert cli._user_agent() == "scan-console"


def test_import_oui_ma_m_file_with_the_right_header_refused(dest, tmp_path, capsys):
    old = planted(dest)
    src = tmp_path / "mam.csv"
    src.write_text(mal(20000, "MA-M"))
    assert cli.main(["import-oui", str(src)]) == 1
    assert "no MA-L rows" in capsys.readouterr().err
    assert dest.read_bytes() == old


def test_import_oui_refuses_directory_symlink_to_directory_and_non_utf8(dest, tmp_path, capsys):
    old = planted(dest)
    d = tmp_path / "adir"
    d.mkdir()
    link = tmp_path / "link"
    link.symlink_to(d)
    bad = tmp_path / "bad.csv"
    bad.write_bytes(b"\xff\xfe" + table(20000).encode("latin-1", "replace"))
    for src in (d, link, bad):
        assert cli.main(["import-oui", str(src)]) == 1
        assert len(capsys.readouterr().err.strip().splitlines()) == 1
    assert dest.read_bytes() == old


def test_import_oui_missing_path_says_does_not_exist_and_no_old_table_claim(dest, tmp_path, capsys):
    assert cli.main(["import-oui", str(tmp_path / "nope.csv")]) == 1
    err = capsys.readouterr().err
    assert "does not exist" in err
    src = tmp_path / "e.csv"
    src.write_text(HEADER)
    assert cli.main(["import-oui", str(src)]) == 1
    assert "kept the old table" not in capsys.readouterr().err      # there was none


def test_import_oui_keeps_the_source_mtime_so_the_doctor_sees_its_age(dest, tmp_path, monkeypatch):
    monkeypatch.setattr(oui, "MIN_MAL_ROWS", 5)
    src = tmp_path / "in.csv"
    src.write_text(table(7))
    os.utime(src, (1_700_000_000, 1_700_000_000))
    oui.import_table(src)
    assert int(dest.stat().st_mtime) == 1_700_000_000


def test_import_oui_leaves_no_temp_after_a_failed_write(dest, tmp_path, monkeypatch):
    old = planted(dest)
    monkeypatch.setattr(oui, "MIN_MAL_ROWS", 5)
    src = tmp_path / "in.csv"
    src.write_text(table(7))

    def fail(a, b):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        oui.import_table(src)
    assert dest.read_bytes() == old
    assert [p.name for p in dest.parent.iterdir()] == ["oui.csv"]


def test_one_fix_constant_is_used_by_doctor_analyse_and_autofragile():
    from scanengine import analyse, autofragile, doctor
    assert oui.FIX == "scan update-oui (online) or scan import-oui FILE (offline)"
    assert doctor.OUI_FIX == oui.FIX
    assert oui.FIX in analyse.NO_VENDOR_TABLE and oui.FIX in analyse.NO_VENDOR_TABLE_RUN
    src = open(autofragile.__file__).read()
    assert "run `scan update-oui`" not in src and src.count("{FIX}") >= 2


def test_import_oui_is_in_the_usage_text():
    assert "scan import-oui FILE" in cli.__doc__
