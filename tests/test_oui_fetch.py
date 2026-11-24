"""NEXT 56 (PEN-RECS-24N-3 a): update-oui sends an honest User-Agent and fails in one line;
`scan import-oui FILE` installs a table fetched by hand. No network: urlopen is mocked."""
import io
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


def test_import_oui_is_in_the_usage_text():
    assert "scan import-oui FILE" in cli.__doc__
