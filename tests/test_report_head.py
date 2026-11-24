"""The report and the PDF answer HEAD as well as GET (P1 Task 5 fix 1, C1): the UI asks with HEAD
whether a run has a report. 200 with an empty body when the file exists, 404 when it does not,
on the loopback and on the LAN instance. Synthetic data only."""
import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from helpers import plant_run

RUN_WITH, RUN_WITHOUT = "20261124_120000", "20261124_130000"


def _roots(tmp_path):
    runs, sites = tmp_path / "runs", tmp_path / "sites"
    sites.mkdir()
    plant_run(runs / "lab", RUN_WITH, files={"report.html": "<!doctype html><p>synthetic report</p>", "report.pdf": "%PDF-1.4 synthetic"})
    plant_run(runs / "lab", RUN_WITHOUT)
    return runs, sites


@pytest.fixture(params=["loopback", "lan"])
def client(request, tmp_path):
    runs, sites = _roots(tmp_path)
    if request.param == "lan":
        c = TestClient(create_app(runs, sites, lan_addr="192.0.2.50", lan_password="pw", port=8765), base_url="http://192.0.2.50:8765")
        c.auth = ("x", "pw")
        return c
    return TestClient(create_app(runs, sites, port=8765), base_url="http://127.0.0.1:8765")


@pytest.mark.parametrize("name", ["report", "report.pdf"])
def test_head_is_200_with_an_empty_body_when_the_file_exists(client, name):
    r = client.head(f"/runs/lab/{RUN_WITH}/{name}")
    assert r.status_code == 200 and r.content == b""
    assert client.get(f"/runs/lab/{RUN_WITH}/{name}").status_code == 200


@pytest.mark.parametrize("name", ["report", "report.pdf"])
def test_head_is_404_when_there_is_no_file(client, name):
    assert client.head(f"/runs/lab/{RUN_WITHOUT}/{name}").status_code == 404
