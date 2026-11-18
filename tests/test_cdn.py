"""Task 9: the CDN edge table (`config/cdn.yml`) and `scanengine/cdn.py`.

A name target's answer is often a CDN's edge rather than the application behind it, and the run has
to say so instead of grading the edge as the origin. The table is the only source of a label:
`load` reads one config file (a missing or unreadable file is an empty table, a malformed entry is
skipped and counted, never raised — the posture of every other run-folder reader), `label` matches
one response against the table, and `edges` reads a run's whole `httpx.json` and answers
`{url: label}` for the rows it can label.

The evidence is the response, never a port list: a `Server` substring, a response header name only
that CDN sends, or a cookie name it sets, all compared lower-cased. What is read is the row's RAW
`header` object, not `webcarry.header_map`: that one drops `VOLATILE_HEADERS`, which holds `cf_ray`
(webcarry.py:48-51), so the ray id — the clearest sign of the one CDN this table names — could
never be seen through it. Every value here is RFC 2606 (`example.com`) on RFC 5737 (`192.0.2.x`).
"""
import json
from pathlib import Path

import yaml

from scanengine import cdn

CONFIG_CDN = Path(__file__).resolve().parents[1] / "config" / "cdn.yml"

NAME = "app.example.com"
IP = "192.0.2.7"
URL = "https://app.example.com:443"           # the name URL of a merged name row

TABLE = """# Response evidence that this is a CDN's edge, not the application behind it.
cdns:
  - name: cloudflare
    server: [cloudflare]
    headers: [cf-ray]
    cookies: [__cf_bm, cf_clearance]
"""


def table(run_dir: Path, text: str = TABLE):
    """A cdn.yml of the test's own, loaded the way the run loads its config file."""
    path = run_dir / "cdn.yml"
    path.write_text(text, encoding="utf-8")
    return cdn.load(path)


def plant(run_dir: Path, *rows) -> Path:
    """One httpx.json holding these lines, the way the web stage writes it."""
    (run_dir / "httpx.json").write_text("".join(json.dumps(r) + "\n" for r in rows),
                                        encoding="utf-8")
    return run_dir


def row(**over) -> dict:
    """One merged row of a name call: the name URL, the vetted address in `host` (httpx_pairs drops
    a row with no IPv4 there), the name it served under, and the raw `header` object httpx wrote."""
    base = {"port": "443", "url": URL, "input": f"https://{IP}:443", "scheme": "https",
            "host": IP, "name": NAME, "status_code": 200, "content_length": 512}
    return base | over


def test_a_server_header_labels_the_edge(tmp_path):
    plant(tmp_path, row(webserver="cloudflare", header={"server": ["cloudflare"]}))
    assert cdn.edges(tmp_path, table(tmp_path)) == {URL: "cloudflare"}


def test_a_ray_id_header_labels_the_edge_without_a_server_header(tmp_path):
    """No Server line at all: the ray id alone is the edge. header_map would have dropped it."""
    plant(tmp_path, row(header={"cf-ray": ["0e0f0a0b0c0d0e0f-LHR"],
                                "content_type": ["text/html; charset=utf-8"]}))
    assert cdn.edges(tmp_path, table(tmp_path)) == {URL: "cloudflare"}


def test_a_cookie_names_it_too(tmp_path):
    """Several cookies ride one Set-Cookie line; what counts is the name, never the value."""
    plant(tmp_path, row(header={"set_cookie": [
        "__cf_bm=abc123.456; path=/; domain=.example.com; HttpOnly; Secure; SameSite=None, "
        "cf_clearance=xyz.789; path=/"]}))
    assert cdn.edges(tmp_path, table(tmp_path)) == {URL: "cloudflare"}


def test_an_ordinary_server_header_is_not_an_edge(tmp_path):
    """An origin that names itself is not an edge: the table's entries are the only labels."""
    plant(tmp_path, row(webserver="nginx/1.25.3", header={"server": ["nginx/1.25.3"]}))
    assert cdn.edges(tmp_path, table(tmp_path)) == {}


def test_a_row_without_headers_labels_nothing(tmp_path):
    """No `header` object is no response evidence, so the row labels on nothing — even though httpx
    also wrote its Server string in its own field: the header object is cdn's only source."""
    plant(tmp_path, row(webserver="cloudflare"))
    assert cdn.edges(tmp_path, table(tmp_path)) == {}


def test_a_missing_table_labels_nothing(tmp_path):
    """A site with no cdn.yml beside its config: the same rows, no labels, no exception — such a
    site behaves exactly as it did before this table existed."""
    plant(tmp_path, row(webserver="cloudflare", header={"server": ["cloudflare"]}))
    assert cdn.edges(tmp_path, cdn.load(tmp_path / "no-such-dir" / "cdn.yml")) == {}


def test_a_malformed_entry_is_skipped_not_raised(tmp_path):
    """An entry with no server, no header and no cookie says nothing about anything: it is skipped
    and counted, naming itself, and the sound entry next to it still labels."""
    t = table(tmp_path, "cdns:\n"
                        "  - name: nameless\n"
                        "  - name: cloudflare\n"
                        "    server: [cloudflare]\n")
    assert len(t.errors) == 1 and "nameless" in t.errors[0]
    plant(tmp_path, row(header={"server": ["Cloudflare"]}))
    assert cdn.edges(tmp_path, t) == {URL: "cloudflare"}


def test_a_half_written_httpx_json_labels_nothing(tmp_path):
    """A run stopped while httpx was writing leaves a torn line: no labels, and no traceback."""
    plant(tmp_path, row(webserver="cloudflare", header={"server": ["cloudflare"]}))
    with (tmp_path / "httpx.json").open("a", encoding="utf-8") as f:
        f.write('{"port":"8443","url":"https://app.example.com:8443","sch')
    assert cdn.edges(tmp_path, table(tmp_path)) == {URL: "cloudflare"}


def test_the_shipped_table_names_the_proxy_cdn():
    """The shipped table is small on purpose, but it cannot drift empty: it still labels the CDN
    whose proxy ports config/ports.yml's one preset exists for."""
    shipped = cdn.load(CONFIG_CDN)
    assert cdn.label("cloudflare", {}, [], shipped) == "cloudflare"
    first = yaml.safe_load(CONFIG_CDN.read_text(encoding="utf-8"))["cdns"][0]
    assert "cloudflare" in first["server"]
