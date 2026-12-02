"""NEXT 415 (393 r0 safety; C6: which binaries run): a found tool whose version or identity probe printed bytes that are not
valid UTF-8 raised UnicodeDecodeError in tools._probe (text=True): the whole inventory failed, `scan run` crashed at start and
the console's Scan page returned 500. The probe now decodes as UTF-8 with errors="replace": a banner with no identity words
is WRONG (never runs a scan), a version line still reads. getcap's output (it prints the tool's path, which may hold such
bytes) is decoded the same way; a path that no longer matches grants nothing (fail closed). Local scripts in tmp_path only:
no tool, no network."""
import subprocess

from scanengine import tools


def script(tmp_path, name, out: bytes):
    path = tmp_path / name
    path.write_bytes(b"#!/bin/sh\nprintf '" + b"".join(b"\\%03o" % c for c in out) + b"'\n")
    path.chmod(0o755)
    return path


def test_a_probe_printing_invalid_utf8_never_raises(tmp_path):
    path = script(tmp_path, "nuclei", b"\xff\xfe\x80 junk\n")
    text, timed_out = tools._probe(str(path), [], subprocess.run, 10)
    assert timed_out is False and "junk" in text and "�" in text


def test_a_banner_of_invalid_bytes_is_the_wrong_binary(tmp_path):
    path = script(tmp_path, "nuclei", b"\xff\xfe\xfd\n")
    assert tools.identity_check("nuclei", str(path)) is tools.Identity.WRONG
    assert tools.identify("nuclei", str(path)) is False


def test_a_version_line_beside_invalid_bytes_still_reads(tmp_path):
    path = script(tmp_path, "nmap", b"\xff\xfe\nNmap version 7.95 ( https://nmap.org )\n")
    assert tools.version("nmap", str(path)) == "7.95"


def test_the_probing_inventory_survives_and_rejects_the_binary(tmp_path):
    script(tmp_path, "nuclei", b"\xff\xfe\xfd\n")
    infos = tools.inventory(search=str(tmp_path), probe=True)
    assert infos["nuclei"].path and infos["nuclei"].version is None
    assert "nuclei" not in tools.paths(infos)


def test_getcap_printing_invalid_utf8_grants_nothing_and_never_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(tools.os, "geteuid", lambda: 1000)
    fake = script(tmp_path, "fake-getcap", b"/opt/\xffnaabu cap_net_raw=ep\n")

    def run(cmd, **kwargs):
        assert cmd[0] == "getcap"
        return subprocess.run([str(fake)], **kwargs)
    assert tools.has_raw_caps("/opt/naabu", run=run) is False
