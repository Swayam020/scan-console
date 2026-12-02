"""NEXT 427 (415 safety r0 out-of-diff finding; C6: external-process calls): the two other external calls that read a
process's output as text, the Chrome PDF print (report.render_pdf via _print_in_group) and the Wazuh ssh read
(wazuh.SshRunner), raised UnicodeDecodeError when the process printed bytes that are not valid UTF-8: the print gave
the console a 500 instead of its PrintError (503) and the report step a crash; the ssh read failed the whole Wazuh
stage on its noise instead of reading the register. Both now decode with errors="replace", and every check on the
output means what it meant: an exit code that is not 0 is still the error it was (its stderr tail still quoted), a
browser that left no PDF still fails, a hung browser is still a timeout, a register line that is not a row is still
dropped and counted, and the script still goes on stdin byte for byte. Real local processes in tmp_path only (a fake
Chrome, a fake ssh swapped in for the argv the guard vetted): no browser, no ssh, no network."""
import subprocess
from functools import partial

import pytest

from scanengine import report, wazuh
from scanengine.guard import siem_ssh_argv
from scanengine.wazuh import AGENTS_PY, ALERTS_PY, SshRunner, WazuhError, parse_agents

BAD = b"\xff\xfe\x80 noise \xc3\n"          # never valid UTF-8: a lone continuation byte, a cut-off sequence
HOST = "siem-reader@198.51.100.9"           # documentation range; no real host is contacted


def octal(data: bytes) -> bytes:
    return b"".join(b"\\%03o" % c for c in data)


def sh(path, body: bytes):
    path.write_bytes(b"#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


# --- the Chrome print -----------------------------------------------------------------------------

def chrome(tmp_path, *, pdf=True, code=0, hang=False):
    """A stand-in browser: prints BAD on stdout and stderr, then (optionally) writes the PDF where it was told to,
    hangs, and exits `code`."""
    body = (b'for a in "$@"; do case "$a" in --print-to-pdf=*) out="${a#--print-to-pdf=}";; esac; done\n'
            b"printf '" + octal(BAD) + b"'\nprintf '" + octal(BAD) + b"' >&2\n")
    if pdf:
        body += b"printf '%%PDF-1.7 fake' > \"$out\"\n"
    if hang:
        body += b"sleep 30\n"
    body += b"exit %d\n" % code
    return str(sh(tmp_path / "chrome", body))


@pytest.fixture
def page(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    html_path = run / "report.html"
    html_path.write_text("<!doctype html><p>x</p>", encoding="utf-8")
    return html_path, run / "report.pdf"


def test_a_browser_printing_invalid_utf8_still_prints_the_pdf(tmp_path, page):
    html_path, pdf_path = page
    assert report.render_pdf(html_path, pdf_path, chrome=chrome(tmp_path)) == pdf_path
    assert pdf_path.read_bytes() == b"%PDF-1.7 fake"
    assert not list(pdf_path.parent.glob(report.PROFILE_PREFIX + "*"))     # the profile still goes


def test_a_failing_browser_printing_invalid_utf8_is_still_a_print_error(tmp_path, page):
    html_path, pdf_path = page
    with pytest.raises(report.PrintError, match="Chrome exited 3"):
        report.render_pdf(html_path, pdf_path, chrome=chrome(tmp_path, code=3))
    assert not pdf_path.exists()


def test_a_browser_printing_invalid_utf8_and_no_pdf_still_fails(tmp_path, page):
    html_path, pdf_path = page
    with pytest.raises(report.PrintError, match="left no PDF behind"):
        report.render_pdf(html_path, pdf_path, chrome=chrome(tmp_path, pdf=False))


def test_a_hung_browser_that_printed_invalid_utf8_is_still_a_timeout(tmp_path, page):
    """The read after the group kill decodes what the browser printed before it hung: it must not raise either."""
    html_path, pdf_path = page
    with pytest.raises(report.PrintError, match="did not finish in 1 s"):
        report.render_pdf(html_path, pdf_path, chrome=chrome(tmp_path, pdf=False, hang=True), timeout=1)
    assert not list(pdf_path.parent.glob(report.PROFILE_PREFIX + "*"))


# --- the Wazuh ssh read ---------------------------------------------------------------------------

def fake_ssh(tmp_path, monkeypatch, out: bytes, err: bytes = b"", code: int = 0):
    """subprocess.run as the real thing, with the vetted ssh argv swapped for a local script that keeps its stdin in
    `stdin.bin`, prints `out` and `err`, and exits `code`. Every keyword SshRunner passes goes through unchanged."""
    keep = tmp_path / "stdin.bin"
    script = sh(tmp_path / "ssh", b"cat > '" + str(keep).encode() + b"'\nprintf '" + octal(out) + b"'\n"
                b"printf '" + octal(err) + b"' >&2\nexit %d\n" % code)
    real, seen = subprocess.run, {}

    def run(argv, **kwargs):
        seen["argv"] = argv
        return real([str(script)], **kwargs)
    monkeypatch.setattr(wazuh.subprocess, "run", run)
    (tmp_path / "ssh-pass").write_text("s3cret")
    return SshRunner(HOST, tmp_path / "ssh-pass", partial(siem_ssh_argv, siem_host=HOST)), keep, seen


def test_ssh_output_with_invalid_utf8_reads_and_its_noise_line_is_dropped_and_counted(tmp_path, monkeypatch):
    row = b"6|pc-a|192.0.2.5|any|active|1794475000|Microsoft Windows 11 Pro\n"
    runner, keep, seen = fake_ssh(tmp_path, monkeypatch, row + BAD)
    out = runner(AGENTS_PY, [])
    assert "�" in out and seen["argv"][0] == "ssh"              # the vetted argv was the one asked for
    register = parse_agents(out)
    assert [a["ip"] for a in register] == ["192.0.2.5"] and register.dropped == 1
    assert keep.read_bytes() == AGENTS_PY.encode()                   # the script still goes on stdin, byte for byte


def test_a_row_with_invalid_utf8_in_a_free_text_field_still_reads(tmp_path, monkeypatch):
    runner, _, _ = fake_ssh(tmp_path, monkeypatch, b"7|pc-\xff|192.0.2.9|any|active|1794475000|Win\xfe 11\n")
    (agent,) = parse_agents(runner(AGENTS_PY, []))
    assert agent["ip"] == "192.0.2.9" and agent["name"] == "pc-�" and agent["os"] == "Win� 11"


def test_ssh_failing_with_invalid_utf8_on_stderr_is_still_a_wazuh_error(tmp_path, monkeypatch):
    runner, keep, _ = fake_ssh(tmp_path, monkeypatch, b"", err=b"Permission denied " + BAD, code=255)
    with pytest.raises(WazuhError, match="ssh exited 255: Permission denied �"):
        runner(ALERTS_PY, ["2026-11-12T09:20:00", "192.0.2.6"])
    assert keep.read_bytes() == ALERTS_PY.encode()


def test_alerts_with_invalid_utf8_inside_a_string_still_parse(tmp_path, monkeypatch):
    """The alerts answer is JSON: a bad byte inside a string reads as U+FFFD; anything that is not JSON is still the
    ValueError the stage reports, as before."""
    good = b'[{"rule": "5710", "level": 5, "description": "ssh\xff", "agent": "pc-a", "count": 2}]\n'
    runner, _, _ = fake_ssh(tmp_path, monkeypatch, good)
    from scanengine.siem import WazuhSiem
    siem = WazuhSiem(HOST, tmp_path / "ssh-pass", runner=runner)
    assert siem.alerts_since("2026-11-12T09:20:00", "192.0.2.6")[0]["description"] == "ssh�"
    runner2, _, _ = fake_ssh(tmp_path, monkeypatch, BAD)
    with pytest.raises(ValueError) as exc:
        WazuhSiem(HOST, tmp_path / "ssh-pass", runner=runner2).alerts_since("2026-11-12T09:20:00", "192.0.2.6")
    assert not isinstance(exc.value, UnicodeDecodeError)


def test_the_scripts_sent_on_stdin_are_ascii():
    """errors="replace" also applies to encoding the input: an ASCII script encodes the same either way (wazuh.py)."""
    assert AGENTS_PY.isascii() and ALERTS_PY.isascii()
