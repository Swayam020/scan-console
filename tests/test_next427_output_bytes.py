"""NEXT 427 (415 safety r0 out-of-diff finding; C6: external-process calls): the two other external calls that read a
process's output as text, the Chrome PDF print (report.render_pdf via _print_in_group) and the Wazuh ssh read
(wazuh.SshRunner), raised UnicodeDecodeError when the process printed bytes that are not valid UTF-8: the print gave
the console a 500 instead of its PrintError (503), `scan report` a traceback and the engine's report stage the codec's
words; the ssh read failed the whole Wazuh stage on its noise instead of reading the register. Both now decode as UTF-8
whatever the locale (encoding="utf-8", as NEXT 415's probe does) with errors="replace", and every check on the output
means what it meant: an exit code that is not 0 is still the error it was (ssh's stderr tail still quoted; Chrome's
error never quoted its output), a browser that left no PDF still fails, a hung browser is still a timeout, a register line that is not a row is still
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

REAL_RUN = subprocess.run         # taken once at import: a second fake_ssh in one test never wraps the first


def fake_ssh(tmp_path, monkeypatch, out: bytes, err: bytes = b"", code: int = 0, name: str = "ssh"):
    """subprocess.run as the real thing, with the vetted ssh argv swapped for a local script that keeps its stdin in
    `stdin.bin`, prints `out` and `err`, and exits `code`. Every keyword SshRunner passes goes through unchanged."""
    keep = tmp_path / f"{name}-stdin.bin"
    script = sh(tmp_path / name, b"cat > '" + str(keep).encode() + b"'\nprintf '" + octal(out) + b"'\n"
                b"printf '" + octal(err) + b"' >&2\nexit %d\n" % code)
    seen = {}

    def run(argv, **kwargs):
        seen.update(argv=argv, kwargs=kwargs)
        return REAL_RUN([str(script)], **kwargs)
    monkeypatch.setattr(wazuh.subprocess, "run", run)
    (tmp_path / "ssh-pass").write_text("s3cret")
    return SshRunner(HOST, tmp_path / "ssh-pass", partial(siem_ssh_argv, siem_host=HOST)), keep, seen


# AGENTS_PY's wire format since NEXT 429 O1: one JSON array per register row
ROW = b'[6, "pc-a", "192.0.2.5", "any", "active", 1794475000, "Microsoft Windows 11 Pro"]\n'


def test_ssh_output_with_invalid_utf8_reads_and_its_noise_line_is_dropped_and_counted(tmp_path, monkeypatch):
    row = ROW
    runner, keep, seen = fake_ssh(tmp_path, monkeypatch, row + BAD)
    out = runner(AGENTS_PY, [])
    assert "\ufffd" in out and seen["argv"] == siem_ssh_argv([HOST], HOST)   # the vetted argv was the one asked for
    register = parse_agents(out)
    assert [a["ip"] for a in register] == ["192.0.2.5"] and register.dropped == 1
    assert keep.read_bytes() == AGENTS_PY.encode()                   # the script still goes on stdin, byte for byte


def test_a_row_with_invalid_utf8_in_a_free_text_field_still_reads(tmp_path, monkeypatch):
    runner, _, _ = fake_ssh(tmp_path, monkeypatch, b'[7, "pc-\xff", "192.0.2.9", "any", "active", 1794475000, "Win\xfe 11"]\n')
    (agent,) = parse_agents(runner(AGENTS_PY, []))
    assert agent["ip"] == "192.0.2.9" and agent["name"] == "pc-\ufffd" and agent["os"] == "Win\ufffd 11"


def test_ssh_failing_with_invalid_utf8_on_stderr_is_still_a_wazuh_error(tmp_path, monkeypatch):
    runner, keep, _ = fake_ssh(tmp_path, monkeypatch, b"", err=b"Permission denied " + BAD, code=255)
    with pytest.raises(WazuhError, match="ssh exited 255: Permission denied \ufffd"):
        runner(ALERTS_PY, ["2026-11-12T09:20:00", "192.0.2.6"])
    assert keep.read_bytes() == ALERTS_PY.encode()


def test_alerts_with_invalid_utf8_inside_a_string_still_parse(tmp_path, monkeypatch):
    """The alerts answer is JSON: a bad byte inside a string reads as U+FFFD; anything that is not JSON is still the
    ValueError the stage reports, as before."""
    good = b'[{"rule": "5710", "level": 5, "description": "ssh\xff", "agent": "pc-a", "count": 2}]\n'
    runner, _, _ = fake_ssh(tmp_path, monkeypatch, good)
    from scanengine.siem import WazuhSiem
    siem = WazuhSiem(HOST, tmp_path / "ssh-pass", runner=runner)
    assert siem.alerts_since("2026-11-12T09:20:00", "192.0.2.6")[0]["description"] == "ssh\ufffd"
    runner2, _, _ = fake_ssh(tmp_path, monkeypatch, BAD, name="ssh2")
    with pytest.raises(ValueError) as exc:
        WazuhSiem(HOST, tmp_path / "ssh-pass", runner=runner2).alerts_since("2026-11-12T09:20:00", "192.0.2.6")
    assert not isinstance(exc.value, UnicodeDecodeError)


def test_the_scripts_sent_on_stdin_are_ascii():
    """errors="replace" also applies to encoding the input: an ASCII script encodes the same either way (wazuh.py)."""
    assert AGENTS_PY.isascii() and ALERTS_PY.isascii()


def test_ssh_banner_of_invalid_utf8_on_stderr_with_exit_0_still_reads(tmp_path, monkeypatch):
    """The likeliest real trigger (safety r0 NIT-2b): a pre-auth banner on ssh's stderr, the answer itself clean."""
    runner, _, _ = fake_ssh(tmp_path, monkeypatch, ROW, err=b"Welcome \xa9 " + BAD)
    register = parse_agents(runner(AGENTS_PY, []))
    assert [(a["ip"], a["status"]) for a in register] == [("192.0.2.5", "active")] and register.dropped == 0


# --- safety r0 MINOR-1: UTF-8 whatever the locale (a latin-1 locale read b"\xff" as "\xff", not U+FFFD) -------------

def test_the_print_decodes_as_utf8_with_replace(page):
    from test_report_render import FakeChrome
    html_path, pdf_path = page
    printed = FakeChrome()
    report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=printed)
    kwargs = printed.calls[0][1]
    assert (kwargs.get("text"), kwargs.get("encoding"), kwargs.get("errors")) == (True, "utf-8", "replace")


def test_the_ssh_read_decodes_as_utf8_with_replace(tmp_path, monkeypatch):
    runner, _, seen = fake_ssh(tmp_path, monkeypatch, b"")
    runner(AGENTS_PY, [])
    kwargs = seen["kwargs"]
    assert (kwargs.get("text"), kwargs.get("encoding"), kwargs.get("errors")) == (True, "utf-8", "replace")
