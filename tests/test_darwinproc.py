"""app/darwinproc.py: argv out of a kern.procargs2 buffer. The parser is pure bytes -> list, so it
is tested on any host; the two kernel calls are exercised by the stop tests in test_manager.py
when this suite runs on macOS."""
import sys

from app.darwinproc import parse_procargs2


def buffer(argc: int, exec_path: bytes, padding: int, strings: list[bytes]) -> bytes:
    return (argc.to_bytes(4, sys.byteorder) + exec_path + b"\x00" * padding
            + b"".join(s + b"\x00" for s in strings))


def test_argv_is_the_first_argc_strings_after_the_exec_path_and_its_padding():
    raw = buffer(3, b"/bin/bash", 7, [b"bash", b"/opt/testssl/testssl.sh", b"--mass", b"HOME=/x"])
    assert parse_procargs2(raw) == ["bash", "/opt/testssl/testssl.sh", "--mass"]


def test_the_environment_after_argv_is_never_returned():
    raw = buffer(1, b"/usr/bin/nmap", 1, [b"nmap", b"SECRET=1", b"PATH=/bin"])
    assert parse_procargs2(raw) == ["nmap"]


def test_an_argument_with_spaces_or_none_at_all_stays_one_argument():
    raw = buffer(3, b"/bin/sh", 2, [b"sh", b"", b"a b c"])
    assert parse_procargs2(raw) == ["sh", "", "a b c"]


def test_a_buffer_that_names_no_argv_is_none():
    assert parse_procargs2(b"") is None
    assert parse_procargs2(b"\x00\x00") is None                   # shorter than the count itself
    assert parse_procargs2(buffer(0, b"/bin/sh", 1, [b"sh"])) is None
