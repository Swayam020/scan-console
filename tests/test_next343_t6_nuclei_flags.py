"""NEXT 343 T6 (spec v6 §2.4, §8 T6; I11): the nuclei on this machine lists every flag the guard will inject on a tier
call. Local `-h` only (with -duc, as tools.VERSION_ARGS gives the version probe): no template, no target. Measured on
nuclei 3.11.1 (/data/agentic/briefs/next343-t6-nuclei-flags.md); skipped where no nuclei is installed. If -omit-raw is
ever missing there is no tier nuclei call at all (v6 §2.4, Rulings 5): T7b reads this test's FLAGS."""
import subprocess

import pytest

from scanengine import tools

# (the help line's start, exactly as nuclei 3.11.1 prints it after its indent)
FLAGS = {
    "omit-raw": "-or, -omit-raw ",
    "max-host-error": "-mhe, -max-host-error int ",
    "type": "-pt, -type value[] ",
    "disable-redirects": "-dr, -disable-redirects ",
    "timeout": "-timeout int ",
    "retries": "-retries int ",
    "disable-update-check": "-duc, -disable-update-check ",
}
NUCLEI = tools.find("nuclei")


@pytest.fixture(scope="module")
def help_lines():
    out = subprocess.run([NUCLEI, "-h", "-duc"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    assert out.returncode == 0, out.stderr[-2000:]
    return [line.strip() + " " for line in (out.stdout + out.stderr).splitlines()]


@pytest.mark.skipif(NUCLEI is None, reason="no nuclei binary on this machine")
@pytest.mark.parametrize("flag", sorted(FLAGS))
def test_nuclei_help_lists_the_tier_flag(flag, help_lines):
    want = FLAGS[flag]
    assert any(line.startswith(want) for line in help_lines), (flag, want)


@pytest.mark.skipif(NUCLEI is None, reason="no nuclei binary on this machine")
def test_the_omit_raw_line_is_its_own_flag_not_the_deprecated_include_rr(help_lines):
    """-irr's help line names -omit-raw too ("[DEPRECATED use -omit-raw]"); only the -or line proves the flag."""
    hits = [line for line in help_lines if "-omit-raw" in line]
    assert any(line.startswith("-or, -omit-raw ") for line in hits), hits


@pytest.mark.skipif(NUCLEI is None, reason="no nuclei binary on this machine")
def test_the_protocol_type_flag_accepts_http(help_lines):
    line = next(line for line in help_lines if line.startswith(FLAGS["type"]))
    assert "http" in line.split("Possible values:", 1)[1].replace(",", " ").split()
