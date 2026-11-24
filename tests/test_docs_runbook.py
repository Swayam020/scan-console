"""OPS1: the operator runbook (`docs/ops/runbook.md`) stays true to the product it describes.

Every test reads the committed runbook as text; no scan runs and nothing leaves this process. What is
pinned is what an operator copies: every `scan …` line inside a fenced block must parse with the real
argument parser (`scanengine/cli.py` `main`, stopped right after `parse_args`, so no command runs), every
`scan <word>` named in prose must be a real subcommand, every refusal the troubleshooting table quotes
must be a string the engine really prints (`scanengine/` source), and the only addresses in it are the
documentation ranges the README sweep already allows (`tests/test_docs_onboarding.py`). The summary at
the top is capped at ten lines (coord LESSONS rule 5: long docs start with a ≤ 10-line summary).
"""
import argparse
import re
import shlex
from pathlib import Path

import pytest

from scanengine import cli
from test_eval_corpus_fixtures import outside_doc

REPO = Path(__file__).resolve().parents[1]
RUNBOOK = REPO / "docs" / "ops" / "runbook.md"
README = REPO / "README.md"
ENGINE = REPO / "scanengine"
SECTIONS = ("Prerequisites", "Before the window", "After the window", "Standard run",
            "Two-pass run", "Speed", "Scoring", "Stop", "Purge", "Troubleshooting", "Time estimates",
            "Free run")


class _Parsed(Exception):
    """Raised in place of dispatch: the argv parsed, and nothing ran."""

    def __init__(self, parser, args):
        super().__init__("parsed")
        self.parser, self.namespace = parser, args


@pytest.fixture
def parse(monkeypatch):
    """argv -> the parsed namespace, by the CLI's own parser. A bad argv is argparse's SystemExit."""
    real = argparse.ArgumentParser.parse_args

    def stop_after_parse(self, args=None, namespace=None):
        raise _Parsed(self, real(self, args, namespace))

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", stop_after_parse)

    def go(argv):
        try:
            cli.main(argv)
        except _Parsed as parsed:
            return parsed
        raise AssertionError(f"{argv}: main returned without parsing")
    return go


def text() -> str:
    assert RUNBOOK.is_file(), f"{RUNBOOK.relative_to(REPO)} is not written yet"
    return RUNBOOK.read_text(encoding="utf-8")


def headings() -> list[str]:
    return [line[3:].strip() for line in text().splitlines() if line.startswith("## ")]


def section(word: str) -> str:
    """The body of the first `## ` heading that starts with `word`, up to the next `## `."""
    out, seen = [], False
    for line in text().splitlines():
        if line.startswith("## "):
            if seen:
                break
            seen = line[3:].strip().startswith(word)
            continue
        if seen:
            out.append(line)
    assert seen, f"the runbook has no section starting {word!r}"
    return "\n".join(out)


def commands() -> list[str]:
    """Every `scan …` command inside a fenced block: continuations joined, `uv run ` and a trailing
    `  # comment` dropped."""
    blocks = text().split("```")[1::2]
    out = []
    for block in blocks:
        joined = re.sub(r"\\\n\s*", " ", block)
        for line in joined.splitlines():
            line = re.sub(r"\s+#.*$", "", line.strip())
            line = line.removeprefix("uv run ")
            if line.startswith("scan "):
                out.append(line)
    return out


def test_runbook_opens_with_a_summary_of_at_most_ten_lines():
    lines = text().splitlines()
    assert lines[0].startswith("# "), "the runbook does not open with its title"
    first = next(i for i, line in enumerate(lines) if line.startswith("## "))
    summary = [line for line in lines[1:first] if line.strip()]
    assert 1 <= len(summary) <= 10, f"the summary above the first section is {len(summary)} lines"


def test_runbook_has_every_section_the_item_asks_for():
    have = headings()
    missing = [s for s in SECTIONS if not any(h.startswith(s) for h in have)]
    assert missing == [], f"no section for: {missing}"


def test_every_command_in_a_block_parses_with_the_real_cli(parse):
    found = commands()
    assert len(found) >= 12, f"only {len(found)} scan commands in fenced blocks"
    bad = []
    for line in found:
        try:
            parse(shlex.split(line)[1:])
        except SystemExit:                    # argparse's own refusal: a flag or value it rejects
            bad.append(line)
    assert bad == [], "commands the CLI refuses to parse: " + "; ".join(bad)


def test_every_scan_subcommand_named_anywhere_is_real(parse):
    top = parse(["tools"]).parser
    choices = set(next(a for a in top._actions if isinstance(a, argparse._SubParsersAction)).choices)
    named = set(re.findall(r"`(?:uv run )?scan ([a-z][a-z-]*)", text()))
    named |= {shlex.split(c)[1] for c in commands()}
    assert named, "the runbook names no scan subcommand"
    assert named - choices == set(), f"not a scan subcommand: {sorted(named - choices)}"


def test_troubleshooting_quotes_only_refusals_the_engine_prints():
    """The first cell of each troubleshooting row holds the refusal in backticks; each must be a
    literal the engine's source carries, so a reworded message breaks this test, not an operator."""
    source = "\n".join(p.read_text(encoding="utf-8") for p in ENGINE.rglob("*.py"))
    rows = [line for line in section("Troubleshooting").splitlines()
            if line.startswith("| `")]
    assert len(rows) >= 8, f"only {len(rows)} refusal rows"
    quoted = [re.match(r"\| `([^`]+)`", row).group(1) for row in rows]
    absent = [q for q in quoted if q not in source]
    assert absent == [], f"refusals the engine never prints: {absent}"


def test_two_pass_procedure_names_its_steps_and_its_end():
    body = section("Two-pass run")
    for want in ("--stages discover,ports", "autofragile.py", "--strict", "scope.fragile",
                 "new engagement", "--profile standard", "Z0.2"):
        assert want in body, f"the two-pass section never says {want!r}"


def test_time_estimates_are_marked_as_estimates_and_cite_a_source():
    body = section("Time estimates")
    assert "estimate" in body.lower()
    assert "docs/superpowers/specs/2026-11-12-scan-console-design.md" in body
    for profile in ("quick", "standard", "full"):
        assert f"`{profile}`" in body, f"no time line for {profile}"


def test_runbook_addresses_are_documentation_ranges_and_names_are_generic():
    body = text()
    assert outside_doc(body) == [], f"non-documentation addresses: {outside_doc(body)}"
    assert "--site lab" in body, "the runbook's commands do not use the generic site name"


def test_readme_points_at_the_runbook():
    assert "docs/ops/runbook.md" in README.read_text(encoding="utf-8")


def test_speed_section_names_the_default_the_opt_down_and_the_middlebox_check():
    body = section("Speed")
    for want in ("`scale`", "default", "intensity: {preset: today}", "middlebox", "session",
                 "pass_b_fallback"):
        assert want in body, f"the speed section never says {want!r}"


def test_design_spec_points_at_the_scale_preset():
    spec = (REPO / "docs" / "superpowers" / "specs" / "2026-11-12-scan-console-design.md")
    body = spec.read_text(encoding="utf-8")
    assert "intensity: {preset: scale}" in body
    assert "2026-11-20-scan-speed-design.md" in body
