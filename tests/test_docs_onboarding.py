"""Task 21: the two README sections the fix lines cite, the command block's four new commands,
the example site's exceptions template, and the documentation-range sweep over both committed
docs (spec §8d step 1 `:462-463`, the site loop `:479-482`, §11 `:551`; decisions E5, E1).

Every test here reads a committed file as text — no product code runs, so what is pinned is what
an operator is shown: a doctor or run-gate refusal prints `README: Tool installation`
(`scanengine/doctor.py:62`), so that heading must exist, and the onboarding section must print
the spec §8d steps in the order the plan prints them, refusal codes and all, because it is the
copy a stuck operator reads. The `sites/example/exceptions.yml` template is documentation, not
data: `scanengine/exceptions.py` reads an absent file as no items and no problems (Task 11), so
a template with a live item would silently annotate the example site's findings.

The address sweep is the one `tests/test_eval_corpus_fixtures.py` runs on `eval/` (spec §10
`:511-512`), now pointed at the README as well: the file the plan edits this task is the file
that gains new example addresses, and the doc rule is the one the tests already use
(192.0.2.0/24 and friends).
"""
import re
from pathlib import Path

import yaml

from scanengine import doctor, exceptions, tools
from scanengine.coverage import CoverageConfig
from scanengine.intensity import DEFAULT_INTENSITY
from scanengine.site import load_site
from test_eval_corpus_fixtures import eval_files, outside_doc

REPO = Path(__file__).resolve().parents[1]
README = REPO / "README.md"
EXAMPLE = REPO / "sites" / "example"        # the committed site, read-only in this file
INSTALL = "## Tool installation"            # the section every install fix line cites
ONBOARD = "## Onboarding a new network"     # the four spec §8d steps, in order
STEPS = ("scan site new", "scan doctor", "scan engagement new", "scan run")


def readme_text() -> str:
    return README.read_text(encoding="utf-8")


def section(heading: str) -> str:
    """The lines between a heading line and the next `## ` heading; "" when the heading is
    absent. A `### ` line is a sub-section, so it belongs to the section under it."""
    out, seen = [], False
    for line in readme_text().splitlines():
        if line.startswith(heading):
            seen = True
            continue
        if seen and line.startswith("## "):
            break
        if seen:
            out.append(line)
    return "\n".join(out)


def command_block() -> str:
    """The first fenced block of README.md: the one place that shows the whole CLI."""
    parts = readme_text().split("```")
    assert len(parts) >= 3, "README.md holds no fenced command block"
    return parts[1]


# --- the two sections the fix lines name ------------------------------------------------

def test_readme_carries_the_two_new_sections():
    lines = readme_text().splitlines()
    assert any(line.startswith(INSTALL) for line in lines), "no Tool installation section"
    assert any(line.startswith(ONBOARD) for line in lines), "no Onboarding a new network section"


def test_the_section_a_fix_line_cites_is_the_one_the_readme_has():
    """Decision E5: a fix line never points at a section that does not exist. The heading is
    read out of the doctor's own string (scanengine/doctor.py:62), never retyped here."""
    cited = re.search(r"README: ([^)]+)", doctor.INSTALL).group(1)
    assert section(f"## {cited}"), f"a fix line cites README: {cited} and no such section exists"


def test_tool_installation_names_every_binary():
    """One line per name in tools.BINARIES (scanengine/tools.py:14-16): the section must say
    what each tool is for, not just that the product has eight of them."""
    body = section(INSTALL).lower()
    missing = [n for n in sorted(tools.BINARIES) if n not in body]
    assert missing == [], f"the Tool installation section never names: {missing}"


def test_tool_installation_carries_the_answers_a_missing_tool_asks_for():
    """Why ~/.local/bin is searched before PATH, that a found binary must pass the identity
    check, that the three raw-socket tools need root or cap_net_raw, and the two commands the
    age checks print (scanengine/tools.py:3-4, :35-39, :89-99; the OUI and KB fix lines)."""
    body = section(INSTALL)
    assert "identity" in body.lower(), "the identity check is never mentioned"
    for want in ("~/.local/bin", "cap_net_raw",
                 "scan update-oui", "scan update-kb", "scan import-kb"):
        assert want in body, f"the Tool installation section says nothing about {want!r}"


# --- the onboarding steps, in the order the plan prints them -----------------------------

def test_onboarding_steps_are_printed_in_their_spec_order():
    """One regex walk over the section, so the four commands must appear in spec §8d order
    (site new, doctor, engagement new, run) — an index of headings can never drop the one a
    fix line cites again, and a reworded step cannot move past its neighbours."""
    body = section(ONBOARD)
    pattern = ".*?".join(re.escape(step) for step in STEPS)
    assert re.search(pattern, body, re.DOTALL), f"the onboarding section does not print {STEPS} in order"
    for flag in ("--detect", "--confirm", "--operator"):
        assert flag in body, f"the doctor step never mentions {flag}"


def test_onboarding_names_the_refusal_a_new_site_will_hit():
    """What a refusal looks like (one stderr line, exit 2, scanengine/cli.py:30) and the two
    facts that decide it: a blocking check stops a run, --allow-gaps starts it anyway (E1)."""
    body = section(ONBOARD)
    assert "stderr" in body, "the refusal's shape is not stated"
    assert "exit 2" in body, "the refusal's exit code is not stated"
    assert "blocking" in body.lower() and "--allow-gaps" in body


# --- the command block stays the whole CLI ------------------------------------------------

def test_command_block_shows_the_whole_cli():
    """The four commands M7 added, each inside the first fenced block; the existing lines of
    that block are otherwise untouched."""
    block = command_block()
    for cmd in ("scan site new", "scan doctor", "scan stats", "scan eval"):
        assert cmd in block, f"the command block holds no line for {cmd}"


# --- the example exceptions template: all comment, no live item ---------------------------

def test_example_exceptions_template_parses_to_no_live_items():
    """The template lives beside the example's site.yml and holds no live item, so the example
    site's findings are unchanged by its existence: every item is a comment, at most an empty
    `exceptions:` key may sit at the top level."""
    path = EXAMPLE / exceptions.EXCEPTIONS_FILE
    assert path.is_file(), "the commented exceptions template is not committed yet"
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert raw is None or isinstance(raw, dict), \
        f"the template's top level is {type(raw).__name__}, not a mapping"
    assert (raw or {}).get(exceptions.EXCEPTIONS_KEY) in (None, []), \
        "the template carries a live item: the example site's findings would change"


def test_the_template_promises_what_the_site_loop_promises():
    """The two promises spec §8d :481-482 makes of an exception, the two decision words and the
    expiry key, all present in the comments a site copies from."""
    text = (EXAMPLE / exceptions.EXCEPTIONS_FILE).read_text(encoding="utf-8")
    for want in ("accepted-risk", "false-positive", "expires",
                 "stays in the report", "annotates nothing"):
        assert want in text, f"the template never mentions {want!r}"


def test_example_site_loads_unchanged_by_the_template(monkeypatch):
    """The template is documentation: what the example site loads as must be what it always
    loaded — no SIEM, the product's fleet-coverage and intensity defaults."""
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    site = load_site("example")
    assert (site.dir / exceptions.EXCEPTIONS_FILE).is_file()
    assert site.siem_type == "none"
    assert site.coverage == CoverageConfig()
    assert site.intensity == DEFAULT_INTENSITY


# --- the documentation-range sweep, now over the README too --------------------------------

def test_every_address_in_the_readme_and_the_corpus_is_a_documentation_range():
    """The same regex sweep tests/test_eval_corpus_fixtures.py runs over `eval/`, pointed at
    README.md as well: the sections added this task carry example commands and an example
    scope, and the only addresses they may carry are the three documentation /24s."""
    bad = [f"{path.relative_to(REPO)}: {a}" for path in [README, *eval_files()]
           for a in outside_doc(path.read_text(encoding="utf-8"))]
    assert bad == [], "addresses outside the three documentation ranges: " + ", ".join(sorted(bad))


# --- the one-click free run (Z0.4, plan Task 6) -------------------------------------------------

ONE_CLICK = "## One-click free run"


def test_readme_one_click_section_says_what_the_command_does():
    """The section a free/internal user reads: the one command, the one-time acknowledgement and
    its token, what asks again, the 8 h limit, and that an empty deny list is not a fault."""
    body = section(ONE_CLICK)
    assert body, "no One-click free run section"
    for want in ("scan quickstart", "--i-am-authorised", "--remove", "8 h", "once",
                 "scope.deny", "no_deny_list", "fragile"):
        assert want in body, f"the one-click section never mentions {want!r}"
    assert "scan quickstart" in command_block()
