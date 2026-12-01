"""The evaluation corpus (`eval/corpus/`, plan Task 19; spec §8d product loop `:485-489`, §10
`:511-512`): three synthetic cases, each one run folder's read set plus the answer it must give.

This file runs no analysis. It checks the two things that make `scan eval` (Task 20) worth trusting
before a single number is compared: a case holds what `scanengine/analyse.py` READS and none of what
it WRITES, and it holds no real address and no machine name. The numbers themselves are the
harness's to re-derive and diff; an answer it cannot reach is Task 20's failure, not this file's.

`raw/` is one run folder: the stage outputs (`scanengine/inventory.py:160-178`), the vulnerability
rows (`scanengine/vulns.py:35`), the run record (`scanengine/run.py:32-68`) and the agent register
in either format (`scanengine/inventory.py:26-27`). `inventory.json`, `findings.json`, `diff.json`
and `rule-stats.json` are the four analyse regenerates (`scanengine/analyse.py:61-74`), so a fixture
that ships one freezes yesterday's answer — the same trap Task 20 checks from the harness side.

Each case pins its OWN scope (`case.json`'s three lists, which the harness writes into the work
folder), so the corpus does not inherit `sites/example`'s layering, and its OWN vendor table
(`"oui"`, the `{6-hex-prefix: name}` shape `scanengine/oui.py:10-16`). A case with no `oui` runs
with an empty table, which is a legitimate expected state rather than an accident: analyse says so
in the findings (`scanengine/analyse.py:61-64`), and no role can then come from a maker's name.
"""
import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path

import pytest

from scanengine.analyse import NO_VENDOR_TABLE
from scanengine.coverage import FLEET_RULES
from scanengine.rules import load_layers
from scanengine.run import RunState

REPO = Path(__file__).resolve().parents[1]
CONFIG = REPO / "config"                  # the one rules file every run shares (site_rules=None)
EVAL = REPO / "eval"                      # swept for identifiers too (plan Task 21)
CORPUS = EVAL / "corpus"
# the three the plan names, and the two real SSH cases of 29 Nov (VULN-ACCURACY-29N step 1)
CASES = ("core-mixed", "ot-fragile", "routed-unknowns", "ssh-banner-only", "ssh-ubuntu-client-only")

# Spec §10 `:511-512`: the fixtures are synthetic, so these three /24s are the only addresses the
# corpus may hold.
DOC_NETS = tuple(ipaddress.ip_network(n) for n in
                 ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
# What analyse reads, which is the whole of `raw/` bar the register: a case may leave the register
# out (`scanengine/inventory.py:160-178`, `scanengine/vulns.py:35`, `scanengine/run.py:70-75`).
READ_FILES = ("hosts.json", "ports.json", "versions.json", "smb.json", "tls.json", "ssh.json",
              "httpx.json", "nuclei.jsonl", "vulns.json", "run.json")
REGISTER_FILES = ("wazuh_agents.json", "wazuh_agents.txt")    # inventory.py:26-27, read at :145-149
# The four analyse writes (`scanengine/analyse.py:61-74`): derived, so never part of a fixture.
DERIVED_FILES = ("inventory.json", "findings.json", "diff.json", "rule-stats.json")
# The answers `expected.json` freezes and the columns of one rule's row: `got` in
# `scanengine/evalcorpus.py` is this same shape (plan Task 20 `:1007-1015`). A
# `fleet-agent-dark-*` number is AGENTS, not devices (`scanengine/coverage.py:137-148`).
EXPECTED_KEYS = ("devices", "addresses", "findings", "roles", "rule_errors", "warnings",
                 "rule_stats", "vulns")
STATS_COLUMNS = ("fired", "accepted", "false_positive", "expired", "agents")

OUI_PREFIX_RE = re.compile(r"\A[0-9a-f]{6}\Z")
# A dotted quad anywhere, a CIDR (`192.0.2.0/29` asks about 192.0.2.0) and a URL included; a fifth
# part (`1.2.3.4.5`) or a leading digit makes it no address, so no claim either.
IP_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
# Anything that can sit inside a host name, so a name breaks only on a character one cannot hold
# (':', '/', '=', a space, a quote) — the same split the identifier sweep gets out of grep.
TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]")
# A dotted name whose last label is letters: a host. An `_` in a label (wazuh_agents.json) and a
# digits-only token (an address) are not one, so neither has to be excused below.
HOST_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*"
                     r"\.[a-z]{2,}\Z")
MAX_HOST = 15             # the single-label host name limit: nothing synthetic needs a longer name
# The corpus's own vocabulary, named rather than patterned: the files a run folder and a case folder
# hold, the site files a note can cite, and the two product names an oui map or a note can carry.
PRODUCT_WORDS = frozenset({
    "case.json", "expected.json", "run.json", "hosts.json", "ports.json", "versions.json",
    "smb.json", "tls.json", "ssh.json", "httpx.json", "nuclei.jsonl", "vulns.json",
    "wazuh_agents.json", "wazuh_agents.txt", "inventory.json", "findings.json", "rule-stats.json",
    "scope.allow", "scope.deny", "scope.fragile", "site.yml", "rules.yml", "exceptions.yml",
    "doc-range-maker", "scan-console", "standards-oui.ieee.org",
})


def case_dir(name: str) -> Path:
    return CORPUS / name


def raw_dir(name: str) -> Path:
    return case_dir(name) / "raw"


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def eval_files() -> list[Path]:
    """Every file under `eval/`; the corpus is committed, so a missing or empty tree is a failure,
    never a test that quietly has nothing to say."""
    assert EVAL.is_dir(), f"{EVAL} is not there: the corpus holds no file yet"
    files = sorted(p for p in EVAL.rglob("*") if p.is_file())
    assert files, f"{EVAL} holds no file at all"
    return files


def outside_doc(text: str) -> list[str]:
    """Every dotted quad in text that is not a documentation address. A malformed quad counts,
    because a malformed quad is not a documentation address either."""
    out = []
    for found in IP_RE.findall(text):
        try:
            addr = ipaddress.ip_address(found)
        except ValueError:
            out.append(found)
            continue
        if not any(addr in net for net in DOC_NETS):
            out.append(found)
    return out


def is_count(value) -> bool:
    """A frozen number: a whole count, never a bool and never negative."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def test_corpus_holds_the_three_named_cases():
    assert CORPUS.is_dir(), f"{CORPUS} is missing: no case is committed yet"
    assert sorted(p.name for p in CORPUS.iterdir() if p.is_dir()) == sorted(CASES)


@pytest.mark.parametrize("name", CASES)
def test_case_holds_case_expected_and_a_raw_folder(name):
    assert (case_dir(name) / "case.json").is_file(), f"{name}: no case.json"
    assert (case_dir(name) / "expected.json").is_file(), f"{name}: no expected.json"
    raw = raw_dir(name)
    assert raw.is_dir(), f"{name}: no raw/ folder"
    assert [p for p in raw.rglob("*") if p.is_file()], f"{name}: raw/ holds no file"


@pytest.mark.parametrize("name", CASES)
def test_raw_holds_the_files_analyse_reads_and_nothing_it_writes(name):
    """The read set, flat, because the harness copies `raw/*` into one run folder. A derived file
    here is yesterday's answer frozen in place of the run, and a file analyse never reads is a
    fixture claiming a stage output the product cannot look at."""
    raw = raw_dir(name)
    assert raw.is_dir(), f"{name}: no raw/ folder"
    names = sorted({p.name for p in raw.rglob("*")})
    assert [p for p in raw.iterdir() if p.is_dir()] == [], f"{name}: raw/ holds a subfolder"
    extra = [n for n in names if n not in READ_FILES + REGISTER_FILES]
    assert extra == [], f"{name}: raw/ holds a file analyse never reads: {extra}"
    derived = [n for n in names if n in DERIVED_FILES]
    assert derived == [], f"{name}: raw/ ships a file analyse regenerates: {derived}"
    missing = [n for n in READ_FILES if not (raw / n).is_file()]
    assert missing == [], f"{name}: raw/ holds no {missing}, so the case skips part of the read set"


@pytest.mark.parametrize("name", CASES)
def test_raw_run_json_is_a_finished_run_with_no_approval(name):
    """A record the product itself can load, `state: done`, with a `started` that is a fixed stamp:
    a dark agent's age is whole days against it, never against the clock
    (`scanengine/coverage.py:88-106`). No `scope_sha256` — an artefact with no approval, the state
    `fleet_findings` documents at `scanengine/coverage.py:112-121` — so no
    `scope_changed_since_approval` flag can appear and the harness never has to invent a hash. The
    range and the profile it records are the case's own."""
    raw = raw_dir(name)
    assert (raw / "run.json").is_file(), f"{name}: raw/ holds no run.json"
    state = RunState.load(raw)
    assert state.state == "done", f"{name}: run.json state is {state.state!r}, not done"
    assert state.stages, f"{name}: run.json records no stage rows"
    datetime.fromisoformat(state.started)
    case = read_json(case_dir(name) / "case.json")
    assert (state.range, state.profile) == (case.get("range"), case.get("profile"))
    approved = "scope_sha256" in read_json(raw / "run.json")
    assert not approved, f"{name}: run.json carries an approval the case cannot re-derive"


@pytest.mark.parametrize("name", CASES)
def test_case_json_pins_its_own_scope_and_its_own_vendor_table(name):
    """The three scope files are written from these lists, so the case judges itself and nothing is
    inherited from `sites/example`. Every line parses the way the site loader parses it
    (`scanengine/scope.py:33-44`), the range overlaps the case's own allow list (a run over a range
    outside allow scans nothing: `scanengine/scope.py:76-80`), and the optional oui map is the
    prefix-to-name shape `scanengine/oui.py:10-16` returns."""
    case = read_json(case_dir(name) / "case.json")
    assert isinstance(case.get("note"), str) and case["note"], f"{name}: case.json says nothing"
    net = ipaddress.ip_network(case["range"])
    assert net.version == 4, f"{name}: range {case['range']} is not IPv4"
    scope = case["scope"]
    assert sorted(scope) == ["allow", "deny", "fragile"], f"{name}: scope keys are {sorted(scope)}"
    for key, lines in sorted(scope.items()):
        assert isinstance(lines, list), f"{name}: scope.{key} is not a list of CIDRs"
        for line in lines:
            assert isinstance(line, str), f"{name}: scope.{key} holds {line!r}"
            assert ipaddress.IPv4Network(line, strict=False).version == 4
    assert scope["allow"], f"{name}: an empty allow list scans nothing"
    allowed = [ipaddress.IPv4Network(line, strict=False) for line in scope["allow"]]
    assert any(net.overlaps(a) for a in allowed), f"{name}: {net} lies outside its own allow list"
    for prefix, maker in (case.get("oui") or {}).items():
        assert OUI_PREFIX_RE.match(prefix), f"{name}: oui prefix {prefix!r} is not 6 hex digits"
        assert isinstance(maker, str) and maker, f"{name}: oui {prefix} names nobody"


@pytest.mark.parametrize("name", CASES)
def test_expected_json_holds_the_frozen_answers(name):
    """The answers `scan eval` re-derives, each in the shape it counts them in: two whole counts,
    the per-rule and per-role tallies, no rule error, the warnings, and one row per rule that
    fired. Any other key would freeze a figure the harness cannot produce, so nothing in the case
    could ever be shown to match it."""
    exp = read_json(case_dir(name) / "expected.json")
    missing = [k for k in EXPECTED_KEYS if k not in exp]
    assert missing == [], f"{name}: expected.json holds no {' or '.join(missing)}"
    assert is_count(exp["devices"]) and is_count(exp["addresses"])
    assert exp["rule_errors"] == 0, f"{name}: a case whose rules file errors is no baseline"
    for key in ("findings", "roles"):
        assert isinstance(exp[key], dict), f"{name}: {key} is not a name-to-count mapping"
        bad = [k for k, v in exp[key].items() if not isinstance(k, str) or not is_count(v)]
        assert bad == [], f"{name}: {key} holds a non-count at {bad}"
    assert isinstance(exp["warnings"], list), f"{name}: warnings is not a list of lines"
    assert all(isinstance(w, str) for w in exp["warnings"]), f"{name}: a warning is not a line"
    assert isinstance(exp["rule_stats"], dict), f"{name}: rule_stats is not a rule-to-row mapping"
    for rule, row in sorted(exp["rule_stats"].items()):
        absent = [c for c in STATS_COLUMNS if not is_count((row or {}).get(c))]
        assert absent == [], f"{name}: rule_stats {rule} holds no count for {' or '.join(absent)}"


@pytest.mark.parametrize("name", CASES)
def test_expected_json_names_only_rules_and_roles_the_product_can_give(name):
    """The cases run against `config/rules.yml` with `site_rules=None` — the one rules file every
    run shares — so a frozen finding is one of its rules or one of the three fleet rules
    (`scanengine/coverage.py:27-30`), and a frozen role one of its role names or `unknown`."""
    exp = read_json(case_dir(name) / "expected.json")
    ruleset = load_layers(CONFIG / "rules.yml", None)
    assert ruleset.errors == [], f"{name}: config/rules.yml itself errors: {ruleset.errors}"
    ids = {r.id for r in ruleset.rules} | set(FLEET_RULES)
    assert sorted(set(exp["findings"]) - ids) == [], f"{name}: expected.json names no such rule"
    assert sorted(set(exp["rule_stats"]) - ids) == [], f"{name}: rule_stats names no such rule"
    roles = {r.role for r in ruleset.roles} | {"unknown"}
    assert sorted(set(exp["roles"]) - roles) == [], f"{name}: expected.json names no such role"


@pytest.mark.parametrize("name", CASES)
def test_warnings_match_the_vendor_table_the_case_runs_with(name):
    """A case with an `oui` gets the roles a maker's name can give it and has nothing to warn about;
    one without runs with an empty table and must freeze the one thing analyse then says
    (`scanengine/analyse.py:61-64`). `"warnings": []` beside no table is a contradiction: it claims
    a complete run out of a lookup that read nothing."""
    case = read_json(case_dir(name) / "case.json")
    # NEXT 353: the standing certificate "not checked" lines ride in every run's warnings; this test is about the vendor table
    warnings = [w for w in read_json(case_dir(name) / "expected.json")["warnings"] if not w.startswith("Certificate")]
    assert warnings == ([] if case.get("oui") else [NO_VENDOR_TABLE]), f"{name}: {warnings}"


@pytest.mark.parametrize("name", CASES)
def test_a_fleet_answer_only_comes_from_a_register(name):
    """No register, no fleet claim: `inventory.fleet` returns None (`scanengine/inventory.py:63-69`)
    and every device reads `wazuh_checked: false`, so a case that freezes a `fleet-agent-dark-*`
    number has to hold the register it was counted from, and one without it holds no such row."""
    exp = read_json(case_dir(name) / "expected.json")
    fleet = sorted(set(exp["findings"]) & set(FLEET_RULES))
    has_register = any((raw_dir(name) / n).is_file() for n in REGISTER_FILES)
    assert fleet == [] or has_register, f"{name}: {fleet} frozen with no register in raw/"
    if not has_register:
        assert fleet == [], f"{name}: no register, so {fleet} is a claim this run cannot make"


@pytest.mark.parametrize("name", CASES)
def test_agent_register_rows_hold_an_address_a_status_and_a_keepalive(name):
    """The three fields the inventory and the fleet finding read (`scanengine/inventory.py:140-149`,
    `scanengine/coverage.py:95-101`). A keepalive is whole epoch seconds, so the age against
    run.json's own `started` is fixed and the frozen answer stays byte-stable."""
    raw = raw_dir(name)
    assert raw.is_dir(), f"{name}: no raw/ folder"
    path = raw / "wazuh_agents.json"
    if not path.is_file():
        return                                   # the txt form, or no register at all
    rows = read_json(path)
    assert isinstance(rows, list) and rows, f"{name}: {path.name} holds no row"
    for row in rows:
        assert isinstance(row.get("ip"), str) and row["ip"], f"{name}: a row names no address"
        assert isinstance(row.get("status"), str) and row["status"], f"{name}: a row has no status"
        assert type(row.get("last_keepalive")) is int, f"{name}: {row} has no whole-second age"


def test_every_address_in_the_corpus_is_a_documentation_range():
    """Spec §10 `:511-512`: the fixtures are synthetic, never real run data. One regex over the
    whole tree, so a note, a run record or a register row holding a real address fails the same
    way, and the private-range shapes an earlier draft named are caught without being listed."""
    bad = [f"{p.relative_to(REPO)}: {a}" for p in eval_files()
           for a in outside_doc(p.read_text(encoding="utf-8"))]
    assert bad == [], "addresses outside the three documentation ranges: " + ", ".join(sorted(bad))


def test_no_token_in_the_corpus_looks_like_a_long_hostname():
    """A corpus of documentation-range addresses has no machine to name, so a dotted,
    letter-bearing token over the single-label limit is a real host name that got past the
    drafting: a corpus carrying one client's naming stops being the cross-network baseline (spec
    §8d `:485-489`). Dotted file names and the product's own words are excused by name, not by
    pattern, so a new one has to be said out loud."""
    bad = []
    for path in eval_files():
        for token in (t.lower() for t in TOKEN_RE.findall(path.read_text(encoding="utf-8"))):
            if len(token) > MAX_HOST and HOST_RE.match(token) and token not in PRODUCT_WORDS:
                bad.append(f"{path.relative_to(REPO)}: {token}")
    assert bad == [], "host-name-shaped tokens: " + ", ".join(sorted(bad))
