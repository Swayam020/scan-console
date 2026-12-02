"""`scan eval`: the corpus under `eval/corpus/` run offline, in this process.

Spec §8d's product loop (`:483-487`) asks for an eval harness that works without a target and
without tools, so this module calls `scanengine.analyse.analyse` over a case's own raw files: no
stage, no site folder, no tool, no network, and the one rules file every run shares
(`config/rules.yml`, with `site_rules=None`). What comes back is therefore the product's own answer
on the product's own rules, which is what makes the corpus a regression test for the rules and not
for this module: an edit that moves one count fails a case (Task 19 committed the cases and their
frozen answers, `eval/corpus/*/expected.json`).

Per case: `<work_root>/<case>/raw/<run id>/` is made, the case's `raw/*` copied into it, the case's
own three scope files written beside it, and the analysis run. The work folder is never a runs root:
a run-id folder under `runs/<site>/` is listed as a run by app/console.py:57-63 and a case folder at
a runs root is listed as a site by app/console.py:129-135, which is what fills the New-scan page's
site list (app/web_scans.py:57), where `load_site` would refuse it for having no `site.yml`. The
case folder itself is only ever read, so a `scan eval` on a dirty checkout stays a pure read.

A case may also hold `kb.json` beside `case.json` (VULN-ACCURACY-29N): a knowledge base in small
(the NVD text, CPE ranges, OVAL rows and KEV ids the real lookup used). The harness then builds a
throw-away KB from it in the work folder and runs the vulns step over the case's services before
analyse, so the corpus tests the CVE engine itself (`scanengine/vulnkb/model.py`) and not only the
rules over a frozen vulns.json; the case's own `raw/vulns.json` is overwritten in the run folder.

What is compared is the eight answers `expected.json` freezes, in the order it freezes them
(tests/test_eval_corpus_fixtures.py:51-56), counted back out of the three files the analysis just
wrote. A `fleet-agent-dark-*` number is AGENTS and not devices (`scanengine/coverage.py:137-148`:
those findings carry no devices at all), so a thin run that lost four agents from a register it never
scanned cannot read as four more devices."""
import json
import os
import shutil
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from scanengine import cdn, inventory, samehost, vulns
from scanengine.analyse import analyse
from scanengine.coverage import FLEET_RULES, CoverageConfig
from scanengine.report_vulns import POSSIBLE_SHORT, band, reason_of, tier
from scanengine.roles import role as device_role
from scanengine.run import new_run_dir
from scanengine.scope import Scope

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config"             # the same product defaults a live run reads (cli.py:123-124)
CASES = ROOT / "eval" / "corpus"     # the corpus; SCAN_EVAL_CORPUS overrides it, read at call
CORPUS_ENV = "SCAN_EVAL_CORPUS"      # the way runs_dir() reads SCAN_RUNS_DIR (cli.py:138-143)
CASE_FILE, EXPECTED_FILE, KB_FILE = "case.json", "expected.json", "kb.json"
RAW = "raw"                          # the case's read set, and the folder the run folder sits under
SCOPE_KEYS = ("allow", "deny", "fragile")     # the three files Scope.load reads (scope.py:54-58)
# The four files analyse writes (scanengine/analyse.py:61-74): a fixture holding one is judged
# against the answer the corpus itself wrote rather than against this run's, which is the same rule
# tests/test_eval_corpus_fixtures.py:137-150 checks from the corpus side.
DERIVED_FILES = ("inventory.json", "findings.json", "diff.json", "rule-stats.json")
# The answers expected.json freezes and the columns of one rule's row: `got` is this shape, so a
# `--freeze` reads as a change of numbers and not as a reformat.
EXPECTED_KEYS = ("devices", "addresses", "findings", "roles", "rule_errors", "warnings",
                 "rule_stats", "vulns")
STATS_COLUMNS = ("fired", "accepted", "false_positive", "expired", "agents")
# The two answers keyed by rule id, and so the two `freeze` breaks over one line per rule: a rule
# edit then moves one line of its own, which is the diff an operator puts in a commit message.
RULE_KEYS = ("findings", "rule_stats", "vulns")


class EvalError(ValueError):
    """This case cannot be run at all: a name that is no folder, a corpus holding none, an
    unreadable `case.json`, or a case folder holding no `raw/`. A refusal and not a skip, because an
    evaluation over an empty selection would read as a green one; a ValueError, so the CLI's
    catch-all turns it into one line on stderr and exit 2, the way `import-harness` refuses a folder
    holding no `hosts.json` (cli.py:518-520, and the catch-all at the end of `main`)."""


@dataclass(frozen=True)
class CaseResult:
    """One case, as the run answered it: `got` in `expected.json`'s shape, one line per key whose
    answer moved in `diffs` (sorted, so two runs over the same tree print the same bytes), and what
    stopped the harness comparing at all in `problems`."""
    case: str
    got: dict
    diffs: list[str]
    problems: list[str]


def corpus_root() -> Path:
    """The corpus this call reads: SCAN_EVAL_CORPUS when the caller set it — the way a test points
    the command at a copy of the corpus — and this repo's eval/corpus otherwise."""
    override = os.environ.get(CORPUS_ENV)
    return Path(override) if override else CASES


def run_cases(names: list[str] | None, *, root: Path | None = None,
              work_root: Path | None = None) -> list[CaseResult]:
    """The named cases, in the order named, or every case folder of the corpus when none was named.
    Every name is checked before one case runs, so a typo refuses the call instead of quietly
    shortening it, and a corpus with nothing in it is a refusal: nothing ran is not the claim that
    everything matched."""
    base = Path(root) if root is not None else corpus_root()
    if not base.is_dir():
        raise EvalError(f"{base}: no such corpus folder")
    chosen = list(names) if names else sorted(p.name for p in base.iterdir() if p.is_dir())
    missing = [n for n in chosen if not (base / n).is_dir()]
    if missing:
        raise EvalError(f"{base}: no such case: {', '.join(missing)}")
    if not chosen:
        raise EvalError(f"{base}: this corpus holds no case folder, so nothing was evaluated")
    return [run_case(base / n, work_root=work_root) for n in chosen]


def run_case(case_dir: Path, *, work_root: Path | None = None) -> CaseResult:
    """One case, start to finish: its raw files into a run folder of the work folder, the case's own
    scope, `analyse`, the three files it wrote read back and counted, and the answer compared with
    this case's own `expected.json`. Nothing is ever written into the case folder."""
    case_dir = Path(case_dir)
    raw = case_dir / RAW
    if not raw.is_dir():
        raise EvalError(f"{case_dir.name}: {raw} holds no {RAW} folder, so this case has nothing "
                        f"for analyse to read")
    shipped = [name for name in DERIVED_FILES if (raw / name).exists()]
    if shipped:
        # nothing is run over such a folder: the answer compared would be the one the corpus itself
        # wrote, which is a frozen yesterday and not this run's
        return CaseResult(case_dir.name, {}, [],
                          [f"{case_dir.name}: {RAW}/{name}: a fixture holds a file analyse "
                           f"regenerates" for name in shipped])
    spec = _case_spec(case_dir)
    with _work_folder(case_dir.name, work_root) as work:
        run_dir = new_run_dir(work / RAW, datetime.now())     # a run-id name, the way a run starts
        shutil.copytree(raw, run_dir, dirs_exist_ok=True)
        scope = _write_scope(spec, work / "scope")
        if (case_dir / KB_FILE).is_file():
            kb = build_kb(_read(case_dir / KB_FILE), work / "vulnkb.sqlite")
            res = vulns.run_vulns(run_dir, samehost.merge(inventory.build(run_dir, spec.get("oui") or {}, scope,
                                                                          cdn.load(CONFIG / "cdn.yml"))), kb)
            if res.state != "done":
                raise EvalError(f"{case_dir / KB_FILE}: the vulns step did not run ({res.reason})")
        analyse(run_dir, CONFIG, scope, spec.get("oui") or {}, spec["range"], spec["profile"],
                site_rules=None, coverage=CoverageConfig(), scope_sha256=None)
        got = _count(_read(run_dir / "inventory.json"), _read(run_dir / "findings.json"),
                     _read(run_dir / "rule-stats.json"), _read(run_dir / vulns.VULNS_JSON))
    diffs, problems = _compare(case_dir.name, got, _expected(case_dir))
    return CaseResult(case_dir.name, got, diffs, problems)


def freeze(case_dir: Path, result: CaseResult) -> None:
    """`--freeze`: this run's answer becomes this case's `expected.json`, written in the shape the
    corpus is committed in (`_freeze_text`): a deliberate change is then a one-command re-baseline
    whose diff is a change of numbers, and the three committed cases rewrite to the very bytes they
    carry. A run with a problem writes nothing: freezing an analysis that was never compared with
    the file would quietly fill the hole the problem just named."""
    if result.problems:
        return
    (Path(case_dir) / EXPECTED_FILE).write_text(_freeze_text(result.got), encoding="utf-8")


def _freeze_text(got: dict) -> str:
    """`expected.json` as the corpus holds it: this module's key order, one space of indent, one
    trailing newline, and one line per answer — the two rule-keyed answers excepted, which get one
    line per rule and a rule's row whole on that line, so a re-baseline reads as counts moving and
    never as a reformat. `got` is already sorted (see `_count`), so these bytes follow from the run
    and from nothing else, and the frozen file a freeze rewrites is the frozen file it read."""
    answers = []
    for key in EXPECTED_KEYS:
        value = got[key]
        if key in RULE_KEYS and value:
            rows = ",\n".join(f'  {json.dumps(rule)}: {json.dumps(row)}'
                              for rule, row in value.items())
            answers.append(f' "{key}": {{\n{rows}\n }}')
        else:                                    # a count, a list, or a rule map that stayed empty
            answers.append(f' "{key}": {json.dumps(value)}')
    return "{\n" + ",\n".join(answers) + "\n}\n"


@contextmanager
def _work_folder(case: str, work_root: Path | None):
    """Where one case's run folder goes: `<work_root>/<case>/`, which the caller keeps and may
    inspect, or a temp folder of the harness's own, gone when the case is done. Neither is ever a
    runs root — see this module's docstring — and no case is ever run inside the corpus."""
    if work_root is not None:
        yield Path(work_root) / case
        return
    with tempfile.TemporaryDirectory(prefix=f"scan-eval-{case}-") as tmp:
        yield Path(tmp)


def _case_spec(case_dir: Path) -> dict:
    """`case.json`, checked as far as running it needs: the scope it judges itself by and the range
    and profile it was made over are its own, so a case inherits nothing from `sites/example`
    (tests/test_eval_corpus_fixtures.py:174-197 holds the same rules from the fixture side)."""
    spec = _read(case_dir / CASE_FILE)
    if not isinstance(spec, dict):
        raise EvalError(f"{case_dir / CASE_FILE}: not an object")
    for key in ("range", "profile"):
        if not isinstance(spec.get(key), str) or not spec[key]:
            raise EvalError(f"{case_dir / CASE_FILE}: no {key} to run this case over")
    scope = spec.get("scope")
    if not isinstance(scope, dict) or not scope.get("allow"):
        raise EvalError(f"{case_dir / CASE_FILE}: no scope.allow, so nothing is in scope")
    return spec


def _write_scope(spec: dict, folder: Path) -> Scope:
    """The case's three scope files, one CIDR per line, and the `Scope` analyse wants: the same three
    names and the same parser a site folder's scope is read with (scanengine/scope.py:33-58)."""
    folder.mkdir(parents=True, exist_ok=True)
    for key in SCOPE_KEYS:
        lines = [str(line) for line in (spec["scope"].get(key) or [])]
        (folder / f"scope.{key}").write_text("".join(f"{line}\n" for line in lines),
                                             encoding="utf-8")
    return Scope.load(folder)


def _fleet_agents(finding: dict) -> int:
    """A device-less fleet finding's size, read off its own agent list
    (scanengine/coverage.py:133-148); such a finding names no device, so a finding of one is one
    agent and one of forty is forty."""
    agents = finding.get("agents")
    return len(agents) if isinstance(agents, list) else 0


def build_kb(spec: dict, path: Path) -> Path:
    """`kb.json` as a VulnStore at `path`: each CVE with its description, CVSS and one OR'ed CPE
    range on `vendor:product`, the OVAL rows and the KEV ids, and one dated meta row per feed so
    the step can date its knowledge. Never the operator's KB: a file of the work folder."""
    from scanengine.vulnkb.store import (CpeMatch, CveRecord, FeedMeta, KevRecord,
                                         OvalPackageState, VulnStore)
    if not isinstance(spec, dict) or not isinstance(spec.get("cves"), list) or not spec["cves"]:
        raise EvalError(f"{path.name}: kb.json holds no cves list")
    store = VulnStore(path)
    store.initialize()
    try:
        for c in spec["cves"]:
            store.upsert_cve(CveRecord(c["id"], None, None, c.get("description"), c.get("cvss"),
                                       c.get("cvss_version"), None))
            store.replace_cpe_matches(c["id"], [CpeMatch(
                cve_id=c["id"], config_index=0, node_index=0, operator="OR", negate=False,
                parent_operator=None, criteria=f"cpe:2.3:a:{c['cpe']}:*:*:*:*:*:*:*:*",
                vulnerable=True, version_start_including=c.get("version_start_including"),
                version_end_including=c.get("version_end_including"),
                version_end_excluding=c.get("version_end_excluding"))])
        for o in spec.get("oval") or []:
            store.upsert_oval(OvalPackageState(o["release"], o["package"], o["cve"],
                                               o.get("fixed_version"), None, o["status"]))
        for cve in spec.get("kev") or []:
            store.upsert_kev(KevRecord(cve, None, None, None, None))
        for feed in ("nvd-modified", "oval-noble-cve", "kev", "epss"):
            store.set_meta(FeedMeta(feed, f"https://example.invalid/{feed}",
                                    "2026-11-28T00:00:00+00:00", None, None, None, "eval corpus",
                                    "eval corpus"))
    finally:
        store.close()
    return path


def _vuln_rows(doc) -> dict[str, int]:
    """vulns.json's rows and ruled-out rows counted per verdict, severity band and, for a possible
    row, its reason ("possible high (SSH client-side only)"): the one answer that moves when the CVE
    engine's decision about a row moves (VULN-ACCURACY-29N)."""
    rows = doc.get("vulns") if isinstance(doc, dict) else doc
    rows = [r for r in (rows or []) if isinstance(r, dict)]
    ruled = [r for r in ((doc.get("ruled_out") if isinstance(doc, dict) else None) or [])
             if isinstance(r, dict)]
    out: dict[str, int] = {}
    for r in [*rows, *ruled]:
        why = reason_of(r)
        key = f"{tier(r)} {band(r.get('cvss'))}" + (f" ({POSSIBLE_SHORT[why]})" if why else "")
        out[key] = out.get(key, 0) + 1
    return dict(sorted(out.items()))


def _count(devices: list, findings: dict, stats: dict, vuln_doc=None) -> dict:
    """The answers, in `EXPECTED_KEYS`' order and in the shape `expected.json` freezes them in:
    everything a `--freeze` would write is counted here and nowhere else, so the corpus and this
    function cannot drift apart quietly."""
    per_rule: dict[str, int] = {}
    for finding in findings.get("findings") or []:
        rule = str(finding.get("rule") or "")
        per_rule[rule] = per_rule.get(rule, 0) + (
            _fleet_agents(finding) if rule in FLEET_RULES else 1)
    records = [d for d in devices if isinstance(d, dict)]
    roles: dict[str, int] = {}
    for device in records:
        role = device_role(device)                   # the product's one role rule, roles.py: `role`
        roles[role] = roles.get(role, 0) + 1
    return {"devices": len(records),
            "addresses": sum(len(device.get("ips") or []) for device in records),
            "findings": dict(sorted(per_rule.items())),
            "roles": dict(sorted(roles.items())),
            "rule_errors": len(findings.get("rule_errors") or []),
            "warnings": list(findings.get("warnings") or []),
            "rule_stats": dict(sorted(_rule_rows(stats).items())),
            "vulns": _vuln_rows(vuln_doc)}


def _rule_rows(stats: dict) -> dict[str, dict]:
    """rule-stats.json's rows, one per rule that fired, in the five frozen columns: a device rule
    writes no `agents` column and a fleet row writes no device column
    (scanengine/rulestats.py:58-62, :100-101), so a column that is not there is a zero and not a
    hole, and a row is keyed by its rule id because that is how a case names it."""
    out: dict[str, dict] = {}
    for row in stats.get("rules") or []:
        if not isinstance(row, dict):
            continue
        counts = {}
        for column in STATS_COLUMNS:
            value = row.get(column)
            counts[column] = value if isinstance(value, int) and not isinstance(value, bool) else 0
        out[str(row.get("rule") or "")] = counts
    return out


def _compare(case: str, got: dict, expected: dict) -> tuple[list[str], list[str]]:
    """One line per key whose answer moved — the case, the key, both answers — sorted, so the output
    of two runs over the same tree is byte-identical. A key the frozen answer does not hold is a
    problem and not a pass: there is nothing there to compare that key against, and the whole point
    of freezing answers is to be asked about them."""
    diffs, problems = [], []
    for key in EXPECTED_KEYS:
        if key not in expected:
            problems.append(f"{case}: {EXPECTED_FILE}: no key '{key}'")
        elif expected[key] != got[key]:
            diffs.append(f"{case}: {key}: expected {expected[key]}, got {got[key]}")
    return sorted(diffs), problems


def _expected(case_dir: Path) -> dict:
    """The case's frozen answer; an unreadable one is a refusal naming the file, the same as an
    unreadable `case.json` — a case whose answer cannot be read has not been shown to match."""
    expected = _read(case_dir / EXPECTED_FILE)
    if not isinstance(expected, dict):
        raise EvalError(f"{case_dir / EXPECTED_FILE}: not an object")
    return expected


def _read(path: Path):
    """A JSON file the harness needs, read: absent, unreadable or not JSON is a refusal naming it,
    never a case skipped over."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise EvalError(f"{path}: unreadable ({type(exc).__name__}: {exc})") from exc
