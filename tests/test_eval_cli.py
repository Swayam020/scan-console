"""`scan eval` (plan Task 20, spec §8d product loop `:483-487`): the corpus under `eval/corpus/` run
offline, in this process, with no target, no site and no tools.

`scanengine/evalcorpus.py` copies a case's `raw/` into a TEMP run folder, writes the case's own three
scope files, calls `analyse` and counts the answers back out of the `inventory.json`, `findings.json`
and `rule-stats.json` it just wrote (`got` is the shape `expected.json` freezes, see
`tests/test_eval_corpus_fixtures.py:51-56`). So every number compared here is the product's own output
on the product's own rules file — `config/rules.yml` with `site_rules=None` — and the corpus is its own
regression test: a rule edit that moves one count fails a case, which is the whole point of keeping one.

The temp folder matters: a folder under `runs/<site>/` with a run-id name would be listed as a run by
`app/console.py:57-63`, and a case folder at a runs root would be listed as a site by
`app/console.py:129-135`, which is what fills the New-scan page's site list (`app/web_scans.py:57`) —
`load_site` would then refuse it for having no `site.yml`. The work folder therefore comes from
`work_root=` (or the harness's own temp location), never from `runs_dir()`, and a case folder is only
ever read: these tests copy the corpus under `tmp_path` before anything that can write it (`--freeze`,
a planted file, a doctored answer). Synthetic addresses only (RFC 5737); no network, no subprocess.
"""
import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest

from scanengine import cli, evalcorpus
from scanengine.run import RUN_ID_RE

REPO = Path(__file__).resolve().parents[1]
CORPUS = REPO / "eval" / "corpus"                        # the committed corpus (Task 19)
CASES = ("core-mixed", "ot-fragile", "routed-unknowns")  # the three the plan names
# The four files analyse regenerates (`test_eval_corpus_fixtures.py:49-50`): a fixture that ships one
# freezes yesterday's answer in place of re-deriving it, so the harness refuses to trust the folder.
DERIVED_FILES = ("inventory.json", "findings.json", "diff.json", "rule-stats.json")
DARK = "disconnected"                 # a registered agent that stopped reporting (coverage.py:125-127)
KEEPALIVE = 1793610000                # epoch seconds: a fixed age against run.json's own `started`
# Three dark agents the case's own scope refuses: off allow, off allow, and denied (`case.json` of
# core-mixed: allow 192.0.2.0/24, deny 192.0.2.1/32). None of them answered, so all three belong to
# the off-scope group (`scanengine/coverage.py:86-90`).
OFFSCOPE = ("198.51.100.30", "203.0.113.9", "192.0.2.1")
# One diff line, exactly as the harness prints it: `f"{case}: {key}: expected {exp}, got {got}"`.
DIFF_LINE = re.compile(r"\S+: \S+: expected .*, got .*\Z")


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def frozen(name: str) -> dict:
    """The committed answer of one case: what `got` has to equal, and what a doctored copy of the case
    is measured against."""
    return read_json(CORPUS / name / "expected.json")


def copy_corpus(root: Path, *names: str) -> Path:
    """The corpus, or the named cases of it, copied under `root`: everything a test writes, plants or
    doctors goes into the copy, never into this repo's `eval/`."""
    dest = Path(root) / "corpus"
    dest.mkdir(parents=True, exist_ok=True)
    for name in (names or CASES):
        shutil.copytree(CORPUS / name, dest / name)
    return dest


def copy_case(root: Path, name: str) -> Path:
    """One case folder under tmp_path, safe to doctor and to write into."""
    return copy_corpus(root, name) / name


def doctor_expected(case: Path, **keys) -> None:
    """Rewrite a copy's `expected.json` with these keys replaced, so the case now freezes an answer the
    run cannot reach. The case's true answer stays where it is committed, beside the corpus."""
    exp = read_json(case / "expected.json")
    exp.update(keys)
    (case / "expected.json").write_text(json.dumps(exp, indent=1), encoding="utf-8")


def plant_agents(case: Path, rows: list[dict]) -> None:
    """The case's agent register, replaced wholesale: the fleet counts are read off these rows."""
    (case / "raw" / "wazuh_agents.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")


def tree_fingerprint(folder: Path) -> str:
    """Every path under a folder and every byte of it, hashed: a harness run that so much as opened
    one of a case's files for writing moves this."""
    digest = hashlib.sha256()
    for path in sorted(folder.rglob("*")):
        digest.update(str(path.relative_to(folder)).encode(encoding="utf-8"))
        digest.update(path.read_bytes() if path.is_file() else b"/")
    return digest.hexdigest()


def printed(captured) -> str:
    """Everything a command said: a refusal goes to stderr and a diff to stdout, as everywhere else in
    this CLI, and a test that only asks whether a line appeared does not have to guess which."""
    return captured.out + captured.err


def diff_lines(text: str) -> list[str]:
    """Just the diff lines of a command's output, whatever they are indented under: a per-case summary
    may sit beside them, so the shape decides and not the word `expected`."""
    return [line.strip() for line in text.splitlines() if DIFF_LINE.match(line.strip())]


def agent(agent_id: str, name: str, ip: str, status: str) -> dict:
    """One register row: the three fields the inventory and the fleet finding read
    (`test_eval_corpus_fixtures.py:262-276`)."""
    return {"id": agent_id, "name": name, "ip": ip, "status": status, "last_keepalive": KEEPALIVE}


# --- the corpus is its own regression test -------------------------------------------------------

@pytest.mark.parametrize("name", CASES)
def test_a_committed_case_reproduces_its_frozen_answers(name):
    """Every key of the frozen answer, re-derived from the case's own raw files and its own scope,
    against `config/rules.yml` with `site_rules=None`: nothing is compared loosely, and a case with no
    complaint is one the plan's next rule change can be judged against."""
    result = evalcorpus.run_case(CORPUS / name)
    assert result.case == name
    assert result.got == frozen(name)
    assert result.diffs == []
    assert result.problems == []
    # this ran against the committed folder, and it left it exactly as it was committed
    assert sorted(p.name for p in (CORPUS / name).iterdir()) == ["case.json", "expected.json", "raw"]


def test_every_committed_case_runs_through_run_cases(tmp_path):
    """The whole corpus in one call, one result per case named: a case that silently did not run would
    otherwise read as a pass, which is the failure mode an eval harness must not have."""
    results = evalcorpus.run_cases(list(CASES), work_root=tmp_path / "work")
    assert [r.case for r in results] == list(CASES)
    assert [r.got for r in results] == [frozen(n) for n in CASES]
    assert [r.diffs for r in results] == [[], [], []]
    assert [r.problems for r in results] == [[], [], []]


# --- a wrong answer is one named line per key ----------------------------------------------------

def test_a_wrong_frozen_answer_gives_exactly_one_diff_naming_key_expected_and_got(tmp_path):
    case = copy_case(tmp_path, "core-mixed")
    doctor_expected(case, devices=99)
    result = evalcorpus.run_case(case, work_root=tmp_path / "work")
    got = frozen("core-mixed")["devices"]
    assert result.diffs == [f"core-mixed: devices: expected 99, got {got}"]
    assert result.problems == []


def test_two_wrong_keys_give_two_diff_lines_and_they_are_sorted(tmp_path):
    """Sorted, so two runs over the same tree print byte-identical lines."""
    case = copy_case(tmp_path, "core-mixed")
    doctor_expected(case, devices=99, roles={"unknown": 2})
    result = evalcorpus.run_case(case, work_root=tmp_path / "work")
    assert len(result.diffs) == 2, result.diffs
    assert result.diffs == sorted(result.diffs)
    assert [line.split(":")[1].strip() for line in result.diffs] == ["devices", "roles"]


def test_a_frozen_answer_with_a_key_missing_is_a_problem_not_a_pass(tmp_path):
    """Nothing to compare that key against, so it is not a match, and the words the harness owes back
    name the file and the key."""
    case = copy_case(tmp_path, "core-mixed")
    exp = read_json(case / "expected.json")
    del exp["roles"]
    (case / "expected.json").write_text(json.dumps(exp, indent=1), encoding="utf-8")
    result = evalcorpus.run_case(case, work_root=tmp_path / "work")
    assert "core-mixed: expected.json: no key 'roles'" in result.problems


@pytest.mark.parametrize("shipped", DERIVED_FILES)
def test_a_fixture_shipping_a_derived_file_is_a_problem(tmp_path, shipped):
    """`raw/` holds what analyse READS (Task 19 checked the same rule from the fixture side): a case
    carrying one of the four files analyse WRITES would be judged against an answer the corpus itself
    wrote, not against this run's."""
    case = copy_case(tmp_path, "core-mixed")
    (case / "raw" / shipped).write_text("[]", encoding="utf-8")
    result = evalcorpus.run_case(case, work_root=tmp_path / "work")
    assert len(result.problems) == 1, result.problems
    assert shipped in result.problems[0] and "core-mixed" in result.problems[0]


# --- the two fleet numbers cannot be confused ----------------------------------------------------

def test_dark_agents_count_as_agents_and_never_as_devices(tmp_path):
    """One dark agent inside the case's scope, three outside it, and none of the four an address that
    answered: a fleet finding carries agents and no devices (`scanengine/coverage.py:137-148`), so a
    run that could not locate four endpoints still holds exactly the devices that answered — otherwise
    `devices` would grow with the size of a register nobody scanned."""
    case = copy_case(tmp_path, "core-mixed")
    plant_agents(case, [agent("1", "ws-01", "192.0.2.2", "active"),
                        agent("2", "ws-02", "192.0.2.6", DARK),
                        *(agent(str(n + 3), f"off-{n + 3:02d}", ip, DARK)
                          for n, ip in enumerate(OFFSCOPE))])
    result = evalcorpus.run_case(case, work_root=tmp_path / "work")
    assert result.problems == []
    assert result.got["findings"]["fleet-agent-dark-inscope"] == 1
    assert result.got["findings"]["fleet-agent-dark-offscope"] == 3
    assert result.got["devices"] == frozen("core-mixed")["devices"]
    assert result.got["addresses"] == frozen("core-mixed")["addresses"]


# --- --freeze: a deliberate change is a one-command re-baseline ----------------------------------

@pytest.mark.parametrize("name", CASES)
def test_freeze_rewrites_a_case_to_the_bytes_the_corpus_already_carries(name, tmp_path):
    """The corpus is already frozen, so freezing it again changes nothing — key order and spacing
    included, since a re-baselined case has to read as a diff and not as a reformat."""
    case = copy_case(tmp_path, name)
    before = (case / "expected.json").read_bytes()
    evalcorpus.freeze(case, evalcorpus.run_case(case, work_root=tmp_path / "work"))
    assert (case / "expected.json").read_bytes() == before


def test_scan_eval_freeze_rewrites_every_case_of_the_corpus_it_was_given(tmp_path, capsys):
    root = copy_corpus(tmp_path)
    before = {name: (root / name / "expected.json").read_bytes() for name in CASES}
    assert cli.main(["eval", "--root", str(root), "--freeze"]) == 0
    assert diff_lines(printed(capsys.readouterr())) == []
    for name in CASES:
        assert (root / name / "expected.json").read_bytes() == before[name]


def test_freeze_leaves_the_file_alone_when_the_run_had_a_problem(tmp_path):
    """A problem is not a new answer. Freezing then would quietly rewrite the baseline off an analysis
    that was never compared with it — with a key missing, the file would simply gain the key and the
    hole would never be seen again."""
    case = copy_case(tmp_path, "core-mixed")
    doctor_expected(case, devices=99)
    exp = read_json(case / "expected.json")
    del exp["roles"]
    (case / "expected.json").write_text(json.dumps(exp, indent=1), encoding="utf-8")
    doctored = (case / "expected.json").read_bytes()
    result = evalcorpus.run_case(case, work_root=tmp_path / "work")
    assert result.problems, "no key missing, so this case proved nothing about freezing"
    evalcorpus.freeze(case, result)
    assert (case / "expected.json").read_bytes() == doctored


# --- a case folder is only ever read, and the work goes to a temp folder ------------------------

@pytest.mark.parametrize("name", CASES)
def test_running_a_case_writes_nothing_into_the_case_folder(name, tmp_path):
    """The copied-in raw files, the three scope files and the four analyse writes all go to
    `<work_root>/<case>/raw/<run id>/`, so a `scan eval` on a dirty checkout stays a pure read and the
    corpus never picks up a run folder of its own."""
    case = copy_case(tmp_path, name)
    work = tmp_path / "work"
    before = tree_fingerprint(case)
    result = evalcorpus.run_case(case, work_root=work)
    assert result.diffs == [] and result.problems == []
    assert tree_fingerprint(case) == before
    run_dirs = [p for p in (work / name / "raw").iterdir() if p.is_dir()]
    assert len(run_dirs) == 1, f"{name}: the case's raw files went to {run_dirs}"
    assert RUN_ID_RE.fullmatch(run_dirs[0].name), f"{name}: {run_dirs[0].name} is no run id"
    assert (run_dirs[0] / "hosts.json").is_file()


@pytest.mark.parametrize("how", ("command", "harness"))
def test_the_work_folder_is_never_under_the_runs_root(tmp_path, monkeypatch, how):
    """Both ways of reaching the corpus, and neither touches a runs root: a case folder there would
    show up as a run or as a site on the console's listings (`app/console.py:57-63`, `:129-135`)."""
    runs = tmp_path / "runs"
    runs.mkdir()
    monkeypatch.setenv("SCAN_RUNS_DIR", str(runs))
    assert cli.runs_dir() == runs
    if how == "command":                                # through the command, all three cases
        assert cli.main(["eval", "--root", str(copy_corpus(tmp_path))]) == 0
    else:                                               # the harness's own temp folder
        assert evalcorpus.run_case(CORPUS / "core-mixed").diffs == []
    assert not any(runs.iterdir()), f"{how}: {sorted(p.name for p in runs.iterdir())}"


# --- the command -------------------------------------------------------------------------------

def test_the_committed_corpus_runs_clean_through_the_command(tmp_path, monkeypatch, capsys):
    """No site, no range, no profile, no site folder in the way: `scan eval` asked for nothing but a
    corpus, which is what spec §8d `:483-487` means by working without a target. SCAN_EVAL_CORPUS is
    the corpus's location, read at call, and the way a test points the command at a copy."""
    monkeypatch.setenv("SCAN_EVAL_CORPUS", str(copy_corpus(tmp_path)))
    assert cli.main(["eval"]) == 0
    assert diff_lines(printed(capsys.readouterr())) == []


def test_a_mismatch_is_one_line_per_key_and_exit_1(tmp_path, capsys):
    """Exit 1, not 2: the harness ran and what it found disagrees — 2 stays a refusal to run at all."""
    root = copy_corpus(tmp_path)
    doctor_expected(root / "core-mixed", devices=99)
    assert cli.main(["eval", "--root", str(root)]) == 1
    line = f"core-mixed: devices: expected 99, got {frozen('core-mixed')['devices']}"
    assert line in diff_lines(printed(capsys.readouterr()))


def test_a_case_name_that_is_no_folder_is_a_refusal_not_a_skip(tmp_path, monkeypatch, capsys):
    """One line, exit 2, and the case that was named beside it never ran: an unknown name is a typo,
    and skipping it would report an empty selection as a green evaluation."""
    monkeypatch.setenv("SCAN_EVAL_CORPUS", str(copy_corpus(tmp_path)))
    assert cli.main(["eval", "core-mixed", "no-such-case"]) == 2
    captured = capsys.readouterr()
    assert "no-such-case" in captured.err and "Traceback" not in captured.err
    assert diff_lines(captured.out) == []


def test_an_empty_corpus_is_a_refusal_and_not_a_pass(tmp_path, capsys):
    """No case to run is a wrong `--root`, and 0 over it would read as an evaluation that passed. The
    refusal names the root it was pointed at, which is the only clue a typo in a flag gets."""
    empty = tmp_path / "corpus"
    empty.mkdir()
    assert cli.main(["eval", "--root", str(empty)]) == 2
    captured = capsys.readouterr()
    assert "corpus" in captured.err and "Traceback" not in captured.err
    assert diff_lines(printed(captured)) == []


def test_a_case_folder_holding_no_raw_is_a_refusal(tmp_path, capsys):
    """The folder was named, so it is no selection to skip, and there is nothing to analyse in it: the
    same shape as `import-harness` refusing a folder that holds no `hosts.json`."""
    root = copy_corpus(tmp_path, "core-mixed")
    shutil.rmtree(root / "core-mixed" / "raw")
    assert cli.main(["eval", "--root", str(root)]) == 2
    captured = capsys.readouterr()
    assert "core-mixed" in captured.err and "Traceback" not in captured.err


def test_a_case_that_cannot_be_read_is_a_refusal(tmp_path, capsys):
    """A `case.json` that is not JSON is an unreadable fixture: a message and exit 2, never a traceback
    and never a skip over the case a person named."""
    root = copy_corpus(tmp_path, "core-mixed")
    (root / "core-mixed" / "case.json").write_text("{not json", encoding="utf-8")
    assert cli.main(["eval", "--root", str(root)]) == 2
    captured = capsys.readouterr()
    assert captured.err.strip() and "Traceback" not in captured.err


def test_the_harness_leaves_no_process_and_opens_no_socket(tmp_path, monkeypatch, capsys):
    """Spec §8d `:483-487`: the harness must work without a target and without tools, so `analyse` is
    called in-process and nothing below this command can reach a tool, a model endpoint or a site
    folder. Everything that could leave is made to fail loudly here."""
    def refuse(*_a, **_k):
        raise AssertionError("the eval harness left this process")
    monkeypatch.setattr(cli.subprocess, "run", refuse)
    monkeypatch.setattr(cli.urllib.request, "urlopen", refuse)
    monkeypatch.setattr(cli, "load_site", refuse)
    assert cli.main(["eval", "--root", str(copy_corpus(tmp_path))]) == 0
    assert diff_lines(printed(capsys.readouterr())) == []
