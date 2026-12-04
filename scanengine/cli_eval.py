"""`scan eval`: run the offline eval corpus in this process.

Moved verbatim from scanengine/cli.py (NEXT 520, move only).
"""


from pathlib import Path

from scanengine import evalcorpus


def _eval_state(result, frozen: bool) -> str:
    """What one case's line says about it: that its frozen answer matched, what moved, or what
    `--freeze` did to the file — and it did nothing to a case whose run had a problem, a problem
    being no answer to freeze."""
    if frozen:
        return ("expected.json rewritten" if not result.problems
                else f"expected.json left alone: {len(result.problems)} problem(s)")
    return (f"{len(result.diffs)} diff(s), {len(result.problems)} problem(s)"
            if result.diffs or result.problems else "matched")


def cmd_eval(args) -> int:
    """`scan eval` (plan Task 20, spec §8d product loop `:483-487`): the corpus under eval/corpus/
    run by scanengine.evalcorpus, in this process, over each case's own raw files and its own scope,
    against config/rules.yml with no site rules — no site, no range, no tool, no lock, nothing under
    a runs root. Every number is the product's own answer, so a rule edit that moves one count fails
    here before it fails in a client's report.

    One line per key whose answer moved, printed exactly as the harness writes it, so it can go
    straight into the commit message of the change that moved it; 1 when anything moved or a case
    could not be compared, 0 when every case matched. A refusal — a name that is no case, a corpus
    with no case in it, a case folder with no raw files, a fixture that is not JSON — is one line on
    stderr and exit 2 like every other refusal here, because an evaluation over nothing is not an
    evaluation that passed."""
    root = Path(args.root) if args.root else evalcorpus.corpus_root()
    results = evalcorpus.run_cases(args.case, root=root)
    diffs = problems = 0
    for result in results:
        for line in (*result.problems, *result.diffs):
            print(line)
        if args.freeze:
            evalcorpus.freeze(root / result.case, result)
        print(f"eval {result.case}: {_eval_state(result, args.freeze)}")
        diffs += len(result.diffs)
        problems += len(result.problems)
    print(f"eval: {len(results)} case(s), {diffs} diff(s), {problems} problem(s)")
    return 1 if diffs or problems else 0
