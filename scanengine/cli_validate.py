"""`scan validate`: score a run's inventory against a ground-truth file (ACC1).

Moved verbatim from scanengine/cli.py (NEXT 520, move only).
"""


import hashlib
import json
import os
from pathlib import Path

from scanengine import accuracy


def cmd_validate(args) -> int:
    """ACC1: score a run against a ground-truth file. Reads only the run's inventory.json and the truth file; writes
    accuracy.json beside them, under the site's shared lock like every other writer of run data. Exit 0 = clean,
    1 = a miss, false positive, wrong or unchecked fact, 2 = refused (a bad truth file or inventory, a held lock, I/O)."""
    if args.all or args.site:
        return _validate_all(args)
    if args.run_dir is None:
        return _refused("scan validate: give a RUN_DIR, or --site S --all")
    run_dir = Path(args.run_dir)
    inv = run_dir / "inventory.json"
    if not inv.is_file():
        return _refused(f"{run_dir}: no inventory.json (run `scan rebuild` first, or this is not a run folder)")
    truth_path = Path(args.truth)
    try:
        raw = truth_path.read_bytes()                  # read once: what is hashed is what is scored
        truth = accuracy.parse_truth(raw, truth_path)
        devices = json.loads(inv.read_text(encoding="utf-8"))
        accuracy.check_inventory(devices)
    except accuracy.TruthError as exc:
        return _refused(str(exc))
    except OSError as exc:
        return _refused(f"scan validate: {exc}")
    except ValueError as exc:
        return _refused(f"{inv}: unreadable: {exc}")
    result = accuracy.score(devices, truth)
    doc = {"run": run_dir.name, "truth": str(truth_path), "truth_sha256": hashlib.sha256(raw).hexdigest(), **result}
    lock, error = _site_lock(run_dir.parent)
    if error:
        return _refused(error)
    try:
        tmp = run_dir / "accuracy.json.tmp"
        tmp.write_text(json.dumps(doc, indent=1), encoding="utf-8")
        os.replace(tmp, run_dir / "accuracy.json")
    except OSError as exc:
        return _refused(f"{run_dir}: accuracy.json not written: {exc}")
    finally:
        lock.release()
    print("\n".join(accuracy.summary_lines(result)))
    return 0 if result["clean"] else 1


def _validate_all(args) -> int:
    """`scan validate --site S --all`: every run of the site scored against one truth file, into one index beside the
    site's runs (run folders are not written). Exit by the latest scored run; 2 for a wrong call or nothing to score."""
    if args.run_dir is not None:
        return _refused("scan validate: give a RUN_DIR or --site S --all, not both")
    if not (args.site and args.all):
        return _refused("scan validate: --all needs --site S, and --site needs --all (one run is `scan validate RUN_DIR`)")
    if not NAME_RE.fullmatch(args.site):
        return _refused(f"invalid site name {args.site!r}: site name must match {NAME_RE.pattern}")
    site_runs = runs_dir() / args.site
    if not site_runs.is_dir():
        return _refused(f"{site_runs}: no runs folder for site {args.site!r}")
    truth_path = Path(args.truth)
    try:
        raw = truth_path.read_bytes()                  # read once: what is hashed is what is scored
        truth = accuracy.parse_truth(raw, truth_path)
    except accuracy.TruthError as exc:
        return _refused(str(exc))
    except OSError as exc:
        return _refused(f"scan validate: {exc}")
    # the shared site lock for the whole read-and-write, as for one run: a purge can't take run files from under the index
    lock, error = _site_lock(site_runs)
    if error:
        return _refused(error)
    try:
        index = accuracy.index_runs(site_runs, truth)
        print("\n".join(accuracy.trend_lines(index)))
        if not index["runs"]:
            return _refused(f"{site_runs}: no run with a readable inventory.json to score")
        doc = {"site": args.site, "truth": str(truth_path), "truth_sha256": hashlib.sha256(raw).hexdigest(), **index}
        out = site_runs / "accuracy-index.json"
        tmp = out.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(doc, indent=1), encoding="utf-8")
        os.replace(tmp, out)
    except OSError as exc:
        return _refused(f"{site_runs}: accuracy-index.json not written: {exc}")
    finally:
        lock.release()
    return 0 if index["runs"][-1]["clean"] else 1


# NEXT 520: bound after the definitions above (not at the top) so this module can be imported
# directly; scanengine.cli imports it at the end of its own load (circular-import safe).
from scanengine.cli import NAME_RE, _refused, _site_lock, runs_dir
