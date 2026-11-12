"""After the stages: inventory -> roles -> findings -> diff, written as JSON in the run folder."""
import json
from pathlib import Path

from scanengine import inventory, rules
from scanengine.diff import diff, previous_run
from scanengine.scope import Scope


def analyse(run_dir: Path, config_dir: Path, scope: Scope, oui_table: dict,
            target_range: str, profile: str) -> dict:
    devices = inventory.build(run_dir, oui_table, scope)
    ruleset = rules.load(config_dir / "rules.yml")
    rules.assign_roles(devices, ruleset.roles)
    findings = rules.evaluate(devices, ruleset.rules)
    (run_dir / "inventory.json").write_text(json.dumps(devices, indent=1))
    (run_dir / "findings.json").write_text(json.dumps(
        {"findings": findings, "rule_errors": ruleset.errors}, indent=1))
    prev = previous_run(run_dir, target_range, profile)
    result = {"previous": prev.name if prev else None}
    if prev:
        result |= diff(json.loads((prev / "inventory.json").read_text()), devices)
    (run_dir / "diff.json").write_text(json.dumps(result, indent=1))
    return {"devices": len(devices), "addresses": sum(len(d["ips"]) for d in devices),
            "findings": len(findings), "rule_errors": len(ruleset.errors)}
