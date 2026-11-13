"""After the stages: inventory -> roles -> findings -> diff, written as JSON in the run folder."""
import json
from pathlib import Path

from scanengine import inventory, rules, vulns
from scanengine.diff import diff, previous_run
from scanengine.scope import Scope


# Without the IEEE table every vendor reads unknown, so a role given by vendor (a camera by its
# maker) cannot be given: said in the findings, never left for the reader to infer.
NO_VENDOR_TABLE = ("IEEE vendor table missing: every vendor reads unknown and roles given by vendor "
                   "(e.g. cameras by maker) were not assigned; run `scan update-oui` and rebuild")


def analyse(run_dir: Path, config_dir: Path, scope: Scope, oui_table: dict,
            target_range: str, profile: str, site_rules: Path | None = None) -> dict:
    """site_rules: a site's rules.yml, layered over config/rules.yml (spec §8b); None = default."""
    devices = inventory.build(run_dir, oui_table, scope)
    vulns.attach(devices, vulns.load_vulns(run_dir))   # the vulns step's rows, for vuln_* rules
    ruleset = rules.load_layers(config_dir / "rules.yml", site_rules)
    rules.assign_roles(devices, ruleset.roles)
    findings = rules.evaluate(devices, ruleset.rules)
    (run_dir / "inventory.json").write_text(json.dumps(devices, indent=1))
    (run_dir / "findings.json").write_text(json.dumps(
        {"findings": findings, "rule_errors": ruleset.errors,
         "warnings": [] if oui_table else [NO_VENDOR_TABLE]}, indent=1))
    prev = previous_run(run_dir, target_range, profile)
    result = {"previous": prev.name if prev else None}
    if prev:
        result |= diff(json.loads((prev / "inventory.json").read_text()), devices)
    (run_dir / "diff.json").write_text(json.dumps(result, indent=1))
    return {"devices": len(devices), "addresses": sum(len(d["ips"]) for d in devices),
            "findings": len(findings), "rule_errors": len(ruleset.errors)}
