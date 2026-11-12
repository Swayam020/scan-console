# scan-console

Deterministic, scope-guarded network scanning for ExampleOrg's own estate. No AI.
Design: `docs/superpowers/specs/2026-11-12-scan-console-design.md`.

```bash
uv sync
uv run pytest -q
uv run scan tools                 # what is installed / privileged
uv run scan update-oui            # once: IEEE vendor list
uv run scan run --range 127.0.0.1/32 --profile quick --no-baseline
```

Scope lives in `config/scope.allow|deny|fragile` and is only ever edited by hand.
Every tool call goes through `scanengine/guard.py`; the audit log is `runs/audit.jsonl`.
`runs/` holds sensitive network data and is never committed.
