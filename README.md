# scan-console

Deterministic, scope-guarded network scanning, one site (organisation) at a time. No AI.
Design: `docs/superpowers/specs/2026-11-12-scan-console-design.md`.

```bash
uv sync
uv run pytest -q
uv run scan tools                 # what is installed / privileged
uv run scan update-oui            # once: IEEE vendor list

# one organisation: site.yml + scope files under sites/<site>/ (SCAN_SITES_DIR moves them)
uv run scan engagement new --site example --id 2026-11-lab \
  --approver-name "Ada Ray" --approver-role CISO --approver-email ada@example.com \
  --ranges 192.0.2.0/24 --profiles quick,standard \
  --from 2026-11-12T09:00:00+05:30 --to 2026-12-31T19:00:00+05:30   # writes the file, prints its path
uv run scan engagement check --site example --id 2026-11-lab --range 192.0.2.0/25 --profile quick
uv run scan run --site example --engagement 2026-11-lab --range 127.0.0.1/32 \
  --profile quick --no-baseline
uv run scan rebuild RUN_DIR [--site S]        # re-run inventory/rules/diff on existing raw files
uv run scan import-harness DIR --site S --range CIDR --scanner-ip IP --started ISO [--oui CSV]
```

## Sites and engagements

A **site** (`sites/<site>/`, git-ignored except `sites/example/`; `SCAN_SITES_DIR` moves them) is
one organisation: timezone, SIEM, scope, nuclei templates, report strings, extra rules. No run
starts without a written **engagement** approving range + profile + window, hash-bound to the
scope files. Refusals are one stderr line, exit 2, before any run folder; runs sit per site in
`runs/<site>/<run id>/`, with site and engagement in `run.json` and every `audit.jsonl` line.

Every tool call goes through `scanengine/guard.py`.
`runs/` holds sensitive network data and is never committed.

## Repeat runs: incremental web

A repeat run of the same site, range and profile skips both nuclei passes on web services whose
httpx fingerprint (status, title, server, tech, size counts, TLS certificate, body SHA-256 and
the response headers minus volatile ones such as Date and ETag; cookies by name and flags only)
is unchanged since the previous run, and carries their findings forward, each marked with the
run it came from; a service last fully checked more than 7 days ago is always rescanned. The
baseline must also share the nuclei version and template set (`templates-checksum.txt`) and the
approved scope. A service is carried only when its device has the same MAC in both runs, so on
routed subnets (no ARP, no MAC) incremental web never carries: every service there is rescanned.
The report says how many services were carried. `scan run --full-web` (the console's "Full web check" box)
scans every service. Details: `scanengine/webcarry.py`.
