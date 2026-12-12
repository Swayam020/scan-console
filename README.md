# scan-console

**A scope-guarded network vulnerability scanner with a deterministic findings engine and a local web console.**

![Python](https://img.shields.io/badge/python-3.13-blue) ![Status](https://img.shields.io/badge/status-active%20development-orange)

scan-console assesses one organisation's network at a time. It discovers the devices on an approved
range, identifies what they run, matches them against known vulnerabilities offline, and produces a PDF
report and a browser console. Every number in a report is counted from the run's own files, so two
runs over the same data give the same answer.

It is built for networks you do not control end to end: nothing is probed without a signed approval,
every external tool call passes a single guard, and fragile devices are detected and left alone.

---

## Highlights

- **Approval before anything runs.** A run needs a written engagement: ranges or hostnames, profiles,
  a time window and a named approver, sealed with a checksum. Editing scope afterwards is a refusal.
- **One guarded door to the network.** Every tool call goes through `scanengine/guard.py`, which uses
  an allow-only argument grammar, injects rate limits and writes an audit log line per call.
- **Fragile-device protection.** Printers, cameras, industrial (OT/ICS) controllers, medical devices
  and hypervisors are recognised from their ports, ping reply and network-card vendor, and get no deep probes. When the scanner is
  unsure, it treats the host as fragile.
- **Offline CVE matching.** Versions are matched against NVD, Ubuntu OVAL, CISA KEV and FIRST EPSS
  from a local knowledge base, and each CVE gets a confidence tier. Distro backports are ruled out.
- **Deterministic findings.** Inventory, device roles, findings and run-to-run changes are computed
  from rules (`config/rules.yml`), never from a model's guess.
- **Measurable accuracy.** `scan validate` scores a run against a ground-truth file, layer by layer.
- **Reports and console.** A themed PDF report, plus a local web console to start, watch and read
  runs. The console that can start scans listens on loopback only; the LAN view is read-only.

## How a run works

```mermaid
flowchart LR
    A[Engagement check] --> B[Doctor gate]
    B --> C[Discover]
    C --> D[Ports]
    D --> E[Fragile-host check]
    E --> F[Versions · SMB · Web · TLS · SSH]
    F --> G[Offline CVE match]
    G --> H[Inventory · roles · findings · diff]
    H --> I[PDF report + console]
```

1. **Engagement check:** the range, profile and time are checked against the signed approval.
2. **Doctor gate:** a missing tool or a stale CVE knowledge base stops the run, or is recorded as a gap.
3. **Stages:** discovery (nmap ping sweep and ARP), port listing (naabu or nmap), then service
   checks: versions (`nmap -sV`), SMB (NetExec), web (httpx and nuclei templates), TLS (testssl.sh)
   and SSH (ssh-audit).
4. **Analysis:** CVE matching, device inventory, roles, findings and the difference from the
   previous run, written as JSON in the run folder.
5. **Report:** HTML and PDF. The report cannot change the findings; the JSON is the record.

## Quick start

Requires Python 3.13 and [uv](https://docs.astral.sh/uv/). The scanning tools (nmap, naabu,
NetExec, httpx, nuclei, testssl.sh, ssh-audit) are optional per stage; `scan tools` shows what is
available on the host.

```bash
uv sync
uv run scan tools                    # which scanning tools are installed and usable
uv run scan update-oui               # one-time: IEEE vendor list for device identification
uv run scan quickstart               # scan this machine's own network after one acknowledgement
uv run scan-console --port 8765      # web console on http://127.0.0.1:8765
```

A full engagement on a named site:

```bash
uv run scan site new acme --display-name "Acme Ltd" --timezone Asia/Kolkata --siem none
uv run scan engagement new --site acme --id 2027-01-audit \
  --approver-name "Ada Ray" --approver-role CISO --approver-email ada@example.com \
  --ranges 192.0.2.0/24 --profiles quick,standard \
  --from 2027-01-10T09:00:00+05:30 --to 2027-01-10T19:00:00+05:30
uv run scan run --site acme --engagement 2027-01-audit --range 192.0.2.0/24 --profile standard
```

## Scan profiles

| Profile | Stages | Ports |
|---|---|---|
| `quick` | discovery, ports, web (httpx only) | top 100 |
| `standard` | all stages, including nuclei templates | top 1,000 plus common AI-service ports |
| `full` | all stages | every TCP port |

Profiles live in `config/profiles.yml`; rate limits are set per profile and an engagement can only lower them.

## Project layout

```
scanengine/        scan engine: guard, scope, stages, CVE knowledge base, analysis, report
scanengine/stages/ one module per stage (discover, ports, versions, smb, web, tls, ssh, ...)
scanengine/vulnkb/ offline CVE knowledge base and matching
app/               local web console (FastAPI + Jinja templates)
config/            profiles, port lists, finding rules, report settings
sites/example/     a complete example site using documentation-only addresses
tests/             unit, integration and property-based tests (pytest, Hypothesis)
tools/             benchmarks and quality checks
docs/reference.md  the full command and configuration reference
```

## Testing

```bash
uv sync --all-groups
uv run pytest -q -n auto
```

Tests use only documentation address ranges (RFC 5737) and fake tool outputs. No test touches a real network.

## Project status

**Built and in use:** the scan pipeline and its stages, the safety guard, fragile-device protection,
offline CVE matching, inventory and findings, incremental repeat runs, PDF reports, the web
console, and accuracy validation.

**In development:** credentialed (logged-in) Windows checks, self-correcting scans, passive device
identification, external and cloud exposure checks, and attack-path views. Optional components are
off by default: a SIEM (Wazuh) coverage add-on, and an analyst assistant that answers questions
about a run, cites the run's own facts and never changes findings.

## Responsible use

Scan only networks you own or have written permission to test. The engagement and scope checks
exist to enforce that, and they are not a substitute for authorisation.

## Author

**Swayam Maheshwari** · [GitHub](https://github.com/Swayam020) ·
[LinkedIn](https://www.linkedin.com/in/swayam-maheshwari-dev/)

Copyright © 2026 Swayam Maheshwari. All rights reserved.
