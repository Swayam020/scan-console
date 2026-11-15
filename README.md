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
uv run scan purge --site example          # what a 90-day raw purge would delete; --apply deletes it
uv run scan update-kb --download --i-understand-this-downloads-publisher-feeds   # online: CVE KB
uv run scan export-kb --dest DIR   |   uv run scan import-kb --from DIR            # offline copy
```

## Known vulnerabilities (CVEs)

After the scan stages, a deterministic `vulns` step matches each service's product, version and
nmap CPEs against a local knowledge base (NVD, Ubuntu OVAL, CISA KEV, FIRST EPSS) and writes
`vulns.json`. It makes no network call and works with `siem: none`. The KB lives at
`$SCAN_VULNKB` (default `~/.local/share/scan-console/vulnkb.sqlite`) and is filled by
`scan update-kb`, the only command that downloads (it needs both flags above), or copied in with
`scan import-kb`. With no KB, or an empty one, the step is skipped and the run page and report say
so. `scan rebuild` and `import-harness` re-run it. Each CVE carries a confidence: `banner` (the
announced version only: shown as "not confirmed", never raised to critical by a rule), `distro`
(exact Ubuntu package version) or `authenticated`. Rules can use `vuln_kev`, `vuln_epss_min` and
`vuln_confidence_in`; a critical rule cannot list `banner`. The report's CVE section has summary
cards and tables by device, product and CVE. `vulns.hide_low_nofix` in site.yml (on by default)
moves Ubuntu "no fix released" CVEs with a known CVSS under 7 to Appendix G (no CVSS stays in the
tables as "CVSS unknown"); "distro-patched, unverified" matches go to Appendix H and no rule
fires on them. Both are still counted. The section and `vulns.json` (`{knowledge_base, vulns}`)
carry a "Knowledge base as of: NVD …, OVAL …, KEV …, EPSS …" line from the KB's feed dates. A
rebuild whose step is skipped renames an earlier `vulns.json` to `vulns.stale.json`, never read.

## Sites and engagements

A **site** (`sites/<site>/`, git-ignored except `sites/example/`; `SCAN_SITES_DIR` moves them) is
one organisation: timezone, SIEM, scope, nuclei templates, report strings, extra rules. No run
starts without a written **engagement** approving range + profile + window, hash-bound to the
scope files. That file also carries a `checksum:` over the whole approval — the window, the ranges,
the profiles, the approver, the intensity cap and the scope hash: loading one whose `checksum:` is
missing or wrong refuses it ("engagement <id> was edited after approval (or predates checksums);
write a new engagement"), so an edit after approval is a refusal and a file written before
checksums existed has to be rewritten. Both hashes are **checksums, not signatures**: they catch an
edit, they do not prove who approved, and anyone who can write the file can write a new line.
Refusals are one stderr line, exit 2, before any run folder; runs sit per site in
`runs/<site>/<run id>/`, with the site, the engagement, its checksum and the approved scope hash in
`run.json` and in every `audit.jsonl` line.

Every tool call goes through `scanengine/guard.py`.
`runs/` holds sensitive network data and is never committed.

**Look.** A site's `theme:` in `site.yml` picks the look of the console and of that site's reports:
`navy` (the default when the key is absent), `midgrey-teal`, or `neutral` for the plain look —
no stylesheet and no logo. `theme: {name: navy, logo: brand/logo.png}` keeps a client's mark in the
site folder (never in the repo); the console wears one theme only when its sites agree on one, and
wears a logo only when every site wearing that theme has that same logo. `docs/UI-DECISION.md`
records why navy is the default.

## Keeping run data

Run data ages out only when a person says so: `scan purge --site S` (`scanengine/purge.py`,
`scanengine/purge_delete.py`) prints what this site's `retention:` block says is due — one line
per file, the rule that selected it, then the totals — and deletes nothing unless you pass
`--apply`, and an apply deletes exactly the set the dry run before it printed
(`.purge-plan.json`, beside the run folders), refusing when the tree or the policy moved since.
Under the product policy a run's raw output is due at 90 days and its derived files at 365, the
bytes move into `runs/<site>/.trash/` for 7 days rather than unlinked (`retention: {trash: false}`
ends them at once), and a run's record — `run.json`, its report — is never due, while the newest 3
runs of each profile, a run still running, a held run and the baseline or carry source of any run
kept whole are kept whole. Nothing here deletes itself: no scan, rebuild or report calls a purge, so a
site that wants its folders pruned puts `scan purge --site S --apply --operator cron` on a
schedule.

## SIEM fleet coverage

A registered SIEM agent that is not reporting and whose last address did not answer the scan can
be tied to no device, so no per-host rule sees it. Analyse lists those agents as run-level
findings, split by the run's approved scope: in scope (medium), outside scope (info), and address
unknown (info: an address that is not a plain IPv4, such as `any`). Each agent shows its last
address, status, last keepalive and how many days it has been silent. A site can change the two
severities, or leave out agents silent for more than N days (they stay in the report's fleet
appendix):

```yaml
coverage:
  dark_agent_severity_inscope: medium
  dark_agent_severity_offscope: info
  ignore_dark_older_than_days: null     # null: flag every dark agent
```

An unknown key or a severity outside critical/high/medium/low/info is a site load error.
Details: `scanengine/coverage.py`.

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
