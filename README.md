# scan-console

A scope-guarded network scanner for one organisation (a **site**) at a time. It finds the devices on an
approved network, what they run and what is wrong with them, and writes the answer as a PDF report and
a web console. Findings are deterministic: every figure in a report is counted from the run's own files.
An optional analyst assistant explains a run; it never changes the findings.

- Design: `docs/superpowers/specs/2026-11-12-scan-console-design.md`
- Running a real scan window (checklist, commands in order, stop, troubleshooting): `docs/ops/runbook.md`
- Contents: [What it does](#what-it-does) · [How a run works](#how-a-run-works) ·
  [Safety model](#safety-model) · [Profiles](#profiles) · [Quick start](#quick-start) ·
  [Developing](#developing), then the reference: [Tool installation](#tool-installation) ·
  [Known vulnerabilities](#known-vulnerabilities-cves) · [Sites and engagements](#sites-and-engagements) ·
  [Onboarding a new network](#onboarding-a-new-network) · [Keeping run data](#keeping-run-data) ·
  [How loud a scan is](#how-loud-a-scan-is) · [SIEM fleet coverage](#siem-fleet-coverage) ·
  [Repeat runs](#repeat-runs-incremental-web)

## What it does

| Area | What you get | Code |
|---|---|---|
| Discovery | live hosts by an nmap ping sweep plus ARP (the kernel table and arp-scan) on the scanner's own subnet, which gives MACs and vendors; a ping TTL hint at the OS family | `stages/discover.py` |
| Ports | open TCP ports (naabu, or nmap when naabu is absent), confirmed by nmap; a site's extra ports | `stages/ports.py` |
| Services | versions (nmap `-sV`), SMB (NetExec), web (httpx + nuclei templates), TLS (testssl.sh), SSH (ssh-audit) | `stages/` |
| Inventory | one record per device, merged by MAC or by name plus TLS certificate; device roles from rules | `inventory.py`, `roles.py` |
| Findings | product rules (`config/rules.yml`) plus a site's own; findings a site has accepted are marked | `rules.py`, `exceptions.py` |
| Known CVEs | offline match against NVD, Ubuntu OVAL, CISA KEV and FIRST EPSS, each CVE with a confidence tier | `vulns.py`, `vulnkb/` |
| Change | the difference from the site's previous run; repeat runs skip web services that have not changed | `diff.py`, `webcarry.py` |
| Report | a PDF in the site's theme, every figure counted from the run | `report.py` |
| Console | start, watch and read runs in a browser; loopback only, plus an optional read-only LAN view | `app/` |
| SIEM add-on | optional Wazuh connector: agent coverage and silent agents. Every feature works with `siem: none` | `siem.py`, `coverage.py` |
| Accuracy | score a run against a ground-truth file, layer by layer (`scan validate`) | `accuracy.py` |
| Analyst | optional assistant that answers questions about a run and cites the run's own facts | `analyst.py` |

## How a run works

1. **Approval.** `scan run` loads the site and its written engagement. A range, name, profile or time
   outside the approval, or scope files edited since it was signed, is a one-line refusal (exit 2)
   before any run folder exists.
2. **Doctor gate.** A tool a selected stage needs and cannot do without, or a stale CVE knowledge
   base, stops the run unless `--allow-gaps` is passed; every gap is recorded either way.
3. **Stages**, in order: `discover` → `ports` → `versions`, `smb`, `web`, `tls`, `ssh` → `wazuh`.
   Each stage's tool calls go through the guard, which checks scope and injects the rate limits.
4. **`vulns`**: the offline CVE match against the local knowledge base.
5. **`analyse`**: inventory → roles → findings → diff, written as JSON in the run folder.
6. **`analyst`** (optional) and **`report`** (HTML + PDF). Neither can fail the run: the
   findings from step 5 are the record.

A run folder (`runs/<site>/<run id>/`) holds `run.json`, every tool's raw output, the analysis files
and the report. The site's `runs/<site>/audit.jsonl` gets one line per tool call the guard allowed or
refused, each naming its run.

## Safety model

- **No run without a written engagement**: ranges and/or hostnames, profiles, a time window and the
  approver, bound by a checksum and by a hash of the scope files. Any later edit is a refusal.
- **Scope is `scope.allow` minus `scope.deny`**; deny always wins. A hostname is scanned only when
  both `scope.hosts` and the engagement approve it, pinned to the addresses it resolved to.
- **Every external program goes through `scanengine/guard.py`**: an allow-only argument grammar per
  tool, rates and limits injected by the guard (an engagement can only lower them), every call in
  the site's `audit.jsonl`.
- **Fragile hosts** (`scope.fragile`) get discovery and port listing only: no version, SMB, web, TLS
  or SSH probe. Hosts the site lists fragile also get no signature-only ports (the auto-fragile
  signatures' OT and device ports), only the profile's and the site's extra ports.
- **The scanner also finds fragile hosts itself** (auto-fragile): right after port listing and
  before any deep probe, a host that matches a built-in or site signature (its open ports, its ping
  reply and, for a host on the local network, its network card's maker) is treated as
  `scope.fragile` for that run and recorded in `run.json` with the signature and the facts that
  fired. It fails closed: if it cannot judge (a broken signature, or no vendor table while a host is
  on the local network), every live host with an open port is treated as fragile and the run is
  partial; if even that cannot be put in place, no probe stage after port listing runs. It never
  rewrites `scope.fragile`.
- **The console that can start a scan listens on loopback only.** The LAN view is read-only.
- **Nothing sensitive is committed**: `runs/` and client site folders are git-ignored, tests and
  examples use only documentation addresses, and a test fails the build if product config names a client.

## Profiles

| Profile | Stages | Ports | nuclei |
|---|---|---|---|
| `quick` | discover, ports, web (httpx only), wazuh | top 100 | no |
| `standard` | all eight | top 1,000 plus AI-service ports (Ollama, Gradio, ComfyUI, MCP Inspector, Qdrant) | yes |
| `full` | all eight | every TCP port (the top 1,000 when naabu is absent) | yes |

Defined in `config/profiles.yml`. Rate limits for every profile: [How loud a scan is](#how-loud-a-scan-is);
stage times on a real network: `docs/ops/runbook.md`.

## Quick start

Python 3.13 and [uv](https://docs.astral.sh/uv/). The console: `uv run scan-console --port 8765`,
then open port 8765 on this machine's loopback address in a browser.

```bash
uv sync
uv run pytest -q
uv run scan tools                 # what is installed / privileged
uv run scan update-oui            # once: IEEE vendor list (or `scan import-oui FILE` offline)
uv run scan quickstart             # free/internal: this machine's network, acknowledged once, scanned
uv run scan site new NAME --display-name D --timezone T --nuclei-templates P --siem none
uv run scan doctor --site S --detect   # what this host and this site cannot do, before a run costs it

# one organisation: site.yml + scope files under sites/<site>/ (SCAN_SITES_DIR moves them)
# an approval can name hostnames beside its ranges: --hosts takes the same comma-separated names
# the console's Hostnames field holds, each one of which the site's scope.hosts has to allow (the
# example site as committed has none, so write that file or drop --hosts), and `--hosts` with no
# `--ranges` approves a run of those names alone
uv run scan engagement new --site example --id 2026-11-lab \
  --approver-name "Ada Ray" --approver-role CISO --approver-email ada@example.com \
  --ranges 192.0.2.0/24 --hosts app.example.com --profiles quick,standard \
  --from 2026-11-12T09:00:00+05:30 --to 2026-12-31T19:00:00+05:30   # writes the file, prints its path
uv run scan engagement check --site example --id 2026-11-lab --range 192.0.2.0/25 --profile quick
uv run scan run --site example --engagement 2026-11-lab --range 192.0.2.1/32 \
  --profile quick --no-baseline                       # a run aims at addresses, at names, or both
# a range is a network address, in --range, in an engagement's --ranges and in the three scope files:
# 192.0.2.5/28 is refused with "has host bits set; write 192.0.2.0/28 (the network) or 192.0.2.5/32
# (one host)" rather than scanned as 192.0.2.0/28, the block it sits in
# a --target name is resolved once, at run start, and what it resolves to is in scope for that run,
# for that name: the bound is the name, which scope.hosts and the engagement's hosts: both approve
# (a public address only; a private one must be in scope.allow; loopback, link-local, multicast,
# the scanner's own address and scope.deny are refused and recorded in run.json:targets)
uv run scan run --site example --engagement 2026-11-lab --target app.example.com \
  --profile quick --no-baseline
# --target repeats and can sit beside --range; the console's New-scan form has a Hostnames field
# beside the Range field, opens it holding the selected engagement's own names, and posts one
# --target per name — a run needs a range, a name, or both, here and on the command line alike
uv run scan rebuild RUN_DIR [--site S]        # re-run inventory/rules/diff on existing raw files
uv run scan import-harness DIR --site S --range CIDR --scanner-ip IP --started ISO [--oui CSV]
uv run scan stats [--site S] [--since YYYY-MM-DD]   # what each rule did, as counts and nothing else
uv run scan eval [CASE] [--freeze]            # the corpus under eval/corpus/, offline, in this process
uv run scan purge --site example          # what a 90-day raw purge would delete; --apply deletes it
uv run scan update-kb --download --i-understand-this-downloads-publisher-feeds   # online: CVE KB
uv run scan export-kb --dest DIR   |   uv run scan import-kb --from DIR            # offline copy
uv run scan export-cves RUN_DIR [--out FILE]  # every CVE the lookup decided, with its tier, as CSV
```

## Tool installation

The PDF report is printed with a headless Chrome or Chromium. Set `chrome_path` in `config/report.local.yml` (a git-ignored local override; copy `config/report.local.yml.example`) to this machine's browser, or set the `CHROME_PATH` environment variable. The shipped `config/report.yml` leaves the path empty so a client machine does not inherit another host's path. If no browser is found, the HTML report is still written and the report stage records that no PDF could be printed.

`scan tools` is the inventory of this host: for each tool whether it was found and at what path,
whether it may open a raw socket, its version, and why a found binary was not used. Every tool is
optional to a run that does not select its stage and required to one that does; a selected stage
with no tool of its own is a gap `scan doctor` refuses the run over, and an unselected one is
nothing at all.

- `nmap` — the discover sweep and the versions stage's `-sV`, and the ports stage's fallback route
  when naabu is absent.
- `naabu` — the ports stage's TCP sweep, the faster of its two routes.
- `arp-scan` — same-subnet hosts by ARP, which is where a device's MAC comes from; a subnet the
  scanner is not on answers no ARP either way, so nothing carries between runs there and every
  service is rescanned.
- `httpx` — which open ports really answer HTTP(S), and the fingerprint a repeat run compares
  against to skip nuclei on a service that has not changed.
- `nuclei` — the web stage's template checks; a site's `nuclei_templates:` points at the tree it
  reads, and the doctor dates that tree as it dates the vendor table.
- `nxc` (NetExec) — the smb stage's message-block probes; without it that stage skips.
- `testssl` (testssl.sh) — the tls stage, in the one mass-mode call over that stage's target list.
- `ssh-audit` — the ssh stage's key-exchange and cipher list.
- `ping` — one echo request per live host after the discover sweep, whose reply's TTL hints at the
  OS family; the hint is shown as the guess it is, and a run without it says nothing about
  families — the sweep and every other stage stand.

`~/.local/bin` is searched **before** `PATH`, because ProjectDiscovery's `httpx` installs there and
Fedora's `/usr/bin/httpx` is a different program (the Python HTTP client). A name on a path proves
nothing: a found binary must pass an identity check — a fixed local version argv whose output has to
match a pattern only that program prints (`nxc` is read from its `--help` banner, since its
`--version` prints just a number and a codename) — or it is recorded as rejected, its stage skips as
missing, and `scan tools` prints `REJECTED` with the reason beside the path. Every probe is a fixed
local argv, the ProjectDiscovery ones with their update-server check switched off, so looking for a
tool on this host never reaches the network.

`nmap`, `naabu` and `arp-scan` open raw sockets, so they need root or the capability on the binary
itself: `sudo setcap cap_net_raw,cap_net_admin+eip $(which nmap)`. With neither, SYN and UDP fall
back to a connect scan, the doctor says so, and the run still finishes.

Two knowledge sources are dated as the tools are, and each age check prints the product's own
command for it: the IEEE vendor table (`scan update-oui`, once, then when the doctor says it is old
— without a table every vendor reads "Unknown" and no maker-based role fires) and the vulnerability
knowledge base (`scan update-kb`, the only command that downloads, or `scan import-kb` for a KB
copied in offline). `scan update-oui` also has an offline twin: if the IEEE server refuses the
download, fetch oui.csv in a browser and run `scan import-oui FILE`, which refuses a file that is not
the full MA-L registry and leaves the old table in place. With no KB the `vulns` step is skipped and the report says so; one
whose feeds are over 30 days old answers a question wrongly rather than not at all, and is a
blocking gap.

## Known vulnerabilities (CVEs)

After the scan stages, a deterministic `vulns` step matches each service's product, version and nmap
CPEs against a local knowledge base (NVD, Ubuntu OVAL, CISA KEV, FIRST EPSS) and writes
`vulns.json`. It makes no network call and works with `siem: none`. The KB lives at `$SCAN_VULNKB`
(default `~/.local/share/scan-console/vulnkb.sqlite`) and is filled by `scan update-kb`, the only
command that downloads (it needs both flags above), or copied in with `scan import-kb`. With no KB,
or an empty one, the step is skipped and the report says so. `scan rebuild` and
`import-harness` re-run it. Each CVE carries a confidence: `banner` (only the version the service
announces matched: never raised to critical or high by a rule), `distro` (the operating system
vendor's own security data, Ubuntu OVAL today, lists the exact package build the service reports as
affected), `product-build` (the product's own build was read from the device: VMware ESXi today) or
`authenticated` (an inside read; nothing writes it yet). Rules can use `vuln_kev`, `vuln_epss_min`
and `vuln_confidence_in` (which takes `banner`, `distro` or `authenticated`, never `product-build`); a
critical or a high rule cannot list `banner` and reads only `distro` and `authenticated` rows. The report's CVE section
has summary cards and tables by device, product and CVE. Every no-fix row is counted and shown, and
Appendix G also lists them (no CVSS shows in the tables as "CVSS unknown"); the report's plan and
the console tell a no-fix row to limit who can reach the service, never to update to a fixed version. Possible matches
are listed apart and not counted, in Appendix H, and no rule fires on a distro-patched unverified,
client-side or disputed one — Appendix H prints one row per device, port, product and reason,
listing every CVE id of that group. Every CVE the lookup decided also gets one of four tiers —
`confirmed` (a `distro` or `authenticated` match), `likely` (a `product-build` match; nothing was
tried against it), `possible` (any `banner` match, or a distro-patched unverified, client-side or
disputed one) and `ruled_out` — and the last of these is written
to `vulns.json` under its own `ruled_out` key, one row per CVE with the release and package version
that decided it, kept out of `vulns` so no rule, finding or risk total can read it as a
vulnerability. The report's tiles, the console's run and device pages and `scan export-cves` all
speak those four tiers. The section and `vulns.json` (`{knowledge_base, vulns, ruled_out}`) carry a
"Knowledge base as of: NVD …, OVAL …, KEV …, EPSS …" line from the KB's feed dates. A rebuild whose
step is skipped renames an earlier `vulns.json` to `vulns.stale.json`, never read.

## One-click free run

For a free/internal user on a network nobody has described: one command, no range typed, no scope
file edited, no engagement form.

```bash
uv run scan quickstart                                    # stops at the screen and prints its token
uv run scan quickstart --i-am-authorised TOKEN            # acknowledges that screen once, then scans
```

The second command scans at once. Before it, on any real network, do the runbook's
[Before the window](docs/ops/runbook.md#before-the-window) steps (the window logged first, the scan checklist):
quickstart replaces none of them.

`scan quickstart [--site NAME] [--profile standard] [--remove CIDR]… [--i-am-authorised TOKEN]`
chains the commands below and adds no gate of its own (`scanengine/cli.py:1269-1346`):

1. **The site.** `sites/local/` (or `--site NAME`) is made if it is missing, by `scan site new`'s
   own code with its defaults: display name = the name, this host's timezone (UTC with a note when
   `/etc/localtime` names none), `~/nuclei-templates`, `--siem none` (`scanengine/cli.py:1054-1070`,
   `scanengine/onboarding.py:195-212`). `scan site new` takes the same defaults when a flag is left out.
2. **The scope.** This machine's own network is proposed from its interfaces and gateway and written
   as `scope.allow` (`scan scope propose --write`, one read of the host: `scanengine/cli.py:1289-1296`).
   `--replace` is never implied: a `scope.allow` whose first line is no longer `# written by scan scope
   propose` stops it (`scanengine/onboarding.py:327`); one that keeps that line is rewritten to this
   machine's whole network (and quickstart then stops once, so you see it: `scanengine/cli.py:1326-1337`).
   Two attached networks stop it with one line per choice, naming `--remove` (`scanengine/cli.py:1297-1306`).
3. **The acknowledgement, once.** A network not yet acknowledged gets the `scan site authorise`
   screen: the statement, the network, its gateway, address count and discover estimate, every
   deny, fragile and intensity value it binds, and the token over all of them
   (`scanengine/authorisation.py:547-571`). The run stops there, exit 2, no acknowledgement written,
   nothing scanned, printing the exact line to type: `scan quickstart --site local --i-am-authorised
   TOKEN` (`scanengine/cli.py:1103-1106`). The token is taken after the scope is written, from one
   read; a token for another screen (a deny line changed since) is refused, no acknowledgement
   written, nothing scanned, and the new screen's token printed with the line to type
   (`scanengine/cli.py:1109-1113`). A gateway known by address but not yet in the neighbour table
   gets "retry in a moment" and no token (`scanengine/cli.py:1097-1098`).
4. **The run.** `scan run --site local --profile standard` with no engagement: its own gate judges
   the acknowledgement again, runs the doctor and re-reads the environment; then the report's path
   is printed (`scanengine/cli.py:1340-1345`).

**What asks again** (`check_ack`, `scanengine/authorisation.py:473-534`): another network, or the
same range behind another gateway (`:460-470`); a changed statement (`:489`); an acknowledgement
written on another machine (`:514`); a deny or fragile entry removed since (`:521`, `:524`); an
intensity value above the acknowledged one (`:529`); an acknowledgement file another engine version
wrote (`:267`; quickstart shows the screen again, `scanengine/cli.py:1309-1314`). **What never asks
again:** another scan of the same network, a move back to a network acknowledged before (each is kept
in the list), an added deny or fragile entry, a lower intensity, another profile
(`scanengine/cli.py:1315-1339`). A `--i-am-authorised` given for a network already acknowledged is
not used (`:1338-1339`). A site with any engagement is a managed site and is refused
(`scanengine/authorisation.py:105-111`).

**8 h.** A free run's guard starts no tool after 8 h (`scanengine/authority.py:29`, `:70`;
`scanengine/cli.py:575`).

**An empty `scope.deny` is normal here.** The template's example deny and fragile lines are cut when
the scope is written (`scanengine/onboarding.py:338`) and quickstart adds none: the scanner knows
nothing about the network yet. Every run still prints the empty-deny warning
(`scanengine/cli.py:568`, `scanengine/doctor.py:138`); quickstart never sets `no_deny_list:`. The
fragile devices are found by the run itself: after `ports`, Z0 marks them fragile for every later
stage (`scanengine/pipeline.py:225`, `:301`), and the screen says they are not part of the
acknowledgement (`scanengine/authorisation.py:62`). Not built yet: `scan quickstart --json` for
the console's button (UX1).

## Sites and engagements

A **site** (`sites/<site>/`, git-ignored except `sites/example/`; `SCAN_SITES_DIR` moves them) is
one organisation: timezone, SIEM, scope, nuclei templates, report strings, extra rules. No run
starts without a written **engagement** approving ranges, hostnames or both + profile + window,
hash-bound to the scope files (the three required files, plus `scope.hosts` when the site has
one). That file also carries a `checksum:` over the whole approval — the window, the ranges, the
profiles, the approver, the intensity cap and the scope hash: loading one whose `checksum:` is
missing or wrong refuses it ("engagement <id> was edited after approval (or predates checksums);
write a new engagement"), so an edit after approval is a refusal and a file written before
checksums existed has to be rewritten. Both hashes are **checksums, not signatures**: they catch an
edit, they do not prove who approved, and anyone who can write the file can write a new line.
Refusals are one stderr line, exit 2, before any run folder; runs sit per site in
`runs/<site>/<run id>/`, with the site, the engagement, its checksum and the approved scope hash in
`run.json` and in every `audit.jsonl` line. A run aimed at hostnames records its name targets there
too — `targets` holds each name, the addresses it resolved to, when, the `scope.hosts` entry that
admitted it and the addresses it would not probe, and `targets_refused` the names that got no scan,
each with its reason. A refused name is recorded in the engine log (`scan: target NAME refused: …`);
the /ui run view's Targets panel shows the refused names (loopback only), and the client report's
method section names each one with its reason in fixed words (the resolver's own text is in the
technical annex's Appendix J). A run with nothing to show, a range-only one or one written before
names has neither key.

Every tool call goes through `scanengine/guard.py`: a call may name a host by name only when
that name is one of the run's targets and the call pins it to an address the run resolved that
name to, so a bare hostname the tool would resolve itself is refused.
`runs/` holds sensitive network data and is never committed.

**Extra ports.** A site's `ports:` in `site.yml` asks for TCP ports its profile does not scan — a
`--target` name often needs them, because the name resolves to a CDN edge that serves on the proxy
ports and not on 80/443. `ports: {extra: cdn}` names a list `config/ports.yml` holds (`cdn`:
2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8880), and `ports: {extra: [8880, 2052]}` is the
site's own list. Those ports get a **second** call of the ports stage's own — naabu with `-p` and
its own `naabu-extra.json`, whose open ports nmap confirms together with the first call's, or,
with no naabu, a second nmap scan writing `ports-extra.xml` — so a site with no `ports:` block
scans exactly the ports it scans today. That call also lists the auto-fragile signature ports, so
it covers only the hosts the site does not list fragile; the site-fragile ones get a call of
their own (`naabu-extra-fragile.json` / `ports-extra-fragile.xml`) with the profile's and the
site's ports alone. `run.json` records the list as `ports_extra` at run start,
and the ports counts carry `extra_ports`. An unknown key inside `ports:`, a preset name
`config/ports.yml` does not list, a port that is not a plain integer 1-65535, or an empty list is
a site load error.

**Kubernetes NodePorts.** With naabu, a live host whose listing so far shows 6443 (the Kubernetes
API server) or 10250 (the kubelet) gets one more naabu call over the NodePort range 30000-32767
(`naabu-extra-nodeports.json`); only ports inside that range are kept, and under one nmap slot
those hosts are confirmed in their own call (`ports-k8s.xml`). A fragile host (the site's list or
an auto-fragile mark) never gets it, nor does any host with a broken ruleset (counted
`nodeport_ports: not checked: rules unreadable`), the `full` profile with naabu (it lists every
port already) or the nmap-only path (counted `nodeport_ports: not checked: needs naabu`). The
estimate grows by hosts x 2,768 / the live naabu rate before the call, at most the call's own 30-min
ceiling. A call that exits non-zero, times out, leaves a torn file or loses the quiet race is
counted (`nodeport_ports: failed: ...`, or `not checked: every host went quiet`) and changes nothing
else; a guard refusal other than the quiet race fails the ports stage, as on the other extra calls.
Answers it did not ask for are dropped and counted (`nodeport_stray`). Classification judges each
device without the whole range wherever the call can run, so an open NodePort never takes a fragile
mark away. The ports counts carry `nodeport_ports` and `nodeport_hosts` (the hosts the call covered).

**A CDN edge is labelled.** When a `--target` name is answered by a CDN's edge and not by the
application behind it, the response says so and the report says so too: the device record carries
the label (`cdn`) and the names that edge answered for (`cdn_names`), and the report's inventory
row names the device `CDN edge for NAME` under its other names, with its ports marked as
describing the edge and not the origin. The label comes from the response — a `Server` substring, a
header only that CDN sends, a cookie name it sets, all against `config/cdn.yml` — never from a port
list, so an edge's proxy ports raise no finding of their own. Details: `scanengine/cdn.py`.

A site's optional `cred:` block (`scanengine/creds.py`) names the one service account its credentialed
checks log into hosts as — `user`, plus a `domain` for a domain account — and where its secret sits:
`secret_file:` is a **one-line password file that only a person creates**, which must live outside
this repository, outside `runs/` and outside the other trees the loader refuses for every secret
file, be mode 0600 or stricter, and be owned by the engine. Loading a site only **stats** that file;
the bytes are read by one function, when a stage is about to log in, so the password appears in no
argv, log, run file, `audit.jsonl` line or report.

**Look.** A site's `theme:` in `site.yml` picks the look of the console and of that site's reports:
`navy` (the default when the key is absent), `midgrey-teal`, or `neutral` for the plain look —
no stylesheet and no logo. `theme: {name: navy, logo: brand/logo.png}` keeps a client's mark in the
site folder (never in the repo); the console wears one theme only when its sites agree on one, and
wears a logo only when every site wearing that theme has that same logo. `docs/UI-DECISION.md`
records why navy is the default.

## Onboarding a new network

Everything one network needs lives in that network's site folder, so a new client is a new folder and
no product file is opened, edited or restarted: `scanengine/`, `app/` and `config/` hold only what is
true on any network, and a test fails the build if product config names a client. The steps, in the
order that works:

1. `scan site new NAME --display-name D --timezone T --nuclei-templates P --siem none|wazuh` —
   `sites/NAME/` made from the committed example: the three scope files copied, a generated
   `site.yml`, a `rules.yml` holding no role (the example's one role is the example's), an empty
   `engagements/`. Every flag but NAME has a default (the name, this host's timezone,
   `~/nuclei-templates`, `none`). It prints the folder, then `scan quickstart --site NAME` for a
   free/internal site (above), then, for a managed client, these commands in this order.
2. Edit the three scope files — `scope.allow`, `scope.deny`, `scope.fragile` — by hand, never from
   the UI. The copied example allows `192.0.2.0/24` and nothing else, and an approval hashes these
   three files, so write the scope before the engagement that binds it, not after.
3. `scan doctor --site NAME --detect` — one line per check, every failure naming the one command
   that fixes it: each tool a stage needs and whether it passed its identity check, raw sockets,
   the vendor table and its age, this site's nuclei templates, the approvals and the scope.
   `--detect` first reads this host into `sites/NAME/env.json` (the environment descriptor the
   stages read and the report prints what it says is missing); `--probe` also asks this site's
   SIEM and its analyst endpoint, the two checks that leave this host. For a fact no probe can
   decide — a hypervisor that hides itself, whether this host has egress, a host with no
   `timedatectl` — `scan doctor --site NAME --confirm KIND --operator NAME` records the name
   vouching for it, `$USER` when `--operator` is left out, and refuses when there is neither.
4. `scan engagement new --site NAME …`, then `scan run --site NAME --engagement ID --range CIDR
   --profile quick`: the first quick-profile run is this site's baseline. After it, the console's
   unknown-device list says what belongs in the site's own `rules.yml` and `scope.fragile`, and
   `sites/NAME/exceptions.yml` — the template is the committed `sites/example/exceptions.yml` —
   says which findings the site has accepted.

Two kinds of "no", two exit codes. A **refusal** is one line on stderr and **exit 2**: a site that
does not load, an approval that does not cover the range or the profile or the window, scope files
edited after the approval, a range with nothing in it that is in scope, a run id that is not one —
all of it printed before any run folder exists, so nothing is ever half-run. `scan doctor` answers
**exit 1** when a check blocks a run and 0 when none does.

**Blocking** is four things and nothing else: a tool a stage this run selected has no way around
(missing, or found but not the program it is named after), a vulnerability knowledge base whose
feeds are over 30 days old, a missing IEEE vendor table when the run lists `ports` (without it the
fragile check cannot judge on-link hosts and the whole run would lose its deep probes; `scan
update-oui` fixes it, or `scan import-oui FILE` offline), and the engagement and scope problems a run refuses on anyway. So a
blocking check stops `scan run` — each one's own reason and fix on stderr, exit 2 — unless you pass
`--allow-gaps`, which starts the run and still records every gap in its `run.json`
(`pre_run_gaps`) and in the report's method note. Everything else only annotates: no ARP on a routed
subnet, no root and no capabilities, a vendor table over 90 days old, no analyst endpoint, a site with no
exceptions file.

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

## How loud a scan is

The guard injects every rate and limit, so no stage can pass a louder value. Two presets set them:
`scale` (the default: web_rps 800 scan-wide and 50 per device, port_rate 1,000 pps scan-wide and 20 per
device, 16 nuclei and 16 nmap calls at once (-sV or port confirmation), tls_parallel 8) and `today` (the calls the engine made
before the speed work: 50 req/s, 300 pps, one call per tool family, tls_parallel 4). Product ceilings cap
everything: web_rps 1,600, 150 per device, web_concurrency 25, 32 devices in parallel, port_rate 2,000,
300 pps per device, 32 version calls, tls_parallel 16; no nmap call gets a `--max-rate` above 300 pps (it bounds
discovery and port-scan probes; `-sV` and NSE keep their own timing, `scanengine/guard.py`: `_nmap_limits`), and httpx never
goes above its own 50 req/s and 10 threads. The guard also never lets one family's calls add up above its
scan-wide rate. A site picks a preset or lower values in `site.yml`; an engagement can only lower them, and
`scan engagement new --network-limit` (a network with a traffic limit or sensitive equipment) approves
`today`, capped by the client's own numbers if any. The approval's `checksum:` binds what it said, anything
above a ceiling is clamped, and the run prints where each cap or clamp came from. Speed table and when to choose
`today`: `docs/ops/runbook.md`. Details: `scanengine/intensity.py`, `scanengine/guard.py`.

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
A service a run probed as one of its host names is keyed by its NAME URL, so a repeat run of the
same names lines up; the MAC test for such a service runs on the address that name was pinned to,
and a name on an address with no MAC is always rescanned.
The report says how many services were carried. `scan run --full-web` (the console's "Full web check" box)
scans every service. Details: `scanengine/webcarry.py`.

## Developing

```bash
uv sync
uv run pytest -q -n 4          # the full suite, about 1.5 min on 4 cores
uv run pytest -m slow tests/scale   # the 1,000-device schedule on fake tools, on request
```

| Path | What lives there |
|---|---|
| `scanengine/` | the engine and the `scan` CLI (`cli.py`); `stages/` holds one module per stage, `vulnkb/` the CVE knowledge base |
| `app/` | the console (`scan-console`): FastAPI, server-rendered pages |
| `config/` | product defaults true on any network: profiles, ports, rules, CDN signatures, nuclei tag map |
| `sites/example/` | the one committed site; real sites live beside it and are git-ignored |
| `eval/` | the offline evaluation corpus (`scan eval`) |
| `tests/` | the suite; tests use only documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and `example.com` |
| `docs/` | the design spec, plans, the operator runbook, UI decisions |

Changes are written test-first, each one reviewed before it merges, and `main` takes only reviewed,
full-suite-green merges.

