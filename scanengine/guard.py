"""The only way a stage may start a tool: vet the call against its allow-only grammar, append
it to the audit log, and run it in its own process group so Stop kills it and every child.

Stopping the parent alone is not enough. A child already scanning keeps going
(the 12 Nov §7.1 lesson), so stop() signals the whole group. Every group started is listed in the
run folder's tool-pgids as it starts, so a caller that has to kill this engine can still reach the
tools it left behind; app/manager.py kills a listed group only after checking that pid is still a
session leader and still one of the tools this run recorded (a pid can be reused).

Every tool inherits the engine's environment minus the variables `scrubbed_environ` strips (upload and
fetch-from-outside switches, and the proxy variables HTTP(S)_PROXY, ALL_PROXY, NO_PROXY, FTP_PROXY, so no
tool routes through the operator's proxy), except where a tool would otherwise write outside the
run folder: nxc keeps a host database under $NXC_PATH (default ~/.nxc), so it is pointed into the
run folder, where the run's other raw output lives and nothing persists between runs.
testssl-mass (one testssl.sh over the tls stage's targets file) gets its concurrency caps the same
way: MAX_PARALLEL from the run's tls_parallel (never above the product ceiling) and MAX_WAIT_TEST,
testssl's per-child timeout. Its children stay in its process group, so Stop reaches them all. A
single call can add or unset variables of its own through `env_extra` — the one route a secret may
take to a tool, since a value handed over that way is never audited and the call is refused if the
same value also appears in the arguments.

The guard is also the only source of any tool's rate, so a site or an approval can quiet every loud
tool down and not just two of them (audit 5): nuclei gets -rl/-c, httpx -rl/-t (never above httpx's
own 50 req/s and 10 threads), naabu -rate packets/s and nmap --max-rate (the same port_rate as
naabu, SAFE2) plus a bounded --max-hostgroup, each from the run's resolved intensity and each capped
by its ceiling. No caller can pass those flags; the grammar has none of them, and the guard refuses
a call whose argv still carries a copy. nmap keeps the grammar's forced -T3; the guard's two limits
follow it.

The guard also holds the run's authorised end (`not_after`): the engagement's approved end, or for a
free run the acknowledgement's 8 h limit (`authority.FREE_RUN_MAX`). No tool starts once it has
passed, and a call's timeout is capped at the seconds left in the window, so a run cannot keep sending
packets past the time it was authorised for. A tool killed for that reason stops the run exactly as a
user's Stop does, with "authorised window ended" as the reason the stage and the audit give.

The guard holds every call to its tool family's concurrency budget (scanengine/budget.py): a call
waits for a slot, and for no running call of its family to name one of its IPs, before its tool
starts. Stop and the window end bound that wait too, and both are checked again once the slot is
granted, with the seconds left recomputed, so a call that queued never starts after a Stop or past
`not_after` and its timeout runs from the moment it starts. Its ALLOWED line says which slot it
had and how many calls of its family were running then. A stage declares a call that runs alone
with `exclusive=True` (NMAP-1, ruling R17): it holds every slot of its family, so no other call of
the family runs beside it, and an nmap one gets up to min(port_rate, its hostgroup's per-device
cap, at most 300: final review M2) (nmap_lone_rate) instead of its share; its ALLOWED line says
`"exclusive": true`. Either way the running nmap calls' rates add up
to at most port_rate (naabu clamps by its own rule), so the flag can make a call faster but never
the run louder.

A fragile host (scope.fragile) gets discovery and port listing only (ONE-LIST #10, rulings R10-1 …
R10-7). The stages skip fragile hosts themselves and count them (`fragile_skipped`); the guard is
the backstop, so a stage that loses its filter cannot send a deep probe either. Right after the
grammar (`_vet_args`, so `vet`, `call`, the exclusive NMAP-1 path and the re-vet after a slot all
pass it), a call `grammar.probe_depth` calls deep has its addresses taken by `_call_ips`, the
budget's own helper, so the two never disagree about what a call touches. A deep call is refused
(audited, that call only: no Stop) when an address is fragile, naming every fragile address it
holds; when a range target overlaps a fragile network; or when a target gives no IPv4 address to
check at all (fail closed). A name call is judged by its pin, the one address its traffic goes to:
the grammar already refuses a fragile pin, and a plain pin of a name that also resolves to a fragile
address is allowed (R10-2). A refusal here in a real run is a stage bug: with today's stages it
never fires.

The scanner's own fragile judgement (Z0.2) reaches this check through `widen_scope`: after `ports`,
the pipeline's hand-off hands the guard the scope with the auto-fragile hosts added, and the guard
swaps it into its `Ctx` (frozen, so a new one). It takes only a superset: the same allow, deny,
limit and names, and fragile networks that cover every one the old scope had, so the hand-off can
add fragile hosts and nothing else; anything else is refused (Refused, audited) and the old scope
stays. Both outcomes are audited (WIDENED / REFUSED). A refusal names a host the scanner judged
fragile, and not the site's file, as `(auto-fragile)`.

The one external process that does not start through `call` is the SIEM's ssh session
(scanengine/wazuh.py): it needs the script on stdin, the SSH_ASKPASS environment and its stdout
back, which `call` (stdin closed, output to a log) does not carry. It still never starts around the
guard (GUARD-W): `vet_siem` vets its argv with the allow-only ssh grammar (scanengine/grammar.py,
`vet_siem_ssh`: the destination exactly the site's siem.host, every ssh option forced) and writes
the same ALLOWED/REFUSED audit line as every other tool, and wazuh.py runs exactly the argv it hands
back. `siem_ssh_argv` is that grammar with no audit line, for the one caller that has no run to
audit into (the doctor's `--probe`).

NEXT 343 T3 (FRAGILE-TIERS-1N, spec v6 §2.1, §2.5): `lightread(ip, port, kind)` is the guard's door to one light read of
a fragile device (scanengine/lightwire.py, imported by the guard alone), built like `hvread`. It runs only when
tiers.FRAGILE_TIERS_ON is exactly True (read at call time; on since T11, False = shadow mode), the run is not stopped and its window
is open, the hand-off is not held, and the read is on the guard's own light plan (`_light_plan`: None on main, so every
read is refused until T7a builds it; {(ip, port, kind): LightDevice}). Refused too (audited, the wire never reached): a
never-port (tiers.NEVER_PORTS or the device's own printing ports), a pair off tiers' read table (ssh only on 22 or a port
the device's ports.json names exactly "ssh": LightDevice.ssh_named), a leave_alone device or a tier that is not one, a
target or device address that is denied, on the site's scope.fragile or not auto-fragile, a
device whose first light read got no answer at all (N10), a tls read (or an http read of a tls-then-http port) while the
pinned tls context could not be built, an http read of a tls-then-http port before that port's tls read (https only
where it succeeded), a second try of the same read, a read while another read of the same device is in flight. Reads of
one device start at least LIGHT_GAP_S after the last one ended; Stop wakes that wait and shuts the open read sockets.
Each read is audited (ALLOWED, then RESULT) and kept in `_light_reads` for the tier judgement (T4, T7a).

NEXT 343 T5 (spec v6 §3, §2.5, §5.2): the health check, three more guard doors on the light plan, each judged by the pure
`healthjudge` and timed on the wire by `lightwire.check` (the application's answer of the port's kind: the SSH line, the
TLS handshake, the first byte of an HTTP status line; never a bare connect). Each is refused (audited, the wire never
reached) exactly as a light read is (shadow mode, Stop, window, hand-off, an IPv4 literal and a port, scope for the
target and every device address, the plan holding the port for one readable device, its tier, never-ports, the read
table, N10, the tls kind, a read or check of the device in flight), and baseline and health refuse every address of a
device in the grow-only `_health_stopped` set (lightread too). The kind is the guard's, from its plan, never the caller's:
http if (ip, port, http) is planned (https only where that port's tls light read was clean), else tls, else ssh.
- `baseline(ip, port)`: once per (ip, port), only after a clean light read of that kind (an unclean one records
  "skipped: no baseline"); two fresh checks (the light read is no sample), the larger kept with the (kind, https) pair
  in `_baseline`, which health and final_check use as recorded, never re-derived; then one `ping -c 1 -W 1 -n` per
  address through the guard's own call (`_ping_base`: answered or not). A failed sample: "skipped: no baseline" and the
  device joins the stopped set as "stopped answering at baseline". A ping (baseline or final) cut by an error once the
  run is over (a Stop or window end whose REFUSED line could not be written, read under the lock) is no "lost" ping:
  Stopped / WindowEnded is raised, nothing kept (r4 N1).
- `health(ip, port)`: one check against the baseline, kept as `_health_last[(ip, port)] = (time, verdict, seconds)`;
  FAILED, SLOW, a judge exception or an answer that is no verdict puts the device in the stopped set ("stopped
  answering" / "stopped: device slowed down"), audited (STOPPED) with the baseline and the time seen.
  A stop (and a baseline's "skipped: no baseline") is recorded under the lock BEFORE any audit line of that check, so
  a failed audit write (a full disk) raises but cannot lose the stop (r1 S1).
- `final_check(ip)`: once per device, only for one with a deep step (`_deep_step_ended`, T7b's to call), 10 s after
  the later of its last deep step and its health stop (spec §3); then under one 30 s wall (the ping family's slot wait
  included: `_call`'s wall), one check per deep-probed port with that port's recorded baseline pair, and one ping. A
  port with no readable baseline, or one that became a never-port, is lost without contact. The ping is not sent when
  the address's baseline ping got no answer ("ping not sent: no answer at baseline") or the address was never pinged
  at baseline ("ping not sent: no baseline ping"); both read as lost. What the wall cuts is "not checked: time"; what
  an error cuts (a failed audit write) is "not checked: internal error", lost, the record's verdict "not checked:
  internal error" too (v6.1 B4: never "stopped answering"), and the record is still kept before the error
  propagates, unless the run is over by then (a Stop or window end, read under the lock: no record, Stopped /
  WindowEnded raised). Its gate is the one above minus three: the stopped set (it runs after a stop by design), a
  leave_alone cap [J], and the read-table and tls-kind vets (it uses each port's recorded pair, never a re-derived
  one); never-ports are per port, as said. Kept as `_final[device]`, audited (FINAL).
All three share lightread's per-address in-flight set and 0.5 s gap (one connection per device, §2.5); the tier
nuclei door holds the same set for its check and its call (T7b: a busy device is refused, never waited for). Stop wakes their waits and shuts their sockets (the light reads' own).
A Stop or window end during a check records no device stop: the run is over, not the device.

NEXT 343 T7a-1 (spec v6 §1.1, §1.3; v6.1 §A.1-A.2, A.6, A.9; T6 r2 spec note): the guard's own tier plan.
`tier_plan_build(exclude)` builds it once, from the run folder (autofragile.judged_device_records: the judgement the
hypervisor plan and classify use), the guard's own `tier_sources` (TierSources: the built-in rules alone, the vendor table,
the profile, the extra ports, the mode, fragile_deep, fragile_ot_light; never `hv_sources`, and `hv_on` never reads it)
and its own hypervisor record (`_hv_seen`: every verdict of its own hvread, per device, kept across the widen). Refused
(audited TIERPLAN REFUSED; no plan: every door refuses and every address is leave_alone) unless this guard held the
hand-off and then widened (a successful widen), with no widen tried before that hold (a resume's recorded set), one hold and
one successful widen after it (no widen since), the hand-off not held again, its PLANNED line written before the plan
takes effect, an exclude set of canonical IPv4 strings only, once per guard, with sources whose built-in ruleset tiers can judge with. The set: the scope's auto-fragile
addresses at build. A device with an address outside it, on the site's scope.fragile, in `exclude` (narrow-only) or not a
canonical IPv4 the scope allows is leave_alone; an address of the set the judgement places on no device too. Then
`tiers.decide` (the guard's own hypervisor verdict; fragile_ot_light only as exactly True), the mode's cap (a mode not
exactly one of the three words is leave-alone), then the ceiling last (v6.1 A.2): while `tiers.EMBEDDED_LIVE is not True`, a
device whose signatures hold (`tiers.embedded_hold`) or whose tier is embedded is leave_alone, `held` its class, why A.9's
words; a raise there leaves that device alone, "ceiling: internal error". Each device keeps the ONE class that earned its
tier (`tiers.earning_class`; None: no tier template). The light plan holds every read (`tiers.read_plan`) of every device
not leave_alone, keyed per read, with the device's full address tuple; a read plan that raises leaves that device alone.
`tier_record()` is run.json's copy (the pipeline writes it; nothing reads it back); `tier_of(ip)` the plan's tier
(leave_alone when unplanned); `tier_template_basis(ip)` what T7b reads before any tiers.entry_allowed call: refused off the
template tiers, for a held device or an embedded one while the ceiling holds, and when the earning class and a known
product disagree (tiers.template_basis).

NEXT 343 T7a-2 (spec v6 §1.3 rules 5-6, §1.4, §2.2, §4, §5.3; v6.1 §A.2-A.7, §B; pen T7A2-DESIGN-3D): the moves and the
doors. ONE write path, `_tier_write` (`_tier_entry` computes what it writes), for every tier-plan entry after the build:
the mode's cap, `cap_tiers`' max (narrow-only, any order), then the ceiling last (held is sticky; while
`tiers.EMBEDDED_LIVE is not True` a device that is or would be embedded, or whose light reads showed any embedded product
text, is leave_alone with A.9's words). The build computes its entries with `_tier_entry` too. After each light read,
before its RESULT line, `_tier_rejudge` judges the device again from the guard's own reads (lightjudge.judge with the
guard's UTC date read once at build, `_tier_today`, a date it cannot read refusing the build; tiers.after_reads from
the build's own decision; only the device's own planned reads, from the build's per-device index): a move toward
caution is in force at once, then audited (MOVED); the one promotion (truly_fragile, rule 4, to a product pattern's tier)
only once every planned read of the device was tried and no errored answer's text fullmatches a pattern of another tier
(lightjudge.errored_tiers; unreadable: no promotion), audited first, in force after; its earning class is the ONE
PRODUCTS class of its ids (two: none). `lightjudge.embedded_hits` searches every text of every answer (clean or not) for
an embedded product: a hit (or an unreadable answer) holds the device for good. A re-judge that raises leaves the device
alone ("after reads: internal error"). fragile_deep (a tuple of networks, else none) is A.7's record only: a truly_fragile
device decided by rule 4 or by old software, every address listed, mode slow-deep, gets "; fragile_deep: waits for the
embedded step"; nothing raises a tier. The light plan is never rewritten: the doors read the device's CURRENT entry in the
tier plan (none: refused). lightread refuses a leave_alone, embedded or held device; baseline and health also a
truly_fragile one ("light reads only") and any device whose planned reads are not all tried ("light reads not
finished"), as does `tier_template_basis` (and while a read of the device is in flight, so it never hands out a tier
its last read has not been judged against). A hold of the hand-off after the build withdraws the plan for good (audited
WITHDRAWN): every entry leave_alone, every door (final_check too) and the basis refused, and no later write undoes it.
`tier_record()` is the live plan, each device with its `moves`. NEXT 460: `_tier_index` (address -> device tuple, made
at the build, never written after) is every door's lookup: no door walks the tier or light plan.

NEXT 343 T7b (spec v6 §2.2-2.5, §3; v6.1 §B4-B6, §C, §D.3; pen T7B-DESIGN-3D): `tiernuclei(ip, port, paths)` is the ONLY
way nuclei reaches a tiered address; `vet`/`call` keep refusing every deep call on a fragile address (#10, I15
unchanged). Refused (audited, tool "tiernuclei", nothing started) unless FRAGILE_TIERS_ON is exactly True; the run goes
on; the hand-off is not held and the plan not withdrawn; a plan exists; ip is an IPv4 literal and port an int 1-65535;
ip and every address of its device pass `_light_scope`; its device's current tier is a template tier, not held, not
embedded while the ceiling holds; no first read went unanswered; the device is not health-stopped; its device's final
check has not begun (a step after it would never get one); the basis
(`_tier_basis`: every light read tried, none in flight, earning class and product agree); the run-wide stop does not
apply (`_tier_halt`: one final check "stopped answering entirely" or "not checked: internal error", 3 health-stopped
devices, baseline stops included (B5), or a stopped device with the same OUI maker string or a product-pattern id in
common); port is no never-port; the port's http light read ended clean with the scheme the guard picks (https only after
a clean tls read); its baseline exists, is an http one of that scheme, and is not "skipped: slow baseline" (B6: a
baseline at or above healthjudge.slow_cutoff of the check's wall, lightwire.WALL_S, or HANDSHAKE_S for tls, is kept
out of `_baseline`; a cut-off it cannot read is slow; health refuses that port too). D.3, per path (one bad path refuses
the whole call, the reason naming it): `paths` is a list or tuple of 1-10 exact strs, none repeated; each is by exact
string a path of this run's tier list; it is not on this run's outside-fetch exclusion list; its copy hashes as listed
(tierfilter.vet); tiers.entry_allowed with the guard's own basis is True. The run list is made once per guard on the
first tier call: a local help probe (`-h -duc`, its ALLOWED line before it starts, the pinned config's env, 10 s) must
show the "-or, -omit-raw " line; then tierfilter.build_allowlist(config/tier-templates.txt, its notes,
the pinned tree) into a fresh 0700 folder the guard makes, `<run>/.tool-config/tier-templates`. No nuclei, no such line,
a probe that raised or timed out, or a list error: no tier nuclei this run, recorded once (`tier_templates()`), never
retried. Then the device joins the in-flight set, one health check of the port runs under that hold (not PASS: the
device is stopped as health() stops it, nothing started), and the guard builds the argv: one -u <scheme>://<ip>:<port>,
-t per vetted copy, -jle <run>/nuclei-tier-<ip>-<port>-<n>.jsonl, the grammar's forced flags, -et <outside-fetch list>,
-dr -rl min(2, the run's share) -c 1 -mhe 2 -pt http -timeout 5 -retries 0; never -H, -sni, -stats, -as, -irr; 60 s cap.
The call goes through `_call` with its TierCall (`tier=`, the one caller): `_tier_vet` replaces the grammar and #10
before the slot and again after it: the argv is exactly the one built from the call's fields, the gates hold again for
the very ip the basis was read for, with the same device, basis and scheme, the device is held by this call, its check
passed, is the guard's last of (ip, port), at most CHECK_MAX_AGE_S old and made after the device's last deep step ended,
and every copy still hashes and is still allowed. A call whose process started ends the device's deep step however it
ended (`_deep_step_ended`: its final check comes); the hold is released last. v6.1 C: no ssh audit tool step.

NEXT 343 T8 (spec v6 §5.1-5.4): three read-only accessors for the `fragile` stage, which may import neither tiers nor
tierfilter: `tiers_on` (FRAGILE_TIERS_ON is exactly True, read at each ask), `tier_reads()` (a copy of the plan's light
reads per device; {} while tiers are off, with no plan or once it is withdrawn) and `tier_entries()` (the tier nuclei
door's own run list, made once by `_tier_run_list`; Refused while tiers are off, after Stop or past the window, before
any probe). None of them widens anything: every door still judges every call itself.
"""
import hashlib
import ipaddress
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import urlsplit

from scanengine.auditlog import append
from scanengine.budget import FAMILY, Budget, Slot
from scanengine.grammar import (GRAMMARS, NUCLEI_RAW_KEYS, PINNED_CONFIG_DIR, TESTSSL_MASS_MAX_WAIT, CredGrammar,
                                Ctx, Grammar, Refused, call_names, probe_depth, vet_siem_ssh)
from scanengine.intensity import (DEFAULT_INTENSITY, KEYS, Intensity, clamp_to_ceiling, httpx_limits,
                                  naabu_rate, nmap_limits, nmap_lone_rate, nmap_max_rate,
                                  nuclei_rl, slots_of, tls_parallel_of)
from scanengine.scope import Net, Scope, ip_key, link_edges, parse_ipv4
from scanengine import (autofragile, healthjudge, hvread, hvwire, lightjudge, lightwire, loginread, loginwire, oui,
                         outside_fetch, rules, tierfilter, tiers, tools)
from scanengine.run import private_mkdir
from scanengine.webcarry import cookie_list
from scanengine.tools import scrubbed_environ
from scanengine.stages import confirmed_only

WINDOW_ENDED = "authorised window ended"   # engagement end or the free run's 8 h (D-24a)
SECRET_IN_ARGV = "a value passed by environment appears in the arguments"
# NEXT 637-carry NIT-2: a refusal whose own reason held this call's env value is audited with this
# fixed text instead; it says the reason was withheld, never which part held the value.
SECRET_IN_REASON = "the refusal's reason is withheld: it held a value passed by environment"
# NEXT 637-carry MINOR-1 (a): only a call whose tool's grammar is exactly a CredGrammar may pass
# env_extra. Every other tool's refusal text (a path the guard built, a targets-file host) was never
# checked against a secret, so an extra is refused before any of it is built (allow-only).
ENV_EXTRA_CRED_ONLY = "only a credential reader's call may pass values by environment"
# NEXT 637-carry NIT-4 (Swayam, ruling (b)): every env value a call passes is redacted from every field
# of every audit line this guard writes after it (`redact_audit`). R2: audit results are fixed text
# (ALLOWED, REFUSED, etc), never a guard-built path or host, but `redact_audit` works by substring, so
# a value that matches any part of one would leave that audit line without a verdict. The guard refuses
# such values before any call. A value shorter than AUDIT_SECRET_MIN also cannot be redacted without
# mangling lines that merely share a few characters, so those are refused too. MASK-MIN-6-11D: 6
# characters minimum.
AUDIT_SECRET_MIN = 6
# Every value that appears as a "result" field in an audit line (none hold paths or hosts):
FIXED_AUDIT_RESULTS = frozenset({
    "ALLOWED", "REFUSED", "WIDENED", "RESULT", "BASELINE", "TIERLIST", "WITHDRAWN",
    "SCRUB-FAILED", "LISTEN-HINTS", "LISTEN-DECODE-FAILED", "LISTEN-LEFT",
    "CAPPED", "FINAL", "HELD", "MOVED", "PLANNED", "SELF-FIX", "SETTINGS", "STOPPED",
})
ENV_EXTRA_TOO_SHORT = f"a value passed by environment must be at least {AUDIT_SECRET_MIN} characters"
ENV_EXTRA_MATCHES_FIXED_RESULT = "a value passed by environment must not match any guard audit result"
REDACTED = "<redacted>"          # what an argument holding such a value is audited as
# `env_extra` may add, or unset, only names in the product's own namespace: anything else could
# override the guard's scrubbing, its caps or its pinned config (NEXT 623a minor 3). The one
# planned key is SCAN_WINREG_PASSWORD.
ENV_EXTRA_REFUSAL = "an environment variable the guard did not allow"
ENV_EXTRA_RE = re.compile(r"SCAN_[A-Z0-9_]+")


def secret_leaks(args, env_extra, log_name=None) -> list[bool]:
    """One flag per checked string: True when that argument, or the log name, carries a value this
    call would pass by environment. Guard.call and the test fake share this one check, so a stage
    that would pass on the fake cannot be refused on every real host."""
    secrets = [v for v in (env_extra or {}).values() if v]    # an empty value matches anything
    checked = list(args) if log_name is None else [*args, log_name]
    return [any(s in str(item) for s in secrets) for item in checked]


def takes_env_extra(grammar) -> bool:
    """NEXT 637-carry MINOR-1 (a), shared by Guard.call and the test fake (nit2): True only for a
    grammar that is exactly a CredGrammar (allow-only: None, any other grammar or a subclass is False).
    A CredGrammar's refusal reasons hold only the caller's own args, which `call` has already checked,
    its --target, or fixed text, so the raised exception (stage.reason, run.json, the report's notes)
    can name no path or host the guard built. That text is not itself replaced: a value that is a piece
    of fixed text can still be in it, as public text. The audit side (NIT-4): from the `call` that first
    passes a value of AUDIT_SECRET_MIN or more characters, no field of any line this guard writes holds
    it. Not covered: this guard's lines written before that call, the lines other writers append to the
    same file, and a shorter value, which `call` refuses before any process gets it."""
    return type(grammar) is CredGrammar


def env_extra_too_short(env_extra) -> bool:
    """True when any non-empty value is shorter than AUDIT_SECRET_MIN (shared with the test fake). An
    empty value is no secret and an unset (None) carries none, so neither counts."""
    return any(v and len(v) < AUDIT_SECRET_MIN for v in (env_extra or {}).values())


def in_fixed_result(value) -> bool:
    """R2: True when `value` is a non-empty piece of a fixed audit result word (ALLOWED, REFUSED, etc)."""
    return bool(value) and any(value in result for result in FIXED_AUDIT_RESULTS)


def env_extra_matches_fixed(env_extra) -> bool:
    """R2: True when any value is a substring of a fixed audit result word (ALLOWED, REFUSED, etc).

    `redact_audit` works by substring, so a value that appears inside one of those results would
    leave an audit line without a verdict (<redacted> instead of ALLOWED). Refuse before any call;
    such a value is never kept for redaction (`Guard._keep_out_of_audit`), so it masks no result word.
    """
    return any(in_fixed_result(v) for v in (env_extra or {}).values())


def redact_audit(value, secrets):
    """NEXT 637-carry NIT-4: `value` with every string, dict key or other scalar that holds one of
    `secrets` replaced whole by REDACTED, at any depth (a whole field, so the line never shows where in
    it the value sat). Lists and tuples come back as lists, as json writes both. Anything holding none
    of them is returned as it was, and with no secrets the record is returned untouched."""
    if not secrets:
        return value
    if isinstance(value, dict):
        return {redact_audit(k, secrets): redact_audit(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_audit(v, secrets) for v in value]
    text = value if isinstance(value, str) else str(value)     # a number's digits count too
    return REDACTED if any(s in text for s in secrets) else value


def env_extra_bad_names(env_extra) -> list[str]:
    """The keys outside `SCAN_[A-Z0-9_]+`, sorted. Key names only: they are product code, never a
    value, so naming a refused one is safe in an audit line."""
    return sorted(str(k) for k in (env_extra or {}) if not ENV_EXTRA_RE.fullmatch(str(k)))
SIEM_SSH = "siem-ssh"            # the SIEM ssh call's name on its audit line (it is no scan tool)
SSH = "ssh"                      # looked up on PATH, as scanengine/wazuh.py always has
PINNED_CONFIG_TOOLS = ("nuclei", "httpx", "naabu")      # the tools that read a config.yaml under XDG_CONFIG_HOME/HOME
PINNED_CONFIG_TEXT = "# engine-owned, empty on purpose: the operator's own tool config is never read (NEXT 105)\n"
NUCLEI_DATA_FILES = (".templates-config.json", ".nuclei-ignore")
SLOTTED = ("nuclei", "nmap", "testssl", "naabu")   # the families slots_of sizes; others get 1 slot
FRAGILE_REFUSAL = "fragile (scope.fragile): only discovery and port listing may touch "
# a refusal that touches a host the scanner judged fragile (Z0.2); each such host is marked
AUTO_FRAGILE_REFUSAL = ("fragile (scope.fragile, or auto-fragile: judged by this run's scanner): "
                        "only discovery and port listing may touch ")
AUTO_MARK = " (auto-fragile)"
WIDEN = "widen_scope"            # the scope swap's name on its audit line (it is no tool)
HVREAD = "hvread"                # the hypervisor read's name on its audit lines (HYPERVISOR-CHECK-30N)
LOGINREAD = "loginread"          # NEXT 409: the default-login read's name on its audit lines
HANDOFF = "handoff"              # the hand-off flag's name on its audit line
HV_MAX_READS = 4                 # hypervisor reads at once, on distinct devices (plan v4 §2)
HANDOFF_REFUSAL = ("the auto-fragile hand-off is in progress: no tool may reach a host until the auto-fragile set is "
                   "in place (only the one hypervisor read may)")
LIGHTREAD = "lightread"          # the light read's name on its audit lines (NEXT 343 T3)
TIERPLAN = "tierplan"            # the tier plan build's name on its audit lines (NEXT 343 T7a-1)
MODES = ("slow-deep", "light-only", "leave-alone")          # spec v6 §4: anything else reads as leave-alone (J4)
MODE_CAP = {"slow-deep": tiers.INFRASTRUCTURE, "light-only": tiers.TRULY_FRAGILE, "leave-alone": tiers.LEAVE_ALONE}
LIGHT_GAP_S = 0.5                # reads of one device start at least this long after its last one ended (§2.5, Q2)
KILL_GRACE_S = 5.0                # seconds to wait after SIGTERM before SIGKILL (used by _kill_group)
HEALTH = "health"                # the health check's name on its audit lines (NEXT 343 T5)
HEALTH_PING_LOG = "health-ping.log"     # the baseline and final pings' log, in the run folder
HEALTH_PING_ARGS = ("-c", "1", "-W", "1", "-n")   # one echo request, 1 s to answer, no name resolved (the ping grammar)
HEALTH_PING_TIMEOUT_S = 5.0      # the ping's call timeout (it answers or gives up within 1 s)
SKIPPED_NO_BASELINE = "skipped: no baseline"
STOPPED_SLOW = "stopped: device slowed down"
STOPPED_SILENT = "stopped answering"
STOPPED_AT_BASELINE = "stopped answering at baseline"
STOPPED_UNJUDGED = "stopped: the check could not be judged"
HEALTH_STOPPED = "health-stopped"   # the refusal's prefix for an address of a stopped device
WALL_REFUSAL = "final-check wall: the call could not start before the wall"
# NEXT 624a (self-fixing scans §4.5-4.6, §5): the doors' vocabulary and their fixed audit keys. The doors take a
# family or an address and a signal, never a number; `audit_self_fix` accepts only these words, ints and canonical
# IPv4s, so no scanned host's text can reach a SELF-FIX line.
SELF_FIX = "selffix"                       # the doors' and the stage fixes' name on their audit lines
NETWORK_SIGNALS = ("no_answer", "lossy", "slow", "limited")   # §4.1's only signals a slow-down acts on
# §4.5: only these two ever quiet a device. A `lossy` or `limited` alone never does; the classifier (624c2) owns the
# rule (no_answer twice, or no_answer plus slow), and the door refuses any other word so a later caller cannot add
# `lossy`/`limited` by accident (review r1 nit 10).
QUIET_SIGNALS = ("no_answer", "slow")
CUT_FAMILIES = ("web", "port")
FAMILY_KEYS = {"web": ("web_rps", "web_device_rps"), "port": ("port_rate", "port_device_rate")}
SELF_FIX_ACTIONS = ("slowed", "host_slowed", "quiet", "cleaned", "chunked", "re_called", "serialised",
                    "retried", "not_retried", "tool_fault")
SELF_FIX_STAGES = ("discover", "ports", "versions", "smb", "winreg", "web", "login", "tls", "ssh", "wazuh", "hv")
SELF_FIX_WHY = ("quiet", "quiet_refused", "no_time")
SELF_FIX_SIGNALS = NETWORK_SIGNALS + ("quiet_refused", "input_refused", "refused", "exit", "unknown")
SELF_FIX_CHANGE_KEYS = frozenset((*KEYS, "targets", "lines", "cuts"))
SELF_FIX_RECORD_KEYS = frozenset({"action", "signal", "family", "ip", "stage", "why", "count", "from", "to"})
SELF_FIX_WORDS = {"signal": SELF_FIX_SIGNALS, "family": CUT_FAMILIES, "stage": SELF_FIX_STAGES,
                  "why": SELF_FIX_WHY}
SELF_FIX_MAX_INT = 10 ** 9                 # the most a SELF-FIX line's numbers may carry (bounded line length)
DOOR_FAMILY_REFUSAL = "self-fix door: not a family and signal the doors act on"
DOOR_HOST_REFUSAL = "self-fix door: not an in-scope address this run named, with a signal the doors act on"


def _intensity_value(intensity: Intensity, key: str) -> int:
    """One key of a clamped Intensity: `clamp_to_ceiling` fills every key, so None never survives; the cast says so."""
    return cast(int, getattr(intensity, key))


def _self_fix_word(value, words: tuple[str, ...]) -> bool:
    """A vocabulary word by exact type: a str subclass whose __eq__ always says yes is not a word."""
    return type(value) is str and value in words


def _self_fix_keys(keys, allowed: frozenset[str]) -> bool:
    """Every key a plain str from the allowed set: a subclass key is refused too (its __eq__ could lie)."""
    return all(type(k) is str for k in keys) and not set(keys) - allowed


def _self_fix_count(value) -> bool:
    return type(value) is int and 0 <= value <= SELF_FIX_MAX_INT


def _self_fix_ip(ip: str) -> bool:
    return type(ip) is str and parse_ipv4(ip) is not None and str(parse_ipv4(ip)) == ip


def _self_fix_changes(value) -> bool:
    return (type(value) is dict and _self_fix_keys(value, SELF_FIX_CHANGE_KEYS)
            and all(_self_fix_count(v) for v in value.values()))


def _self_fix_line(record) -> dict:
    """`Guard.audit_self_fix`'s check: the record as an audit line, or ValueError. Every field is a word from a fixed
    list, a bounded non-negative int, a canonical IPv4, or a small {change key: int} mapping, so a scanned host's text
    cannot reach the line."""
    if type(record) is not dict or not _self_fix_keys(record, SELF_FIX_RECORD_KEYS):
        raise ValueError("self-fix record: not a record of fixed keys")
    if not _self_fix_word(record.get("action"), SELF_FIX_ACTIONS):
        raise ValueError("self-fix record: action is not a fixed word")
    for name, words in SELF_FIX_WORDS.items():
        if name in record and not _self_fix_word(record[name], words):
            raise ValueError(f"self-fix record: {name} is not a fixed word")
    if "ip" in record and not _self_fix_ip(record["ip"]):
        raise ValueError("self-fix record: ip is not a canonical IPv4")
    if "count" in record and not _self_fix_count(record["count"]):
        raise ValueError("self-fix record: count is not a count")
    for key in ("from", "to"):
        if key in record and not _self_fix_changes(record[key]):
            raise ValueError(f"self-fix record: {key} is not a change set")
    return {"result": "SELF-FIX", "tool": SELF_FIX, **record}


def _light_now() -> float:
    return time.monotonic()


def _tier_today():
    """NEXT 343 T7a-2 (pen Q5): the guard's UTC date, read once per tier plan build (the run date lightjudge judges by)."""
    return datetime.now(timezone.utc).date()


TIER_WITHDRAWN = "the tier plan was withdrawn: the hand-off was held again after it was built"
# NEXT 343 T7b: the tier nuclei door (module doc)
TIERNUCLEI = "tiernuclei"        # the door's name on its audit lines (the call's own ALLOWED / RESULT lines say nuclei)
TIER_LIST = Path(__file__).resolve().parent.parent / "config" / "tier-templates.txt"          # product files, never
TIER_NOTES = Path(__file__).resolve().parent.parent / "config" / "tier-templates-notes.txt"   # a setting [J]
TIER_DIR = "tier-templates"      # the run's private copies, under the pinned tool config folder
TIER_PROBE_ARGS = ("-h", "-duc")  # T6 r1 ruling 9 (b), pen Q2: a local help probe, no update check
TIER_PROBE_S = 10                # the probe's time limit (as tools' identity probes)
OMIT_RAW_LINE = "-or, -omit-raw "  # the help line that proves -omit-raw (the deprecated -irr line does not count)
TIER_MAX_TEMPLATES = 10          # v6 §2.4: at most 10 -t per call (tierselect.BATCH)
TIER_CALL_S = 60                 # v6 §2.4 MF-2: every tier deep call capped at 60 s; a shorter window still wins
# review r0 nit 3: the exception a tier call cut at its cap raises, so the stage words it as a timeout, not an internal
# error (the stage imports this tuple: it never imports subprocess)
TIER_TIMEOUTS = (subprocess.TimeoutExpired,)
# NEXT 343 T8 review r0 MINOR-a (spec v6 §5.3/§6): the most the guard's own work can add after the stage's last budget test —
# the tier door's health check (the light gap, then a lightwire wall), the tier call's cap, the final check (its pause and
# wall), and the SIGTERM grace before SIGKILL. Derived, one place, so the stage's phase bound can never be a remembered number
# that drifts from these constants.
TIER_PHASE_OVERHEAD_S = (LIGHT_GAP_S + lightwire.WALL_S + TIER_CALL_S
                         + healthjudge.FINAL_DELAY_S + healthjudge.FINAL_WALL_S + KILL_GRACE_S)
TIER_RPS = 2                     # v6 §2.4: -rl 2 -c 1 (a lower intensity value still wins)
TIER_LOG = "nuclei-tier.log"
RUN_STOP_DEVICES = 3             # v6 §3 Ruling 2: 3 health-stopped devices stop every tier deep step
SKIPPED_SLOW_BASELINE = "skipped: slow baseline"
RUN_HALT_SILENT = "run-wide stop: a device stopped answering entirely, or its final check was cut by an error"
TIER_NOT_MADE = "tier templates: not made yet"
TIER_LIST_ERROR = "tier templates: none (list error)"
TIER_NO_OMIT_RAW = "tier templates: none (the nuclei here shows no -omit-raw)"
TIER_NO_NUCLEI = "tier templates: none (nuclei is not installed)"
TIER_REFUSED_FLAGS = frozenset({"-H", "-sni", "-stats", "-as", "-irr", "-include-rr", "-fhr", "-fr", "-mr",
                                "-follow-redirects", "-follow-host-redirects", "-sresp", "-srd"})
FRAGILE_DEEP_WAITS = "fragile_deep: waits for the embedded step"

# NEXT 495 (passive listener v1, spec 2026-12-06 §4, §5.3, §6.6): the door's pinned binaries, its fixed environment
# and its one argv template. LISTEN_BIN is the only path a test may inject (as `listen_bin=`); the real timeout always
# wraps it, so a test can never start a capture outside a fake.
LISTEN_BIN = "/usr/sbin/tcpdump"
LISTEN_TIMEOUT_BIN = "/usr/bin/timeout"
LISTEN_TOOL = "tcpdump-listen"            # the door's tool name in the audit log and run.json
LISTEN_TIMER_TOOL = "tcpdump-listen-timer"  # the wrapper's run.json row: the group's leader, which MF1 must prove
LISTEN_LOG = "listen.log"                 # tcpdump's stderr, in the run folder; never a packet byte
LISTEN_ENV = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}   # exactly these two variables
LISTEN_PROBE_S = 10                       # the identity probe's limit, as tools._probe
CHUNK_S = 60                              # the longest one chunk runs
MIN_CHUNK_S = 10                          # the shortest chunk the door will start
WRAP_S = 10                               # WRAP = CHUNK + WRAP_S: the wrapper ends an orphaned chunk
MAX_BLOCKS = 64                           # collapsed target blocks in one filter
MAX_RECORDS = 10000                       # tcpdump's -c
SNAPLEN = 1600                            # tcpdump's -s
MAX_CHUNK_BYTES = 24 + MAX_RECORDS * (16 + SNAPLEN)   # the largest memfd the door decodes
LISTEN_IFACE_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
LISTEN_FILTER_CHARS = frozenset("0123456789abcdefghijklmnopqrstuvwxyz ./()&=x[]:!")
LISTEN_TCPDUMP_VERSION = re.compile(r"^tcpdump version 4\.99\.")
LISTEN_TIMEOUT_VERSION = re.compile(r"^timeout \(GNU coreutils\) (8|9)\.")
PCAP_MAGICS = frozenset({0xA1B2C3D4, 0xD4C3B2A1, 0xA1B23C4D, 0x4D3CB2A1})
LISTEN_NO_SETUP = "the listener is not set up for this run"
LISTEN_SHORT_WINDOW = "too little of the window left to listen"


class _ListenCut(Exception):
    """The door ended its own chunk on CHUNK (`timer`) or on the listener's finish (`finish`), never an error.
    The two are kept apart because listen.json counts finish ends on their own (§7.2, pen r2 F10)."""

    def __init__(self, rc: int | None, kind: str):
        super().__init__("the listener's chunk was cut")
        self.rc = rc
        self.kind = kind


@dataclass(frozen=True)
class ListenSetup:
    """What cli hands the guard once for the whole run (§5.1): the scan link, its subnet, and T, this run's own
    target addresses (discover.sweep_addresses). `local_ips` and `edges` are the belt's inputs (§5.2): the scanner's
    own addresses and any extra link edges, which no filter block may overlap. The guard derives the link's own
    network/broadcast edges from `link_net` itself (F7), so a caller that names none is still covered. The guard
    re-checks all of it when it is built and keeps the result; per chunk only CHUNK varies. `local_ips` is required:
    a caller cannot lose the scanner's own addresses by leaving it out."""
    iface: str
    link_net: Net
    targets: tuple[str, ...]
    local_ips: frozenset[str]
    edges: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        """Coerce the belt's fields to their one shape (r2 F9): a caller's list or set still vets, instead of passing
        the build check and then being refused on every chunk. The dataclass is frozen: object.__setattr__."""
        object.__setattr__(self, "targets", tuple(str(t) for t in self.targets))
        object.__setattr__(self, "local_ips", frozenset(str(ip) for ip in self.local_ips))
        object.__setattr__(self, "edges", frozenset(str(ip) for ip in self.edges))


@dataclass(frozen=True)
class ListenCall:
    """One chunk as the door built it. `_listen_vet` rebuilds every field from the setup and refuses a call that is
    not exactly the guard's own, before the slot and again after it (§4.2): a changed field is a changed argv."""
    iface: str
    link_net: str
    targets: tuple[str, ...]
    chunk: int
    filter: str
    argv: tuple[str, ...]


def _light_wait(event: threading.Event, seconds: float) -> bool:
    """Wait out a light read's gap; Stop sets `event`, so the wait ends at once."""
    return event.wait(seconds)


def widen_refusal(old: Scope, new) -> str | None:
    """Why `new` may not replace `old` as a guard's scope, or None: it must be a Scope with the
    same allow, deny, limit and names, whose fragile networks cover every network of the old
    one's `fragile_nets()` (the site file and the auto set). So a swap can only add fragile hosts.
    tests/helpers.FakeGuard.widen_scope asks the same question.

    Coverage is per old network: each must sit inside ONE new network. A site network re-split
    into smaller ones that together cover it is refused (fail closed); it cannot happen today,
    since with_auto_fragile never changes `fragile`. Exactly a Scope, not a subclass: a subclass
    could answer is_fragile its own way."""
    if type(new) is not Scope:
        return f"scope change refused: widen_scope takes a Scope, not {type(new).__name__}"
    same = "a widened scope keeps the same allow, deny, limit and names"
    for label, a, b in (("allow", old.allow, new.allow), ("deny", old.deny, new.deny),
                        ("limit", old.limit, new.limit),
                        ("names", old.name_addresses, new.name_addresses)):
        if a != b:
            return f"scope change refused: {label} differs ({same})"
    kept = new.fragile_nets()
    lost = [str(net) for net in old.fragile_nets() if not any(net.subnet_of(k) for k in kept)]
    if lost:
        return ("scope change refused: the new scope's fragile networks leave out "
                + ", ".join(lost) + " (a widened scope only adds fragile hosts)")
    return None


def siem_ssh_argv(args: list[str], siem_host: str | None) -> list[str]:
    """The SIEM ssh call's whole argv, vetted by the grammar (`vet_siem_ssh`) and audited nowhere:
    for a caller with no run and so no guard (the doctor's `--probe`). A scan run uses its guard's
    `vet_siem`, which vets the same way and writes the audit line."""
    final, _ = vet_siem_ssh(args, siem_host)
    return [SSH, *final]


class Stopped(Exception):
    """The run was stopped; no further tool may start. `stage_reason` is what the stage that was
    running says about it in run.json, so a stop that nobody pressed is not blamed on a person."""

    stage_reason = "stopped by user"


class WindowEnded(Stopped):
    """The authorised window (an engagement's approved end, or a free run's 8 h) closed under the
    run: the same stop, differently explained."""

    stage_reason = WINDOW_ENDED


class QuietRefused(Refused):
    """NEXT 624c1 (§3, §5): a call the quiet gate refused because it names an address of the grow-only quiet set
    §4.5 keeps (or because that set could not be read: the gate fails closed). Raised only by the gate points of §5,
    before any socket, process or tool call; hvread, loginread and `_tier_refuse` keep its type through their own
    refusal handlers (m1, §13 r3-m2). A stage handles it as its own race (§4.3, 624d): it is never a plain refusal."""


REDIRECT_FLAGS = ("-fr", "-dr", "-mr", "-fhr", "-follow-redirects", "-follow-host-redirects", "-disable-redirects",
                  "-max-redirects")          # nuclei's redirect settings, short and long: the guard's own policy is the only one


def tiers_on() -> bool:
    """Whether the fragile tiers are on (tiers.FRAGILE_TIERS_ON is exactly True, read now). Asked without a run by the CLI
    and the console's new-scan form, before they plan a `fragile` stage (NEXT 343 T8 review r0 MF-2: while it is off there
    is no such stage, spec v6 §5.4). The guard owns the flag's reading because tiers.py is imported by the guard alone
    (tests/test_next343_tiers.py pins the importers); `Guard.tiers_on` is this same answer."""
    return tiers.FRAGILE_TIERS_ON is True


class Guard:
    def __init__(self, ctx: Ctx, audit_path: Path, tool_paths: dict[str, str],
                 grammars: dict[str, Grammar] | None = None, audit_extra: dict | None = None,
                 intensity: Intensity | None = None, not_after: datetime | None = None,
                 siem_host: str | None = None, hv_sources: "HvSources | None" = None,
                 tier_sources: "TierSources | None" = None,
                 listen: "ListenSetup | None" = None, listen_bin: str = LISTEN_BIN):
        self.ctx = ctx
        self.audit_path = audit_path
        self.tool_paths = tool_paths
        self.grammars = GRAMMARS if grammars is None else grammars
        self.audit_extra = dict(audit_extra or {})   # site / engagement, on every record
        self.intensity = intensity or DEFAULT_INTENSITY
        # NEXT 624a (§5): the start values, clamped once at build and kept; `self.intensity` stays the raw block a
        # reader pins, and every pre-run estimate reads it. Only the injected numbers below read `self._current`, which
        # the slow-down doors lower and nothing raises.
        self._start, notes = clamp_to_ceiling(self.intensity)
        for note in notes:
            print(f"scan: warning: {note}", file=sys.stderr)
        self._current = self._start
        self._self_fix_lock = threading.Lock()      # the cut tables and the named addresses
        self._family_cuts = dict.fromkeys(CUT_FAMILIES, 0)
        self._host_cuts: dict[str, int] = {}
        self._named_ips: set[str] = set()           # the addresses a vetted call of this run named
        self._quiet: set[str] = set()               # NEXT 624b: the grow-only quiet set (§4.5), never shrinks
        self.not_after = not_after                   # the engagement's window end, or None
        self.siem_host = siem_host                   # the site's siem.host; None = no ssh call
        self.stopped = False
        self.budget = Budget({f: slots_of(self._start, f) for f in SLOTTED})
        self._procs: set[subprocess.Popen] = set()
        self._listen_proc: subprocess.Popen | None = None   # the listener's one chunk process (§6.6), under _lock
        self._jle_running: set[Path] = set()        # NEXT 361: the results files (nuclei -jle; httpx -o, NEXT 389) of calls still running
        self._scrub_failed: dict[Path, str] = {}    # NEXT 361 final MIN-1: files whose own scrub failed (audited), retried; -> tool
        # one scrub at a time: a call's own, the retry, the sweep and a stage's in-place rename (scrub_lock)
        self._scrub_lock = threading.Lock()
        self._lock = threading.Lock()
        self._exclusion_lock = threading.Lock()
        self._exclusion: str | None = None      # the run's own copy of the outside-fetch list, made once per guard
        self._exclusion_stats: "outside_fetch.ListStats | None" = None   # the list's size line (entries, walked, unreadable) for the stage counts
        self._exclusion_sha: str | None = None  # what that copy held when it was made: checked on every vet (NEXT 123)
        self._pin_lock = threading.Lock()       # the pinned tool-config folders are written under this, whole (NEXT 123)
        self._nuclei_pinned = False             # nuclei's data files and templates path: written once per guard
        # audit I/O is serialised by _audit_lock (then auditlog's own lock) and never runs under
        # _lock or the budget's lock
        self._audit_lock = threading.Lock()
        self._audit_secrets: set[str] = set()    # NIT-4: every env value a call passed; grows only
        # HYPERVISOR-CHECK-30N: the hand-off flag, the guard's own plan of reads, the reads tried, the open read sockets
        self.hv_sources = hv_sources            # where hv_plan loads the ruleset and vendor table (None: no plan, no read)
        self._handoff = False
        self._hv_plan: dict | None = None
        self._hv_planned = False
        self._hv_tried: set[tuple[str, str]] = set()
        self._hv_socks: set = set()
        self._hv_busy: set = set()             # the devices (their address tuples) with a read in flight
        # NEXT 343 T7a-1: the guard's own hypervisor record (device address tuple -> its hvread verdicts, kept across the
        # widen), the hold / widen order the build checks, and the tier plan (None until built: every address leave_alone)
        self.tier_sources = tier_sources       # never hv_sources; hv_on reads hv_sources alone (I18)
        self._hv_seen: dict = {}
        self._held_once = False
        self._widened_before_hold = False
        self._holds = 0                        # hold_handoff calls
        self._widens_after_hold = 0            # successful widens after the first hold
        self._tier_built = False
        self._tier_plan: dict | None = None
        self._tier_record: dict | None = None
        self._tier_error: str | None = None
        # NEXT 343 T7a-2: the write path's inputs (the build's mode, ot_light, run date and fragile_deep; cap_tiers' max),
        # the build's own decision per device, the embedded hold its light reads showed (sticky), each device's moves,
        # and the withdrawal (a hold after the build: sticky)
        self._tier_withdrawn = False
        self._tier_max = tiers.INFRASTRUCTURE
        self._tier_mode: str | None = None
        self._tier_ot_light = False
        self._tier_run_date: date | None = None
        self._tier_deep: tuple = ()
        self._tier_base: dict = {}
        self._embedded_seen: dict = {}
        self._tier_moves: dict = {}
        self._tier_reads: dict = {}            # device address tuple -> its planned light reads (r1 S2: per device)
        self._tier_index: dict = {}            # NEXT 460: address -> its device's address tuple (set at the build only)
        # NEXT 343 T7b: the tier nuclei door's run list (made once: the probe, then tierfilter.build_allowlist), its
        # private folder, the error that left none, the calls made, and each health-stopped device's family
        self._tier_init_lock = threading.Lock()
        self._tier_templates: tuple | None = None
        self._tier_dest: Path | None = None
        self._tier_templates_error: str | None = None
        self._tier_runs = 0
        self._stopped_devices: dict = {}
        # NEXT 343 T3: the light reads. The plan is None until T7a builds it ({(ip, port, kind): LightDevice}); the rest
        # is the guard's own record: each read's answer, the reads tried, and per ADDRESS (so two plan entries that share
        # an address still share these) its device's first answer (N10), when its last read ended and whether one is in
        # flight; then the open read sockets and the event Stop sets
        self._light_plan: dict | None = None
        self._light_reads: dict = {}
        self._light_tried: set = set()
        self._light_first: dict = {}
        self._light_last: dict = {}
        self._light_busy: set = set()
        self._light_socks: set = set()
        self._light_halt = threading.Event()
        # NEXT 409 (CAM-DEFLOGIN-1N): the default-login read's own state. The table loads once per
        # guard, from the pinned file, so a stage sees exactly what the door will re-pin against;
        # a file the rules refuse is `load_error` and every read refuses with that one reason.
        self._login_tried: set[tuple[str, int]] = set()
        self._login_socks: set = set()
        try:
            table = loginread.load()
            self.login_table = {"rows": table["rows"], "errors": table["errors"],
                                "table_sha256": table["table_sha256"]}
        except loginread.TableError as exc:
            self.login_table = {"rows": [], "errors": [], "table_sha256": "", "load_error": str(exc)}
        # NEXT 343 T5: the health record, all guard-side (a stage never reports a result). Per (ip, port): the baseline
        # (HealthBaseline: its kind/https pair is fixed here), the ports tried and skipped, the last check; per address:
        # the baseline ping (answered or not) and the grow-only stopped set with its first record; per device (its
        # address tuple): the deep-probed (ip, port)s and the last deep step's end (T7b fills both through
        # _deep_step_ended), the final checks tried and their records
        self._baseline: dict = {}
        self._baseline_tried: set = set()
        self._baseline_skip: dict = {}
        self._ping_base: dict = {}
        self._health_last: dict = {}
        self._health_stopped: set = set()
        self._health_why: dict = {}
        self._deep_ports: dict = {}
        self._deep_end: dict = {}
        self._final_tried: set = set()
        self._final: dict = {}
        self._run_halt: "str | None" = None     # T7b r1 (MINOR-2): the run-wide stop's first reason, set in _final_keep
        # NEXT 495: the passive listener's setup. It is checked once here (§5.2), so listen_chunk never builds an argv
        # for a run the guard would not listen for; an off site passes no setup and every door call is refused.
        self._listen_setup = listen
        self._listen_bin = listen_bin
        self._listen_versions: dict[str, str] = {}
        self._listen_template: "tuple[str, str, tuple[str, ...], str] | None" = None
        self._listen_ok, self._listen_reason, self._listen_text = (
            self._listen_check(listen) if listen is not None else (False, None, None))

    def vet(self, tool: str, args: list[str]) -> list[str]:
        """Decide whether one tool call may run: refuses (Refused, audited) any call the allow-only grammar, scope or
        fragile rules do not pass. Returns the full argv with the guard's limits injected."""
        try:
            final, targets, names = self._vet_args(tool, args)
            self._quiet_gate(_call_ips(final, targets))     # NEXT 624c1 (§5 point 2): after every existing check
        except Refused as exc:
            self._audit({"result": "REFUSED", "tool": tool, "args": list(args), "reason": str(exc)})
            raise
        self._audit_allowed(tool, final, targets, names)
        return [self.tool_paths[tool], *final]

    def listen_ready(self) -> tuple[bool, str | None, str | None]:
        """(usable, skip reason id, skip text) for this run's listener: the §5.2 checks, made once when the guard was
        built. A guard with no setup (the site's listener off) answers (False, None, None): there is nothing to skip."""
        return self._listen_ok, self._listen_reason, self._listen_text

    @property
    def handoff_held(self) -> bool:
        """Whether the auto-fragile hand-off is held: the listener reads this before each chunk and skips one while
        it is set (§6.5). A read only: it writes no audit line."""
        return self._handoff

    def listen_tool_rows(self) -> dict:
        """The two run.json `tools` rows a usable listener adds (§6.6): the capture binary and the wrapper that
        leads its process group, so the console can prove and kill the group (MF1). The timer row's `privileged`
        comes from euid; an unusable or off listener adds no row at all."""
        if self._listen_setup is None or not self._listen_ok:
            return {}
        return {
            LISTEN_TOOL: {"path": LISTEN_BIN, "version": self._listen_versions.get(LISTEN_TOOL),
                          "privileged": tools.has_raw_caps(LISTEN_BIN)},
            LISTEN_TIMER_TOOL: {"path": LISTEN_TIMEOUT_BIN,
                                "version": self._listen_versions.get(LISTEN_TIMER_TOOL),
                                "privileged": os.geteuid() == 0},
        }

    def audit_listen_hints(self) -> None:
        """§8.4, MINOR 1: a seen-hints table that could not be loaded is one audit line with fixed words only (never
        the table's text or path); the listener stays off for the run and the scan goes on."""
        self._audit({"result": "LISTEN-HINTS", "tool": LISTEN_TOOL, "args": [],
                     "reason": "the seen-hints table could not be loaded"})

    def _listen_check(self, setup: ListenSetup) -> tuple[bool, str | None, str | None]:
        """The §5.2 checks, in their order: rights, the two pinned binaries, the link, T, the blocks, the filter,
        the window. The first failure is the listener's skip reason; nothing here starts a process but the binaries'
        probes. On success the built template (iface, link, T and the filter text) is kept once: per chunk only
        CHUNK and WRAP vary, and `_listen_vet` compares against this template with no re-collapse (r2 F3, F6, F16)."""
        if type(setup) is not ListenSetup:
            return False, "filter", "listen filter check failed"
        if os.geteuid() != 0 and not tools.has_raw_caps(LISTEN_BIN):
            return False, "no-rights", "listening needs capture rights (root)"
        for path, banner, name in ((self._listen_bin, LISTEN_TCPDUMP_VERSION, LISTEN_TOOL),
                                   (LISTEN_TIMEOUT_BIN, LISTEN_TIMEOUT_VERSION, LISTEN_TIMER_TOOL)):
            version, problem = _listen_binary(path, banner)
            if problem is not None:
                return False, "tools", f"the listener's tools are not usable: {problem}"
            self._listen_versions[name] = version or ""
        if not _listen_link_ok(setup.iface):
            return False, "no-link", "no Ethernet scan link to listen on"
        if not setup.targets:
            return False, "no-target", "no target on the scanner's own network segment"
        try:
            # r2 F3: the binding rule is scope.allow minus scope.deny, inside the engagement limit. Scope.allows
            # is exactly that test; every element of a good T already passes it, so a good T is never refused.
            if not all(self.ctx.scope.allows(t) for t in setup.targets):
                return False, "filter", "listen filter check failed"
            blocks = _listen_blocks(setup.targets)
            if len(blocks) > MAX_BLOCKS:
                return False, "blocks", f"the targets need more than {MAX_BLOCKS} address blocks"
            if _listen_blocks_problem(blocks, setup, self.ctx.scope) is not None:
                return False, "filter", "listen filter check failed"
            filter_text = _listen_filter(setup.targets)
        except (ValueError, TypeError):
            return False, "filter", "listen filter check failed"
        left = self.window_left()
        if left is not None and left < MIN_CHUNK_S + 15:
            return False, "window", "too little of the window left to listen"
        self._listen_template = (setup.iface, str(setup.link_net), setup.targets, filter_text)
        return True, None, None

    def _listen_vet(self, tc: ListenCall, tool: str = LISTEN_TOOL
                    ) -> tuple[list[str], list[str], tuple[str, ...]]:
        """`_call`'s vet of the door's own call (§4.2), before the slot and again after it, in place of the grammar
        and #10: the whole argv, wrapper tokens included, must equal the one the guard builds from the kept template
        (r2 F6) and the call's CHUNK. It never re-collapses T or rebuilds the filter, and it refuses any changed
        field, an iface swapped after the build ("any" included), and a call made while the hand-off is held. Targets
        are empty on purpose: the budget's per-IP ledger must see no address for the listener's own family."""
        if tool != LISTEN_TOOL or type(tc) is not ListenCall:
            raise Refused("not the listener's own call")
        if self._handoff:
            raise Refused(HANDOFF_REFUSAL)
        template = self._listen_template
        if template is None or not self._listen_ok:
            raise Refused(LISTEN_NO_SETUP)
        iface, link_net, targets, filter_text = template
        if type(tc.targets) is not tuple or (tc.iface, tc.link_net, tc.targets) != (iface, link_net, targets):
            raise Refused("the listener's call is not this run's setup")
        if type(tc.chunk) is not int or not MIN_CHUNK_S <= tc.chunk <= CHUNK_S:
            raise Refused("the listener's chunk is not one the guard builds")
        rebuilt = _listen_argv_for(self._listen_bin, iface, filter_text, tc.chunk)
        if type(tc.filter) is not str or type(tc.argv) is not tuple \
                or tc.filter != filter_text or list(tc.argv) != rebuilt:
            raise Refused("the listener's call is not the guard's own")
        return rebuilt, [], ()

    def listen_chunk(self, decode, finish: threading.Event) -> dict:
        """One passive-listener chunk (§4.5): the guard builds and runs its whole argv, waits in 1 s steps until the
        process ends, the chunk's seconds pass or `finish` is set, and kills this call's own group on either cut.
        `decode(fd)` runs on the memfd for a timer or cap end; its own failure is audited by type only. A Stop after
        the start closes the chunk undecoded and raises Stopped. A `finish` already set starts nothing and writes no
        audit line (r2 F10); a finish cut ends `finish`, never `timer`/`failed`. Returns {end, rc, decoded, result}."""
        template = self._listen_template
        if template is None or not self._listen_ok:
            self._audit({"result": "REFUSED", "tool": LISTEN_TOOL, "args": [], "reason": LISTEN_NO_SETUP})
            raise Refused(LISTEN_NO_SETUP)
        if finish.is_set():                      # §6.4: no new chunk starts, and no line is written for it
            return {"end": "finish", "rc": None, "decoded": False, "result": None}
        left = self._still_running(LISTEN_TOOL, [])
        chunk = CHUNK_S if left is None else min(CHUNK_S, int(left) - 15)
        if chunk < MIN_CHUNK_S:
            self._audit({"result": "REFUSED", "tool": LISTEN_TOOL, "args": [], "reason": LISTEN_SHORT_WINDOW})
            raise Refused(LISTEN_SHORT_WINDOW)
        iface, link_net, targets, filter_text = template
        tc = ListenCall(iface, link_net, targets, chunk, filter_text,
                        tuple(_listen_argv_for(self._listen_bin, iface, filter_text, chunk)))
        fd = os.memfd_create("listen-chunk", os.MFD_CLOEXEC)
        try:
            rc, cut = None, None
            try:
                rc = self._call(LISTEN_TOOL, list(tc.argv), LISTEN_LOG, timeout=float(chunk), listen=tc,
                                stdout=fd, finish=finish)
            except _ListenCut as exc:
                rc, cut = exc.rc, exc.kind
            if self.stopped:                      # a Stop that arrived before the decode: the chunk is not read
                raise Stopped("run was stopped")
            end, decoded = self._listen_end(fd, rc, cut)
            result = None
            if decoded:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    result = decode(fd)
                except Exception as exc:  # broad: a decode failure is audited by type only and never raised
                    self._audit({"result": "LISTEN-DECODE-FAILED", "tool": LISTEN_TOOL, "args": [],
                                 "reason": type(exc).__name__})
            if self.stopped:                      # r2 nit: a Stop during the decode still wins (§4.5.4)
                raise Stopped("run was stopped")
            return {"end": end, "rc": rc, "decoded": decoded, "result": result}
        finally:
            os.close(fd)

    def _listen_end(self, fd: int, rc: int | None, cut: "str | None") -> tuple[str, bool]:
        """Classify one chunk (§4.5.5): `finish` (the listener's own finish cut, never failed for a missing header:
        r2 F10), `timer` (the door's own CHUNK kill or rc 124), `cap` (rc 0 and exactly 10000 records) or `failed`.
        After a timer end a memfd under 24 bytes or with no valid pcap header is failed (R3-S1); a finish cut with no
        header is `finish` and not decoded. Only finish, timer and cap chunks are decoded, never one over the bound."""
        size = os.fstat(fd).st_size
        valid, records = _pcap_records(fd, size)
        if cut == "finish":
            return "finish", valid and size <= MAX_CHUNK_BYTES
        if cut == "timer" or rc == 124:
            if size < 24 or not valid:
                return "failed", False
            return "timer", size <= MAX_CHUNK_BYTES
        if rc == 0 and valid and records == MAX_RECORDS:
            return "cap", size <= MAX_CHUNK_BYTES
        return "failed", False

    def _vet_args(self, tool: str, args: list[str], exclusive: bool = False
                  ) -> tuple[list[str], list[str], tuple[str, ...]]:
        """The call vetted, its limits injected (`exclusive`: as a call holding every slot of its
        family), nothing audited: (final args, targets, names). Raises Refused."""
        # HYPERVISOR-CHECK-30N: vet, call and the re-vet after a slot all pass here. Read without _lock: one bool read is
        # atomic under the GIL (a free-threaded build would take the lock here; review de5fe250 N5)
        if self._handoff:
            raise Refused(HANDOFF_REFUSAL)
        grammar = self.grammars.get(tool)
        if grammar is None:
            raise Refused(f"tool {tool!r} is not on the allow-list")
        if not self.tool_paths.get(tool):
            raise Refused(f"tool {tool!r} is not installed")
        final, targets = grammar.vet(list(args), self.ctx)
        self._refuse_deep_on_fragile(tool, final, targets)
        names = call_names(args, self.ctx)
        if tool == "nuclei":
            final = self._nuclei_limits(final, targets)
        elif tool == "httpx":
            final = self._httpx_limits(final, targets)
        elif tool == "naabu":
            final = self._naabu_rate(final, targets)
        elif tool == "nmap":
            final = self._nmap_limits(final, targets, exclusive)
        with self._self_fix_lock:                   # NEXT 624a: the addresses a door may be asked to slow later
            self._named_ips.update(_call_ips(final, targets))
        return final, targets, names

    def _refuse_deep_on_fragile(self, tool: str, final: list[str], targets: list[str]) -> None:
        """Refused for a deep call (grammar.probe_depth) that touches a fragile host: any of its
        addresses (`_call_ips`) fragile, a range target overlapping a fragile network, or a target
        that gives no IPv4 address to check. A shallow call passes as it always did."""
        if probe_depth(tool, final) == "shallow":
            return
        hosts = sorted(_call_ips(final, targets))
        if not hosts:       # a backstop: grammar.vet already refuses a call with no target
            raise Refused(f"a {tool} call is a deep probe and names no address to check against "
                          "scope.fragile")
        nets = {host: _host_or_range(host) for host in hosts}
        unread = [host for host, net in nets.items() if net is None]
        if unread:
            raise Refused(f"target {unread[0]!r} gives no IPv4 address: a {tool} call is a deep "
                          "probe, so every address it touches is checked against scope.fragile")
        scope = self.ctx.scope       # an address asks is_fragile, the one test every reader shares
        touched = [host for host, net in nets.items()
                   if (scope.is_fragile(host) if parse_ipv4(host) is not None
                       else scope.overlaps_fragile(cast(Net, net)))]     # `unread` above left no None
        if touched:
            touched.sort(key=lambda host: (cast(Net, nets[host]).network_address,
                                           cast(Net, nets[host]).prefixlen))
            # a target that holds an address the scanner judged fragile and the site's file does
            # not list says so, a range that also holds a site network included
            # (a refusal is rare, so a walk of the auto set here costs nothing in a normal run)
            unlisted = [net for net in (Net(f"{ip}/32") for ip in scope.auto_fragile)
                        if not any(net.subnet_of(f) for f in scope.fragile)]
            auto = {host for host in touched
                    if any(cast(Net, nets[host]).overlaps(a) for a in unlisted)}
            if not auto:
                raise Refused(FRAGILE_REFUSAL + ", ".join(touched))
            raise Refused(AUTO_FRAGILE_REFUSAL + ", ".join(
                host + AUTO_MARK if host in auto else host for host in touched))

    def widen_scope(self, scope: Scope) -> None:
        """Swap `scope` into this guard's Ctx (Z0.2 hand-off: the scope with the auto-fragile hosts
        added), so every later call is vetted, and #10-checked, against it. Refused (audited, the
        old scope kept) unless it is a superset of the current one (`widen_refusal`). The pipeline
        calls it between stages, when no call is in flight; a call that reads `self.ctx` reads
        either the old Ctx or the new one, never half of each."""
        with self._lock:
            if not self._held_once:                     # T7a-1: any widen tried before the hold (a resume) bars a plan
                self._widened_before_hold = True
            problem = widen_refusal(self.ctx.scope, scope)
            if problem is None and self._hv_busy:      # review de5fe250 S3: never while a hypervisor read runs
                problem = "scope change refused: a hypervisor read is in flight"
            if problem is None:
                self.ctx = replace(self.ctx, scope=scope)
                self._handoff = False           # the set is in place: the hand-off is over (a refusal keeps the flag)
                self._hv_plan = None            # and its plan with it (the verdict record `_hv_seen` stays)
                if self._held_once:
                    self._widens_after_hold += 1
        if problem is not None:
            self._audit({"result": "REFUSED", "tool": WIDEN, "args": [], "reason": problem})
            raise Refused(problem)
        self._audit({"result": "WIDENED", "tool": WIDEN, "args": [],
                     "auto_fragile": sorted(scope.auto_fragile, key=ip_key)})

    # --- HYPERVISOR-CHECK-30N: the one hypervisor read (plan v4 §2, §10) -------------------------------------------------
    def hold_handoff(self) -> None:
        """From the end of `ports` until the single successful `widen_scope`, refuse every tool call (`_vet_args`,
        `vet_siem`): while the guard's scope does not yet hold the auto set, only `hvread` may reach a host."""
        with self._lock:
            self._handoff = True
            self._held_once = True
            self._holds += 1
            withdraw = self._tier_built and not self._tier_withdrawn      # T7a-2 P1: a hold after the build
            if self._tier_built:
                self._tier_withdrawn = True
                self._tier_recap_all()
        self._audit({"result": "HELD", "tool": HANDOFF, "args": []})
        if withdraw:
            self._audit({"result": "WITHDRAWN", "tool": TIERPLAN, "args": [], "reason": TIER_WITHDRAWN})

    @property
    def hv_on(self) -> bool:
        """Review 7d987276 M1: whether the hand-off reads at all. cli gives the guard its sources only on a site whose
        site.yml says `hypervisor_read: true`; the pipeline reads a guard without this attribute as off."""
        return self.hv_sources is not None

    def hv_plan(self, exclude=frozenset()) -> list["HvDevice"]:
        """The candidates, judged by the guard itself from the run folder (autofragile.judged_devices over hosts.json and
        ports.json, the same judgement classify flattens) with the ruleset and vendor table it loads itself from
        `hv_sources` (step 2 S2, the pen's pick: never a caller's objects, which could lack a signature): a device whose every recorded signature is a built-in hypervisor
        one, every address a canonical IPv4 literal this scope allows, none fragile (the site's list or an auto entry
        already in place), none in `exclude` (the caller may only narrow). Its reads: every (address, port, kind) with the
        kind's port confirmed open (confirmed_only, R29). Once per guard, only while the flag is held; any failure is
        Refused (audited), so no read can run: every candidate stays fragile."""
        try:
            with self._lock:
                if not self._handoff:
                    raise Refused("a hypervisor plan is made only during the auto-fragile hand-off")
                if self._hv_planned:
                    raise Refused("a hypervisor plan is made once per run")
                self._hv_planned = True
                scope = self.ctx.scope
            src = self.hv_sources
            if src is None:
                raise Refused("no hypervisor plan: the guard was given no ruleset or vendor table")
            try:
                ruleset = rules.load_layers(Path(src.rules), None if src.site_rules is None else Path(src.site_rules))
                oui_table = oui.load_oui(Path(src.oui))
                builtin = {s.id for s in ruleset.fragile if s.builtin}
            except Exception as exc:  # broad: any ruleset/vendor-table failure becomes an audited Refused (review de5fe250 N2); no plan, every candidate fragile
                raise Refused(f"no hypervisor plan: ruleset or vendor table unreadable ({type(exc).__name__})") from None
            missing = sorted(set(hvread.HYPERVISOR_SIGNATURES) - builtin)
            if missing:
                raise Refused(f"no hypervisor plan: built-in signature(s) {', '.join(missing)} not loaded")
            try:
                # FIX 1 (hv5e rebase §3): the same extra-call ports the pipeline's classify strips, from this guard's own
                # sources and tool map (naabu found and not rejected: tools.paths, as the stages' `usable`)
                only = autofragile.classify_strip_ports(src.profile, src.ports_extra, ruleset, "naabu" in self.tool_paths)
                devices = autofragile.judged_devices(self.ctx.run_dir, oui_table, scope, ruleset, extra_only=only)
                table = confirmed_only(json.loads((self.ctx.run_dir / "ports.json").read_text()))
                if not isinstance(table, dict):
                    raise ValueError("ports.json is not a mapping")
            except Exception as exc:  # broad: any classification failure becomes an audited Refused; no plan, every candidate fragile
                raise Refused(f"no hypervisor plan: classification failed ({type(exc).__name__}: {exc})") from None
            plan: dict = {}
            out = []
            for ips, entry in devices:
                sigs = autofragile.recorded_signatures(entry)
                if not sigs or any(s not in hvread.HYPERVISOR_SIGNATURES or s not in builtin for s in sigs):
                    continue
                if hvread.slp_only(sigs):          # round 4 A2: SLP alone also fits printers: never read
                    continue
                if any(parse_ipv4(ip) is None or str(parse_ipv4(ip)) != ip or not scope.allows(ip)
                       or scope.is_fragile(ip) or ip in exclude for ip in ips):
                    continue
                kinds = sorted(hvread.read_kinds(sigs))     # round 5 S1: SLP alone never brings the /sdk POST
                reads = tuple((ip, hvread.KIND_PORT[k], k) for k in kinds for ip in sorted(ips, key=ip_key)
                              if any(isinstance(p, dict) and p.get("port") == hvread.KIND_PORT[k]
                                     and p.get("proto", "tcp") == "tcp" for p in (table.get(ip) or [])))
                device = HvDevice(ips=tuple(sorted(ips, key=ip_key)), signatures=sigs, reads=reads)
                for read in reads:
                    plan[read] = device
                out.append(device)
            with self._lock:
                self._hv_plan = plan
        except Refused as exc:
            self._audit({"result": "REFUSED", "tool": HVREAD, "args": ["plan"], "reason": str(exc)})
            raise
        self._audit({"result": "PLANNED", "tool": HVREAD, "args": ["plan"],
                     "devices": [{"ips": list(d.ips), "signatures": list(d.signatures),
                                  "reads": [list(r) for r in d.reads]} for d in out]})
        return out

    def hvread(self, ip: str, port: int, kind: str) -> tuple:
        """One planned read: (hvread.Answer, hvread.Verdict). Refused (audited) unless the run is not stopped, the
        window is open, the flag is held, the plan holds exactly (ip, port, kind), this (address, kind) was never tried,
        and every address of its device is still allowed and not fragile. Then the ALLOWED line (with the request's
        sha256), exactly `hvread.request_bytes` sent once by hvwire (its wall capped by the window), the RESULT line with
        the verdict. Stopped / WindowEnded raise after the RESULT line when either came during the read."""
        args = [str(ip), str(port), str(kind)]
        left = self._still_running(HVREAD, args)
        try:
            with self._lock:
                if self.stopped:                    # review de5fe250 M1: a Stop since _still_running
                    raise _HvStopped("run was stopped")
                if not self._handoff:
                    raise Refused("a hypervisor read runs only during the auto-fragile hand-off")
                if self._hv_plan is None:
                    raise Refused("no hypervisor plan: a read needs the guard's plan first")
                device = self._hv_plan.get((ip, port, kind))
                if device is None:
                    raise Refused(f"not a planned read: {ip} {port} {kind}")
                if (ip, kind) in self._hv_tried:
                    raise Refused(f"one try only: {ip} was already read for {kind}")
                scope = self.ctx.scope
                if any(not scope.allows(x) or scope.is_fragile(x) for x in device.ips):
                    raise Refused(f"{ip}: its device is no longer allowed or is fragile")
                # review de5fe250 S4: a refusal here is not a try, so the caller may read it later
                if device.ips in self._hv_busy:
                    raise Refused(f"{ip}: a read of its device is in flight")
                if len(self._hv_busy) >= HV_MAX_READS:
                    raise Refused(f"{ip}: {HV_MAX_READS} hypervisor reads at once already")
                self._quiet_gate(device.ips)        # NEXT 624c1 (§5 point 3): before the try is recorded (r3-m2)
                request = hvread.request_bytes(kind, ip, port)
                self._hv_tried.add((ip, kind))
                self._hv_busy.add(device.ips)
        except (Refused, ValueError) as exc:
            self._audit({"result": "REFUSED", "tool": HVREAD, "args": args, "reason": str(exc)})
            if isinstance(exc, _HvStopped):         # review 9db41eb5 NIT-1: a sentinel, not the text
                raise Stopped("run was stopped") from None
            keep = exc if isinstance(exc, QuietRefused) else Refused(str(exc))      # 624c1 m1: keep its type
            raise keep from None
        try:
            return self._hv_exchange(ip, port, kind, args, request, left, device)
        finally:
            with self._lock:
                self._hv_busy.discard(device.ips)

    def _hv_exchange(self, ip: str, port: int, kind: str, args: list, request: bytes, left, device) -> tuple:
        self._audit({"result": "ALLOWED", "tool": HVREAD, "args": args, "ip": ip, "port": port, "kind": kind,
                     "request_sha256": hashlib.sha256(request).hexdigest()})
        wall = hvwire.WALL_S if left is None else max(0.0, min(hvwire.WALL_S, left))
        answer = hvwire.exchange(ip, port, request, wall_s=wall, register=self._hv_register,
                                 unregister=self._hv_unregister)
        with self._lock:
            stopped = self.stopped
        ended = not stopped and (left_s := self.window_left()) is not None and left_s <= 0
        if stopped or ended:
            answer = replace(answer, error="stopped")
        verdict = hvread.judge(kind, answer, device.signatures)
        with self._lock:                        # T7a-1 (MF4): the guard's own record, kept across the widen
            self._hv_seen.setdefault(device.ips, []).append(verdict)
        self._audit({"result": "RESULT", "tool": HVREAD, "args": args, "ip": ip, "port": port, "kind": kind,
                     "error": answer.error, "status": answer.status, "bytes_read": answer.bytes_read,
                     "writes": answer.writes, "seconds": answer.seconds, "verdict": verdict.verdict,
                     "why": verdict.why, "evidence": verdict.evidence, "product": verdict.product})
        if stopped:
            raise Stopped("run was stopped")
        if ended:
            raise WindowEnded(WINDOW_ENDED)
        return answer, verdict

    def _hv_register(self, sock) -> bool:
        """Track a read's socket so Stop can shut it; False once the run is stopped (hvwire then sends nothing more)."""
        with self._lock:
            self._hv_socks.add(sock)
            stopped = self.stopped
        if stopped:
            _shut(sock)
        return not stopped

    def _hv_unregister(self, sock) -> None:
        with self._lock:
            self._hv_socks.discard(sock)

    # --- NEXT 343 T3: the light reads (spec v6 §2.1, §2.5) --------------------------------------------------------------
    # --- NEXT 343 T7a-1: the guard's own tier plan (module doc) ----------------------------------------------------------
    def tier_plan_build(self, exclude=frozenset()) -> dict:
        """Build the tier plan once (module doc); returns its record. Refused (audited) as the module doc says."""
        try:
            with self._lock:
                if self._tier_built:
                    raise Refused("a tier plan is built once per run")
                self._tier_built = True
                if self._handoff:
                    raise Refused("no tier plan while the auto-fragile hand-off is held")
                if self._holds != 1 or self._widens_after_hold != 1:       # r0 S2: that widen is the last one
                    raise Refused("no tier plan: it is built only after this guard held the hand-off and then widened, "
                                  "once each, with no widen since")
                if self._widened_before_hold:
                    raise Refused("no tier plan: the scope was widened before the hand-off (a resumed run)")
                scope = self.ctx.scope
                hv_seen = {ips: tuple(v) for ips, v in self._hv_seen.items()}
            src = self.tier_sources
            if type(src) is not TierSources:
                raise Refused("no tier plan: the guard was given no tier sources")
            try:
                ruleset = rules.load_layers(Path(src.rules), None)
                tiers.check_ruleset(ruleset)
                oui_table = oui.load_oui(Path(src.oui))
                only = autofragile.classify_strip_ports(src.profile, src.ports_extra, ruleset, "naabu" in self.tool_paths)
                devices = autofragile.judged_device_records(self.ctx.run_dir, oui_table, scope, ruleset, extra_only=only)
                ports = json.loads((self.ctx.run_dir / "ports.json").read_text())
                if not isinstance(ports, dict):
                    raise ValueError("ports.json is not a mapping")
            except Exception as exc:  # broad: any failure reading the tier sources refuses the plan; no plan, no tier call
                raise Refused(f"no tier plan: its sources or the run folder could not be read "
                              f"({type(exc).__name__}: {exc})") from None
            if (type(exclude) not in (frozenset, set, tuple, list)
                    or any(type(x) is not str or parse_ipv4(x) is None or str(parse_ipv4(x)) != x
                           for x in exclude)):          # r0 S1, r1 S1: canonical IPv4 strings only, never dropped
                raise Refused("no tier plan: the exclude set is not a collection of canonical address strings")
            excluded = frozenset(exclude)
            mode = src.mode if type(src.mode) is str and src.mode in MODES else "leave-alone"
            ot_light = src.ot_light is True
            deep = src.fragile_deep
            deep = deep if type(deep) is tuple and all(type(n) is Net for n in deep) else ()    # P2: else none
            try:                                                # Q5: the run date, read once
                run_date = _tier_today()
            except Exception:  # broad: a run date that cannot be read refuses the plan (fail closed)
                run_date = None
            if type(run_date) is not date:                      # r1 N6: no date, no old-software demotion: no plan
                raise Refused("no tier plan: the run date could not be read")
            with self._lock:
                self._tier_mode, self._tier_ot_light, self._tier_run_date, self._tier_deep = mode, ot_light, run_date, deep
            the_set = frozenset(scope.auto_fragile)
            plan: dict = {}
            light: dict = {}
            bases: dict = {}
            try:
                for ips, entry, device in devices:
                    ips = tuple(sorted(ips, key=ip_key))
                    if not the_set.intersection(ips):
                        continue                                # not fragile: no plan entry at all
                    plan[ips] = self._tier_device(ips, entry, device, ruleset, scope, excluded, hv_seen, mode,
                                                  ot_light, ports, light, bases)
            except Exception as exc:  # broad: any device-judgement error, a TierError included, refuses the plan (r0 N1)
                raise Refused(f"no tier plan: a device could not be judged ({type(exc).__name__}: {exc})") from None
            placed = {ip for ips in plan for ip in ips}
            for ip in sorted(the_set - placed, key=ip_key):
                plan[(ip,)] = TierDevice((ip,), tiers.LEAVE_ALONE, "left alone: the guard's own judgement places this "
                                         "address on no device", None, 1, None, None)
            where = {ip: ips for ips in plan for ip in ips}      # NEXT 460: one lookup per address, never a walk
            if len(where) != sum(len(ips) for ips in plan):      # r1 N7 + r2 N-b: fail closed before the plan is logged
                raise Refused("no tier plan: two devices share an address")
            index: dict = {ips: () for ips in plan}
            for d in light.values():
                index[d.ips] = d.reads
            record = {"devices": self._tier_devices(plan, {})}
            try:                                                # r0 S3: audited first, then in force
                self._audit({"result": "PLANNED", "tool": TIERPLAN, "args": [], "devices": record["devices"]})
            except Exception as exc:  # broad: an audit line that cannot be written refuses the plan before it is in force
                raise Refused(f"no tier plan: its audit line could not be written ({type(exc).__name__})") from None
            with self._lock:
                self._tier_plan = plan
                self._light_plan = light
                self._tier_record = record
                self._tier_base = bases
                self._tier_reads = index
                self._tier_index = where
                self._tier_recap_all()                          # a cap_tiers or a hold since the entries were made
        except Refused as exc:
            with self._lock:
                if self._tier_plan is None:
                    self._tier_error = str(exc)
            self._audit({"result": "REFUSED", "tool": TIERPLAN, "args": [], "reason": str(exc)})
            raise
        return self.tier_record()

    def _tier_device(self, ips, entry, device, ruleset, scope, excluded, hv_seen, mode, ot_light, ports, light, bases):
        """One device's TierDevice (module doc), made by `_tier_entry`; adds its reads to `light` when it is not
        leave_alone, and its decision (before any cap: what the after-read re-judge starts from) to `bases`."""
        forced = None
        outside = [ip for ip in ips if ip not in scope.auto_fragile]
        if outside:
            forced = f"an address outside the guard's fragile set ({', '.join(outside)})"
        elif any(parse_ipv4(ip) is None or str(parse_ipv4(ip)) != ip or not scope.allows(ip) for ip in ips):
            forced = "an address the scope does not allow"
        elif any(parse_ipv4(ip) in net for ip in ips for net in scope.fragile):
            forced = "on the site's scope.fragile"
        elif excluded.intersection(ips):
            forced = "in the hand-off's exclude set"
        sigs = autofragile.recorded_signatures(entry)
        if forced is None and sigs is None:
            forced = "the guard's own judgement found no signature"
        hv = hvread.combine(hv_seen.get(ips, ())) == "confirmed"
        try:
            decision = tiers.decide(device, sigs, ruleset, hv_confirmed=hv, forced=forced, ot_light=ot_light)
        except tiers.TierError:
            raise
        except Exception as exc:  # broad: any unexpected decide() error leaves the device alone, never a planned probe
            decision = tiers.Decision(tiers.LEAVE_ALONE, 1, f"left alone: the device could not be judged "
                                                            f"({type(exc).__name__})", False)
        earned = tiers.earning_class(device, sigs, ruleset, decision, hv_confirmed=hv)
        maker = device.get("vendor") if isinstance(device, dict) and device.get("macs") else None
        maker = maker if isinstance(maker, str) and maker else None
        bases[ips] = decision
        try:                                        # the ceiling's signature hold (v6.1 A.2, A.6); applied last
            held = (tiers.embedded_hold(device, sigs, ruleset)
                    if tiers.EMBEDDED_LIVE is not True and sigs is not None else None)
        except Exception:  # broad: an embedded-hold error leaves the device alone (ceiling: internal error)
            made = self._tier_entry(None, ips, tiers.LEAVE_ALONE, "ceiling: internal error", decision.rule, None, maker,
                                    keep_why=True)
        else:                                       # r0 N2: a forced reason (scope.fragile, exclude, ...) stays the why
            made = self._tier_entry(None, ips, decision.tier, decision.why, decision.rule, earned, maker, held=held,
                                    keep_why=forced is not None,
                                    deep=decision.tier == tiers.TRULY_FRAGILE and decision.rule == 4)
        if made.tier != tiers.LEAVE_ALONE:
            try:
                rows = {ip: ports.get(ip) or [] for ip in ips}
                reads = tiers.read_plan(rows, ruleset)
                lightdev = LightDevice(ips=ips, tier=made.tier, reads=reads,
                                       never=frozenset(tiers.never_ports(rows, ruleset)),
                                       ssh_named=frozenset(tiers.ssh_named_ports(rows)))
            except Exception as exc:  # broad: a light-read plan error leaves the device alone, never a planned read
                made = self._tier_entry(None, ips, tiers.LEAVE_ALONE, f"left alone: its light-read plan could not be "
                                        f"made ({type(exc).__name__})", decision.rule, None, maker, keep_why=True)
            else:
                for read in reads:
                    light[read] = lightdev
        return made

    # --- NEXT 343 T7a-2: the one write path, the after-read re-judge, cap_tiers (module doc) ----------------------------
    def _tier_entry(self, old, ips, tier, why, rule, earned, maker, product_ids=(), *, held=None, keep_why=False,
                    deep=False) -> "TierDevice":
        """The entry the one write path writes for `ips` when `tier` (with `why`) is proposed and `old` is its entry
        now: a withdrawn plan's leave_alone; else the mode's cap, cap_tiers' max, then the ceiling last (held sticky
        from `old`, the signature hold `held`, the embedded hold its light reads showed, an embedded tier); then
        fragile_deep's words (A.7). Never raises: anything it cannot compute is leave_alone, "ceiling: internal
        error". Reads guard state: under `_lock`, or by the build before its plan is in force."""
        try:
            if old is not None and old.held is not None:
                held = old.held
            if self._tier_withdrawn:
                return TierDevice(ips, tiers.LEAVE_ALONE, TIER_WITHDRAWN, held, rule, None, maker, ())
            mode = cast(str, self._tier_mode)      # the build sets it before any entry is made
            capped = tiers.cap(tier, MODE_CAP[mode])
            if capped != tier:
                why = f"{why}; capped by the mode {mode}"
            limit = self._tier_max
            if limit == tiers.EMBEDDED and tiers.EMBEDDED_LIVE is not True:
                limit = tiers.TRULY_FRAGILE     # I-CEIL-7: a cap is no evidence, so it never holds (one plan, any order)
            if tiers.cap(capped, limit) != capped:
                capped = tiers.cap(capped, limit)
                why = f"{why}; capped by cap_tiers at {limit}"
            if capped not in tiers.TEMPLATE_TIERS:
                earned = None
            if tiers.EMBEDDED_LIVE is not True:     # the ceiling, last (v6.1 A.2, A.6)
                if held is None:
                    held = self._embedded_seen.get(ips)
                if held is None and tiers.EMBEDDED in (tier, capped):
                    held = tiers.EMBEDDED
                if held is not None:
                    capped, earned, product_ids = tiers.LEAVE_ALONE, None, ()
                    why = why if keep_why else tiers.HOLD_WHY[held]
                elif (deep is True and capped == tiers.TRULY_FRAGILE and mode == "slow-deep" and self._tier_deep
                      and all(any(parse_ipv4(ip) in net for net in self._tier_deep) for ip in ips)
                      and not why.endswith(FRAGILE_DEEP_WAITS)):
                    why = f"{why}; {FRAGILE_DEEP_WAITS}"    # P2: A.7's record only; no raise is written
            return TierDevice(ips, capped, why, held, rule, earned, maker, tuple(product_ids))
        except Exception:  # broad: _tier_entry never raises: any error is leave_alone, the hold set or given is kept (r1 N7)
            kept = (held if type(held) is str
                    else old.held if type(old) is TierDevice and type(old.held) is str else None)
            if kept is None:                        # 460 (r2 NIT-A): and one the re-judge recorded before the error
                try:
                    seen = self._embedded_seen.get(ips)
                    kept = seen if type(seen) is str else None
                except Exception:  # broad: _tier_entry never raises: an unreadable recorded hold is None
                    kept = None
            return TierDevice(ips, tiers.LEAVE_ALONE, "ceiling: internal error", kept, rule, None, maker, ())

    def _tier_write(self, ips, tier, why, rule, earned, maker, product_ids=(), *, deep=False) -> "TierDevice":
        """Under `_lock`, with the plan in force: THE one write of a tier-plan entry after the build (pen pin 2): what
        `_tier_entry` makes of the proposal, in force at once. Returns the entry written."""
        # the plan is in force here (every caller checks it): the two ignores keep NEXT 426/T7a-2's pins, which read
        # this file's AST (the plan goes to no callee but the table's readers, and this is its one literal item write)
        held = self._tier_plan.get(ips)             # type: ignore[union-attr]
        made = self._tier_entry(held, ips, tier, why, rule, earned, maker, product_ids, deep=deep)
        self._tier_plan[ips] = made                 # type: ignore[index]
        return made

    def _tier_recap_all(self) -> None:
        """Under `_lock`: every entry rewritten that a withdrawal or cap_tiers' max now lowers (narrow-only)."""
        if self._tier_plan is None:
            return
        for ips, cur in list(self._tier_plan.items()):
            if type(cur) is not TierDevice:
                continue
            if self._tier_withdrawn:
                if cur.why != TIER_WITHDRAWN:
                    self._tier_write(ips, tiers.LEAVE_ALONE, TIER_WITHDRAWN, cur.rule, None, cur.maker)
                continue
            try:
                lower = self._tier_entry(cur, ips, cur.tier, cur.why, cur.rule, cur.earned, cur.maker,
                                         cur.product_ids).tier != cur.tier
            except Exception:  # broad: a recap that cannot judge the lower rewrite: caution first, never a raise
                lower = True
            if lower:
                made = self._tier_write(ips, cur.tier, cur.why, cur.rule, cur.earned, cur.maker, cur.product_ids)
                self._tier_move(ips, cur, made)

    def cap_tiers(self, max_tier) -> None:
        """v6 §5.3 n-4: no device deeper than `max_tier` from now on (T8's budget skip calls it): narrow-only (the cap in
        force is the most cautious one asked), so caps and the build in any order give one plan; a max that is not a
        tier is leave_alone (fail closed). Before the build it is kept and the build applies it. In force first, then
        audited (CAPPED)."""
        limit = max_tier if type(max_tier) is str and max_tier in tiers.TIERS else tiers.LEAVE_ALONE
        with self._lock:
            self._tier_max = tiers.most_cautious([self._tier_max, limit])
            in_force = self._tier_max
            self._tier_recap_all()
        self._audit({"result": "CAPPED", "tool": TIERPLAN, "args": [_arg(max_tier)],
                     "max_tier": max_tier if type(max_tier) is str else _arg(max_tier), "in_force": in_force})

    def _light_done(self, ips) -> bool:
        """Under `_lock`: every planned light read of the device `ips` was tried (J2, Q3); False for a device the build's
        read index does not name (fail closed). Per device (r1 S2): never a walk of the whole plan."""
        reads = self._tier_reads.get(ips)
        return type(reads) is tuple and all(k in self._light_tried for k in reads)

    def _tier_move(self, ips, cur, made) -> None:
        """Under `_lock`: the device's record of a move, only when its tier or hold changed (r1 N2)."""
        if made.tier != cur.tier or made.held != cur.held:
            self._tier_moves.setdefault(ips, []).append({"from": cur.tier, "to": made.tier, "why": made.why})

    def _tier_rejudge(self, ips) -> None:
        """After a light read of the device `ips` (module doc): judged again from the guard's own reads; a move toward
        caution in force at once, then audited MOVED; a promotion audited MOVED first, in force after. Raises only what
        an audit write raises."""
        with self._lock:
            plan = self._tier_plan
            cur = plan.get(ips) if plan is not None else None
            if type(cur) is not TierDevice:
                return
            base = cast(tiers.Decision, self._tier_base.get(ips))   # the build recorded a decision for every device
            planned_reads = self._tier_reads.get(ips)
            reads = ({k: self._light_reads[k] for k in planned_reads if k in self._light_reads}
                     if type(planned_reads) is tuple else None)             # r1 S2: this device's reads only
            done = self._light_done(ips)
            run_date, ot_light = self._tier_run_date, self._tier_ot_light
        promote, deep, held, earned = False, False, None, None
        ids: tuple[str, ...] = ()
        try:
            hits = lightjudge.embedded_hits(reads)
            held = _hold_class(hits)
            judged = lightjudge.judge(reads, run_date)
            # an Unreadable verdict is passed through: after_reads reads it as leave_alone (its docstring)
            decision = tiers.after_reads(base, cast("tiers.Reads | None", judged), ot_light=ot_light)
            if decision.rule == 5 and decision.tier in tiers.PROMOTION_TIERS:
                vetoes = lightjudge.errored_tiers(reads)
                # rule 5 here is the product branch: after_reads set it only over a Reads with a string pattern
                pattern = cast(str, cast(tiers.Reads, judged).product_pattern)
                ids = tuple(pattern.split(","))
                promote = (done and vetoes is not None and not vetoes - {decision.tier}
                           and cur.tier == tiers.TRULY_FRAGILE)
                classes = {tiers.PRODUCTS[i].cls if i in tiers.PRODUCTS else None for i in ids}
                earned = next(iter(classes)) if len(classes) == 1 else None
                earned = earned if earned is not None and tiers.CLASS_TIER.get(earned) == decision.tier else None
            deep = (decision.tier == tiers.TRULY_FRAGILE and type(judged) is tiers.Reads
                    and judged.old_software is True and judged.ot_text is not True)
        except Exception:  # broad: any after-reads error is leave_alone (after reads: internal error)
            promote, deep, ids, earned = False, False, (), None
            decision = tiers.Decision(tiers.LEAVE_ALONE, 1, "after reads: internal error", False)
        audit_first = False
        with self._lock:
            if held is not None:
                self._embedded_seen.setdefault(ips, held)
            cur = self._tier_plan.get(ips) if self._tier_plan is not None else None
            if type(cur) is not TierDevice:
                return
            if promote:
                proposal = (decision.tier, decision.why, decision.rule, earned, cur.maker, ids)
            else:
                try:
                    tier = tiers.most_cautious([cur.tier, decision.tier])
                except Exception:  # broad: a tier comparison that fails is leave_alone, the most cautious tier
                    tier = tiers.LEAVE_ALONE
                moved = tier != cur.tier
                proposal = (tier, decision.why if moved else cur.why, decision.rule if moved else cur.rule,
                            cur.earned, cur.maker, cur.product_ids)
            planned = self._tier_entry(cur, ips, *proposal, deep=deep)
            if planned.tier == cur.tier and planned.held == cur.held:
                return
            audit_first = _deeper(planned.tier, cur.tier)
            judged_from = cur
            if not audit_first:                         # toward caution: in force first (as a health stop)
                made = self._tier_write(ips, *proposal, deep=deep)
                self._tier_move(ips, cur, made)
        moved_line = {"result": "MOVED", "tool": TIERPLAN, "args": [], "ips": list(ips), "from": cur.tier,
                      "to": planned.tier, "why": planned.why}
        self._audit(moved_line)
        if audit_first:                                 # the promotion: audited first, in force after (r0 S3)
            with self._lock:
                cur = self._tier_plan.get(ips)      # type: ignore[union-attr]  # read non-None at the entry check; _tier_plan is never set back to None
                if cur is not judged_from:              # r1 N1: only over the very entry it judged (else: no write)
                    return
                made = self._tier_write(ips, *proposal, deep=deep)
                self._tier_move(ips, cur, made)

    def _tier_devices(self, plan, moves) -> list:
        """The record's devices of `plan`, each with its moves."""
        return [{"ips": list(d.ips), "tier": d.tier, "why": d.why, "held": d.held, "rule": d.rule, "earned": d.earned,
                 "moves": [dict(m) for m in moves.get(d.ips, ())]}
                for d in sorted((d for d in plan.values() if type(d) is TierDevice), key=lambda d: ip_key(d.ips[0]))]

    def tier_record(self) -> dict:
        """run.json's copy of the plan (a fresh one), or {"error": why there is none}."""
        with self._lock:
            record, error = self._tier_record, self._tier_error
            if record is not None and self._tier_plan is not None:      # T7a-2: the live plan, moves included
                record = {"devices": self._tier_devices(self._tier_plan, self._tier_moves)}
        if record is not None:
            return json.loads(json.dumps(record))
        return {"error": error or "no tier plan was built"}

    def tier_of(self, ip) -> str:
        """The plan's tier for `ip`: leave_alone with no plan or no entry (one index lookup, NEXT 460)."""
        if type(ip) is not str:
            return tiers.LEAVE_ALONE
        with self._lock:
            plan = self._tier_plan
            if plan is None or self._tier_withdrawn:
                return tiers.LEAVE_ALONE
            ips = self._tier_index.get(ip)
            entry = plan.get(ips) if ips is not None else None
        return entry.tier if type(entry) is TierDevice and entry.tier in tiers.TIERS else tiers.LEAVE_ALONE

    def tier_template_basis(self, ip) -> tuple:
        """(tier, maker, product ids, earning class) of `ip`'s planned device: what the tier nuclei door passes to
        tiers.entry_allowed. Refused (module doc) with no plan, unplanned, while a read or check of the device is in
        flight, off the template tiers, held or embedded while the ceiling holds, or when the earning class and a known
        product disagree; it never calls entry_allowed."""
        if not lightwire.ipv4_literal(ip):
            raise Refused("not an address: no tier template")
        with self._lock:
            _, basis = self._tier_basis(ip)
        return basis

    def _tier_basis(self, ip, *, own=False) -> tuple:
        """Under `_lock`: (`ip`'s TierDevice, its basis) or Refused, as tier_template_basis says; `own`: the tier door's
        own hold of the device is no read in flight (only the door's after-slot vet passes it). One index lookup."""
        if self._tier_withdrawn:
            raise Refused(f"{TIER_WITHDRAWN}: no tier template")
        plan = self._tier_plan
        if plan is None:
            raise Refused("no tier plan: no tier template")
        ips = self._tier_index.get(ip)
        entry = plan.get(ips) if ips is not None else None
        if type(entry) is not TierDevice:
            raise Refused(f"{ip}: not on the tier plan: no tier template")
        if not self._light_done(entry.ips):                  # Q3: the deep door waits for every light read
            raise Refused(f"{ip}: light reads not finished: no tier template")
        if not own and self._light_busy.intersection(entry.ips):   # r1 S1: ... and for its judgement
            raise Refused(f"{ip}: a read or check of its device is in flight: no tier template")
        if entry.tier not in tiers.TEMPLATE_TIERS:
            raise Refused(f"{ip}: its device is {entry.tier}: no tier template")
        if entry.held is not None or (entry.tier == tiers.EMBEDDED and tiers.EMBEDDED_LIVE is not True):
            raise Refused(f"{ip}: embedded checks not switched on yet")
        if not tiers.template_basis(entry.tier, entry.earned, entry.product_ids):
            raise Refused(f"{ip}: no one earning class for its tier, or the earning class and a known product "
                          f"disagree: no tier template")
        return entry, (entry.tier, entry.maker, tuple(entry.product_ids), entry.earned)

    def lightread(self, ip, port, kind) -> "lightwire.LightAnswer":
        """One planned light read (module doc): the LightAnswer, kept in `_light_reads`. Refused (Refused, audited) as
        the module doc lists; Stopped / WindowEnded raise before the wire is reached, or after the RESULT line when
        either came during the read."""
        args = [_arg(ip), _arg(port), _arg(kind)]
        if tiers.FRAGILE_TIERS_ON is not True:
            self._audit({"result": "REFUSED", "tool": LIGHTREAD, "args": args,
                         "reason": "fragile tiers are off (shadow mode): no light read"})
            raise Refused("fragile tiers are off (shadow mode): no light read")
        self._still_running(LIGHTREAD, args)
        try:
            with self._lock:
                if self.stopped:
                    raise _HvStopped("run was stopped")
                device, https = self._light_vet(ip, port, kind)
                key = (ip, port, kind)
                self._light_tried.add(key)
                self._light_busy.update(device.ips)
                ends = [self._light_last[x] for x in device.ips if x in self._light_last]
                last = max(ends) if ends else None
        except Refused as exc:
            self._audit({"result": "REFUSED", "tool": LIGHTREAD, "args": args, "reason": str(exc)})
            if isinstance(exc, _HvStopped):
                raise Stopped("run was stopped") from None
            raise Refused(str(exc)) from None
        try:
            return self._light_exchange(key, device, https, last, args)
        finally:
            with self._lock:
                self._light_busy.difference_update(device.ips)
                now = _light_now()
                for x in device.ips:
                    self._light_last[x] = now

    def _light_vet(self, ip, port, kind) -> tuple:
        """Under `_lock`: (the read's LightDevice, whether its http read is https), or Refused."""
        if self._handoff:
            raise Refused(HANDOFF_REFUSAL)
        if self._tier_withdrawn:
            raise Refused(TIER_WITHDRAWN)
        if (not lightwire.ipv4_literal(ip) or type(port) is not int or not 1 <= port <= 65535
                or type(kind) is not str or kind not in tiers.READ_KINDS):        # NEXT 426: exactly a str
            raise Refused("not a light read: an IPv4 address, a port and one of ssh, tls, http")
        self._light_scope(ip)                            # the target itself first (I15), then every device address
        if self._light_plan is None:
            raise Refused("no light-read plan: a light read needs the guard's own plan first")
        key = (ip, port, kind)
        try:
            device = self._light_plan.get(key)
        except Exception:  # broad: an unreadable light-read plan refuses the read (an audited Refused)
            raise Refused("the light-read plan cannot be read") from None
        if device is None:
            raise Refused(f"not a planned read: {ip} {port} {kind}")
        if not _light_device_ok(device) or key not in device.reads or ip not in device.ips:
            raise Refused(f"the plan's entry for {ip} {port} {kind} cannot be read")
        current = self._tier_current(device, ip)
        if current.tier == tiers.LEAVE_ALONE:
            raise Refused(f"{ip}: its device is leave_alone")
        if current.held is not None or (current.tier == tiers.EMBEDDED and tiers.EMBEDDED_LIVE is not True):
            raise Refused(f"{ip}: embedded checks not switched on yet")             # A.4
        if port in tiers.NEVER_PORTS or port in device.never:
            raise Refused(f"{ip} {port}: a never-port, never read")
        if not tiers.table_allows(port, kind, device.ssh_named):
            raise Refused(f"{port} {kind}: not on the guard's read table")
        for x in device.ips:
            self._light_scope(x)
        if any(self._light_first.get(x) is False for x in device.ips):
            raise Refused(f"{ip}: its device's first light read got no answer at all, so its other reads are skipped")
        if any(x in self._health_stopped for x in device.ips):
            raise Refused(f"{HEALTH_STOPPED}: {ip}: its device was stopped by a health check")
        halt = self._tier_halt(current)                 # T11 lane r1 (safety final MINOR-2): no new step after a stop
        if halt is not None:
            raise Refused(halt)
        https = False
        tls_first = port in tiers.TLS_THEN_HTTP_PORTS     # the frozen table decides, never the plan entry (r1)
        if kind == tiers.TLS or (kind == tiers.HTTP and tls_first):
            if not lightwire.tls_ready():
                raise Refused(f"{ip} {port}: the tls kind is disabled (the pinned context could not be built)")
        if kind == tiers.HTTP and tls_first:
            done = self._light_reads.get((ip, port, tiers.TLS))
            if done is None:
                raise Refused(f"{ip} {port}: the tls read of this port comes first")
            https = done.error is None
        if key in self._light_tried:
            raise Refused(f"one try only: {ip} {port} {kind} was already read")
        if self._light_busy.intersection(device.ips):
            raise Refused(f"{ip}: a light read of its device is in flight")
        return device, https

    def _tier_current(self, device, ip) -> "TierDevice":
        """Under `_lock`: the device's CURRENT tier-plan entry (pin 3: the light plan keeps its build tier; every door
        goes by this), with a tier the guard knows, or Refused."""
        plan = self._tier_plan
        current = plan.get(device.ips) if plan is not None else None
        if type(current) is not TierDevice:
            raise Refused(f"{ip}: its device is not on the tier plan")
        if type(current.tier) is not str or current.tier not in tiers.TIERS:
            raise Refused(f"{ip}: its device has no tier the guard knows ({current.tier!r})")
        return current

    def _light_scope(self, x: str) -> None:
        """Refused unless `x` is allowed by scope (allow minus deny), not on the site's scope.fragile, and an
        auto-fragile address of this run."""
        scope = self.ctx.scope
        if not scope.allows(x):
            raise Refused(f"{x}: not allowed by scope (allow minus deny)")
        if any(parse_ipv4(x) in net for net in scope.fragile):
            raise Refused(f"{x}: on the site's scope.fragile, so left alone")
        if x not in scope.auto_fragile:
            raise Refused(f"{x}: not an auto-fragile address of this run")

    def _light_exchange(self, key: tuple, device: "LightDevice", https: bool, last, args: list):
        ip, port, kind = key
        if last is not None:
            gap = last + LIGHT_GAP_S - _light_now()
            if gap > 0:
                _light_wait(self._light_halt, gap)
        left = self._still_running(LIGHTREAD, args)      # a Stop or the window end during the gap: no read
        self._audit({"result": "ALLOWED", "tool": LIGHTREAD, "args": args, "ip": ip, "port": port, "kind": kind,
                     "scheme": ("https" if https else "http") if kind == tiers.HTTP else None})
        wall = lightwire.WALL_S if left is None else max(0.0, min(lightwire.WALL_S, left))
        try:
            answer = lightwire.read(ip, port, kind, https=https, wall_s=wall, register=self._light_register,
                                    unregister=self._light_unregister)
        except Exception:  # broad: any lightwire failure is no answer, never a raise mid-scan; the read is unconfirmed
            answer = None
        if not isinstance(answer, lightwire.LightAnswer):
            answer = lightwire.LightAnswer(kind=kind, error="error", answered=False)
        with self._lock:
            stopped = self.stopped
        ended = not stopped and (left_s := self.window_left()) is not None and left_s <= 0
        if stopped or ended:
            answer = replace(answer, error="stopped")
        with self._lock:
            self._light_reads[key] = answer
            for x in device.ips:
                self._light_first.setdefault(x, answer.answered is True)
        self._tier_rejudge(device.ips)                  # T7a-2: the move is judged before the read's RESULT line
        self._audit({"result": "RESULT", "tool": LIGHTREAD, "args": args, "ip": ip, "port": port, "kind": kind,
                     "error": answer.error, "answered": answer.answered, "seconds": answer.seconds,
                     "bytes_read": answer.bytes_read, "writes": answer.writes, "scheme": answer.scheme,
                     "status": answer.status, "protocol": answer.protocol,
                     "cipher": answer.cipher[0] if answer.cipher else None, "truncated": answer.truncated,
                     "cert_sha256": hashlib.sha256(answer.cert_der).hexdigest() if answer.cert_der else None})
        if stopped:
            raise Stopped("run was stopped")
        if ended:
            raise WindowEnded(WINDOW_ENDED)
        return answer

    def _light_register(self, sock) -> bool:
        """Track a light read's socket so Stop can shut it; False once the run is stopped (lightwire then sends nothing)."""
        with self._lock:
            self._light_socks.add(sock)
            stopped = self.stopped
        if stopped:
            _shut(sock)
        return not stopped

    def _light_unregister(self, sock) -> None:
        with self._lock:
            self._light_socks.discard(sock)

    # --- NEXT 409 (CAM-DEFLOGIN-1N): the one default-login read -------------------------------------------------------
    def loginread(self, ip: str, port: int, scheme: str, row: dict) -> tuple:
        """One default-login try: (loginwire's Answer, loginread's verdict word). The stage hands
        the row it chose, but the door re-pins everything against its OWN table copy: the row by
        maker, the port against the row's ports and httpx's row, the address against the scope, a
        row that is not the scope's or a port the row refuses is a refusal, never a read. In
        order, audited like hvread: refuse after a Stop or past the window, refuse while the
        hand-off flag is held (the auto set is not in place yet), refuse a second try per
        (address, port); then the ALLOWED line with the row's sha256 (never its pair), the one
        request `loginread.request_bytes` builds sent once by loginwire under the window's seconds,
        and the RESULT line with the verdict word. Stopped / WindowEnded raise after the RESULT
        line when either came during the read."""
        args = [str(ip), str(port), str(scheme)]
        left = self._still_running(LOGINREAD, args)
        try:
            with self._lock:
                if self.stopped:
                    raise _HvStopped("run was stopped")
                if self._handoff:
                    raise Refused(HANDOFF_REFUSAL)
                table = self.login_table
                if table.get("load_error"):
                    raise Refused(f"no login read: {table['load_error']}")
                pinned = next((r for r in table["rows"] if r["maker"] == row.get("maker")), None)
                if pinned is None or pinned["sha"] != row.get("sha"):
                    raise Refused("no login read: the row is not in this guard's table copy")
                if port not in pinned["ports"]:
                    raise Refused("no login read: the port is not one the row names")
                if parse_ipv4(ip) is None or not self.ctx.scope.allows(ip):
                    raise Refused("no login read: the address is not one this run may reach")
                if self.ctx.scope.is_fragile(ip):
                    raise Refused("no login read: the address is fragile")
                if (ip, port) in self._login_tried:
                    raise Refused("one try only: this address and port were already read")
                if len(self._login_tried) >= loginread.MAX_LOGIN_READS:
                    raise Refused(f"the run's cap of {loginread.MAX_LOGIN_READS} login reads is reached")
                self._quiet_gate((ip,))             # NEXT 624c1 (§5 point 4): before the try is recorded (r3-m2)
                request = loginread.request_bytes(pinned, ip, port, scheme)
                self._login_tried.add((ip, port))
        except (Refused, ValueError) as exc:
            self._audit({"result": "REFUSED", "tool": LOGINREAD, "args": args, "reason": str(exc)})
            if isinstance(exc, _HvStopped):
                raise Stopped("run was stopped") from None
            keep = exc if isinstance(exc, QuietRefused) else Refused(str(exc))      # 624c1 m1: keep its type
            raise keep from None
        self._audit({"result": "ALLOWED", "tool": LOGINREAD, "args": args, "ip": ip, "port": port,
                     "row_sha256": pinned["sha"],
                     "request_sha256": hashlib.sha256(request).hexdigest()})
        wall = loginwire.WALL_S if left is None else max(0.0, min(loginwire.WALL_S, left))
        answer = loginwire.exchange_plain(ip, port, request, wall_s=wall,
                                         register=self._login_register,
                                         unregister=self._login_unregister)
        with self._lock:
            stopped = self.stopped
        ended = not stopped and (left_s := self.window_left()) is not None and left_s <= 0
        verdict = loginread.judge(answer)
        self._audit({"result": "RESULT", "tool": LOGINREAD, "args": args, "ip": ip, "port": port,
                     "error": answer.error, "status": answer.status, "bytes_read": answer.bytes_read,
                     "writes": answer.writes, "seconds": answer.seconds, "verdict": verdict})
        if stopped:
            raise Stopped("run was stopped")
        if ended:
            raise WindowEnded(WINDOW_ENDED)
        return answer, verdict

    def _login_register(self, sock) -> bool:
        """Track a read's socket so Stop can shut it; False once the run is stopped."""
        with self._lock:
            self._login_socks.add(sock)
            stopped = self.stopped
        if stopped:
            _shut(sock)
        return not stopped

    def _login_unregister(self, sock) -> None:
        with self._lock:
            self._login_socks.discard(sock)

    # --- NEXT 343 T5: the health check (spec v6 §3; module doc) -----------------------------------------------------------
    def baseline(self, ip, port) -> "HealthBaseline | None":
        """The port's baseline (module doc): the HealthBaseline, or None when none is kept: a sample failed (the port
        is then skipped and the device stopped) or the baseline was slow (B6: the port is skipped, the device is not
        stopped). Refused (audited) as the module doc lists; Stopped / WindowEnded as lightread."""
        args = [_arg(ip), _arg(port)]
        self._health_on(args)
        self._still_running(HEALTH, args)
        try:
            with self._lock:
                if self.stopped:
                    raise _HvStopped("run was stopped")
                device = self._health_gate(ip, port)
                if (ip, port) in self._baseline_tried:
                    raise Refused(f"one baseline only: {ip} {port} was already tried")
                kind, https = self._health_kind(device, ip, port)
                self._baseline_tried.add((ip, port))
                self._light_busy.update(device.ips)
                last = self._last_end(device)
        except Refused as exc:
            self._health_refused(args, exc)
        try:
            return self._baseline_run(ip, port, device, kind, https, last, args)
        finally:
            self._health_release(device)

    def health(self, ip, port) -> str:
        """One check of a baselined port (module doc): healthjudge's PASS, SLOW or FAILED, kept guard-side."""
        args = [_arg(ip), _arg(port)]
        self._health_on(args)
        self._still_running(HEALTH, args)
        try:
            with self._lock:
                if self.stopped:
                    raise _HvStopped("run was stopped")
                device = self._health_gate(ip, port)
                base = self._baseline.get((ip, port))
                if base is None and self._baseline_skip.get((ip, port)) == SKIPPED_SLOW_BASELINE:
                    raise Refused(f"{ip} {port}: {SKIPPED_SLOW_BASELINE}, so no health check")     # T7b B6
                if base is None:
                    raise Refused(f"{ip} {port}: no baseline for this port, so no health check")
                if not _baseline_ok(base):
                    raise Refused(f"{ip} {port}: its baseline record cannot be read")
                self._health_pair_vet(device, ip, port, base.kind)
                self._light_busy.update(device.ips)
                last = self._last_end(device)
        except Refused as exc:
            self._health_refused(args, exc)
        try:
            return self._health_once(device, ip, port, base, last, args)[0]
        finally:
            self._health_release(device)

    def _health_once(self, device, ip, port, base, last, args) -> tuple:
        """One check of (ip, port) against its baseline, the device already held by the caller (health, or the tier
        nuclei door before its call: v6 §3 N3, one hold): (verdict, the time it was kept at)."""
        self._health_gap(last)
        answer, stopped, ended = self._health_wire(ip, port, base.kind, base.https, args, "check")
        now = _light_now()
        if stopped or ended:
            self._health_result(args, ip, port, "check", answer, stopped, ended)
        verdict, judged = self._judge(base.seconds, answer)
        reason = None if verdict == healthjudge.PASS else (
            STOPPED_UNJUDGED if not judged else STOPPED_SLOW if verdict == healthjudge.SLOW else STOPPED_SILENT)
        with self._lock:                            # the verdict and the stop, before any audit line (r1 S1)
            self._health_last[(ip, port)] = (now, verdict, answer.seconds)
            record = (None if reason is None
                      else self._health_stop_record(device, ip, port, reason, base.seconds, answer.seconds, now))
        self._health_result(args, ip, port, "check", answer, False, False, verdict=verdict, baseline=base.seconds)
        if record is not None:
            self._health_stop_audit(args, device, record)
        return verdict, now

    def final_check(self, ip) -> "FinalRecord":
        """The device's final check (module doc): its FinalRecord, kept in `_final[device]` and audited."""
        args = [_arg(ip)]
        self._health_on(args)
        self._still_running(HEALTH, args)
        try:
            with self._lock:
                if self.stopped:
                    raise _HvStopped("run was stopped")
                device = self._health_gate(ip, None)
                ports = self._deep_ports.get(device.ips)
                if not ports:
                    raise Refused(f"{ip}: no deep step on its device, so no final check")
                if device.ips in self._final_tried:
                    raise Refused(f"one final check only: {ip}'s device already had one")
                todo = sorted(ports, key=lambda p: (ip_key(p[0]), p[1]))
                bases = {p: self._baseline.get(p) for p in todo}
                ping_base = self._ping_base.get(ip)
                end = self._final_from(device)
                self._final_tried.add(device.ips)
                self._light_busy.update(device.ips)
                last = self._last_end(device)
        except Refused as exc:
            self._health_refused(args, exc)
        try:
            return self._final_run(ip, device, todo, bases, ping_base, end, last, args)
        finally:
            self._health_release(device)

    # --- NEXT 343 T7b: the tier nuclei door (module doc) ---------------------------------------------------------------
    def tiernuclei(self, ip, port, paths) -> tuple:
        """The one way a nuclei call reaches a tiered address: (rc, its results file). The guard builds the argv from
        `paths` (1-10 exact paths of this run's tier list), after the gates, D.3 per path and one health check of the
        port under the same hold of the device; the call itself goes through `_call` with the TierCall, re-vetted by
        `_tier_vet` before and after the slot. Refused (audited, nothing started) as the module doc lists; Stopped /
        WindowEnded propagate. A call whose process started ends the device's deep step (its final check comes)."""
        args = [_arg(ip), _arg(port), _arg(paths)]
        if tiers.FRAGILE_TIERS_ON is not True:
            self._tier_refuse(args, "fragile tiers are off (shadow mode): no tier nuclei call")
        self._still_running(TIERNUCLEI, args)
        try:
            with self._lock:
                self._tier_gate(ip, port)
            names = _tier_names(paths)
            templates, dest = self._tier_run_list()
            with self._lock:
                _, _, basis, _, _ = self._tier_gate(ip, port)
            chosen = self._tier_pick(names, templates, dest, basis)
            with self._lock:                            # the last gate and the hold, under one lock
                device, _, again, scheme, base = self._tier_gate(ip, port)
                if again != basis:
                    raise Refused(f"{ip}: its tier basis changed while the paths were checked")
                self._light_busy.update(device.ips)
                last = self._last_end(device)
        except Refused as exc:
            self._tier_refuse(args, str(exc), exc)      # 624c1 m1: a QuietRefused stays one
        tc = None
        try:
            verdict, at = self._health_once(device, ip, port, base, last, [_arg(ip), _arg(port)])
            if verdict != healthjudge.PASS:
                self._tier_refuse(args, f"{ip} {port}: the health check before the call did not pass ({verdict}): "
                                        f"no tier nuclei call")
            with self._lock:
                self._tier_runs += 1
                n = self._tier_runs
            out = self.ctx.run_dir.resolve() / f"nuclei-tier-{ip}-{port}-{n}.jsonl"
            try:
                argv = self._tier_argv(ip, port, scheme, chosen, dest, out)
            except Refused as exc:
                self._tier_refuse(args, str(exc))
            tc = TierCall(ip=ip, port=port, scheme=scheme, ips=device.ips, check_at=at, basis=basis,
                          argv=tuple(argv), entries=chosen, dest=dest, out=out)
            rc = self._call("nuclei", list(argv), TIER_LOG, TIER_CALL_S, tier=tc)
            return rc, str(out)
        finally:
            try:
                if tc is not None and tc.started.is_set():
                    self._deep_step_ended(ip, port)     # pen add (2): however the call ended
            finally:
                self._health_release(device)

    # --- NEXT 343 T8: what the fragile stage may read (module doc) ------------------------------------------------------
    @property
    def tiers_on(self) -> bool:
        """FRAGILE_TIERS_ON is exactly True, read now (the stage's and the pipeline's shadow-mode check)."""
        return tiers_on()

    def light_facts(self, der):
        """The certificate facts of a light read's DER, parsed by the guard's own judge parser (lightjudge.cert_facts) so
        the fragile stage reads no parser itself (review r0 MF-1a). None when there is no DER or it cannot be parsed;
        never raises."""
        try:
            return lightjudge.cert_facts(der) if der else None
        except Exception:  # broad: DER it cannot parse is no cert facts
            return None

    def tier_reads(self) -> dict:
        """The plan's light reads per device (address tuple -> (ip, port, kind) tuples), a fresh copy; {} while tiers are
        off, with no plan, or once the plan is withdrawn."""
        if tiers.FRAGILE_TIERS_ON is not True:
            return {}
        with self._lock:
            if self._tier_plan is None or self._tier_withdrawn:
                return {}
            return {tuple(ips): tuple(tuple(r) for r in reads)
                    for ips, reads in self._tier_reads.items() if type(reads) is tuple}

    def tier_entries(self) -> tuple:
        """The tier nuclei door's own run list (made once per guard; the door checks every path again), or Refused: tiers
        off, the run stopped or its window ended (both before any probe), the auto-fragile hand-off held, the plan
        withdrawn or no plan at all (review r0 MINOR-d: the same gate as the door; each refusal is audited under this
        door's own tool name, TIERNUCLEI, with empty args), or the list's own error."""
        args: list[str] = []
        if tiers.FRAGILE_TIERS_ON is not True:
            self._tier_refuse(args, "fragile tiers are off (shadow mode): no tier list")
        self._still_running(TIERNUCLEI, args)
        with self._lock:
            why = (HANDOFF_REFUSAL if self._handoff else TIER_WITHDRAWN if self._tier_withdrawn else
                   "no light-read plan: a tier list needs the guard's own plan first"
                   if self._light_plan is None or self._tier_plan is None else None)
        if why is not None:
            self._tier_refuse(args, why)
        try:
            made, _dest = self._tier_run_list()
        except Refused as exc:
            self._tier_refuse(args, str(exc))
        return tuple(made)

    def tier_templates(self) -> dict:
        """This run's tier list for run.json and the report (T8 writes it): {"templates": n} once made, else
        {"error": why there is none}."""
        with self._lock:
            if self._tier_templates is not None:
                return {"templates": len(self._tier_templates)}
            return {"error": self._tier_templates_error or TIER_NOT_MADE}

    def _tier_refuse(self, args, reason, cause=None):
        """Audit a refused tier call with its reason, then raise Refused (`cause` itself when it is a
        `QuietRefused`: NEXT 624c1 m1 keeps the quiet gate's type through this audit point)."""
        self._audit({"result": "REFUSED", "tool": TIERNUCLEI, "args": args, "reason": reason})
        raise cause if isinstance(cause, QuietRefused) else Refused(reason) from None

    def _tier_gate(self, ip, port, *, own=False) -> tuple:
        """Under `_lock`: (light device, tier entry, basis, scheme, baseline) of a tier nuclei call on (ip, port), or
        Refused (module doc's order). `own`: the door's own hold is no read in flight (the after-slot vet only)."""
        if self._handoff:
            raise Refused(HANDOFF_REFUSAL)
        if self._tier_withdrawn:
            raise Refused(TIER_WITHDRAWN)
        if self._light_plan is None or self._tier_plan is None:
            raise Refused("no light-read plan: a tier nuclei call needs the guard's own plan first")
        if not lightwire.ipv4_literal(ip) or type(port) is not int or not 1 <= port <= 65535:
            raise Refused("not a tier nuclei call: an IPv4 address and a port")
        self._light_scope(ip)
        device = self._health_device(ip, port)
        # NEXT 624c1 (§5 point 5): the frozen device's addresses, read here; the `is not device` comparison
        # below widens mypy's view of `device` to `Any | None`, and a frozen device's ips cannot change.
        device_ips = device.ips
        if self._tier_index.get(ip) != device.ips:
            raise Refused(f"the plan's entry for {ip} cannot be read")
        if device.ips in self._final_tried:            # r1 MUST-1 (v6 §3 MF9): no step after the final check
            raise Refused(f"{ip}: its device's final check has begun: no further deep step")
        current = self._tier_current(device, ip)
        if current.tier not in tiers.TEMPLATE_TIERS:
            raise Refused(f"{ip}: its device is {current.tier}: no tier nuclei call")
        if current.held is not None or (current.tier == tiers.EMBEDDED and tiers.EMBEDDED_LIVE is not True):
            raise Refused(f"{ip}: embedded checks not switched on yet")
        for x in device.ips:
            self._light_scope(x)
        if any(self._light_first.get(x) is False for x in device.ips):
            raise Refused(f"{ip}: its device's first light read got no answer at all: no tier nuclei call")
        if any(x in self._health_stopped for x in device.ips):
            raise Refused(f"{HEALTH_STOPPED}: {ip}: its device was stopped by a health check")
        entry, basis = self._tier_basis(ip, own=own)
        halt = self._tier_halt(entry)
        if halt is not None:
            raise Refused(halt)
        if port in tiers.NEVER_PORTS or port in device.never:
            raise Refused(f"{ip} {port}: a never-port: no tier nuclei call")
        https = False
        if port in tiers.TLS_THEN_HTTP_PORTS:           # https only where the tls read ended clean (as _health_kind)
            tls = self._light_reads.get((ip, port, tiers.TLS))
            https = type(tls) is lightwire.LightAnswer and tls.error is None
        scheme = "https" if https else "http"
        light = self._light_reads.get((ip, port, tiers.HTTP))
        if self._light_plan.get((ip, port, tiers.HTTP)) is not device or not (
                type(light) is lightwire.LightAnswer and light.error is None and light.answered is True
                and light.scheme == scheme):
            raise Refused(f"{ip} {port}: no clean http(s) light read of this port: no tier nuclei call")
        base = self._baseline.get((ip, port))
        if base is None and self._baseline_skip.get((ip, port)) == SKIPPED_SLOW_BASELINE:
            raise Refused(f"{ip} {port}: {SKIPPED_SLOW_BASELINE}: no tier nuclei call")
        if base is None:
            raise Refused(f"{ip} {port}: no baseline for this port: no tier nuclei call")
        if not _baseline_ok(base) or base.kind != tiers.HTTP or base.https is not https:
            raise Refused(f"{ip} {port}: its baseline record cannot be read: no tier nuclei call")
        self._health_pair_vet(device, ip, port, tiers.HTTP)
        self._quiet_gate(device_ips)                    # NEXT 624c1 (§5 point 5, D2): before the tier health check
        return device, entry, basis, scheme, base

    def _tier_halt(self, entry) -> "str | None":
        """Under `_lock`: the run-wide stop (v6 §3 Ruling 2; v6.1 B4, B5) for the device `entry`, from the guard's own
        records: a final check "stopped answering entirely" or "not checked: internal error" (`_run_halt`, set by
        `_final_keep`), RUN_STOP_DEVICES health-stopped devices (baseline stops included), or a stopped device of the
        same OUI maker string or with a product-pattern id in common. None when no stop applies."""
        if self._run_halt is not None:                  # r1 MINOR-2: O(1), no walk of every FinalRecord under the lock
            return self._run_halt
        if len(self._stopped_devices) >= RUN_STOP_DEVICES:
            return f"run-wide stop: {len(self._stopped_devices)} devices were stopped by a health check"
        mine = set(entry.product_ids)
        for ips, fam in self._stopped_devices.items():
            if ips == entry.ips:
                continue
            maker = fam.get("maker") if type(fam) is dict else None
            patterns = fam.get("patterns") if type(fam) is dict else None
            if type(fam) is not dict or type(patterns) is not tuple:
                return "run-wide stop: a stopped device's record cannot be read"
            if maker is not None and maker == entry.maker:
                return f"run-wide stop: same maker as a stopped device ({maker})"
            same = mine.intersection(patterns)
            if same:
                return f"run-wide stop: same pattern as a stopped device ({', '.join(sorted(same))})"
        return None

    def _tier_run_list(self) -> tuple:
        """(this run's tier list, its private folder), made once per guard on the first tier call: the -omit-raw help
        probe, then tierfilter.build_allowlist into a fresh 0700 folder. A missing nuclei, no -omit-raw line, a probe
        that raised or timed out, or a list error means no tier nuclei this run: recorded once, never retried."""
        with self._tier_init_lock:
            with self._lock:
                made, dest, error = self._tier_templates, self._tier_dest, self._tier_templates_error
            if made is not None:
                return made, dest
            if error is not None:
                raise Refused(error)
            made, dest = None, None
            path = self.tool_paths.get("nuclei")
            if type(path) is not str or not path:
                error = TIER_NO_NUCLEI
            else:
                try:
                    # r1 MINOR-4 + r2 N-a: the pinned config every nuclei call gets, read before the ALLOWED line,
                    # so an env() error leaves no ALLOWED without a start; a write that fails is no probe, a list error.
                    env = self.env("nuclei")
                    self._audit({"result": "ALLOWED", "tool": TIERNUCLEI, "step": "help-probe",
                                 "args": list(TIER_PROBE_ARGS)})
                except Exception:  # broad: any env/audit failure means no tier list, so the tier call is refused
                    error = TIER_LIST_ERROR
                else:
                    try:
                        text, timed_out = tools._probe(path, list(TIER_PROBE_ARGS), subprocess.run, TIER_PROBE_S,
                                                       env=env)
                        shown = type(text) is str and timed_out is False and any(
                            line.lstrip().startswith(OMIT_RAW_LINE) for line in text.splitlines())
                    except Exception:  # broad: any probe failure means no -omit-raw proof, so the tier call is refused
                        shown = False
                    if not shown:
                        error = TIER_NO_OMIT_RAW
                    else:
                        try:
                            home = self.ctx.run_dir.resolve() / PINNED_CONFIG_DIR
                            private_mkdir(home, exist_ok=True)
                            os.chmod(home, 0o700)
                            dest = home / TIER_DIR
                            os.mkdir(dest, 0o700)       # D.1: fresh, ours: a folder already there is a list error
                            os.chmod(dest, 0o700)
                            made = tierfilter.build_allowlist(TIER_LIST, TIER_NOTES, self.ctx.templates_dir, dest)
                            if type(made) is not tuple or not made or any(
                                    type(e) is not tierfilter.TierTemplate for e in made):
                                raise tierfilter.TierListError("not a tier list")
                        except Exception:  # broad: any list-build failure means no tier list, so the tier call is refused
                            made, dest, error = None, None, TIER_LIST_ERROR
            with self._lock:
                self._tier_templates, self._tier_dest, self._tier_templates_error = made, dest, error
            if error is not None:
                self._audit({"result": "TIERLIST", "tool": TIERNUCLEI, "args": [], "reason": error})
                raise Refused(error)
            self._exclusion_list()          # r1 N6: made/checked in the run list, never after the door's health check
            self._audit({"result": "TIERLIST", "tool": TIERNUCLEI, "args": [],
                         "templates": len(cast(tuple, made))})      # no error above means the list was made
            return made, dest

    def _tier_pick(self, names, templates, dest, basis) -> tuple:
        """D.3, per path (Q6: one refused path refuses the whole call, the reason naming it): the exact string is a path
        of this run's list, its copy hashes as listed, and tiers.entry_allowed with the guard's own basis is True."""
        if self._exclusion_stats is None:               # r2 N-d: the list was never made this run: fail closed
            raise Refused("the outside-fetch list is not made")
        listed = {e.path: e for e in templates}
        excluded = self.excluded_templates()            # r1 MINOR-3: the outside-fetch list, on the entry's own basis
        tier, maker, product_ids, earned = basis
        chosen = []
        for name in names:
            entry = listed.get(name)
            if entry is None:
                raise Refused(f"{name!r}: not on this run's tier list")
            if entry.path in excluded:
                raise Refused(f"{name}: on this run's nuclei exclusion list")
            if tierfilter.vet(entry, dest) is not True:
                raise Refused(f"{name!r}: its run copy changed or cannot be read")
            try:
                allowed = tiers.entry_allowed(entry, tier, maker, product_ids, earned=earned)
            except Exception:  # broad: an entry_allowed error is not allowed, so the path is refused
                allowed = False
            if allowed is not True:
                raise Refused(f"{name!r}: not allowed for this device ({tier}, maker {maker!r})")
            chosen.append(entry)
        return tuple(chosen)

    def _tier_argv(self, ip, port, scheme, entries, dest, out) -> list:
        """The tier call's argv, the guard's own (v6 §2.4): one -u, the vetted copies, its own results file, the
        grammar's forced flags, the outside-fetch list, and the tier flags. Never -H, -sni, -stats, -as, -irr."""
        rl = nuclei_rl(self._start)                 # NEXT 624a: start values, so a cut never turns into a tier refusal
        if type(rl) is not int or rl < 1:
            raise Refused("nuclei's rate limit cannot be read: no tier nuclei call")
        copies = [x for e in entries for x in ("-t", str(Path(dest) / e.path))]
        return ["-u", f"{scheme}://{ip}:{port}", *copies, "-jle", str(out), *GRAMMARS["nuclei"].forced,
                "-et", self._exclusion_list(), "-dr", "-rl", str(min(TIER_RPS, rl)), "-c", "1", "-mhe", "2",
                "-pt", "http", "-timeout", "5", "-retries", "0"]

    def _tier_vet(self, tc, tool="nuclei") -> tuple:
        """`_call`'s vet of the door's own call (pen Q3, add (1)), before the slot and again after it, in place of the
        grammar and #10: the argv is exactly the one the guard builds from the call's fields; the gates hold again
        for the very ip the basis was read for, with the same device, basis and scheme; the device is held by this
        call; its check passed, is the guard's last of (ip, port), at most CHECK_MAX_AGE_S old and made after the
        device's last deep step ended; every copy hashes as listed and is still allowed. (final, targets, names)."""
        if tool != "nuclei" or type(tc) is not TierCall:
            raise Refused("not the tier door's own nuclei call")
        if tiers.FRAGILE_TIERS_ON is not True:
            raise Refused("fragile tiers are off (shadow mode): no tier nuclei call")
        entries = tc.entries
        if type(entries) is not tuple or not 1 <= len(entries) <= TIER_MAX_TEMPLATES or len(
                {getattr(e, "path", None) for e in entries}) != len(entries):
            raise Refused("the tier call's templates cannot be read")
        with self._lock:
            listed, dest = self._tier_templates, self._tier_dest
        if listed is None or dest is None or tc.dest != dest or any(e not in listed for e in entries):
            raise Refused("the tier call's templates are not this run's list")
        run = self.ctx.run_dir.resolve()
        if type(tc.out) is not type(run) or tc.out.parent != run or not re.fullmatch(
                rf"nuclei-tier-{re.escape(str(tc.ip))}-{re.escape(str(tc.port))}-[1-9][0-9]*\.jsonl", tc.out.name):
            raise Refused("the tier call's results file is not the guard's own")
        if tuple(self._tier_argv(tc.ip, tc.port, tc.scheme, entries, dest, tc.out)) != tc.argv:
            raise Refused("the tier call's argv is not the guard's own")
        excluded = self.excluded_templates()            # r1 MINOR-3: the -et belt, on the copy's own relative path
        for e in entries:
            if e.path in excluded:
                raise Refused(f"{e.path}: on this run's nuclei exclusion list")
            if tierfilter.vet(e, dest) is not True:
                raise Refused(f"{e.path!r}: its run copy changed or cannot be read")
        with self._lock:
            device, _, basis, scheme, _ = self._tier_gate(tc.ip, tc.port, own=True)
            if tc.ips != device.ips or not set(tc.ips) <= self._light_busy:
                raise Refused(f"{tc.ip}: the tier call's device is not the one it holds")
            if basis != tc.basis:
                raise Refused(f"{tc.ip}: its tier basis changed: no tier nuclei call")
            if scheme != tc.scheme:
                raise Refused(f"{tc.ip} {tc.port}: its scheme changed: no tier nuclei call")
            last = self._health_last.get((tc.ip, tc.port))
            end = self._deep_end.get(device.ips)
            age = _light_now() - tc.check_at if _is_seconds(tc.check_at) else None
            if not (type(last) is tuple and len(last) == 3 and last[0] == tc.check_at
                    and last[1] == healthjudge.PASS and age is not None and 0 <= age <= healthjudge.CHECK_MAX_AGE_S
                    and (end is None or (_is_seconds(end) and tc.check_at > end))):
                raise Refused(f"{tc.ip} {tc.port}: its check before the call is not a passed check of the guard's, at "
                              f"most {healthjudge.CHECK_MAX_AGE_S} s old, made after its last deep step")
            tier, maker, product_ids, earned = basis
            for e in entries:
                try:
                    allowed = tiers.entry_allowed(e, tier, maker, product_ids, earned=earned)
                except Exception:  # broad: an entry_allowed error is not allowed, so the tier call is refused
                    allowed = False
                if allowed is not True:
                    raise Refused(f"{e.path!r}: not allowed for this device ({tier}, maker {maker!r})")
        with self._self_fix_lock:                   # NEXT 624a: a vetted call of this run named the address
            self._named_ips.add(tc.ip)
        return list(tc.argv), [f"{tc.scheme}://{tc.ip}:{tc.port}"], ()

    def _deep_step_ended(self, ip, port) -> None:
        """T7b's call when a tier deep step on (ip, port) ended (in T5 only tests call it): the device's deep-probed
        ports and its last step's end, which final_check reads. Refused (audited) off the plan."""
        try:
            with self._lock:
                if not lightwire.ipv4_literal(ip) or type(port) is not int or not 1 <= port <= 65535:
                    raise Refused("not a deep step: an IPv4 address and a port")
                if self._light_plan is None:
                    raise Refused("no light-read plan")
                device = self._health_device(ip, port)
                self._deep_ports.setdefault(device.ips, set()).add((ip, port))
                self._deep_end[device.ips] = _light_now()
        except Refused as exc:
            self._audit({"result": "REFUSED", "tool": HEALTH, "args": [_arg(ip), _arg(port)], "step": "deep-ended",
                         "reason": str(exc)})
            raise

    def _health_on(self, args: list) -> None:
        """Refuse (audited) any health check while fragile tiers are off (shadow mode); returns nothing when they are on."""
        if tiers.FRAGILE_TIERS_ON is not True:
            self._audit({"result": "REFUSED", "tool": HEALTH, "args": args,
                         "reason": "fragile tiers are off (shadow mode): no health check"})
            raise Refused("fragile tiers are off (shadow mode): no health check")

    def _health_refused(self, args: list, exc: Refused):
        """Audit a refused health check, then raise Stopped if the run was stopped, else Refused with the same reason."""
        self._audit({"result": "REFUSED", "tool": HEALTH, "args": args, "reason": str(exc)})
        if isinstance(exc, _HvStopped):
            raise Stopped("run was stopped") from None
        raise Refused(str(exc)) from None

    def _health_release(self, device) -> None:
        with self._lock:
            self._light_busy.difference_update(device.ips)
            now = _light_now()
            for x in device.ips:
                self._light_last[x] = now

    def _last_end(self, device):
        ends = [self._light_last[x] for x in device.ips if x in self._light_last]
        return max(ends) if ends else None

    def _health_gate(self, ip, port):
        """Under `_lock`: the device a health door may reach (port None: final_check, by address), or Refused."""
        final = port is None
        if self._handoff:
            raise Refused(HANDOFF_REFUSAL)
        if self._tier_withdrawn:
            raise Refused(TIER_WITHDRAWN)
        if not lightwire.ipv4_literal(ip) or not final and (type(port) is not int or not 1 <= port <= 65535):
            raise Refused("not a health check: an IPv4 address and a port")
        self._light_scope(ip)
        if self._light_plan is None:
            raise Refused("no light-read plan: a health check needs the guard's own plan first")
        device = self._health_device(ip, port)
        current = self._tier_current(device, ip)
        self._health_tier_check(current, ip, final)       # A.5: a device capped after its deep step keeps its final check
        for x in device.ips:
            self._light_scope(x)
        if any(self._light_first.get(x) is False for x in device.ips):
            raise Refused(f"{ip}: its device's first light read got no answer at all, so it gets no health check")
        if not final and any(x in self._health_stopped for x in device.ips):
            raise Refused(f"{HEALTH_STOPPED}: {ip}: its device was stopped by a health check")
        self._health_halt_check(current, final)            # T11 lane r1 (safety final MINOR-2)
        if self._light_busy.intersection(device.ips):
            raise Refused(f"{ip}: a read or check of its device is in flight")
        if not final and (port in tiers.NEVER_PORTS or port in device.never):
            raise Refused(f"{ip} {port}: a never-port, never checked")
        if not final and not self._light_done(device.ips):
            raise Refused(f"{ip}: light reads not finished: no health check yet")     # Q3
        return device

    def _health_tier_check(self, current, ip, final) -> None:
        """Under `_lock`: refuse a non-final health check for leave_alone, embedded, or truly_fragile devices."""
        if final:
            return
        if current.tier == tiers.LEAVE_ALONE:
            raise Refused(f"{ip}: its device is leave_alone")
        if current.held is not None or (current.tier == tiers.EMBEDDED and tiers.EMBEDDED_LIVE is not True):
            raise Refused(f"{ip}: embedded checks not switched on yet")         # A.4
        if current.tier == tiers.TRULY_FRAGILE:
            raise Refused(f"{ip}: its device is truly_fragile: light reads only")

    def _health_halt_check(self, current, final) -> None:
        """Under `_lock`: after a run-wide stop, no new baseline or health check starts; owed final checks still run."""
        if not final:
            halt = self._tier_halt(current)
            if halt is not None:
                raise Refused(halt)

    def _health_device(self, ip, port):
        """Under `_lock`: the one readable LightDevice the plan holds for (ip, port) under any read kind (port None:
        for any planned read of ip), or Refused."""
        try:
            if port is None:                        # NEXT 460: the device's own planned reads, never a walk of the plan
                ips = self._tier_index.get(ip)
                reads = self._tier_reads.get(ips) if ips is not None else ()
                keys = [k for k in reads if type(k) is tuple and len(k) == 3 and k[0] == ip] if type(reads) is tuple \
                    else None
                found = [self._light_plan.get(k) for k in keys] if keys is not None else None
            else:
                found = [d for d in (self._light_plan.get((ip, port, k)) for k in tiers.READ_KINDS) if d is not None]
        except Exception:  # broad: an unreadable light-read plan refuses the check (an audited Refused)
            raise Refused("the light-read plan cannot be read") from None
        where = ip if port is None else f"{ip} {port}"
        if found is None:                       # 460: an index entry with no read tuple; a read the plan lacks is a
            raise Refused(f"the plan's entry for {where} cannot be read")   # None in `found`, refused just below
        if not found:
            raise Refused(f"not a planned port: {where}" if port is not None else f"not a planned address: {ip}")
        device = found[0]
        if any(d is not device for d in found) or not _light_device_ok(device) or ip not in device.ips \
                or (port is None and device.ips != ips):           # 460: the index and the plan name one device
            raise Refused(f"the plan's entry for {where} cannot be read")
        if port is not None and any(self._light_plan.get((ip, port, k)) is device and (ip, port, k) not in device.reads
                                    for k in tiers.READ_KINDS):
            raise Refused(f"the plan's entry for {where} cannot be read")
        return device

    def _health_kind(self, device, ip, port) -> tuple:
        """Under `_lock`: the (kind, https) pair of the port's checks, from the guard's own plan and light reads (module
        doc), never the caller's; Refused unless that kind's light read ended clean ("skipped: no baseline" recorded)."""
        plan = self._light_plan
        kind = next(k for k in (tiers.HTTP, tiers.TLS, tiers.SSH)
                    if plan.get((ip, port, k)) is device)     # type: ignore[union-attr]  # the light door refuses with no plan
        https = False
        if kind == tiers.HTTP and port in tiers.TLS_THEN_HTTP_PORTS:
            tls = self._light_reads.get((ip, port, tiers.TLS))
            https = type(tls) is lightwire.LightAnswer and tls.error is None
        self._health_pair_vet(device, ip, port, kind)
        light = self._light_reads.get((ip, port, kind))
        if light is None:
            raise Refused(f"{ip} {port}: no light read of this port yet ({kind})")
        want = ("https" if https else "http") if kind == tiers.HTTP else None
        if not (type(light) is lightwire.LightAnswer and light.error is None and light.answered is True
                and light.scheme == want):
            self._baseline_skip[(ip, port)] = SKIPPED_NO_BASELINE
            raise Refused(f"{ip} {port}: {SKIPPED_NO_BASELINE} (its {kind} light read did not end clean)")
        return kind, https

    def _health_pair_vet(self, device, ip, port, kind) -> None:
        """Refuse a port/kind pair not on the guard's read table, and a tls read when the pinned TLS context is unavailable."""
        if not tiers.table_allows(port, kind, device.ssh_named):
            raise Refused(f"{port} {kind}: not on the guard's read table")
        if kind == tiers.TLS or (kind == tiers.HTTP and port in tiers.TLS_THEN_HTTP_PORTS):
            if not lightwire.tls_ready():
                raise Refused(f"{ip} {port}: the tls kind is disabled (the pinned context could not be built)")

    def _health_gap(self, last) -> None:
        if last is not None:
            gap = last + LIGHT_GAP_S - _light_now()
            if gap > 0:
                _light_wait(self._light_halt, gap)

    def _health_wire(self, ip, port, kind, https, args, step, sample=None, cap=None) -> tuple:
        """One check on the wire: (CheckAnswer, stopped, window ended). Its wall: WALL_S, capped by the window and by
        `cap` (the final check's wall). A Stop or the window's end before it: Stopped / WindowEnded, nothing sent."""
        left = self._still_running(HEALTH, args)
        self._audit({"result": "ALLOWED", "tool": HEALTH, "args": args, "step": step, "sample": sample, "ip": ip,
                     "port": port, "kind": kind,
                     "scheme": ("https" if https else "http") if kind == tiers.HTTP else None})
        wall = lightwire.WALL_S if left is None else max(0.0, min(lightwire.WALL_S, left))
        if cap is not None:
            wall = max(0.0, min(wall, cap))
        try:
            answer = lightwire.check(ip, port, kind, https=https, wall_s=wall, register=self._light_register,
                                     unregister=self._light_unregister)
        except Exception:  # broad: any check failure is a failed check (ok=False), never a raise mid-scan
            answer = None
        if type(answer) is not lightwire.CheckAnswer:
            answer = lightwire.CheckAnswer(kind=kind, ok=False, error="error")
        with self._lock:
            stopped = self.stopped
        ended = not stopped and (left_s := self.window_left()) is not None and left_s <= 0
        if stopped or ended:
            answer = replace(answer, ok=False, error="stopped")
        return answer, stopped, ended

    def _health_result(self, args, ip, port, step, answer, stopped, ended, sample=None, **extra) -> None:
        """The RESULT line of one check; then Stopped / WindowEnded when either came during it."""
        self._audit({"result": "RESULT", "tool": HEALTH, "args": args, "step": step, "sample": sample, "ip": ip,
                     "port": port, "kind": answer.kind, "ok": answer.ok, "error": answer.error,
                     "seconds": answer.seconds, "bytes_read": answer.bytes_read, "writes": answer.writes, **extra})
        if stopped:
            raise Stopped("run was stopped")
        if ended:
            raise WindowEnded(WINDOW_ENDED)

    def _judge(self, base, answer) -> tuple:
        """(verdict, judged): healthjudge's verdict, or (FAILED, False) when it raised or gave no verdict (I8)."""
        try:
            verdict = healthjudge.verdict(base, answer)
            if type(verdict) is str and verdict in healthjudge.VERDICTS:
                return verdict, True
        except Exception:  # broad: a verdict that raises or is unknown is FAILED: the cautious reading
            pass
        return healthjudge.FAILED, False

    def _health_stop_record(self, device, ip, port, reason, base, seconds, now) -> dict:
        """Under `_lock`, before any audit line (r1 S1): every device address joins the grow-only stopped set, the
        first record kept. Returns this stop's record for its STOPPED line."""
        record = {"reason": reason, "ip": ip, "port": port, "baseline": base, "seconds": seconds, "seen": now}
        for x in device.ips:
            self._health_stopped.add(x)
            self._health_why.setdefault(x, record)
        try:                                        # T7b: the run-wide stop counts devices and reads their family
            cur = self._tier_plan.get(device.ips) if self._tier_plan is not None else None
            family = ({"maker": cur.maker, "patterns": tuple(cur.product_ids)} if type(cur) is TierDevice
                      else {"maker": None, "patterns": ()})
        except Exception:  # broad: an unreadable family record only loses the run-wide match; the stop stands
            family = {"maker": None, "patterns": ()}
        self._stopped_devices.setdefault(device.ips, family)
        return record

    def _health_stop_audit(self, args, device, record) -> None:
        self._audit({"result": "STOPPED", "tool": HEALTH, "args": args, "device": list(device.ips), **record})

    def _baseline_fail(self, device, ip, port, seconds, now) -> dict:
        """A failed baseline (pen NEW 2): "skipped: no baseline" for the port and the device's stop "stopped answering
        at baseline", both recorded under `_lock` before any audit line (r1 S1). Returns the stop's record."""
        with self._lock:
            self._baseline_skip[(ip, port)] = SKIPPED_NO_BASELINE
            return self._health_stop_record(device, ip, port, STOPPED_AT_BASELINE, None, seconds, now)

    def _final_from(self, device):
        """Under `_lock`: the time the final check's 10 s count from, the later of the device's last deep step's end and
        its health stop (spec §3 "after its last step or its stop"). A time it cannot read counts as now (the full
        wait: fail closed)."""
        now = _light_now()
        end = self._deep_end.get(device.ips)
        ends = [end if _is_seconds(end) else now]
        for x in device.ips:
            why = self._health_why.get(x)
            if why is not None:
                seen = why.get("seen") if type(why) is dict else None
                ends.append(seen if _is_seconds(seen) else now)
        return max(ends)

    def _baseline_run(self, ip, port, device, kind, https, last, args):
        samples, record = [], None
        for n in range(1, healthjudge.BASELINE_SAMPLES + 1):
            self._health_gap(last)
            answer, stopped, ended = self._health_wire(ip, port, kind, https, args, "baseline", sample=n)
            last = _light_now()
            try:
                clean = healthjudge.clean_seconds(answer)
            except Exception:  # broad: unreadable seconds fail the baseline, so the port is skipped (stop)
                clean = None
            if not (stopped or ended) and not _is_seconds(clean):
                record = self._baseline_fail(device, ip, port, answer.seconds, last)   # before its RESULT line (r1 S1)
            self._health_result(args, ip, port, "baseline", answer, stopped, ended, sample=n)
            samples.append(answer)
            if not _is_seconds(clean):
                break                                   # one failed sample is enough: no second connection
        try:
            seconds = healthjudge.baseline(samples)
        except Exception:  # broad: a baseline judge that raises makes no baseline: skipped, never a pass
            seconds = None
        scheme = ("https" if https else "http") if kind == tiers.HTTP else None
        if record is not None or not _is_seconds(seconds):   # a failed sample: no baseline, whatever the judge says
            if record is None:
                record = self._baseline_fail(device, ip, port, samples[-1].seconds, last)   # before the BASELINE line
            self._audit({"result": "BASELINE", "tool": HEALTH, "args": args, "ip": ip, "port": port, "kind": kind,
                         "scheme": scheme, "baseline": None, "reason": SKIPPED_NO_BASELINE})
            self._health_stop_audit(args, device, record)
            return None
        with self._lock:
            pinged = ip in self._ping_base
        if not pinged:
            self._health_gap(last)
            answered = self._health_ping(ip) == healthjudge.ANSWERED
            with self._lock:
                self._ping_base.setdefault(ip, answered)
        wall = lightwire.HANDSHAKE_S if kind == tiers.TLS else lightwire.WALL_S     # B6: the check's own wall
        try:
            cut = healthjudge.slow_cutoff(wall)
        except Exception:  # broad: a cut-off that cannot be read counts as slow: skipped, fail closed
            cut = None
        if not _is_seconds(cut) or seconds >= cut:      # fail closed: a cut-off it cannot read is slow
            with self._lock:
                self._baseline_skip[(ip, port)] = SKIPPED_SLOW_BASELINE
                ping = self._ping_base.get(ip)
            self._audit({"result": "BASELINE", "tool": HEALTH, "args": args, "ip": ip, "port": port, "kind": kind,
                         "scheme": scheme, "baseline": seconds, "reason": SKIPPED_SLOW_BASELINE,
                         "ping": healthjudge.ANSWERED if ping is True else healthjudge.LOST})
            return None
        record = HealthBaseline(kind=kind, https=https, seconds=seconds, samples=tuple(a.seconds for a in samples))
        with self._lock:
            self._baseline[(ip, port)] = record
            ping = self._ping_base.get(ip)
        self._audit({"result": "BASELINE", "tool": HEALTH, "args": args, "ip": ip, "port": port, "kind": kind,
                     "scheme": scheme, "baseline": seconds,
                     "ping": healthjudge.ANSWERED if ping is True else healthjudge.LOST})
        return record

    def _health_ping(self, ip, wall_s=None) -> str:
        """One `ping -c 1 -W 1 -n ip` through the guard's own call (its grammar, audit, slot): ANSWERED on exit 0, LOST
        otherwise (no reply, refused, timed out); NOT_CHECKED when the wall cut it. Stopped / WindowEnded propagate, and
        are raised for any other error once the run is over (`_run_over`, under `_lock`): never a "lost" ping (r4 N1)."""
        timeout = HEALTH_PING_TIMEOUT_S if wall_s is None else min(HEALTH_PING_TIMEOUT_S, wall_s)
        try:
            rc = self._call("ping", [*HEALTH_PING_ARGS, ip], HEALTH_PING_LOG, timeout, wall_s=wall_s)
        except Stopped:
            raise
        except _WallReached:
            return healthjudge.NOT_CHECKED
        except subprocess.TimeoutExpired:
            walled = wall_s is not None and wall_s < HEALTH_PING_TIMEOUT_S
            return healthjudge.NOT_CHECKED if walled else healthjudge.LOST
        except Exception as exc:  # broad: an unexpected ping error: a Stopped is re-raised once the run is over, else the ping counts lost (fail closed)
            with self._lock:
                over = self._run_over()
            if over is not None:
                raise over from exc                     # r4 N1: a Stop line's write failed; the ping was never sent
            return healthjudge.LOST
        return healthjudge.ANSWERED if type(rc) is int and rc == 0 else healthjudge.LOST

    def _final_run(self, ip, device, todo, bases, ping_base, end, last, args) -> "FinalRecord":
        wait = end + healthjudge.FINAL_DELAY_S - _light_now()
        if wait > 0:
            _light_wait(self._light_halt, wait)
        self._still_running(HEALTH, args)               # a Stop or the window's end during the wait: no check
        wall_end = _light_now() + healthjudge.FINAL_WALL_S
        results: dict = {}
        ping = None
        try:
            ping = self._final_checks(ip, device, todo, bases, last, wall_end, ping_base, results, args)
        except (Stopped, WindowEnded):
            raise                                       # the run is over, not the device: no record
        except Exception as exc:  # broad: an unexpected final-check error keeps the record (lost), then always re-raises (the run-over error if the run ended)
            _, over = self._final_keep(device, todo, results, ping, cut=True)   # r1 S1 [J]: not done is lost, kept
            if over is not None:
                raise over from exc                     # r2 S1: unless the run is over (a Stop line's write failed)
            raise
        record, over = self._final_keep(device, todo, results, ping)
        if over is not None:
            raise over                                  # r2 S1: the run ended during the checks: no record, no FINAL line
        self._audit({"result": "FINAL", "tool": HEALTH, "args": args, "device": list(device.ips),
                     "verdict": record.verdict, "ports": [[x, p, r] for (x, p), r in record.ports], "ping": record.ping})
        return record

    def _final_keep(self, device, todo, results, ping, cut=False) -> tuple:
        """(the device's FinalRecord, None), the record kept under `_lock` (before its FINAL line): every deep-probed
        port and the ping not done is "not checked: internal error" (lost); the verdict fails closed to "stopped
        answering entirely", and is "not checked: internal error" when an error cut the check (`cut`, T7b B4: the
        run-wide stop counts it as stopped answering entirely). Once the run is over (`_run_over`, read under the same lock) nothing is kept: (record, the Stopped /
        WindowEnded to raise) (r2 S1)."""
        ports = tuple((k, results.get(k, healthjudge.NOT_CHECKED_ERROR)) for k in todo)
        ping = healthjudge.NOT_CHECKED_ERROR if ping is None else ping
        try:
            verdict = healthjudge.final_verdict(dict(ports), ping)
            if type(verdict) is not str or verdict not in (healthjudge.ANSWERING, healthjudge.ENTIRELY):
                verdict = healthjudge.ENTIRELY
        except Exception:  # broad: a final verdict that raises is ENTIRELY, the cautious reading
            verdict = healthjudge.ENTIRELY                # fail closed: the cautious reading
        if cut is True:
            verdict = healthjudge.NOT_CHECKED_ERROR       # B4: never "the device stopped answering"
        record = FinalRecord(verdict=verdict, ports=ports, ping=ping)
        with self._lock:
            over = self._run_over()
            if over is None:
                self._final[device.ips] = record
                if record.verdict != healthjudge.ANSWERING and self._run_halt is None:
                    self._run_halt = RUN_HALT_SILENT        # r1 MINOR-2: every later gate reads this, never the records
        return record, over

    def _run_over(self):
        """Under `_lock`: the Stopped / WindowEnded (returned, not raised) of a run that is over, else None. A window
        whose seconds left cannot be read counts as ended (fail closed)."""
        if self.stopped:
            return Stopped("run was stopped")
        try:
            left = self.window_left()
            ended = left is not None and not (type(left) in (int, float) and left > 0)
        except Exception:  # broad: a window that cannot be read counts as ended (fail closed)
            ended = True
        return WindowEnded(WINDOW_ENDED) if ended else None

    def _final_checks(self, ip, device, todo, bases, last, wall_end, ping_base, results, args) -> str:
        """The final check's port checks (into `results`, each before its RESULT line) and its ping's result."""
        for x, p in todo:
            base = bases.get((x, p))
            if not _baseline_ok(base) or p in tiers.NEVER_PORTS or p in device.never:
                results[(x, p)] = healthjudge.FAILED      # never checked without its own baseline: counts as lost
                continue
            if not self._final_gap(last, wall_end):
                results[(x, p)] = healthjudge.NOT_CHECKED
                continue
            answer, stopped, ended = self._health_wire(x, p, base.kind, base.https, args, "final",
                                                       cap=wall_end - _light_now())
            last = _light_now()
            if stopped or ended:
                self._health_result(args, x, p, "final", answer, stopped, ended)
            verdict, _ = self._judge(base.seconds, answer)
            results[(x, p)] = verdict
            self._health_result(args, x, p, "final", answer, False, False, verdict=verdict, baseline=base.seconds)
        if ping_base is not True:                       # False: no answer at baseline; else never pinged there (N5)
            return healthjudge.PING_NOT_SENT if ping_base is False else healthjudge.PING_NO_BASELINE
        if not self._final_gap(last, wall_end):
            return healthjudge.NOT_CHECKED
        return self._health_ping(ip, wall_s=wall_end - _light_now())

    def _final_gap(self, last, wall_end) -> bool:
        """Wait out the gap before the next final-check request; False (no wait) when it would end at or past the wall,
        or the wall has passed."""
        gap = 0.0 if last is None else last + LIGHT_GAP_S - _light_now()
        if _light_now() + max(gap, 0.0) >= wall_end:
            return False
        if gap > 0:
            _light_wait(self._light_halt, gap)
        return _light_now() < wall_end

    def _audit_allowed(self, tool: str, final: list[str], targets: list[str],
                       names: tuple[str, ...], slot: Slot | None = None,
                       exclusive: bool = False) -> None:
        # a call that names a host says which one, next to the address it was pinned to; a range
        # call's line keeps the keys it has always had. A call that ran says which slot it had,
        # and a call that held every slot of its family says so.
        """Write the audit line for an allowed call: tool, final args, targets, and any host names, slot or exclusive flag."""
        extra: dict[str, object] = {"names": list(names)} if names else {}
        if slot is not None:
            extra |= {"slot": slot.index, "concurrent": slot.concurrent}
        if exclusive:
            extra |= {"exclusive": True}
        self._audit({"result": "ALLOWED", "tool": tool, "args": final, "targets": targets,
                     **extra})

    def vet_siem(self, args: list[str]) -> list[str]:
        """The SIEM ssh call, `[destination, *script_args]`, vetted and audited like `vet`: the
        whole argv to run, or Refused (audited, with the reason) for a destination that is not this
        site's siem.host, any ssh option the caller tried to give, or a script argument the grammar
        does not take. The audit line holds the argv and the destination, never the password: the
        askpass helper reads that from its file at ssh's request (scanengine/wazuh.py). Like `call`,
        it refuses after a Stop (Stopped) or once the approved window has ended (WindowEnded)."""
        with self._lock:
            stopped = self.stopped
        if stopped:
            self._audit({"result": "REFUSED", "tool": SIEM_SSH, "args": list(args),
                         "reason": "run was stopped"})
            raise Stopped("run was stopped")
        left = self.window_left()
        if left is not None and left <= 0:
            self._audit({"result": "REFUSED", "tool": SIEM_SSH, "args": list(args),
                         "reason": WINDOW_ENDED})
            raise WindowEnded(WINDOW_ENDED)
        try:
            if self._handoff:
                raise Refused(HANDOFF_REFUSAL)
            final, targets = vet_siem_ssh(list(args), self.siem_host)
        except Refused as exc:
            self._audit({"result": "REFUSED", "tool": SIEM_SSH, "args": list(args),
                         "reason": str(exc)})
            raise
        self._audit({"result": "ALLOWED", "tool": SIEM_SSH, "args": final, "targets": targets})
        return [SSH, *final]

    # --- NEXT 624a: the slow-down doors (self-fixing scans §4.5-4.6, §5) --------------------------------------------
    # The classifier (624c1/c2) is the only caller; nothing in production calls these yet. Each takes a family or an
    # address and a signal, never a number, and lowers the current values; a call past its limit changes nothing and
    # is still audited, so a third signal is never an error at the classifier.

    def current_intensity(self) -> Intensity:
        """The values the run may use now: the start values less every cut the doors applied. The injected numbers and
        §6's time-budget judgement read this; the tier door, the Budget and every pre-run estimate keep `_start`."""
        return self._current

    def slow_family(self, family: str, signal: str) -> dict[str, list[int]]:
        """§4.6: halve this family's scan-wide and per-device keys, at most twice per family and never below the floors
        (the scan-wide key keeps `slots_of` unchanged). Returns the keys that moved as {key: [from, to]}, {} past the
        limit. Refused (audited) for a family or signal the doors do not act on."""
        if type(family) is not str or family not in CUT_FAMILIES or type(signal) is not str \
                or signal not in NETWORK_SIGNALS:
            self._audit({"result": "REFUSED", "tool": SELF_FIX, "reason": DOOR_FAMILY_REFUSAL})
            raise Refused(DOOR_FAMILY_REFUSAL)
        with self._self_fix_lock:
            keys = FAMILY_KEYS[family]
            before = {key: getattr(self._current, key) for key in keys}
            if self._family_cuts[family] < 2:
                self._family_cuts[family] += 1
                floors = self._family_floors(family)
                # the floor, never above the value it came from: a start value under 1 (only hand-built code can make
                # one) never rises to the floor's 1 (nit 4). Explicit keywords, never `**`: the AST pin that keeps a
                # Scope.auto_fragile write out of every build reads a `replace(self._current, **kw)` as one (finding 1).
                to = {key: min(before[key], max(floors[key], before[key] // 2)) for key in keys}
                if family == "web":
                    self._current = replace(self._current, web_rps=to["web_rps"],
                                            web_device_rps=to["web_device_rps"])
                else:
                    self._current = replace(self._current, port_rate=to["port_rate"],
                                            port_device_rate=to["port_device_rate"])
            after = {key: getattr(self._current, key) for key in keys}
        self._audit({"result": "SELF-FIX", "tool": SELF_FIX, "action": "slowed", "signal": signal,
                     "family": family, "from": before, "to": after})
        return {key: [before[key], after[key]] for key in keys if after[key] != before[key]}

    def slow_host(self, ip: str, signal: str) -> dict[str, list[int]]:
        """§4.5: halve the injected -rl/-c, -rl/-t and --max-rate of calls that name exactly this one address, at most
        twice, floor 1. Returns {"cuts": [from, to]}, {} past the limit. Refused (audited) for a signal the doors do
        not act on, or an address that is not a canonical IPv4 this run's scope allows and a vetted call named."""
        if type(signal) is not str or signal not in NETWORK_SIGNALS:
            self._audit({"result": "REFUSED", "tool": SELF_FIX, "reason": DOOR_HOST_REFUSAL})
            raise Refused(DOOR_HOST_REFUSAL)
        if type(ip) is not str or parse_ipv4(ip) is None or str(parse_ipv4(ip)) != ip \
                or not self.ctx.scope.allows(ip):
            self._audit({"result": "REFUSED", "tool": SELF_FIX, "reason": DOOR_HOST_REFUSAL})
            raise Refused(DOOR_HOST_REFUSAL)
        with self._self_fix_lock:
            if ip not in self._named_ips:
                named = False
            else:
                named, before = True, self._host_cuts.get(ip, 0)
                if before < 2:
                    self._host_cuts[ip] = after = before + 1
                else:
                    after = before
        if not named:
            self._audit({"result": "REFUSED", "tool": SELF_FIX, "reason": DOOR_HOST_REFUSAL})
            raise Refused(DOOR_HOST_REFUSAL)
        self._audit({"result": "SELF-FIX", "tool": SELF_FIX, "action": "host_slowed", "signal": signal,
                     "ip": ip, "from": {"cuts": before}, "to": {"cuts": after}})
        return {} if after == before else {"cuts": [before, after]}

    def quiet(self, ip: str, signal: str) -> bool:
        """§4.5: add `ip` to the grow-only quiet set. True when this call added it, False when it was already quiet
        (still audited). Refused (audited) for a signal the doors do not act on, or an address that is not a
        canonical IPv4 this run's scope allows and a vetted call named. The five quiet gates of §5 read this set
        (624c1); nothing in production calls this door yet (the classifier, 624c2, is its caller)."""
        if type(signal) is not str or signal not in QUIET_SIGNALS:
            self._audit({"result": "REFUSED", "tool": SELF_FIX, "reason": DOOR_HOST_REFUSAL})
            raise Refused(DOOR_HOST_REFUSAL)
        if type(ip) is not str or parse_ipv4(ip) is None or str(parse_ipv4(ip)) != ip \
                or not self.ctx.scope.allows(ip):
            self._audit({"result": "REFUSED", "tool": SELF_FIX, "reason": DOOR_HOST_REFUSAL})
            raise Refused(DOOR_HOST_REFUSAL)
        with self._self_fix_lock:
            if ip not in self._named_ips:
                named = False
            else:
                named, new = True, ip not in self._quiet
                self._quiet.add(ip)
        if not named:
            self._audit({"result": "REFUSED", "tool": SELF_FIX, "reason": DOOR_HOST_REFUSAL})
            raise Refused(DOOR_HOST_REFUSAL)
        self.audit_self_fix({"action": "quiet", "signal": signal, "ip": ip})
        return new

    def quiet_set(self) -> frozenset[str]:
        """§4.5: a snapshot of the grow-only quiet set. Every filtered stage reads this before it builds each call
        and leaves these addresses out, and the five quiet gates of §5 read it (through `_quiet_gate`) before a call
        goes out; the set only grows, so a snapshot can only ever be stale in one direction."""
        with self._self_fix_lock:
            return frozenset(self._quiet)

    def _quiet_gate(self, hosts) -> None:
        """NEXT 624c1 (§5): raise `QuietRefused` for a call that names an address of the grow-only quiet set §4.5
        keeps — a literal address, or a strict range target that holds one, as #10 checks a range against
        scope.fragile. Called by the five gate points only, after every existing check (m2: every existing refusal
        wins) and before any socket, process or tool call. Fails closed: a quiet set that cannot be read refuses the
        call (never reads as "none quiet"), and so does a target the gate cannot read — a bare string instead of an
        address list, a name, a range with host bits set, an empty or non-str entry (NIT 1, as #10 refuses an unread
        deep target). Reads the set under `_self_fix_lock` (the lock that grows it); a caller already under `_lock`
        keeps the order `_lock` -> `_self_fix_lock`, and no path takes them the other way. Writes nothing: the gate
        can never remove an address from the set."""
        try:
            quiet = self.quiet_set()
        except Exception as exc:  # broad: an unreadable quiet set must refuse, never pass for an empty one
            raise QuietRefused(f"the quiet set could not be read ({type(exc).__name__}): no call") from None
        if not quiet:
            return
        if type(hosts) is str:                      # a bare string would be iterated character by character
            raise QuietRefused("the gate needs an address list, not one string: no call")
        try:
            ordered = sorted(hosts)
        except TypeError:
            raise QuietRefused("the gate cannot read its targets: no call") from None
        for host in ordered:
            if type(host) is not str:
                raise QuietRefused("the gate cannot read a target: no call")
            addr = parse_ipv4(host)
            if addr is not None:
                if str(addr) in quiet:
                    raise QuietRefused(f"{host}: the device is quiet: no further checks")
                continue
            net = _host_or_range(host)
            if net is None:                         # no canonical IPv4 and no strict range: fail closed (NIT 1)
                raise QuietRefused(f"{host}: the gate cannot read this target: no call")
            for ip in sorted(quiet):
                if net.overlaps(Net(f"{ip}/32")):
                    raise QuietRefused(f"{ip}: the device is quiet: no further checks")

    def audit_self_fix(self, record) -> None:
        """§8: the one writer for a stage fix's audit line. Only fixed keys and values (vocabulary words, ints,
        canonical IPv4s), so no scanned host's text can reach the line; anything else is a stage bug and raises
        ValueError before any line is written."""
        line = _self_fix_line(record)
        self._audit(line)

    def _family_floors(self, family: str) -> dict[str, int]:
        """§4.6's floors: the scan-wide key at max(start // 4, its slot count, 1) so `slots_of` never changes; each
        per-device key at max(start // 4, 1)."""
        start = self._start
        if family == "web":
            return {"web_rps": max(_intensity_value(start, "web_rps") // 4, slots_of(start, "nuclei"), 1),
                    "web_device_rps": max(_intensity_value(start, "web_device_rps") // 4, 1)}
        return {"port_rate": max(_intensity_value(start, "port_rate") // 4, slots_of(start, "nmap"), 1),
                "port_device_rate": max(_intensity_value(start, "port_device_rate") // 4, 1)}

    def _host_cuts_for(self, ips: frozenset[str]) -> int:
        """How many times the doors halved this call's rate: only a call naming exactly one address is slowed for one
        device (§4.5); every other set of addresses is never cut for a device."""
        if len(ips) != 1:
            return 0
        with self._self_fix_lock:
            return self._host_cuts.get(next(iter(ips)), 0)

    def _nuclei_limits(self, final: list[str], targets: list[str]) -> list[str]:
        """Append the run's -rl/-c, always capped by the product ceiling. Callers never pass them.
        -rl is this call's share of the scan-wide web_rps (nuclei_rl). With more than one nuclei
        slot a call is one device: its -u URLs may name only one address."""
        ips = _call_ips(final, targets)
        if slots_of(self._start, "nuclei") > 1 and len(ips) > 1:
            raise Refused("one device per nuclei call")
        # belt: refuse to stack a second copy if a grammar change ever put them back
        if "-rl" in final or "-c" in final:
            raise Refused("nuclei rate limits are injected by the guard and cannot appear in the call")
        if "-et" in final:
            raise Refused("nuclei's template exclusions are injected by the guard and cannot appear in the call")
        if any(flag in final for flag in REDIRECT_FLAGS):
            raise Refused("nuclei's redirect flags are injected by the guard and cannot appear in the call")
        # redirects (NEXT 118, NEXT118-FIX-26N M2/M3): -fhr compares a redirect with the request's own Host, so a call that
        # carries -H (a name call) follows none (-dr); every other call follows same-host redirects, at most 3 hops
        redirects = ["-dr"] if "-H" in final else ["-fhr", "-mr", "3"]
        excluded = self._exclusion_list()
        self._refuse_listed_templates(final)
        cuts = self._host_cuts_for(ips)             # NEXT 624a: a call naming exactly one cut address halves both
        return [*final, *redirects, "-et", excluded, "-rl", str(max(1, nuclei_rl(self._current) >> cuts)),
                "-c", str(max(1, _intensity_value(self._current, "web_concurrency") >> cuts))]

    def _refuse_listed_templates(self, final: list[str]) -> None:
        """NEXT 352 belt: a `-t` that names a FILE on this run's exclusion list (outside fetch or template safety) is
        refused, however it is spelled (`./x`, `a/../x`, `a//x`, an absolute path, a symlink inside the tree); a glob
        (`*`, `?`, `[`), which nuclei would expand, never reaches here: the grammar refuses it (grammar.template, safety
        final MIN-2). nuclei 3.11.1's -et already removes such a file (an explicit -t included, measured 1 Dec); this
        holds if a later nuclei changes that. A `-t` directory stays allowed: nuclei expands it and -et filters what it
        holds. A symlinked directory is not resolved here (0 in the tree, 1 Dec: NEXT 373). Callers (the web
        stage's Pass A/B) drop listed files before they build a call, so this never fires in the normal flow."""
        listed = self.excluded_templates()
        root = Path(self.ctx.templates_dir).resolve()
        for flag, value in zip(final, final[1:]):
            if flag != "-t":
                continue
            names = {os.path.normpath(value)}
            resolved = (root / value).resolve()
            if resolved.is_relative_to(root):
                names.add(resolved.relative_to(root).as_posix())
            hit = sorted(names & listed)
            if hit:
                raise Refused(f"template {value!r} is on this run's nuclei exclusion list ({hit[0]}: it makes an "
                              "outside request or can change or overload the target): nuclei not run")

    def _point_templates_config(self, config: Path) -> None:
        """nuclei resolves -t, -et and -as against `nuclei-templates-directory` of this file, while the exclusion list is
        built from this guard's own templates dir: the two are made the same (NEXT 110 F5). The rest is kept as data."""
        want = str(self.ctx.templates_dir.resolve())
        try:
            data = json.loads(config.read_text(encoding="utf-8")) if config.is_file() else {}
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        if data.get("nuclei-templates-directory") != want:
            data["nuclei-templates-directory"] = want
            _atomic_write(config, json.dumps(data).encode("utf-8"))

    def _exclusion_list(self) -> str:
        """The path of the outside-fetch exclusion list this run's nuclei calls use, made ONCE per guard (a run), however many
        threads ask: the first asker builds or checks the shared cache list and COPIES it into the run folder (NEXT 123 NEW-2:
        nuclei given an -et file that is missing excludes nothing and says nothing, so a run must not depend on a file in
        `~/.cache` that anything can clear mid-run). Every later vet checks that copy is still the file it was made as.
        No list, no nuclei: an OutsideFetchError, a copy that cannot be made, or a copy that is gone or changed is a refusal."""
        with self._exclusion_lock:
            if self._exclusion is None:
                try:
                    source = Path(outside_fetch.exclusion_file(self.ctx.templates_dir))
                    data = source.read_bytes()
                    stats = outside_fetch.parse_list(data.decode("utf-8"))     # the bytes copied are whole (NEXT 130)
                    home = self.ctx.run_dir.resolve() / PINNED_CONFIG_DIR
                    private_mkdir(home, exist_ok=True)
                    os.chmod(home, 0o700)
                    copy = home / "outside-fetch.list"
                    _atomic_write(copy, data)
                except outside_fetch.OutsideFetchError as exc:
                    raise Refused(f"nuclei not run: {exc}")
                except (OSError, UnicodeDecodeError) as exc:
                    raise Refused(f"nuclei not run: the outside-fetch list cannot be copied into the run ({exc})")
                self._exclusion, self._exclusion_sha = str(copy), hashlib.sha256(data).hexdigest()
                self._exclusion_stats = stats
                return self._exclusion
            try:
                p = Path(self._exclusion)
                whole = (p.is_file() and not p.is_symlink()
                         and hashlib.sha256(p.read_bytes()).hexdigest() == self._exclusion_sha)
            except OSError:
                whole = False
            if not whole:
                raise Refused("nuclei not run: this run's outside-fetch list is missing or changed")
            return self._exclusion

    def outside_fetch_counts(self) -> dict:
        """The list's size for the web stage's counts (NEXT 130): how many templates it excludes, how many of the tree's
        templates the detector could not read, how many it walked; NEXT 352 (pen ruling (c)): which filter made it
        (`template_filter`) and how many templates each safety rule flagged (`template_safety`). Empty until a list has
        been made for this run."""
        st = self._exclusion_stats
        return {} if st is None else {"outside_fetch_entries": st.entries, "outside_fetch_unreadable": st.unreadable,
                                      "outside_fetch_walked": st.walked, "template_filter": st.filter,
                                      "template_safety": dict(st.safety or {}),
                                      "template_safety_entries": (st.safety or {}).get("flagged", 0)}

    def excluded_templates(self) -> frozenset:
        """The template paths (relative to the templates dir) this run's exclusion list holds; empty until it is made.
        The web stage drops them from its -t lists (NEXT 352), and the -t belt refuses them."""
        st = self._exclusion_stats
        return frozenset() if st is None else st.paths

    def prewarm_outside_fetch(self) -> float:
        """Pin nuclei's config and build or check the list now, before any nuclei process exists or any slot is waiting
        on it; the seconds it took (the web stage logs them). A refusal is audited and raised to the stage."""
        started = time.monotonic()
        try:
            self._pinned_config_home("nuclei")
            self._exclusion_list()
        except OSError as exc:                                   # NEXT 130 (4): a full disk is a refusal, with an audit line
            # the handler raises the refusal it made of the OSError: a rename would raise a new B904 (the quality
            # ratchet's count cannot rise) and `from exc` would change the chaining, so the base's two lines stay
            exc = Refused(f"nuclei not run: the pinned tool config cannot be written ({exc})")  # type: ignore[assignment]
            self._audit({"result": "REFUSED", "tool": "nuclei", "args": [], "reason": str(exc)})
            raise exc
        except Refused as refused:
            self._audit({"result": "REFUSED", "tool": "nuclei", "args": [], "reason": str(refused)})
            raise
        return round(time.monotonic() - started, 2)

    def _httpx_limits(self, final: list[str], targets: list[str]) -> list[str]:
        """httpx takes the run's caps too (audit 5): -rl/-t, min(run web caps, httpx's own 50/10).
        Before this the grammar forced 50/10 and no site or approval could lower either. A call naming exactly one
        address the door slowed gets half the injected value per halving (§4.5)."""
        rps, threads = httpx_limits(self._current)
        cuts = self._host_cuts_for(_call_ips(final, targets))
        rps, threads = max(1, rps >> cuts), max(1, threads >> cuts)
        # belt: refuse to stack a second copy if a grammar change ever put them back
        if "-rl" in final or "-t" in final:
            raise Refused("httpx rate limits are injected by the guard and cannot appear in the call")
        return [*final, "-rl", str(rps), "-t", str(threads)]

    def _naabu_rate(self, final: list[str], targets: list[str]) -> list[str]:
        """naabu's -rate (packets/s): min(the run's port_rate, port_device_rate x this call's
        hosts), never above the product ceiling, so a fragile network can be quieter than the
        300 pps this call always carried (audit 5). Never host-cut: §4.5's per-address keys are
        nuclei's, httpx's and nmap's only."""
        rate = naabu_rate(self._current, len(_call_ips(final, targets)))
        # belt: refuse to stack a second copy if a grammar change ever put it back
        if "-rate" in final:
            raise Refused("naabu's -rate is injected by the guard and cannot appear in the call")
        return [*final, "-rate", str(rate)]

    def _nmap_limits(self, final: list[str], targets: list[str], exclusive: bool = False
                     ) -> list[str]:
        """nmap's --max-rate (packets/s) and --max-hostgroup (SAFE2): the rate is nmap_max_rate
        (this call's share) or, for a call that holds every nmap slot, nmap_lone_rate, never
        above the run's port_rate and at most 300 per call; the host group is the fixed
        NMAP_HOSTGROUP_MAX. The grammar's -T3 stays as it was and these two come after it, so a
        fragile network now slows nmap's ping sweep and connect scan as it already slowed naabu
        (nmap's rate options bound discovery and port-scan probes; -sV and NSE keep their own
        timing, so they are not claimed here). With more than one nmap slot a -sV call is one
        device, and the rate is this call's share (nmap_max_rate); a call that holds every nmap
        slot (`exclusive`) gets up to port_rate instead, within its hostgroup's per-device cap and
        the same 300 pps (nmap_lone_rate, NMAP-1, NMAP-CAP-1, final review M2)."""
        ips = _call_ips(final, targets)
        hosts = len(ips)
        if "-sV" in final and hosts > 1 and slots_of(self._start, "nmap") > 1:
            raise Refused("one device per version call")
        hostgroup = nmap_limits(self._start)[1]          # the fixed product bound, never cut
        rate = (nmap_lone_rate if exclusive else nmap_max_rate)(self._current, hosts)
        rate = max(1, rate >> self._host_cuts_for(ips))  # §4.5: half per halving, floor 1
        # belt: refuse to stack a second copy if a grammar change ever put either back, in either
        # spelling nmap reads (`--max-rate 300` or `--max-rate=300`); the grammar refuses both today
        for flag in ("--max-rate", "--max-hostgroup"):
            if any(tok == flag or tok.startswith(flag + "=") for tok in final):
                raise Refused(f"nmap's {flag} is injected by the guard and cannot appear in the call")
        return [*final, "--max-rate", str(rate), "--max-hostgroup", str(hostgroup)]

    def mass_parallel(self) -> int:
        """The MAX_PARALLEL this guard injects for testssl-mass: the one value the tls stage also
        sizes its batch budget and counts from, so the two can never disagree. Start values: §5 keeps it out of
        every cut (testssl congestion is record-only)."""
        return tls_parallel_of(self._start)

    def env(self, tool: str,
            env_extra: dict[str, str | None] | None = None) -> dict[str, str]:
        """The environment a tool starts with: the engine's own, minus every variable that would let a
        tool upload results or fetch from outside, or route through a shell proxy (`scrubbed_environ`), plus the tool's own settings.
        The listener's two pinned binaries get exactly LISTEN_ENV (§4.4): neither needs anything else, and a fixed
        environment removes every unknown reader, LD_PRELOAD included; the listener takes no `env_extra`, so an extra
        for it is refused, never merged.
        `env_extra` is what this one call adds, or unsets when its value is None — the route a secret
        takes. Only product-namespace names (`SCAN_[A-Z0-9_]+`) may be added, so an extra can never
        undo the guard's own environment. No extra rebuilds exactly the environment main built."""
        bad = env_extra_bad_names(env_extra)
        if bad:
            raise Refused(f"{ENV_EXTRA_REFUSAL}: {', '.join(bad)}")
        if tool == LISTEN_TOOL:
            if env_extra:
                raise Refused(f"{ENV_EXTRA_REFUSAL}: the listener takes no extra environment")
            return dict(LISTEN_ENV)
        base = scrubbed_environ()
        if tool in PINNED_CONFIG_TOOLS:
            base = {**base, "XDG_CONFIG_HOME": str(self._pinned_config_home(tool))}
        if tool == "nxc":
            home = self.ctx.run_dir / ".nxc"
            home.mkdir(exist_ok=True)
            base = {**base, "NXC_PATH": str(home)}
        if tool == "testssl-mass":
            # Checked against testssl.sh 3.2.5 (the reviewer 20:54, re-read 13 Nov): `--mode parallel` is a
            # mass-testing option (l.24613); MAX_PARALLEL and MAX_WAIT_TEST are read from the
            # environment as defaults, ${MAX_PARALLEL:-20} / ${MAX_WAIT_TEST:-1200} (l.442-443); a child
            # over MAX_WAIT_TEST is killed (l.23801-23804); children are started with a plain `&`
            # (l.23759-23762, no setsid), so they share this call's process group and Stop's group
            # kill reaches them. tests/test_tls_parallel.py re-checks this against an installed copy.
            base = {**base, "MAX_PARALLEL": str(self.mass_parallel()),
                    "MAX_WAIT_TEST": str(TESTSSL_MASS_MAX_WAIT)}
        if not env_extra:
            return base
        merged = dict(base)
        for key, value in env_extra.items():
            if value is None:
                merged.pop(key, None)
            else:
                merged[key] = value
        return merged

    def _pinned_config_home(self, tool: str) -> Path:
        """The engine-owned XDG_CONFIG_HOME of nuclei, httpx and naabu (NEXT 105): `<run>/.tool-config`. Each of them
        reads `$XDG_CONFIG_HOME/<tool>/config.yaml` (else `~/.config/...`), and a `proxy:` or `dashboard:` key an
        operator wrote there would route target traffic or upload results with no variable set. Their own `-config`
        flag does not help: it is read IN ADDITION to the default file (strace, 25 Nov), so the default's place moves
        instead, to a folder holding an empty config.yaml. nuclei also keeps its templates path in
        `.templates-config.json` and its skip list in `.nuclei-ignore` in that folder: those two are copied as they
        are (data, not behaviour switches), so it still finds the same templates and runs with no download."""
        home = self.ctx.run_dir.resolve() / PINNED_CONFIG_DIR     # absolute: the tool runs in its own cwd
        folder = home / tool
        with self._pin_lock:      # up to 16 threads call env(): every write below is whole before any of them goes on
            private_mkdir(folder, exist_ok=True)                  # 0700 at every level this makes, whatever the umask
            os.chmod(home, 0o700)
            config = folder / "config.yaml"
            if not config.is_file() or config.read_text() != PINNED_CONFIG_TEXT:
                _atomic_write(config, PINNED_CONFIG_TEXT.encode("utf-8"))
            os.chmod(config, 0o600)
            if tool == "nuclei" and not self._nuclei_pinned:      # once per guard (NEXT 123 NEW-1), before nuclei exists
                real = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "nuclei"
                for name in NUCLEI_DATA_FILES:
                    src, dst = real / name, folder / name
                    if src.is_file() and not dst.exists():
                        _atomic_write(dst, src.read_bytes())
                self._point_templates_config(folder / ".templates-config.json")
                self._nuclei_pinned = True
        return home

    def window_left(self) -> float | None:
        """Seconds of approved window left, or None when this guard was given no end (a rebuild, a
        test). Negative once the window has closed."""
        if self.not_after is None:
            return None
        return (self.not_after - datetime.now(self.not_after.tzinfo)).total_seconds()

    def log_path(self, log_name: str) -> Path:
        """Where a call's own log goes, vetted the way the grammar vets an output path (audit 12):
        a relative name, no step of it a symlink, resolving to a file inside the run folder. It is
        the one path a stage picks that never passes through a grammar."""
        path = Path(log_name)
        root = self.ctx.run_dir.resolve()
        if path.is_absolute():
            raise Refused(f"log {log_name!r} must be a name inside the run folder, not a path")
        node = root
        for part in path.parts:            # an appending open() would write through a symlink
            node = node / part
            if node.is_symlink():
                raise Refused(f"log {log_name!r} must not be a symlink")
        resolved = node.resolve()          # normalises ".." once nothing on the path can hop out
        if resolved == root or not resolved.is_relative_to(root):
            raise Refused(f"log {log_name!r} must be a file inside the run folder")
        return resolved

    def _still_running(self, tool: str, args: list[str]) -> float | None:
        """Refuse (audited) once the run was stopped or the window has closed; else the seconds of
        window left (None: no window)."""
        with self._lock:
            stopped = self.stopped
        if stopped:
            self._audit({"result": "REFUSED", "tool": tool, "args": list(args),
                         "reason": "run was stopped"})
            raise Stopped("run was stopped")
        left = self.window_left()
        if left is not None and left <= 0:
            self._audit({"result": "REFUSED", "tool": tool, "args": list(args),
                         "reason": WINDOW_ENDED})
            raise WindowEnded(WINDOW_ENDED)
        return left

    def _refuse_secret_argv(self, tool: str, argv: list[str], log_name: str,
                            env_extra: dict[str, str | None] | None) -> None:
        """NEXT 637, the backstop's second half: refuse (audited, `SECRET_IN_ARGV`) when any element of
        the list the process gets — the tool path, the resolved absolute `--out`, the script
        `forced_before` adds, `final` itself — or the log name carries a value this call would pass
        by environment. `call` checks the caller's args, where paths are still relative; the ALLOWED
        line then logs `final`, and the process gets `[tool_path, *final]`, so the same check runs on
        exactly that list, after the re-vet and before the ALLOWED line and any start. The whole argv
        is audited as REDACTED (one marker: the line never says which element held the value, the
        same hint 623b minor 4 removed); the reason holds no host text."""
        if any(secret_leaks(argv, env_extra, log_name)):
            self._audit({"result": "REFUSED", "tool": tool, "args": [REDACTED],
                         "reason": SECRET_IN_ARGV})
            raise Refused(SECRET_IN_ARGV)

    def _refused_reason(self, reason: str, env_extra: dict[str, str | None] | None) -> str:
        """NEXT 637 MINOR-1: a refusal reason can name a path the guard built — a grammar's `--file
        must be exactly <run>/tls/targets.txt`, the templates root — and this call's env secret can
        be a substring of that path. Audited raw, the value would reach the log, so such a reason is
        replaced by the fixed SECRET_IN_REASON text (NIT-2: its own text, since the arguments were
        clean); no raw text, no host text."""
        return SECRET_IN_REASON if any(secret_leaks([reason], env_extra)) else reason

    def call(self, tool: str, args: list[str], log_name: str, timeout: float | None = None, *,
             exclusive: bool = False,
             env_extra: dict[str, str | None] | None = None) -> int:
        """Run one vetted tool call to its end and return its exit code. In order: refuse after a
        Stop or past the window; vet; wait for the family's slot and the call's IPs (no longer than
        the window); check Stop and the window again and recompute the seconds left; vet again
        (what a grammar reads may have changed during the wait), check the exact argv the process
        gets (`[tool_path, *final]`) and the log name against this call's env_extra, then write the
        ALLOWED line with the slot; start the tool. The slot is released however the call ends. `exclusive`: the stage
        says this call runs alone, so it waits for and holds every slot of its family.
        `env_extra`: variables this one call adds (or unsets when None) on top of the scrubbed
        environment — the route a secret takes. FIRST, before any REFUSED line can record the raw
        args: a call whose arguments carry any such value is refused and the line keeps a
        placeholder, so a stage bug cannot put the secret in the audit log or on the command line.
        An `env_extra` key outside `SCAN_[A-Z0-9_]+` is refused first, by name only. Then any
        non-empty env_extra (a value, an empty value or an unset) on a tool whose grammar is not
        exactly a CredGrammar is refused with ENV_EXTRA_CRED_ONLY, and a value shorter than
        AUDIT_SECRET_MIN with ENV_EXTRA_TOO_SHORT, both before the vet (NEXT 637-carry), and last a
        value inside a fixed result word with ENV_EXTRA_MATCHES_FIXED_RESULT (R2). Every value long
        enough is kept first, before any of these lines is written, and redacted from every field of
        every audit line from then on (NIT-4), except a value inside a fixed result word: that one is
        never kept, so it masks no result word, and its call is always refused. A refusal line of
        this call withholds it from every field but `result` (r5 M1)."""
        withhold = self._keep_out_of_audit(env_extra)
        leaks = secret_leaks(args, env_extra, log_name)
        redacted = [REDACTED if leak else a for a, leak in zip(args, leaks[:len(args)], strict=True)]

        def refuse(reason: str, **more) -> Refused:
            self._audit({"result": "REFUSED", "tool": tool, "args": redacted, "reason": reason, **more},
                        withhold=withhold)
            return Refused(reason)

        bad = env_extra_bad_names(env_extra)
        if bad:
            raise refuse(ENV_EXTRA_REFUSAL, keys=bad)
        if any(leaks):
            raise refuse(SECRET_IN_ARGV)
        if env_extra and not takes_env_extra(self.grammars.get(tool)):
            raise refuse(ENV_EXTRA_CRED_ONLY)
        if env_extra_too_short(env_extra):
            raise refuse(ENV_EXTRA_TOO_SHORT)
        if env_extra_matches_fixed(env_extra):
            raise refuse(ENV_EXTRA_MATCHES_FIXED_RESULT)
        return self._call(tool, args, log_name, timeout, exclusive=exclusive, quiet_gate=True,
                          env_extra=env_extra)

    def _call(self, tool: str, args: list[str], log_name: str, timeout: float | None = None, *,
              exclusive: bool = False, wall_s: float | None = None, tier: "TierCall | None" = None,
              listen: "ListenCall | None" = None, stdout: int | None = None,
              finish: "threading.Event | None" = None, quiet_gate: bool = False,
              env_extra: dict[str, str | None] | None = None) -> int:
        """`call`, plus the guard's own wall for its own calls (NEXT 343 T5: the final check's ping): `wall_s` seconds
        from now bound the wait for the slot and the tool's timeout, as the window does, and can only shorten either.
        A wait or a start past it is refused (audited) with _WallReached. No stage reaches this: `call` passes none.
        `tier` (NEXT 343 T7b): the tier nuclei door's own call, vetted by `_tier_vet` (its exact argv, the device, its
        check) in place of the grammar and #10, before the slot and again after it; only `tiernuclei` passes it (an AST
        test pins that). `listen` (NEXT 495): the passive listener's own call, vetted by `_listen_vet` the same way,
        its argv built by the guard, its stdout the door's memfd and `finish` ending its own group; only
        `listen_chunk` passes it (an AST test pins that). The door's three hooks travel only together (r2 F8): a
        `listen` call must carry an fd `stdout` and a `finish`, and a plain call carries none of them.
        `quiet_gate` (NEXT 624c1 §5 point 1): the quiet gate runs after the vet and before the slot, and again after
        the re-vet; only `call` passes it (an AST test pins that), so the tier door and the listener keep their own
        gates and `_health_ping` stays ungated (D2)."""
        if listen is not None:
            if type(listen) is not ListenCall or type(stdout) is not int or finish is None:
                raise TypeError("the listener's call needs a ListenCall, an fd stdout and a finish Event")
            if env_extra:                    # r3 nit 6: the listener's environment is LISTEN_ENV exactly; refuse the
                raise TypeError("the listener's call takes no env_extra")   # extra before any audit line can record it
        elif stdout is not None or finish is not None:
            raise TypeError("stdout and finish belong to the listener's call only")
        left = self._still_running(tool, args)
        try:
            final, targets, names = (self._listen_vet(listen, tool) if listen is not None
                                     else self._tier_vet(tier, tool) if tier is not None
                                     else self._vet_args(tool, args, exclusive))
            if quiet_gate:                          # NEXT 624c1 (§5 point 1): after the vet, before the slot (m2)
                self._quiet_gate(_call_ips(final, targets))
        except Refused as exc:
            self._audit({"result": "REFUSED", "tool": tool, "args": list(args),
                         "reason": self._refused_reason(str(exc), env_extra)})
            raise
        deadline = None if left is None else time.monotonic() + left
        wall_at, walled = None, False
        if wall_s is not None:
            wall_at = time.monotonic() + max(0.0, wall_s)
            walled = deadline is None or wall_at < deadline
            deadline = wall_at if walled else deadline
        try:
            slot = self.budget.acquire(FAMILY.get(tool, tool), _call_ips(final, targets), deadline,
                                       exclusive=exclusive)
        except Budget.Expired:
            if walled:
                self._audit({"result": "REFUSED", "tool": tool, "args": list(args), "reason": WALL_REFUSAL})
                raise _WallReached(WALL_REFUSAL) from None
            self._audit({"result": "REFUSED", "tool": tool, "args": list(args),
                         "reason": WINDOW_ENDED})
            raise WindowEnded(WINDOW_ENDED) from None
        except Budget.Cancelled:
            self._audit({"result": "REFUSED", "tool": tool, "args": list(args),
                         "reason": "run was stopped"})
            raise Stopped("run was stopped") from None
        try:
            left = self._still_running(tool, args)       # the wait may have outlived either
            final, targets, names = self._vet_again(tool, args, slot, exclusive, tier=tier,
                                                    listen=listen, env_extra=env_extra)
            if quiet_gate:                              # NEXT 624c1 (§5 point 1): the mark may have landed in the wait
                try:
                    self._quiet_gate(_call_ips(final, targets))
                except Refused as exc:
                    self._audit({"result": "REFUSED", "tool": tool, "args": list(args),
                                 "reason": self._refused_reason(str(exc), env_extra)})
                    raise
            if wall_at is not None:
                rest = wall_at - time.monotonic()
                if rest <= 0:
                    self._audit({"result": "REFUSED", "tool": tool, "args": list(args), "reason": WALL_REFUSAL})
                    raise _WallReached(WALL_REFUSAL)
                timeout = rest if timeout is None else min(timeout, rest)
            # NEXT 637: the caller-args check in `call` sees the paths as the stage wrote them, relative
            # `--out` included; this one sees the exact list the process gets. A secret inside the
            # resolved out path, the script `forced_before` adds or the interpreter path is refused here,
            # before the ALLOWED line and before any start; the slot is released by the `finally` below.
            argv = list(final) if listen is not None else [self.tool_paths[tool], *final]
            self._refuse_secret_argv(tool, argv, log_name, env_extra)
            self._audit_allowed(tool, final, targets, names, slot, exclusive)
            started = {"on_start": tier.started.set} if tier is not None else {}
            return self._run(tool, args, argv, log_name, timeout, left, **started,
                             stdout=stdout, finish=finish, env_extra=env_extra)
        finally:
            self.budget.release(slot)

    def _vet_again(self, tool: str, args: list[str], slot: Slot, exclusive: bool = False, *,
                   tier: "TierCall | None" = None, listen: "ListenCall | None" = None,
                   env_extra: dict[str, str | None] | None = None
                   ) -> tuple[list[str], list[str], tuple[str, ...]]:
        """Vet the call again once its slot is held (spec 6.1: vet, then ALLOWED, then Popen, with
        no wait between them): what a grammar reads besides the args, such as testssl-mass's
        targets file, may have changed during the wait. Refused (audited) for a call that no longer
        vets, or whose addresses are no longer all ones the slot holds."""
        try:
            final, targets, names = (self._listen_vet(listen, tool) if listen is not None
                                     else self._tier_vet(tier, tool) if tier is not None
                                     else self._vet_args(tool, args, exclusive))
            if not _call_ips(final, targets) <= slot.ips:
                raise Refused("the call's addresses changed while it waited for its slot")
        except Refused as exc:
            self._audit({"result": "REFUSED", "tool": tool, "args": list(args),
                         "reason": self._refused_reason(str(exc), env_extra)})
            raise
        return final, targets, names

    def _record_results(self, out: Path | None) -> None:
        """NEXT 361 r1 (pen SHOULD-2): a results file is recorded before the tool starts; final MIN-1: on a failure only
        the files whose own scrub failed are retried, never the whole list."""
        if out is None:
            return
        with self._lock:
            self._jle_running.add(out)
        with open(self.ctx.run_dir / NUCLEI_OUTPUTS, "a") as listed:
            listed.write(f"{out.relative_to(self.ctx.run_dir.resolve())}\n")
        self.retry_failed_scrubs()

    def _run(self, tool: str, args: list[str], argv: list[str], log_name: str,
             timeout: float | None, left: float | None, on_start=None,
             stdout: int | None = None, finish: "threading.Event | None" = None,
             env_extra: dict[str, str | None] | None = None) -> int:
        try:
            log = self.log_path(log_name)
        except Refused as exc:
            self._audit({"result": "REFUSED", "tool": tool, "args": list(args),
                         "reason": self._refused_reason(str(exc), env_extra)})
            raise
        # never run past the approved window: at most the seconds left in it, and a tool killed
        # because that ran out is a stop, not a stage timeout
        capped = left is not None and (timeout is None or left <= timeout)
        wait_for = left if capped else timeout
        out = _results_path(tool, argv)
        self._record_results(out)
        with _open_log(log, private=tool == LISTEN_TOOL) as handle:
            # NEXT 388(a): a nuclei or httpx call with its own results file prints every result again on stdout (nuclei
            # a finding's extracted-results, httpx a row with the response headers): that copy goes nowhere, and the log
            # keeps the stderr side, which every log reader reads (stats, give-ups, [WRN]/[ERR]; briefs/next383-notes.md)
            # NEXT 495: the listener's stdout is the door's memfd and its stderr is the log, nothing else (§4.4)
            proc = subprocess.Popen(argv, **_popen_channels(stdout, out, handle), stdin=subprocess.DEVNULL,
                                    start_new_session=True, env=self.env(tool, env_extra))
            # the pid is also the process group (start_new_session=True): the console reads
            # tool-pgids to kill what this engine left behind, so every started tool is recorded
            # and no line is ever removed. r1 MINOR-1: the process is recorded for Stop and the door's deep step
            # starts before that write: a pid file that cannot be written must not erase a step that ran.
            # r2 MUST-1: the write sits inside the wait's try, so a write (or the raced kill) that raises still
            # ends in the kill below: a started process is the guard's until it ends, never left probing alone.
            with self._lock:
                self._procs.add(proc)
                if finish is not None:          # NEXT 495: the listener's call is the one kill_listen_left finds (§6.6)
                    self._listen_proc = proc
                raced = self.stopped
            pending: BaseException | None = None    # final MIN-2: this call's own error, never an outer handler's
            cut: "str | None" = None                # NEXT 495: "timer" or "finish" when the door ended its own group
            try:
                try:
                    if on_start is not None:        # NEXT 343 T7b: the tier door's deep step has started
                        on_start()                  # r2 N2-3: inside the try, so even a raise ends in the kill
                    with open(self.ctx.run_dir / "tool-pgids", "a") as pgids:
                        pgids.write(f"{proc.pid}\n")
                    if raced:
                        _kill_group(proc)
                    if finish is not None:          # NEXT 495: the door's own wait, 1 s steps, own group on a cut
                        rc, cut = _listen_wait(proc, finish, wait_for)
                    else:
                        rc = proc.wait(timeout=wait_for)
                except subprocess.TimeoutExpired:
                    _kill_group(proc)
                    if capped:
                        self._audit({"result": "REFUSED", "tool": tool, "args": list(args),
                                     "reason": WINDOW_ENDED})
                        raise WindowEnded(WINDOW_ENDED) from None
                    raise
            except BaseException as exc:
                pending = exc
                if proc.poll() is None:             # r2 MUST-1: an error never leaves the call's process running
                    _kill_group(proc)
                raise
            finally:
                with self._lock:
                    self._procs.discard(proc)
                    if self._listen_proc is proc:
                        self._listen_proc = None
                    self._jle_running.discard(out)
                if out is not None:             # NEXT 361: however the call ended (exit, timeout, window, Stop)
                    # NEXT 392 (N-a): a Stop from another thread ends wait() normally: it is the call's error, so a
                    # failed scrub is audited and the call still says Stopped (the stage reads stopped, not failed)
                    if pending is None and self.stopped:
                        pending = Stopped("run was stopped")
                    self._scrub(out, in_flight=pending, tool=tool)
        if self.stopped:        # §4.5.4: a Stop after the start wins, even one that arrived during the door's own kill
            raise Stopped("run was stopped")
        if cut is not None:
            raise _ListenCut(rc, cut)
        return cast(int, rc)       # a natural end reports an int; a None here would be the door's own bug

    @property
    def scrub_lock(self) -> threading.Lock:
        """NEXT 392 (N-c): the one lock every scrub takes; a stage that rewrites a nuclei file in place (web.py's name
        rename) holds it too, so a retry of that file never interleaves with the rewrite. Never call the guard while
        holding it: it is not re-entrant, and the call's own scrub would wait on it for ever (392 review NIT-2)."""
        return self._scrub_lock

    def _scrub(self, path: Path, in_flight: BaseException | None, tool: str | None = None) -> None:
        """scrub_raw_output on one call's file, audited when it fails (critical r0 NIT-5): a failure while the
        call's own error (a timeout, the window, a Stop) is in flight is recorded and that error goes on; alone, the
        failure is the call's error. `tool` names the call's tool; a retry or a sweep names it from the file's name."""
        tool = tool or ("httpx" if path.name.startswith("httpx") else "nuclei")
        try:
            with self._scrub_lock:
                scrub_raw_output(path)
        except Exception as exc:  # broad: any scrub failure is audited, not only an OSError (final nit 2); alone it is the call's error
            with self._lock:
                self._scrub_failed[path] = tool
            self._audit({"result": "SCRUB-FAILED", "tool": tool, "args": [str(path)],
                         "reason": f"the raw exchange could not be dropped from the output: {exc}"})
            if in_flight is None:
                raise
        else:
            with self._lock:
                self._scrub_failed.pop(path, None)

    def retry_failed_scrubs(self) -> None:
        """NEXT 361 final MIN-1 (scan time): at a nuclei call's start, scrub again only the files whose own scrub failed
        in this engine (audited SCRUB-FAILED), never every listed file (that was O(calls^2)). A file a running call
        still writes is skipped; a failure is audited again and never raised."""
        with self._lock:
            todo = [(p, t) for p, t in self._scrub_failed.items() if p not in self._jle_running]
        for path, tool in todo:
            self._scrub(path, in_flight=RuntimeError("retry: audited, never raised"), tool=tool)

    def raw_left(self) -> int:
        """NEXT 388(b): how many results files still hold raw data after one more try (retry_failed_scrubs): the
        web stage's `raw_scrub_failed` count, which the report states. Never raises."""
        self.retry_failed_scrubs()
        with self._lock:
            return len(self._scrub_failed)

    def sweep_nuclei_raw(self, *, running_too: bool = False) -> None:
        """NEXT 361 r1 (pen SHOULD-2): scrub_raw_output on every results file this run's guard listed in NUCLEI_OUTPUTS,
        at the end of `scan run` (cli.py), so a file whose own scrub failed is tried once more. A file a running call
        still writes is skipped (a rename under it would lose its later lines), unless `running_too` (the run's end:
        none should run). A listed path outside the run folder is skipped; a failure is audited and the sweep goes on.
        An engine killed mid-call reaches no run end: the console sweeps that run (NEXT 383, app/manager.py)."""
        with self._lock:
            running = set() if running_too else set(self._jle_running)

        def unreadable(rel: str, exc: BaseException) -> None:     # final N-2: a NUL or a loop in a listed line
            self._audit({"result": "SCRUB-FAILED", "tool": "httpx" if Path(rel).name.startswith("httpx") else "nuclei",
                         "args": [rel[:200]],
                         "reason": f"a listed output path could not be read: {exc}"})
        sweep_listed(self.ctx.run_dir, lambda path: self._scrub(path, in_flight=_SWEEP_NEVER_RAISES),
                     skip=running, failed=unreadable)

    def stop(self) -> None:
        """Stop the run: mark it stopped, cancel queued calls, close in-flight sockets and kill every running process group."""
        with self._lock:
            self.stopped = True
            procs = list(self._procs)
            socks = list(self._hv_socks) + list(self._light_socks)
        self._light_halt.set()                       # a light read waiting out its gap stops waiting
        self.budget.cancel_all()                     # no queued call starts after this
        for sock in socks:                           # a hypervisor or light read in flight ends now
            _shut(sock)
        for sock in list(self._login_socks):         # NEXT 409: so does a login read
            _shut(sock)
        for proc in procs:
            _kill_group(proc)

    def kill_listen_left(self) -> None:
        """§6.6: at the run's end (cli's finally) a listener capture still running is killed with its group, and
        LISTEN-LEFT is recorded once. Nothing live, or nothing ever started: no line. A plain check: a live capture
        left behind would keep sniffing after the run."""
        with self._lock:
            proc = self._listen_proc
        if proc is None or proc.poll() is not None:
            return
        _kill_group(proc)
        self._audit({"result": "LISTEN-LEFT", "tool": LISTEN_TOOL, "args": [],
                     "reason": "the listener's capture was still running at the run's end"})

    def _keep_out_of_audit(self, env_extra) -> tuple[str, ...]:
        """NIT-4: remember every value of this call's env_extra at least AUDIT_SECRET_MIN long, for
        `_audit` to redact from then on. Never forgotten: a later line of any call (its run, site,
        reason or args) holding the value is redacted too. A shorter value is refused by `call`.
        A value inside a fixed result word is not kept (it would mask that word on every later line,
        r4 X3); `call` refuses it. Returns those values, for the call's own refusal line to withhold."""
        values = [v for v in (env_extra or {}).values() if isinstance(v, str) and len(v) >= AUDIT_SECRET_MIN]
        keep = [v for v in values if not in_fixed_result(v)]
        if keep:
            with self._audit_lock:
                self._audit_secrets.update(keep)
        return tuple(v for v in values if in_fixed_result(v))

    def _audit(self, record: dict, *, withhold: tuple[str, ...] = ()) -> None:
        """The record is this guard's, the write is auditlog's, so a site's log has one writer and a
        purge can rotate it in front of a line this guard is about to add. NIT-4: every field, `run`
        and audit_extra's `site` included, goes through `redact_audit` against every env value a call
        has passed, so none of them is ever written. `withhold`: values redacted from this one line,
        in every field but `result` (a refused value inside a fixed result word, r5 M1)."""
        with self._audit_lock:
            line = redact_audit({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "run": self.ctx.run_dir.name,
                                 **self.audit_extra, **record}, tuple(self._audit_secrets))
            if withhold:
                line = {k: v if k == "result" else redact_audit(v, withhold) for k, v in line.items()}
            append(self.audit_path, line)


# --- NEXT 495: the passive listener's blocks, filter, pinned binaries and pcap counting (§4.1, §4.4, §5.3) ---

def _listen_blocks(targets) -> list[Net]:
    """T as canonical /32 CIDRs collapsed (§5.3), so holes in T stay holes. Every target must be a canonical
    IPv4 address; anything else raises ValueError, which the callers turn into the filter skip/refusal."""
    nets = []
    for text in targets:
        if type(text) is not str:
            raise ValueError("the listener's targets must be address strings")
        addr = ipaddress.ip_address(text)
        if addr.version != 4 or str(addr) != text:
            raise ValueError("the listener's targets must be canonical IPv4 addresses")
        nets.append(Net(f"{text}/32"))
    return list(ipaddress.collapse_addresses(nets))


def _listen_filter(targets) -> str:
    """The one filter template (§5.3), built from the collapsed blocks alone: group-addressed frames only,
    ARP by sender protocol address, whole UDP datagrams from a target block to the announcement ports."""
    blocks = [str(net) for net in _listen_blocks(targets)]
    arp = " or ".join(f"arp src net {block}" for block in blocks)
    src = " or ".join(f"src net {block}" for block in blocks)
    return ("ether[0] & 1 != 0 and ((arp and (" + arp + ")) or (ip and udp and ip[6:2] & 0x3fff = 0 "
            "and (" + src + ") and (src port 5353 or src port 137 or src port 138 or src port 1900 "
            "or dst port 5355 or (src port 67 and dst port 68))))")


def _listen_argv(binary: str, iface: str, targets, chunk: int) -> list[str]:
    """The whole argv for one chunk (§4.1), built from T: `_listen_argv_for` with the filter made here. Only the
    tests and the build use this form; `listen_chunk` builds from the kept filter text, with no collapse."""
    return _listen_argv_for(binary, iface, _listen_filter(targets), chunk)


def _listen_argv_for(binary: str, iface: str, filter_text: str, chunk: int) -> list[str]:
    """The whole argv for one chunk from an already built filter (§4.1): the pinned wrapper first, then the pinned
    capture binary and every token of the template. WRAP is CHUNK + 10, so a capture orphaned with its engine still
    ends by itself. Per chunk only CHUNK and WRAP vary."""
    return [LISTEN_TIMEOUT_BIN, "-s", "TERM", "-k", "5", str(chunk + WRAP_S), binary,
            "-i", iface, "-Q", "in", "-p", "-n", "-U", "-s", str(SNAPLEN), "-c", str(MAX_RECORDS),
            "-Z", "tcpdump", "-w", "-", filter_text]


def _listen_blocks_problem(blocks, setup: "ListenSetup", scope) -> "str | None":
    """The §5.2 belt: every block inside the link's subnet, none overlapping scope.deny, a local address of the
    scanner or a link edge (broadcast included). The link's own edges are derived from `link_net` here (r2 F7), so a
    caller that names none still cannot cover them. Returns the first problem found; a value that cannot be read as
    an address is a problem too (fail closed)."""
    if type(setup.link_net) is not Net:
        return "the listener's link is not a network"
    others = [*(scope.deny or ()), *(Net(f"{ip}/32") for ip in setup.local_ips or ()),
              *(Net(f"{ip}/32") for ip in (set(setup.edges or ()) | link_edges([setup.link_net])))]
    for block in blocks:
        if not block.subnet_of(setup.link_net):
            return "a target block is outside the link's subnet"
        if any(block.overlaps(other) for other in others):
            return "a target block overlaps a denied, local or edge address"
    return None


def _listen_link_ok(iface) -> bool:
    """The §5.2 no-link check: a name the kernel's link table holds, fullmatch `[A-Za-z0-9_.-]{1,15}`, never
    `any` or `lo` (tcpdump's pseudo-devices), and type 1 (Ethernet). /sys only: nothing is opened."""
    if type(iface) is not str or iface in ("any", "lo") or not LISTEN_IFACE_RE.fullmatch(iface):
        return False
    try:
        kind = (Path("/sys/class/net") / iface / "type").read_text().strip()
    except OSError:
        return False
    return kind == "1"


def _listen_file(path: str, name: str) -> "str | None":
    """The file and folder checks of §4.4 for one pinned binary: a regular file (never a symlink), root-owned,
    not group- or world-writable and executable, in a folder that passes the same checks. The failed check's
    text is the skip reason's tail; None means both passed."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        return f"{name} cannot be read: {exc.strerror or exc}"
    if not stat.S_ISREG(st.st_mode):
        return f"{name} is not a regular file"
    if st.st_uid != 0:
        return f"{name} is not owned by root"
    if st.st_mode & 0o022:
        return f"{name} is group- or world-writable"
    if not st.st_mode & 0o111:
        return f"{name} is not executable"
    folder = os.path.dirname(path)
    try:
        fst = os.lstat(folder)
    except OSError as exc:
        return f"the folder of {name} cannot be read: {exc.strerror or exc}"
    if not stat.S_ISDIR(fst.st_mode):
        return f"the folder of {name} is not a directory"
    if fst.st_uid != 0:
        return f"the folder of {name} is not owned by root"
    if fst.st_mode & 0o022:
        return f"the folder of {name} is group- or world-writable"
    return None


def _listen_binary(path: str, banner: re.Pattern) -> "tuple[str | None, str | None]":
    """(the version line, None) for a pinned binary, or (None, the failed check) (§4.4): `_listen_file`, then a
    fixed `--version` probe under the scrubbed environment, 10 s, whose FIRST non-empty line must match `banner`
    (r2 nit: a later line cannot stand in for the version). Identity is the banner, never a hash, as for every tool."""
    name = Path(path).name
    problem = _listen_file(path, name)
    if problem is None:
        text, timed_out = tools._probe(path, ["--version"], subprocess.run, LISTEN_PROBE_S)
        if text is None:
            return None, f"{name} did not answer --version" + (f" in {LISTEN_PROBE_S} s" if timed_out else "")
        first = next((line.strip() for line in text.splitlines() if line.strip()), "")
        if banner.match(first):
            return first, None
        problem = f"{name} is not the pinned version"
    return None, problem


def _pcap_records(fd: int, size: int) -> tuple[bool, int]:
    """(a valid pcap global header, whole records) by walking the 16-byte record headers only (§4.5.5): the
    whole datagrams are never read here, and the fd's position is left where it was (pread). The walk stops at
    MAX_RECORDS + 1 (r2 F14), so a memfd of many empty records is bounded by the guard, not by the file's size."""
    if size < 24:
        return False, 0
    head = os.pread(fd, 24, 0)
    if len(head) < 24:
        return False, 0
    magic = int.from_bytes(head[:4], "big")
    if magic not in PCAP_MAGICS:
        return False, 0
    endian: Literal["little", "big"] = "little" if magic in (0xD4C3B2A1, 0x4D3CB2A1) else "big"
    count, at = 0, 24
    while at + 16 <= size and count <= MAX_RECORDS:
        rec = os.pread(fd, 16, at)
        if len(rec) < 16:
            break
        incl = int.from_bytes(rec[8:12], endian)
        at += 16 + incl
        if at > size:
            break
        count += 1
    return True, count


def _listen_cut(proc: subprocess.Popen) -> "int | None":
    """End this call's own process group (§4.5.3): SIGTERM, which timeout forwards, SIGKILL after 5 s. It never
    calls stop(), never reads _procs and never touches another call."""
    _kill_group(proc)
    if proc.returncode is None:
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            pass
    return proc.returncode


def _listen_wait(proc: subprocess.Popen, finish: "threading.Event | None", limit: float | None,
                 step: float = 1.0) -> tuple["int | None", "str | None"]:
    """(rc, cut) for the door's own wait (§4.5.3): until the process ends, `finish` is set or the chunk's `limit`
    passes. A cut kills this call's own group and is `finish` or `timer`; a natural end is None. The wait ends the
    instant `finish` is set (`finish.wait(step)`, r2 nit), not up to 1 s later."""
    at = time.monotonic()
    while True:
        rc = proc.poll()
        if rc is not None:
            return rc, None
        if finish is not None and finish.is_set():
            return _listen_cut(proc), "finish"
        if limit is not None and time.monotonic() - at >= limit:
            return _listen_cut(proc), "timer"
        if finish is not None:
            finish.wait(step)
        else:
            time.sleep(step)


@dataclass(frozen=True)
class HvSources:
    """What `Guard.hv_plan` loads, exactly as the pipeline's hand-off does: the product rules.yml, the site's rules.yml on
    top (or None), and the IEEE vendor table's file (scanengine.oui.DEFAULT_OUI for a scan). FIX 1 (hv5e rebase §3): the
    run's profile and the site's extra ports, the values the stages get, so the plan strips exactly the ports the
    pipeline's classify strips (autofragile.classify_strip_ports). Both required: a default would judge on the listing alone."""
    rules: Path
    site_rules: Path | None
    oui: Path
    profile: dict
    ports_extra: tuple


@dataclass(frozen=True)
class TierSources:
    """What `Guard.tier_plan_build` loads and reads (NEXT 343 T7a-1, MF1), given by the CLI at guard build (T9): the
    product rules.yml alone (no site rules field at all), the IEEE vendor table's file, the run's profile and the site's
    extra ports (the plan strips exactly classify's extra-call ports, as HvSources), the effective mode, the site's
    fragile_deep networks and fragile_ot_light. Never `hv_sources`. All read fail-closed by the build."""
    rules: Path
    oui: Path
    profile: dict
    ports_extra: tuple
    mode: str
    fragile_deep: tuple
    ot_light: bool


@dataclass(frozen=True)
class TierDevice:
    """One device in the guard's tier plan (NEXT 343 T7a-1): its addresses, tier, why, the class that held it under the
    ceiling (or None), the §1.3 rule that decided, the ONE class that earned its tier (None: no tier template), its card
    maker (None off the link) and the product ids its light reads named (T7a-2 fills them)."""
    ips: tuple
    tier: str
    why: str
    held: str | None
    rule: int
    earned: str | None
    maker: str | None
    product_ids: tuple = ()


class _HvStopped(Refused):
    """A Stop seen inside hvread's locked vet: audited as a refusal, raised as Stopped."""


class _WallReached(Refused):
    """The guard's own wall (`Guard._call`'s wall_s, NEXT 343 T5) passed before the call could start."""


@dataclass(frozen=True)
class HealthBaseline:
    """One port's baseline (NEXT 343 T5): the kind and https pair it was taken with (health and final_check use exactly
    this pair), the larger of the two samples, and both samples' seconds."""
    kind: str
    https: bool
    seconds: float
    samples: tuple


@dataclass(frozen=True)
class FinalRecord:
    """One device's final check (NEXT 343 T5): the verdict, ((ip, port), result) per deep-probed port, the ping."""
    verdict: str
    ports: tuple
    ping: str


@dataclass(frozen=True)
class TierCall:
    """NEXT 343 T7b: one tier nuclei call as the door built it; `_tier_vet` checks every field again after the slot."""
    ip: str
    port: int
    scheme: str
    ips: tuple
    check_at: float
    basis: tuple
    argv: tuple
    entries: tuple
    dest: Path
    out: Path
    started: threading.Event = field(default_factory=threading.Event, compare=False, repr=False)


def _tier_names(paths) -> tuple:
    """D.3's shape (the stage's list is not trusted): a list or tuple of 1-10 exact strs, none repeated."""
    if type(paths) not in (list, tuple) or not 1 <= len(paths) <= TIER_MAX_TEMPLATES \
            or any(type(p) is not str for p in paths):
        raise Refused(f"tier template paths: a list of 1 to {TIER_MAX_TEMPLATES} exact strings")
    if len(set(paths)) != len(paths):
        raise Refused("tier template paths: a path is repeated")
    return tuple(paths)


def _is_seconds(value) -> bool:
    return type(value) in (int, float) and value == value and 0 <= value < float("inf")


def _baseline_ok(base) -> bool:
    """True only for a well-formed health baseline: a known read kind, a bool https flag valid for that kind, and a finite seconds value."""
    return (type(base) is HealthBaseline and type(base.kind) is str and base.kind in tiers.READ_KINDS
            and type(base.https) is bool and (not base.https or base.kind == tiers.HTTP) and _is_seconds(base.seconds))


@dataclass(frozen=True)
class LightDevice:
    """One fragile device in the guard's light plan (NEXT 343 T3; T7a builds it): its addresses, its tier, its planned
    reads (tiers.read_plan), the ports never read on it (tiers.never_ports: its printing-named ports too) and the ports
    its ports.json names exactly "ssh" (tiers.ssh_named_ports: the door's table passes ssh only there and on 22)."""
    ips: tuple
    tier: str
    reads: tuple
    never: frozenset = frozenset()
    ssh_named: frozenset = frozenset()


def _hold_class(hits) -> str | None:
    """The class an embedded hit holds (v6.1 A.2): None with no hit; one PRODUCTS class of every hit, else "embedded"
    (an unreadable answer included)."""
    if hits == ():
        return None
    if type(hits) is not tuple:
        return tiers.EMBEDDED
    classes = {tiers.PRODUCTS[i].cls if i in tiers.PRODUCTS else None for i in hits}
    cls = next(iter(classes)) if len(classes) == 1 else None
    return cls if cls in tiers.HOLD_WHY else tiers.EMBEDDED


def _deeper(new, old) -> bool:
    """Whether tier `new` is deeper than `old` (a promotion); False when either cannot be read (caution first)."""
    try:
        return tiers.caution(new) < tiers.caution(old)
    except Exception:  # broad: an unreadable tier comparison is not a promotion: caution first
        return False


def _light_device_ok(device) -> bool:
    """True only for a well-formed light-plan device: IPv4 literal addresses, a tuple of reads, and valid never/ssh-named port sets."""
    return (type(device) is LightDevice and type(device.ips) is tuple and bool(device.ips)
            and all(lightwire.ipv4_literal(x) for x in device.ips) and type(device.reads) is tuple
            and type(device.never) is frozenset and type(device.ssh_named) is frozenset
            and all(type(p) is int and 1 <= p <= 65535 for p in device.ssh_named))


def _arg(value) -> str:
    """An argument as an audit line shows it, whatever it is."""
    try:
        return str(value)[:100]
    except Exception:  # broad: audit-arg rendering must never raise on any value
        return f"<{type(value).__name__}>"


@dataclass(frozen=True)
class HvDevice:
    """One hypervisor candidate in the guard's plan: its addresses, its recorded signatures, its planned reads."""
    ips: tuple
    signatures: tuple
    reads: tuple


def _shut(sock) -> None:
    try:
        sock.shutdown(2)                             # socket.SHUT_RDWR; the guard imports no socket module
    except Exception:  # broad: a socket shutdown can fail (peer gone, socket already closed); never raise out of a Stop
        pass


def _atomic_write(path: Path, data: bytes) -> None:
    """`path` holds `data` whole or not at all (mkstemp in the same folder, fsync, os.replace), mode 0600: a reader, or
    a tool started a moment later, never sees half a file (NEXT 123)."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _call_ips(final: list[str], targets: list[str]) -> frozenset[str]:
    """The addresses a vetted call sends to, for the budget's per-IP ledger: each target's host (a
    URL's, an ip:port's, each of a comma list's). A testssl name target counts as the address its
    `--ip` pins it to; any other target that is no address counts as itself. An address pin is
    always counted too, since testssl sends to it (review of #10, I-1: the grammar refuses a pin on
    a call naming no host, and this keeps the fragile check and the ledger right regardless)."""
    pin = final[final.index("--ip") + 1] if "--ip" in final else None
    pinned = pin if pin is not None and parse_ipv4(pin) is not None else None
    ips = {pinned} if pinned is not None else set()
    for target in targets:
        hosts = [urlsplit(target).hostname or ""] if "://" in target else \
            [part.partition(":")[0] for part in target.split(",")]
        for host in hosts:
            ips.add(pin if parse_ipv4(host) is None and pin not in (None, "one") else host)
    return frozenset(ips)


def _host_or_range(host: str) -> Net | None:
    """One `_call_ips` entry as a network: a literal IPv4 as its /32, a range written as a network
    address (`a.b.c.d/n`, no host bits: never widened into addresses nobody wrote), else None."""
    addr = parse_ipv4(host)
    if addr is not None:
        return Net(f"{addr}/32")
    base, sep, prefix = host.partition("/")
    if not sep or parse_ipv4(base) is None or not prefix.isascii() or not prefix.isdigit() \
            or len(prefix) > 2:
        return None
    try:
        return Net(f"{base}/{int(prefix)}", strict=True)
    except ValueError:
        return None


_RAW_MARKS = tuple(f'"{k}"'.encode() for k in sorted(NUCLEI_RAW_KEYS))


NUCLEI_OUTPUTS = "nuclei-outputs"    # NEXT 361 r1: the run's results files (nuclei -jle; httpx -o, NEXT 389), one path
#                                      (run-relative) per line; the name is kept so a run from before reads the same
RESULTS_FLAGS = {"nuclei": "-jle", "httpx": "-o"}     # NEXT 388(a)/389: the flag that names a tool's own results file
_SWEEP_NEVER_RAISES = RuntimeError("sweep: audited, never raised")


def _open_log(log: Path, *, private: bool = False):
    """The tool's log, opened to append as `_run` always has; NEXT 495 (finding 23): the listener's log is created 0600
    (§7.2), as the run folder already is, and an existing file keeps its mode."""
    if not private:
        return open(log, "ab")
    return open(log, "ab", opener=lambda path, flags: os.open(path, flags, 0o600))


def _popen_channels(stdout: int | None, out: Path | None, handle) -> dict[str, Any]:
    """The Popen stdout/stderr pair for one call's `_run` handle (NEXT 388(a) and NEXT 495 §4.4)."""
    if stdout is not None:
        return {"stdout": stdout, "stderr": handle}
    if out is not None:
        return {"stdout": subprocess.DEVNULL, "stderr": handle}
    return {"stdout": handle, "stderr": subprocess.STDOUT}


def _results_path(tool: str, argv: list[str]) -> Path | None:
    """The results file of a vetted nuclei (-jle) or httpx (-o) argv, None for any other tool or a call with none: the
    grammar refuses a value that starts with '-', so the first such flag is the flag and the next item its out_path
    (a file inside the run folder)."""
    flag = RESULTS_FLAGS.get(tool)
    return Path(argv[argv.index(flag) + 1]) if flag is not None and flag in argv[:-1] else None


def _jle_path(argv: list[str]) -> Path | None:
    """The -jle file of a vetted nuclei argv (_results_path for nuclei)."""
    return _results_path("nuclei", argv)


def sweep_listed(run_dir: Path, scrub, *, skip=frozenset(), failed) -> None:
    """NEXT 383: `scrub(path)` on every results file listed in `run_dir`'s NUCLEI_OUTPUTS, the one walk the engine's run
    end (Guard.sweep_nuclei_raw) and the console's sweep of a run whose engine never reached it (app/manager.py)
    share. Only paths inside `run_dir` (RUNS-KEEP-1N: never another run's folder), each once, never one in `skip`; a
    listed line that cannot be resolved goes to `failed(rel, exc)` and the walk goes on; no list is no work."""
    root = Path(run_dir).resolve()
    try:
        # r2 (critical r1 NIT-2): the list is read as the files are (_read_regular): a FIFO there never blocks a sweep
        listed = _read_regular(root / NUCLEI_OUTPUTS).decode("utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return
    except OSError as exc:              # a list that cannot be read: what it names is unknown, so said, never "clean"
        failed(NUCLEI_OUTPUTS, exc)
        return
    for rel in dict.fromkeys(l for l in listed if l.strip()):
        try:
            path = (root / rel).resolve()
        except Exception as exc:  # broad: an unresolvable listed path is reported to failed() and the walk goes on
            failed(rel, exc)
            continue
        if not path.is_relative_to(root) or path == root or path in skip:
            continue
        scrub(path)


def drop_nuclei_raw(data: bytes) -> bytes:
    """NEXT 361: nuclei JSONL bytes without the raw exchange (grammar.NUCLEI_RAW_KEYS). A line in which no raw key name
    appears is left as it was; a line holding one is rewritten without the three keys; a line that does not parse (a
    kill mid-write) is cut before the first raw key name and stays unparseable, counted as dropped by
    parsers.nuclei_lines as before. The one line rule for the guard's scrub and the web stage's merged files (final
    MIN-3)."""
    out = []
    for line in data.split(b"\n"):
        if not any(m in line for m in _RAW_MARKS):
            out.append(line)
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            out.append(json.dumps({k: v for k, v in obj.items() if k not in NUCLEI_RAW_KEYS}).encode())
        else:
            out.append(line[:min(line.find(m) for m in _RAW_MARKS if m in line)])
    return b"\n".join(out)


_COOKIE_MARK = re.compile(rb'"set[-_]cookie"', re.IGNORECASE)


def _is_cookie_header(name) -> bool:
    return str(name).lower().replace("-", "_") == "set_cookie"     # as webcarry.header_map names it


def _cookie_values(value) -> list[str]:
    """NEXT 389: one Set-Cookie header's values as webcarry.header_map reduces them (each cookie split out of its line,
    then name + flags, webcarry._cookie): a value, its expiry and max-age are gone, and header_map reads the result
    as the same list (each item splits to itself and reduces to itself), so the fingerprint is unchanged."""
    # r2 (pen NIT-1): webcarry.cookie_list, the one rule: an item with no token name directly followed by "=" (a value
    # fragment, an empty name) is dropped, here and in header_map alike, so the fingerprint is unchanged
    return cookie_list(value)


def drop_cookie_values(data: bytes) -> bytes:
    """NEXT 389: httpx JSON lines (-irh) with every Set-Cookie header in the row's `header` object reduced to cookie
    names and flags (_cookie_values). A line that names no Set-Cookie header is left as it was, and so is one whose
    cookies are already reduced (the rule is idempotent); a line that does not parse (a kill mid-write) is cut before
    the header's name and stays unparseable, as drop_nuclei_raw cuts a nuclei line."""
    out = []
    for line in data.split(b"\n"):
        mark = _COOKIE_MARK.search(line)
        if mark is None:
            out.append(line)
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            obj = None
        if not isinstance(obj, dict):
            out.append(line[:mark.start()])
            continue
        header = obj.get("header")
        if isinstance(header, dict):
            reduced = {k: _cookie_values(v) if _is_cookie_header(k) else v for k, v in header.items()}
            if reduced != header:
                out.append(json.dumps({**obj, "header": reduced}).encode())
                continue
        out.append(line)
    return b"\n".join(out)


def drop_raw_output(data: bytes) -> bytes:
    """NEXT 389: the one rule for a listed results file, whichever tool wrote it: nuclei's raw keys (drop_nuclei_raw)
    and httpx's cookie values (drop_cookie_values). A nuclei line has no `header` object and an httpx row none of the
    raw keys, so each rule leaves the other tool's lines as they were."""
    return drop_cookie_values(drop_nuclei_raw(data))


def scrub_nuclei_jsonl(path: Path) -> None:
    """NEXT 361: drop_nuclei_raw on a nuclei JSONL file, so what the device returned is not kept in the run folder
    (_rewrite)."""
    _rewrite(path, drop_nuclei_raw)


def scrub_raw_output(path: Path) -> None:
    """NEXT 361/389: drop_raw_output on a listed results file (nuclei -jle, httpx -o), _rewrite."""
    _rewrite(path, drop_raw_output)


def _read_regular(path: Path) -> bytes:
    """NEXT 383 r1 (safety SHOULD-3): a results file's bytes, opened without blocking and without following a last-part
    link, and only when it is a regular file: a FIFO, a device or a link at a listed path raises OSError (the caller's
    SCRUB-FAILED, counted) instead of hanging the console's Stop or its watcher (as _read_pid and livestep._memo)."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError(f"not a regular file: {path.name}")
        return handle.read()


def _rewrite(path: Path, rule) -> None:
    """`rule` over a file's bytes, written through a temporary file in the same folder (fsynced, its mode kept) and
    renamed over the original; the original stays whole if any step fails; nothing when the file is missing or
    already clean."""
    try:
        data = _read_regular(path)
    except FileNotFoundError:             # nuclei writes no file when it finds nothing
        return
    clean = rule(data)
    if clean == data:
        return
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(clean)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, path.stat().st_mode & 0o777)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _kill_group(proc: subprocess.Popen, grace: float = KILL_GRACE_S) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
    try:   # the leader is gone; make sure no child of it survives
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
