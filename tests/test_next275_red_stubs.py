"""NEXT 275 RED list as stubs (pen 30 Nov ~22:0x: "prepare the RED list as test stubs in the 275 worktree (no implementation)").
One stub per RED of the approved spec, /data/agentic/briefs/next275/SPEC-4315224d-APPROVED.md (sha256 4315224dd1ef; pen
line-read OK, critical-reviewer f32d5b9a APPROVE-WITH-CHANGES). Each docstring is the spec's RED text, verbatim. At build each
stub gets its body, is seen failing on the base (unless marked pin) and moves into tests/test_next275_gradual_roles.py (or a
node file); the stub then goes. "Branch draft" names the test already in test_next275_gradual_roles.py and what the build does
with it. RFC 5737 addresses only; synthetic MACs; no office data."""
import pytest

STUB = pytest.mark.skip(reason="NEXT 275 RED stub (spec 4315224dd1ef): body written at build, after 255 lands in feat/ui-tonight")


@STUB
def test_red1():
    """RED 1. Branch draft: keep, check vs spec.

    T2 over a device equals likely_roles.assign on the same device (one table, one first match).
    """


@STUB
def test_red2():
    """RED 2. Branch draft: keep, check vs spec.

    With no fragile judgement in place (ruling B) T2 gives nothing, port rules included. A site-listed fragile
    device and an auto-fragile device get no maker-only hint at any tier, while a port rule still labels them.
    """


@STUB
def test_red3():
    """RED 3. Branch draft: EXTEND: M2 cases (smb dc, wazuh os, smb_signing) + pen (b) netbios.

    Fields of not-done stages are stripped (set empty, never deleted). A versions.json present while versions is
    "running" does not change T3, and a ports.json present while ports runs gives no T2. Also (review M2): smb
    running with an smb.json holding `dc: true` gives no domain-controller hint; wazuh running with a register
    holding a "Windows Server" os leaves the class word as without it; a site role rule with `smb_signing` while smb
    runs gives no exception and no hint. (pen (b)) Versions done, smb running with an smb.json whose nxc name
    matches a site `name_regex` role, and no netbios from versions: no hint; the same with smb done: the hint.
    """


@STUB
def test_red4():
    """RED 4. Branch draft: EXTEND: the non-fragile Hikvision control (review I3); red4b stays.

    T3: a role rule's result is a hint (label = the class word, rule "role:<x>", source rules.yml). The device's
    role stays "unknown", and a maker-only role rule (vendor_regex alone) skips fragile devices; control: a non-
    fragile Hikvision device does get `role:camera` with the class word (review I3).
    """


@STUB
def test_red5():
    """RED 5. Branch draft: keep, check vs spec.

    Unknown network (UNKNOWN-ENV-30N): no OUI table, routed hosts with no MAC, and makers in no rule all give no
    hint. Several makers and shapes, no office layout.
    """


@STUB
def test_red6():
    """RED 6. Branch draft: keep, check vs spec.

    Two polls over unchanged files give a byte-identical snapshot. A half-written ports.json keeps the last good
    hints.
    """


@STUB
def test_red7():
    """RED 7. Branch draft: EXTEND: NEW-1 (a later tls-name move; bound) + pen (a) windows waits for smb.

    Events: one role_hint per tier change, with t = the tier stage's end. T2 is stamped `at("ports")`; the same
    label at T3 as T2 gives no second event. A T3 change emits one event. No case emits `role_likely: None`
    (withdrawal (a) dropped with T1). A label that changes at a later done stage (a tls name role) emits one more
    event; per device the hint events never outnumber the done stages from ports (NEW-1). (pen (a)) A windows-role
    device, versions done, smb running: no T3 event (its T2 hint stays); smb done with os "Windows Server 2019": one
    event "Likely Server"; smb done with "Windows 10": "Likely Endpoint"; a profile without an smb stage: the hint
    at versions.
    """


@STUB
def test_red8():
    """RED 8. Branch draft: keep, check vs spec.

    The analyse role patch always carries role_likely (None when analyse gave none). Node: a stale T3 hint is
    cleared by the record.
    """


@STUB
def test_red9():
    """RED 9. Branch draft: keep (a pin: passes on the base).

    Not-live runs (done, stopped, partial, imported, interrupted) have no role_hint events. Pin: a done run's
    snapshot is byte-identical to the base.
    """


@STUB
def test_red10():
    """RED 10. Branch draft: keep, check vs spec.

    LAN: no role_hint event in lan_view's output. Pin: the LAN lists are equal to their base values, and lan_view of
    the live fixture with hints is byte-identical to its output without them (sha).
    """


@STUB
def test_red10b():
    """RED 10b. Branch draft: none: new at build.

    lan_view of a snapshot carrying `what` values "role_hint", "Role_hint", "role_hint ", 7, None and "zzz" keeps
    none of them, and keeps every base `what`. - This is LAN code, so it goes to the safety-reviewer.
    """


@STUB
def test_red11():
    """RED 11. Branch draft: none: new at build.

    A live fixture walked through discover → ports → versions → analyse: the device's district goes "Not identified
    yet" → "Likely PC, laptop or server" → "Likely Endpoint" → Endpoints. Each step reads "Likely" with "A guess so
    far (after …)" until the record, and role_provisional stays true until the record.
    """


@STUB
def test_red12():
    """RED 12. Branch draft: REWRITE: RFC 5737 (the draft uses 10.x), 512 devices < 25 ms, memo hit.

    Performance: provisional() alone (after the table loads) over 512 synthetic devices across 192.0.2.0/24 and
    198.51.100.0/24 (RFC 5737 only; the branch's draft uses 10.x, against AGENT-BRIEF) takes < 25 ms. A memo hit
    does not run it (asserted).
    """


@STUB
def test_red13():
    """RED 13. Branch draft: none: new at build.

    Pin: no file under scanengine/stages, pipeline.py, guard.py, scope.py or autofragile.py changes (a diff check in
    the test or the review), and provisional() makes no tool call (FakeGuard records none).
    """


@STUB
def test_red14():
    """RED 14. Branch draft: REPLACE: the draft is the simple form (status 'stopping'); (a)-(h) as re-ruled.

    (RED 14, re-ruled) The freeze, each case with a shared memo after a T2 poll: (a) `stop_held=True`, run running,
    versions **done**: same hints, no `role:`; (b) marker present, run running, versions done: same; (c) run
    running, versions "stopped" ("stopped by user"): same, replayed; (d) run running, versions "stopped"
    ("authorised window ended"): same; (e) the ports race: `stop_held=True`, ports just done, hand-off ok, empty
    memo: none; (f) a fresh memo under each case: none; (g) `snapshot(lan=True)` and `lan_view` under each case: no
    role_hint, byte-identical to the same fixture without hints; (h) ruling 3's pin: under 255's stop-out, a device
    with a held role gets neither a role_hint nor a role patch. The branch's draft (status `stopping`, a key 255
    never reads) is replaced.
    """


@STUB
def test_red15():
    """RED 15. Branch draft: REPLACE: the draft is a grep test; node form.

    (rewritten after review f32d5b9a I6; replaces the branch's grep test at test_next275_gradual_roles.py :214) Node
    over a synthetic snapshot through feed.js `createFeed` plus model.js `classOf`: for every product rules.yml
    role, and for windows with both OS cases (a Server os, a Windows 7/8/10/11 os, and the "Windows 10 / Server 2019
    Build" string), the Python class word of the T3 hint equals the district class node gives the same device; an
    unlisted site role ("kiosk") gives no class hint in Python and no class district in node.
    """


@STUB
def test_red16():
    """RED 16. Branch draft: none: new at build.

    500 polls of an unchanged live run leave `len(memo._hints) == 1`, and an entry for a fifth run evicts the first
    inserted (`_evict` is FIFO by insertion, feedview :274-276; an overwrite does not move a key; pop and reinsert
    on write if the live run's entry must survive).
    """


@STUB
def test_red17():
    """RED 17. Branch draft: none: new at build.

    a hint replayed under the hold for an id the build no longer holds is not emitted, and the device events of that
    snapshot and its hint events name the same id set.
    """


@STUB
def test_red18():
    """RED 18. Branch draft: none: new at build.

    versions "done" with finished None gives no T3 event, and the T2 events keep their ports stamp.
    """


@STUB
def test_red19():
    """RED 19. Branch draft: none: new at build.

    analyse done, run state running, a post stage running: zero role_hint events, and each device ends with its
    record values.
    """


@STUB
def test_red20():
    """RED 20. Branch draft: none: new at build.

    `fragile_judged`: true for a mapping (the empty one too) with an int auto_fragile_count, ports done or partial,
    and a None/str reason without "hand-off failed"; false for each one broken: None or a non-mapping auto_fragile,
    a missing or non-int count, a non-dict counts, ports running/stopped/failed, a non-str reason, the failure
    reason; and for both hand-off failure points (`with_auto_fragile` raising, `guard.widen_scope` raising). Live:
    ports partial + judged gives T2; ports partial + the failure reason gives no hint. T3 is ready on versions
    partial. One read (review f32d5b9a I2-new): a live status without auto_fragile while run.json on disk has one
    gives no hint (the pass reads the status dict, never the file).
    """


@STUB
def test_red21():
    """RED 21. Branch draft: none: new at build.

    Record, stopped in ports: a run.json with ports "stopped", no auto_fragile, a partial ports.json; analyse: an
    Intel NIC with no port has no role_likely, a Juniper device none, 62078 gives apple-mobile, 135 without 445
    gives windows-rpc; inventory, findings and rule-stats byte-identical to the same run analysed without the table
    apart from role_likely; plus one case through `run_pipeline` with a FakeGuard Stop in ports (the run.json under
    test is the pipeline's own).
    """


@STUB
def test_red22():
    """RED 22. Branch draft: none: new at build.

    Record, hand-off raised: as 21, through `run_pipeline` with `_widen` monkeypatched to raise at each point
    (`with_auto_fragile`, `guard.widen_scope`); in the second, inventory has fragile=True for the set and still no
    maker-only label.
    """


@STUB
def test_red23():
    """RED 23. Branch draft: none: new at build.

    `cmd_rebuild`: a pre-Z0.2 run (no auto_fragile, no count) drops maker-only labels; a judged Z0.2 run keeps them.
    """


@STUB
def test_red24():
    """RED 24. Branch draft: none: new at build.

    `cmd_import`: no maker-only label; port rules still label.
    """


@STUB
def test_red25():
    """RED 25. Branch draft: none: new at build.

    One /24 mid-scan with 20 likely labels (counts 20..1) + 3 unguessed: 14 biggest own districts, one "Likely other
    (21)" holding the 6 smallest groups' devices, then one "Not identified yet", in that order; 16 districts; every
    device in exactly one district; each district carries the network's `net`, `cidr` and `label`.
    """


@STUB
def test_red26():
    """RED 26. Branch draft: none: new at build.

    Two networks mid-scan (192.0.2.0/24, 198.51.100.0/24), likely labels on both: the ranking is global, each
    network that loses groups gets its own "Likely other (n)", total ≤ 16, no collapse. An exact K where a naive
    count differs: network A's groups all sit in the global top K₀, so only network B folds and K = K₀ + 1 (pinned).
    With so many networks that K < 1: the landed collapse.
    """


@STUB
def test_red27():
    """RED 27. Branch draft: none: new at build.

    The count: n equals the folded devices; the name reads "Likely other (n)"; ties break by label then network
    order (two shuffled inputs give identical output).
    """


@STUB
def test_red28():
    """RED 28. Branch draft: none: new at build.

    Once the record lands (analyse done, or the run not live: done, stopped, partial, imported) the output is byte-
    identical to the landed districtsOf over the same state (the collapse as today), and below the limit mid-scan it
    is identical too. A LAN-shape state, live, past the limit, with role_likely labels forced in: byte-identical to
    the landed function (the LAN gate).
    """
