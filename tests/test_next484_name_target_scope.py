"""NEXT 484 (C6 report wording): the method's scope sentence must be true for name targets.

`scope.allow` bounds address targets. An approved target NAME is the bound for that name, for
that run (scanengine/resolve.py:4-7): any IPv4 address it resolves to is probed even when no
site file holds it (the CDN case) unless the resolver refuses it, and a refused address is never
probed through that name — only the name is looked up in DNS (refusals resolve.py:134-150; an
AAAA answer is never probed and is kept as refused only where the name kept an IPv4: V6
resolve.py:25, :112-121). The report must say all of that, and keep the address target promise
unchanged.

Made-up names and RFC 5737 addresses only; every resolver is injected, so no test asks DNS."""
import inspect
import json
import re

from test_report_context import NOW, make_site, plant, run_files

from scanengine import resolve
from scanengine.report import build_context, render_main
from scanengine.resolve import DENIED, resolve_targets
from scanengine.site import load_site

SITE = "lab"
NAME = "app.example.com"
CDN_IP = "198.51.100.77"          # public, in no site file: the CDN case
DENIED_IP = "192.0.2.250"         # documentation range; this test's scope denies it
ADDRESS_SENTENCE = "for an address target, anything outside allow was never sent a packet"
NAME_SENTENCE = ("A target name is the exception: the approved name is the bound for that run")
NEVER_PROBED_CLAUSE = "is never probed through that name"   # "through that name", not an absolute
IPV6_CLAUSE = "an IPv6 address a name resolves to is never probed"
LINK_CLAUSE = "the broadcast or network address of a link this scanner is on"
OLD_CLAIM = "Deny beats allow, and anything outside allow was never sent a packet."


def _method(page: str) -> str:
    found = re.search(r'<section class="page[^"]*" id="method">(.*?)</section>', page,
                      re.DOTALL)
    assert found, "method section"
    return found.group(1)


def _render(tmp_path, targets=None) -> str:
    """A finished run's report; `targets` is run.json's name-target record, None for range-only."""
    make_site(tmp_path)
    run_dir = plant(tmp_path, artefacts=run_files({}))
    if targets is not None:
        raw = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        raw["targets"] = targets
        (run_dir / "run.json").write_text(json.dumps(raw), encoding="utf-8")
    ctx = build_context(run_dir, load_site(SITE, root=tmp_path), NOW)
    return _method(render_main(ctx))


def test_a_name_target_report_says_a_resolved_address_outside_allow_is_probed(tmp_path):
    """The old sentence is false for this run: its name resolved to an address outside scope.allow,
    and the run probed it. The method must carry the name exception, not the claim.

    The injected run.json `targets` record is not read by the report (build_context has no targets
    key: scanengine/report.py), so this test and test 2 render the same page; it documents the shape
    of the run the wording is about, it does not make the renderer branch on names."""
    method = _render(tmp_path, [{"name": NAME, "addresses": [CDN_IP],
                                "resolved_at": "2026-11-12T14:00:00+05:30",
                                "refused": [], "matched": ""}])
    assert OLD_CLAIM not in method
    assert ADDRESS_SENTENCE in method
    assert NAME_SENTENCE in method
    assert "any IPv4 address it resolves to" in method         # not only a "public" one
    assert NEVER_PROBED_CLAUSE in method
    assert "the run only looked the name up in DNS" in method
    assert IPV6_CLAUSE in method                               # an IPv6 address a name resolves to is never probed
    assert LINK_CLAUSE in method                               # this scanner's own links only
    assert "a link's broadcast or network address" not in method
    # a name that keeps no IPv4 address records nothing
    assert "is recorded, never probed" not in method
    assert "a public IPv4 address it resolves to" not in method
    assert "gets the DNS lookup only" not in method
    assert "a special address no scan may probe" not in method


def test_a_range_only_report_keeps_the_address_target_promise(tmp_path):
    """No name target: the scope sentence stays exactly as strong as it was for addresses.

    The sentence is policy, not a claim that this run had names, so the name clause is present
    here too; what matters is that the old unconditional "anything outside allow" claim is gone
    and the address-target promise survives verbatim."""
    method = _render(tmp_path)
    assert ADDRESS_SENTENCE in method
    assert NAME_SENTENCE in method
    assert OLD_CLAIM not in method


def test_the_resolver_keeps_a_public_name_address_outside_allow_and_drops_a_denied_one():
    """The truth behind the words: the name is the bound for a public address outside allow; a
    denied address is refused before any probe, so the report can say it was never sent a packet.
    (The private-outside-allow refusal is test_resolve.py's, with its own data.)"""
    from helpers import make_scope
    scope = make_scope(["192.0.2.0/29"], deny=[f"{DENIED_IP}/32"])
    named = resolve_targets([NAME], scope, resolve=lambda name: [CDN_IP],
                            resolve_v6=lambda name: [], now=lambda: "2026-11-12T14:00:00+05:30",
                            edges=())
    assert [t.addresses for t in named.items] == [(CDN_IP,)]
    run_scope = scope.with_names(named.name_map())
    assert run_scope.allows(CDN_IP) and run_scope.via_name_only(CDN_IP)
    assert not scope.allows(CDN_IP)

    refused = resolve_targets([NAME], scope, resolve=lambda name: [DENIED_IP],
                              resolve_v6=lambda name: [], now=lambda: "2026-11-12T14:00:00+05:30",
                              edges=())
    assert refused.items == ()
    assert DENIED in refused.refused_names[0]["reason"]


def test_the_report_sentence_lists_every_reason_the_resolver_can_refuse():
    """Drift pin: report-main.html:400 lists resolve._refusal's reasons (and V6, resolve.py:25/:112)
    in words, so a new refusal reason must make this test fail until the report sentence is updated
    with it; the refusal order is resolve.py:140-149."""
    # every `return X` in _refusal is an existing reason constant (a renamed constant fails here)
    body = inspect.getsource(resolve._refusal)
    returned = set(re.findall(r"return (\w+)$", body, re.MULTILINE)) - {""}
    assert returned == {"DENIED", "NOT_PROBED", "SCANNER", "LINK_EDGE", "PRIVATE_OUTSIDE"}, (
        "resolve._refusal's reasons changed: report-main.html:400 must list them in words too")
    assert {resolve.DENIED, resolve.NOT_PROBED, resolve.SCANNER, resolve.LINK_EDGE,
            resolve.PRIVATE_OUTSIDE, resolve.V6} == {
        "scope.deny", "never probed", "this scanner",
        "a broadcast or network address of this machine's link",
        "private, outside scope.allow", "IPv6 not scanned"}, (
        "report-main.html:400 lists these reasons; a new refusal reason means the report sentence "
        "must be updated (and this test)")
    # the ranges the sentence spells out: shrinking either set would make it claim refusals the
    # code no longer makes. PRIVATE is pinned as (network address, prefix length) pairs, as NEVER
    # is: an integer middle /12 keeps out the dotted form the publish identifier check refuses
    # (resolve.py:36), and a narrowed block (10.0.0.0/8 -> /16) now fails here, not only a removal.
    assert {str(n) for n in resolve.NEVER} == {
        "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"}
    assert {(int(n.network_address), n.prefixlen) for n in resolve.PRIVATE} == {
        (0x0A000000, 8), (0xAC100000, 12), (0xC0A80000, 16), (0x64400000, 10)}
