"""NEXT 484 (C6 report wording): the method's scope sentence must be true for name targets.

`scope.allow` bounds address targets. An approved target NAME is the bound for that name, for
that run (scanengine/resolve.py:4-7): a public IPv4 address it resolves to is probed even when no
site file holds it (the CDN case), while an address the resolver refuses is never probed — only
the name is looked up in DNS (resolve.py:131-137). The report must say both, and keep the address
target promise unchanged.

Made-up names and RFC 5737 addresses only; every resolver is injected, so no test asks DNS."""
import json
import re

from test_report_context import NOW, make_site, plant, run_files
from scanengine.report import build_context, render_main
from scanengine.resolve import DENIED, resolve_targets
from scanengine.site import load_site

SITE = "lab"
NAME = "app.example.com"
CDN_IP = "198.51.100.77"          # public, in no site file: the CDN case
DENIED_IP = "192.0.2.250"         # documentation range; this test's scope denies it
ADDRESS_SENTENCE = "for an address target, anything outside allow was never sent a packet"
NAME_SENTENCE = ("A target name is the exception: the approved name is the bound for that run")
OLD_CLAIM = "Deny beats allow, and anything outside allow was never sent a packet."


def _method(page: str) -> str:
    found = re.search(r'<section class="page[^"]*" id="method">(.*?)</section>', page, re.S)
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


def test_a_name_target_report_says_a_resolved_public_address_outside_allow_is_probed(tmp_path):
    """The old sentence is false for this run: its name resolved to a public address outside
    scope.allow, and the run probed it. The method must carry the name exception, not the claim."""
    method = _render(tmp_path, [{"name": NAME, "addresses": [CDN_IP],
                                "resolved_at": "2026-11-12T14:00:00+05:30",
                                "refused": [], "matched": ""}])
    assert OLD_CLAIM not in method
    assert ADDRESS_SENTENCE in method
    assert NAME_SENTENCE in method
    assert "a public IPv4 address it resolves to" in method   # AAAA is recorded, never scanned
    assert "gets the DNS lookup only and is never sent a packet" in method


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