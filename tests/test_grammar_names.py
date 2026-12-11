"""Name targets at the grammar: a Host header, an SNI name or a testssl target naming a host is
allowed only when that name is one of this run's targets and the call pins it to one of the
addresses the run resolved it to. Grammar and audit-line checks only: no process, no DNS.
"""
import json

import pytest

from helpers import make_scope
from scanengine.grammar import GRAMMARS, Ctx, Refused, call_names, host_header, sni_name
from scanengine.guard import Guard
from scanengine.scope import NameMap

APP = "app.example.com"
EDGE = "edge.example.com"
APP_IP = "192.0.2.3"                    # both names answer to this one
EDGE_OTHER = "192.0.2.4"
DENIED = "192.0.2.250"                  # in allow, in deny: a pin here is refused by the deny
FRAGILE = "192.0.2.50"                  # in allow, fragile: a pin here is refused as fragile
NAMES = NameMap(((APP, (APP_IP,)), (EDGE, (APP_IP, EDGE_OTHER))))

# an httpx call that names APP and pins it to the 192.0.2.3 APP resolved to
HTTPX_APP = ["-u", f"http://{APP_IP}:443", "-H", f"Host: {APP}", "-sni", APP,
             "-json", "-o", "httpx.jsonl"]


def a_ctx(tmp_path, names=NAMES, scope=None):
    run = tmp_path / "run"
    (run / "tls").mkdir(parents=True)
    return Ctx(scope or make_scope(["192.0.2.0/24"], deny=[f"{DENIED}/32"],
                                   fragile=[f"{FRAGILE}/32"]),
               run, tmp_path / "tpl", names=names)


@pytest.fixture
def ctx(tmp_path):
    return a_ctx(tmp_path)


def httpx_naming(host=APP, sni=APP, url=f"http://{APP_IP}:443"):
    return ["-u", url, "-H", f"Host: {host}", "-sni", sni, "-json", "-o", "httpx.jsonl"]


def test_a_name_call_with_a_host_header_and_sni_is_allowed(ctx):
    final, targets = GRAMMARS["httpx"].vet(HTTPX_APP, ctx)
    assert targets == [f"http://{APP_IP}:443"]
    assert final[final.index("-H") + 1] == f"Host: {APP}"      # the token the caller wrote
    assert final[final.index("-sni") + 1] == APP
    assert call_names(HTTPX_APP, ctx) == (APP,)


def test_a_name_not_a_target_is_refused(ctx):
    with pytest.raises(Refused, match="is not a target of this run") as got:
        GRAMMARS["httpx"].vet(httpx_naming(host="other.example.com"), ctx)
    assert "other.example.com" in str(got.value)               # it says which name it refused


def test_a_pin_that_is_not_one_of_the_names_addresses_is_refused(ctx):
    # 192.0.2.9 is in scope, but this run never resolved app.example.com to it
    with pytest.raises(Refused, match="pinned to 192.0.2.9") as got:
        GRAMMARS["httpx"].vet(httpx_naming(url="http://192.0.2.9:443"), ctx)
    assert APP in str(got.value)


def test_a_denied_pin_is_refused(tmp_path):
    # a name that resolved to a denied address: deny wins, so the pin is not even a target
    ctx = a_ctx(tmp_path, names=NameMap(((APP, (DENIED,)),)))
    with pytest.raises(Refused, match="not an in-scope literal IPv4") as got:
        GRAMMARS["httpx"].vet(httpx_naming(url=f"http://{DENIED}:443"), ctx)
    assert DENIED in str(got.value)


def test_an_unpinned_hostname_url_is_refused(ctx):
    # httpx keeps target_url, so this name would be resolved by httpx itself: refused, unpinned
    with pytest.raises(Refused) as got:
        GRAMMARS["httpx"].vet(["-u", f"https://{APP}:443", "-json", "-o", "httpx.jsonl"], ctx)
    assert APP in str(got.value)
    assert "literal IPv4" in str(got.value) or "resolved by the tool itself" in str(got.value)


def test_a_hostname_url_for_a_name_is_allowed_when_the_call_carries_the_pin(ctx):
    args = ["--quiet", "--jsonfile", f"tls/{APP}_443.json", "--ip", APP_IP,
            f"https://{APP}:443"]
    final, targets = GRAMMARS["testssl"].vet(args, ctx)
    assert targets == [f"https://{APP}:443"]
    assert final[-1] == f"https://{APP}:443"                   # URI comes last
    assert final.count("--ip") == 1 and final[final.index("--ip") + 1] == APP_IP   # not "one"
    # SPEC 353-S2 v2 (PTA 6): a name call, where a hostname is in play, still carries the guard's forced --nodns min
    assert final.count("--nodns") == 1 and final[final.index("--nodns") + 1] == "min"


def test_a_testssl_name_call_without_the_ip_pin_is_refused(ctx):
    with pytest.raises(Refused, match="not pinned") as got:
        GRAMMARS["testssl"].vet(["--quiet", "--jsonfile", f"tls/{APP}_443.json",
                                 f"https://{APP}:443"], ctx)
    assert APP in str(got.value)


def test_a_fragile_pin_is_refused(tmp_path):
    # the guard-level twin of the web stage's fragile filter: no probes through a fragile address
    ctx = a_ctx(tmp_path, names=NameMap((("frag.example.com", (FRAGILE,)),)))
    with pytest.raises(Refused, match="is fragile") as got:
        GRAMMARS["httpx"].vet(httpx_naming(host="frag.example.com", sni="frag.example.com",
                                           url=f"http://{FRAGILE}:443"), ctx)
    assert FRAGILE in str(got.value) and "frag.example.com" in str(got.value)


def test_two_names_in_one_call_are_refused(ctx):
    # one name per call, which is why the web stage makes one httpx/nuclei call per name
    with pytest.raises(Refused, match="a call names one host") as got:
        GRAMMARS["httpx"].vet(["-u", f"http://{APP_IP}:443", "-u", f"http://{EDGE_OTHER}:443",
                               "-H", f"Host: {APP}", "-sni", APP, "-sni", EDGE,
                               "-json", "-o", "httpx.jsonl"], ctx)
    assert APP in str(got.value) and EDGE in str(got.value)


def test_a_host_header_carrying_two_headers_is_refused(ctx):
    with pytest.raises(Refused):
        GRAMMARS["httpx"].vet(httpx_naming(host=f"{APP},X: 1"), ctx)


def test_a_uppercase_or_unnormalised_name_is_refused(ctx):
    # the grammar never normalises a name, it only refuses one that is not already normalised
    for bad in ("App.example.com", f"{APP}."):
        with pytest.raises(Refused):
            GRAMMARS["httpx"].vet(httpx_naming(sni=bad), ctx)


def test_a_one_letter_first_label_is_a_name_like_any_other(tmp_path):
    """`a.example.com` is a valid normalised name: refusing it refused every such run target."""
    short = "a.example.com"
    ctx = a_ctx(tmp_path, names=NameMap(((short, (APP_IP,)),)))
    GRAMMARS["httpx"].vet(httpx_naming(host=short, sni=short), ctx)
    GRAMMARS["testssl"].vet(["--quiet", "--jsonfile", f"tls/{short}_443.json", "--ip", APP_IP,
                             f"{short}:443"], ctx)
    assert call_names(httpx_naming(host=short, sni=short), ctx) == (short,)


def test_a_label_with_an_edge_hyphen_or_over_63_characters_is_refused(ctx):
    for bad in ("-app.example.com", "app-.example.com", "app.-example.com", "app.example-.com",
                "app." + "a" * 64 + ".com"):
        with pytest.raises(Refused):
            sni_name(bad, ctx)
        with pytest.raises(Refused):
            host_header(f"Host: {bad}", ctx)


def test_a_testssl_ip_one_call_still_vets_exactly_as_today(ctx):
    # the range-only call of tests/test_grammar_tools.py:22: byte-identical argv, no name anywhere
    args = ["--quiet", "--jsonfile", "tls/192.0.2.5_443.json", "192.0.2.5:443"]
    final, targets = GRAMMARS["testssl"].vet(args, ctx)
    assert final == ["--warnings", "batch", "--connect-timeout", "10", "--openssl-timeout", "10",
                     "--nodns", "min",                                  # SPEC 353-S2 v2: forced on every call
                     "--ip", "one", "--quiet", "--jsonfile",
                     str((ctx.run_dir / "tls/192.0.2.5_443.json").resolve()), "192.0.2.5:443"]
    assert targets == ["192.0.2.5:443"]
    assert call_names(args, ctx) == ()


def test_a_range_call_records_no_names(tmp_path):
    # the audit line for a range-only call keeps the keys it has today: no empty "names"
    ctx, audit = a_ctx(tmp_path), tmp_path / "audit.jsonl"
    Guard(ctx, audit, {"httpx": "/bin/true"}).vet(
        "httpx", ["-u", "http://192.0.2.5:8080", "-json", "-o", "httpx.jsonl"])
    rec = json.loads(audit.read_text().splitlines()[-1])
    assert rec["result"] == "ALLOWED"
    assert set(rec) == {"ts", "run", "result", "tool", "args", "targets"}


def test_a_nuclei_name_call_with_a_host_header_is_allowed(ctx):
    args = ["-u", f"http://{APP_IP}:443", "-H", f"Host: {APP}", "-sni", APP, "-as"]
    final, targets = GRAMMARS["nuclei"].vet(args, ctx)
    assert targets == [f"http://{APP_IP}:443"]
    assert call_names(args, ctx) == (APP,)


def test_the_name_flags_and_the_pin_are_on_the_three_grammars(ctx):
    # the web grammars take a name per call; testssl carries its own pin, once, and the range
    # call's "--ip one" now comes from defaults_before so the caller's pin can replace it
    for tool in ("nuclei", "httpx"):
        g = GRAMMARS[tool]
        assert g.name_flags == frozenset({"-H", "-sni"})
        assert {"-H", "-sni"} <= set(g.valued)                # valued: each one needs its value
        assert {"-H", "-sni"} <= g.repeatable                # one -H per -u
        assert g.name_pinned is None                         # the call's target IPs are the pin
    testssl = GRAMMARS["testssl"]
    assert testssl.name_pinned == "--ip" and "--ip" in testssl.valued
    assert "--ip" not in testssl.repeatable and "--ip" not in testssl.forced_before
    assert testssl.defaults_before == (("--ip", "one"),)
    assert GRAMMARS["testssl-mass"].defaults_before == ()
