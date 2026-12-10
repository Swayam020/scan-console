"""NEXT 346 + 416 (trace: /data/agentic/reviews-verbatim/n346-416-trace.md): a service whose root page names no
product (a bare JSON 404 from an inference server, a bare 302 from a monitoring server) got no product check, because
Pass A never held the check and Pass B picks product templates from httpx tech alone. The fix: Pass A runs the
identity checks whose own request asks the API path and whose matcher keys on the service's answer (self-hosted model
APIs in PASS_A_AI, Prometheus-style monitoring APIs in PASS_A_MONITORING) on every confirmed web service, whatever its
port, fingerprint or tech. Nothing else moves: candidates, scope minus deny, fragile hosts, -etags, the -et list.

Fixtures from several vendors (vLLM, Hugging Face TGI, llama.cpp, Prometheus 3.x and 2.x, a vmagent-style scraper),
documentation addresses only, odd port numbers on purpose: no port of ours decides anything here. FakeGuard only.
"""
import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import yaml

from helpers import FakeGuard, make_ctx, make_scope, nuclei_pass_b, pass_tree, tool_infos
from scanengine import nuclei_pass_a as _a
from scanengine import template_safety, webcarry
from scanengine.intensity import SCALE, TODAY
from scanengine.nuclei_pass_a import list_pass_a, pass_a_template_paths
from scanengine.stages import web
from test_stages import stats_line, versions_json

VLLM = "http/exposures/apis/vllm-openai-api-exposed.yaml"
TGI = "http/technologies/huggingface-tei-tgi-detect.yaml"
LLAMACPP = "http/technologies/llamacpp-detect.yaml"
PROM_UNAUTH = "http/misconfiguration/prometheus/prometheus-unauth.yaml"
PROM_FLAGS = "http/misconfiguration/prometheus/prometheus-flags.yaml"
# NEXT 564b: a Kubernetes API server answers / with a 401/403 JSON (no tech for httpx, no tag for Pass B); one GET /version
K8S_VERSION = "http/technologies/kubernetes/kubernetes-version.yaml"
NEW_AI = (VLLM, TGI, LLAMACPP)
IDENTITY = (*NEW_AI, PROM_UNAUTH, PROM_FLAGS, K8S_VERSION)
# matchers that need `"status": "success"` with a space (and, for -config, a colon after it): Prometheus answers compact
# JSON, so [J] they cannot match it; listing them would spend a request per service on nothing (trace, "Which template")
DEAD = ("http/misconfiguration/prometheus/prometheus-config.yaml",
        "http/misconfiguration/prometheus/prometheus-targets.yaml")
INSTALLED = Path("/data/agentic/nuclei-templates")


# --- the lists ------------------------------------------------------------------------------------------------------

def test_the_model_api_checks_join_the_ai_list():
    for rel in NEW_AI:
        assert rel in _a.PASS_A_AI, rel
    assert not any("/default-login/" in rel for rel in _a.PASS_A_AI)


def test_the_monitoring_list_is_the_two_prometheus_api_checks_and_not_the_dead_ones():
    assert _a.PASS_A_MONITORING == (PROM_UNAUTH, PROM_FLAGS)
    for rel in DEAD:
        assert rel not in _a.PASS_A_MONITORING and rel not in pass_a_template_paths()


def test_the_platform_list_is_the_kubernetes_version_check_alone():
    """NEXT 564b: its own explicit list (not monitoring, not AI), and nothing else from the kubernetes dirs: no kubelet or
    kube-api file rides along (a whole-dir inclusion would)."""
    assert _a.PASS_A_PLATFORM == (K8S_VERSION,)
    assert K8S_VERSION not in _a.PASS_A_MONITORING and K8S_VERSION not in _a.PASS_A_AI
    assert not any(rel.startswith("http/technologies/kubernetes/") and rel != K8S_VERSION
                   for rel in pass_a_template_paths())


def test_the_full_list_carries_every_identity_check():
    """today (and the scale fallback): main's one -t list, now with the identity checks, in list order."""
    paths = pass_a_template_paths()
    for rel in IDENTITY:
        assert rel in paths, rel
    assert paths == [*_a.PASS_A_EXPOSURE_DIRS, *_a.PASS_A_API_DOCS, *_a.PASS_A_GENERIC_MISCONFIG, *_a.PASS_A_AI,
                     *_a.PASS_A_MONITORING, *_a.PASS_A_PLATFORM]


def _plant(root, rel, tags):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"id: {path.stem}\ninfo:\n  name: {rel}\n  severity: info\n  tags: {tags}\n", encoding="utf-8")


def test_list_pass_a_selects_the_identity_checks_from_a_tree(tmp_path):
    for rel in IDENTITY:
        _plant(tmp_path, rel, "misconfig,unauth")
    for rel in DEAD:
        _plant(tmp_path, rel, "prometheus,misconfig")
    assert list_pass_a(tmp_path) == sorted(IDENTITY)


def test_an_identity_check_with_a_forced_etag_is_dropped(tmp_path):
    """Refusal path: the same excluded-tags filter as every explicit list (the guard's -etags would drop it anyway)."""
    _plant(tmp_path, VLLM, "exposure,vllm,intrusive")
    _plant(tmp_path, PROM_UNAUTH, "unauth,prometheus,default-login")
    _plant(tmp_path, PROM_FLAGS, "prometheus,misconfig")
    assert list_pass_a(tmp_path) == [PROM_FLAGS]


def test_an_identity_check_the_tree_does_not_hold_is_not_selected(tmp_path):
    """Refusal path: a listed path that is not a file in this tree is never handed over as a -t by the split."""
    _plant(tmp_path, PROM_FLAGS, "prometheus,misconfig")
    assert list_pass_a(tmp_path) == [PROM_FLAGS]


def test_an_unreadable_identity_check_is_on_the_exclusion_walk(tmp_path):
    """Fail closed: a listed file that cannot be parsed is UNREADABLE to the outside-fetch walk, whose list the guard puts
    on every nuclei call (-et), so it never runs."""
    path = tmp_path / VLLM
    path.parent.mkdir(parents=True)
    path.write_text("id: x\nhttp: [\n  - {unclosed\n")
    assert _a.outside_hosts(path) == {_a.UNREADABLE}


@pytest.mark.parametrize("tech", [[], ["Python", "Uvicorn"], ["Nginx"], ["PHP:8.2", "Apache HTTP Server"]],
                         ids=["no-tech", "uvicorn", "nginx", "php-apache"])
def test_the_split_keeps_every_identity_check_whatever_the_tech(tmp_path, tech):
    """scale (B2): allowlisted means generic (R20), even when a template's tags name a product the map knows."""
    for rel in IDENTITY:
        _plant(tmp_path, rel, "misconfig,python,nginx,php")
    _plant(tmp_path, "http/exposures/logs/nginx-access-log.yaml", "exposure,nginx")
    got = pass_a_template_paths(tech, tmp_path)
    for rel in IDENTITY:
        assert rel in got, (tech, rel)


# --- the web stage, several vendors, odd ports ------------------------------------------------------------------------

SCOPE = make_scope(["192.0.2.0/24"], fragile=["192.0.2.50/32"])
# (port, versions-stage service name, cert) per device; the port numbers are arbitrary on purpose
TABLE = {
    "192.0.2.10": [(18001, "http", False)],       # vLLM: FastAPI on uvicorn, JSON 404 at /
    "192.0.2.11": [(23080, "http", False)],       # Hugging Face TGI: JSON 404 at /, no server header
    "192.0.2.12": [(41234, "http", False)],       # llama.cpp server: its own Server header
    "192.0.2.13": [(29090, "http", False)],       # Prometheus 3.x: bare 302 to /query
    "192.0.2.14": [(30001, "https", True)],       # Prometheus 2.x behind TLS: bare 302 to /graph
    "192.0.2.15": [(18429, "http", False)],       # a vmagent-style scraper: 200 HTML, no tech
    "192.0.2.16": [(16443, "https", True)],       # a Kubernetes API server: 401 JSON at / to an anonymous caller
    "192.0.2.50": [(18001, "http", False)],       # fragile, and saying exactly what .10 says
}
# what httpx writes for each (status, content type, server, location, tech); none of it names the product
SAYS = {
    "192.0.2.10": (404, "application/json", "uvicorn", None, ["Python", "Uvicorn"]),
    "192.0.2.11": (404, "application/json", None, None, []),
    "192.0.2.12": (404, "application/json", "llama.cpp", None, []),
    "192.0.2.13": (302, "text/html; charset=utf-8", None, "/query", []),
    "192.0.2.14": (302, "text/html; charset=utf-8", None, "/graph", []),
    "192.0.2.15": (200, "text/html", None, None, []),
    "192.0.2.16": (401, "application/json", None, None, []),
    "192.0.2.50": (404, "application/json", "uvicorn", None, ["Python", "Uvicorn"]),
}


def _urls(args):
    return [args[i + 1] for i, a in enumerate(args) if a == "-u"]


def _ts(args):
    return [args[i + 1] for i, a in enumerate(args) if a == "-t"]


class Vendors:
    """httpx answers each URL as its vendor would (`says`, default SAYS); nuclei records its argv and finds nothing,
    except that a template of `hits` handed over by -t answers each -u of that call with hits[template](url)."""

    def __init__(self, run_dir, says=None, hits=None):
        self.run_dir = run_dir
        self.says = SAYS if says is None else says
        self.hits = hits or {}
        self.httpx: list[list[str]] = []
        self.nuclei: list[list[str]] = []

    def __call__(self, tool, args, log):
        out = self.run_dir / args[args.index("-o" if tool == "httpx" else "-jle") + 1]
        out.parent.mkdir(parents=True, exist_ok=True)
        urls = _urls(args)
        if tool == "httpx":
            self.httpx.append(list(args))
            rows = []
            for u in urls:
                parts = urlsplit(u)
                status, ctype, server, location, tech = self.says[parts.hostname]
                row = {"url": u, "input": u, "host": parts.hostname, "port": str(parts.port), "scheme": parts.scheme,
                       "status_code": status, "content_type": ctype, "tech": tech,
                       "hash": {"body_sha256": "b" * 64},
                       "header": {"content_type": ctype} | ({"server": server} if server else {})
                       | ({"location": location} if location else {})}
                if server:
                    row["webserver"] = server
                if location:
                    row["location"] = location
                rows.append(json.dumps(row) + "\n")
            out.write_text("".join(rows))
            return 0
        self.nuclei.append(list(args))
        out.write_text("".join(self.hits[t](u) + "\n" for t in _ts(args) if t in self.hits for u in urls))
        if not nuclei_pass_b(args):
            (self.run_dir / log).parent.mkdir(parents=True, exist_ok=True)
            (self.run_dir / log).write_text(stats_line(10 * len(urls)))
        return 0


def _run(tmp_path, intensity, table=TABLE, **vendors):
    versions_json(tmp_path, table)
    play = Vendors(tmp_path, **vendors)
    guard = FakeGuard(tmp_path, handler=play)
    ctx = make_ctx(tmp_path, guard, scope=SCOPE, profile={"nuclei": True}, tools=tool_infos("nuclei", "httpx"),
                   intensity=intensity, templates_dir=pass_tree(tmp_path / "tpl"), target_range="192.0.2.0/24")
    return play, web.run(ctx)


@pytest.mark.parametrize("intensity", [SCALE, TODAY], ids=["scale", "today"])
def test_every_vendor_service_gets_every_identity_check_on_any_port(tmp_path, intensity):
    play, result = _run(tmp_path, intensity)
    assert result.state == "done", result.reason
    pass_a = [a for a in play.nuclei if not nuclei_pass_b(a)]
    asked = {urlsplit(u).hostname for a in pass_a for u in _urls(a)}
    assert asked == {ip for ip in TABLE if ip != "192.0.2.50"}
    for args in pass_a:
        for rel in IDENTITY:
            assert rel in _ts(args), (_urls(args), rel)


@pytest.mark.parametrize("intensity", [SCALE, TODAY], ids=["scale", "today"])
def test_a_fragile_host_saying_the_same_gets_no_probe_at_all(tmp_path, intensity):
    """Refusal path: fragile hosts are dropped before httpx, so no identity check (no web probe) reaches one."""
    play, _result = _run(tmp_path, intensity)
    every = [u for a in (*play.httpx, *play.nuclei) for u in _urls(a)]
    assert every and not any(urlsplit(u).hostname == "192.0.2.50" for u in every)


# NEXT 564b end to end: a Kubernetes API on 6443 whose root gives httpx a 401 JSON and no tech, beside a fragile host saying
# the same. nuclei answers kubernetes-version only when a call hands that template over (-t), as the real one would.
K8S_TABLE = {"192.0.2.10": [(6443, "https", True)], "192.0.2.50": [(6443, "https", True)]}
K8S_SAYS = {ip: (401, "application/json", None, None, []) for ip in K8S_TABLE}


def _k8s_answer(url):
    from test_next403_end_of_life import k8s
    parts = urlsplit(url)
    return k8s(parts.hostname, "v1.27.3", port=str(parts.port))


@pytest.mark.parametrize("intensity", [SCALE, TODAY], ids=["scale", "today"])
def test_a_kubernetes_api_naming_no_tech_yields_its_end_of_life_finding(tmp_path, intensity):
    """The web stage hands kubernetes-version to the confirmed service's Pass A call; its extracted v1.27.3 reaches
    nuclei.jsonl and analyse reads it against the pinned eol table (run start injected: 2026-12-01, so 1.27's 2024-07-16
    is over 365 days back: high). The fragile twin is never asked, so it is in no finding."""
    from test_next403_end_of_life import mine, run_all
    from vuln_fixture import vport

    (tmp_path / "web").mkdir()
    _play, result = _run(tmp_path / "web", intensity, table=K8S_TABLE, says=K8S_SAYS,
                        hits={K8S_VERSION: _k8s_answer})
    assert result.state == "done", result.reason
    lines = (tmp_path / "web" / web.MERGED_JSONL).read_text().splitlines()
    hosts = {ip: [vport(6443, "https", "", "", [])] for ip in K8S_TABLE}
    _run_dir, data = run_all(tmp_path / "analyse", lines, hosts=hosts)
    f = mine(data)["end-of-life:kubernetes-1.27"]
    assert [d["id"] for d in f["devices"]] == ["192.0.2.10"]
    assert f["severity"] == "high" and "v1.27.3" in f["action"] and "2024-07-16" in f["action"]


@pytest.mark.parametrize("intensity", [SCALE, TODAY], ids=["scale", "today"])
def test_a_host_outside_the_candidates_is_never_asked(tmp_path, intensity):
    """The identity checks add templates, never targets: every -u a call carries is one of the table's services."""
    play, _result = _run(tmp_path, intensity)
    allowed = {f"{'https' if cert else 'http'}://{ip}:{port}" for ip, ps in TABLE.items() for port, _s, cert in ps}
    for args in play.nuclei:
        assert set(_urls(args)) <= allowed


def test_an_identity_check_on_the_guards_exclusion_list_is_not_handed_over(tmp_path):
    """Refusal path: a listed file on the guard's -et list (outside fetch, template safety, the pinned deny list) is
    dropped from every Pass A -t list before the call, like any other Pass A file (NEXT 352)."""
    from test_web_parallel import Play, SafetyGuard, pass_a_t

    versions_json(tmp_path, {"192.0.2.13": TABLE["192.0.2.13"]})
    play = Play(tmp_path)
    guard = SafetyGuard(tmp_path, play, excluded={PROM_UNAUTH, VLLM})
    ctx = make_ctx(tmp_path, guard, scope=SCOPE, profile={"nuclei": True}, tools=tool_infos("nuclei", "httpx"),
                   intensity=SCALE, templates_dir=pass_tree(tmp_path / "tpl"))
    result = web.run(ctx)
    lists = [pass_a_t(a) for a, _l in play.nuclei if not nuclei_pass_b(a)]
    assert lists and result.state == "done"
    for t in lists:
        assert PROM_UNAUTH not in t and VLLM not in t
        assert PROM_FLAGS in t and TGI in t


# --- the carry: a baseline from before the identity checks is no baseline ------------------------------------------

def test_both_pass_a_rules_moved_so_no_older_baseline_is_carried():
    """A carried service skips Pass A for up to 7 days; without the bump it would skip the new checks too
    (NEXT 346/416: v9 -> v11, v10 -> v12; NEXT 564b kubernetes-version: v11 -> v13, v12 -> v14)."""
    assert _a.PASS_A_RULE == "A-recommended/v13"
    assert webcarry.PASS_A_SPLIT_RULE == "A-recommended/v14"


@pytest.mark.parametrize("old,new", [("A-recommended/v9", "A-recommended/v13"),
                                     ("A-recommended/v10", "A-recommended/v14"),
                                     ("A-recommended/v11", "A-recommended/v13"),
                                     ("A-recommended/v12", "A-recommended/v14")],
                         ids=["full-416", "split-416", "full-564b", "split-564b"])
def test_a_baseline_under_the_old_rule_is_refused(tmp_path, old, new):
    from test_webcarry import NUCLEI, SCOPE as CARRY_SCOPE, TPL, current, hx, make_run
    from scanengine.nuclei_pass_b import PASS_B_AS_RULE
    make_run(tmp_path, "20261113_100000", httpx=[hx()],
             web_counts={"findings": 0, "pass_a_rule": old, "pass_b_rule": PASS_B_AS_RULE} | TPL)
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=CARRY_SCOPE, pass_a_rule=new)
    assert base is None and "Pass A rule" in why


# --- the pinned tree: each identity check is a plain read of the target (skips without the tree) --------------------

@pytest.fixture(scope="module")
def installed_selection():
    return set(list_pass_a(INSTALLED))          # one walk of the pinned tree for every case below


@pytest.mark.skipif(not INSTALLED.is_dir(), reason="no installed nuclei-templates tree")
@pytest.mark.parametrize("rel", IDENTITY)
def test_each_identity_check_in_the_pinned_tree_is_a_small_safe_read(rel, installed_selection):
    path = INSTALLED / rel
    assert path.is_file(), rel
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert template_safety.unsafe_reasons(data, INSTALLED, path) == set(), rel      # GET only, no burst, no payloads
    assert not _a._tags(path) & _a._EXCLUDED_TAGS, rel
    assert _a.outside_hosts(path) == set(), rel                                       # every origin is the target
    assert int(data["info"]["metadata"]["max-request"]) <= 2, rel                     # the time cost in the trace
    assert rel in installed_selection
