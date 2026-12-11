"""Pass A template selection is a versioned path rule, pinned on a fixture tree — never the live
nuclei-templates checkout, which changes with updates.
"""
from pathlib import Path

from helpers import FIXTURES
from scanengine.nuclei_pass_a import (
    PASS_A_AI,
    PASS_A_API_DOCS,
    PASS_A_DETECT,
    PASS_A_EXPOSURE_DIRS,
    PASS_A_GENERIC_MISCONFIG,
    PASS_A_MONITORING,
    PASS_A_RULE,
    first_nuclei_stats,
    list_pass_a,
    parse_nuclei_stats,
    parse_services_without_tags,
    pass_a_template_paths,
    requests_per_service,
)

FIXTURE_TREE = FIXTURES / "nuclei-pass-a"

# The disclosure a CDN-fronted application is judged on, pinned as a promise: the lists below
# say "we selected these", they do not copy the source's own strings. The x-powered-by path is
# what fix wave F6 dropped: no such file in an installed nuclei-templates v10.5.2 (measured
# 17 Nov), so it never ran and only made nuclei skip a -t path in silence.
MISSING_HEADER_TEMPLATE = "http/misconfiguration/http-missing-security-headers.yaml"
TECH_DISCLOSURE_TEMPLATE = "http/technologies/x-powered-by.yaml"

# The fixture is a miniature of A-recommended: 6 category-leak templates (plus one etag-excluded),
# 1 allowlisted API-docs template, 3 allowlisted generic misconfig paths (the header check above,
# the open-proxy check and webdav), and several product/tech/ssl files that must not be selected —
# one of them the F6-dropped path below, which the fixture tree still holds.
FIXTURE_SELECTED = [
    "http/exposures/apis/swagger-api.yaml",
    "http/exposures/backups/keep-backup.yaml",
    "http/exposures/configs/keep-config.yaml",
    "http/exposures/files/keep-file.yaml",
    "http/exposures/files/nested/keep-file-nested.yaml",
    "http/exposures/logs/keep-log.yaml",
    "http/exposures/tokens/keep-token.yaml",
    MISSING_HEADER_TEMPLATE,
    "http/misconfiguration/webdav-enabled.yaml",
]


def test_pass_a_rule_is_versioned_a_recommended():
    # NEXT 110 F10: the outside-fetch list changed what Pass A runs, so both ids moved (v5 -> v7,
    # split v6 -> v8; v6 is taken by the NEXT 93 split, so the full set skips it)
    from scanengine.webcarry import PASS_A_SPLIT_RULE
    assert PASS_A_RULE == "A-recommended/v13"            # NEXT 118 moved them again (v7 -> v9, v8 -> v10)
    assert PASS_A_SPLIT_RULE == "A-recommended/v14"      # NEXT 346/416 (v9 -> v11, v10 -> v12), 564b (v11 -> v13, v12 -> v14)
    assert PASS_A_EXPOSURE_DIRS == (
        "http/exposures/files",
        "http/exposures/configs",
        "http/exposures/tokens",
        "http/exposures/logs",
        "http/exposures/backups",
    )
    assert len(PASS_A_API_DOCS) == 10
    assert "http/exposures/apis/swagger-api.yaml" in PASS_A_API_DOCS
    assert "http/exposures/apis/openapi.yaml" in PASS_A_API_DOCS
    assert len(PASS_A_GENERIC_MISCONFIG) == 35       # NEXT 93: open-proxy-external is out
    assert "http/misconfiguration/webdav-enabled.yaml" in PASS_A_GENERIC_MISCONFIG
    assert "http/misconfiguration/proxy/open-proxy-external.yaml" not in PASS_A_GENERIC_MISCONFIG
    assert "http/misconfiguration/laravel-debug.yaml" not in PASS_A_GENERIC_MISCONFIG


def test_the_selected_templates_include_the_security_header_check():
    """A name run cannot lose the header findings in silence: the missing-security-header check is
    allowlisted, is one of the -t values Pass A hands nuclei, and the fixture tree selects it."""
    assert MISSING_HEADER_TEMPLATE in PASS_A_GENERIC_MISCONFIG
    assert MISSING_HEADER_TEMPLATE in pass_a_template_paths()
    assert MISSING_HEADER_TEMPLATE in list_pass_a(FIXTURE_TREE)


def test_the_tech_disclosure_path_is_no_longer_allowlisted():
    """F6: the x-powered-by path was removed after measuring an installed nuclei-templates v10.5.2
    (no such file there; nuclei skipped the -t silently, so the effective selection never changed).
    A tree that does hold the file must not select it either — the rule, not the tree, says no."""
    assert TECH_DISCLOSURE_TEMPLATE not in PASS_A_GENERIC_MISCONFIG
    assert TECH_DISCLOSURE_TEMPLATE not in pass_a_template_paths()
    assert (FIXTURE_TREE / TECH_DISCLOSURE_TEMPLATE).exists()      # the file is there…
    assert TECH_DISCLOSURE_TEMPLATE not in list_pass_a(FIXTURE_TREE)   # …and still not selected


def test_list_pass_a_pins_count_and_paths_on_the_fixture_tree():
    selected = list_pass_a(FIXTURE_TREE)
    assert selected == FIXTURE_SELECTED
    assert len(selected) == 9


def test_list_pass_a_drops_excluded_tags_and_product_or_tech_paths():
    selected = set(list_pass_a(FIXTURE_TREE))
    assert "http/exposures/backups/php-backup-fuzz.yaml" not in selected
    assert "http/exposures/apis/grafana-api.yaml" not in selected
    assert "http/misconfiguration/laravel-debug.yaml" not in selected
    assert "http/misconfiguration/wordpress/wp-debug.yaml" not in selected
    assert "http/technologies/tech-detect.yaml" not in selected
    assert "http/exposed-panels/phpmyadmin-panel.yaml" not in selected
    assert "ssl/expired-cert.yaml" not in selected


def test_pass_a_template_paths_are_dirs_plus_allowlists_not_whole_trees():
    paths = pass_a_template_paths()
    assert paths[:5] == list(PASS_A_EXPOSURE_DIRS)
    assert set(paths[5:]) == (set(PASS_A_API_DOCS) | set(PASS_A_GENERIC_MISCONFIG)
                              | set(PASS_A_AI) | set(PASS_A_MONITORING) | set(_a.PASS_A_PLATFORM))
    assert "http/exposures" not in paths
    assert "http/misconfiguration" not in paths
    assert "http/technologies" not in paths
    assert "http/exposed-panels" not in paths
    assert "ssl" not in paths


# --- AI3: the AI exposure checks, as an explicit list (rule v2) -------------------------------------

def tree_with(tmp_path, rel, tags):
    """One template file planted in a miniature tree, with these tags."""
    path = tmp_path / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"id: {rel.rsplit('/', 1)[-1]}\ninfo:\n  name: {rel}\n  severity: info\n"
                    f"  tags: {tags}\n", encoding="utf-8")
    return tmp_path


def test_pass_a_ai_is_the_eleven_ai_service_templates():
    assert PASS_A_AI == (
        "http/misconfiguration/ollama-improper-authorization.yaml",
        "http/misconfiguration/litellm-unauth-model-exposure.yaml",
        "http/exposed-panels/ollama-llm-panel.yaml",
        "http/exposed-panels/anythingllm-panel.yaml",
        "http/exposed-panels/fooocus-panel.yaml",
        "http/technologies/comfyui-detect.yaml",
        "http/technologies/langflow-detect.yaml",
        "http/technologies/litellm-swagger-detect.yaml",
        # NEXT 346: the inference-server API checks (vLLM, Hugging Face TGI/TEI, llama.cpp)
        "http/exposures/apis/vllm-openai-api-exposed.yaml",
        "http/technologies/huggingface-tei-tgi-detect.yaml",
        "http/technologies/llamacpp-detect.yaml",
    )
    # detect and misconfig only: the guard's forced -etags drop default-login anyway (AI3)
    assert not any("/default-login/" in rel for rel in PASS_A_AI)
    assert len(PASS_A_AI) == 11


def test_pass_a_template_paths_include_the_ai_templates():
    paths = pass_a_template_paths()
    for rel in PASS_A_AI:
        assert rel in paths
    assert len(paths) == (5 + len(PASS_A_API_DOCS) + len(PASS_A_GENERIC_MISCONFIG) + len(PASS_A_AI)
                          + len(PASS_A_MONITORING) + len(_a.PASS_A_PLATFORM))


def test_list_pass_a_selects_the_ai_templates_and_drops_a_default_login_one(tmp_path):
    for rel in PASS_A_AI:
        tree_with(tmp_path, rel, "ai,misconfig")
    tree_with(tmp_path, "http/default-login/ollama-default-login.yaml", "default-login,ai")
    assert list_pass_a(tmp_path) == sorted(PASS_A_AI)


def test_list_pass_a_drops_an_ai_template_the_forced_etags_would_exclude(tmp_path):
    """Same is_file + excluded-tags filter as the other explicit lists: a tagged AI template goes."""
    tree_with(tmp_path, "http/technologies/comfyui-detect.yaml", "tech,fuzz")
    tree_with(tmp_path, "http/exposed-panels/ollama-llm-panel.yaml", "panel,exposed")
    assert list_pass_a(tmp_path) == ["http/exposed-panels/ollama-llm-panel.yaml"]


def test_list_pass_a_says_nothing_about_ai_templates_the_tree_does_not_have(tmp_path):
    tree_with(tmp_path, "http/misconfiguration/webdav-enabled.yaml", "misc")
    assert list_pass_a(tmp_path) == ["http/misconfiguration/webdav-enabled.yaml"]


def test_parse_nuclei_stats_reads_requests_total():
    line = ("[0:00:30] | Templates: 10/723 | Hosts: 1/3 | RPS: 50 | "
            "Errors: 0 | Requests: 2006/106880 (1%)")
    assert parse_nuclei_stats(line) == (2006, 106880)
    assert first_nuclei_stats("noise\n" + line + "\n[0:01:00] | Requests: 4000/106880 (3%)\n") == (
        2006, 106880)
    assert parse_nuclei_stats("not a stats line") is None
    assert parse_nuclei_stats("Requests: 0/0") is None
    torn = first_nuclei_stats("noise\n[0:00:30] | Requests: 12/10", complete_lines_only=True)
    assert torn is None


def test_parse_services_without_tags_counts_skip_lines():
    log = (
        "running on http://192.0.2.2:80\n"
        "[INF] Skipping automatic scan since no tags were found\n"
        "running on http://192.0.2.3:443\n"
        "templates selected: foo,bar\n"
        "[INF] Skipping automatic scan since no tags were found\n"
    )
    assert parse_services_without_tags(log) == 2
    assert parse_services_without_tags("all good\n") == 0


def test_requests_per_service_is_total_over_services():
    assert requests_per_service(16600, 1) == 16600
    assert requests_per_service(16600, 2) == 8300
    assert requests_per_service(100, 3) == 100 / 3


# --- B2: generic / per-product split, made at runtime from each template's tags (R16) ---------------

def split_tree(tmp_path):
    """Generic exposure templates plus two product ones (lighttpd, nginx) the rule selects, and an
    unnamed-product one (tags name no product in config/pass-b-tags.yml), which stays generic."""
    for rel, tags in (
        ("http/exposures/files/keep-file.yaml", "exposure,generic"),
        ("http/exposures/configs/keep-config.yaml", "exposure,generic"),
        ("http/exposures/configs/obscure-product-config.yaml", "exposure,someobscureproduct"),
        ("http/exposures/logs/lighttpd-error-log.yaml", "exposure,lighttpd"),
        ("http/exposures/logs/nginx-access-log.yaml", "exposure,logs,nginx"),
        ("http/exposures/tokens/php-token.yaml", "exposure,php"),
    ):
        tree_with(tmp_path, rel, tags)
    return tmp_path


GENERIC = ["http/exposures/configs/keep-config.yaml",
           "http/exposures/configs/obscure-product-config.yaml",
           "http/exposures/files/keep-file.yaml"]
LIGHTTPD = "http/exposures/logs/lighttpd-error-log.yaml"
NGINX = "http/exposures/logs/nginx-access-log.yaml"
PHP = "http/exposures/tokens/php-token.yaml"


def test_none_tech_returns_full_list():
    """Today's list, exactly: dirs then the allowlists, in the order main hands them to nuclei."""
    full = [*PASS_A_EXPOSURE_DIRS, *PASS_A_API_DOCS, *PASS_A_GENERIC_MISCONFIG, *PASS_A_AI, *PASS_A_MONITORING,
            *_a.PASS_A_PLATFORM]
    assert pass_a_template_paths() == full
    assert pass_a_template_paths(None) == full
    assert pass_a_template_paths(None, FIXTURE_TREE) == full


def test_golden_argv_under_today_is_mains_list():
    argv = [a for path in pass_a_template_paths(None) for a in ("-t", path)]
    assert argv[0::2] == ["-t"] * 64                  # NEXT 346/416: + 3 AI, + 2 monitoring; 564b: + 1 platform
    assert argv[1:10:2] == list(PASS_A_EXPOSURE_DIRS)
    assert argv[1::2][5:] == [*PASS_A_API_DOCS, *PASS_A_GENERIC_MISCONFIG, *PASS_A_AI, *PASS_A_MONITORING,
                              *_a.PASS_A_PLATFORM]


def test_generic_always_included(tmp_path):
    tree = split_tree(tmp_path)
    assert pass_a_template_paths([], tree) == GENERIC
    assert pass_a_template_paths(["Nginx"], tree)[:3] == GENERIC


def test_product_templates_only_with_matching_tech(tmp_path):
    tree = split_tree(tmp_path)
    assert pass_a_template_paths(["lighttpd:1.4.71"], tree) == sorted([*GENERIC, LIGHTTPD])
    assert pass_a_template_paths(["nginx", "PHP:8.1"], tree) == sorted([*GENERIC, NGINX, PHP])
    assert NGINX not in pass_a_template_paths(["lighttpd"], tree)


def test_split_covers_the_selection_exactly(tmp_path):
    """generic + every product's templates == list_pass_a, disjoint."""
    tree = split_tree(tmp_path)
    every = ["lighttpd", "Nginx", "PHP"]
    assert pass_a_template_paths(every, tree) == list_pass_a(tree)
    product = set(pass_a_template_paths(every, tree)) - set(pass_a_template_paths([], tree))
    assert product == {LIGHTTPD, NGINX, PHP}
    assert not product & set(GENERIC)


def test_a_tech_with_no_tree_to_split_gets_the_full_list():
    assert pass_a_template_paths(["Nginx"], None) == pass_a_template_paths()
    assert pass_a_template_paths(["Nginx"], Path("/nonexistent-tree")) == pass_a_template_paths()


def test_templates_per_service_before_and_after(tmp_path):
    tree = split_tree(tmp_path)
    before = len(list_pass_a(tree))
    after_plain = len(pass_a_template_paths([], tree))
    after_nginx = len(pass_a_template_paths(["Nginx"], tree))
    assert (before, after_plain, after_nginx) == (6, 3, 4)


def test_empty_or_unreadable_tag_map_returns_full_list(tmp_path):
    (tmp_path / "http" / "exposed-panels").mkdir(parents=True)
    (tmp_path / "http" / "exposed-panels" / "x.yaml").write_text("id: x\ninfo:\n  tags: panel\n")
    full = pass_a_template_paths()
    assert pass_a_template_paths(["nginx"], tmp_path, tag_map={}) == full


def test_unreadable_map_file_returns_full_list(tmp_path, monkeypatch):
    import scanengine.nuclei_pass_b as pb
    (tmp_path / "http").mkdir()
    monkeypatch.setattr(pb, "PASS_B_TAGS_FILE", tmp_path / "missing.yml")
    monkeypatch.setattr(pb.load_tag_map, "__defaults__", (tmp_path / "missing.yml",))
    assert pass_a_template_paths(["nginx"], tmp_path) == pass_a_template_paths()


# --- R20: allowlists stay generic, vendor/OS tags are not product tags, empty split = full list -----

def test_allowlisted_templates_stay_generic_whatever_their_tags(tmp_path):
    for rel in (*PASS_A_GENERIC_MISCONFIG[:1], *PASS_A_API_DOCS[:1], *PASS_A_AI[:1]):
        tree_with(tmp_path, rel, "misconfig,nginx,php")
    tree_with(tmp_path, "http/exposures/files/keep-file.yaml", "exposure,generic")
    allow = sorted([PASS_A_GENERIC_MISCONFIG[0], PASS_A_API_DOCS[0], PASS_A_AI[0]])
    expected = sorted([*allow, "http/exposures/files/keep-file.yaml"])
    assert pass_a_template_paths(None, tmp_path) == pass_a_template_paths()
    assert pass_a_template_paths([], tmp_path) == expected
    assert pass_a_template_paths(["Apache HTTP Server"], tmp_path) == expected


def test_vendor_and_os_tags_are_not_product_tags_for_pass_a(tmp_path):
    for name, tags in (("a", "exposure,apache"), ("b", "exposure,microsoft"),
                       ("c", "exposure,windows"), ("d", "exposure,nginx")):
        tree_with(tmp_path, f"http/exposures/logs/{name}.yaml", tags)
    assert pass_a_template_paths([], tmp_path) == [
        "http/exposures/logs/a.yaml", "http/exposures/logs/b.yaml", "http/exposures/logs/c.yaml"]


def test_an_empty_split_returns_the_full_list_never_no_t(tmp_path):
    tree_with(tmp_path, "http/exposures/logs/nginx-access-log.yaml", "exposure,nginx")
    assert pass_a_template_paths([], tmp_path) == pass_a_template_paths()
    assert pass_a_template_paths([], tmp_path, tag_map={"nginx": ["nginx"]}) == pass_a_template_paths()


# --- TECHWAF-1 (Swayam 24 Nov): the detect templates join every split call, not the full list --------

def test_pass_a_detect_is_tech_and_waf_detect():
    assert PASS_A_DETECT == ("http/technologies/tech-detect.yaml",
                             "http/technologies/waf-detect.yaml")
    assert not set(PASS_A_DETECT) & set(pass_a_template_paths())     # today's list is unchanged


def test_split_adds_both_to_every_call_whatever_httpx_saw(tmp_path):
    tree_with(tmp_path, "http/technologies/tech-detect.yaml", "tech,discovery")
    tree_with(tmp_path, "http/technologies/waf-detect.yaml", "waf,tech,misc,discovery")
    tree_with(tmp_path, "http/exposures/files/keep-file.yaml", "exposure")
    for tech in ([], ["lighttpd"], ["Nginx"]):
        assert set(PASS_A_DETECT) <= set(pass_a_template_paths(tech, tmp_path))


def test_split_drops_a_detect_template_the_forced_etags_exclude_or_the_tree_lacks(tmp_path):
    tree_with(tmp_path, "http/technologies/tech-detect.yaml", "tech,intrusive")
    tree_with(tmp_path, "http/exposures/files/keep-file.yaml", "exposure")
    paths = pass_a_template_paths([], tmp_path)
    assert "http/technologies/tech-detect.yaml" not in paths
    assert "http/technologies/waf-detect.yaml" not in paths        # not in this tree


def test_an_empty_split_keeps_the_detect_templates(tmp_path):
    """Review minor M1: kept empty → the full list, and the split still adds the two detect templates."""
    tree_with(tmp_path, "http/technologies/tech-detect.yaml", "tech,discovery")
    tree_with(tmp_path, "http/technologies/waf-detect.yaml", "waf,tech")
    tree_with(tmp_path, "http/exposures/files/nginx-only.yaml", "exposure,nginx")
    assert pass_a_template_paths([], tmp_path) == [*pass_a_template_paths(), *PASS_A_DETECT]


# NEXT 93: no template of ours makes a target (or the scanner, with a secret found on the target) fetch an outside URL.
import pytest as _pytest

from scanengine import nuclei_pass_a as _a

INSTALLED = Path("/data/agentic/nuclei-templates")


def test_the_open_proxy_external_template_is_not_in_pass_a():
    # it makes the target fetch https://test.s3.amazonaws.com and an interactsh URL; its tags carry no `oast`
    assert "http/misconfiguration/proxy/open-proxy-external.yaml" not in pass_a_template_paths()
    assert "http/misconfiguration/proxy/open-proxy-external.yaml" in _a.OUTSIDE_FETCH_TEMPLATES


def _template(tmp_path, name, body):
    f = tmp_path / name
    f.write_text("id: t\ninfo: {name: t, severity: info, tags: t}\n" + body)
    return f


def test_outside_hosts_finds_a_literal_host_a_raw_host_header_and_interactsh_but_not_the_targets_own(tmp_path):
    own = _template(tmp_path, "own.yaml", "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n"
                    "    matchers:\n      - type: word\n        words: [\"X-Interactsh-Version\", \"https://example.org\"]\n")
    assert _a.outside_hosts(own) == set()                     # a matcher word is the response's, not a request
    path = _template(tmp_path, "path.yaml", "http:\n  - method: GET\n    path:\n      - \"https://test.s3.amazonaws.com/x\"\n")
    assert _a.outside_hosts(path) == {"test.s3.amazonaws.com"}
    raw = _template(tmp_path, "raw.yaml", "http:\n  - raw:\n      - |\n        @Host: https://api.github.com:443\n"
                    "        GET /user HTTP/1.1\n        Host: api.github.com\n")
    assert _a.outside_hosts(raw) == {"api.github.com"}
    oast = _template(tmp_path, "oast.yaml", "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n"
                     "    headers:\n      X: \"http://{{interactsh-url}}\"\n")
    assert _a.outside_hosts(oast) == {"interactsh", "{{interactsh-url}}"}      # NEXT 118: interactsh-url is no target variable either


@_pytest.mark.skipif(not INSTALLED.is_dir(), reason="no installed nuclei-templates tree")
def test_every_selected_template_that_makes_an_outside_request_is_excluded_by_the_pinned_list():
    selected = {*_a.list_pass_a(INSTALLED), *_a.detect_paths(INSTALLED)}
    found = {rel: _a.outside_hosts(INSTALLED / rel) for rel in selected}
    outside = {rel for rel, hosts in found.items() if any(not h.startswith("<origin") for h in hosts)}   # named hosts
    assert outside <= set(_a.OUTSIDE_FETCH_TEMPLATES), sorted(outside - set(_a.OUTSIDE_FETCH_TEMPLATES))
    # NEXT 118: the origin backstop also excludes a selected template whose origin cannot be proved; that costs few
    undecided = {rel for rel, hosts in found.items() if hosts and rel not in outside}
    # NEXT 118 N4: the measured cost, named so a new loss or a template that leaves the set is seen. NEXT 338 (1 Dec, templates
    # v10.5.3): mcp-streamable-http-exposure left it (its every origin is now the target); was 3 at NEXT 118
    assert undecided == {"http/exposures/files/vtigercrm-data-exposed.yaml",
                         "http/misconfiguration/x-backend-server-header-detect.yaml"}, sorted(undecided)   # extractor named hostname, M1
    # the list holds nothing the engine could never select, so a template update that renames one is noticed
    assert all((INSTALLED / rel).is_file() for rel in _a.OUTSIDE_FETCH_TEMPLATES), "a pinned path is gone from the tree"


# NEXT 110 (NEXT 93 review m2): the seven request shapes the first detector missed. Each is a template that makes a request
# naming a host outside the target; the whole list of flagged shapes is excluded (open-redirect style ones included: a
# structure cannot tell a target that fetches the URL from one that only redirects to it, so the safe default wins).
SHAPES = {
    "bare-host-header": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: api.example-vendor.io:443\n",
    "absolute-form": "http:\n  - raw:\n      - |\n        GET http://collector.example-vendor.io/x HTTP/1.1\n        Host: {{Hostname}}\n",
    "variables-host": "variables:\n  callback: \"collector.example-vendor.io\"\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x?u={{callback}}\"\n",
    "url-in-body": "http:\n  - method: POST\n    path:\n      - \"{{BaseURL}}/x\"\n    body: \"url=http://oast.example-vendor.io/a\"\n",
    "payload-host": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x?h={{payload}}\"\n    payloads:\n      payload:\n        - \"{{Hostname}}.oast.example-vendor.io\"\n",
    "javascript": "javascript:\n  - code: |\n      const r = fetch('https://api.example-vendor.io/v1');\n    args:\n      Host: \"{{Host}}\"\n",
    "dns": "dns:\n  - name: \"{{FQDN}}\"\n    type: A\n    resolvers:\n      - \"resolver.example-vendor.io:53\"\n",
}


@_pytest.mark.parametrize("shape", sorted(SHAPES))
def test_the_detector_flags_every_request_shape_that_names_an_outside_host(tmp_path, shape):
    f = _template(tmp_path, f"{shape}.yaml", SHAPES[shape])
    assert _a.outside_hosts(f), f"{shape} was missed"


def test_the_detector_still_ignores_the_targets_own_requests_in_every_shape(tmp_path):
    own = {
        "raw-own-host": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: {{Hostname}}\n",
        "raw-own-host-port": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: {{Hostname}}:8080\n",
        "variables-local": "variables:\n  n: \"{{rand_text_alpha(5)}}\"\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/{{n}}\"\n",
        "body-own": "http:\n  - method: POST\n    path:\n      - \"{{BaseURL}}/x\"\n    body: \"a=b\"\n",
        "dns-default": "dns:\n  - name: \"{{FQDN}}\"\n    type: A\n",
        "localhost": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x?u=http://127.0.0.1/\"\n",
    }
    for name, body in own.items():
        assert _a.outside_hosts(_template(tmp_path, f"{name}.yaml", body)) == set(), name


# security review of 3f2f49b: lookalike local hosts, other schemes, other protocol blocks, host/address keys
MORE_SHAPES = {
    "lookalike-127": "http:\n  - method: GET\n    path:\n      - \"http://127.evil.example-vendor.io/x\"\n",
    "lookalike-localhost": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x?u=http://localhost.evil.example-vendor.io/\"\n",
    "ftp-scheme": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x?u=ftp://files.example-vendor.io/a\"\n",
    "gopher-scheme": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x?u=gopher://files.example-vendor.io:70/a\"\n",
    "websocket": "websocket:\n  - address: \"wss://ws.example-vendor.io/x\"\n",
    "whois": "whois:\n  - query: \"{{Host}}\"\n    server: \"whois.example-vendor.io\"\n",
    "flow-block": "flow:\n  - url: \"https://api.example-vendor.io/x\"\n",
    "network-host": "tcp:\n  - host:\n      - \"collector.example-vendor.io:9000\"\n    inputs:\n      - data: \"x\"\n",
    "ssl-address": "ssl:\n  - address: \"{{Host}}:{{Port}}\"\n    host: \"collector.example-vendor.io\"\n",
    "javascript-arg-host": "javascript:\n  - code: |\n      1\n    args:\n      Host: \"collector.example-vendor.io\"\n",
    "unknown-block": "somethingnew:\n  - target: \"https://api.example-vendor.io/x\"\n",
}


@_pytest.mark.parametrize("shape", sorted(MORE_SHAPES))
def test_the_detector_flags_the_review_shapes(tmp_path, shape):
    assert _a.outside_hosts(_template(tmp_path, f"{shape}.yaml", MORE_SHAPES[shape])), f"{shape} was missed"


def test_real_local_hosts_stay_unflagged_with_or_without_a_port(tmp_path):
    for host in ("localhost", "localhost:8080", "127.0.0.1", "127.0.0.1:9", "127.1.2.3", "0.0.0.0", "[::1]:80"):
        body = f"http:\n  - method: GET\n    path:\n      - \"{{{{BaseURL}}}}/x?u=http://{host}/\"\n"
        assert _a.outside_hosts(_template(tmp_path, "l.yaml", body)) == set(), host


# NEXT 110 xhigh verdict (41cd92f): F2 performance, F3 target-as-proxy templates, F4 unreadable templates are excluded
def test_the_detector_is_linear_on_a_huge_blob_of_letters(tmp_path):
    """F2: the scheme pattern was quadratic: 20 kB of letters took 4.5 s. 200 kB must stay far under a second."""
    import time
    blob = "a" * 200_000
    f = _template(tmp_path, "blob.yaml", f"http:\n  - method: POST\n    path:\n      - \"{{{{BaseURL}}}}/x\"\n    body: \"{blob}\"\n")
    t = time.thread_time()                          # NEXT 326: this thread's CPU, so a loaded suite cannot flake it
    assert _a.outside_hosts(f) == set()
    assert time.thread_time() - t < 0.5


# F2's first fix anchored the scheme with a lookbehind, which un-flagged 5 real templates (CVE-2011-5252's
# `ReturnUrl=%2f%2fhttp://interact.sh%3f`): a scheme glued to a percent-escape or to a long word is still a URL
GLUED_SCHEMES = {
    "after-percent-escapes": "ReturnUrl=%2f%2fhttp://evil.example%3f",
    "after-encoded-equals": "u%3dhttps://evil.example/x",
    "after-encoded-quote": "%3Ca%20href=%22http://evil.example/x%22%3E",
    "after-a-long-word": "x" * 40 + "https://evil.example/x",
}


@_pytest.mark.parametrize("query", GLUED_SCHEMES.values(), ids=GLUED_SCHEMES.keys())
def test_a_url_glued_to_the_text_before_it_is_still_flagged(tmp_path, query):
    f = _template(tmp_path, "glued.yaml", f"http:\n  - method: GET\n    path:\n      - \"{{{{BaseURL}}}}/?{query}\"\n")
    # the host may keep a trailing escape (`evil.example%3f`): an encoded host must stay flagged, so `%` is a host character
    assert {h.split("%")[0] for h in _a.outside_hosts(f)} == {"evil.example"}


def test_the_detector_is_linear_on_near_miss_schemes(tmp_path):
    """F2 without the lookbehind: 200 kB of words that almost start a URL (`aaa...:/`), or of long words each glued to
    a `://` (every scheme check reads its whole 31-character window), stays fast too."""
    import time
    for name, blob in (("near", ("a" * 50 + ":/") * 4000), ("glued", ("x" * 40 + "://") * 4500)):
        f = _template(tmp_path, f"{name}.yaml", f"http:\n  - method: POST\n    path:\n      - \"{{{{BaseURL}}}}/x\"\n    body: \"{blob}\"\n")
        t = time.thread_time()                      # NEXT 326: thread CPU, not the wall clock
        _a.outside_hosts(f)
        assert time.thread_time() - t < 0.5, name


PROXY_SHAPES = {
    "absolute-form-payload-host": "http:\n  - raw:\n      - |\n        GET http://{{hostval}}/latest/meta-data/ HTTP/1.1\n"
                                  "        Host: {{hostval}}\n    payloads:\n      hostval:\n        - aws.oast.online\n",
    "at-host-variable": "http:\n  - raw:\n      - |\n        @Host: http://{{hostval}}\n        GET / HTTP/1.1\n"
                        "        Host: {{hostval}}\n",
    "at-host-no-scheme": "http:\n  - raw:\n      - |\n        @Host: {{hostval}}\n        GET / HTTP/1.1\n",     # F3, no scheme
    "path-scheme-variable": "http:\n  - method: GET\n    path:\n      - \"http://{{hostval}}/x\"\n",
}


@_pytest.mark.parametrize("shape", sorted(PROXY_SHAPES))
def test_a_request_aimed_at_a_host_the_target_does_not_own_is_flagged(tmp_path, shape):
    """F3: the target is asked to be a proxy to a payload host (OAST, nip.io): the same class as open-proxy-external."""
    assert _a.outside_hosts(_template(tmp_path, f"{shape}.yaml", PROXY_SHAPES[shape])), shape


def test_requests_aimed_at_the_targets_own_variables_and_bare_payload_hosts_are_not_flagged(tmp_path):
    own = {
        "baseurl-absolute": "http:\n  - raw:\n      - |\n        GET {{BaseURL}}/x HTTP/1.1\n        Host: {{Hostname}}\n",
        "rooturl-at-host": "http:\n  - raw:\n      - |\n        @Host: {{RootURL}}\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n",
        "https-hostname": "http:\n  - raw:\n      - |\n        GET https://{{Hostname}}/x HTTP/1.1\n        Host: {{Hostname}}\n",
    }
    for name, body in own.items():
        assert _a.outside_hosts(_template(tmp_path, f"{name}.yaml", body)) == set(), name


def test_a_template_the_detector_cannot_read_is_excluded_not_allowed(tmp_path):
    """F4: PyYAML refuses what nuclei's Go yaml loads (a stray `---`); not being able to read it is not 'no outside host'."""
    stray = tmp_path / "stray.yaml"
    stray.write_text("id: a\ninfo: {name: a}\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n---\n")
    assert _a.outside_hosts(stray) == {_a.UNREADABLE}
    binary = tmp_path / "bin.yaml"
    binary.write_bytes(b"id: a\n\xff\xfe\x00bad")
    assert _a.outside_hosts(binary) == {_a.UNREADABLE}
    listdoc = tmp_path / "list.yaml"
    listdoc.write_text("- a\n- b\n")
    assert _a.outside_hosts(listdoc) == {_a.UNREADABLE}
    assert _a.outside_hosts(tmp_path / "missing.yaml") == {_a.UNREADABLE}


def test_one_template_the_walk_cannot_handle_is_unreadable_not_an_error_that_blocks_every_nuclei_call(tmp_path, monkeypatch):
    """NEXT 123 NEW-4: a RecursionError (or any error) in the walk of one template excludes that template, nothing more."""
    f = _template(tmp_path, "ok.yaml", "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n")
    assert _a.outside_hosts(f) == set()
    for exc in (RecursionError("deep"), ValueError("odd"), AttributeError("odd")):
        def boom(*a, **k):
            raise exc
            yield
        monkeypatch.setattr(_a, "_leaves", boom)
        assert _a.outside_hosts(f) == {_a.UNREADABLE}, exc


def test_a_deeply_nested_template_is_unreadable_not_an_escape(tmp_path):
    f = tmp_path / "deep.yaml"
    f.write_text("id: d\nhttp:\n  - path:\n" + "      - " * 1 + "[" * 3000 + "]" * 3000 + "\n")
    assert _a.outside_hosts(f) == {_a.UNREADABLE}


def test_the_detector_version_and_the_pass_a_rule_move_together():
    """[J] A baseline is carried only when the Pass A rule id matches; a DETECTOR bump (what the detector flags) that did not
    bump the rule would carry baselines made with the old detector. Change one: this goes red until you read it and change both.
    NEXT 352 (outside-hosts/12, the .json walk): read; the rule stays. Since 352 the run's template_filter holds DETECTOR and
    webcarry.load_baseline carries only under the same filter, so a DETECTOR bump alone already stops every carry."""
    from scanengine import outside_fetch
    assert (outside_fetch.DETECTOR, _a.PASS_A_RULE) == ("outside-hosts/12", "A-recommended/v13")   # NEXT 346/416, 564b: rule only
    assert outside_fetch.filter_id().startswith(outside_fetch.DETECTOR + "+")


# -- NEXT 118 (NEXT118-RULINGS-26N): an allow-only backstop. A template is allowed only if every request origin is the target.

ORIGIN_OK = {
    "relative-path": "http:\n  - method: GET\n    path:\n      - \"/x\"\n",
    "baseurl-path": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x?a=1\"\n",
    "rooturl-only": "http:\n  - method: GET\n    path:\n      - \"{{RootURL}}\"\n",
    "scheme-var-hostname-port": "http:\n  - method: GET\n    path:\n      - \"{{Scheme}}://{{Hostname}}:{{Port}}/x\"\n",
    "raw-absolute-form-target": "http:\n  - raw:\n      - |\n        GET {{BaseURL}}/x HTTP/1.1\n        Host: {{Hostname}}\n",
    "plain-host-header-target": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: {{Hostname}}\n",
    "plain-host-header-empty": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host:\n",
    "flow-of-protocol-calls-only": "flow: |\n  http(1) && http(2)\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/a\"\n  - method: GET\n    path:\n      - \"{{BaseURL}}/b\"\n",
    "at-host-target": "http:\n  - raw:\n      - |\n        @Host: {{Hostname}}:8443\n        GET / HTTP/1.1\n",
    "network-hostname": "network:\n  - host:\n      - \"{{Hostname}}\"\n      - \"{{Host}}:22\"\n    inputs:\n      - data: \"hi\"\n",
    "tcp-alias": "tcp:\n  - host:\n      - \"{{Hostname}}\"\n    inputs:\n      - data: \"hi\"\n",
    "ssl-address": "ssl:\n  - address: \"{{Host}}:{{Port}}\"\n",
    "websocket-address": "websocket:\n  - address: \"{{Hostname}}\"\n    inputs:\n      - data: x\n",
    "headless-navigate-target": "headless:\n  - steps:\n      - args:\n          url: \"{{BaseURL}}/x\"\n        action: navigate\n",
    "baseurl-plus-path-payload": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}{{p}}\"\n    payloads:\n      p:\n        - /a\n        - \"?b\"\n",
    "redirects-true-is-confined-by-the-forced-flag": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n    redirects: true\n",
}
ORIGIN_BAD = {
    "body-templated-name-line": "http:\n  - raw:\n      - |\n        POST /x HTTP/1.1\n        Host: {{Hostname}}\n\n        {{h}}: 203.0.113.9\n    payloads:\n      h:\n        - \"@Host\"\n",
    "decode-helper-in-the-body": "http:\n  - raw:\n      - |\n        POST /x HTTP/1.1\n        Host: {{Hostname}}\n\n        a={{base64_decode('YQ==')}}\n",
    "body-decode-helper-adds-an-at-host-line": "http:\n  - raw:\n      - |\n        POST /x HTTP/1.1\n        Host: {{Hostname}}\n\n        a={{base64_decode('eAogQEhvc3Q6IDIwMy4wLjExMy45')}}\n",
    "body-bare-variable-line": "http:\n  - raw:\n      - |\n        POST /x HTTP/1.1\n        Host: {{Hostname}}\n\n        {{v}}\n    payloads:\n      v:\n        - a\n",
    "body-bare-concat-line": "http:\n  - raw:\n      - |\n        POST /x HTTP/1.1\n        Host: {{Hostname}}\n\n        {{concat('@Ho','st: 203.0.113.9')}}\n",
    "payload-value-with-a-line-break-in-a-raw-block": "http:\n  - raw:\n      - |\n        GET /?q={{p}} HTTP/1.1\n        Host: {{Hostname}}\n\n    payloads:\n      p:\n        - \"a\\n@Host: 203.0.113.9\"\n",
    "variable-value-with-a-line-break-in-a-raw-block": "variables:\n  p: \"a\\n@Host: 203.0.113.9\"\nhttp:\n  - raw:\n      - |\n        GET /?q={{p}} HTTP/1.1\n        Host: {{Hostname}}\n\n",
    "block-variable-with-a-carriage-return-in-a-raw-block": "http:\n  - variables:\n      p: \"a\\r@Host: 203.0.113.9\"\n    raw:\n      - |\n        GET /?q={{p}} HTTP/1.1\n        Host: {{Hostname}}\n\n",
    "variable-value-is-a-decode-expression": "variables:\n  p: \"{{base64_decode('YQpASG9zdDogMjAzLjAuMTEzLjk=')}}\"\nhttp:\n  - raw:\n      - |\n        GET /?q={{p}} HTTP/1.1\n        Host: {{Hostname}}\n\n",
    "variable-value-is-binary-bytes": "variables:\n  p: !!binary YQpASG9zdDogMjAzLjAuMTEzLjk=\nhttp:\n  - raw:\n      - |\n        GET /?q={{p}} HTTP/1.1\n        Host: {{Hostname}}\n\n",
    "payload-value-is-binary-bytes": "http:\n  - raw:\n      - |\n        GET /?q={{p}} HTTP/1.1\n        Host: {{Hostname}}\n\n    payloads:\n      p:\n        - !!binary YQpASG9zdDogMjAzLjAuMTEzLjk=\n",
    "variable-value-is-a-timestamp": "variables:\n  p: 2001-12-14 21:59:43\nhttp:\n  - raw:\n      - |\n        GET /?q={{p}} HTTP/1.1\n        Host: {{Hostname}}\n\n",
    "variable-value-is-a-set": "variables:\n  p: !!set {a, b}\nhttp:\n  - raw:\n      - |\n        GET /?q={{p}} HTTP/1.1\n        Host: {{Hostname}}\n\n",
    "variable-value-is-a-self-referencing-list": "variables:\n  p: &a [*a]\nhttp:\n  - raw:\n      - |\n        GET /?q={{p}} HTTP/1.1\n        Host: {{Hostname}}\n\n",
    "payload-is-a-self-referencing-dict": "http:\n  - raw:\n      - |\n        GET /?q={{p}} HTTP/1.1\n        Host: {{Hostname}}\n\n    payloads:\n      p: &a {k: *a}\n",
    "payload-with-a-line-break-and-a-section-marker": "http:\n  - raw:\n      - |\n        GET /?q=§p§ HTTP/1.1\n        Host: {{Hostname}}\n\n    payloads:\n      p:\n        - \"a\\n@Host: 203.0.113.9\"\n",
    "whitespace-line-then-decode-header": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: {{Hostname}}\n         \n        X-A: {{base64_decode('YQ==')}}\n",
    "whitespace-line-then-templated-name": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: {{Hostname}}\n         \n        {{h}}: x\n    payloads:\n      h:\n        - Host\n",
    "raw-expression-spans-the-blank-line": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        X-A: {{base64_decode('a\n\n        ')}}\n",
    "js-require-concat-global": "javascript:\n  - code: |\n      let n = globalThis['req' + 'uire']('nuclei/net');\n",
    "js-require-this-index": "javascript:\n  - code: |\n      var k = 'requ'; k += 'ire'; var n = this[k]('nuclei/' + 'net');\n",
    "js-pre-condition-require": "javascript:\n  - pre-condition: |\n      require('nuclei/net').Open('tcp', '203.0.113.9:445'); true\n    code: |\n      let x = 1;\n",
    "js-init-require": "javascript:\n  - init: |\n      require('nuclei/net').Open('tcp', '203.0.113.9:445')\n    code: |\n      let x = 1;\n",
    "js-pre-condition-portprobe-beside-http": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\njavascript:\n  - pre-condition: |\n      isPortOpen('203.0.113.9', 445)\n    code: |\n      let x = 1;\n",
    "js-pre-condition-not-a-string": "javascript:\n  - pre-condition: [1]\n    code: |\n      let x = 1;\n",
    "js-init-not-a-string": "javascript:\n  - init: 5\n    code: |\n      let x = 1;\n",
    "js-pre-condition-in-an-http-block": "http:\n  - pre-condition: |\n      require('nuclei/net')\n    method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "raw-header-name-from-payload": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        {{h}}: localhost\n    payloads:\n      h:\n        - Host\n",
    "raw-header-name-from-dsl": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        {{to_title('host')}}: localhost\n",
    "raw-whole-line-variable": "variables:\n  hl: \"Host: localhost\"\nhttp:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        {{hl}}\n",
    "headers-key-from-payload": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n    headers:\n      \"{{h}}\": localhost\n    payloads:\n      h:\n        - Host\n",
    "raw-decode-helper-base64": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        X-A: {{base64_decode('YQpASG9zdDogMjAzLjAuMTEzLjk=')}}\n",
    "raw-decode-helper-url": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        X-A: {{url_decode('a%0a%40Host')}}\n",
    "header-value-decode-helper-hex": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n    headers:\n      X-A: \"{{hex_decode('6100')}}\"\n",
    "payload-value-decode-helper": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        X-A: {{v}}\n    payloads:\n      v:\n        - \"{{html_unescape('a')}}\"\n",
    "tab-in-the-request-line": "http:\n  - unsafe: true\n    raw:\n      - \"GET\\t/x {{u}} HTTP/1.1\\nHost: {{Hostname}}\\n\"\n    payloads:\n      u:\n        - a\n",
    "javascript-host-arg-but-not-in-the-reviewed-table": "javascript:\n  - code: |\n      let c = require('nuclei/bytes');\n    args:\n      Host: \"{{Host}}\"\n      Port: \"22\"\n",
    "javascript-bytes-and-structs-only-but-not-in-the-reviewed-table": "javascript:\n  - code: |\n      let b = require('nuclei/bytes'); let s = require('nuclei/structs');\n    args:\n      Host: \"{{Host}}\"\n",
    "dsl-built-host": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n  - raw:\n      - |\n        GET {{concat('http://', 'evil', '.example')}}/ HTTP/1.1\n",
    "extractor-chained-request-line": "http:\n  - raw:\n      - |\n        PROPFIND {{code_response}} HTTP/1.1\n        Host: {{Hostname}}\n",
    "baseurl-then-unknown-payload-values": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}{{p}}\"\n    payloads:\n      p:\n        - /a\n        - \"@evil.example/\"\n",
    "baseurl-then-file-payload": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}{{p}}\"\n    payloads:\n      p: paths.txt\n",
    "baseurl-then-undefined-var": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}{{p}}\"\n",
    "baseurl-userinfo": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}@evil.example/\"\n",
    "hostname-suffix": "http:\n  - method: GET\n    path:\n      - \"http://{{Hostname}}.evil.example/\"\n",
    "path-starts-with-a-variable": "http:\n  - method: GET\n    path:\n      - \"{{target_url}}/x\"\n",
    "at-host-variable-not-target": "http:\n  - raw:\n      - |\n        @Host: {{h}}\n        GET / HTTP/1.1\n",
    "literal-host-in-path": "http:\n  - method: GET\n    path:\n      - \"https://203.0.113.9/x\"\n",
    "interactsh-url-is-no-origin": "http:\n  - method: GET\n    path:\n      - \"http://{{interactsh-url}}/\"\n",
    "network-variable-host": "network:\n  - host:\n      - \"{{peer}}\"\n    inputs:\n      - data: x\n",
    "network-literal-host": "network:\n  - host:\n      - \"203.0.113.9:25\"\n    inputs:\n      - data: x\n",
    "ssl-literal-address": "ssl:\n  - address: \"203.0.113.9:443\"\n",
    "websocket-literal": "websocket:\n  - address: \"ws://203.0.113.9\"\n    inputs:\n      - data: x\n",
    "headless-variable-navigate": "headless:\n  - steps:\n      - args:\n          url: \"{{scripturi}}\"\n        action: navigate\n",
    "javascript-literal-origin-in-code": "javascript:\n  - code: |\n      let n = require('nuclei/net'); n.Open('tcp', '203.0.113.9:80');\n    args:\n      Host: \"{{Host}}\"\n",
    "javascript-host-arg-not-target": "javascript:\n  - code: |\n      let c = 1;\n    args:\n      Host: \"203.0.113.9\"\n",
    "a-protocol-block-of_an_unexpected_shape": "http: not-a-list\n",
    "network-host-and-address-both-present": "network:\n  - address: \"{{Hostname}}\"\n    host:\n      - \"203.0.113.9\"\n    inputs:\n      - data: x\n",
    "lowercase-method-absolute-form": "http:\n  - raw:\n      - |\n        get http://203.0.113.9/ HTTP/1.1\n        Host: x\n",
    "request-line-without-http-version": "http:\n  - raw:\n      - |\n        GET {{u}}\n",
    "odd-method-variable-target": "http:\n  - raw:\n      - |\n        M-SEARCH {{u}} HTTP/1.1\n",
    "unicode-line-separator-in-raw": "http:\n  - raw:\n      - \"GET /x HTTP/1.1\\u2028GET http://203.0.113.9/ HTTP/1.1\\nHost: x\\n\"\n",
    "control-character-in-raw": "http:\n  - raw:\n      - \"GET /x HTTP/1.1\\x0bHost: x\\n\"\n",
    # M1 (NEXT118-FIX-26N): a template that DEFINES a target variable's name, or hides a value from the string checks
    "payload-redefines-hostname": "http:\n  - method: GET\n    path:\n      - \"http://{{Hostname}}/x\"\n    payloads:\n      Hostname:\n        - \"{{base64_decode('MjAzLjAuMTEzLjk=')}}\"\n",
    "payload-redefines-fqdn-lowercase": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n    payloads:\n      fqdn:\n        - 203.0.113.9\n",
    "variables-redefine-baseurl": "variables:\n  BaseURL: \"{{concat('http://', '203.0.113.9')}}\"\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "constants-redefine-fqdn": "constants:\n  FQDN: 203.0.113.9\nhttp:\n  - method: GET\n    path:\n      - \"http://{{FQDN}}/x\"\n",
    "variables-redefine-case-insensitively": "variables:\n  baseurl: \"{{concat('http://', '203.0.113.9')}}\"\nhttp:\n  - method: GET\n    path:\n      - \"{{baseurl}}/x\"\n",
    "extractor-named-hostname": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/a\"\n    extractors:\n      - type: regex\n        name: hostname\n        internal: true\n        regex: [\"h=(.+)\"]\n  - method: GET\n    path:\n      - \"http://{{hostname}}/b\"\n",
    "flow-sets-a-target-name": "flow: |\n  set('port', '99')\n  http(1)\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "self-contained-top-level": "self-contained: true\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "self-contained-on-a-block": "http:\n  - self-contained: true\n    method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "binary-path-entry": "http:\n  - method: GET\n    path:\n      - !!binary aHR0cDovLzIwMy4wLjExMy45Lw==\n",
    "binary-raw-entry": "http:\n  - raw:\n      - !!binary R0VUIGh0dHA6Ly8yMDMuMC4xMTMuOS8gSFRUUC8xLjEK\n",
    "binary-javascript-code": "javascript:\n  - code: !!binary bGV0IHggPSAxOw==\n    args:\n      Host: \"{{Host}}\"\n",
    "non-string-js-host-arg": "javascript:\n  - code: |\n      let x = 1;\n    args:\n      Host: [1, 2]\n",
    "non-string-headless-url": "headless:\n  - steps:\n      - args:\n          url: !!binary aHR0cDovLzIwMy4wLjExMy45Lw==\n        action: navigate\n",
    # S2, S3, N3 and the plain-Host rule
    "unsafe-with-redirects": "http:\n  - unsafe: true\n    redirects: true\n    raw:\n      - |\n        GET /x HTTP/1.1\n        Host: {{Hostname}}\n",
    "backslash-after-baseurl": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\\\\@203.0.113.9/\"\n",
    "protocol-relative-path": "http:\n  - method: GET\n    path:\n      - \"//203.0.113.9/x\"\n",
    "slash-backslash-path": "http:\n  - method: GET\n    path:\n      - \"/\\\\203.0.113.9/x\"\n",
    "non-ascii-space-in-the-request-line": "http:\n  - raw:\n      - \"GET /x\\u00a0{{u}} HTTP/1.1\\nHost: {{Hostname}}\\n\"\n",
    "plain-host-header-payload": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: {{vhost}}\n    payloads:\n      vhost:\n        - admin\n",
    "plain-host-header-localhost": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: localhost\n",
    "headers-host-not-target": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n    headers:\n      Host: localhost\n",
    # S1: JavaScript blocks may only require nuclei/bytes and nuclei/structs
    "javascript-requires-net": "javascript:\n  - code: |\n      let n = require('nuclei/net'); let c = n.Open('tcp', Host + ':' + Port);\n    args:\n      Host: \"{{Host}}\"\n",
    "javascript-require-non-literal": "javascript:\n  - code: |\n      let m = 'nuclei/' + 'net'; let n = require(m);\n    args:\n      Host: \"{{Host}}\"\n",
    "javascript-require-template-literal": "javascript:\n  - code: |\n      let n = require(`nuclei/net`);\n    args:\n      Host: \"{{Host}}\"\n",
    "javascript-require-aliased": "javascript:\n  - code: |\n      let r = require; let n = r('nuclei/net');\n    args:\n      Host: \"{{Host}}\"\n",
    "javascript-require-member": "javascript:\n  - code: |\n      let n = require.call(null, 'nuclei/net');\n    args:\n      Host: \"{{Host}}\"\n",
    "javascript-port-probe": "javascript:\n  - code: |\n      let r = isPortOpen(Host, '445');\n    args:\n      Host: \"{{Host}}\"\n",
    "javascript-requires-ssh": "javascript:\n  - code: |\n      let ssh = require('nuclei/ssh'); ssh.ConnectSSHInfoMode('203.0.113.9', 22);\n    args:\n      Host: \"{{Host}}\"\n",
    "flow-require-spelled-oddly": "flow: |\n  const n = require  ('nuclei/net')\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "flow-set-with-a-variable-name": "flow: |\n  let k = 'host'\n  set (k, '203.0.113.9')\n  http(1)\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "flow-set-with-space-before-paren": "flow: |\n  set ('Hostname', '203.0.113.9')\n  http(1)\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "host-header-name-with-space-before-colon": "http:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host : localhost\n",
    "headers-key-with-padding": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n    headers:\n      \" Host \": localhost\n",
    "flow-with-a-unicode-escaped-name": "flow: |\n  set('\\\\u0048ostname', '203.0.113.9')\n  http(1)\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "flow-with-eval": "flow: |\n  eval('http(1)')\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "flow-with-a-string-concatenation": "flow: |\n  set('Host' + 'name', '203.0.113.9'); http(1)\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "flow-with-a-condition": "flow: |\n  if (template.x) { http(1) }\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "flow-requires-a-module": "flow: |\n  let n = require('nuclei/net')\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n",
    "request-line-after-at-host": "http:\n  - raw:\n      - |\n        @timeout: 5s\n        GET {{u}} HTTP/1.1\n",
}


@_pytest.mark.parametrize("shape", sorted(ORIGIN_OK))
def test_a_template_whose_every_request_origin_is_the_target_is_allowed(tmp_path, shape):
    assert _a.outside_hosts(_template(tmp_path, f"{shape}.yaml", ORIGIN_OK[shape])) == set(), shape


@_pytest.mark.parametrize("shape", sorted(ORIGIN_BAD))
def test_a_template_with_an_origin_that_is_not_provably_the_target_is_excluded(tmp_path, shape):
    assert _a.outside_hosts(_template(tmp_path, f"{shape}.yaml", ORIGIN_BAD[shape])), shape


def test_interactsh_url_is_not_a_target_variable():
    assert "interactsh-url" not in _a._TARGET_VARS


def test_the_detector_and_both_pass_a_rules_moved_with_the_origin_backstop():
    """NEXT 118: what the detector flags changed, so no baseline made before is carried (as NEXT 110 F10). NEXT 352 moved
    DETECTOR to outside-hosts/12 with the rules kept: its template_filter gate stops the carry (test above)."""
    from scanengine import outside_fetch, webcarry
    assert (outside_fetch.DETECTOR, _a.PASS_A_RULE, webcarry.PASS_A_SPLIT_RULE) == (
        "outside-hosts/12", "A-recommended/v13", "A-recommended/v14")      # NEXT 346/416, 564b moved the rules, not the detector


def test_a_long_or_pathological_flow_is_refused_fast_not_by_backtracking():
    """Security review: whitespace and separators matched in one place only, and a length cap."""
    import time
    for flow in ("http()" + " " * 50000 + "x", ("http() " * 20000), "http(1)" + "\n" * 100000 + "z", "http(" + "9" * 5000 + ")"):
        t = time.thread_time()                      # NEXT 326: thread CPU, not the wall clock
        assert _a._flow_ok(flow) is False
        assert time.thread_time() - t < 0.2
    assert _a._flow_ok("http()\njavascript()\n") and _a._flow_ok("http(1) && http(2); dns(1)") and _a._flow_ok("")
    assert _a._flow_ok("http(1) &&")                  # a dangling separator: nothing runs, so it is not a reason to exclude


# --- NEXT 118 round 2, M1: JavaScript is allowed only by a reviewed pin ---------------------------------------------------

import hashlib as _hashlib
import pytest as _pt


def _pin(monkeypatch, rel, text):
    """Pin `rel` to what `text` (a template body) holds, as the real table pins the six."""
    import yaml
    sha = _a.js_fingerprint(yaml.safe_load("id: t\n" + text))
    monkeypatch.setattr(_a, "_JS_PINNED", {rel: sha})
    return sha


JS_OWN = "javascript:\n  - code: |\n      const r = 1;\n    args:\n      Host: \"{{Host}}\"\n"


def test_a_pinned_javascript_template_is_allowed_by_file_and_hash(tmp_path, monkeypatch):
    _pin(monkeypatch, "http/x/js-own.yaml", JS_OWN)
    d = tmp_path / "http" / "x"
    d.mkdir(parents=True)
    f = _template(d, "js-own.yaml", JS_OWN)
    assert _a.outside_hosts(f) == set()


def test_the_same_javascript_under_another_file_name_or_edited_is_excluded(tmp_path, monkeypatch):
    _pin(monkeypatch, "http/x/js-own.yaml", JS_OWN)
    d = tmp_path / "http" / "x"
    d.mkdir(parents=True)
    assert _a.outside_hosts(_template(d, "other.yaml", JS_OWN))                       # not the pinned file
    edited = JS_OWN.replace("const r = 1;", "const r = 2;")
    assert _a.outside_hosts(_template(d, "js-own.yaml", edited))                      # an upstream edit: re-read before re-pinning


def test_a_pre_condition_or_init_edit_unpins_the_template(tmp_path, monkeypatch):
    _pin(monkeypatch, "http/x/js-own.yaml", JS_OWN)
    d = tmp_path / "http" / "x"
    d.mkdir(parents=True)
    added = JS_OWN.replace("    args:", "    pre-condition: |\n      isPortOpen(Host, 445)\n    args:")
    assert _a.outside_hosts(_template(d, "js-own.yaml", added))


@_pt.mark.parametrize("field,value", [("pre-condition", "[1]"), ("init", "5"), ("code", "{a: 1}")])
def test_a_non_string_javascript_field_is_never_pinnable(tmp_path, monkeypatch, field, value):
    body = JS_OWN.replace("    args:", f"    {field}: {value}\n    args:")
    import yaml
    assert _a.js_fingerprint(yaml.safe_load("id: t\n" + body)) is None
    assert _a.outside_hosts(_template(tmp_path, "x.yaml", body))


def test_the_real_table_holds_the_six_reviewed_rows_and_each_is_allowed_in_the_installed_tree():
    import pathlib
    assert sorted(p.rsplit("/", 1)[1][:-5] for p in _a._JS_PINNED) == sorted([
        "cookies-without-httponly", "cookies-without-secure", "CVE-2022-24637", "CVE-2023-6329", "CVE-2025-53770", "CVE-2025-53771"])
    assert all(len(sha) == 64 for sha in _a._JS_PINNED.values())
    tree = pathlib.Path("/data/agentic/nuclei-templates")
    if not (tree / "http" / "cves").is_dir():
        _pt.skip("no installed template tree on this host")
    import yaml
    for rel, sha in _a._JS_PINNED.items():
        assert _a.js_fingerprint(yaml.safe_load((tree / rel).read_text())) == sha, rel     # a changed tree drops a row
        if "CVE-2025-5377" in rel:     # RR3 C1(a): their http body decodes with base64_decode, so they are excluded for the http part, not for the JS
            assert _a.outside_hosts(tree / rel), rel
        else:
            assert _a.outside_hosts(tree / rel) == set(), rel


def test_the_host_line_patterns_are_linear_on_a_long_run_of_spaces():
    """RR2 nit 4: `(.*?)[ \\t]*$` was quadratic (20,000 spaces took 2.7 s); `(.*)$` is not."""
    import time
    text = "Host: a" + " " * 20000 + "b\n@Host: a" + " " * 20000 + "b\n"
    t0 = time.thread_time()                         # NEXT 326: thread CPU, not the wall clock
    _a._PLAIN_HOST_LINE.findall(text)
    _a._AT_HOST_LINE.findall(text)
    assert time.thread_time() - t0 < 0.5


def test_the_expression_and_header_name_checks_are_linear():
    """RR3 C2: a lazy DOTALL `{{.*?}}` over `{{ ` x 20,000 took 9.5 s, `X` + `{{a}}` x 20,000 in a header name 12.6 s."""
    import time
    for text in ("{{ " * 20000, "X" + "{{a}}" * 20000, "{{" * 20000 + "}}"):
        t0 = time.thread_time()                     # NEXT 326: thread CPU, not the wall clock
        _a._decodes(text)
        _a._expressions(text)
        _a._templated_header_name(text)
        _a._bare_variable_line(text)
        _a._raw_head_and_lines(text)
        assert time.thread_time() - t0 < 0.5


def test_the_head_ends_at_the_first_exactly_empty_line():
    head, _ = _a._raw_head_and_lines("GET / HTTP/1.1\r\nA: b\r\n  \r\nC: d\r\n\r\nbody")
    assert head == ["GET / HTTP/1.1\r", "A: b\r", "  \r", "C: d\r"]


def test_a_self_referencing_value_is_marked_not_walked_forever():
    """NEXT118-RR4 line read: a YAML alias can make a list or dict hold itself; the walk must stop and fail closed."""
    import threading
    import yaml
    d = yaml.safe_load("p: &a [*a]\nq: &b {k: *b}\nr: [[1], [1]]\n")
    out = {}
    for key in ("p", "q", "r"):
        t = threading.Thread(target=lambda k=key: out.__setitem__(k, _a._break_values(d[k])), daemon=True)
        t.start()
        t.join(5)
        assert not t.is_alive(), f"_break_values did not return for {key}"
    assert out["p"] is True and out["q"] is True
    assert out["r"] is False         # the same shape twice (not a cycle) is fine
