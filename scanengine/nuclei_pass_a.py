"""Pass A of the web stage: the versioned A-recommended generic template set.

The rule is a path filter (exposure leak category dirs + explicit generic API-docs,
generic misconfig, AI-service and monitoring-API paths), then the same forced -etags the grammar already
applies.
The live ~/nuclei-templates tree is not the source of truth: tests pin the count on a
fixture tree. The web stage logs the live count each run so drift against a template
update is visible. Rule id A-recommended/v2 (16 Nov) adds the AI exposure checks below to
the set the reviewer approved on 2026-11-13 as A-recommended/v1 (723 templates on
nuclei-templates v10.5.2 after -etags). The domain-targets branch once added the x-powered-by
tech disclosure too; no such file exists in an installed tree, so it never ran, and it was taken
out again before that branch merged (18 Nov) — the set that runs is v2's, so the id stays v2.
The split adds PASS_A_DETECT to every call and records A-recommended/v4 (TECHWAF-1, 24 Nov).
Any rule change makes `webcarry.load_baseline` refuse an existing baseline once, which is the
point of the bump.
NEXT 93 (25 Nov) takes open-proxy-external out of the list and excludes OUTSIDE_FETCH_TEMPLATES from every call: the
full set was A-recommended/v5 and the split A-recommended/v6 (webcarry.PASS_A_SPLIT_RULE).
NEXT 110 (25 Nov) excludes, from every nuclei call, every template of the installed tree that makes an
outside request (outside_fetch.py), so a NEXT 93 baseline may hold findings no call can make now: the
full set is A-recommended/v7 and the split A-recommended/v8 (v6 was the NEXT 93 split, so v7 is next).
NEXT 346/416 (4 Dec) adds the identity checks: a service whose root names no product (a bare JSON 404, a bare redirect)
is identified only by asking its API path, so PASS_A_AI gains the inference-server API checks and PASS_A_MONITORING holds
the Prometheus API checks; both run on every confirmed web service, any port. Full set v9 -> v11, split v10 -> v12.
NEXT 564b (9 Dec) adds PASS_A_PLATFORM, the same kind of identity check for a Kubernetes API server: full set v11 -> v13,
split v12 -> v14.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import yaml

from scanengine.grammar import NUCLEI_EXCLUDED_TAGS

PASS_A_RULE = "A-recommended/v13"   # NEXT 564b: PASS_A_PLATFORM (v11 -> v13, split v12 -> v14); 346/416 made v11
# The split (B2) is the rule webcarry.PASS_A_SPLIT_RULE records (the web stage records it under `scale`): the split plus
# PASS_A_DETECT (TECHWAF-1, 24 Nov). This constant (PASS_A_RULE) is what `today` and the scale fallback run: their Pass B
# is nuclei -as, which already runs both detect templates. The version history is the docstring above.

# Whole-directory inclusions: leaked files/tokens/logs/backups/configs on any HTTP service.
PASS_A_EXPOSURE_DIRS = (
    "http/exposures/files",
    "http/exposures/configs",
    "http/exposures/tokens",
    "http/exposures/logs",
    "http/exposures/backups",
)

# Generic API-docs only — product APIs (grafana, strapi, …) stay out of Pass A.
PASS_A_API_DOCS = (
    "http/exposures/apis/aspnet-soap-webservices-asmx.yaml",
    "http/exposures/apis/asyncapi-inventory.yaml",
    "http/exposures/apis/exposed-mcp-server.yaml",
    "http/exposures/apis/exposed-mcp-sse-server.yaml",
    "http/exposures/apis/mcp-streamable-http-exposure.yaml",
    "http/exposures/apis/openapi.yaml",
    "http/exposures/apis/postman-collection-exposure.yaml",
    "http/exposures/apis/redoc-api-docs.yaml",
    "http/exposures/apis/swagger-api.yaml",
    "http/exposures/apis/wadl-api.yaml",
)

# Generic-named misconfig at the category root, plus the
# header disclosure a CDN-fronted application is judged on: the missing-security-headers check, so
# it rides a name target's Pass A call like a plain one. F6 removed the x-powered-by tech path
# from this list: no such file exists in an installed nuclei-templates v10.5.2 (measured 17 Nov),
# so it never ran — nuclei skipped a -t path it does not have in silence when other paths loaded.
PASS_A_GENERIC_MISCONFIG = (
    "http/misconfiguration/application-yaml.yaml",
    "http/misconfiguration/browserconfig-xml.yaml",
    "http/misconfiguration/buildpath-file-disclosure.yaml",
    "http/misconfiguration/cookies-without-httponly.yaml",
    "http/misconfiguration/cookies-without-secure.yaml",
    "http/misconfiguration/csp-script-src-wildcard.yaml",
    "http/misconfiguration/database-error.yaml",
    "http/misconfiguration/directory-listing-no-host-header.yaml",
    "http/misconfiguration/dont-panic-traceback.yaml",
    "http/misconfiguration/eslint-ignore-exposure.yaml",
    "http/misconfiguration/expect-ct-misconfigured.yaml",
    "http/misconfiguration/git-web-interface.yaml",
    "http/misconfiguration/http-missing-security-headers.yaml",
    "http/misconfiguration/https-to-http-redirect.yaml",
    "http/misconfiguration/info-cgi-env-leak.yaml",
    "http/misconfiguration/internal-ip-disclosure.yaml",
    "http/misconfiguration/less-history.yaml",
    "http/misconfiguration/missing-cookie-samesite-strict.yaml",
    "http/misconfiguration/missing-sri.yaml",
    "http/misconfiguration/mixed-active-content.yaml",
    "http/misconfiguration/mixed-passive-content.yaml",
    "http/misconfiguration/mysql-history.yaml",
    "http/misconfiguration/php-errors.yaml",
    "http/misconfiguration/php-src-disclosure.yaml",
    "http/misconfiguration/private-key-exposure.yaml",
    "http/misconfiguration/root-path-disclosure.yaml",
    "http/misconfiguration/server-status.yaml",
    "http/misconfiguration/shell-history.yaml",
    "http/misconfiguration/stylelint-ignore-disclosure.yaml",
    "http/misconfiguration/weak-csp-detect.yaml",
    "http/misconfiguration/weak-hsts-detect.yaml",
    "http/misconfiguration/webdav-enabled.yaml",
    "http/misconfiguration/wildcard-postmessage.yaml",
    "http/misconfiguration/x-backend-server-header-detect.yaml",
    "http/misconfiguration/xss-deprecated-header.yaml",
)

# AI services (AI3, rule v2): the checks that answer "what is this thing, and can anyone use it
# without a password". Explicit files, detect and misconfig only: the ports they run on come from
# AI1/AI2, and a whole category dir would drag in every product's panel. No default-login template
# is listed — the guard forces -etags default-login, so one could never run here anyway.
PASS_A_AI = (
    "http/misconfiguration/ollama-improper-authorization.yaml",
    "http/misconfiguration/litellm-unauth-model-exposure.yaml",
    "http/exposed-panels/ollama-llm-panel.yaml",
    "http/exposed-panels/anythingllm-panel.yaml",
    "http/exposed-panels/fooocus-panel.yaml",
    "http/technologies/comfyui-detect.yaml",
    "http/technologies/langflow-detect.yaml",
    "http/technologies/litellm-swagger-detect.yaml",
    # NEXT 346 (4 Dec): self-hosted inference servers whose root says nothing (a JSON 404 from uvicorn, no title), so
    # httpx names no product and Pass B picks no AI template; each check asks the server's own API path and matches its
    # answer, one GET: vLLM's OpenAI-compatible /v1/models (the 346 miss), Hugging Face TGI/TEI /info, llama.cpp /health
    "http/exposures/apis/vllm-openai-api-exposed.yaml",
    "http/technologies/huggingface-tei-tgi-detect.yaml",
    "http/technologies/llamacpp-detect.yaml",
)

# NEXT 416 (4 Dec): monitoring APIs that hand out their configuration without a login. Prometheus answers / with a bare
# 302 (to /graph or /query), so httpx sees no tech and Pass B no prometheus tag. prometheus-unauth (2 GETs: /config and
# /api/v1/status/config, matched on the scrape config's own YAML keys) and prometheus-flags (1 GET) run on every service
# instead. Not prometheus-config or prometheus-targets: their matchers want `"status": "success"` with a space (and
# -config a colon after it), which Prometheus' compact JSON never holds [J], so they would spend a request for nothing.
PASS_A_MONITORING = (
    "http/misconfiguration/prometheus/prometheus-unauth.yaml",
    "http/misconfiguration/prometheus/prometheus-flags.yaml",
)
# NEXT 346 r1 (review nit 2): the cost of the five identity checks per confirmed web service: +6 requests by their own
# max-request (vllm 1, tgi 1, llamacpp 1, prometheus-unauth 2, flags 1); worst case +24 same-host requests, because
# llamacpp-detect follows redirects (host-redirects: true, max-redirects: 2) and the guard forces -fhr -mr 3 on every
# call without -H (guard.py: up to three same-host hops per request).

# NEXT 564b (9 Dec): platform APIs, the same kind of identity check. A Kubernetes API server answers / with a 401/403 JSON
# to an anonymous caller, so httpx names no tech, Pass B picks no template (config/pass-b-tags.yml maps no Kubernetes), and
# the cluster's version (scanengine/vulnkb/eol.yml matches nuclei_template kubernetes-version) was never read.
# kubernetes-version is one GET {{BaseURL}}/version, word-matched on gitVersion + goVersion + platform, gitVersion
# extracted; only that file, not the kubernetes dirs (kubelet, kube-api). Cost per confirmed web service: +1 request by its
# max-request; worst case +4 same-host requests: the template sets no redirect keys, but the guard forces -fhr -mr 3 on
# every call without -H (one request plus up to three same-host hops). With the five above: +7 requests, worst case +28.
PASS_A_PLATFORM = (
    "http/technologies/kubernetes/kubernetes-version.yaml",
)

# TECHWAF-1 (Swayam 24 Nov): the two broad detection templates, added to every Pass A call of the
# split (rule v4) only. Tagged `tech`, they reach a service only through nuclei -as, and the split's
# Pass B is a -t list picked by tech, so in Task 16 Step 2 neither ran (16 info rows lost against
# 20 Nov). Not in the full list: under `today`, the scale fallback and a PASSB-3 -as device, Pass B's
# -as already runs both, so a Pass A copy would run them twice on the same service (review of b1bfe44).
PASS_A_DETECT = (
    "http/technologies/tech-detect.yaml",
    "http/technologies/waf-detect.yaml",
)

# NEXT 93: templates that make a request to a host outside the target: open-proxy-external makes the target fetch
# https://test.s3.amazonaws.com and an interactsh URL (its tags carry no `oast`, so -etags keeps it); azure-domain-tenant
# sends the target's name to login.microsoftonline.com; the token checks take a token found on the CLIENT's page and send it
# to the vendor's API (api.github.com, slack.com, api.stripe.com ...) in an Authorization header. A scan never sends a
# client's address, name or secret to a third party, so the guard excludes each of these from every nuclei call (`-et`),
# whichever pass or whole-directory inclusion would select it. Found by `outside_hosts` over the installed v10.5.2 tree
# (25 Nov); tests/test_nuclei_pass_a.py re-runs that over the selected sets, so a template update that adds one fails there.
OUTSIDE_FETCH_TEMPLATES = (
    "http/exposures/configs/azure-domain-tenant.yaml",
    "http/exposures/tokens/github/github-personal-access.yaml",
    "http/exposures/tokens/gitlab/gitlab-personal-token.yaml",
    "http/exposures/tokens/google/google-gemini-key-exposure.yaml",
    "http/exposures/tokens/mapbox/mapbox-token-disclosure.yaml",
    "http/exposures/tokens/npm/npm-access-token.yaml",
    "http/exposures/tokens/ruby/rubygems-api-key.yaml",
    "http/exposures/tokens/slack/slack-bot-token.yaml",
    "http/exposures/tokens/slack/slack-user-token.yaml",
    "http/exposures/tokens/sonarqube/sonarqube-cloud-token.yaml",
    "http/exposures/tokens/square/square-access.yaml",
    "http/exposures/tokens/stackhawk/stackhawk-api.yaml",
    "http/exposures/tokens/stripe/stripe-secret-key.yaml",
    "http/exposures/tokens/telegram/telegram-bot-token.yaml",
    "http/exposures/tokens/zenserp/zenscrape-api-key.yaml",
    "http/exposures/tokens/zenserp/zenserp-api-key.yaml",
    "http/misconfiguration/proxy/open-proxy-external.yaml",
)

# Vendor/OS tags are not product tags for pass A (they stay in pass-b-tags.yml for Pass B): they would
# hide generic exposure templates on any service whose tech httpx did not name.
PASS_A_NOT_PRODUCT_TAGS = frozenset({"apache", "microsoft", "windows"})

_EXCLUDED_TAGS = {t.strip().lower() for t in NUCLEI_EXCLUDED_TAGS.split(",") if t.strip()}
_YAML_SUFFIXES = {".yaml", ".yml"}
STATS_REQUESTS = re.compile(r"Requests:\s*(\d+)\s*/\s*(\d+)", re.IGNORECASE)
SKIP_NO_TAGS = re.compile(r"Skipping automatic scan since no tags were found", re.IGNORECASE)   # older nuclei, once per call
# NEXT 400: nuclei 3.11.1 prints no SKIP_NO_TAGS line; per -as target it prints (stderr) "[INF] Found <n> tags and <m>
# matches on detection templates on <url> [...]". A target with 0 tags gets no tag scan. ASCII digits only.
FOUND_TAGS = re.compile(r"Found ([0-9]+) tags? and [0-9]+ match(?:es)? on detection templates on \S", re.IGNORECASE)


def pass_a_template_paths(tech: list[str] | None = None,
                          templates_dir: Path | None = None, *,
                          tag_map: dict[str, list[str]] | None = None) -> list[str]:
    """The -t values Pass A hands nuclei.

    tech None (the `today` preset, or no httpx result): the full set, category dirs plus the
    explicit allowlists, exactly as main hands it over. tech a list (B2, the split + PASS_A_DETECT, the id in
    webcarry.PASS_A_SPLIT_RULE): the selection is split at runtime by each template's tags: an exposure-dir template
    is "product" when its tags include a product tag of config/pass-b-tags.yml (not apache/microsoft/windows);
    every other one, and every explicit allowlist template whatever its tags (R20), is "generic". Generic always
    runs; a product template runs only when httpx named that product on the service. The result is
    then per-template paths. With no readable tree, or no readable tag map, to split, the full set
    stands (fail-safe). The caller passes tag_map (as select_pass_b does); None loads it once here."""
    full = [*PASS_A_EXPOSURE_DIRS, *PASS_A_API_DOCS, *PASS_A_GENERIC_MISCONFIG, *PASS_A_AI, *PASS_A_MONITORING,
            *PASS_A_PLATFORM]
    if tech is None or templates_dir is None or not Path(templates_dir).is_dir():
        return full
    from scanengine.nuclei_pass_b import load_tag_map     # pass B imports this module
    if tag_map is None:
        loaded = load_tag_map()
        tag_map = loaded[0] if isinstance(loaded, tuple) else loaded   # R18 returns (map, error)
    if not tag_map:
        return full                                   # unreadable or empty map: no split
    product_tags = {tag for tags in tag_map.values() for tag in tags} - PASS_A_NOT_PRODUCT_TAGS
    allowlisted = {*PASS_A_API_DOCS, *PASS_A_GENERIC_MISCONFIG, *PASS_A_AI, *PASS_A_MONITORING,
                   *PASS_A_PLATFORM}                                                            # R20: always generic
    wanted = {tag for name in tech
              for tag in tag_map.get(name.split(":", 1)[0].strip().lower(), ())}
    root = Path(templates_dir)
    kept = [rel for rel in list_pass_a(root)
            if rel in allowlisted or not (product := _tags(root / rel) & product_tags)
            or product & wanted]
    return (kept or full) + detect_paths(root)        # never a call with no -t; the split always adds detect


def detect_paths(templates_dir: Path) -> list[str]:
    """PASS_A_DETECT as this tree holds it: a file that is there and carries no forced -etags tag."""
    root = Path(templates_dir)
    return [rel for rel in PASS_A_DETECT
            if (root / rel).is_file() and not _tags(root / rel) & _EXCLUDED_TAGS]


def list_pass_a(templates_dir: Path | None) -> list[str]:
    """Relative paths the rule selects in this tree, after dropping forced -etags matches."""
    if templates_dir is None or not Path(templates_dir).is_dir():
        return []
    root = Path(templates_dir)
    found: list[str] = []
    for rel_dir in PASS_A_EXPOSURE_DIRS:
        found.extend(_yaml_under(root, rel_dir))
    for rel in (*PASS_A_API_DOCS, *PASS_A_GENERIC_MISCONFIG, *PASS_A_AI, *PASS_A_MONITORING, *PASS_A_PLATFORM):
        path = root / rel
        if path.is_file() and path.suffix.lower() in _YAML_SUFFIXES:
            found.append(rel)
    keep = []
    seen: set[str] = set()
    for rel in found:
        if rel in seen:
            continue
        seen.add(rel)
        if _tags(root / rel) & _EXCLUDED_TAGS:
            continue
        keep.append(rel)
    return sorted(keep)


def _yaml_under(root: Path, rel_dir: str) -> list[str]:
    base = root / rel_dir
    if not base.is_dir():
        return []
    out = []
    for path in base.rglob("*"):
        if path.is_file() and path.suffix.lower() in _YAML_SUFFIXES:
            out.append(str(path.relative_to(root)).replace("\\", "/"))
    return out


_LOCAL_HOST = re.compile(r"^(localhost|127(\.\d{1,3}){3}|0\.0\.0\.0|::1)$", re.IGNORECASE)   # the WHOLE host, port removed


_SKIP_TOP = frozenset({"id", "info"})          # everything else of a template is read: a block a new nuclei adds is too
_HOST_KEYS = frozenset({"host", "hosts", "address", "server", "hostname", "domain"})
_NOT_A_REQUEST = frozenset({"matchers", "extractors", "matchers-condition"})      # the response's words, never sent
# A URL is found from its `://` (a literal search), then the scheme is checked in the <= 31 characters before it: a
# letter, then up to 30 of [a-z0-9+.-] (F2: the old `[a-z][a-z0-9+.-]*://` was quadratic on a long word). It is not
# anchored to a word start: a scheme glued to a percent-escape or a long word (`ReturnUrl=%2f%2fhttp://x`) is still a URL.
_SCHEME_BEFORE = re.compile(r"[a-z][a-z0-9+.-]{0,30}\Z", re.IGNORECASE)    # searched in the 31 characters before `://`
_URL_AFTER_SCHEME = re.compile(r"(?:[^/\s@?#\\]{0,200}@)?(\[[0-9a-f:.%a-z0-9]{1,100}\]|[^/\s:\"'<>?#{}\\]+)", re.IGNORECASE)
# a URL or `@Host:` override whose host is a template variable that is not the target's own (`GET {{path}}`: a path)
_VAR_AFTER_SCHEME = re.compile(r"\{\{[ \t]*([A-Za-z_][\w-]*)")
_VAR_AT_HOST = re.compile(r"^[ \t]*@Host:[ \t]*(?:https?://)?\{\{[ \t]*([A-Za-z_][\w-]*)", re.IGNORECASE | re.MULTILINE)


def _after_schemes(text: str):
    """The index just past every `://` in `text` that a scheme ends at."""
    i = text.find("://")
    while i != -1:
        if _SCHEME_BEFORE.search(text, max(0, i - 31), i):
            yield i + 3
        i = text.find("://", i + 3)


def _url_hosts(text: str) -> list[str]:
    """The host of every URL in `text` (`[v6]` hosts keep their brackets)."""
    return [m.group(1) for at in _after_schemes(text) if (m := _URL_AFTER_SCHEME.match(text, at))]


def _var_hosts(text: str) -> list[str]:
    """The variable named as the host of every URL or `@Host:` line in `text` (NEXT 110 F3)."""
    return [*_VAR_AT_HOST.findall(text),
            *(m.group(1) for at in _after_schemes(text) if (m := _VAR_AFTER_SCHEME.match(text, at)))]


_TARGET_VARS = frozenset({"baseurl", "rooturl", "hostname", "host", "fqdn", "port", "scheme", "path"})   # NEXT 118: interactsh-url is an outside host
UNREADABLE = "<unreadable>"        # a template the detector cannot read or parse is excluded: nuclei may load what PyYAML refuses
_HOST_LINE = re.compile(r"^\s*@?Host:\s*(?:https?://)?([^\s:{/]+)(?::\d+)?\s*$", re.IGNORECASE | re.MULTILINE)
_AFTER_VARIABLE = re.compile(r"\}\}\.([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")
_BARE_DOMAIN = re.compile(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+:?\d*$")
_BARE_HOST = re.compile(r"^(?:\[[0-9a-f:]+\]|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::\d+)?$", re.IGNORECASE)


def _leaves(obj, key=""):
    """(key path, text) of every string under `obj`, skipping the response-side keys (matchers, extractors)."""
    if isinstance(obj, str):
        yield key, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if str(k) not in _NOT_A_REQUEST:
                yield from _leaves(v, f"{key}/{k}")
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _leaves(v, key)


_FILE_SUFFIX = frozenset("js map css php html htm json xml txt yaml yml bak zip gz tar tgz git env log conf cfg ini sql db "
                         "png jpg jpeg gif svg ico pdf asp aspx jsp do action cgi py rb sh bat exe dll jar war old orig".split())


def _after_variable(text: str) -> list[str]:
    """`{{Hostname}}.oast.me`: a literal domain right after a variable. A file name (`{{map}}.js.map`) is not one."""
    return [h for h in _AFTER_VARIABLE.findall(text) if h.rsplit(".", 1)[-1].lower() not in _FILE_SUFFIX]


def _outside(host: str) -> bool:
    host = host.strip().strip("[]").lower()
    return bool(host) and "{{" not in host and not _LOCAL_HOST.match(host)


def outside_hosts(path: Path) -> set[str]:
    """The hosts outside the target that this template's REQUESTS name (`interactsh` for an out-of-band URL). Every
    request-side string of every protocol block (http/requests, javascript, dns, headless, network ...) is read after
    parsing: path, raw, body, headers, payloads, `variables` (template-level too), javascript code and args, dns name and
    resolvers. Found: a literal host in any URL (`https://x/`, an absolute-form request line, a URL in a query or body), an
    `@Host:`/`Host:` line with or without a port, a URL or `@Host:` aimed at a template variable that is not the
    target's own (`GET http://{{hostval}}/`: the target used as a proxy to a payload host, NEXT 110 F3), a literal domain after a variable (`{{Hostname}}.oast.me`), a bare domain
    in `variables`, a dns resolver, and interactsh anywhere. A matcher or extractor word is the response's, never a
    request, and `{{BaseURL}}`-style hosts are the target's own. A structure cannot tell a target that fetches a URL
    from one that only redirects to it, so an open-redirect template whose payload is a plain outside URL is flagged
    too (NEXT 93 review m2). Not every one is: a percent-encoded (`%2F%2Fevil.example`) or protocol-relative
    (`//evil.example`) payload is no literal URL here (the NEXT 110 review counted 53 at 41cd92f; one whose scheme is
    glued to an escape, `%2f%2fhttp://x`, is flagged since). That costs no outside request: the target only answers
    with a Location header, and the only 2 of them that follow redirects stay on the target's own host.
    A template that cannot be read or parsed gives `{UNREADABLE}`: it is excluded (fail closed)."""
    return hosts_of_template(read_template(path), path)


def read_template(path: Path):
    """A template parsed once (NEXT 352: the outside-fetch and the safety detector read the same parse): its data, None for
    an empty file, or UNREADABLE when it cannot be read or parsed."""
    try:
        return yaml.load(Path(path).read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    except (OSError, yaml.YAMLError, UnicodeDecodeError, ValueError, RecursionError):
        return UNREADABLE                          # fail closed (NEXT 110 F4): excluded, not allowed


def hosts_of_template(data, path: Path) -> set[str]:
    """outside_hosts of an already parsed template (read_template's result)."""
    if data is None:
        return set()                               # an empty file is no template at all
    if not isinstance(data, dict):
        return {UNREADABLE}                        # UNREADABLE itself, or a list/scalar document
    try:
        return _hosts_of(data, path)
    except Exception:                              # NEXT 123 NEW-4: a RecursionError, or anything else, in ONE template's walk; broad: one template's host walk must never refuse every nuclei call of every run
        return {UNREADABLE}                        # excludes that template; it must not refuse every nuclei call of every run


# NEXT 118 (NEXT118-RULINGS-26N): the allow-only backstop. The deny detector above names hosts it recognises; this names
# every request ORIGIN (where a request is sent) and allows a template only if each one is provably the target. An origin
# built from anything else (a DSL call, an extractor value, a payload, a literal host) is undecidable here and excluded.
_HOSTV = r"\{\{\s*(?:Hostname|Host|FQDN)\s*\}\}"
_URLV = r"\{\{\s*(?:BaseURL|RootURL)\s*\}\}"
_PORTV = r"(?::(?:\d{1,5}|\{\{\s*Port\s*\}\}))?"
_ORIGIN_OK = re.compile(rf"^(?:{_URLV}|{_HOSTV}{_PORTV})(?=[/?#]|$)", re.IGNORECASE)   # a target var, then the end or / ? # (never \: `{{BaseURL}}\@host` is userinfo)
_HOST_ONLY = re.compile(rf"^{_HOSTV}{_PORTV}$", re.IGNORECASE)
_SCHEME_PREFIX = re.compile(r"^(?:[a-z][a-z0-9+.-]{0,30}|\{\{\s*Scheme\s*\}\})://", re.IGNORECASE)
_URL_THEN_VAR = re.compile(rf"^{_URLV}\{{\{{\s*([A-Za-z_][\w-]*)\s*\}}\}}(?=[/?#]|$)", re.IGNORECASE)
_REQUEST_LINE = re.compile(r"^[ \t]*[A-Za-z-]{3,10}[ \t]+(.+?)[ \t]+HTTP/", re.MULTILINE | re.IGNORECASE)
_RAW_ODD_CHARS = re.compile("[\x00-\x08\x0b-\x1f\x7f\x85\xa0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff]")
_AT_HOST_LINE = re.compile(r"^[ \t]*@Host:[ \t]*(.*)$", re.IGNORECASE | re.MULTILINE)       # (.*)$: linear (callers strip)
_PLAIN_HOST_LINE = re.compile(r"^[ \t]*Host[ \t]*:[ \t]*(.*)$", re.IGNORECASE | re.MULTILINE)
_TARGET_NAMES = frozenset({"baseurl", "rooturl", "hostname", "host", "fqdn", "port", "scheme"})   # a template may not define these
_FLOW_CALL = re.compile(r"(?:http|dns|ssl|tcp|network|websocket|headless|javascript|file)\(\s?\d{0,3}\s?\)")   # no nested quantifiers
_FLOW_MAX = 400


def _flow_ok(flow: str) -> bool:
    """Allow-only (NEXT 118): a flow is protocol calls (`http(1)`, `http()`) joined by `&&`, `||`, `;` or newlines, and nothing
    else, in at most _FLOW_MAX characters. Tokenised, not one regex: whitespace is matched in one place only (no ReDoS)."""
    if len(flow) > _FLOW_MAX:
        return False
    for sep in ("&&", "||", ";"):
        flow = flow.replace(sep, "\n")
    return all(not part.strip() or _FLOW_CALL.fullmatch(part.strip()) for part in flow.split("\n"))
_JS_SAFE_MODULES = frozenset({"nuclei/bytes", "nuclei/structs"})           # the only modules a retained JS block may require
_JS_REQUIRE_WORD = re.compile(r"require")                                       # the word anywhere, however it is used
_JS_SAFE_CALL = re.compile(r"""\brequire\s*\(\s*["'](?:nuclei/bytes|nuclei/structs)["']\s*\)""")
_JS_REQUIRE = re.compile(r"""require\s*\(\s*["']([^"']*)["']\s*\)""")
_JS_PORT_PROBE = re.compile(r"\b(?:isPortOpen|isUDPPortOpen)\b")
_JS_ORIGIN_IN_CODE = re.compile(r"""["'](?:https?|wss?|ftp|tcp|udp|tls)://|\b(?:Open|Dial|fetch|Fetch|Get|Post)\(\s*["'][^"']""", re.IGNORECASE)
_JS_HOST_ARGS = _HOST_KEYS | {"url", "target", "address"}


def _path_values(values) -> bool:
    """A payload list whose every value is a literal that starts a path (`/`, `?`, `#`): appended to the target's URL it
    can add no userinfo, no host. A payload read from a file, or any other value, is not provable."""
    return isinstance(values, list) and bool(values) and all(isinstance(v, str) and v[:1] in ("/", "?", "#") for v in values)


def _url_origin_ok(text: str, payloads: dict) -> bool:
    text = text.strip()
    if text[:2] in ("//", "/\\"):
        return False                                  # `//host/x`, `/\host/x`: an authority in path clothing (NEXT 118 S3)
    if text == "" or text[0] in "/?#":
        return True                                   # relative: no origin of its own
    if (m := _URL_THEN_VAR.match(text)) and _path_values(payloads.get(m.group(1))):
        return True                                   # `{{BaseURL}}{{p}}` with p a payload of paths (variant B)
    rest = _SCHEME_PREFIX.sub("", text, count=1)
    return bool(_ORIGIN_OK.match(rest))


def _plain_host_ok(value) -> bool:
    """A plain `Host:` header: empty, or the target (a name `-fhr` could be led to a redirect for is not)."""
    text = str(value).strip().strip("'\"")
    return text == "" or _host_form_ok(text)


def _host_form_ok(text: str) -> bool:
    rest = _SCHEME_PREFIX.sub("", text.strip(), count=1)
    return bool(_HOST_ONLY.match(rest) or _ORIGIN_OK.match(rest))


def _bad_definitions(data: dict, mark) -> None:
    """NEXT118-FIX-26N M1/S2: what makes the target variables untrustworthy, or hides a value from the string checks.
    A template that DEFINES `Hostname`, `BaseURL` ... itself (variables, constants, a payload, an extractor name, a flow
    `set(...)`, in any case) is undecidable: nuclei gives payloads precedence over the target's own values. Also:
    `self-contained` (no target at all), `unsafe` + `redirects` (rawhttp follows from the template's own field), and a flow
    that requires a module."""
    def names_of(obj):
        return [str(k) for k in obj] if isinstance(obj, dict) else []

    if data.get("self-contained") is True:
        mark("self-contained", "true")
    for field in ("variables", "constants"):
        for name in names_of(data.get(field)):
            if name.lower() in _TARGET_NAMES:
                mark(f"defines {field}", name)
    flow = data.get("flow")
    if isinstance(flow, str):
        # A flow is JavaScript: its text cannot be proved safe with patterns (escapes, concatenation, `this`, eval ...). Allow-only:
        # a flow is accepted only when it is nothing but protocol calls with a numeric index joined by && || ; (NEXT 118,
        # automated security review). Anything else is undecidable and excluded.
        if not _flow_ok(flow):
            mark("flow", flow.strip()[:40])
    elif flow is not None:
        mark("flow", "not a string")
    for key in ("http", "requests", "network", "tcp", "ssl", "websocket", "headless", "javascript"):
        for b in data.get(key) or []:
            if not isinstance(b, dict):
                continue
            if b.get("self-contained") is True:
                mark("self-contained", "block")
            if b.get("unsafe") is True and b.get("redirects") is True:
                mark("unsafe + redirects", "true")
            for field in ("variables", "constants", "payloads"):
                for name in names_of(b.get(field)):
                    if name.lower() in _TARGET_NAMES:
                        mark(f"defines {field}", name)
            for ex in b.get("extractors") or []:
                if isinstance(ex, dict) and str(ex.get("name", "")).lower() in _TARGET_NAMES:
                    mark("extractor named", ex.get("name"))


# NEXT 118 round 2 (NEXT118-RR2-26N), S1 (ii): nuclei evaluates `{{...}}` in the raw text BEFORE it parses the lines, so an
# expression can add a header line (`@Host:` moves the connection, `Host:` steers -fhr). A regex over the text cannot see that
# line, so these shapes are excluded: a header NAME with `{{` in it, a raw line that is only `{{...}}`, and any decode helper in
# raw text, a header value or a payload value a raw block uses. Residual risk (an egress allow-list for the nuclei process is the
# root-cause fix, NEXT 137): a DSL helper not on this list that builds a line break.
_DECODE_HELPER = re.compile(r"\b(?:[a-z0-9_]*_decode|[a-z0-9_]*_unescape|unhex|unquote|from_json)\s*\(", re.IGNORECASE)


def _expressions(text: str) -> list:
    """Every `{{...}}` in the text, found with str.find (linear; a lazy regex over `{{ ` repeated is quadratic)."""
    found, at = [], 0
    while True:
        start = text.find("{{", at)
        if start < 0:
            return found
        end = text.find("}}", start + 2)
        if end < 0:
            return found
        found.append(text[start:end + 2])
        at = end + 2


def _decodes(text: str) -> bool:
    """A decode helper INSIDE a `{{...}}` expression (a PHP body's own base64_decode( is no DSL)."""
    return any(_DECODE_HELPER.search(e) for e in _expressions(text))


def _raw_head_and_lines(raw: str):
    """(the lines up to the first EXACTLY empty line, all lines): `\n\n`, or a line that is only `\r`."""
    lines = raw.split("\n")
    for i, ln in enumerate(lines):
        if ln.rstrip("\r") == "":
            return lines[:i], lines
    return lines, lines


def _bare_variable_line(line: str) -> bool:
    t = line.rstrip("\r").strip(" \t")
    return t.startswith("{{") and t.endswith("}}")


def _templated_header_name(line: str) -> bool:
    return "{{" in line.split(":", 1)[0] and ":" in line


# M1 (NEXT118-RR2-26N): a template with ANY JavaScript is excluded unless (file, sha256 of every code + pre-condition + init string
# it holds) is in this reviewed table: a regex cannot prove JavaScript safe (the flow rule's own reason, 4215e612). The six rows are
# the retained templates in the v10.5.2 tree on 26 Nov, each read by the builder; a template update that edits one drops it
# (fails closed) until it is read again and re-pinned. A row that cannot be justified in one line stays out.
_JS_FIELDS = ("code", "pre-condition", "init")
_JS_PINNED = {
    # reads template.http_all_headers, splits and filters the Set-Cookie lines; no module, reaches no host
    "http/misconfiguration/cookies-without-httponly.yaml": "6c8b7fa0275c564a1749ea3514d5041a282d44e595bb954d97c2d01c677614c3",
    # the same for the Secure attribute; no module, reaches no host
    "http/misconfiguration/cookies-without-secure.yaml": "8b3e5b312c375a88d8870f37197e00da5daed92fcc2abc58ac787d1d16f72850",
    # substring and regex on a base64-decoded response value passed as an arg; no module, reaches no host
    "http/cves/2022/CVE-2022-24637.yaml": "2ec8b5f4449ab929110fd312d950a8755c05f7799b1e390cc5a758477d3d5a7c",
    # sha256 prefix to a number from args built by the http blocks; no module, reaches no host
    "http/cves/2023/CVE-2023-6329.yaml": "2cdeb844d002391ed67cc0444ca860072f66703b1a57127111faf84c89d1adcb",
    # builds a byte payload from three args; requires only nuclei/bytes (a buffer), reaches no host
    "http/cves/2025/CVE-2025-53770.yaml": "a20462cf97a425cc1248ff6d583a17e1de8ef9c49a8abe0fbc836d783ff03071",
    # the same payload builder as CVE-2025-53770; requires only nuclei/bytes, reaches no host
    "http/cves/2025/CVE-2025-53771.yaml": "a20462cf97a425cc1248ff6d583a17e1de8ef9c49a8abe0fbc836d783ff03071",
}


def js_fingerprint(data: dict) -> str | None:
    """sha256 over every `code`, `pre-condition` and `init` string of every block of every protocol (the top-level `code:` protocol
    is not JavaScript), in file order; None when one of them is not a string, or when the template has no JavaScript at all."""
    parts: list[str] = []
    has_js = isinstance(data.get("javascript"), list) or "javascript" in data
    for key, blocks in data.items():
        if key == "code" or not isinstance(blocks, list):
            continue
        for i, b in enumerate(blocks):
            if not isinstance(b, dict):
                continue
            for field in _JS_FIELDS:
                if field in b:
                    has_js = True
                    if not isinstance(b[field], str):
                        return None
                    parts.append(f"{key}\n{i}\n{field}\n{b[field]}\n")
    if not has_js:
        return None
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()


def _has_js(data: dict) -> bool:
    return "javascript" in data or any(
        isinstance(blocks, list) and any(isinstance(b, dict) and any(f in b for f in _JS_FIELDS) for b in blocks)
        for key, blocks in data.items() if key != "code")


def _js_pinned(data: dict, path) -> bool:
    sha = js_fingerprint(data)
    posix = Path(path).as_posix()
    return sha is not None and any(posix.endswith("/" + rel) and _JS_PINNED[rel] == sha for rel in _JS_PINNED)


def _break_values(*holders) -> bool:
    """NEXT118-RR4-26N: does any value in these `variables` / `constants` / `payloads` hold a line break (or is of a type we cannot read)?
    nuclei substitutes a value before it parses, so a mid-line `{{p}}` whose value holds `\n` can add an `@Host:` line."""
    stack = list(holders)
    seen: set[int] = set()          # id() of every dict and list met
    while stack:
        v = stack.pop()
        if isinstance(v, (dict, list)):
            if id(v) in seen:
                return True          # a container met twice: fail closed (an alias can make one hold itself, `&a [*a]`)
            seen.add(id(v))
        if isinstance(v, str):
            if "\n" in v or "\r" in v or _decodes(v):      # a value that is itself a decode expression can build one
                return True
        elif isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
        elif v is not None and not isinstance(v, (bool, int, float)):
            return True      # bytes (!!binary), a timestamp, a set...: not provably free of a line break, so fail closed
    return False


def _bad_origins(data: dict, path=None) -> set[str]:
    """`<origin ...>` markers for every request origin that is not provably the target (empty = all origins are)."""
    bad: set[str] = set()

    def mark(field: str, value) -> None:
        bad.add(f"<origin {field}: {str(value).strip()[:60]}>")

    _bad_definitions(data, mark)
    if _has_js(data) and not (path is not None and _js_pinned(data, path)):
        mark("javascript", "not in the reviewed table")         # M1: allow-only by pin; a non-string field never pins
    for key in ("http", "requests", "network", "tcp", "ssl", "websocket", "headless", "javascript"):
        blocks = data.get(key)
        if blocks is None:
            continue
        if not isinstance(blocks, list) or not all(isinstance(b, dict) for b in blocks):
            mark(key, "unexpected shape")
            continue
        for b in blocks:
            if key in ("http", "requests"):
                payloads = b.get("payloads") if isinstance(b.get("payloads"), dict) else {}
                for p in b.get("path") or []:
                    if not isinstance(p, str):
                        mark("path", "not a string")           # `!!binary` and the like: PyYAML and nuclei may read it differently
                    elif not _url_origin_ok(p, payloads):
                        mark("path", p)
                for k, v in (b.get("headers") or {}).items() if isinstance(b.get("headers"), dict) else []:
                    if "{{" in str(k):
                        mark("header name", k)                                  # S1 (ii): a name built from a variable
                    if isinstance(v, str) and _decodes(v):
                        mark("header value", v)                                 # S1 (ii)
                    if str(k).strip().lower() == "host" and not _plain_host_ok(v):
                        mark("Host header", v)
                for vals in payloads.values():                                  # S1 (ii): a payload a raw block uses
                    for v in vals if isinstance(vals, list) else []:
                        if isinstance(v, str) and _decodes(v):
                            mark("payload value", v)
                for raw in b.get("raw") or []:
                    if not isinstance(raw, str):
                        mark("raw", "not a string")
                        continue
                    if _RAW_ODD_CHARS.search(raw):               # a control or line-separator character: nuclei and this
                        mark("raw request", "control character")  # split lines differently, so the origin is not provable
                        continue
                    if any("\n" in e for e in _expressions(raw)):             # an expression across lines can cross the head/body edge
                        mark("raw request", "a {{...}} expression that spans lines")
                        continue
                    if _break_values(data.get("variables"), data.get("constants"), b.get("variables"),
                                                 b.get("constants"), payloads):
                        mark("raw request", "a value with a line break")                # RR4: a value can add an @Host: line
                        continue
                    head, every = _raw_head_and_lines(raw)
                    # nuclei evaluates `{{...}}` before it parses, and its `@Host:` annotation is matched over the WHOLE request
                    # text (`(?m)^@Host:`), so a body line can add one too (NEXT118-RR3-26N, C1): check the whole raw.
                    if any(_bare_variable_line(ln) for ln in every) or any(_templated_header_name(ln) for ln in every):
                        mark("raw request", "a line built from a variable")            # S1 (ii)
                        continue
                    if _decodes(raw):
                        mark("raw request", "a decode helper in the raw request")       # S1 (ii), C1
                        continue
                    lines = [ln.rstrip("\r") for ln in raw.split("\n")]    # nuclei splits on \n only (not splitlines())
                    first = next((ln for ln in lines if ln.strip() and not ln.lstrip().startswith("@")), "")
                    tokens = first.split()
                    if "\t" in first:                                # nuclei splits this line on " ", str.split() on any space
                        mark("request line", "a tab")
                    if first and len(tokens) < 2:                    # nuclei takes the second token of the first line
                        mark("request line", first)
                    targets = ([tokens[1]] if len(tokens) >= 2 else []) + _REQUEST_LINE.findall(raw)   # + any pipelined ones
                    for target in targets:
                        if not _url_origin_ok(target, payloads):
                            mark("request line", target)
                    for host in _PLAIN_HOST_LINE.findall(raw):   # `-fhr` compares a redirect with the template's own Host (M2)
                        if not _plain_host_ok(host):
                            mark("Host", host)
                    for host in _AT_HOST_LINE.findall(raw):          # `@Host:` moves the connection; a plain `Host:` does not
                        if not _host_form_ok(host):
                            mark("@Host", host)
            elif key in ("network", "tcp", "ssl", "websocket"):
                for field in ("address", "host"):                    # BOTH keys, whichever is present
                    values = b.get(field)
                    for v in values if isinstance(values, list) else [values]:
                        if v is not None and not (isinstance(v, str) and _host_form_ok(v)):
                            mark(key, v)
            elif key == "headless":
                for step in b.get("steps") or []:
                    args = step.get("args") if isinstance(step, dict) and isinstance(step.get("args"), dict) else {}
                    for k, v in args.items():
                        if not isinstance(v, str):
                            if str(k).lower() == "url":
                                mark("headless", "url not a string")
                        elif (str(k).lower() == "url" or "://" in v) and not _url_origin_ok(v, {}):
                            mark("headless", v)
            else:                                                    # javascript
                args = b.get("args") if isinstance(b.get("args"), dict) else {}
                for k, v in args.items():
                    if str(k).lower() in _JS_HOST_ARGS and not (isinstance(v, str) and _host_form_ok(v)):
                        mark("javascript arg " + str(k), v)
                    elif isinstance(v, str) and "://" in v and not _url_origin_ok(v, {}):
                        mark("javascript arg " + str(k), v)
                code = b.get("code")
                if code is not None and not isinstance(code, str):
                    mark("javascript code", "not a string")
                elif isinstance(code, str):
                    if _JS_ORIGIN_IN_CODE.search(code):
                        mark("javascript code", "a literal origin")
                    # S1: allow-only: a retained JS block may require nothing but bytes and structs, and probe no port
                    # N2: allow-only: once the exact literal calls of the two safe modules are taken out, the word `require`
                    # may not appear at all (a variable, a concatenation, a template literal, an alias, `require.call`)
                    if (_JS_REQUIRE_WORD.search(_JS_SAFE_CALL.sub("", code)) or _JS_PORT_PROBE.search(code)
                            or any(m not in _JS_SAFE_MODULES for m in _JS_REQUIRE.findall(code))):
                        mark("javascript code", "requires a module that opens a socket")
    return bad


def _hosts_of(data: dict, path=None) -> set[str]:
    parts = [kv for key, value in data.items() if str(key) not in _SKIP_TOP for kv in _leaves(value, str(key))]
    found: set[str] = set()
    for key, text in parts:
        if re.search(r"interactsh", text, re.IGNORECASE):
            found.add("interactsh")
        for host in (*_url_hosts(text), *_HOST_LINE.findall(text), *_after_variable(text)):
            if _outside(host):
                found.add(host)
        for var in _var_hosts(text):                  # NEXT 110 F3: the target as a proxy to a payload host
            if var.lower() not in _TARGET_VARS:
                found.add("{{" + var + "}}")
        names = key.lower().split("/")
        if names[-1] in _HOST_KEYS and _BARE_HOST.match(text.strip()):
            host = text.strip().split(":")[0] if not text.strip().startswith("[") else text.strip().split("]")[0]
            if _outside(host):
                found.add(host.strip("[]"))
        if ("variables" in names or "resolvers" in names) and _BARE_DOMAIN.match(text.strip()):
            host = text.strip().split(":")[0]
            if _outside(host):
                found.add(host)
        elif "resolvers" in names and _outside(text.strip().split(":")[0]):
            found.add(text.strip().split(":")[0])
    return found or _bad_origins(data, path)      # the named hosts first (their reports are what people read); else the markers


def _tags(path: Path) -> set[str]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return set()
    if not isinstance(data, dict):
        return set()
    info = data.get("info") or {}
    raw = info.get("tags") if isinstance(info, dict) else None
    if isinstance(raw, str):
        return {t.strip().lower() for t in raw.split(",") if t.strip()}
    if isinstance(raw, list):
        return {str(t).strip().lower() for t in raw if str(t).strip()}
    return set()


def parse_nuclei_stats(line: str) -> tuple[int, int] | None:
    """(done, total) from a nuclei -stats line; None for torn or odd lines."""
    match = STATS_REQUESTS.search(line)
    if not match:
        return None
    done, total = int(match.group(1)), int(match.group(2))
    if total <= 0:
        return None
    return done, total


def first_nuclei_stats(text: str, *, complete_lines_only: bool = False) -> tuple[int, int] | None:
    """The first usable Requests: x/TOTAL in text. Mid-run, skip a torn last line."""
    if complete_lines_only and text and not text.endswith("\n"):
        text = text[: text.rfind("\n") + 1] if "\n" in text else ""
    for line in text.splitlines():
        got = parse_nuclei_stats(line)
        if got is not None:
            return got
    return None


def parse_services_without_tags(text: str) -> int:
    """How many Pass B targets nuclei skipped because no tech tags were found. A log with the per-target FOUND_TAGS
    lines (nuclei 3.11.1) is counted by them alone (0 tags), so a target never counts twice; else the SKIP_NO_TAGS lines."""
    per_target = FOUND_TAGS.findall(text)
    if per_target:
        return sum(1 for tags in per_target if int(tags) == 0)
    return len(SKIP_NO_TAGS.findall(text))


def requests_per_service(total_requests: int, services: int) -> int | float:
    if services <= 0:
        return total_requests
    quotient, remainder = divmod(total_requests, services)
    return quotient if remainder == 0 else total_requests / services
