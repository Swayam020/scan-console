"""NEXT 352: the structural template safety detector (scanengine/template_safety.py). The forced -etags are the template
author's tags, so a template that creates a user, an unsafe raw request with an oversized line, or a login bypass POST
passes them when its tags say only `cve,kev,vuln`. These tests hold fixtures SHAPED like the three named templates
(CVE-2020-6287, CVE-2023-6549, CVE-2021-33044): their method, raw form and size only, no real exploit body."""
import hashlib

import pytest
import yaml

from scanengine import template_safety as ts

# a raw POST that creates a user (the SAP RECON shape); its tags pass the forced -etags
SAP_LIKE = """id: sap-like
info: {name: s, severity: critical, tags: "cve,sap,kev,vuln"}
http:
  - raw:
      - |
        POST /example/CreateUser HTTP/1.1
        Host: {{Hostname}}
        Content-Type: text/xml

        <user>example</user>
    matchers:
      - type: status
        status: [200]
"""
# an unsafe raw GET whose Host line is about 5 KB (the Citrix shape: 20 KB in the real one)
CITRIX_LIKE = ("id: citrix-like\ninfo: {name: c, severity: high, tags: \"citrix,kev\"}\nhttp:\n  - raw:\n      - |+\n"
               "        GET /example HTTP/1.1\n        Host: " + "a" * 5000 + "\n\n    unsafe: true\n")
# a raw POST to a device login path (the Dahua shape)
DAHUA_LIKE = """id: dahua-like
info: {name: d, severity: critical, tags: "cve,dahua,kev"}
http:
  - raw:
      - |
        POST /example/RPC2_Login HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/json

        {"method": "example"}
"""
GET = "id: g\ninfo: {name: g, severity: info, tags: t}\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n"


def reasons(text, **kw):
    return ts.unsafe_reasons(yaml.safe_load(text), **kw)


def http(block: str) -> str:
    return "id: x\ninfo: {name: x, severity: info, tags: t}\nhttp:\n" + block


@pytest.mark.parametrize("text,want", [(SAP_LIKE, {"method"}), (CITRIX_LIKE, {"unsafe", "size"}),
                                       (DAHUA_LIKE, {"method"})], ids=["sap", "citrix", "dahua"])
def test_the_three_named_shapes_are_flagged_by_structure_not_tags(text, want):
    assert reasons(text) == want


def test_a_plain_get_is_not_flagged():
    assert reasons(GET) == set()


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "get", " head "])
def test_get_head_and_options_are_allowed(method):
    assert reasons(http(f"  - method: {method!r}\n    path: ['{{{{BaseURL}}}}/x']\n")) == set()


@pytest.mark.parametrize("method", ["POST", "put", "DELETE", "PATCH", "TRACE", "CONNECT", "'{{method}}'", "[GET]"])
def test_any_other_method_or_one_from_a_variable_is_flagged(method):
    assert "method" in reasons(http(f"  - method: {method}\n    path: ['{{{{BaseURL}}}}/x']\n"))


def test_a_raw_request_method_is_its_first_word_after_any_annotation():
    ok = http("  - raw:\n      - |\n        @timeout: 5s\n        GET /x HTTP/1.1\n        Host: {{Hostname}}\n")
    bad = http("  - raw:\n      - |\n        @timeout: 5s\n        PUT /x HTTP/1.1\n        Host: {{Hostname}}\n")
    assert reasons(ok) == set() and reasons(bad) == {"method"}


def test_one_post_among_get_blocks_flags_the_template():
    two = GET + "  - method: POST\n    path: ['{{BaseURL}}/y']\n"
    assert reasons(two) == {"method"}


def test_the_old_requests_key_is_read_like_http():
    assert reasons("id: o\ninfo: {name: o, severity: info}\nrequests:\n  - method: POST\n    path: ['{{BaseURL}}']\n") \
        == {"method"}


def test_unsafe_alone_is_flagged():
    assert reasons(http("  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n    unsafe: true\n")) \
        == {"unsafe"}


@pytest.mark.parametrize("block", [
    "  - raw:\n      - |\n        GET / HTTP/1.1\n        X-Pad: " + "b" * (ts.LINE_MAX + 1) + "\n",          # one long line
    "  - raw:\n      - |\n        GET / HTTP/1.1\n" + "        X: " + "c" * 900 + "\n" * 1 + "".join(
        f"        X{i}: " + "c" * 900 + "\n" for i in range(10)),                                            # > RAW_MAX in all
    "  - method: GET\n    path: ['{{BaseURL}}/" + "d" * (ts.LINE_MAX + 1) + "']\n",                          # long path
    "  - method: GET\n    path: ['{{BaseURL}}']\n    body: '" + "e" * (ts.RAW_MAX + 1) + "'\n",              # big body
    "  - method: GET\n    path: ['{{BaseURL}}']\n    headers:\n      X-Big: '" + "f" * (ts.LINE_MAX + 1) + "'\n",
], ids=["line", "raw", "path", "body", "header"])
def test_oversized_requests_are_flagged(block):
    assert reasons(http(block)) == {"size"}


@pytest.mark.parametrize("extra", ["race: true", "race_count: 10", "threads: 10", "pipeline: true",
                                   "pipeline-concurrent-connections: 40", "pipeline-requests-per-connection: 100"])
def test_bursts_are_flagged(extra):
    assert reasons(http(f"  - method: GET\n    path: ['{{{{BaseURL}}}}']\n    {extra}\n")) == {"burst"}


@pytest.mark.parametrize("flow", ["for (let p of iterate(template.paths)) { set('p', p); http(1) }",
                                  "while (true) { http(1) }", "template.list.forEach(x => http(1))",
                                  "for(;;) http(1)"])
def test_a_flow_that_loops_is_a_burst(flow):
    """r0 review SHOULD-1: a flow loop repeats a request block with no cap (none in the 1 Dec tree; a bump could bring one)."""
    assert reasons(GET + f"flow: {flow!r}\n") == {"burst"}


@pytest.mark.parametrize("call", ["map", "some", "every", "filter", "reduce", "find"])
def test_a_flow_that_runs_a_request_from_an_array_callback_is_a_burst(call):
    """r1 review NIT 1 (pen 1 Dec: fold it in): an array callback repeats the block once per element, like forEach."""
    assert reasons(GET + f"flow: {f'template.paths.{call}(p => http(1))'!r}\n") == {"burst"}
    assert reasons(GET + f"flow: {f'template.paths.{call} (p => http(1))'!r}\n") == {"burst"}


def test_a_straight_flow_is_not_flagged_and_a_flow_that_is_not_text_is_unknown():
    assert reasons(GET + "flow: http(1) && http(2)\n") == set()
    assert reasons(GET + "flow: [1, 2]\n") == {"unknown"}


def test_a_fuzzing_block_is_flagged():
    assert reasons(http("  - method: GET\n    path: ['{{BaseURL}}']\n    fuzzing:\n      - part: query\n"
                        "        type: postfix\n        fuzz: ['x']\n")) == {"fuzzing"}


@pytest.mark.parametrize("key", ["tcp", "network", "websocket"])
def test_raw_socket_protocols_are_flagged(key):
    text = f"id: n\ninfo: {{name: n, severity: info}}\n{key}:\n  - inputs:\n      - data: 'x'\n    host: ['{{{{Hostname}}}}']\n"
    assert reasons(text) == {"network"}


def test_an_unknown_top_level_key_is_flagged_until_it_is_read_here():
    assert reasons(GET + "quic:\n  - path: x\n") == {"unknown"}


@pytest.mark.parametrize("block", ["  - just a string\n", "  - raw: 5\n    method: GET\n"])
def test_a_request_block_of_an_unexpected_shape_is_flagged(block):
    assert "unknown" in reasons(http(block))


def test_the_protocols_the_guard_never_runs_are_known_not_unknown():
    for key in ("dns", "whois", "javascript", "code", "file", "headless", "ssl", "workflows"):
        assert "unknown" not in reasons(f"id: k\ninfo: {{name: k, severity: info}}\n{key}: []\n")


# payloads (pen ruling Q2): GET/HEAD only, and at most PAYLOAD_REQUESTS_MAX requests in all
def payloads(values: str, method="GET", attack=None, paths=1):
    path = "".join(f"      - '{{{{BaseURL}}}}/{i}/{{{{p}}}}'\n" for i in range(paths))
    return http(f"  - method: {method}\n    path:\n{path}" + (f"    attack: {attack}\n" if attack else "")
                + f"    payloads:\n{values}")


def test_a_short_get_payload_list_is_allowed():
    assert reasons(payloads("      p: ['a', 'b', 'c']\n")) == set()


def test_a_payload_list_over_the_cap_is_flagged():
    over = ", ".join(f"'v{i}'" for i in range(ts.PAYLOAD_REQUESTS_MAX + 1))
    assert reasons(payloads(f"      p: [{over}]\n")) == {"payloads"}


def test_exactly_the_cap_is_allowed():
    at = ", ".join(f"'v{i}'" for i in range(ts.PAYLOAD_REQUESTS_MAX))
    assert reasons(payloads(f"      p: [{at}]\n")) == set()


def test_the_cap_counts_every_path_of_the_block():
    vals = ", ".join(f"'v{i}'" for i in range(30))
    assert reasons(payloads(f"      p: [{vals}]\n", paths=1)) == set()
    assert reasons(payloads(f"      p: [{vals}]\n", paths=2)) == {"payloads"}        # 2 x 30 = 60


def test_only_pitchfork_takes_the_longest_list_every_other_attack_multiplies():
    """r0 review NIT-2: nuclei may run several payload sets with no `attack:` (or batteringram) as a clusterbomb; the
    count is the conservative one, the product, except for pitchfork (one request per position)."""
    eight = "[" + ", ".join(f"'v{i}'" for i in range(8)) + "]"
    two_lists = f"      p: {eight}\n      q: {eight}\n"
    assert reasons(payloads(two_lists, attack="clusterbomb")) == {"payloads"}       # 64
    assert reasons(payloads(two_lists, attack="pitchfork")) == set()                # 8
    assert reasons(payloads(two_lists)) == {"payloads"}                             # no attack: 64
    assert reasons(payloads(two_lists, attack="batteringram")) == {"payloads"}      # 64
    assert reasons(payloads(two_lists, attack="sniper")) == {"payloads"}            # an unknown kind: 64
    assert reasons(payloads(f"      p: {eight}\n")) == set()                        # one set: 8


def test_payloads_on_a_post_are_flagged_as_both():
    assert reasons(payloads("      p: ['a']\n", method="POST")) == {"method", "payloads"}


def test_payloads_on_options_are_flagged():
    assert reasons(payloads("      p: ['a']\n", method="OPTIONS")) == {"payloads"}


def test_a_payload_file_is_counted_from_the_templates_dir(tmp_path):
    (tmp_path / "helpers").mkdir()
    (tmp_path / "helpers" / "few.txt").write_text("a\nb\n\nc\n")
    (tmp_path / "helpers" / "many.txt").write_text("".join(f"w{i}\n" for i in range(ts.PAYLOAD_REQUESTS_MAX + 1)))
    tpl = tmp_path / "http" / "t.yaml"
    assert reasons(payloads("      p: helpers/few.txt\n"), root=tmp_path, template=tpl) == set()
    assert reasons(payloads("      p: helpers/many.txt\n"), root=tmp_path, template=tpl) == {"payloads"}


@pytest.mark.parametrize("value", ["helpers/missing.txt", "../outside.txt", "/etc/hostname", "{'x': 1}"])
def test_a_payload_that_cannot_be_counted_is_flagged(tmp_path, value):
    (tmp_path.parent / "outside.txt").write_text("a\n")
    assert reasons(payloads(f"      p: {value}\n"), root=tmp_path, template=tmp_path / "t.yaml") == {"payloads"}


def test_a_payload_file_without_a_tree_to_read_it_from_is_flagged():
    assert reasons(payloads("      p: helpers/few.txt\n")) == {"payloads"}


# the pinned files: any change goes through the safety review
DENY_SHA256 = "8ccf56ff3c3f89f1281496b884198b9ab0a34d487cb60f3e2c36354822907cbb"
ALLOW_SHA256 = "3f3a997357bd8b0a697a58978c8749d3ab15f02cdcdbec7f372e37744e4b7823"
NAMED = ("http/cves/2020/CVE-2020-6287.yaml", "http/cves/2023/CVE-2023-6549.yaml", "http/cves/2021/CVE-2021-33044.yaml")
# safety final 3802952a MUST-1 + the pen's wider sweep: a GET that runs a command or code on the target (no `rce` tag)
COMMANDS = ('http/cves/2022/CVE-2022-36804.yaml',
            'http/cves/2024/CVE-2024-3273.yaml',
            'http/cves/2021/CVE-2021-41749.yaml',
            'http/vulnerabilities/backdoor/sap-netweaver-backdoor.yaml',
            'http/cves/2022/CVE-2022-33891.yaml',
            'http/cves/2022/CVE-2022-22954.yaml',
            'http/cves/2019/CVE-2019-0232.yaml',
            'http/cves/2019/CVE-2019-13372.yaml',
            'http/cves/2001/CVE-2001-0537.yaml',
            'http/vulnerabilities/jolokia/jolokia-file-read-compilerdirectivesadd.yaml',
            'http/vulnerabilities/springboot/springboot-actuators-jolokia-xxe.yaml',
            # final fix round 2
            'http/cves/2021/CVE-2021-44529.yaml',
            'http/cves/2024/CVE-2024-4879.yaml',
            'http/cves/2026/CVE-2026-63644.yaml',
            'http/vulnerabilities/other/qizhi-fortressaircraft-unauth.yaml',
            # fix round 3 (352-R3-1N)
            'http/vulnerabilities/ruijie/ruijie-excu-shell.yaml')
# found by the same sweep: a GET that changes the target's state (a password, settings, a user, a restore)
WRITES = ('http/cves/2025/CVE-2025-0674.yaml',
          'http/cves/2024/CVE-2024-5910.yaml',
          'http/cves/2021/CVE-2021-31249.yaml',
          'http/cves/2018/CVE-2018-12675.yaml',
          'http/cves/2017/CVE-2017-12794.yaml',
          'http/cves/2024/CVE-2024-12209.yaml',
          # final fix round 2
          'http/cnvd/2023/CNVD-2023-72138.yaml',
          'http/cves/2013/CVE-2013-4625.yaml',
          'http/cves/2016/CVE-2016-7552.yaml',
          'http/cves/2020/CVE-2020-27866.yaml',
          'http/cves/2020/CVE-2020-36333.yaml',
          'http/cves/2021/CVE-2021-24498.yaml',
          'http/cves/2022/CVE-2022-24900.yaml',
          'http/cves/2023/CVE-2023-5991.yaml',
          'http/cves/2024/CVE-2024-29972.yaml',
          'http/cves/2024/CVE-2024-43919.yaml',
          'http/vulnerabilities/idoc/idocview-lfi.yaml',
          'http/vulnerabilities/other/cacti-weathermap-file-write.yaml',
          'http/vulnerabilities/other/magicflow-lfi.yaml',
          'http/vulnerabilities/other/tamronos-user-creation.yaml',
          # fix round 3 (352-R3-1N)
          'http/misconfiguration/aem/aem-cached-pages.yaml',
          'http/cves/2024/CVE-2024-7714.yaml')
# DQ-1 (pen 1 Dec): a login with a fixed or forged credential, none tagged default-login (CAM-DEFLOGIN-1N's spec first)
LOGINS = ('http/cves/2020/CVE-2020-29583.yaml',
          'http/cves/2024/CVE-2024-20439.yaml',
          'http/cves/2025/CVE-2025-32815.yaml',
          'http/cves/2019/CVE-2019-25246.yaml',
          'http/cves/2021/CVE-2021-28149.yaml',
          'http/cves/2021/CVE-2021-28150.yaml',
          'http/cves/2021/CVE-2021-26294.yaml',
          'http/cves/2016/CVE-2016-0957.yaml',
          'http/cves/2025/CVE-2025-34023.yaml',
          'http/cves/2017/CVE-2017-9833.yaml',
          'http/cves/2023/CVE-2023-23063.yaml',
          'http/cnvd/2020/CNVD-2020-23735.yaml',
          'http/cves/2017/CVE-2017-5689.yaml',
          'http/cves/2018/CVE-2018-8715.yaml',
          'http/cves/2026/CVE-2026-85595.yaml',
          # final fix round 2
          'http/cnvd/2021/CNVD-2021-17369.yaml',
          'http/cves/2013/CVE-2013-4982.yaml',
          'http/cves/2016/CVE-2016-7834.yaml',
          'http/cves/2017/CVE-2017-7921.yaml',
          'http/cves/2020/CVE-2020-12262.yaml',
          'http/cves/2020/CVE-2020-24285.yaml',
          'http/cves/2021/CVE-2021-22707.yaml',
          'http/cves/2023/CVE-2023-32077.yaml',
          'http/cves/2023/CVE-2023-38433.yaml',
          'http/cves/2024/CVE-2024-28987.yaml',
          'http/cves/2025/CVE-2025-14611.yaml',
          'http/cves/2025/CVE-2025-27223.yaml',
          'http/cves/2026/CVE-2026-18072.yaml',
          'http/iot/hikvision-cam-info-exposure.yaml',
          'http/misconfiguration/default-spx-key.yaml',
          # fix round 3 (352-R3-1N)
          'http/vulnerabilities/other/nacos-auth-bypass.yaml',
          'http/cves/2026/CVE-2026-25555.yaml',
          'http/vulnerabilities/other/slims-xss.yaml')

# Final fix round 2 MUST-D: a credential forged from a hard-coded or default secret (the structural
# Authorization/digest/generate_jwt rule is NEXT 373)
FORGED = ('http/cves/2020/CVE-2020-17526.yaml',
          'http/cves/2021/CVE-2021-37580.yaml',
          'http/cves/2021/CVE-2021-41192.yaml',
          'http/cves/2022/CVE-2022-23131.yaml',
          'http/cves/2022/CVE-2022-32430.yaml',
          'http/cves/2023/CVE-2023-27524.yaml',
          'http/cves/2023/CVE-2023-27584.yaml',
          'http/cves/2023/CVE-2023-29357.yaml',
          'http/cves/2023/CVE-2023-37266.yaml',
          'http/cves/2023/CVE-2023-5074.yaml',
          'http/cves/2024/CVE-2024-43441.yaml',
          'http/cves/2024/CVE-2024-47073.yaml',
          'http/cves/2025/CVE-2025-13877.yaml',
          'http/cves/2025/CVE-2025-49001.yaml',
          'http/cves/2025/CVE-2025-69971.yaml',
          'http/cves/2026/CVE-2026-120442.yaml',
          'http/cves/2026/CVE-2026-26190.yaml',
          'http/cves/2026/CVE-2026-49352.yaml',
          'http/cves/2026/CVE-2026-5430.yaml',
          'http/cves/2026/CVE-2026-56265.yaml',
          'http/cves/2026/CVE-2026-57148.yaml',
          'http/cves/2026/CVE-2026-73969.yaml',
          'http/cves/2026/CVE-2026-80099.yaml',
          'http/cves/2026/CVE-2026-8181.yaml',
          'http/cves/2026/CVE-2026-89026.yaml',
          'http/misconfiguration/genieacs-default-jwt.yaml',
          'http/misconfiguration/kerberos-agent-default-jwt.yaml',
          'http/vulnerabilities/springblade-info-leak.yaml',
          # fix round 3 (352-R3-1N)
          'http/cves/2023/CVE-2023-22893.yaml',
          'http/cves/2026/CVE-2026-80462.yaml',)

# Final fix round 2 DQ-A: an auth bypass that opens a session as a named privileged user
SESSIONS = ('http/cves/2017/CVE-2017-14942.yaml',
            'http/cves/2017/CVE-2017-16562.yaml',
            'http/cves/2017/CVE-2017-7615.yaml',
            'http/cves/2018/CVE-2018-12455.yaml',
            'http/cves/2020/CVE-2020-4427.yaml',
            'http/cves/2021/CVE-2021-32030.yaml',
            'http/cves/2021/CVE-2021-3297.yaml',
            'http/cves/2021/CVE-2021-42887.yaml',
            'http/cves/2022/CVE-2022-25226.yaml',
            'http/cves/2022/CVE-2022-33174.yaml',
            'http/cves/2022/CVE-2022-34267.yaml',
            'http/cves/2022/CVE-2022-38870.yaml',
            'http/cves/2022/CVE-2022-40843.yaml',
            'http/cves/2022/CVE-2022-42233.yaml',
            'http/cves/2022/CVE-2022-4305.yaml',
            'http/cves/2022/CVE-2022-47002.yaml',
            'http/cves/2022/CVE-2022-47003.yaml',
            'http/cves/2023/CVE-2023-2732.yaml',
            'http/cves/2024/CVE-2024-26331.yaml',
            'http/cves/2024/CVE-2024-53704.yaml',
            'http/cves/2024/CVE-2024-9989.yaml',
            'http/cves/2025/CVE-2025-13390.yaml',
            'http/cves/2025/CVE-2025-5947.yaml',
            'http/cves/2025/CVE-2025-9209.yaml',
            'http/cves/2026/CVE-2026-133469.yaml',
            'http/cves/2026/CVE-2026-20896.yaml',
            'http/cves/2026/CVE-2026-23550.yaml',
            'http/cves/2026/CVE-2026-76460.yaml',
            'http/vulnerabilities/other/comai-ras-cookie-bypass.yaml',
            'http/vulnerabilities/other/commax-biometric-auth-bypass.yaml',
            'http/vulnerabilities/other/nsfocus-auth-bypass.yaml',
            'http/vulnerabilities/qax/secsslvpn-auth-bypass.yaml',
            'http/vulnerabilities/sangfor/sangfor-edr-auth-bypass.yaml',
            'http/vulnerabilities/wordpress/wp-woocommerce-email-verification.yaml',
            # fix round 3 (352-R3-1N)
            'http/cves/2024/CVE-2024-6235.yaml',)

# Final fix round 2: SQL injection whose tags miss the forced -etags sqli
SQLI = ('http/cves/2025/CVE-2025-4396.yaml',
        'http/cves/2026/CVE-2026-120735.yaml',
        'http/cves/2026/CVE-2026-65761.yaml',
        'http/vulnerabilities/weaver/weaver-signaturedownload-lfi.yaml',)

# Final fix round 2: the target sends requests to other hosts (an outside fetch or a LAN search) by a route the
# outside-hosts detector cannot read (a bare, encoded, encrypted or header-routed URL; follow-up in the notes)
OUTSIDE = ('http/cves/2020/CVE-2020-13379.yaml',
           'http/cves/2021/CVE-2021-22054.yaml',
           'http/cves/2024/CVE-2024-48360.yaml',
           'http/vulnerabilities/avtech/avtech-dvr-ssrf.yaml',
           'http/vulnerabilities/ibm/websphere-ssrf.yaml',
           'http/vulnerabilities/linkerd/linkerd-ssrf.yaml',
           'http/vulnerabilities/wordpress/w3c-total-cache-ssrf.yaml',)


def test_the_denylist_is_pinned_and_holds_every_named_template():
    assert hashlib.sha256(ts.DENY_FILE.read_bytes()).hexdigest() == DENY_SHA256
    got = ts.denied()
    assert set(NAMED + COMMANDS + WRITES + LOGINS + FORGED + SESSIONS + SQLI + OUTSIDE) == set(got) and len(got) == 150
    assert all(len(got[p]) > 20 for p in got)                      # each with its own reason


# safety final N4: the rule code is pinned to the detector version, so a rule change cannot keep a stale cached list
RULES_PIN = ("safety/3", "74eb2dae044a91fe581fb436d769b907bf4b8e6e55d090ee2317efb13ab136e8")


def test_the_rule_code_is_pinned_to_its_detector_version():
    import inspect
    got = (ts.DETECTOR, hashlib.sha256(inspect.getsource(ts).encode()).hexdigest())
    assert got == RULES_PIN, "template_safety.py changed: bump DETECTOR if what it flags can change, then re-pin"


def test_the_allowlist_is_pinned_and_starts_empty():
    assert hashlib.sha256(ts.ALLOW_FILE.read_bytes()).hexdigest() == ALLOW_SHA256
    assert ts.allowed() == {}


@pytest.mark.parametrize("text", ["", "templates: []\n", "templates: x\n", "- a\n",
                                  "templates:\n  - path: a.yaml\n", "templates:\n  - path: a.txt\n    reason: r\n",
                                  "templates:\n  - path: a.yaml\n    reason: '  '\n", "{{{"])
def test_a_denylist_that_is_not_a_list_of_paths_with_reasons_is_an_error(tmp_path, text):
    f = tmp_path / "deny.yml"
    f.write_text(text)
    with pytest.raises(ts.SafetyConfigError):
        ts.denied(f)


@pytest.mark.parametrize("entry", ["  - path: a.yaml\n    reason: r\n", "  - path: a.yaml\n    sha256: abc\n    reason: r\n",
                                   "  - path: a.yaml\n    sha256: " + "G" * 64 + "\n    reason: r\n",
                                   "  - path: a.yaml\n    sha256: " + "a" * 64 + "\n"])
def test_an_allowlist_entry_needs_a_path_a_sha256_and_a_reason(tmp_path, entry):
    f = tmp_path / "allow.yml"
    f.write_text("templates:\n" + entry)
    with pytest.raises(ts.SafetyConfigError):
        ts.allowed(f)


def test_a_missing_config_file_is_an_error_not_an_empty_list(tmp_path):
    with pytest.raises(ts.SafetyConfigError):
        ts.denied(tmp_path / "gone.yml")
    with pytest.raises(ts.SafetyConfigError):
        ts.allowed(tmp_path / "gone.yml")
    with pytest.raises(ts.SafetyConfigError):
        ts.config_key(tmp_path / "gone.yml", ts.ALLOW_FILE)


def test_the_config_files_are_read_when_asked_so_a_moved_file_is_seen(tmp_path, monkeypatch):
    """The module's DENY_FILE/ALLOW_FILE are looked up at call time, not frozen into default arguments."""
    monkeypatch.setattr(ts, "DENY_FILE", tmp_path / "gone.yml")
    with pytest.raises(ts.SafetyConfigError):
        ts.denied()
    with pytest.raises(ts.SafetyConfigError):
        ts.config_key()


def test_the_config_key_changes_with_either_file(tmp_path):
    deny, allow = tmp_path / "d.yml", tmp_path / "a.yml"
    deny.write_text(ts.DENY_FILE.read_text())
    allow.write_text("templates: []\n")
    first = ts.config_key(deny, allow)
    allow.write_text("templates: []\n# reviewed\n")
    assert ts.config_key(deny, allow) != first


def test_the_allowlist_lifts_a_file_only_while_its_bytes_are_the_reviewed_ones(tmp_path):
    tpl = tmp_path / "http" / "p.yaml"
    tpl.parent.mkdir()
    tpl.write_text(SAP_LIKE)
    allow = {"http/p.yaml": hashlib.sha256(tpl.read_bytes()).hexdigest()}
    assert ts.lifted("http/p.yaml", tpl, allow)
    assert not ts.lifted("http/other.yaml", tpl, allow)
    tpl.write_text(SAP_LIKE + "# edited\n")
    assert not ts.lifted("http/p.yaml", tpl, allow)
    assert not ts.lifted("http/p.yaml", tmp_path / "gone.yaml", allow)
