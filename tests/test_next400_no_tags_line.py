"""NEXT 400 (ui-4 kit finding, 1 Dec): nuclei 3.11.1 never prints "Skipping automatic scan since no tags were found".
For each -as target it prints (stderr) "[INF] Found <n> tags and <m> matches on detection templates on <url> [...]"
(transcript: /data/agentic/briefs/next383-notes.md section 4, address replaced here). A target with 0 tags gets no
tag scan, so it counts as a service without tags. The old line still counts for an older nuclei; a log that holds
the per-target lines is counted by them alone, so no target counts twice."""
from test_nuclei_pass_b import IP_A, IP_B, broad_tree, run_web

from scanengine.nuclei_pass_a import parse_services_without_tags

# nuclei v3.11.1 -as on a server with no known tech: stderr after the banner (kit run3.sh), 192.0.2.9 for the address
REAL_3_11_1 = (
    "[INF] Current nuclei version: v3.11.1 (unknown) - remove '-duc' flag to enable update checks\n"
    "[INF] Current nuclei-templates version: v10.5.3 (unknown) - remove '-duc' flag to enable update checks\n"
    "[INF] New templates added in latest release: 260\n"
    "[INF] Templates loaded for current scan: 8850\n"
    "[INF] Executing 8850 signed templates from projectdiscovery/nuclei-templates\n"
    "[INF] Targets loaded for current scan: 1\n"
    "[INF] Automatic scan tech-detect: Templates clustered: 912 (Reduced 881 Requests)\n"
    "[INF] Executing Automatic scan on 1 target[s]\n"
    "[INF] Found 0 tags and 0 matches on detection templates on http://192.0.2.9:8081 [wappalyzer: 0, detection: 0]\n"
    "[INF] Scan completed in 42.78843761s. No results found.\n"
    "[INF] HTTP connections: 2386 total, 2386 new, 0 reused (0.0%)\n"
)
OLD_LINE = "[INF] Skipping automatic scan since no tags were found\n"


def found(tags: int, matches: int, url: str) -> str:
    return (f"[INF] Found {tags} tags and {matches} matches on detection templates on {url} "
            f"[wappalyzer: {matches}, detection: 0]\n")


def test_the_real_3_11_1_no_tags_line_counts_once():
    assert parse_services_without_tags(REAL_3_11_1) == 1


def test_only_targets_with_zero_tags_count():
    log = (found(0, 0, "http://192.0.2.2:80") + found(3, 2, "http://192.0.2.3:443")
           + found(0, 1, "https://example.com:8443") + found(10, 0, "http://192.0.2.4:8080"))
    assert parse_services_without_tags(log) == 2          # 10 tags is not 0 tags
    assert parse_services_without_tags(found(3, 2, "http://192.0.2.3:443")) == 0


def test_the_old_line_still_counts_and_a_log_with_both_kinds_counts_each_target_once():
    assert parse_services_without_tags(OLD_LINE * 2) == 2                      # an older nuclei
    both = found(0, 0, "http://192.0.2.2:80") + OLD_LINE + found(2, 1, "http://192.0.2.3:80")
    assert parse_services_without_tags(both) == 1


def test_lines_that_only_look_alike_do_not_count():
    assert parse_services_without_tags("[INF] Found 0 tags in a file name\n") == 0
    assert parse_services_without_tags("[INF] Found 0 tags and 0 matches on detection templates on\n") == 0  # no target
    assert parse_services_without_tags("[INF] Found ٠ tags and 0 matches on detection templates on "
                                       "http://192.0.2.2:80\n") == 0                     # ASCII digits only
    assert parse_services_without_tags("") == 0


def test_a_per_device_as_call_on_3_11_1_counts_its_tagless_service(tmp_path):
    """PASSB-3: the -as device call's own log (stderr) holds the 3.11.1 line."""
    def on_b(args):
        if "-as" in args:
            (tmp_path / "nuclei").mkdir(exist_ok=True)
            (tmp_path / "nuclei" / f"{IP_A}-b.log").write_text(found(0, 0, f"http://{IP_A}:80"))

    _, result = run_web(tmp_path, {IP_A: ["Zebra", "Nginx"], IP_B: ["Nginx"]},
                        tree=broad_tree(tmp_path), on_b=on_b)
    assert result.counts["pass_b_as_fallback"] == {"zebra": 1}
    assert result.counts["pass_b_services_without_tags"] == 1


def test_the_scale_fallback_on_3_11_1_counts_from_the_as_logs(tmp_path):
    def on_b(args):
        if args[1] == f"http://{IP_A}:80":
            (tmp_path / "nuclei").mkdir(exist_ok=True)
            (tmp_path / "nuclei" / f"{IP_A}-b.log").write_text(REAL_3_11_1.replace("192.0.2.9:8081", f"{IP_A}:80"))

    _, result = run_web(tmp_path, {IP_A: ["Nginx"], IP_B: []}, tools=("nuclei",), on_b=on_b)
    assert result.counts["pass_b_fallback"] == "httpx unusable"
    assert result.counts["pass_b_services_without_tags"] == 1
