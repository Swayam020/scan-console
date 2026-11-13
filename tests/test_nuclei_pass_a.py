"""Pass A template selection is a versioned path rule, pinned on a fixture tree — never the live
nuclei-templates checkout, which changes with updates.
"""
from pathlib import Path

from helpers import FIXTURES
from scanengine.nuclei_pass_a import (
    PASS_A_API_DOCS,
    PASS_A_EXPOSURE_DIRS,
    PASS_A_GENERIC_MISCONFIG,
    PASS_A_RULE,
    first_nuclei_stats,
    list_pass_a,
    parse_nuclei_stats,
    parse_services_without_tags,
    pass_a_template_paths,
    requests_per_service,
)

FIXTURE_TREE = FIXTURES / "nuclei-pass-a"

# The fixture is a miniature of A-recommended: 6 category-leak templates (plus one etag-excluded),
# 1 allowlisted API-docs template, 2 allowlisted generic misconfig, and several product/tech/ssl
# files that must not be selected.
FIXTURE_SELECTED = [
    "http/exposures/apis/swagger-api.yaml",
    "http/exposures/backups/keep-backup.yaml",
    "http/exposures/configs/keep-config.yaml",
    "http/exposures/files/keep-file.yaml",
    "http/exposures/files/nested/keep-file-nested.yaml",
    "http/exposures/logs/keep-log.yaml",
    "http/exposures/tokens/keep-token.yaml",
    "http/misconfiguration/proxy/open-proxy-external.yaml",
    "http/misconfiguration/webdav-enabled.yaml",
]


def test_pass_a_rule_is_versioned_a_recommended():
    assert PASS_A_RULE == "A-recommended/v1"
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
    assert len(PASS_A_GENERIC_MISCONFIG) == 36
    assert "http/misconfiguration/webdav-enabled.yaml" in PASS_A_GENERIC_MISCONFIG
    assert "http/misconfiguration/proxy/open-proxy-external.yaml" in PASS_A_GENERIC_MISCONFIG
    assert "http/misconfiguration/laravel-debug.yaml" not in PASS_A_GENERIC_MISCONFIG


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
    assert set(paths[5:]) == set(PASS_A_API_DOCS) | set(PASS_A_GENERIC_MISCONFIG)
    assert "http/exposures" not in paths
    assert "http/misconfiguration" not in paths
    assert "http/technologies" not in paths
    assert "http/exposed-panels" not in paths
    assert "ssl" not in paths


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
