"""NEXT 110: every nuclei call excludes every template of the installed tree that makes an outside request, through an
engine-owned list file (`-et FILE`), cached per tree version, failing closed when the list cannot be built."""
import os
import stat
from pathlib import Path

import pytest

from scanengine import outside_fetch
from scanengine.grammar import Refused
from scanengine.nuclei_pass_a import OUTSIDE_FETCH_TEMPLATES

REAL = outside_fetch.real_exclusion_file             # conftest stubs `exclusion_file`; these tests want the real one
INSTALLED = Path("/data/agentic/nuclei-templates")

GOOD = "id: good\ninfo: {name: g, severity: info, tags: t}\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n"
BAD = ("id: bad\ninfo: {name: b, severity: info, tags: t}\nhttp:\n  - method: GET\n    path:\n"
       "      - \"https://test.s3.amazonaws.com/x\"\n")
RAW = ("id: raw\ninfo: {name: r, severity: info, tags: t}\nhttp:\n  - raw:\n      - |\n"
       "        @Host: https://api.github.com:443\n        GET /user HTTP/1.1\n        Host: api.github.com\n")


def tree(tmp_path, **files):
    root = tmp_path / "tpl"
    (root / "http").mkdir(parents=True, exist_ok=True)
    (root / "http" / "ok.yaml").write_text(GOOD)
    for rel, text in files.items():
        f = root / rel.replace("__", "/")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    (root / ".checksum").write_text("v1\n")
    return root


def lines(path):
    return [l for l in Path(path).read_text().splitlines() if l and not l.startswith("#")]


def test_the_list_holds_every_outside_template_of_the_whole_tree_and_the_pinned_floor(tmp_path):
    root = tree(tmp_path, http__a__good_yaml=GOOD, http__b__bad_yaml=BAD, dast__c__raw_yaml=RAW)
    for rel in ("http/a/good_yaml", "http/b/bad_yaml", "dast/c/raw_yaml"):       # names carry the real suffix
        (root / rel).rename(root / (rel[:-5] + ".yaml"))
    got = lines(REAL(root, tmp_path / "cache"))
    assert "http/b/bad.yaml" in got and "dast/c/raw.yaml" in got and "http/a/good.yaml" not in got
    assert set(OUTSIDE_FETCH_TEMPLATES) <= set(got)                              # the 17 stay as a floor
    assert got == sorted(set(got))


def test_the_list_file_is_private_and_inside_the_cache_dir(tmp_path):
    root = tree(tmp_path)
    f = REAL(root, tmp_path / "cache")
    assert f.parent == tmp_path / "cache" and stat.S_IMODE(f.stat().st_mode) == 0o600
    assert stat.S_IMODE(f.parent.stat().st_mode) == 0o700


def test_an_unreadable_or_missing_tree_fails_closed(tmp_path):
    with pytest.raises(outside_fetch.OutsideFetchError):
        REAL(tmp_path / "nowhere", tmp_path / "cache")
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(outside_fetch.OutsideFetchError):                         # a tree with no template at all
        REAL(empty, tmp_path / "cache")


def test_an_unwritable_cache_fails_closed(tmp_path):
    root = tree(tmp_path)
    blocker = tmp_path / "cache"
    blocker.write_text("a file where the folder should be")
    with pytest.raises(outside_fetch.OutsideFetchError):
        REAL(root, blocker)


def test_the_cache_is_reused_while_the_tree_stands_and_rebuilt_when_it_changes(tmp_path):
    root = tree(tmp_path, http__a__x_yaml=GOOD)
    (root / "http/a/x_yaml").rename(root / "http/a/x.yaml")
    first = REAL(root, tmp_path / "cache")
    stamp = first.stat().st_mtime_ns
    assert REAL(root, tmp_path / "cache") == first and first.stat().st_mtime_ns == stamp        # not rebuilt
    (root / "http/a/y.yaml").write_text(BAD)                                      # a template update
    (root / ".checksum").write_text("v2\n")
    second = REAL(root, tmp_path / "cache")
    assert second != first and "http/a/y.yaml" in lines(second)


def test_a_new_template_without_a_version_bump_still_changes_the_key(tmp_path):
    root = tree(tmp_path, http__a__x_yaml=GOOD)
    (root / "http/a/x_yaml").rename(root / "http/a/x.yaml")
    first = REAL(root, tmp_path / "cache")
    (root / "http" / "newdir").mkdir()                                            # the top-level folder's mtime moves
    (root / "http" / "newdir" / "z.yaml").write_text(BAD)
    os.utime(root / "http", None)
    assert "http/newdir/z.yaml" in lines(REAL(root, tmp_path / "cache"))


@pytest.mark.skipif(not INSTALLED.is_dir(), reason="no installed nuclei-templates tree")
def test_the_installed_tree_list_covers_everything_pass_a_pass_b_and_as_could_reach(tmp_path):
    got = set(lines(REAL(INSTALLED, tmp_path / "cache")))
    assert set(OUTSIDE_FETCH_TEMPLATES) <= got and len(got) > 1000
    assert "http/exposures/tokens/stripe/stripe-secret-key.yaml" in got
    assert "http/technologies/tech-detect.yaml" not in got                        # its interactsh is a matcher word


def test_a_template_edited_in_place_changes_the_key_even_with_no_release_or_folder_change(tmp_path):
    root = tree(tmp_path, http__a__x_yaml=GOOD)
    (root / "http/a/x_yaml").rename(root / "http/a/x.yaml")
    first = REAL(root, tmp_path / "cache")
    (root / "http/a/x.yaml").write_text(BAD)                                      # same name, same folder, new bytes
    second = REAL(root, tmp_path / "cache")
    assert second != first and "http/a/x.yaml" in lines(second)


def test_an_escaped_url_in_a_template_is_found_because_the_parsed_request_is_read_not_the_text(tmp_path):
    """A text prefilter would miss `"\\x68ttps://..."`: YAML decodes it to https://."""
    from scanengine.nuclei_pass_a import outside_hosts
    f = tmp_path / "esc.yaml"
    f.write_text('id: e\ninfo: {name: e, severity: info, tags: t}\nhttp:\n  - method: GET\n    path:\n'
                 '      - "\\x68ttps://evil.example.net/x"\n')
    assert outside_hosts(f) == {"evil.example.net"}


def test_a_truncated_or_tampered_cache_file_is_rebuilt_not_trusted(tmp_path):
    root = tree(tmp_path)
    first = REAL(root, tmp_path / "cache")
    first.write_text("")                                                           # emptied: would exclude nothing
    again = REAL(root, tmp_path / "cache")
    assert set(OUTSIDE_FETCH_TEMPLATES) <= set(lines(again))
