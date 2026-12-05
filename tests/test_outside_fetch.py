"""NEXT 110: every nuclei call excludes every template of the installed tree that makes an outside request, through an
engine-owned list file (`-et FILE`), cached per tree version, failing closed when the list cannot be built."""
import hashlib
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


@pytest.fixture(scope="module")
def installed_tree_list():
    """The real exclusion list for the installed nuclei-templates tree, built once per builder source.

    NEXT 614: building it parses all ~14.5k templates (the YAML load is ~2/3 of the 23 s walk). The
    list is deterministic for a tree and a builder, so it is cached under ${TEST_TMP} keyed by the
    builder's own source: repeated runs read it in ~1.5 s, and a change to any builder file changes
    the key and rebuilds, so a mutation is still caught. The product's tree_key in the cache file
    name still rebuilds when the tree itself changes, and parse_list re-validates on every read, so
    a truncated or tampered cache is rebuilt too."""
    src = Path(__file__).resolve().parents[1] / "scanengine"
    h = hashlib.sha256()
    for name in ("outside_fetch.py", "nuclei_pass_a.py", "template_safety.py"):
        h.update((src / name).read_bytes())
    cache = Path(os.environ.get("TEST_TMP", "/data/agentic/test-tmp")) / "outside-fetch-cache" / h.hexdigest()[:20]
    cache.mkdir(parents=True, exist_ok=True)
    return REAL(INSTALLED, cache)


@pytest.mark.skipif(not INSTALLED.is_dir(), reason="no installed nuclei-templates tree")
def test_the_installed_tree_list_covers_everything_pass_a_pass_b_and_as_could_reach(installed_tree_list):
    got = set(lines(installed_tree_list))
    assert set(OUTSIDE_FETCH_TEMPLATES) <= got and len(got) > 1000
    assert "http/exposures/tokens/stripe/stripe-secret-key.yaml" in got
    assert "http/technologies/tech-detect.yaml" not in got                        # its interactsh is a matcher word
    # NEXT 352: the three named templates the forced -etags let through are on it (measured 1 Dec: by their structure
    # too, not only the denylist), and the union stays under the ceiling (else REAL raised)
    from scanengine import template_safety
    named = ["http/cves/2020/CVE-2020-6287.yaml", "http/cves/2023/CVE-2023-6549.yaml", "http/cves/2021/CVE-2021-33044.yaml"]
    assert set(named) <= got
    # safety final 3802952a: every denylist path is a file of this tree (a misspelt or moved path would deny nothing)
    assert [p for p in template_safety.denied() if not (INSTALLED / p).is_file()] == []
    assert set(template_safety.denied()) <= got
    for rel in named:
        if (INSTALLED / rel).is_file():
            assert template_safety.unsafe_reasons(outside_fetch.read_template(INSTALLED / rel), INSTALLED, INSTALLED / rel)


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


# -- NEXT 110 xhigh verdict (41cd92f) -------------------------------------------------------------------------------

def _counting_tree(tmp_path, n=6):
    root = tree(tmp_path)
    for i in range(n):
        (root / "http" / f"t{i}.yaml").write_text(GOOD)
    return root


def test_threads_on_a_cold_cache_build_once_and_none_is_refused(tmp_path, monkeypatch):
    """F1: 16 nuclei slots all asked a cold cache at once: each built the whole list (minutes) and a shared temp name
    made one of them raise. One thread builds, the others wait for it."""
    import threading
    root = _counting_tree(tmp_path)
    seen, lock = [], threading.Lock()
    real = outside_fetch.read_template            # NEXT 352: each template is parsed once, for both detectors

    def counting(p):
        with lock:
            seen.append(p)
        return real(p)
    monkeypatch.setattr(outside_fetch, "read_template", counting)
    n_templates = len([1 for _ in root.rglob("*.yaml")])
    barrier, results, errors = threading.Barrier(8), [], []

    def ask():
        barrier.wait()
        try:
            results.append(REAL(root, tmp_path / "cache"))
        except BaseException as exc:                              # noqa: BLE001
            errors.append(exc)
    threads = [threading.Thread(target=ask) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert errors == [] and len(set(results)) == 1 and len(results) == 8
    assert len(seen) == n_templates                               # one build, not eight
    assert not [p for p in (tmp_path / "cache").iterdir() if p.name.endswith(".tmp")]


def test_the_list_carries_a_trailer_and_a_truncated_or_edited_one_is_rebuilt(tmp_path):
    """F7 (and mutant O2): count and hash of the body; the floor is still checked."""
    root = tree(tmp_path)
    first = REAL(root, tmp_path / "cache")
    text = first.read_text()
    assert text.rstrip("\n").splitlines()[-1].startswith("# end ")
    lines_ = text.splitlines()
    first.write_text("\n".join(lines_[:-2]) + "\n" + lines_[-1] + "\n")        # an entry cut out, the trailer kept
    assert set(lines(REAL(root, tmp_path / "cache"))) >= set(OUTSIDE_FETCH_TEMPLATES)
    rebuilt = REAL(root, tmp_path / "cache")
    assert rebuilt.read_text() == text                                         # back to the whole list
    first.write_text(text.replace("# end ", "# end 0 "))                       # a trailer that does not match
    assert REAL(root, tmp_path / "cache").read_text() == text


def test_a_cache_without_a_floor_entry_is_rebuilt_even_with_a_matching_trailer(tmp_path):
    import hashlib
    root = tree(tmp_path)
    first = REAL(root, tmp_path / "cache")
    body = [l for l in first.read_text().splitlines() if l and not l.startswith("#")]
    header = first.read_text().splitlines()[0]
    body.remove(OUTSIDE_FETCH_TEMPLATES[0])
    payload = "".join(f"{b}\n" for b in body)
    first.write_text(header + "\n" + payload + f"# end {len(body)} {hashlib.sha256(payload.encode()).hexdigest()}\n")
    assert OUTSIDE_FETCH_TEMPLATES[0] in lines(REAL(root, tmp_path / "cache"))


def test_the_list_is_fsynced_before_it_replaces_the_cache_file(tmp_path, monkeypatch):
    synced = []
    real_fsync = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: synced.append(fd) or real_fsync(fd))
    REAL(tree(tmp_path), tmp_path / "cache")
    assert synced


def test_a_failed_write_leaves_no_temp_file_and_is_an_outside_fetch_error(tmp_path, monkeypatch):
    def no_replace(*a, **k):
        raise OSError(28, "no space left")
    monkeypatch.setattr(os, "replace", no_replace)
    with pytest.raises(outside_fetch.OutsideFetchError):
        REAL(tree(tmp_path), tmp_path / "cache")
    assert [p.name for p in (tmp_path / "cache").iterdir()] == []


def test_a_runtime_or_type_error_is_an_outside_fetch_error_not_an_escape(tmp_path, monkeypatch):
    def broken():
        raise RuntimeError("Could not determine home directory.")
    monkeypatch.setattr(outside_fetch, "default_cache_dir", broken)
    with pytest.raises(outside_fetch.OutsideFetchError):
        REAL(tree(tmp_path))
    with pytest.raises(outside_fetch.OutsideFetchError):
        REAL(None, tmp_path / "cache")                                         # Path(None) is a TypeError


def test_the_key_moves_with_the_detector_version_and_with_a_same_size_edit_in_place(tmp_path, monkeypatch):
    """Mutants O12 and O8."""
    root = tree(tmp_path)
    (root / "http" / "a.yaml").write_text(GOOD)
    k1 = outside_fetch.tree_key(root.resolve())
    monkeypatch.setattr(outside_fetch, "DETECTOR", "outside-hosts/other")
    assert outside_fetch.tree_key(root.resolve()) != k1
    monkeypatch.undo()
    same_size = GOOD.replace("/x", "/y")
    assert len(same_size) == len(GOOD)
    (root / "http" / "a.yaml").write_text(same_size)
    os.utime(root / "http" / "a.yaml", ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
    assert outside_fetch.tree_key(root.resolve()) != k1


def test_one_entry_edited_with_the_count_unchanged_is_rebuilt(tmp_path):
    """F7 (mutant: count-only check): the hash in the trailer catches an entry changed in place."""
    root = tree(tmp_path, **{"http__bad.yaml": BAD})
    first = REAL(root, tmp_path / "cache")
    text = first.read_text()
    victim = next(l for l in lines(first) if l not in OUTSIDE_FETCH_TEMPLATES)
    first.write_text(text.replace(victim, victim[:-1] + "x"))                  # same count, same length, one entry different
    assert REAL(root, tmp_path / "cache").read_text() == text


# -- NEXT 130 (the NEXT 123 review): the list says how big it is and how many templates were unreadable; a mass exclusion refuses

def test_the_list_records_how_many_templates_were_walked_excluded_and_unreadable(tmp_path):
    root = tree(tmp_path, **{"http__bad.yaml": BAD, "http__broken.yaml": "id: a\n---\n"})
    got = outside_fetch.parse_list(REAL(root, tmp_path / "cache").read_text())
    assert got.walked == 3 and got.unreadable == 1                       # ok.yaml, bad.yaml, broken.yaml
    assert got.entries == len(lines(REAL(root, tmp_path / "cache")))
    assert "http/broken.yaml" in lines(REAL(root, tmp_path / "cache"))   # excluded, and counted


def test_a_systematic_failure_of_the_walk_refuses_instead_of_excluding_everything(tmp_path, monkeypatch):
    """Review nit 1: every template excluded would leave nuclei running nothing, with the stage still 'done'."""
    monkeypatch.setattr(outside_fetch, "MIN_TREE_FOR_CEILING", 5)
    files = {f"http__t{i}.yaml": "id: a\n---\n" for i in range(8)}      # all unreadable
    with pytest.raises(outside_fetch.OutsideFetchError, match="unreadable"):
        REAL(tree(tmp_path, **files), tmp_path / "cache")


def test_a_tree_where_most_templates_are_excluded_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(outside_fetch, "MIN_TREE_FOR_CEILING", 5)
    files = {f"http__t{i}.yaml": BAD for i in range(8)}                    # all outside
    with pytest.raises(outside_fetch.OutsideFetchError, match="excluded"):
        REAL(tree(tmp_path, **files), tmp_path / "cache")


def test_a_small_tree_is_not_judged_by_the_share(tmp_path):
    """A test tree or a tiny custom one: the share means nothing below MIN_TREE_FOR_CEILING templates."""
    REAL(tree(tmp_path, **{"http__bad.yaml": BAD}), tmp_path / "cache")


@pytest.mark.parametrize("damage", ["no-stats", "bad-trailer", "no-floor", "no-header"])
def test_parse_list_refuses_a_list_that_is_not_whole(tmp_path, damage):
    text = REAL(tree(tmp_path), tmp_path / "cache").read_text()
    bad = {"no-stats": "\n".join(l for l in text.splitlines() if not l.startswith("# walked")) + "\n",
           "bad-trailer": text.replace("# end ", "# end 9"),
           "no-floor": "\n".join(l for l in text.splitlines() if l != OUTSIDE_FETCH_TEMPLATES[0]) + "\n",
           "no-header": "\n".join(text.splitlines()[1:]) + "\n"}[damage]
    with pytest.raises(outside_fetch.OutsideFetchError):
        outside_fetch.parse_list(bad)


# NEXT 352: the template safety detector's flags join the same list -------------------------------------------------------
from test_template_safety import CITRIX_LIKE, DAHUA_LIKE, NAMED, SAP_LIKE      # noqa: E402

POST = "id: p\ninfo: {name: p, severity: info, tags: t}\nhttp:\n  - method: POST\n    path:\n      - \"{{BaseURL}}/x\"\n"


def safety_line(path):
    return [l for l in Path(path).read_text().splitlines() if l.startswith("# safety ")]


def test_the_three_named_shapes_and_the_denylist_are_in_the_list_and_counted(tmp_path):
    root = tree(tmp_path)
    for name, text in (("sap", SAP_LIKE), ("citrix", CITRIX_LIKE), ("dahua", DAHUA_LIKE)):
        (root / "http" / f"{name}.yaml").write_text(text)
    f = REAL(root, tmp_path / "cache")
    got = lines(f)
    assert {"http/sap.yaml", "http/citrix.yaml", "http/dahua.yaml"} <= set(got) and "http/ok.yaml" not in got
    assert set(NAMED) <= set(got)                                                # the pinned denylist, absent tree or not
    (line,) = safety_line(f)
    words = line.split()
    assert words[2] == outside_fetch.filter_id()
    counts = dict(zip(words[4::2], map(int, words[5::2])))
    denied = len(outside_fetch.template_safety.denied())
    assert counts == {"unsafe": 1, "method": 2, "size": 1, "burst": 0, "payloads": 0, "fuzzing": 0, "network": 0,
                      "unknown": 0, "denied": denied, "lifted": 0, "flagged": 3 + denied}      # 3 shapes + denied, distinct
    stats = outside_fetch.parse_list(f.read_text())
    assert stats.safety == counts and stats.filter == outside_fetch.filter_id() and "http/sap.yaml" in stats.paths


def test_a_list_from_before_352_has_no_safety_line_and_is_rebuilt_not_trusted(tmp_path):
    root = tree(tmp_path, http__p_yaml=POST)
    first = REAL(root, tmp_path / "cache")
    old = "".join(l + "\n" for l in first.read_text().splitlines()
                  if not l.startswith("# safety ") and l != "http/p_yaml")               # the trailer still matches...
    with pytest.raises(outside_fetch.OutsideFetchError, match="safety line"):
        outside_fetch.parse_list(old)
    first.write_text(old)
    again = REAL(root, tmp_path / "cache")
    assert safety_line(again) and set(NAMED) <= set(lines(again))


def test_a_list_made_by_another_filter_is_not_this_engines(tmp_path, monkeypatch):
    root = tree(tmp_path)
    text = REAL(root, tmp_path / "cache").read_text()
    monkeypatch.setattr(outside_fetch.template_safety, "DETECTOR", "safety/0")
    with pytest.raises(outside_fetch.OutsideFetchError, match="safety line"):
        outside_fetch.parse_list(text)


def test_a_list_missing_a_denylist_path_is_refused(tmp_path):
    root = tree(tmp_path)
    text = REAL(root, tmp_path / "cache").read_text()
    body = [l for l in text.splitlines()[:-1] if l != NAMED[0]]
    entries = [l for l in body if not l.startswith("#")]
    with pytest.raises(outside_fetch.OutsideFetchError, match="denylist"):
        outside_fetch.parse_list("\n".join(body) + "\n" + outside_fetch._trailer(entries))


def test_the_ceiling_counts_the_union_and_fails_closed_never_on_a_smaller_list(tmp_path, monkeypatch):
    """Pen ruling (a): over the ceiling, no list at all (no nuclei call), not the outside-fetch half of it. 12 templates:
    4 outside-fetch + 3 POST = 7 > 6, while either detector alone stays under half."""
    monkeypatch.setattr(outside_fetch, "MIN_TREE_FOR_CEILING", 10)
    root = tree(tmp_path)
    for i in range(4):
        (root / "http" / f"out{i}.yaml").write_text(BAD)
    for i in range(3):
        (root / "http" / f"post{i}.yaml").write_text(POST)
    for i in range(4):
        (root / "http" / f"good{i}.yaml").write_text(GOOD)
    assert len(list(root.rglob("*.yaml"))) == 12
    with pytest.raises(outside_fetch.OutsideFetchError, match="would be excluded"):
        REAL(root, tmp_path / "cache")
    assert not list((tmp_path / "cache").glob("*.list"))                             # nothing written, nothing smaller
    (root / "http" / "post2.yaml").write_text(GOOD)                                  # 6 of 12: at the ceiling, allowed
    assert "http/post0.yaml" in lines(REAL(root, tmp_path / "cache"))


@pytest.mark.parametrize("which", ["DENY_FILE", "ALLOW_FILE"])
def test_a_deny_or_allow_file_that_cannot_be_read_fails_closed(tmp_path, monkeypatch, which):
    root = tree(tmp_path)
    monkeypatch.setattr(outside_fetch.template_safety, which, tmp_path / "gone.yml")
    with pytest.raises(outside_fetch.OutsideFetchError, match="safety lists"):
        REAL(root, tmp_path / "cache")


def test_the_allowlist_lifts_a_safety_flag_by_sha256_but_never_an_outside_fetch_flag(tmp_path, monkeypatch):
    import hashlib
    root = tree(tmp_path)
    (root / "http" / "p.yaml").write_text(POST)
    both = POST.replace("{{BaseURL}}/x", "https://bucket.example.com/x")          # final N2: example.com only
    (root / "http" / "both.yaml").write_text(both)
    sha = {rel: hashlib.sha256((root / rel).read_bytes()).hexdigest() for rel in ("http/p.yaml", "http/both.yaml")}
    allow = tmp_path / "allow.yml"
    allow.write_text("templates:\n" + "".join(f"  - path: {rel}\n    sha256: {h}\n    reason: reviewed\n"
                                              for rel, h in sha.items()))
    monkeypatch.setattr(outside_fetch.template_safety, "ALLOW_FILE", allow)
    f = REAL(root, tmp_path / "cache")
    assert "http/p.yaml" not in lines(f) and "http/both.yaml" in lines(f)
    assert outside_fetch.parse_list(f.read_text()).safety["lifted"] == 2
    (root / "http" / "p.yaml").write_text(POST + "# edited after the review\n")
    assert "http/p.yaml" in lines(REAL(root, tmp_path / "cache"))                   # new bytes: excluded again


def test_a_template_whose_safety_walk_raises_is_excluded_not_a_refusal_of_every_call(tmp_path, monkeypatch):
    root = tree(tmp_path, http__w_yaml=GOOD)
    (root / "http/w_yaml").rename(root / "http/w.yaml")

    def boom(data, root=None, template=None):
        if template is not None and template.name == "w.yaml":
            raise RecursionError("deep")
        return set()
    monkeypatch.setattr(outside_fetch.template_safety, "unsafe_reasons", boom)
    f = REAL(root, tmp_path / "cache")
    assert "http/w.yaml" in lines(f) and "http/ok.yaml" not in lines(f)
    assert outside_fetch.parse_list(f.read_text()).safety["unknown"] == 1


@pytest.mark.parametrize("name", ["up.YAML", "up.Yml", "up.yAmL"])
def test_a_template_with_an_upper_case_suffix_is_walked_like_pass_b_indexes_it(tmp_path, name):
    """r0 review NIT-4: Pass B's tag index takes any case of .yaml/.yml (nuclei_pass_b), so the walk does too: else such a
    file could be a Pass B -t, unlisted and unbelted."""
    root = tree(tmp_path)
    (root / "http" / name).write_text(POST)
    assert f"http/{name}" in lines(REAL(root, tmp_path / "cache"))


def test_a_json_template_is_walked_and_vetted_like_a_yaml_one(tmp_path):
    """Safety final MIN-1: nuclei 3.11 loads a .json template (GetTemplateFormatFromExt), so the walk reads one too: a
    POST in JSON is on the list, and a .json that is no template is listed as unknown or unreadable, never skipped."""
    import json as _json
    import yaml as _yaml
    root = tree(tmp_path)
    (root / "http" / "p.json").write_text(_json.dumps(_yaml.safe_load(POST)))
    (root / "http" / "stats.JSON").write_text('{"templates": 1}')
    (root / "http" / "lines.json").write_text('{"a": 1}\n{"b": 2}\n')
    got = lines(REAL(root, tmp_path / "cache"))
    assert {"http/p.json", "http/stats.JSON", "http/lines.json"} <= set(got)


@pytest.mark.parametrize("text", ["templates:\n  - path: a.txt\n    reason: r\n", "templates: []\n",
                                  "templates:\n  - path: a.yaml\n", "templates: x\n"])
def test_a_readable_but_malformed_denylist_stops_the_build(tmp_path, monkeypatch, text):
    """Safety final MIN-6 (mutant X2): a deny file that reads but is no list of paths with reasons is no empty denylist."""
    root = tree(tmp_path)
    bad = tmp_path / "deny.yml"
    bad.write_text(text)
    monkeypatch.setattr(outside_fetch.template_safety, "DENY_FILE", bad)
    with pytest.raises(outside_fetch.OutsideFetchError, match="safety lists"):
        REAL(root, tmp_path / "cache")
    assert not list((tmp_path / "cache").glob("*.list"))


def test_a_safety_line_that_does_not_count_every_rule_is_refused(tmp_path):
    """Safety final N1 (mutant X20): parse_list wants every rule counted, in order."""
    f = REAL(tree(tmp_path), tmp_path / "cache")
    text = f.read_text()
    (line,) = safety_line(f)
    words = line.split()
    short = " ".join(words[:4] + words[6:])                       # the first rule's pair gone; the trailer still matches
    with pytest.raises(outside_fetch.OutsideFetchError, match="every rule"):
        outside_fetch.parse_list(text.replace(line, short))
    swapped = " ".join(words[:4] + words[6:8] + words[4:6] + words[8:])
    with pytest.raises(outside_fetch.OutsideFetchError, match="every rule"):
        outside_fetch.parse_list(text.replace(line, swapped))
