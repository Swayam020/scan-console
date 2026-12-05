"""NEXT 90(b): the vendored Public Suffix List behind the scope.hosts wildcard refusal.

Every algorithm case runs on a small FIXTURE list written under tmp_path (example-family names only); the one test that reads
the real vendored list pins its sha256, its provenance and the example.com family."""
import hashlib
from pathlib import Path

import pytest

from scanengine import hostscope, publicsuffix
from scanengine.publicsuffix import PublicSuffixError, has_public_suffix_below, is_public_suffix

LIST = """// ===BEGIN ICANN DOMAINS===
// a comment
com
example
co.example
*.wild.example
!ok.wild.example
// ===BEGIN PRIVATE DOMAINS===
private.example
s3.cloud.example
"""


@pytest.fixture
def psl(tmp_path, monkeypatch):
    """A fixture list in place of the vendored one, pinned by its own sha."""
    f = tmp_path / "psl.dat"
    f.write_text(LIST, encoding="utf-8")
    monkeypatch.setattr(publicsuffix, "PSL", f)
    monkeypatch.setattr(publicsuffix, "PSL_SHA256", hashlib.sha256(f.read_bytes()).hexdigest())
    publicsuffix._rules.cache_clear()
    yield f
    publicsuffix._rules.cache_clear()


@pytest.mark.parametrize("name,expected", [
    ("co.example", True), ("example.co.example", False), ("x.wild.example", True), ("ok.wild.example", False),
    ("a.x.wild.example", False), ("a.ok.wild.example", False), ("private.example", True), ("a.private.example", False),
    ("example.com", False), ("com", True), ("EXAMPLE.CO.EXAMPLE.", False), ("CO.EXAMPLE.", True),
    ("xn--exmple-cua.example", False), ("wild.example", False),
])
def test_the_public_suffix_algorithm_on_the_fixture_list(psl, name, expected):
    assert is_public_suffix(name) is expected, name


def test_an_idn_rule_is_compared_in_its_a_label_form(tmp_path):
    f = tmp_path / "idn.dat"
    f.write_text("exämple\n", encoding="utf-8")
    sha = hashlib.sha256(f.read_bytes()).hexdigest()
    publicsuffix._rules.cache_clear()
    assert is_public_suffix("xn--exmple-cua", f, sha) and is_public_suffix("exämple", f, sha)
    assert not is_public_suffix("a.xn--exmple-cua", f, sha)


def test_a_missing_list_is_refused_not_read_as_no_suffix(tmp_path):
    with pytest.raises(PublicSuffixError, match="cannot be read"):
        is_public_suffix("example.com", tmp_path / "gone.dat", "0" * 64)


def test_a_directory_in_place_of_the_list_is_refused(tmp_path):
    (tmp_path / "dir.dat").mkdir()
    with pytest.raises(PublicSuffixError, match="cannot be read"):
        is_public_suffix("example.com", tmp_path / "dir.dat", "0" * 64)


def test_a_list_whose_sha_differs_is_refused(psl):
    psl.write_text(LIST + "evil.example\n", encoding="utf-8")
    publicsuffix._rules.cache_clear()
    with pytest.raises(PublicSuffixError, match="pinned"):
        is_public_suffix("example.com")


@pytest.mark.parametrize("line", ["*", "a.*.b", "!*.x", "evil.example trailing words", " leading.example", "<html>", "a..b",
                                  "x" * 64 + ".example", "!", "*.", "# not a comment", "a.example\t"])
def test_a_rule_line_that_is_not_exactly_one_rule_is_refused(tmp_path, line):
    f, sha = _list(tmp_path, f"com\n{line}\n")
    publicsuffix._rules.cache_clear()
    with pytest.raises(PublicSuffixError, match="line 2"):
        is_public_suffix("example.com", f, sha)


def test_a_list_that_is_not_utf8_is_a_list_error_not_a_crash(tmp_path):
    f, sha = _list(tmp_path, b"com\n\xff\xfe\n")
    publicsuffix._rules.cache_clear()
    with pytest.raises(PublicSuffixError, match="UTF-8"):
        is_public_suffix("example.com", f, sha)


def test_a_name_the_codec_refuses_is_treated_as_a_suffix_never_as_free(psl):
    assert is_public_suffix("a..b") is True
    assert is_public_suffix("x" * 70 + ".example") is True


def test_the_ascii_fast_path_and_hostscope_agree_on_the_a_label_form():
    for name in ["Example.COM", "exämple.test", "xn--exmple-cua.test", "münchen.example", "a-b.c1.example"]:
        assert publicsuffix._alabel(name) == hostscope.normalise(name), name


@pytest.mark.parametrize("name,below", [("cloud.example", True), ("wild.example", True), ("example", True), ("example.com", False),
                                        ("acme.cloud.example", False), ("ok.wild.example", False), ("com", False)])
def test_has_public_suffix_below_on_the_fixture_list(psl, name, below):
    assert has_public_suffix_below(name) is below, name


def test_refusal_words_the_two_reasons(psl):
    assert publicsuffix.refusal("co.example") == "it is a public suffix, not a domain a site owns"
    assert publicsuffix.refusal("cloud.example") == "public suffixes sit under it: name the client's own domain"
    assert publicsuffix.refusal("example.com") is None


# --- the vendored list -------------------------------------------------------------------------

def test_the_vendored_list_is_the_pinned_copy_and_gets_the_example_family_right():
    publicsuffix._rules.cache_clear()
    assert hashlib.sha256(publicsuffix.PSL.read_bytes()).hexdigest() == publicsuffix.PSL_SHA256
    provenance = (publicsuffix.PSL.parent / "PUBLIC_SUFFIX_PROVENANCE.md").read_text()
    assert "b5eeff68" in provenance and "2024-01-07" in provenance
    assert not is_public_suffix("example.com") and not is_public_suffix("www.example.com")
    assert is_public_suffix("com") and is_public_suffix("co.uk") and not is_public_suffix("example.co.uk")
    assert is_public_suffix("github.io") and not is_public_suffix("acme.github.io")
    assert is_public_suffix("s3.amazonaws.com") and has_public_suffix_below("amazonaws.com")
    assert not has_public_suffix_below("example.com")
    assert is_public_suffix("co.ck") and not is_public_suffix("www.ck") and not is_public_suffix("a.co.ck")


def test_the_vendored_file_holds_only_rules_and_comments_and_the_recorded_rule_count():
    """Provenance (review S4): the strict parser accepts every non-comment line, so nothing but comments can differ from the packaged copy."""
    lines = publicsuffix.PSL.read_text(encoding="utf-8").splitlines()
    rules = [l for l in lines if l.strip() and not l.startswith("//")]
    assert all(publicsuffix.RULE_LINE.fullmatch(l) for l in rules)            # one token each, nothing else
    assert len(rules) == 9564 and sum(r.startswith("*.") for r in rules) == 126 and sum(r.startswith("!") for r in rules) == 8
    normal, wild, exceptions, _below = publicsuffix._rules(str(publicsuffix.PSL), publicsuffix.PSL_SHA256)
    assert len(normal) + len(wild) + len(exceptions) == len(set(rules)) == len(rules)
    assert "PSL_DATE" in Path(publicsuffix.__file__).read_text() and "2024-01" in publicsuffix.PSL_DATE
    assert "2024-01-07" in (publicsuffix.PSL.parent / "PUBLIC_SUFFIX_PROVENANCE.md").read_text()


def _list(tmp_path, text, name="bad.dat"):
    f = tmp_path / name
    f.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    return f, hashlib.sha256(f.read_bytes()).hexdigest()
