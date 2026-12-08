"""NEXT 624c2 (§2, C2, spec test 14b): the site's `self_fix` setting.

The raw line is read again, like `listen` and `hypervisor_read`: one top-level line names the key, the word is
off, record or on, quoted or bare. Absent is "record" (the v1 default). `on` is refused until 624d flips this
case, in either spelling; a bare `on` is YAML's True, so the line, not the loaded value, decides (C2)."""
from pathlib import Path

import pytest
import yaml

from scanengine.site import SiteError, load_site
from test_site import SCOPE_FILES, site_config


def raw_site(tmp_path: Path, extra: str = "") -> Path:
    d = tmp_path / "lab"
    d.mkdir()
    (d / "site.yml").write_text(yaml.safe_dump(site_config()) + extra, encoding="utf-8")
    for name, text in SCOPE_FILES.items():
        (d / name).write_text(text, encoding="utf-8")
    return d


def test_absent_is_record_the_v1_default(tmp_path):
    raw_site(tmp_path)
    assert load_site("lab", root=tmp_path).self_fix == "record"


@pytest.mark.parametrize("line, word", [
    ("self_fix: off\n", "off"),
    ("self_fix: record\n", "record"),
    ('self_fix: "off"\n', "off"),          # quoted, still that word
    ("self_fix: 'record'\n", "record"),
    ("self_fix: record   # the default\n", "record"),
])
def test_the_three_words_load_quoted_or_bare(tmp_path, line, word):
    raw_site(tmp_path, line)
    assert load_site("lab", root=tmp_path).self_fix == word


@pytest.mark.parametrize("line", [
    "self_fix: on\n",                       # bare: YAML 1.1 loads True
    'self_fix: "on"\n',                     # quoted: the string
    "self_fix: 'on'\n",
])
def test_on_is_refused_until_624d_quoted_or_bare(tmp_path, line):
    raw_site(tmp_path, line)
    with pytest.raises(SiteError, match="on is not available yet"):
        load_site("lab", root=tmp_path)


def test_a_bare_on_is_refused_even_though_yaml_loads_true():
    """C2 at the parser itself: the loaded value is True, the line says on, and on is still the answer."""
    from scanengine.site import _self_fix_read
    with pytest.raises(SiteError, match="on is not available yet"):
        _self_fix_read(True, Path("site.yml"), "self_fix: on\n")


@pytest.mark.parametrize("line", [
    "self_fix: sometimes\n",
    "self_fix: true\n",                     # not a mode word
    "self_fix: 1\n",
    "self_fix:\n",                          # null reads as absent, like every optional key
])
def test_an_unknown_value_is_refused(tmp_path, line):
    raw_site(tmp_path, line)
    if line == "self_fix:\n":
        assert load_site("lab", root=tmp_path).self_fix == "record"
        return
    with pytest.raises(SiteError, match="self_fix must be one of"):
        load_site("lab", root=tmp_path)


def test_a_second_line_naming_the_key_is_refused(tmp_path):
    raw_site(tmp_path, "self_fix: record\nself_fix: off\n")
    with pytest.raises(SiteError, match=r"\(2 lines name it\)"):
        load_site("lab", root=tmp_path)


@pytest.mark.parametrize("extra", [
    "self_fix: record\nself_fix:\n",        # a null second line loads None but still names the key
    "self_fix: on\nself_fix: ~\n",
    "self_fix: off\nself_fix: null\n",
])
def test_a_second_line_is_refused_even_when_it_is_null(tmp_path, extra):
    """MINOR-7: the lone-null default is for a file with one line naming the key, not for a null
    that follows a real setting; the refusal names both lines."""
    raw_site(tmp_path, extra)
    with pytest.raises(SiteError, match=r"\(2 lines name it\)"):
        load_site("lab", root=tmp_path)


@pytest.mark.parametrize("extra", [
    'self_fix: on\n"self_fix": null\n',     # NIT-3: the quoted key matched only by the bare-name recipe
    "self_fix: on\n'self_fix': ~\n",
    "self_fix: on\n? self_fix\n",           # YAML's explicit/complex key, null value
    'self_fix: on\n"self_fix":\n',
])
def test_a_quoted_or_complex_second_key_with_a_null_is_refused(tmp_path, extra):
    """NIT-3: a quoted or complex second `self_fix` key with a null value is the same duplicate the
    bare-key path refuses; the operator's `on` line is never silently dropped."""
    raw_site(tmp_path, extra)
    with pytest.raises(SiteError, match=r"\(2 lines name it\)"):
        load_site("lab", root=tmp_path)


@pytest.mark.parametrize("extra", [
    "self_fix: on\n? self_fix  # c\n",      # NIT-4: a comment after YAML's complex key
    "self_fix: on\n? 'self_fix' # c\n",     # NIT-4: the quoted complex key, also commented
])
def test_a_commented_complex_second_key_is_refused_naming_the_file(tmp_path, extra):
    """NIT-4: the key recipe must allow a trailing comment, or the second key goes uncounted and the
    file loads as record with the operator's `on` line silently dropped; the refusal names the file."""
    raw_site(tmp_path, extra)
    with pytest.raises(SiteError, match=r"site\.yml.*\(2 lines name it\)"):
        load_site("lab", root=tmp_path)


def test_a_key_marker_line_does_not_reach_the_next_line(tmp_path):
    r"""NIT-4: `(?:\?\s*)` crossed a newline and refused `?\nself_fix: record`; a lone `?` is YAML's
    explicit-key marker, so the next line's `record` loads as on base (and never as on)."""
    raw_site(tmp_path, "?\nself_fix: record\n")
    assert load_site("lab", root=tmp_path).self_fix == "record"
