"""NEXT 276: the profiles.yml `common_ports` loader residuals (critical review of 9275eada, (d)).

The loaded value must equal the line-level reading, per profile, as site.yml's hypervisor_read check does: each profile
that loads a `common_ports` has exactly one line naming it at that profile's own key indent, `common_ports: true|false`,
and that word is the value loaded. Any other line that names the key outside a comment refuses the file. A comment that
mentions common_ports never does.

Residual 1 (fail-open, deliberate): a hidden key (`"common\\x5fports": yes`) plus a nested decoy `common_ports: true`
under an unknown key loaded `standard` as True. Residual 2 (spurious refusal): a trailing comment that names
common_ports on another key's line refused the whole file. Synthetic files only.
"""
import re
import time

import pytest

from scanengine.engagement import ProfileError, load_profiles

QUICK = "quick:\n  stages: [discover]\n"
STD = "standard:\n  stages: [discover]\n"


def load(tmp_path, text):
    p = tmp_path / "profiles.yml"
    p.write_text(text)
    return load_profiles(p)


# round 3 NIT-4: each refusal pins its own reason, so a file refused for another reason fails its test
NOT_PLAIN = "not a plain `common_ports: true|false` line directly in a block-style profile"
NOT_KEY = "names it but is not its key"
BREAK = "a line break other than"
ALIAS = "an alias"
DEEP = "nested deeper than"
FORMAT = "an invisible format character"
NONASCII = "a character outside plain ASCII"
UNREADABLE = "cannot be read as a profiles file"


def refused(tmp_path, text, why):
    with pytest.raises(ProfileError, match=re.escape(why)):
        load(tmp_path, text)


# --- residual 1: what loads must be what the lines say ----------------------------------------------------------------

def test_a_hidden_key_with_a_nested_decoy_is_refused(tmp_path):
    """The reviewer's case: before NEXT 276 this loaded standard's common_ports as True."""
    refused(tmp_path, QUICK + STD + '  "common\\x5fports": yes\n  notes:\n    common_ports: true\n', NOT_PLAIN)


@pytest.mark.parametrize("word", ["yes", "true", "false"])
def test_a_hidden_key_alone_is_refused(tmp_path, word):
    refused(tmp_path, QUICK + STD + f'  "common\\x5fports": {word}\n', NOT_PLAIN)


def test_a_hidden_key_in_one_profile_with_a_real_line_in_another_is_refused(tmp_path):
    refused(tmp_path, "quick:\n  stages: [discover]\n  \"common\\x5fports\": true\n" + STD + "  common_ports: true\n", NOT_PLAIN)


def test_a_nested_decoy_alone_is_refused(tmp_path):
    refused(tmp_path, QUICK + STD + "  notes:\n    common_ports: true\n", NOT_PLAIN)


def test_a_decoy_inside_a_block_scalar_is_refused(tmp_path):
    refused(tmp_path, QUICK + STD + "  notes: |\n    common_ports: true\n", NOT_KEY)


def test_each_profiles_word_is_its_own(tmp_path):
    got = load(tmp_path, QUICK + "  common_ports: false\n" + STD + "  common_ports: true\n")
    assert (got["quick"]["common_ports"], got["standard"]["common_ports"]) == (False, True)
    got = load(tmp_path, QUICK + "  common_ports: true\n" + STD + "  common_ports: false\n")
    assert (got["quick"]["common_ports"], got["standard"]["common_ports"]) == (True, False)


def test_a_quoted_profile_name_still_maps_its_block(tmp_path):
    got = load(tmp_path, QUICK + '"standard":\n  stages: [discover]\n  common_ports: true\n')
    assert got["standard"]["common_ports"] is True


def test_deeper_profile_indentation_is_read_at_its_own_indent(tmp_path):
    got = load(tmp_path, "quick:\n    stages: [discover]\nstandard:\n    stages: [discover]\n    common_ports: true\n")
    assert got["standard"]["common_ports"] is True


def test_a_document_start_line_is_not_a_profile(tmp_path):
    assert load(tmp_path, "---\n" + QUICK + STD + "  common_ports: true\n")["standard"]["common_ports"] is True


# --- residual 2: a comment never refuses -------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    QUICK + STD + "  top_ports: 100   # common_ports is below\n  common_ports: true\n",
    QUICK + "  nuclei: false # no common_ports here\n" + STD + "  common_ports: true\n",
    "# common_ports: yes (a header comment)\n" + QUICK + STD + "  common_ports: true\n",
    QUICK + STD + "  common_ports: true   # common_ports: yes would be refused\n",
])
def test_a_comment_that_names_common_ports_does_not_refuse_the_file(tmp_path, text):
    assert load(tmp_path, text)["standard"]["common_ports"] is True


def test_a_comment_only_mention_with_no_key_loads_without_the_key(tmp_path):
    got = load(tmp_path, QUICK + STD + "  top_ports: 100  # common_ports: true\n")
    assert "common_ports" not in got["standard"]


# --- the FIX 1 refusals still hold ------------------------------------------------------------------------------------

@pytest.mark.parametrize("line, why", [("  common_ports: yes\n", NOT_PLAIN), ("  common_ports: TRUE\n", NOT_PLAIN),
                                       ('  common_ports: "true"\n', "common_ports: must be true or false, got 'true'"),
                                       ("  common_ports: false\n  common_ports: true\n", NOT_PLAIN)])
def test_the_fix1_refusals_still_hold(tmp_path, line, why):
    refused(tmp_path, QUICK + STD + line, why)


def test_flow_style_is_still_refused(tmp_path):
    refused(tmp_path, QUICK + "standard: {stages: [discover], common_ports: true}\n", NOT_PLAIN)


def test_the_shipped_file_loads():
    from pathlib import Path
    shipped = Path(__file__).resolve().parents[1] / "config" / "profiles.yml"
    assert load_profiles(shipped)["standard"]["common_ports"] is True


# --- round 2 (automated security review of d2f8540a): the YAML node tree, not line grouping, decides -------------------
# Line grouping guessed the file's structure; these shapes make it guess wrong. Each one loads a common_ports whose key is
# not a plain `common_ports: true|false` line directly in a block-style profile.

@pytest.mark.parametrize("text, why", [
    # a flow mapping split over lines: the key sits on its own line, so line grouping accepted it
    (QUICK + "standard: {stages: [discover],\n  common_ports: true\n  }\n", NOT_PLAIN),
    # the whole file as one flow mapping over several lines
    ("{quick: {stages: [discover]},\n standard: {stages: [discover],\n  common_ports: true\n  }}\n", NOT_PLAIN),
    # a hidden key whose word equals a decoy line inside a multi-line quoted string at the key's indent
    (QUICK + STD + '  note: "x\n  common_ports: false\n  "\n  "common\\x5fports": false\n', NOT_PLAIN),
    # a merge key: the value comes from another profile's line (round 3: refused first for its alias)
    ("quick: &q\n  stages: [discover]\n  common_ports: true\nstandard:\n  <<: *q\n", ALIAS),
    # a merge key with no alias: still refused by the node tree
    ("quick:\n  stages: [discover]\nstandard:\n  <<: {common_ports: true}\n  stages: [discover]\n", "a merge key at the top or in a profile"),
    # an alias as the value (round 3: refused first for its alias)
    ("quick:\n  stages: [discover]\n  common_ports: &t true\nstandard:\n  stages: [discover]\n  common_ports: *t\n", ALIAS),
])
def test_round2_a_key_that_is_not_a_plain_line_of_a_block_profile_is_refused(tmp_path, text, why):
    refused(tmp_path, text, why)


def test_round2_a_block_scalar_that_reads_like_the_key_is_still_refused(tmp_path):
    """Not a key in the node tree, but a reader sees `common_ports: true`: the line scan still refuses it."""
    refused(tmp_path, QUICK + STD + "  notes: >\n    common_ports: true\n", NOT_KEY)


# --- round 3 (safety-reviewer on 2e02da11) -----------------------------------------------------------------------------
# MUST-1: PyYAML also breaks lines at a lone CR, NEL (U+0085), LS (U+2028) and PS (U+2029); grep, git diff and most editors
# do not. So a key the loader reads sat inside a comment (or on another key's line) for every human reader. c3a7d763 refused
# U1, U3 and C6; d2f8540a's line split followed PyYAML and accepted them. The whole file is refused at any of the four.
S = "  stages: [discover, ports]\n"


@pytest.mark.parametrize("text", [
    "quick:\n" + S + "  # common_ports disabled for quick\u2028  common_ports: true\n",        # U1: LS after a comment
    "quick:\n" + S + "  # off\u2029  common_ports: true\n",                                  # U2: PS after a comment
    "quick:\n" + S + "  # off\x85  common_ports: true\n",                                     # U3: NEL after a comment
    "quick:\n  common_ports: true\r  stages: [discover, ports]  # quick sweep\n",             # U4: a lone CR
    "quick:\n" + S + "lab:  # a lab profile\u2028  common_ports: true\n" + S,                 # C6: LS hides a header
], ids=["U1-LS", "U2-PS", "U3-NEL", "U4-lone-CR", "C6-LS-header"])
def test_round3_a_line_break_other_than_lf_or_crlf_refuses_the_file(tmp_path, text):
    p = tmp_path / "profiles.yml"
    p.write_text(text, newline="")
    with pytest.raises(ProfileError, match=re.escape(BREAK)):
        load_profiles(p)


@pytest.mark.parametrize("brk", ["\r", "\x85", "\u2028", "\u2029"])
def test_round3_one_such_break_anywhere_refuses_even_in_a_comment(tmp_path, brk):
    p = tmp_path / "profiles.yml"
    p.write_text("# a header" + brk + "comment\n" + QUICK + STD, newline="")
    with pytest.raises(ProfileError, match=re.escape(BREAK)):
        load_profiles(p)


def test_round3_crlf_line_ends_still_load(tmp_path):
    p = tmp_path / "profiles.yml"
    p.write_text((QUICK + STD + "  common_ports: true\n").replace("\n", "\r\n"), newline="")
    assert load_profiles(p)["standard"]["common_ports"] is True


# MINOR-2 + MINOR-3: an alias anywhere refuses the file (one linear pass over the parser's events, before any node is built).
# The walk re-entered aliases (a 442-byte file took 9 s; a 1200-anchor chain raised RecursionError, which the console does
# not catch), and an alias could name a profile with no line saying so. The shipped file has none.
def _chain(n):
    return "quick:\n" + S + "  c0: &c0 [x]\n" + "".join(f"  c{i}: &c{i} [*c{i - 1}]\n" for i in range(1, n))


def _laughs(levels, fan):
    out = "quick:\n" + S + "  l0: &a0 [" + ", ".join(["x"] * fan) + "]\n"
    return out + "".join(f"  l{i}: &a{i} [" + ", ".join([f"*a{i - 1}"] * fan) + "]\n" for i in range(1, levels))


@pytest.mark.parametrize("text", [
    "quick:\n  stages: &s [discover]\nstandard:\n  stages: *s\n",                                # a plain alias, no common_ports
    "lab:\n  tag: &q quick\n" + S + "*q :\n" + S + "  common_ports: true\n",                      # C5: an alias as a profile name
    _chain(1200),                                                                             # the RecursionError case
    _laughs(8, 10),          # the exponential walk (NEXT 326: 10**8 visits; at (6, 10) a re-entering walk took 0.31 s, under the cap)
], ids=["plain", "C5-name", "chain-1200", "fan-out"])
def test_round3_an_alias_anywhere_refuses_the_file_fast(tmp_path, text):
    t0 = time.thread_time()                         # NEXT 326: thread CPU, not the wall clock (a wait on the disk is not counted)
    refused(tmp_path, text, ALIAS)
    assert time.thread_time() - t0 < 2.0


def test_round3_an_anchor_alone_still_loads(tmp_path):
    assert load(tmp_path, "quick:\n  stages: &s [discover]\n" + STD + "  common_ports: true\n")["standard"]["common_ports"] is True


def test_round3_deep_nesting_is_a_refusal_never_a_recursion_error(tmp_path):
    """No alias needed: PyYAML's composer recurses once per level, so 2000 nested lists raised RecursionError."""
    refused(tmp_path, "quick:\n" + S + "  x: " + "[" * 2000 + "]" * 2000 + "\n", DEEP)


def test_round3_the_shipped_files_depth_is_well_inside_the_limit(tmp_path):
    refused(tmp_path, "quick:\n" + S + "  x: " + "[" * 30 + "]" * 30 + "\n", DEEP)
    assert load(tmp_path, "quick:\n" + S + "  x: [[[a]]]\n")["quick"]["x"] == [[["a"]]]


# NIT-5: a zero-width or other format character (Unicode Cf) in a key line made `common\u200bports` look like the key while
# loading no key (safe, but the file says something else to its reader). Refused outside comments; a comment may hold one.
@pytest.mark.parametrize("cf", ["\u200b", "\u200d", "\u2060", "\ufeff", "\u00ad"])
def test_round3_a_format_character_outside_a_comment_refuses_the_file(tmp_path, cf):
    refused(tmp_path, QUICK + STD + f"  common{cf}ports: true\n", FORMAT)


def test_round3_a_format_character_in_a_comment_or_a_leading_bom_still_loads(tmp_path):
    assert load(tmp_path, "\ufeff" + QUICK + STD + "  common_ports: true  # a\u200bnote\n")["standard"]["common_ports"] is True


# --- round 4 (critical-reviewer on ab914b86) ---------------------------------------------------------------------------
# MINOR-A: a look-alike key (an invisible combining mark, a variation selector, a filler letter or a Cyrillic letter) loaded
# beside the real line: the reader sees two `common_ports` lines, the last one false, while the probes turn on. Any character
# outside plain ASCII in a key or value refuses the file (the shipped file's only one is an em dash in a comment).
DECOY = QUICK.replace("[discover]", "[discover, ports]") + "standard:\n  stages: [discover, ports]\n  common_ports: true\n  comm{c}on_ports: false\n"


@pytest.mark.parametrize("c", ["\u034f", "\ufe0f", "\u3164", "\u043e"], ids=["CGJ-Mn", "VS16", "hangul-filler", "cyrillic-o"])
def test_round4_a_look_alike_key_refuses_the_file(tmp_path, c):
    text = DECOY.replace("comm{c}on", "comm" + c + "on") if c != "\u043e" else DECOY.replace("comm{c}on_ports", "c\u043emmon_ports")
    refused(tmp_path, text, NONASCII)


def test_round4_a_format_character_in_a_value_refuses_the_file(tmp_path):
    """NIT-2: the Cf rule covers values too (the reviewer's mutant that checked only keys holding "ports" passed every test)."""
    refused(tmp_path, QUICK + STD + "  note: a\u200bb\n", FORMAT)


def test_round4_a_non_ascii_letter_in_a_value_refuses_the_file(tmp_path):
    refused(tmp_path, QUICK + STD + "  note: caf\u00e9\n", NONASCII)


def test_round4_the_shipped_comment_em_dash_is_still_allowed(tmp_path):
    assert load(tmp_path, "# a note \u2014 with a dash\n" + QUICK + STD + "  common_ports: true  # \u2014\n")["standard"]["common_ports"] is True


# MINOR-B: what YAML or Python raised besides a YAMLError escaped as a ValueError or UnicodeDecodeError, and the console's
# _profiles (app/web_scans.py) catches only OSError and ProfileError: a 500 where its one line belongs. All are ProfileErrors.
@pytest.mark.parametrize("text", ["quick:\n  stages: [discover]\n  note: 2026-13-45\n",
                                  "quick:\n  stages: [discover]\n  note: " + "9" * 5000 + "\n"], ids=["bad-date", "5000-digits"])
def test_round4_a_value_yaml_cannot_build_is_a_profile_error(tmp_path, text):
    refused(tmp_path, text, UNREADABLE)


@pytest.mark.parametrize("raw", [(QUICK + STD).encode("utf-16"), b"quick:\n  stages: [disc\xffover]\n"], ids=["utf-16", "bad-utf-8"])
def test_round4_a_file_that_is_not_utf8_is_a_profile_error(tmp_path, raw):
    p = tmp_path / "profiles.yml"
    p.write_bytes(raw)
    with pytest.raises(ProfileError, match=re.escape(UNREADABLE)):
        load_profiles(p)


# NIT-1: the depth limit's value and its counting (a level ends where its mapping or list ends; siblings never add up)
def _nest(k):
    return "quick:\n" + S + "  x: " + "[" * k + "a" + "]" * k + "\n"


def test_round4_depth_8_loads_and_depth_9_is_refused(tmp_path):
    assert load(tmp_path, _nest(6))["quick"]["x"] == [[[[[["a"]]]]]]          # the profiles, quick, then 6 lists: 8 levels
    refused(tmp_path, _nest(7), DEEP)                                          # 9 levels


def test_round4_many_sibling_profiles_and_lists_load(tmp_path):
    text = "".join(f"p{i}:\n  stages: [discover]\n  extra_ports: [8080]\n" for i in range(12))
    assert len(load(tmp_path, text)) == 12


def test_round4_malformed_yaml_is_one_profile_error_from_the_first_pass(tmp_path):
    """The linear pass parses first, so its YAMLError is the refusal (the reviewer's noyamlerr mutant passed every test here)."""
    refused(tmp_path, "quick: [\n", UNREADABLE)
    refused(tmp_path, "quick:\n  stages: [discover\n", UNREADABLE)


# --- round 5 (critical-reviewer on 755dd6b1) ---------------------------------------------------------------------------
# MINOR-1: PyYAML's scanner builds a \\U escape with chr() and no range check, inside the first pass: a ValueError escaped
# (ProfileError is a ValueError, so the pass's own refusals must pass through unwrapped)
@pytest.mark.parametrize("esc", ["\\U00110000", "\\UFFFFFFFF"])
def test_round5_an_escape_past_unicode_is_one_profile_error(tmp_path, esc):
    refused(tmp_path, QUICK + '  note: "' + esc + '"\n', UNREADABLE)


def test_round5_the_first_passs_own_refusals_are_not_rewrapped(tmp_path):
    with pytest.raises(ProfileError) as got:
        load(tmp_path, QUICK + "  note: caf\u00e9\n")
    assert UNREADABLE not in str(got.value) and NONASCII in str(got.value)


# NIT-A: the refusal names the first character outside ASCII, so an invisible one pasted from a web page can be found
@pytest.mark.parametrize("c, name", [("\u00a0", "U+00A0"), ("\u034f", "U+034F"), ("\u00e9", "U+00E9")])
def test_round5_the_ascii_refusal_names_the_character(tmp_path, c, name):
    refused(tmp_path, QUICK + "  note: a" + c + "b\n", name)


# NIT-C: a YAMLError from building the values (an unknown tag) reads like the others
def test_round5_an_unknown_tag_reads_as_unreadable(tmp_path):
    refused(tmp_path, QUICK + "  note: !!python/name:os.system x\n", UNREADABLE)
