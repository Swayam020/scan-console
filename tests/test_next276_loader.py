"""NEXT 276: the profiles.yml `common_ports` loader residuals (critical review of 9275eada, (d)).

The loaded value must equal the line-level reading, per profile, as site.yml's hypervisor_read check does: each profile
that loads a `common_ports` has exactly one line naming it at that profile's own key indent, `common_ports: true|false`,
and that word is the value loaded. Any other line that names the key outside a comment refuses the file. A comment that
mentions common_ports never does.

Residual 1 (fail-open, deliberate): a hidden key (`"common\\x5fports": yes`) plus a nested decoy `common_ports: true`
under an unknown key loaded `standard` as True. Residual 2 (spurious refusal): a trailing comment that names
common_ports on another key's line refused the whole file. Synthetic files only.
"""
import pytest

from scanengine.engagement import ProfileError, load_profiles

QUICK = "quick:\n  stages: [discover]\n"
STD = "standard:\n  stages: [discover]\n"


def load(tmp_path, text):
    p = tmp_path / "profiles.yml"
    p.write_text(text)
    return load_profiles(p)


def refused(tmp_path, text):
    with pytest.raises(ProfileError, match="common_ports"):
        load(tmp_path, text)


# --- residual 1: what loads must be what the lines say ----------------------------------------------------------------

def test_a_hidden_key_with_a_nested_decoy_is_refused(tmp_path):
    """The reviewer's case: before NEXT 276 this loaded standard's common_ports as True."""
    refused(tmp_path, QUICK + STD + '  "common\\x5fports": yes\n  notes:\n    common_ports: true\n')


@pytest.mark.parametrize("word", ["yes", "true", "false"])
def test_a_hidden_key_alone_is_refused(tmp_path, word):
    refused(tmp_path, QUICK + STD + f'  "common\\x5fports": {word}\n')


def test_a_hidden_key_in_one_profile_with_a_real_line_in_another_is_refused(tmp_path):
    refused(tmp_path, "quick:\n  stages: [discover]\n  \"common\\x5fports\": true\n" + STD + "  common_ports: true\n")


def test_a_nested_decoy_alone_is_refused(tmp_path):
    refused(tmp_path, QUICK + STD + "  notes:\n    common_ports: true\n")


def test_a_decoy_inside_a_block_scalar_is_refused(tmp_path):
    refused(tmp_path, QUICK + STD + "  notes: |\n    common_ports: true\n")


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

@pytest.mark.parametrize("line", ["  common_ports: yes\n", "  common_ports: TRUE\n", '  common_ports: "true"\n',
                                  "  common_ports: false\n  common_ports: true\n"])
def test_the_fix1_refusals_still_hold(tmp_path, line):
    refused(tmp_path, QUICK + STD + line)


def test_flow_style_is_still_refused(tmp_path):
    refused(tmp_path, QUICK + "standard: {stages: [discover], common_ports: true}\n")


def test_the_shipped_file_loads():
    from pathlib import Path
    shipped = Path(__file__).resolve().parents[1] / "config" / "profiles.yml"
    assert load_profiles(shipped)["standard"]["common_ports"] is True


# --- round 2 (automated security review of d2f8540a): the YAML node tree, not line grouping, decides -------------------
# Line grouping guessed the file's structure; these shapes make it guess wrong. Each one loads a common_ports whose key is
# not a plain `common_ports: true|false` line directly in a block-style profile.

@pytest.mark.parametrize("text", [
    # a flow mapping split over lines: the key sits on its own line, so line grouping accepted it
    QUICK + "standard: {stages: [discover],\n  common_ports: true\n  }\n",
    # the whole file as one flow mapping over several lines
    "{quick: {stages: [discover]},\n standard: {stages: [discover],\n  common_ports: true\n  }}\n",
    # a hidden key whose word equals a decoy line inside a multi-line quoted string at the key's indent
    QUICK + STD + '  note: "x\n  common_ports: false\n  "\n  "common\\x5fports": false\n',
    # a merge key: the value comes from another profile's line
    "quick: &q\n  stages: [discover]\n  common_ports: true\nstandard:\n  <<: *q\n",
    # an alias as the value
    "quick:\n  stages: [discover]\n  common_ports: &t true\nstandard:\n  stages: [discover]\n  common_ports: *t\n",
])
def test_round2_a_key_that_is_not_a_plain_line_of_a_block_profile_is_refused(tmp_path, text):
    refused(tmp_path, text)


def test_round2_a_block_scalar_that_reads_like_the_key_is_still_refused(tmp_path):
    """Not a key in the node tree, but a reader sees `common_ports: true`: the line scan still refuses it."""
    refused(tmp_path, QUICK + STD + "  notes: >\n    common_ports: true\n")
