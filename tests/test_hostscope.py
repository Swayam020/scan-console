"""scope.hosts: optional hostname entries — exact names and `*.` subdomain wildcards.

One entry per line, comments and blanks like scope.py's load_cidrs; a bad entry is a ValueError
naming `file:line`. Names are stored normalised: lowercase, IDNA to the A-label form.
"""
import pytest

from scanengine.hostscope import (HOSTS_FILE, WILDCARD, HostPattern, load_host_patterns,
                                  matches_any, normalise, parse_host_line, split_hosts)

TOO_LONG_LABEL = ("toolonglabel" + "x" * 52)        # 64 chars: one over the label limit
LONG_NAME = ".".join(["a" * 62] * 4 + ["test"])     # 256 chars: over the 253 limit


def test_load_host_patterns_skips_comments_and_blanks(tmp_path):
    path = tmp_path / HOSTS_FILE
    path.write_text("# c\n\nApp.Example.COM\n*.Example.com\n", encoding="utf-8")
    patterns = load_host_patterns(path)
    assert all(isinstance(p, HostPattern) for p in patterns)
    assert [p.text for p in patterns] == ["app.example.com", "*.example.com"]
    assert [p.wildcard for p in patterns] == [False, True]


def test_a_missing_hosts_file_is_no_entries(tmp_path):
    assert load_host_patterns(tmp_path / HOSTS_FILE) == ()


def test_wildcard_matches_subdomains_not_the_apex():
    pat = parse_host_line("*.example.com")
    assert pat.wildcard and pat.text.startswith(WILDCARD) and pat.suffix == "example.com"
    assert pat.matches("a.example.com") and pat.matches("a.b.example.com")
    assert not pat.matches("example.com")           # the apex is its own entry
    assert not pat.matches("evil-example.com")      # ending with the suffix is not being under it
    assert not pat.matches("example.net")


def test_an_exact_entry_matches_itself_only():
    pat = parse_host_line("app.example.com")
    assert not pat.wildcard
    assert pat.matches("APP.example.com")           # hostnames are case-insensitive
    assert not pat.matches("x.app.example.com")     # an exact entry is not a wildcard


@pytest.mark.parametrize("bad", [
    "192.0.2.1", "2001:db8::1",                     # an address is a target, not a name
    "http://app.example.com", "app.example.com/p",  # a URL, or a name with a path
    "app.example.com:443",                          # a port belongs to the probe, not the name
    "com",                                          # a bare TLD: fewer than two labels
    "*", "*.", "*x.example.com", "a.*.example.com",  # the wildcard is a whole leftmost label
    "under_score.example.com",                      # an underscore is not a hostname
    f"{TOO_LONG_LABEL}.x.example.com",              # a label over 63 characters
    LONG_NAME,                                      # a name over 253 characters
    "app.example.com.",                             # trailing dot: refused, not silently stripped
])
def test_a_bad_entry_names_file_and_line(tmp_path, bad):
    path = tmp_path / HOSTS_FILE
    path.write_text(f"# c\n# c\n{bad}\n", encoding="utf-8")
    with pytest.raises(ValueError) as got:
        load_host_patterns(path)
    assert str(got.value).startswith(f"{path}:3: ")


def test_a_unicode_name_is_stored_as_its_a_label(tmp_path):
    a_label = "exämple.test".encode("idna").decode("ascii")
    assert normalise("exämple.test") == a_label and a_label.startswith("xn--")
    path = tmp_path / HOSTS_FILE
    path.write_text("exämple.test\n", encoding="utf-8")
    patterns = load_host_patterns(path)
    assert [p.text for p in patterns] == [a_label]
    assert matches_any("exämple.test", patterns)    # matches the name as written
    assert matches_any(a_label, patterns)           # and as stored


def test_split_hosts_takes_commas_and_whitespace_and_reports_problems():
    names, problems = split_hosts("A.example.com, b.example.com\n 192.0.2.1")
    assert names == ["a.example.com", "b.example.com"]
    assert len(problems) == 1 and "192.0.2.1" in problems[0]
    assert split_hosts("") == ([], [])
    assert split_hosts("a.example.com, A.EXAMPLE.COM") == (["a.example.com"], [])


def test_a_wildcard_in_the_hosts_input_is_refused_as_input():
    """A `*.` entry approves subdomains in the scope.hosts file; as input it names no host to
    resolve, so the field that takes names refuses it instead of silently dropping it."""
    assert split_hosts("app.example.com *.example.com") == (
        ["app.example.com"],
        ["*.example.com: a *. entry approves subdomains in scope.hosts; "
         "name the host itself to scan it"])


# --- NEXT 90(b): a wildcard over a public suffix is refused (scope safety) ---------------------

def test_a_wildcard_over_a_public_suffix_is_refused():
    with pytest.raises(ValueError) as got:
        parse_host_line("*.co.uk")
    msg = str(got.value)
    assert msg.startswith("'*.co.uk': ")
    assert "co.uk is a public suffix" in msg and "every name under it" in msg


def test_a_wildcard_over_a_wildcard_rule_is_refused_and_its_exception_is_allowed():
    """`ck` is refused as one label; `co.ck` is a public suffix through the `*.ck` rule, while
    `www.ck` is the list's exception rule and is a registrable domain someone may own."""
    with pytest.raises(ValueError, match="public suffix"):
        parse_host_line("*.co.ck")
    assert parse_host_line("*.www.ck").suffix == "www.ck"


def test_a_wildcard_over_an_ancestor_of_public_suffixes_is_refused():
    """`*.amazonaws.com` matches at any depth, so it covers every S3 tenant just as
    `*.s3.amazonaws.com` would."""
    with pytest.raises(ValueError, match="public suffixes sit under amazonaws.com"):
        parse_host_line("*.amazonaws.com")


def test_exact_entries_and_non_suffix_wildcards_still_load():
    assert parse_host_line("co.uk") == HostPattern(text="co.uk", wildcard=False, suffix="co.uk")
    pat = parse_host_line("*.example.com")
    assert pat.wildcard and pat.suffix == "example.com"


def test_a_single_label_wildcard_keeps_the_one_label_reason():
    with pytest.raises(ValueError, match="one label"):
        parse_host_line("*.com")


def test_a_public_suffix_wildcard_in_scope_hosts_names_file_and_line(tmp_path):
    path = tmp_path / HOSTS_FILE
    path.write_text("# c\n*.co.uk\n", encoding="utf-8")
    with pytest.raises(ValueError) as got:
        load_host_patterns(path)
    assert str(got.value).startswith(f"{path}:2: ")
    assert "co.uk is a public suffix" in str(got.value)


def test_a_wildcard_cannot_be_judged_when_the_list_is_missing(tmp_path, monkeypatch):
    from scanengine import publicsuffix            # the module this item adds; imported here so the
    monkeypatch.setattr(publicsuffix, "PSL", tmp_path / "gone.dat")   # rest of the file still collects on base
    publicsuffix._rules.cache_clear()
    with pytest.raises(ValueError) as got:
        parse_host_line("*.example.com")
    msg = str(got.value)
    assert "public suffix list cannot be read" in msg
    assert "2024-01-07" in msg and "refusing the wildcard" in msg
    assert parse_host_line("app.example.com").text == "app.example.com"   # exact names are unchanged


def test_a_wildcard_is_refused_when_the_list_sha_differs(tmp_path, monkeypatch):
    from scanengine import publicsuffix
    fake = tmp_path / "psl.dat"
    fake.write_text("com\n", encoding="utf-8")
    monkeypatch.setattr(publicsuffix, "PSL", fake)
    monkeypatch.setattr(publicsuffix, "PSL_SHA256", "0" * 64)
    publicsuffix._rules.cache_clear()
    with pytest.raises(ValueError, match="not the pinned copy"):
        parse_host_line("*.example.com")


def test_split_hosts_gives_a_public_suffix_wildcard_the_suffix_reason():
    names, problems = split_hosts("app.example.com *.co.uk")
    assert names == ["app.example.com"]
    assert len(problems) == 1 and "co.uk is a public suffix" in problems[0]
    # the ordinary wildcard keeps today's input reason (parse passes, split refuses after)
    assert split_hosts("*.example.com")[1] == [
        "*.example.com: a *. entry approves subdomains in scope.hosts; name the host itself to scan it"]
