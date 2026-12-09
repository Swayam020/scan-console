"""testssl-mass: --file only at the run's own tls/targets.txt, every line re-validated (plan E).
Pure grammar checks on files in tmp_path; no process is started, no network."""
import ast
import os
import random
from pathlib import Path

import pytest

from helpers import make_scope
from scanengine.grammar import (GRAMMARS, TESTSSL_LINE, TESTSSL_MASS_MAX_LINES, Ctx, Refused,
                                mass_line_outputs, mass_targets_path)

MASS = GRAMMARS["testssl-mass"]


@pytest.fixture
def ctx(tmp_path):
    run = tmp_path / "run"
    (run / "tls").mkdir(parents=True)
    return Ctx(make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"]), run, tmp_path / "tpl")


def line(ctx, target="192.0.2.5:443", starttls=None, certread=False):
    js, log = mass_line_outputs(target, ctx)
    mid = ["--starttls", starttls] if starttls else []
    read = ["--server-defaults"] if certread else []    # SPEC 353-S2 v2 (--nodns min is the parent's, forced)
    return " ".join(["--jsonfile", js, "--logfile", log, *mid, "--protocols", "--vulnerable",
                     *read, target])


def write(ctx, text, mode=0o600):
    path = mass_targets_path(ctx)
    if path.exists() or path.is_symlink():
        path.unlink()
    data = text.encode() if isinstance(text, str) else text
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    os.write(fd, data)
    os.close(fd)
    os.chmod(path, mode)
    return path


def args(path):
    return ["--quiet", "--file", str(path), "--mode", "parallel"]


def test_line_helper_matches_the_grammar_builder(ctx):
    from scanengine.grammar import mass_line
    assert line(ctx) == mass_line("192.0.2.5:443", None, ctx)
    assert line(ctx, "192.0.2.6:389", "ldap") == mass_line("192.0.2.6:389", "ldap", ctx)


def test_353s2_the_certread_line_is_one_canonical_form_and_is_accepted(ctx):
    """SPEC 353-S2 v2: mass_line(..., certread=True) is today's line with `--server-defaults` after the checks, and no
    --nodns (the parent's forced `--nodns min` reaches every child); the default stays today's line; a file mixing both forms
    is accepted line by line."""
    from scanengine import grammar
    tdir = str(mass_targets_path(ctx).parent)
    assert grammar.mass_line("192.0.2.5:443", None, ctx, certread=True) == (
        f"--jsonfile {tdir}/192.0.2.5_443.json --logfile {tdir}/192.0.2.5_443.log "
        "--protocols --vulnerable --server-defaults 192.0.2.5:443")
    assert grammar.mass_line("192.0.2.6:389", "ldap", ctx, certread=True) == (
        f"--jsonfile {tdir}/192.0.2.6_389.json --logfile {tdir}/192.0.2.6_389.log "
        "--starttls ldap --protocols --vulnerable --server-defaults 192.0.2.6:389")
    assert grammar.mass_line("192.0.2.5:443", None, ctx) == line(ctx)            # today's line, unchanged
    assert grammar.mass_line("192.0.2.5:443", None, ctx, certread=False) == line(ctx)
    path = write(ctx, line(ctx) + "\n" + line(ctx, "192.0.2.6:389", "ldap", certread=True) + "\n"
                 + line(ctx, "192.0.2.7:443", certread=True) + "\n")
    final, targets = MASS.vet(args(path), ctx)
    assert targets == ["192.0.2.5:443", "192.0.2.6:389", "192.0.2.7:443"]
    assert final.count("--nodns") == 1 and final[final.index("--nodns") + 1] == "min"
    for target, starttls in (("192.0.2.6:389", "ldap"), ("192.0.2.7:443", None)):
        assert grammar.vet_testssl_line(line(ctx, target, starttls, certread=True), ctx) == target


def test_accepts_the_stage_written_file(ctx):
    path = write(ctx, line(ctx) + "\n" + line(ctx, "192.0.2.6:389", "ldap") + "\n")
    final, targets = MASS.vet(args(path), ctx)
    # SPEC 353-S2 v2: the parent's forced globals gain --nodns min (every child inherits them)
    assert final[:10] == list(MASS.forced_before) == ["--warnings", "batch", "--connect-timeout", "10",
                                                      "--openssl-timeout", "10", "--nodns", "min", "--ip", "one"]
    assert final[10:] == args(path)
    assert targets == ["192.0.2.5:443", "192.0.2.6:389"]   # audit lists the line targets


def test_per_target_grammar_is_unchanged():
    per_target = GRAMMARS["testssl"].valued
    assert "--logfile" not in per_target and "--file" not in per_target
    assert "--logfile" in TESTSSL_LINE.valued and TESTSSL_LINE.forced_before == ()


@pytest.mark.parametrize("make", [
    lambda c: c.run_dir / "other.txt",                               # another file in the run
    lambda c: c.run_dir / "tls" / "x.txt",
    lambda c: c.run_dir.parent / "targets.txt",                       # outside the run
    lambda c: c.run_dir / "tls" / ".." / "tls" / "targets.txt",       # not the exact string
    lambda c: "tls/targets.txt",                                      # relative
])
def test_refuses_any_other_path(ctx, make):
    write(ctx, line(ctx) + "\n")
    other = make(ctx)
    if not isinstance(other, str) and not other.exists():
        other.write_text(line(ctx) + "\n")
    with pytest.raises(Refused):
        MASS.vet(args(other), ctx)


def test_refuses_symlink_file_dir_fifo_missing_and_loose_mode(ctx, tmp_path):
    path = mass_targets_path(ctx)
    real = tmp_path / "elsewhere.txt"
    real.write_text(line(ctx) + "\n")
    os.chmod(real, 0o600)
    path.symlink_to(real)
    with pytest.raises(Refused, match="symlink"):
        MASS.vet(args(path), ctx)
    path.unlink()
    path.mkdir()
    with pytest.raises(Refused):
        MASS.vet(args(path), ctx)
    path.rmdir()
    os.mkfifo(path)
    with pytest.raises(Refused, match="regular"):
        MASS.vet(args(path), ctx)
    path.unlink()
    with pytest.raises(Refused, match="missing"):
        MASS.vet(args(path), ctx)
    write(ctx, line(ctx) + "\n", mode=0o644)
    with pytest.raises(Refused, match="0600"):
        MASS.vet(args(path), ctx)


def test_refuses_a_symlinked_tls_dir(ctx, tmp_path):
    (ctx.run_dir / "tls").rmdir()
    elsewhere = tmp_path / "tls-elsewhere"
    elsewhere.mkdir()
    (ctx.run_dir / "tls").symlink_to(elsewhere)
    fd = os.open(elsewhere / "targets.txt", os.O_WRONLY | os.O_CREAT, 0o600)
    os.write(fd, (line(ctx) + "\n").encode())
    os.close(fd)
    with pytest.raises(Refused, match="real directory"):
        MASS.vet(args(mass_targets_path(ctx)), ctx)


def _bad_lines(c):
    good = line(c)
    js, log = mass_line_outputs("192.0.2.5:443", c)
    return {
        "out of scope": good.replace("192.0.2.5:443", "198.51.100.5:443"),
        "denied": line(c, "192.0.2.1:443"),
        "hostname": good.replace(" 192.0.2.5:443", " host.example:443"),
        "extra target": good + " 192.0.2.6:443",
        "missing target": good.rsplit(" ", 1)[0],
        "ssl-native": good.replace("--protocols", "--ssl-native"),
        "-e": good.replace("--protocols", "-e"),
        "nested --file": good.replace("--protocols", f"--file {mass_targets_path(c)}"),
        "bad starttls": line(c, "192.0.2.5:24", "lmtp"),
        "jsonfile outside": good.replace(js, "/tmp/x.json"),
        "jsonfile other target": good.replace(js, js.replace("192.0.2.5_443", "192.0.2.6_443")),
        "logfile missing": good.replace(f" --logfile {log}", ""),
        "jsonfile missing": good.replace(f"--jsonfile {js} ", ""),
        "relative jsonfile": good.replace(js, "tls/192.0.2.5_443.json"),
        "glob": good.replace("--vulnerable", "--vulnerable *"),
        "question": good.replace("192.0.2.5:443", "192.0.2.?:443"),
        "brackets": good.replace("--protocols", "[--protocols]"),
        "braces": good.replace("--protocols", "{--protocols,--x}"),
        "tilde": good.replace(js, "~/x.json"),
        "quote": good.replace("--protocols", "'--protocols'"),
        "dquote": good.replace("--protocols", '"--protocols"'),
        "dollar": good.replace("--protocols", "$HOME"),
        "backtick": good.replace("--protocols", "`id`"),
        "backslash": good.replace("--protocols", "\\--protocols"),
        "equals form": good.replace(f"--jsonfile {js}", f"--jsonfile={js}"),
        "tab": good.replace(" --protocols", "\t--protocols"),
        "double space": good.replace(" --protocols", "  --protocols"),
        "leading space": " " + good,
        "trailing space": good + " ",
        "comment line": "# " + good,
        "inline comment": good + " #x",
        "EOF": "EOF",
        "empty": "",
        "duplicate flag": good.replace("--protocols", "--protocols --protocols --quiet --quiet"),
        "reordered": good.replace("--protocols --vulnerable", "--vulnerable --protocols"),
        "quiet in line": good.replace("--protocols", "--quiet --protocols"),
        "starttls first": line(c, "192.0.2.5:389", "ldap").replace(
            "--jsonfile", "--starttls ldap --jsonfile", 1).replace(" --starttls ldap --protocols",
                                                                     " --protocols"),
        "huge": good.replace("--protocols", "--protocols " * 900).replace("  ", " "),
        # SPEC 353-S2 v2: the cert-read line is exactly one canonical form; every other spelling is refused, and a line
        # never carries --nodns (the parent's, forced) in any spelling
        "certread with nodns": line(c, certread=True).replace("--server-defaults", "--server-defaults --nodns min"),
        "nodns without certread": good.replace("--vulnerable", "--vulnerable --nodns min"),
        "nodns none": good.replace("--vulnerable", "--vulnerable --nodns none"),
        "nodns equals form": line(c, certread=True).replace("--server-defaults", "--server-defaults --nodns=min"),
        "nodns short form": line(c, certread=True).replace("--server-defaults", "--server-defaults -n min"),
        "certread before checks": line(c, certread=True).replace(
            "--protocols --vulnerable --server-defaults", "--server-defaults --protocols --vulnerable"),
        "certread between checks": line(c, certread=True).replace(
            "--protocols --vulnerable --server-defaults", "--protocols --server-defaults --vulnerable"),
        "certread before outputs": line(c, certread=True).replace(" --server-defaults", "").replace(
            "--jsonfile", "--server-defaults --jsonfile", 1),
        "certread short form": line(c, certread=True).replace("--server-defaults", "-S"),
        "certread underscore alias": line(c, certread=True).replace("--server-defaults", "--server_defaults"),
        "certread twice": line(c, certread=True).replace("--server-defaults", "--server-defaults --server-defaults"),
        "certread after target": line(c) + " --server-defaults",
        "certread without checks": line(c, certread=True).replace("--protocols --vulnerable ", ""),
        "certread out of scope": line(c, "198.51.100.5:443", certread=True),
        "certread denied": line(c, "192.0.2.1:443", certread=True),
        "certread extra flag": line(c, certread=True).replace("--server-defaults", "--server-defaults --headers"),
    }


@pytest.mark.parametrize("name", sorted(_bad_lines(Ctx(make_scope(["192.0.2.0/24"]),
                                                       __import__("pathlib").Path("/x"),
                                                       __import__("pathlib").Path("/y")))))
def test_refuses_a_file_with_any_bad_line(ctx, name):
    bad = _bad_lines(ctx)[name]
    path = write(ctx, line(ctx, "192.0.2.7:443") + "\n" + bad + "\n")
    try:
        _, targets = MASS.vet(args(path), ctx)
    except Refused:
        return
    pytest.fail(f"{name}: allowed {targets}")


def test_refuses_a_first_line_that_trips_the_nmap_parser(ctx):
    # testssl: [[ "$(head -1 "$FNAME")" =~ (Nmap [4-8])(.*)( scan initiated )(.*) ]]
    path = write(ctx, "Nmap 7.95 scan initiated Thu Nov 13 2026 as: nmap\n" + line(ctx) + "\n")
    with pytest.raises(Refused, match="nmap-file parsing"):
        MASS.vet(args(path), ctx)
    # also when the pattern hides inside an otherwise plausible first line
    path = write(ctx, line(ctx).replace("--protocols", "Nmap 7 scan initiated") + "\n")
    with pytest.raises(Refused, match="nmap-file parsing"):
        MASS.vet(args(path), ctx)


@pytest.mark.parametrize("data", [
    lambda c: (line(c) + "\r\n").encode(),                  # CRLF
    lambda c: (line(c) + "\n").encode().replace(b"--", b"-\x00-", 1),   # NUL
    lambda c: line(c).encode(),                              # no trailing newline
    lambda c: (line(c) + "\n\n").encode(),                  # empty last line
    lambda c: (line(c) + "\n" + line(c) + "\n").encode(),   # the same target twice
    lambda c: (line(c) + "\n").encode().replace(b"--protocols", "--protocols\u00e9".encode()),
    lambda c: b"",
])
def test_refuses_crlf_nul_unterminated_duplicates_and_non_ascii(ctx, data):
    path = write(ctx, data(ctx))
    with pytest.raises(Refused):
        MASS.vet(args(path), ctx)


@pytest.mark.parametrize("call", [
    lambda p: ["--quiet", "--file", p, "--mode", "serial"],
    lambda p: ["--quiet", "--file", p],
    lambda p: ["--quiet", "--mode", "parallel"],
    lambda p: ["--quiet", "--file", p, "--file", p, "--mode", "parallel"],
    lambda p: ["--quiet", "--file", p, "--mode", "parallel", "--mode", "parallel"],
    lambda p: ["--quiet", "--file", p, "--mode", "parallel", "192.0.2.5:443"],
    lambda p: ["--quiet", "--file", p, "--mode", "parallel", "--jsonfile", "x.json"],
    lambda p: ["--quiet", "--file", p, "--mode", "parallel", "--parallel"],
    lambda p: ["--quiet", "--file", p, "--mode", "parallel", "--ip", "all"],
    lambda p: ["--quiet", "--quiet", "--file", p, "--mode", "parallel"],
    lambda p: ["--file=" + p, "--mode", "parallel"],
])
def test_mode_parallel_only_and_each_flag_once(ctx, call):
    path = write(ctx, line(ctx) + "\n")
    with pytest.raises(Refused):
        MASS.vet(call(str(path)), ctx)


# --- fuzz: one random mutation of a valid file is refused unless still safe -------------------

ALPHABET = "abcAZ09._:/-=*?[]{}~$`'\"\\# \t\n\r\x00,;|&<>()!@%^+"
TOKENS = ["--file", "--ip", "all", "-e", "--ssl-native", "--mx", "--add-ca", "--starttls",
          "lmtp", "ldap", "198.51.100.5:443", "192.0.2.1:443", "192.0.2.6:443", "/etc/passwd",
          "../x", "--jsonfile", "--logfile", "--csvfile", "--htmlfile", "-oA", "--quiet",
          "--protocols", "--vulnerable", "EOF", "#", "Nmap", "7", "scan", "initiated",
          "--warnings", "off", "--connect-timeout", "0", "--parallel", "--mode", "serial",
          # SPEC 353-S2 v2: the cert read and testssl's DNS switch, in every spelling
          "--server-defaults", "--server_defaults", "-S", "--nodns", "min", "none", "-n", "--nodns=min"]


def mutate(rng, text, c):
    ops = rng.randrange(5)
    if ops == 0:   # insert a character
        i = rng.randrange(len(text) + 1)
        return text[:i] + rng.choice(ALPHABET) + text[i:]
    if ops == 1:   # delete a character
        i = rng.randrange(len(text))
        return text[:i] + text[i + 1:]
    toks = text.rstrip("\n").split("\n")
    li = rng.randrange(len(toks))
    words = toks[li].split(" ")
    wi = rng.randrange(len(words))
    if ops == 2:   # replace a token
        words[wi] = rng.choice(TOKENS)
    elif ops == 3:  # insert a token
        words.insert(wi, rng.choice(TOKENS))
    else:          # swap two tokens
        wj = rng.randrange(len(words))
        words[wi], words[wj] = words[wj], words[wi]
    toks[li] = " ".join(words)
    return "\n".join(toks) + "\n"


def test_fuzz_mutated_files_are_refused_unless_still_safe(ctx):
    rng = random.Random(20261113)
    base = (line(ctx) + "\n" + line(ctx, "192.0.2.6:389", "ldap") + "\n"
            + line(ctx, "192.0.2.7:8443", certread=True) + "\n")
    allowed = refused = 0
    tls_dir = str(mass_targets_path(ctx).parent) + "/"
    for _ in range(4000):
        text = mutate(rng, base, ctx)
        try:
            path = write(ctx, text.encode("utf-8", "surrogatepass"))
            _, targets = MASS.vet(args(path), ctx)
        except Refused:
            refused += 1
            continue
        allowed += 1
        # an allowed file is still made only of safe lines
        for ln in text[:-1].split("\n"):
            toks = ln.split(" ")
            assert toks[-1] in targets and ctx.scope.allows(toks[-1].partition(":")[0])
            assert set(toks) - {"--jsonfile", "--logfile", "--starttls", "--protocols",
                                "--vulnerable", "--server-defaults", "--quiet", toks[-1]} <= (
                {t for t in toks if t.startswith(tls_dir)} | {"ldap", "smtp", "imap", "pop3",
                                                              "ftp", "xmpp", "postgres", "mysql"})
            js, log = mass_line_outputs(toks[-1], ctx)
            assert toks[toks.index("--jsonfile") + 1] == js
            assert toks[toks.index("--logfile") + 1] == log
    assert refused > 3000 and allowed >= 0


# --- NEXT 624a: InputRefused at exactly the two targets-file caps (spec §4.3, test 9.3a) -------------------------
def _targets_file_raises():
    """(raised name, message) for every `raise` inside read_testssl_targets, from the product source."""
    tree = ast.parse((Path(__file__).resolve().parent.parent / "scanengine" / "grammar.py")
                     .read_text(encoding="utf-8"))
    fn = next(node for node in ast.walk(tree)
              if isinstance(node, ast.FunctionDef) and node.name == "read_testssl_targets")
    found = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Raise):
            exc = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            name = exc.id if isinstance(exc, ast.Name) else None
            arg = node.exc.args[0] if isinstance(node.exc, ast.Call) and node.exc.args else None
            message = arg.value if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else None
            found.append((name, message))
    return found


def test_624a_input_refused_is_raised_at_exactly_the_two_caps():
    """§4.3: `InputRefused` only at "too large" and "too many lines"; the duplicate refusal stays plain `Refused`,
    so a stage bug is distinguished from data the stage reads and cleans itself."""
    from scanengine.grammar import InputRefused
    assert issubclass(InputRefused, Refused)
    found = _targets_file_raises()
    tagged = [message for name, message in found if name == "InputRefused"]
    assert tagged == ["targets file: too large", "targets file: too many lines"]
    assert [(name, message) for name, message in found
            if name == "Refused" and message is not None and "appears twice" in message] == [
        ("Refused", "targets file: a target appears twice")]


@pytest.mark.parametrize("count,size,match", [
    (TESTSSL_MASS_MAX_LINES, 513, "too large"),        # the byte cap: 4096 x 514 > 4096 x 513
    (TESTSSL_MASS_MAX_LINES + 1, 1, "too many lines"),  # the line cap, well under the byte cap
])
def test_624a_both_caps_raise_input_refused(ctx, count, size, match):
    from scanengine.grammar import InputRefused
    path = write(ctx, (b"x" * size + b"\n") * count)
    with pytest.raises(InputRefused, match=match):
        MASS.vet(args(path), ctx)


def test_624a_the_duplicate_refusal_is_not_input_refused(ctx):
    from scanengine.grammar import InputRefused
    path = write(ctx, line(ctx) + "\n" + line(ctx) + "\n")
    with pytest.raises(Refused, match="appears twice") as caught:
        MASS.vet(args(path), ctx)
    assert not isinstance(caught.value, InputRefused)
