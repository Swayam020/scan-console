"""NEXT 97: no scan parser accepts a prefix of a long flag (`--new` for `--new-site`, `--site-per` for
`--site-per-network`): an abbreviation silently becomes another flag when a later release adds one."""
import argparse

import pytest

from scanengine import cli


def parsers(p):
    yield p
    for action in p._actions:
        if isinstance(action, argparse._SubParsersAction):
            for sub in action.choices.values():
                yield from parsers(sub)


def test_every_scan_parser_and_subparser_refuses_abbreviations():
    found = list(parsers(cli.build_parser()))
    assert len(found) > 20
    assert [p.prog for p in found if p.allow_abbrev] == []


@pytest.mark.parametrize("argv", [
    ["quickstart", "--new"], ["quickstart", "--site-per"], ["quickstart", "--use", "x"],
    ["quickstart", "--i-am", "t"], ["run", "--site", "s", "--prof", "quick"], ["site", "new", "x", "--display", "d"],
])
def test_an_abbreviated_flag_is_refused_as_unknown(argv, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.build_parser().parse_args(argv)
    assert exc.value.code == 2 and "unrecognized arguments" in capsys.readouterr().err


def test_the_full_flags_still_parse():
    a = cli.build_parser().parse_args(["quickstart", "--site-per-network", "--new-site"])
    assert a.site_per_network and a.new_site


def test_the_standalone_vulnkb_parser_and_its_subparsers_are_strict(monkeypatch, capsys):
    """MAJOR-1 (review): `python -m scanengine.vulnkb update --download --i` stood in for the long consent flag."""
    from scanengine.vulnkb import __main__ as vk
    ran = []
    monkeypatch.setattr(vk, "run_update", lambda args: ran.append(args) or 0)      # nothing here reaches a network
    with pytest.raises(SystemExit) as exc:
        vk.main(["update", "--download", "--i"])
    assert exc.value.code == 2 and "unrecognized arguments" in capsys.readouterr().err and ran == []
    assert vk.main(["update", "--download", "--i-understand-this-downloads-publisher-feeds"]) == 0 and ran


def test_the_console_server_parser_is_strict(capsys):
    """MINOR-1 (review): reverting app/server.py left every test green."""
    from app import server
    with pytest.raises(SystemExit) as exc:
        server._parser().parse_args(["--por", "1"])
    assert exc.value.code == 2 and "unrecognized arguments" in capsys.readouterr().err
    assert [p.prog for p in parsers(server._parser()) if p.allow_abbrev] == []
