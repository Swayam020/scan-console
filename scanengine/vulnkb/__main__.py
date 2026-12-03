"""Interim CLI for the local vulnerability knowledge base.

    python -m scanengine.vulnkb update --download --i-understand-this-downloads-publisher-feeds \
        [--feeds nvd,oval,kev,epss] [--releases focal,jammy,noble] [--store PATH] [--measure-memory]
    python -m scanengine.vulnkb export --dest DIR [--store PATH]
    python -m scanengine.vulnkb import --from DIR [--store PATH]

`update` is the only subcommand that touches the internet, and only with BOTH flags. A full
update downloads several hundred MB of public NVD, Canonical OVAL, CISA KEV and FIRST EPSS data.
The first real download needed the project owner's explicit OK (given 13 Nov 2026). Unit tests
never run it. export/import never touch the network. `scan update-kb` replaces this once wired.
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

from scanengine.vulnkb.epss import EPSS_LICENSE_NAME
from scanengine.vulnkb.http import (
    EPSS_CURRENT,
    KEV_JSON,
    NVD_FEED_GZ,
    OVAL_CVE_BZ2,
    OVAL_USN_BZ2,
)
from scanengine.vulnkb.kev import KEV_LICENSE_NAME
from scanengine.vulnkb.nvd import NVD_LICENSE_NAME
from scanengine.vulnkb.oval import OVAL_LICENSE_NAME
from scanengine.vulnkb.update import (
    check_kb,
    default_store_path,
    export_kb,
    import_kb,
    parse_feeds,
    parse_releases,
    update_kb,
)

CONFIRM_FLAG = "--i-understand-this-downloads-publisher-feeds"


def _sources(feeds: list[str], releases: tuple[str, ...]) -> list[str]:
    lines = []
    if "kev" in feeds:
        lines.append(f"kev   {KEV_JSON}  [{KEV_LICENSE_NAME}]")
    if "epss" in feeds:
        lines.append(f"epss  {EPSS_CURRENT}  [{EPSS_LICENSE_NAME}]")
    if "oval" in feeds:
        for r in releases:
            lines.append(f"oval  {OVAL_CVE_BZ2.format(release=r)}  [{OVAL_LICENSE_NAME}]")
            lines.append(f"oval  {OVAL_USN_BZ2.format(release=r)}  [{OVAL_LICENSE_NAME}]")
    if "nvd" in feeds:
        lines.append(f"nvd   {NVD_FEED_GZ.format(name='<year|modified|recent>')} (+ .meta)"
                     f"  [{NVD_LICENSE_NAME}]")
    return lines


def _mib(n: int) -> str:
    return f"{n / (1024 * 1024):.1f} MiB"


def _update(args: argparse.Namespace) -> int:
    try:
        feeds = parse_feeds(args.feeds)
        releases = parse_releases(args.releases)
    except ValueError as exc:
        print(f"vulnkb: {exc}", file=sys.stderr)
        return 2
    if args.check:
        return _check(args, feeds, releases)
    if not args.download:
        print("vulnkb: no network call made. `update` needs --download (and "
              f"{CONFIRM_FLAG}) to fetch publisher feeds.", file=sys.stderr)
        return 2
    print("Sources and licences:")
    for line in _sources(feeds, releases):
        print(f"  {line}")
    if not args.confirm:
        print(f"vulnkb: no network call made. Add {CONFIRM_FLAG} to download.", file=sys.stderr)
        return 2
    store = Path(args.store) if args.store else default_store_path()
    result = update_kb(store_path=store, allow_network=True, feeds=feeds,
                       ubuntu_releases=releases)
    total = sum(d.byte_size for d in result.downloads)
    print(f"downloads ({len(result.downloads)} files, {_mib(total)} = {total} bytes):")
    for d in result.downloads:
        shown = d.url if d.final_url == d.url else f"{d.url} -> {d.final_url}"
        print(f"  {d.sha256}  {d.byte_size:>11}  {d.seconds:8.1f}s  {shown}")
    for note in result.notes:
        print(f"note: {note}")
    size = result.store_path.stat().st_size if result.store_path.exists() else 0
    print(f"duration: {result.duration_s:.1f}s")
    print(f"store: {result.store_path} ({_mib(size)})")
    print(f"attribution: {result.attribution_path}")
    if args.measure_memory:
        print(f"peak RSS: {_mib(result.peak_rss_bytes)} ({result.peak_rss_bytes} bytes)")
    if not result.ok:
        print(f"vulnkb: failed feeds: {', '.join(result.failed)}", file=sys.stderr)
        return 1
    return 0


def _check(args: argparse.Namespace, feeds: list[str], releases: tuple[str, ...]) -> int:
    """NEXT 446 `--check`: which feeds changed, writing nothing. A network call, so it needs the consent flag (pen
    3 Dec), not --download (it downloads no feed); with --download it is a usage error. Exit 0 changed / 10 none /
    1 error / 2 usage."""
    if args.download:
        print("vulnkb: no network call made. --check and --download are separate runs.", file=sys.stderr)
        return 2
    if not args.confirm:
        print(f"vulnkb: no network call made. --check asks each publisher whether its feed changed: add {CONFIRM_FLAG}.",
              file=sys.stderr)
        return 2
    store = Path(args.store) if args.store else default_store_path()
    result = check_kb(store_path=store, allow_network=True, feeds=feeds, ubuntu_releases=releases)
    for line in result.lines:
        print(line)
    return result.exit_code


STORE_HELP = "store path (default: ~/.local/share/scan-console/vulnkb.sqlite)"


# The argument sets and the three commands, shared by this interim CLI and `scan update-kb` /
# `scan export-kb` / `scan import-kb` (scanengine/cli.py), so the download gate is one code path.
def add_update_args(up: argparse.ArgumentParser, store_help: str = STORE_HELP) -> None:
    up.add_argument("--download", action="store_true")
    up.add_argument("--check", action="store_true",
                    help="say which feeds changed (exit 0 changed, 10 none, 1 error); downloads and writes nothing")
    up.add_argument(CONFIRM_FLAG, dest="confirm", action="store_true")
    up.add_argument("--feeds", help="comma list from nvd,oval,kev,epss (default: all)")
    up.add_argument("--releases", help="comma list of Ubuntu codenames (default: focal,jammy,noble)")
    up.add_argument("--store", help=store_help)
    up.add_argument("--measure-memory", action="store_true")


def add_export_args(ex: argparse.ArgumentParser, store_help: str = STORE_HELP) -> None:
    ex.add_argument("--dest", required=True)
    ex.add_argument("--store", help=store_help)


def add_import_args(im: argparse.ArgumentParser, store_help: str = STORE_HELP) -> None:
    im.add_argument("--from", dest="source", required=True)
    im.add_argument("--store", help=store_help)


def run_update(args: argparse.Namespace) -> int:
    return _update(args)


def run_bundle(cmd: str, args: argparse.Namespace) -> int:
    """export / import, no network; one message and exit 1 on a bad store or bundle."""
    store = Path(args.store) if args.store else default_store_path()
    try:
        if cmd == "export":
            print(export_kb(store, Path(args.dest)))
        else:
            import_kb(Path(args.source), store)
            print(store)
    except (OSError, ValueError, sqlite3.Error) as exc:   # sqlite3: fix wave 3 item 12
        print(f"vulnkb: {exc}", file=sys.stderr)
        return 1
    return 0


class _StrictParser(argparse.ArgumentParser):
    """No abbreviated long flags (NEXT 97): `--i` must never stand in for the consent flag. add_parser makes
    each subparser with this class, so the three below are strict too (cli._StrictParser, kept local: no import
    of the scan CLI from here)."""

    def __init__(self, *args, **kwargs):
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)


def main(argv: list[str] | None = None) -> int:
    parser = _StrictParser(prog="python -m scanengine.vulnkb")
    sub = parser.add_subparsers(dest="cmd", required=True)
    add_update_args(sub.add_parser("update", help="refresh the local KB from publisher feeds"))
    add_export_args(sub.add_parser("export", help="write an offline bundle (no network)"))
    add_import_args(sub.add_parser("import", help="install an offline bundle (no network)"))
    args = parser.parse_args(argv)
    if args.cmd == "update":
        return run_update(args)
    return run_bundle(args.cmd, args)


if __name__ == "__main__":
    sys.exit(main())
