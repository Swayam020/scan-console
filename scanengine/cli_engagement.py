"""`scan engagement new` / `scan engagement check`.

Moved verbatim from scanengine/cli.py (NEXT 520, move only).
"""


import sys
from datetime import date, datetime

from scanengine import engagement, hostscope
from scanengine.intensity import approval_intensity, speed_summary


def cmd_engagement_new(args) -> int:
    site = load_site(args.site)
    approved_on = date.fromisoformat(args.approved_on) if args.approved_on \
        else datetime.now().astimezone().date()
    # an approval has to name something to scan, an address range or a hostname; refused here, in
    # one line, rather than as two empty lists the engine would (rightly) refuse further down
    hosts, problems = hostscope.split_hosts(args.hosts or "")
    if problems:
        return _refused("engagement new: " + "; ".join(problems))
    if not (args.ranges or "").strip() and not hosts:
        return _refused("engagement new: at least one of --ranges or --hosts is required")
    # --from/--to reach engagement.new_engagement as written: it parses them and refuses a time
    # without a UTC offset rather than guessing the site's.
    ranges = args.ranges.split(",") if args.ranges else []
    # SPEED-2 + NETLIMIT-1: the approval always names its speed, from one optional question
    try:
        speed = approval_intensity(args.network_limit, _whole(args.limit_rps), _whole(args.limit_pps))
    except ValueError as exc:
        return _refused(f"engagement new: {exc}")
    f = engagement.new_engagement(site, args.id, args.approver_name, args.approver_role,
                                  args.approver_email, ranges, args.profiles.split(","),
                                  args.start, args.end, approved_on, intensity=speed, hosts=hosts,
                                  sector=args.sector,
                                  frameworks=[f.strip() for f in args.frameworks.split(",")]
                                  if args.frameworks else (),
                                  credentialed=_cred_clause(args))
    print(f)                                   # stdout stays the path alone
    print(f"approval speed: {speed_summary(speed)}", file=sys.stderr)
    return 0


def _cred_clause(args) -> engagement.Credentialed | None:
    """The `--cred-*` flags as a `credentialed:` clause, or None when none was asked for.

    Half a clause is a mistake in the command line rather than a mistake in the approval, so it is
    answered the way an unknown flag is: argparse's own usage error and exit 2, before a site folder
    is read. Everything else — a host that is not an address, a method this product does not know, a
    timeout out of range — is the engagement module's own refusal, one line naming the field, which
    is what `main` turns into exit 2 like every other refusal."""
    asked = [k for k, v in (("--cred-hosts", args.cred_hosts), ("--cred-methods", args.cred_methods),
                            ("--cred-timeout", args.cred_timeout),
                            ("--cred-max-hosts", args.cred_max_hosts)) if v is not None]
    if not asked:
        return None
    if args.cred_hosts is None or args.cred_methods is None:
        args.parser.error("--cred-hosts and --cred-methods go together "
                          f"(got {', '.join(asked)}); the clause names hosts AND a method")
    kw = {}
    if args.cred_timeout is not None:
        kw["timeout_s"] = args.cred_timeout
    if args.cred_max_hosts is not None:
        kw["max_hosts"] = args.cred_max_hosts
    return engagement.Credentialed(hosts=tuple(args.cred_hosts.split(",")),
                                   methods=tuple(args.cred_methods.split(",")), **kw)


def _whole(text: str | None):
    """A --limit-* value as an int when it is one, else the text (approval_intensity refuses it)."""
    if text is None:
        return None
    return int(text) if text.strip().isdecimal() else text


def cmd_engagement_check(args) -> int:
    site = load_site(args.site)
    eng = engagement.load_engagement(site, args.id)
    if args.range is None and args.host is None:
        return _refused("engagement check: at least one of --range or --host is required")
    problems = engagement.check(eng, site, args.range, args.profile,
                                now=datetime.now().astimezone(), host=args.host,
                                needs_credentialed=_needs_credentialed(args.stages))
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print("OK")
    return 0 if not problems else 2


# NEXT 520: bound after the definitions above (not at the top) so this module can be imported
# directly; scanengine.cli imports it at the end of its own load (circular-import safe).
from scanengine.cli import _needs_credentialed, _refused, load_site
