"""`scan site new` / `scan site authorise`.

Moved verbatim from scanengine/cli.py (NEXT 520, move only).
"""


from scanengine import authorisation, onboarding, scopeprop
from scanengine.scope import load_cidrs


def cmd_site_new(args) -> int:
    """`scan site new` (spec §8d step 1): the draft these flags carry, written as a site folder made
    from the committed example, then the commands that finish the job — printed in the order that
    works: `scan quickstart` for a free/internal site first, then the managed path, where nobody
    writes an engagement over a scope they are about to rewrite."""
    d = _new_site(args)
    print(d)
    for line in onboarding.next_steps(d):
        print(line)
    return 0


def cmd_site_authorise(args) -> int:
    """`scan site authorise` (D-24a): show this host's network as the site's scope.allow names it,
    the statement and the token; only `--i-am-authorised TOKEN` with that token writes the site's
    one acknowledgement of it. Every refusal is one line and exit 2, with nothing written."""
    site = load_site(args.site)
    refusal = authorisation.site_refusal(site)
    if refusal:
        return _refused(f"site authorise: {refusal}")
    allow = load_cidrs(site.dir / "scope.allow")
    if len(allow) != 1:
        return _refused(f"site authorise: scope.allow holds {len(allow)} networks; acknowledge one "
                        f"network: run scan scope propose --site {site.name} --write")
    proposal = scopeprop.propose(*scopeprop.read_host())
    network = next((n for n in proposal.networks if n.cidr == str(allow[0])), None)
    if network is None:
        on = ", ".join(n.cidr for n in proposal.networks) or "no network it could scan"
        return _refused(f"site authorise: scope.allow's {allow[0]} is not a network this machine is "
                        f"on now ({on}): run scan scope propose --site {site.name} --write")
    return _acknowledge(site, network, args.i_am_authorised, label="site authorise",
                        again=f"scan site authorise --site {site.name}")


# NEXT 520: bound after the definitions above (not at the top) so this module can be imported
# directly; scanengine.cli imports it at the end of its own load (circular-import safe).
from scanengine.cli import _acknowledge, _new_site, _refused, load_site
