"""`scan site new` (spec §8d step 1): a site folder that loads, from the one site this repo commits.

The template is `sites/example/`. A new site gets its three scope files copied byte-for-byte, so the
"deny beats allow" and "edit these by hand" comments survive; a `site.yml` generated from the draft;
a commented `rules.yml` stub instead of the example's own rules, whose one role is marked "Example
site only" there and must not ship into every client site (E7); and an empty `engagements/`, which
the example has none of because git does not track an empty folder. Nothing else is copied: no
engagement, no logo, no `env.json` — the environment descriptor is `scan doctor`'s to write.

Every refusal is an OnboardingError, raised while no folder exists yet, so a refused draft leaves
nothing behind: the site is assembled in a hidden folder beside its target and replaced in once every
file it must hold is there, which covers the refusals made while the files are being copied as well as
the ones made before a byte is written. The folder that is written is then read back through
`load_site`, which stays the one definition of a valid site. Like every other refusal here it is a
ValueError, so `scan` answers one line and exit 2.
"""
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from scanengine.scope import Scope
from scanengine.site import NAME_RE, REPO_ROOT, SCOPE_FILES, SIEM_TYPES, load_site

TEMPLATE_SITE = "example"           # the committed site a new one is made from
# Read from this checkout and not from sites_dir(): the template ships with the product, so a
# deployment that keeps its client sites elsewhere still copies the example this repo commits.
TEMPLATE_DIR = REPO_ROOT / "sites" / TEMPLATE_SITE
WAZUH = "wazuh"                     # the one siem type with a host and a credential to name

SITE_YML_NOTE = ("# Site config written by `scan site new`; edit it by hand from here.\n"
                 "# It holds no secrets. Every key this file may carry, and what it does, is\n"
                 "# described in sites/example/site.yml.\n")


class OnboardingError(ValueError):
    pass


def _already_there(d: Path) -> OnboardingError:
    """The one refusal a folder in the sites root deserves, said the same whether it was there when
    the command looked or appeared while the site was being assembled beside it: this command never
    overwrites, and the second message is the one that tells an operator a site of that name exists."""
    return OnboardingError(f"{d}: site folder already exists; scan site new never overwrites")


@dataclass(frozen=True)
class SiteDraft:
    """What `scan site new` asks a person, and nothing it could work out for itself. The two report
    strings fall back to the display name, the SIEM host and credential file to nothing (right for a
    site with no SIEM, refused for one with a wazuh). What it does not hold is the point:
    `intensity`, `vulns`, `coverage` and `theme` are left out of the generated file, so a site
    created today inherits the product's defaults for them rather than this date's values."""
    name: str
    display_name: str
    timezone: str
    siem_type: str
    nuclei_templates: str
    siem_host: str | None = None
    credential_file: str | None = None
    report_org: str | None = None
    report_footer: str | None = None


def _checked(draft: SiteDraft) -> None:
    """Every refusal a draft can deserve, while no folder exists yet. The name's own refusal is the
    wording load_site uses, so a name that is not one reads the same however it got here; and the
    timezone is asked of this host — the host that will run the scan — rather than of a list the
    product keeps."""
    if not isinstance(draft.name, str) or not NAME_RE.fullmatch(draft.name):
        raise OnboardingError(f"invalid site name {draft.name!r}: site name must match "
                              f"{NAME_RE.pattern}")
    if draft.siem_type not in SIEM_TYPES:
        raise OnboardingError(f"siem type {draft.siem_type!r} is not one of "
                              f"{' or '.join(SIEM_TYPES)}")
    try:
        ZoneInfo(draft.timezone)
    except (KeyError, ValueError, ZoneInfoNotFoundError) as exc:
        raise OnboardingError(f"{draft.timezone!r} is not a timezone this host knows") from exc
    missing = [flag for flag, value in (("--siem-host", draft.siem_host),
                                        ("--credential-file", draft.credential_file)) if not value]
    if draft.siem_type == WAZUH and missing:
        raise OnboardingError(f"siem type {WAZUH} needs {' and '.join(missing)}: the SIEM to read "
                              f"and the file its credential is in")


def site_yml_text(draft: SiteDraft) -> str:
    """The `site.yml` this draft describes: the keys the command can be told, and only those —
    `load_site` requires every one of them and gives the rest its product defaults."""
    siem = {"type": draft.siem_type}
    if draft.siem_type == WAZUH:
        siem["host"] = draft.siem_host
        siem["credential_file"] = draft.credential_file
    org = draft.report_org or draft.display_name
    cfg = {"name": draft.name, "display_name": draft.display_name, "timezone": draft.timezone,
           "siem": siem, "nuclei_templates": draft.nuclei_templates,
           "report": {"org": org, "footer": draft.report_footer or org}}
    return SITE_YML_NOTE + yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)


def rules_yml_stub() -> str:
    """The `rules.yml` a new site starts with: comments, and no rules at all (E7).

    The example's one role is its own, so it is copied into no site; a new one is told the syntax
    and left to fill it in from what its own unknown devices show (spec §8d step 4)."""
    return ("# This site's own rules, layered over the product defaults in config/rules.yml.\n"
            "# Empty as created: put in it what THIS network shows, and nothing else.\n"
            "#\n"
            "# roles:    evaluated before the product defaults. A role labels a device by what it\n"
            "#           answers with, e.g.\n"
            "#             - role: printer\n"
            "#               when: { ports_any: [9100] }\n"
            "# rules:    findings of your own, each { id, severity, title, when }. An id a\n"
            "#           product rule already uses replaces that rule where it sits.\n"
            "# disable:  product rule ids this site never wants, listed by id.\n"
            "#\n"
            "# The syntax in use is in sites/example/rules.yml; the console's unknown-device list\n"
            "# is what says what belongs here.\n")


def new_site(root: Path, draft: SiteDraft, *, template: Path | None = None) -> Path:
    """Write `root/<draft.name>` as a site, from the committed example, and return its folder.

    The scope files are copied verbatim, so the notes a person edits them by are the example's own;
    `site.yml` is generated, since a name, an org and a SIEM differ per client; `rules.yml` is the
    stub. The folder is then loaded the way any site is, so this command cannot accept a site the
    engine would refuse to run, and a refusal from the loader leaves the folder there to edit.

    The site is built in a hidden folder beside its target and replaced in, because a template that is
    missing one of its files — a checkout caught mid-`git pull`, an example someone was editing — is a
    refusal the operator can fix and re-run, and a half-copied folder in the sites root would answer
    the second attempt with "site folder already exists" instead of the template's own sentence. A
    refusal from the loader is the exception: by then the folder is a site, and the docstring above
    promises it stays for editing. `os.replace` is the idiom every other artefact here is written with
    (`scanengine/environment.py`: `write`), and onto a folder another `scan site new` filled while
    these files were copied it refuses rather than discarding it — the operator gets the refusal they
    got before, and this call's own half-built folder is the only thing removed."""
    _checked(draft)
    root = Path(root)
    d = root / draft.name
    if d.exists():
        raise _already_there(d)
    src = Path(template) if template is not None else TEMPLATE_DIR
    # a leading dot is a name no site can have (`site.NAME_RE`), so a leftover of a killed attempt
    # could never be listed as a site of its own
    tmp = root / f".{draft.name}.new"
    if tmp.exists():
        shutil.rmtree(tmp)                                  # an earlier attempt that died mid-copy
    tmp.mkdir(parents=True)
    try:
        for fname in SCOPE_FILES:
            try:
                shutil.copyfile(src / fname, tmp / fname)
            except FileNotFoundError as exc:
                raise OnboardingError(f"{src}: no {fname} to copy from the "
                                      f"{TEMPLATE_SITE} template") from exc
        (tmp / "site.yml").write_text(site_yml_text(draft), encoding="utf-8")
        (tmp / "rules.yml").write_text(rules_yml_stub(), encoding="utf-8")
        (tmp / "engagements").mkdir()
        os.rename(tmp, d)
    except (OSError, OnboardingError):              # a missing template, a full disk, a lost race
        shutil.rmtree(tmp, ignore_errors=True)      # nothing of ours is left behind
        if d.is_dir():                              # someone else's folder won the race: say so
            raise _already_there(d) from None
        raise
    load_site(draft.name, root=root)
    return d


def next_steps(site_dir: Path) -> list[str]:
    """What to do with a site that has just been created, in the order that works.

    The scope file first, and not as a courtesy: `scan engagement new` binds the three scope files'
    hash (`scanengine/engagement.py:254`) and refuses a range outside `scope.allow`, so an approval
    written over the copied example range is refused once that file is edited, and a run inside the
    range it bound is refused once the range has been replaced. The addresses named are read back
    out of the file just copied, so no network value sits in the product."""
    name = Path(site_dir).name
    allowed = ", ".join(str(net) for net in Scope.load(site_dir).allow)
    edit = f"edit sites/{name}/scope.allow, scope.deny and scope.fragile"
    copied = (f"the copied example allows {allowed} only" if allowed
              else "the copied example allows nothing yet")
    return [f"{edit}: {copied}",
            f"scan doctor --site {name} --detect",
            f"scan engagement new --site {name} --id ID --approver-name N --approver-role R "
            f"--approver-email E --ranges {allowed or 'CIDR'} --profiles quick --from ISO --to ISO",
            f"scan run --site {name} --engagement ID --range CIDR --profile quick"]
