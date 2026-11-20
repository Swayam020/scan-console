"""`scan site new` (M7 Task 1, spec §8d step 1): a site folder that loads, from the one committed site.

The template is `sites/example/`, read-only here: a new site gets its three scope files copied
byte-for-byte (the "edit these by hand" comments survive), a generated `site.yml`, a stub `rules.yml`
(E7 — the example's `role: example-app` is marked "Example site only" and must not ship into every
client site), and an empty `engagements/`. Nothing else of the example is copied, and no engagement,
logo or `env.json` is invented. Sites are written under `tmp_path` through a `root=` argument or
`SCAN_SITES_DIR`, so this file never writes into this repo's `sites/`; the only files it reads there
are the example's. Synthetic names, RFC 5737 addresses, no network and no tools.
"""
import shutil
from pathlib import Path

import pytest
import yaml

from scanengine import cli, onboarding, rules
from scanengine.onboarding import (TEMPLATE_SITE, OnboardingError, SiteDraft, new_site,
                                   rules_yml_stub, site_yml_text)
from scanengine.site import NAME_RE, SCOPE_FILES, SIEM_TYPES, load_site

REPO = Path(__file__).resolve().parents[1]
EXAMPLE = REPO / "sites" / "example"      # the committed template, read-only in this file
NAME = "lab"
WAZUH_HOST = "siem-reader@198.51.100.9"    # TEST-NET-2, so no real host is named


def draft(name: str = NAME, **over) -> SiteDraft:
    """The smallest draft the command asks for: name, display name, timezone, templates, no SIEM."""
    fields = {"name": name, "display_name": "Lab Org", "timezone": "UTC",
              "siem_type": "none", "nuclei_templates": "~/nuclei-templates"}
    fields.update(over)
    return SiteDraft(**fields)


def create(root: Path, d: SiteDraft) -> Path:
    """new_site against the committed example, as the command runs it."""
    return new_site(root, d, template=EXAMPLE)


@pytest.fixture
def root(tmp_path, monkeypatch):
    """An empty sites root under tmp_path, with SCAN_SITES_DIR unset so the default template is this
    repo's committed example."""
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    d = tmp_path / "sites"
    d.mkdir()
    return d


@pytest.fixture
def cli_root(tmp_path, monkeypatch):
    """The same, but pointed at by the environment: how the CLI is told where sites live."""
    d = tmp_path / "sites"
    d.mkdir()
    monkeypatch.setenv("SCAN_SITES_DIR", str(d))
    return d


def site_new_args(*more) -> list[str]:
    return ["site", "new", NAME, "--display-name", "Lab Org", "--timezone", "UTC",
            "--nuclei-templates", "~/nuclei-templates", "--siem", "none", *more]


# --- a created site ----------------------------------------------------------

def test_a_created_site_loads_as_a_site(root):
    d = create(root, draft())
    site = load_site(NAME, root=root)
    assert site.dir == d
    assert site.name == NAME and site.display_name == "Lab Org" and site.timezone == "UTC"
    assert site.siem_type == "none" and site.siem_host is None and site.credential_file is None
    assert site.nuclei_templates == Path.home() / "nuclei-templates"
    assert site.report_org == "Lab Org"
    # the copied example scope, so the next commands this one prints can work after an edit
    assert site.scope().allows("192.0.2.9") and not site.scope().allows("192.0.2.1")


def test_a_created_site_holds_only_what_a_site_starts_with(root):
    d = create(root, draft())
    assert {p.name for p in d.iterdir()} == {*SCOPE_FILES, "site.yml", "rules.yml", "engagements"}
    assert (d / "engagements").is_dir() and list((d / "engagements").iterdir()) == []
    assert not (d / "env.json").exists()          # the descriptor is `scan doctor`'s, not this one's


def test_the_template_is_the_committed_example_site(root):
    assert TEMPLATE_SITE == "example"
    d = new_site(root, draft())                   # no template passed: the committed example
    for fname in SCOPE_FILES:
        assert (d / fname).read_bytes() == (EXAMPLE / fname).read_bytes()


@pytest.mark.parametrize("fname", SCOPE_FILES)
def test_the_scope_files_are_copied_byte_identical(root, fname):
    """Comments and all: they carry the "deny beats allow" notes a person edits from."""
    d = create(root, draft())
    assert (d / fname).read_bytes() == (EXAMPLE / fname).read_bytes()


def test_a_wazuh_site_loads_with_its_host_and_credential_file(root):
    cred = root.parent / "secrets" / "ssh-pass"   # outside the repository, as the loader insists
    create(root, draft(siem_type="wazuh", siem_host=WAZUH_HOST, credential_file=str(cred)))
    site = load_site(NAME, root=root)
    assert site.siem_type == "wazuh" and site.siem_host == WAZUH_HOST
    assert site.credential_file == cred


# --- the generated site.yml --------------------------------------------------

def test_site_yml_text_has_every_key_the_loader_requires():
    cfg = yaml.safe_load(site_yml_text(draft()))
    assert cfg["name"] == NAME and cfg["display_name"] == "Lab Org" and cfg["timezone"] == "UTC"
    assert cfg["siem"] == {"type": "none"}
    assert cfg["nuclei_templates"] == "~/nuclei-templates"
    assert set(cfg["report"]) == {"org", "footer"}


def test_report_strings_default_to_the_display_name():
    cfg = yaml.safe_load(site_yml_text(draft()))
    assert cfg["report"] == {"org": "Lab Org", "footer": "Lab Org"}
    cfg = yaml.safe_load(site_yml_text(draft(report_org="Lab SOC",
                                             report_footer="Lab SOC · ask SOC first")))
    assert cfg["report"] == {"org": "Lab SOC", "footer": "Lab SOC · ask SOC first"}


def test_site_yml_writes_no_optional_block_so_the_site_inherits_the_product_defaults():
    """intensity, vulns, coverage and theme are optional-with-defaults: naming them here would fix
    a value at creation date that the product is otherwise free to change later."""
    cfg = yaml.safe_load(site_yml_text(draft()))
    assert not {"intensity", "vulns", "coverage", "theme"} & set(cfg)


# --- the rules stub (E7) -----------------------------------------------------

def test_the_written_rules_file_is_a_stub_with_no_roles(root):
    text = (create(root, draft()) / "rules.yml").read_text(encoding="utf-8")
    assert "example-app" not in text              # the example's one non-portable role stays put
    got = rules.load(create(root, draft("site2")) / "rules.yml")
    assert got.errors == [] and got.roles == []


def test_the_rules_stub_parses_clean_on_its_own(tmp_path):
    text = rules_yml_stub()
    assert text.strip() and "#" in text           # commented, so the file explains itself
    f = tmp_path / "rules.yml"
    f.write_text(text, encoding="utf-8")
    got = rules.load(f)
    assert got.errors == [] and got.roles == [] and got.rules == []


# --- refusals ----------------------------------------------------------------

def test_an_existing_site_folder_is_refused_and_left_alone(root):
    d = create(root, draft())
    (d / "site.yml").write_text("kept\n", encoding="utf-8")
    with pytest.raises(OnboardingError, match="already exists") as exc:
        create(root, draft())
    assert "never overwrites" in str(exc.value) and str(d) in str(exc.value)
    assert (d / "site.yml").read_text(encoding="utf-8") == "kept\n"


@pytest.mark.parametrize("bad", ["Lab", "-lab", "a_b", "a" * 42])
def test_a_name_the_loader_would_refuse_is_refused_by_the_same_words(root, bad):
    with pytest.raises(OnboardingError, match="invalid site name") as exc:
        create(root, draft(bad))
    assert NAME_RE.pattern in str(exc.value)      # the refusal load_site itself prints
    assert not (root / bad).exists()


def test_a_41_character_name_is_accepted(root):
    """NAME_RE is `^[a-z0-9][a-z0-9-]{0,40}$`: 1 to 41 characters (E10)."""
    name = "a" * 41
    assert create(root, draft(name)).is_dir()
    assert load_site(name, root=root).name == name


def test_a_timezone_this_host_does_not_know_is_refused(root):
    with pytest.raises(OnboardingError, match="is not a timezone this host knows") as exc:
        create(root, draft(timezone="Not/AZone"))
    assert repr("Not/AZone") in str(exc.value)
    assert not (root / NAME).exists()


def test_an_unknown_siem_type_is_refused_naming_the_choices(root):
    with pytest.raises(OnboardingError) as exc:
        create(root, draft(siem_type="splunk"))
    said = str(exc.value).lower()
    assert "siem" in said and all(t in said for t in SIEM_TYPES)
    assert not (root / NAME).exists()


@pytest.mark.parametrize("over", [{"siem_type": "wazuh"},
                                  {"siem_type": "wazuh", "siem_host": WAZUH_HOST}])
def test_wazuh_needs_a_host_and_a_credential_file(root, over):
    """The loader refuses a wazuh site with either missing; refusing here keeps the refusal a draft
    one, before a half-written folder exists."""
    with pytest.raises(OnboardingError) as exc:
        create(root, draft(**over))
    assert "wazuh" in str(exc.value).lower()
    assert not (root / NAME).exists()


def test_a_template_missing_a_file_costs_no_site_folder_and_says_the_same_twice(root, tmp_path):
    """A template holding two of the three scope files — a checkout caught mid-`git pull`, an example
    someone was editing — is refused with the file it could not copy named, and leaves **no**
    `sites/lab/` behind: the site is built in a folder beside its target and replaced in, so a refusal
    costs a folder as well as an error no longer. The second attempt gives the same refusal, not "site
    folder already exists", which is exactly what the half-built folder used to guarantee."""
    tpl = tmp_path / "template"
    tpl.mkdir()
    for fname in SCOPE_FILES[:2]:
        shutil.copyfile(EXAMPLE / fname, tpl / fname)
    with pytest.raises(OnboardingError) as exc:
        new_site(root, draft(), template=tpl)
    assert SCOPE_FILES[2] in str(exc.value)              # the file that was not there, named
    assert not (root / NAME).exists()
    assert list(root.iterdir()) == []                    # and no half-built folder of any other name
    with pytest.raises(OnboardingError) as again:
        new_site(root, draft(), template=tpl)
    assert str(again.value) == str(exc.value)             # the same refusal, not "already exists"


def test_the_cli_refuses_a_broken_template_twice_and_leaves_no_site_folder(cli_root, tmp_path,
                                                                          monkeypatch, capsys):
    """The same through the command: exit 2, one `scan: ` line naming the template file, and the sites
    root still empty — so the operator who fixes the checkout and runs the same command again hears the
    same thing, not that the name is taken by a folder no one can see. The sites root is cli_root, under
    tmp_path: this repo's own (ignored) sites/lab must not decide the answer (M3)."""
    tpl = tmp_path / "template"
    tpl.mkdir()
    shutil.copyfile(EXAMPLE / SCOPE_FILES[0], tpl / SCOPE_FILES[0])
    monkeypatch.setattr(onboarding, "TEMPLATE_DIR", tpl)
    for _ in range(2):
        assert cli.main(site_new_args()) == 2
        err = capsys.readouterr().err.strip().splitlines()
        assert len(err) == 1 and err[0].startswith("scan: ") and SCOPE_FILES[1] in err[0]
        assert list(cli_root.iterdir()) == []


def test_onboarding_error_is_a_value_error():
    """cli.main catches ValueError and answers one line and exit 2, like every other refusal."""
    assert issubclass(OnboardingError, ValueError)


# --- the CLI -----------------------------------------------------------------

def test_cli_writes_the_site_and_prints_the_next_commands_in_the_order_that_works(cli_root,
                                                                                  capsys):
    assert cli.main(site_new_args()) == 0
    out = capsys.readouterr().out
    assert str(cli_root / NAME) in out            # the site dir it made
    lines = out.splitlines()
    at = {}
    for i, line in enumerate(lines):              # the first line that names each next step
        for key in ("scope.allow", "scan doctor --site lab", "scan engagement new",
                    "scan run --site lab"):
            if key in line:
                at.setdefault(key, i)
    assert set(at) == {"scope.allow", "scan doctor --site lab", "scan engagement new",
                       "scan run --site lab"}
    scope_edit, doctor, eng_new, run = (at["scope.allow"], at["scan doctor --site lab"],
                                        at["scan engagement new"], at["scan run --site lab"])
    # scope first: an engagement binds the scope hash and a run refuses a range outside it, so an
    # engagement approved over the copied 192.0.2.0/24 guaranteed a refusal on a fresh site.
    assert scope_edit < doctor < eng_new < run
    edit_line = lines[scope_edit]
    assert all(fname in edit_line for fname in SCOPE_FILES) and "192.0.2.0/24" in edit_line
    assert "--profile quick" in lines[run]
    assert load_site(NAME, root=cli_root).siem_type == "none"


def test_cli_refuses_a_wazuh_site_with_no_credential_file_and_writes_nothing(cli_root, capsys):
    rc = cli.main(site_new_args("--siem", "wazuh", "--siem-host", WAZUH_HOST))
    assert rc == 2
    assert "credential" in capsys.readouterr().err.lower()
    assert not (cli_root / NAME).exists()


def test_cli_refuses_a_site_name_that_is_not_one_and_writes_nothing(cli_root, capsys):
    assert cli.main(["site", "new", "Lab", "--display-name", "Lab Org", "--timezone", "UTC",
                     "--nuclei-templates", "~/nuclei-templates", "--siem", "none"]) == 2
    assert "invalid site name" in capsys.readouterr().err
    assert not (cli_root / "Lab").exists()


def test_cli_refuses_a_site_that_already_exists(cli_root, capsys):
    assert cli.main(site_new_args()) == 0
    capsys.readouterr()
    assert cli.main(site_new_args()) == 2
    assert "already exists" in capsys.readouterr().err


def test_cli_carries_the_wazuh_and_report_options_into_the_site_yml(cli_root):
    """--siem-host, --credential-file, --report-org and --report-footer reach the file the loader
    reads, in the shape it accepts."""
    cred = cli_root.parent / "secrets" / "ssh-pass"
    assert cli.main(site_new_args("--siem", "wazuh", "--siem-host", WAZUH_HOST,
                                 "--credential-file", str(cred),
                                 "--report-org", "Lab SOC",
                                 "--report-footer", "Lab SOC · ask SOC first")) == 0
    site = load_site(NAME, root=cli_root)
    assert site.siem_host == WAZUH_HOST and site.credential_file == cred
    assert site.report_org == "Lab SOC" and site.report_footer == "Lab SOC · ask SOC first"
