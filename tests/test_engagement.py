"""Engagements: sites/<site>/engagements/<id>.yml, the pre-run check and new_engagement.

Synthetic data only (documentation ranges, RFC 2606 names); no real network, nothing resolves.
"""
import dataclasses
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from scanengine.engagement import (Engagement, EngagementError, check, engagement_checksum,
                                   load_engagement, new_engagement, stage_problems)
from scanengine.engagement import checksum as doc_checksum
from scanengine.intensity import Intensity
from scanengine.site import load_site, scope_sha256

IST = timezone(timedelta(hours=5, minutes=30))
START = datetime(2026, 11, 12, 9, 0, tzinfo=IST)
END = datetime(2026, 12, 31, 19, 0, tzinfo=IST)
APPROVED = date(2026, 11, 12)
NOW = datetime(2026, 11, 15, 12, 0, tzinfo=timezone.utc)
EID = "2026-11-lab"
APPROVER = ("Ada Ray", "CISO", "ada@example.com")
SHA = re.compile(r"^[0-9a-f]{64}$")

# the default scope.deny sits outside every range used here; the one test that approves a range
# covering a denied host writes its own scope files
SCOPE_FILES = {"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.250/32\n",
               "scope.fragile": "192.0.2.50/32\n"}
# the same site with the optional 4th scope file, so an engagement of it can approve names too
HOST_SCOPES = {**SCOPE_FILES, "scope.hosts": "*.example.com\n"}


def make_site(root: Path, name: str = "lab", scopes: dict | None = None) -> Path:
    """Write a minimal valid site folder under root; return the site dir."""
    d = Path(root) / name
    d.mkdir(parents=True)
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "UTC",
           "siem": {"type": "none"}, "nuclei_templates": "~/nuclei-templates",
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in (SCOPE_FILES if scopes is None else scopes).items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


@pytest.fixture
def site(tmp_path):
    make_site(tmp_path)
    return load_site("lab", root=tmp_path)


@pytest.fixture
def host_site(tmp_path):
    """A site that also carries scope.hosts: an engagement of it can approve hostnames."""
    make_site(tmp_path, scopes=HOST_SCOPES)
    return load_site("lab", root=tmp_path)


# --- engagement documents ----------------------------------------------------

def base_doc(site) -> dict:
    """A valid engagement document, shaped as spec §8b shows it."""
    return {"id": EID, "site": site.name,
            "approver": {"name": APPROVER[0], "role": APPROVER[1], "email": APPROVER[2]},
            "approved_on": APPROVED,
            "window": {"start": "2026-11-12T09:00:00+05:30", "end": "2026-12-31T19:00:00+05:30"},
            "ranges": ["192.0.2.0/25"], "profiles": ["quick", "standard"],
            "scope_sha256": scope_sha256(site.dir)}


def write_doc(site, doc: dict, eid: str = EID, sign: bool = True) -> Path:
    """Write an engagement file. `sign` stamps on the checksum line `new_engagement` would have
    written, so a hand-written document is refused (or not) for the reason the test means and not
    just for predating checksums; a document that does not validate is written as it came, so load
    can name the field the test broke. Pass sign=False to write an unsigned (or edited) file."""
    doc = dict(doc)
    if sign:
        try:
            doc["checksum"] = doc_checksum(doc, eid, site.name)
        except EngagementError:
            pass
    d = site.dir / "engagements"
    d.mkdir(parents=True, exist_ok=True)
    f = d / f"{eid}.yml"
    f.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return f


def load_doc(site, edits=()) -> Engagement:
    """Write an engagement file (a valid document with these key edits applied) and load it."""
    write_doc(site, edited(base_doc(site), edits))
    return load_engagement(site, EID)


DEL = object()


def apply_edit(doc: dict, path: str, value):
    """Set or (with DEL) remove a dotted key path in a document."""
    *parents, last = path.split(".")
    node = doc
    for key in parents:
        node = node[key]
    if value is DEL:
        node.pop(last, None)
    else:
        node[last] = value


def edited(doc: dict, edits) -> dict:
    for path, value in edits:
        apply_edit(doc, path, value)
    return doc


def new(site, ranges=("192.0.2.0/25",), profiles=("quick", "standard"),
        start=START, end=END, eid=EID, approved_on=APPROVED, approver=APPROVER,
        intensity=None, hosts=(), **d12) -> Path:
    return new_engagement(site, eid, approver[0], approver[1], approver[2], list(ranges),
                          list(profiles), start, end, approved_on, intensity=intensity,
                          hosts=list(hosts), **d12)


# --- the error type ----------------------------------------------------------

def test_engagement_error_is_a_value_error():
    assert issubclass(EngagementError, ValueError)


# --- round trip --------------------------------------------------------------

def test_new_then_load_round_trip(site):
    path = new(site)
    assert path == site.engagements_dir() / f"{EID}.yml" and path.is_file()
    eng = load_engagement(site, EID)
    assert eng.id == EID and eng.site == "lab"
    assert eng.approver_name == APPROVER[0] and eng.approver_role == APPROVER[1]
    assert eng.approver_email == APPROVER[2]
    assert eng.approved_on == APPROVED
    assert eng.start == START and eng.end == END
    assert eng.start.utcoffset() == IST.utcoffset(START)      # the offset survives the file
    assert eng.end.utcoffset() == IST.utcoffset(END)
    assert eng.ranges == ("192.0.2.0/25",) and eng.profiles == ("quick", "standard")
    assert eng.scope_sha256 == scope_sha256(site.dir)
    assert check(eng, site, "192.0.2.16/28", "quick", NOW) == []


def test_new_engagement_writes_the_spec_shape(site):
    path = new(site)
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert doc["id"] == EID and doc["site"] == "lab"
    assert doc["approver"] == {"name": APPROVER[0], "role": APPROVER[1], "email": APPROVER[2]}
    assert doc["approved_on"] == APPROVED
    assert isinstance(doc["window"], dict)
    assert datetime.fromisoformat(str(doc["window"]["start"])) == START     # carries the offset
    assert datetime.fromisoformat(str(doc["window"]["end"])) == END
    assert doc["ranges"] == ["192.0.2.0/25"] and doc["profiles"] == ["quick", "standard"]
    assert SHA.fullmatch(str(doc["scope_sha256"]))


def test_new_engagement_creates_the_engagements_dir(site):
    assert not site.engagements_dir().exists()
    assert new(site).is_file()
    assert site.engagements_dir().is_dir()


# --- load --------------------------------------------------------------------

def test_load_valid(site):
    write_doc(site, base_doc(site))
    eng = load_engagement(site, EID)
    assert eng.id == EID and eng.site == "lab" and eng.approved_on == APPROVED
    assert eng.start == START and eng.end == END
    assert eng.ranges == ("192.0.2.0/25",) and eng.profiles == ("quick", "standard")
    assert eng.scope_sha256 == scope_sha256(site.dir)


def test_engagement_dataclass_is_frozen(site):
    write_doc(site, base_doc(site))
    eng = load_engagement(site, EID)
    assert dataclasses.is_dataclass(eng) and eng.__dataclass_params__.frozen


def test_load_from_the_sites_engagements_dir(site):
    write_doc(site, base_doc(site))
    assert load_engagement(site, EID).id == EID      # site.engagements_dir()/<eid>.yml
    assert (site.engagements_dir() / f"{EID}.yml").is_file()


def test_load_normalises_ranges(site):
    eng = load_doc(site, [("ranges", ["192.0.2.0/255.255.255.128", "192.0.2.128/25"])])
    assert eng.ranges == ("192.0.2.0/25", "192.0.2.128/25")


def test_load_keeps_every_requested_profile(site):
    eng = load_doc(site, [("profiles", ["full", "quick"])])
    assert eng.profiles == ("full", "quick")


def test_load_missing_file(site):
    with pytest.raises(EngagementError, match=r"2026-11-lab\.yml"):
        load_engagement(site, EID)


def test_load_not_a_mapping(site):
    f = write_doc(site, base_doc(site))
    f.write_text("just a string\n", encoding="utf-8")
    with pytest.raises(EngagementError) as exc:
        load_engagement(site, EID)
    assert "2026-11-lab.yml" in str(exc.value)


@pytest.mark.parametrize("eid", ["", "_leading", "-dash", "with space", "up/../down", "x" * 62])
def test_load_rejects_bad_ids(site, eid):
    with pytest.raises(EngagementError):
        load_engagement(site, eid)


BAD_DOCS = [
    ("no-id", [("id", DEL)], r"\bid\b"),
    ("id-mismatch", [("id", "2026-11-other")], r"\bid\b"),
    ("no-site", [("site", DEL)], r"\bsite\b"),
    ("site-mismatch", [("site", "other-site")], r"\bsite\b"),
    ("no-approver", [("approver", DEL)], r"approver"),
    ("approver-not-a-mapping", [("approver", "Ada Ray")], r"approver"),
    ("approver-no-name", [("approver.name", DEL)], r"approver"),
    ("approver-empty-name", [("approver.name", "   ")], r"approver"),
    ("approver-no-role", [("approver.role", DEL)], r"approver"),
    ("approver-empty-role", [("approver.role", "")], r"approver"),
    ("approver-no-email", [("approver.email", DEL)], r"approver"),
    ("approver-empty-email", [("approver.email", "")], r"approver"),
    ("no-approved-on", [("approved_on", DEL)], r"approved_on"),
    ("approved-on-not-a-date", [("approved_on", "last tuesday")], r"approved_on"),
    ("no-window", [("window", DEL)], r"window"),
    ("window-not-a-mapping", [("window", "2026-11-12T09:00:00+05:30")], r"window"),
    ("no-window-start", [("window.start", DEL)], r"window"),
    ("no-window-end", [("window.end", DEL)], r"window"),
    ("naive-window-start", [("window.start", "2026-11-12T09:00:00")], r"window"),
    ("naive-window-end", [("window.end", "2026-12-31T19:00:00")], r"window"),
    ("window-date-only", [("window.start", "2026-11-12")], r"window"),
    ("window-not-iso", [("window.start", "12 November 2026")], r"window"),
    ("window-reversed", [("window", {"start": "2026-12-31T19:00:00+05:30",
                                     "end": "2026-11-12T09:00:00+05:30"})], r"window"),
    ("window-equal", [("window", {"start": "2026-11-12T09:00:00+05:30",
                                  "end": "2026-11-12T09:00:00+05:30"})], r"window"),
    ("no-ranges", [("ranges", DEL)], r"ranges"),
    ("ranges-empty", [("ranges", [])], r"ranges"),
    ("ranges-not-a-list", [("ranges", "192.0.2.0/25")], r"ranges"),
    ("ranges-bad-cidr", [("ranges", ["not-a-range"])], r"ranges"),
    ("ranges-prefix-too-long", [("ranges", ["192.0.2.0/33"])], r"ranges"),
    ("ranges-host-bits", [("ranges", ["192.0.2.5/24"])], r"ranges"),
    ("ranges-ipv6", [("ranges", ["2001:db8::/64"])], r"ranges"),
    ("ranges-blank-entry", [("ranges", [""])], r"ranges"),
    ("no-profiles", [("profiles", DEL)], r"profiles"),
    ("profiles-empty", [("profiles", [])], r"profiles"),
    ("profiles-unknown", [("profiles", ["quick", "deep"])], r"profiles"),
    ("profiles-not-a-list", [("profiles", "quick")], r"profiles"),
    ("no-scope-sha256", [("scope_sha256", DEL)], r"scope_sha256"),
    ("sha256-too-short", [("scope_sha256", "3f1c")], r"scope_sha256"),
    ("sha256-uppercase", [("scope_sha256", "A" * 64)], r"scope_sha256"),
    ("sha256-not-hex", [("scope_sha256", "z" * 64)], r"scope_sha256"),
]


@pytest.mark.parametrize("case, edits, field_re", BAD_DOCS, ids=[c for c, _, _ in BAD_DOCS])
def test_load_refusals_name_the_file_and_the_field(site, case, edits, field_re):
    write_doc(site, edited(base_doc(site), edits))
    with pytest.raises(EngagementError) as exc:
        load_engagement(site, EID)
    msg = str(exc.value)
    assert "2026-11-lab.yml" in msg, (case, msg)         # which file
    assert re.search(field_re, msg), (case, msg)         # which field


# --- check -------------------------------------------------------------------

def test_check_ok(site):
    eng = load_doc(site)
    assert check(eng, site, "192.0.2.16/28", "quick", NOW) == []
    assert check(eng, site, "192.0.2.0/25", "standard", NOW) == []   # a range covers itself


def test_check_window_boundaries_are_inclusive(site):
    eng = load_doc(site)
    assert check(eng, site, "192.0.2.16/28", "quick", START) == []
    assert check(eng, site, "192.0.2.16/28", "quick", END) == []


def test_check_window_before(site):
    eng = load_doc(site)
    problems = check(eng, site, "192.0.2.16/28", "quick", START - timedelta(minutes=1))
    assert len(problems) == 1, problems
    assert "engagement window is" in problems[0] and "now is" in problems[0]
    assert "2026-11-12" in problems[0] and "2026-12-31" in problems[0]


def test_check_window_after(site):
    eng = load_doc(site)
    problems = check(eng, site, "192.0.2.16/28", "quick", END + timedelta(minutes=1))
    assert len(problems) == 1, problems
    assert "engagement window is" in problems[0] and "now is" in problems[0]


def test_check_uncovered_range(site):
    eng = load_doc(site)
    assert check(eng, site, "192.0.2.200/29", "quick", NOW) == [
        f"range 192.0.2.200/29 is not covered by engagement {EID}"]


def test_check_bigger_target_than_engagement_range(site):
    eng = load_doc(site, [("ranges", ["192.0.2.0/24"])])
    assert check(eng, site, "192.0.2.0/23", "quick", NOW) == [
        f"range 192.0.2.0/23 is not covered by engagement {EID}"]


def test_check_target_must_sit_in_one_range(site):
    eng = load_doc(site, [("ranges", ["192.0.2.0/25", "192.0.2.128/25"])])
    assert check(eng, site, "192.0.2.160/27", "quick", NOW) == []   # inside the second range
    assert check(eng, site, "192.0.2.0/24", "quick", NOW) == [
        f"range 192.0.2.0/24 is not covered by engagement {EID}"]   # split across two


def test_check_unlisted_profile(site):
    eng = load_doc(site)
    problems = check(eng, site, "192.0.2.16/28", "full", NOW)
    assert len(problems) == 1, problems
    assert "profile" in problems[0] and "full" in problems[0]


def test_check_edited_scope_file(site):
    eng = load_doc(site)
    assert check(eng, site, "192.0.2.16/28", "quick", NOW) == []
    (site.dir / "scope.fragile").write_text("192.0.2.51/32\n", encoding="utf-8")
    assert check(eng, site, "192.0.2.16/28", "quick", NOW) == [
        f"scope files changed since engagement {EID} was approved; write a new engagement"]


def test_check_of_a_missing_scope_file_is_one_problem(site):
    eng = load_doc(site)
    (site.dir / "scope.fragile").unlink()
    missing = site.dir / "scope.fragile"
    assert check(eng, site, "192.0.2.16/28", "quick", NOW) == [
        f"scope files changed since engagement {EID} was approved ({missing}: not found); "
        "write a new engagement"]


def test_check_uses_the_hash_the_caller_already_read(site):
    """Audit 2: a run hashes the scope files once and checks, records and audits that one value, so
    an edit between the gate and the run folder cannot record a hash that was never compared."""
    eng = load_doc(site)
    approved = scope_sha256(site.dir)
    (site.dir / "scope.fragile").write_text("192.0.2.51/32\n", encoding="utf-8")   # edited on disk
    assert check(eng, site, "192.0.2.16/28", "quick", NOW) != []                   # stale, as above
    # but the caller's own hash, read before the edit, is what the run was approved on
    assert check(eng, site, "192.0.2.16/28", "quick", NOW, current_sha256=approved) == []


def test_check_a_hash_the_caller_read_that_is_not_the_approval_is_a_problem(site):
    eng = load_doc(site)
    (site.dir / "scope.fragile").write_text("192.0.2.51/32\n", encoding="utf-8")
    problems = check(eng, site, "192.0.2.16/28", "quick", NOW,
                     current_sha256=scope_sha256(site.dir))
    assert problems == [f"scope files changed since engagement {EID} was approved; "
                        "write a new engagement"]


def test_check_reports_every_problem(site):
    eng = load_doc(site)
    (site.dir / "scope.deny").write_text("192.0.2.200/32\n", encoding="utf-8")
    problems = check(eng, site, "192.0.2.200/29", "full", END + timedelta(days=1))
    assert len(problems) == 4, problems          # window, range, profile and hash, all at once
    assert any("window" in p for p in problems)
    assert any("not covered" in p for p in problems)
    assert any("profile" in p for p in problems)
    assert any("scope files changed" in p for p in problems)


# --- new_engagement ----------------------------------------------------------

def test_new_engagement_refuses_overwrite(site):
    assert new(site).is_file()
    with pytest.raises(EngagementError, match=r"exists|overwrite|already|written|present"):
        new(site)
    assert load_engagement(site, EID).scope_sha256 == scope_sha256(site.dir)


def test_new_engagement_refuses_a_range_outside_scope_allow(site):
    with pytest.raises(EngagementError) as exc:
        new(site, ranges=["198.51.100.0/24"])
    msg = str(exc.value)
    assert "198.51.100.0/24" in msg and "scope.allow" in msg, msg


def test_new_engagement_refuses_a_range_with_host_bits(site):
    """ONE-LIST #12, the approval's side: the ranges a client signed are read strictly, so
    `192.0.2.5/24` is a refusal rather than an approval quietly widened to the whole /24 — and
    nothing is written, so no checksum covers a range nobody signed (`engagement._cidrs`)."""
    with pytest.raises(EngagementError) as exc:
        new(site, ranges=["192.0.2.5/24"])
    msg = str(exc.value)
    assert "192.0.2.5/24" in msg and "host bits set" in msg, msg
    assert not (site.dir / "engagements" / f"{EID}.yml").exists()


def test_new_engagement_refuses_a_partly_outside_range_list(site):
    with pytest.raises(EngagementError) as exc:
        new(site, ranges=["192.0.2.0/25", "198.51.100.7/32"])
    msg = str(exc.value)
    assert "198.51.100.7/32" in msg and "scope.allow" in msg, msg


def test_new_engagement_allows_a_range_covering_a_denied_address(tmp_path):
    """An office /24 always contains denied hosts: deny is removed when the run builds its targets,
    so an approval that overlaps it is normal rather than a refusal."""
    make_site(tmp_path, scopes={"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.9/32\n",
                                "scope.fragile": ""})
    lab = load_site("lab", root=tmp_path)
    assert new(lab, ranges=["192.0.2.0/25"]).is_file()
    assert load_engagement(lab, EID).ranges == ("192.0.2.0/25",)


def test_new_engagement_allows_a_fragile_address_in_range(tmp_path):
    make_site(tmp_path, scopes={"scope.allow": "192.0.2.0/24\n", "scope.deny": "",
                                "scope.fragile": "192.0.2.50/32\n"})
    lab = load_site("lab", root=tmp_path)
    assert new(lab, ranges=["192.0.2.0/25"]).is_file()


def test_new_engagement_rejects_naive_window_times(site):
    with pytest.raises(EngagementError, match=r"window|offset|naive"):
        new(site, start=START.replace(tzinfo=None))
    with pytest.raises(EngagementError, match=r"window|offset|naive"):
        new(site, end=END.replace(tzinfo=None))
    assert not (site.engagements_dir() / f"{EID}.yml").exists()      # nothing half-written


def test_new_engagement_rejects_start_not_before_end(site):
    with pytest.raises(EngagementError, match=r"window"):
        new(site, start=END, end=END)


@pytest.mark.parametrize("case, kwargs", [
    ("bad-id", {"eid": "_lab"}),
    ("empty-ranges", {"ranges": []}),
    ("bad-range", {"ranges": ["192.0.2.5/24"]}),
    ("unknown-profile", {"profiles": ["quick", "deep"]}),
    ("empty-profiles", {"profiles": []}),
    ("empty-approver-name", {"approver": ("", "CISO", "ada@example.com")}),
    ("empty-approver-role", {"approver": ("Ada Ray", "", "ada@example.com")}),
    ("empty-approver-email", {"approver": ("Ada Ray", "CISO", "")}),
], ids=["bad-id", "empty-ranges", "bad-range", "unknown-profile", "empty-profiles",
        "empty-approver-name", "empty-approver-role", "empty-approver-email"])
def test_new_engagement_validates_like_load(site, case, kwargs):
    with pytest.raises(EngagementError):
        new(site, **kwargs)


# --- intensity and engagement checksum --------------------------------------

def test_new_engagement_without_intensity_omits_the_field(site):
    doc = yaml.safe_load(new(site).read_text(encoding="utf-8"))
    assert "intensity" not in doc
    assert load_engagement(site, EID).intensity is None


def test_new_engagement_writes_and_loads_intensity(site):
    cap = Intensity(40, 8, preset="scale")
    path = new(site, intensity=cap)
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert doc["intensity"] == {"web_rps": 40, "web_concurrency": 8}
    assert load_engagement(site, EID).intensity == cap


def test_load_intensity_from_hand_written_doc(site):
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 30, "web_concurrency": 5})]))
    assert load_engagement(site, EID).intensity == Intensity(30, 5, preset="scale")


def test_engagement_checksum_covers_intensity(site):
    write_doc(site, base_doc(site))
    plain = engagement_checksum(load_engagement(site, EID))
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 40, "web_concurrency": 8})]))
    capped = engagement_checksum(load_engagement(site, EID))
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 80, "web_concurrency": 8})]))
    raised = engagement_checksum(load_engagement(site, EID))
    assert SHA.fullmatch(plain) and SHA.fullmatch(capped) and SHA.fullmatch(raised)
    assert plain != capped != raised and plain != raised


def test_new_engagement_writes_a_checksum_over_the_approval(site):
    doc = yaml.safe_load(new(site).read_text(encoding="utf-8"))
    assert SHA.fullmatch(str(doc["checksum"]))
    assert doc["checksum"] == engagement_checksum(load_engagement(site, EID))


# audit 3: every one of these is an edit to an approved file, made after the approval and without
# writing a new engagement; each must be a refusal, not a widening
EDITED_FIELDS = [("window.end", "2027-06-30T19:00:00+05:30"),
                 ("window.start", "2026-11-01T09:00:00+05:30"),
                 ("ranges", ["192.0.2.0/24"]),
                 ("profiles", ["quick", "standard", "full"]),
                 ("approver.name", "Ada Ray-II"),
                 ("approver.role", "CTO"),
                 ("approver.email", "ada2@example.com"),
                 ("approved_on", date(2026, 11, 1)),
                 ("intensity", {"web_rps": 150, "web_concurrency": 25}),
                 ("scope_sha256", "b" * 64)]


@pytest.mark.parametrize("path, value", EDITED_FIELDS, ids=[p for p, _ in EDITED_FIELDS])
def test_an_edit_to_an_approved_file_is_a_refusal(site, path, value):
    new(site, intensity=Intensity(40, 8, preset="scale"))          # written by the tool, so it carries a checksum
    f = site.dir / "engagements" / f"{EID}.yml"
    doc = yaml.safe_load(f.read_text(encoding="utf-8"))
    apply_edit(doc, path, value)                   # the edit alone: nobody re-hashed it
    write_doc(site, doc, sign=False)
    with pytest.raises(EngagementError, match=r"edited after approval \(or predates checksums\)"):
        load_engagement(site, EID)


def test_an_engagement_written_before_checksums_is_stale_by_default(site):
    f = write_doc(site, base_doc(site), sign=False)
    assert "checksum" not in yaml.safe_load(f.read_text(encoding="utf-8"))
    with pytest.raises(EngagementError, match="predates checksums"):
        load_engagement(site, EID)


def test_a_forged_checksum_line_does_not_save_an_edit(site):
    new(site)
    f = site.dir / "engagements" / f"{EID}.yml"
    doc = yaml.safe_load(f.read_text(encoding="utf-8"))
    doc["window"] = {"start": "2026-11-12T09:00:00+05:30", "end": "2027-12-31T19:00:00+05:30"}
    doc["checksum"] = "0" * 64                     # a hash of nothing in particular
    write_doc(site, doc, sign=False)
    with pytest.raises(EngagementError, match="edited after approval"):
        load_engagement(site, EID)


def test_reformatting_a_file_changes_nothing(site):
    """The checksum covers what the tool read, not the bytes: a re-serialised, re-ordered file that
    says the same thing still loads, so the refusal is about the approval, not the editor's habits."""
    f = new(site, intensity=Intensity(40, 8, preset="scale"))
    doc = yaml.safe_load(f.read_text(encoding="utf-8"))
    f.write_text(yaml.safe_dump(doc, sort_keys=True, default_flow_style=True, width=40),
                 encoding="utf-8")
    assert load_engagement(site, EID).intensity == Intensity(40, 8, preset="scale")


def test_the_checksum_covers_the_approver_and_the_approval_date(site):
    """Audit 3: the file's own hash must bind who approved and when, not just the technical fields."""
    plain = doc_checksum(base_doc(site), EID, site.name)
    for path, value in EDITED_FIELDS:
        if path == "scope_sha256":
            continue                               # already bound by the hash inside the hash
        assert doc_checksum(edited(base_doc(site), [(path, value)]), EID, site.name) != plain, path


def test_the_checksum_normalises_ranges(site):
    """Hashed as used: the host-bit spelling and the netmask spelling of one approved range are the
    same approval, so the checksum cannot be sidestepped by rewriting a range in another form."""
    dotted = doc_checksum(edited(base_doc(site), [("ranges", ["192.0.2.0/255.255.255.128"])]),
                          EID, site.name)
    assert dotted == doc_checksum(base_doc(site), EID, site.name)


def test_the_checksum_is_not_the_scope_hash(site):
    assert doc_checksum(base_doc(site), EID, site.name) != scope_sha256(site.dir)


def test_engagement_checksum_stable_when_intensity_unchanged(site):
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 40, "web_concurrency": 8})]))
    eng = load_engagement(site, EID)
    assert engagement_checksum(eng) == engagement_checksum(eng)


def test_load_rejects_bad_intensity(site):
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 0, "web_concurrency": 8})]))
    with pytest.raises(EngagementError, match="positive integer"):
        load_engagement(site, EID)


def test_engagement_checksum_unchanged_without_tls_parallel_and_covers_it(site):
    # an approval written before tls_parallel existed keeps its checksum; setting it changes it
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 40, "web_concurrency": 8})]))
    eng = load_engagement(site, EID)
    assert eng.intensity == Intensity(40, 8, preset="scale") and eng.intensity.tls_parallel is None
    before = engagement_checksum(eng)
    import dataclasses
    import hashlib
    import json as _json
    payload = {"id": eng.id, "site": eng.site,
               "approver": {"name": eng.approver_name, "role": eng.approver_role,
                            "email": eng.approver_email},
               "approved_on": eng.approved_on.isoformat(),
               "ranges": list(eng.ranges),
               "profiles": list(eng.profiles), "window": {"start": eng.start.isoformat(),
                                                          "end": eng.end.isoformat()},
               "scope_sha256": eng.scope_sha256,
               "intensity": {"web_rps": 40, "web_concurrency": 8}}
    old_rule = hashlib.sha256(_json.dumps(payload, sort_keys=True,
                                          separators=(",", ":")).encode()).hexdigest()
    assert before == old_rule
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 40, "web_concurrency": 8,
                                                           "tls_parallel": 2})]))
    capped = load_engagement(site, EID)
    assert capped.intensity.tls_parallel == 2 and engagement_checksum(capped) != before
    assert dataclasses.replace(capped.intensity, tls_parallel=None) == eng.intensity


def test_new_engagement_writes_tls_parallel_only_when_set(site):
    path = new(site, intensity=Intensity(40, 8, 3, preset="scale"))
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert doc["intensity"] == {"web_rps": 40, "web_concurrency": 8, "tls_parallel": 3}
    assert load_engagement(site, EID).intensity == Intensity(40, 8, 3, preset="scale")


# --- config/profiles.yml: the product's own profile file (AI1) -------------------------------------
# The shipped file is the one a run reads, so it is checked here too: an engagement approves runs
# "under standard", and standard now names the AI services' default ports.

from scanengine.engagement import (  # noqa: E402
    ProfileError, extra_ports, load_profiles, validate_profile)

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"


def write_profiles(tmp_path, text):
    f = tmp_path / "profiles.yml"
    f.write_text(text, encoding="utf-8")
    return f


def load_text(tmp_path, standard_extra):
    """A two-profile file whose standard entry carries exactly these extra_ports, or none."""
    body = {"quick": {"stages": ["discover"], "top_ports": 100, "nuclei": False},
            "standard": {"stages": ["discover"], "top_ports": 1000, "nuclei": True}}
    if standard_extra is not None:
        body["standard"]["extra_ports"] = standard_extra
    return load_profiles(write_profiles(tmp_path, yaml.safe_dump(body)))


def test_the_shipped_profiles_name_the_ai_ports_for_standard_only():
    profiles = load_profiles(CONFIG_DIR / "profiles.yml")
    assert extra_ports(profiles["standard"]) == [11434, 7860, 8188, 6274, 6333]
    assert extra_ports(profiles["quick"]) == [] and extra_ports(profiles["full"]) == []


def test_a_profile_without_extra_ports_loads_as_it_always_did(tmp_path):
    profiles = load_text(tmp_path, None)
    assert "extra_ports" not in profiles["standard"] and extra_ports(profiles["standard"]) == []


def test_extra_ports_is_an_optional_list_of_port_numbers(tmp_path):
    assert extra_ports(load_text(tmp_path, [11434, 7860])["standard"]) == [11434, 7860]
    assert extra_ports(load_text(tmp_path, [])["standard"]) == []


@pytest.mark.parametrize("bad", [{"80": "an int-keyed mapping"}, "80,443", 80, True])
def test_extra_ports_must_be_a_list(tmp_path, bad):
    with pytest.raises(ProfileError) as got:
        load_text(tmp_path, bad)
    assert "profiles.yml: standard: extra_ports: must be a list" in str(got.value)


@pytest.mark.parametrize("bad", [0, -1, 65536, 99999, "80", 80.0, None])
def test_every_extra_port_is_a_port_number(tmp_path, bad):
    with pytest.raises(ProfileError) as got:
        load_text(tmp_path, [11434, bad])
    assert f"profiles.yml: standard: extra_ports: {bad!r} is not a port number" in str(got.value)


def test_extra_ports_may_not_repeat_a_port(tmp_path):
    with pytest.raises(ProfileError) as got:
        load_text(tmp_path, [11434, 7860, 11434])
    assert "port 11434 is listed twice" in str(got.value)


def test_extra_ports_is_capped_at_32_ports(tmp_path):
    with pytest.raises(ProfileError) as got:
        load_text(tmp_path, list(range(1, 34)))
    assert "at most 32 ports, got 33" in str(got.value)
    assert extra_ports(load_text(tmp_path, list(range(1, 33)))["standard"])[-1] == 32


def test_a_bad_profile_file_names_the_file_and_the_profile(tmp_path):
    f = write_profiles(tmp_path, "standard: [discover]\n")
    with pytest.raises(ProfileError) as got:
        load_profiles(f)
    assert str(got.value).startswith("profiles.yml: standard: must be a mapping")
    with pytest.raises(ProfileError) as got:
        load_profiles(tmp_path / "nope.yml")             # an unreadable file is a refusal too
    assert "nope.yml" in str(got.value)
    with pytest.raises(ProfileError) as got:
        load_profiles(write_profiles(tmp_path, "quick: [\n"))     # malformed YAML
    assert "profiles.yml" in str(got.value)


def test_validate_profile_leaves_every_other_key_alone():
    entry = {"stages": ["nonsense"], "top_ports": 99999, "nuclei": "maybe"}
    assert validate_profile("quick", entry) is entry


# --- port_rate: the naabu cap an approval can set, and the hash that binds it (audit 5) --------

def test_new_engagement_writes_and_loads_port_rate(site):
    cap = Intensity(40, 8, None, 120, preset="scale")
    doc = yaml.safe_load(new(site, intensity=cap).read_text(encoding="utf-8"))
    assert doc["intensity"] == {"web_rps": 40, "web_concurrency": 8, "port_rate": 120}
    assert load_engagement(site, EID).intensity == cap


def test_the_checksum_covers_port_rate(site):
    """An approved naabu cap cannot be hand-raised (or lowered) inside an approved file."""
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 40,
                                                           "web_concurrency": 8})]))
    plain = engagement_checksum(load_engagement(site, EID))
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 40, "web_concurrency": 8,
                                                           "port_rate": 120})]))
    capped = engagement_checksum(load_engagement(site, EID))
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 40, "web_concurrency": 8,
                                                           "port_rate": 300})]))
    raised = engagement_checksum(load_engagement(site, EID))
    assert plain != capped != raised and plain != raised


def test_an_approval_without_port_rate_keeps_its_checksum(site):
    """Written before port_rate existed: the same approval, the same hash, no re-approval."""
    import hashlib
    import json as _json
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 40, "web_concurrency": 8})]))
    eng = load_engagement(site, EID)
    assert eng.intensity.port_rate is None
    payload = {"id": eng.id, "site": eng.site,
               "approver": {"name": eng.approver_name, "role": eng.approver_role,
                            "email": eng.approver_email},
               "approved_on": eng.approved_on.isoformat(), "ranges": list(eng.ranges),
               "profiles": list(eng.profiles),
               "window": {"start": eng.start.isoformat(), "end": eng.end.isoformat()},
               "scope_sha256": eng.scope_sha256,
               "intensity": {"web_rps": 40, "web_concurrency": 8}}
    assert engagement_checksum(eng) == hashlib.sha256(
        _json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def test_an_edited_port_rate_cap_is_a_refusal(site):
    new(site, intensity=Intensity(40, 8, None, 200, preset="scale"))     # written by the tool, so it is hashed
    f = site.dir / "engagements" / f"{EID}.yml"
    doc = yaml.safe_load(f.read_text(encoding="utf-8"))
    apply_edit(doc, "intensity.port_rate", 3000)         # the edit alone: nobody re-hashed it
    write_doc(site, doc, sign=False)
    with pytest.raises(EngagementError, match=r"edited after approval \(or predates checksums\)"):
        load_engagement(site, EID)


def test_load_rejects_a_bad_port_rate(site):
    write_doc(site, edited(base_doc(site), [("intensity", {"web_rps": 40, "web_concurrency": 8,
                                                           "port_rate": 0})]))
    with pytest.raises(EngagementError, match="positive integer"):
        load_engagement(site, EID)
# --- hostnames: an engagement approves names as well as ranges -----------------------------------
#
# `host_site` is the same site with one more scope file: scope.hosts holding `*.example.com`. The
# names below are RFC 2606; nothing resolves, so a name is only ever a string these tests compare.

def test_hosts_are_approved_and_read_back(host_site):
    path = new(host_site, hosts=["b.example.com", "A.EXAMPLE.com"])
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert doc["hosts"] == ["a.example.com", "b.example.com"]        # sorted, each one normalised
    assert list(doc).index("hosts") == list(doc).index("ranges") + 1  # written between ranges/profiles
    assert load_engagement(host_site, EID).hosts == ("a.example.com", "b.example.com")


def test_a_host_outside_scope_hosts_is_refused(host_site):
    """An approval cannot name a host the site's own scope.hosts does not allow: a name is narrowed
    by scope.hosts exactly as a range is narrowed by scope.allow."""
    with pytest.raises(EngagementError) as exc:
        new(host_site, hosts=["other.example.net"])
    msg = str(exc.value)
    assert "other.example.net" in msg and "scope.hosts" in msg, msg


def test_a_wildcard_entry_approves_a_subdomain_but_not_the_apex(host_site):
    """Matching is hostscope's, wildcard and all: `*.example.com` approves a subdomain at any
    depth and never the apex it is written over."""
    assert new(host_site, hosts=["app.example.com"]).is_file()
    with pytest.raises(EngagementError) as exc:
        new(host_site, eid="2026-11-apex", hosts=["example.com"])
    msg = str(exc.value)
    assert "example.com" in msg and "scope.hosts" in msg, msg


def test_an_engagement_with_hosts_and_no_ranges_loads(host_site):
    """`ranges: []` is what a name-only approval looks like: no address is approved, and the run
    takes its addresses from the names it resolves at start."""
    path = new(host_site, ranges=[], hosts=["a.example.com"])
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["ranges"] == []
    assert load_engagement(host_site, EID).ranges == ()


def test_an_engagement_with_neither_ranges_nor_hosts_is_refused(host_site):
    """An approval of nothing at all approves nothing: one of the two has to carry a target."""
    with pytest.raises(EngagementError, match=r"at least one of ranges or hosts"):
        new(host_site, ranges=[])


def test_a_hosts_only_document_may_omit_the_ranges_key(host_site):
    """F9: a hand-written hosts-only approval has no `ranges:` line to write, and that is a
    complete approval — what is refused is a document that names nothing to scan, not the
    missing key."""
    doc = edited(base_doc(host_site), [("ranges", DEL)])
    doc["hosts"] = ["a.example.com"]
    write_doc(host_site, doc)                             # signed after the edit
    eng = load_engagement(host_site, EID)
    assert eng.ranges == () and eng.hosts == ("a.example.com",)


def test_a_document_without_either_key_is_refused_by_the_same_sentence(host_site):
    """The no-`ranges`-key shape still has to name something: without hosts it earns today's
    refusal, not a missing-key complaint."""
    write_doc(host_site, edited(base_doc(host_site), [("ranges", DEL)]))
    with pytest.raises(EngagementError, match=r"at least one of ranges or hosts"):
        load_engagement(host_site, EID)


def test_hosts_are_covered_by_the_checksum(host_site):
    """A name added to a written approval is a widening, and a widening is a refusal; the added
    name is itself inside the site's `*.example.com`, so only the hash can be what refuses it."""
    f = new(host_site, hosts=["a.example.com"])
    doc = yaml.safe_load(f.read_text(encoding="utf-8"))
    doc["hosts"] = sorted(doc["hosts"] + ["x.example.com"])
    write_doc(host_site, doc, sign=False)
    with pytest.raises(EngagementError, match=r"was edited after approval"):
        load_engagement(host_site, EID)


def test_an_engagement_without_hosts_hashes_exactly_as_before(site):
    """An approval carrying no hostnames hashes byte-identically to the one written before hosts
    existed, so every engagement already on disk keeps loading."""
    write_doc(site, base_doc(site))
    eng = load_engagement(site, EID)
    import hashlib
    import json as _json
    payload = {"id": eng.id, "site": eng.site,
               "approver": {"name": eng.approver_name, "role": eng.approver_role,
                            "email": eng.approver_email},
               "approved_on": eng.approved_on.isoformat(),
               "ranges": list(eng.ranges),
               "profiles": list(eng.profiles), "window": {"start": eng.start.isoformat(),
                                                          "end": eng.end.isoformat()},
               "scope_sha256": eng.scope_sha256, "intensity": None}
    without_hosts = hashlib.sha256(_json.dumps(payload, sort_keys=True,
                                               separators=(",", ":")).encode()).hexdigest()
    assert eng.hosts == ()
    assert engagement_checksum(eng) == without_hosts


def test_check_a_host_the_engagement_covers_is_ok(host_site):
    new(host_site, ranges=[], hosts=["app.example.com"])
    eng = load_engagement(host_site, EID)
    # no range to check against: the window, the profile and the scope hash still all have to hold
    assert check(eng, host_site, None, "quick", now=NOW, host="APP.example.com") == []


def test_check_a_host_the_engagement_does_not_cover_names_the_engagement(host_site):
    new(host_site, ranges=[], hosts=["app.example.com"])
    eng = load_engagement(host_site, EID)
    # x.example.com is in the site's scope.hosts: it is this approval that does not carry it
    assert check(eng, host_site, None, "quick", now=NOW, host="x.example.com") == [
        f"host x.example.com is not covered by engagement {EID}"]


def test_check_reports_a_host_removed_from_scope_hosts(host_site):
    """scope.hosts is re-read on every check, so a name cut from it after the approval stops being a
    target even while the engagement still carries it. The caller's hash is the approved one: this
    refusal is the name, not the stale file."""
    new(host_site, ranges=[], hosts=["app.example.com"])
    eng = load_engagement(host_site, EID)
    approved = scope_sha256(host_site.dir)
    (host_site.dir / "scope.hosts").write_text("www.example.com\n", encoding="utf-8")
    assert check(eng, host_site, None, "quick", now=NOW, host="app.example.com",
                 current_sha256=approved) == [
        f"host app.example.com is no longer in site {host_site.name}'s scope.hosts"]


# --- SAFE1: an approval binds the profile's stages, not just its name ---------------------------
# `check` compares the profile name against the approval; `stage_problems` is what makes that name
# mean something: a run may narrow its profile's stages, never add one the profile does not list.

def _shipped():
    return load_profiles(CONFIG_DIR / "profiles.yml")


def test_a_stage_outside_quick_is_refused_naming_the_stage_the_profile_and_the_field():
    problems = stage_problems(_shipped(), "quick", ["discover", "versions"])
    assert len(problems) == 1                                  # discover is quick's own
    assert "'versions'" in problems[0] and "'quick'" in problems[0]
    assert "profiles.yml: quick: stages: discover, ports, web, wazuh" in problems[0]


def test_every_stage_outside_the_profile_gets_its_own_line_once():
    problems = stage_problems(_shipped(), "quick", ["versions", "tls", "versions", "smb"])
    assert [re.search(r"stage '(\w+)'", p).group(1) for p in problems] == ["versions", "tls", "smb"]


def test_a_subset_of_the_profile_is_allowed():
    assert stage_problems(_shipped(), "standard", ["ports", "web"]) == []
    assert stage_problems(_shipped(), "quick", ["discover", "ports", "web", "wazuh"]) == []
    assert stage_problems(_shipped(), "full", ["tls"]) == []


def test_a_profile_without_a_stages_list_allows_no_stage(tmp_path):
    """A hand-edited entry with no `stages:` is not an unbounded profile: every stage is refused."""
    profiles = load_profiles(write_profiles(tmp_path, "quick: {top_ports: 100}\n"))
    problems = stage_problems(profiles, "quick", ["discover"])
    assert problems and "profiles.yml: quick: stages: none" in problems[0]
    assert stage_problems(profiles, "nope", ["discover"])     # an unknown profile allows nothing


def test_profile_digest_is_stable_and_changes_with_the_definition():
    """D-23: the digest of one profile entry, independent of key order; any change to its stages,
    ports or nuclei setting changes it."""
    from scanengine.engagement import profile_digest
    a = {"stages": ["discover", "ports"], "top_ports": 100}
    assert profile_digest(a) == profile_digest({"top_ports": 100, "stages": ["discover", "ports"]})
    assert len(profile_digest(a)) == 64
    assert profile_digest(a) != profile_digest({"stages": ["discover", "ports", "versions"], "top_ports": 100})
    assert profile_digest(a) != profile_digest({"stages": ["discover", "ports"], "top_ports": 1000})


# --- D-12: the engagement's `sector` and `frameworks` (plan v2:1156) --------------------------------
# Free-text records for the compliance packs (CMP1, Phase 4): optional, approved and hashed like the
# rest of the file, and an approval that carries neither hashes exactly as it did before they existed.

def test_sector_and_frameworks_are_written_and_read_back(site):
    path = new(site, sector="Banking", frameworks=["SEBI CSCRF", "CERT-In", "SEBI CSCRF"])
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert doc["sector"] == "Banking"
    assert doc["frameworks"] == ["CERT-In", "SEBI CSCRF"]          # sorted, each one once
    eng = load_engagement(site, EID)
    assert eng.sector == "Banking" and eng.frameworks == ("CERT-In", "SEBI CSCRF")


def test_an_engagement_without_them_reads_none_and_keeps_its_checksum(site):
    """Every approval already on disk carries neither key: it loads (its checksum unchanged, which
    test_an_engagement_without_hosts_hashes_exactly_as_before pins byte for byte) and reads empty."""
    write_doc(site, base_doc(site))
    eng = load_engagement(site, EID)
    assert eng.sector is None and eng.frameworks == ()
    assert "sector" not in yaml.safe_load(new(site, eid="2026-11-plain").read_text(encoding="utf-8"))


@pytest.mark.parametrize("key,value", [("sector", "Insurance"), ("frameworks", ["PCI DSS"])])
def test_sector_and_frameworks_are_covered_by_the_checksum(site, key, value):
    f = new(site, sector="Banking", frameworks=["CERT-In"])
    doc = yaml.safe_load(f.read_text(encoding="utf-8"))
    doc[key] = value
    write_doc(site, doc, sign=False)
    with pytest.raises(EngagementError, match=r"was edited after approval"):
        load_engagement(site, EID)


@pytest.mark.parametrize("key,value", [("sector", ""), ("sector", "  "), ("sector", 3),
                                       ("sector", ["Banking"]), ("frameworks", "CERT-In"),
                                       ("frameworks", [""]), ("frameworks", [7]),
                                       ("frameworks", [])])
def test_a_bad_sector_or_frameworks_is_refused_naming_the_field(site, key, value):
    write_doc(site, {**base_doc(site), key: value})
    with pytest.raises(EngagementError, match=key):
        load_engagement(site, EID)


def test_engagement_preset_round_trips_and_only_a_named_preset_changes_the_checksum(site):
    plain = new(site, intensity=Intensity(40, 8, preset="scale"))
    base = engagement_checksum(load_engagement(site, EID))
    plain.unlink()
    new(site, intensity=Intensity(40, 8, preset="today", preset_explicit=True))
    eng = load_engagement(site, EID)
    assert eng.intensity.preset == "today" and eng.intensity.preset_explicit
    assert engagement_checksum(eng) != base


@pytest.mark.parametrize("preset", ["today", "scale"])
@pytest.mark.parametrize("keys", [{}, {"web_rps": 40, "web_concurrency": 8},
                                  {"web_rps": 40, "web_concurrency": 8, "port_rate": 100}])
def test_a_hand_built_intensity_reloads_with_its_own_preset(site, preset, keys):
    """The approval writer must never make an approval louder than the Intensity it was handed."""
    new(site, intensity=Intensity(preset=preset, **keys))
    got = load_engagement(site, EID).intensity          # never raises
    assert got.preset == preset
