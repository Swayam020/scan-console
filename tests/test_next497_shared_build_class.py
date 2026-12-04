"""NEXT 497: a Windows SMB/NTLM string naming a client SKU and a Server SKU in one ("Windows 10 / Server 2019 Build
17763") is a build shared by both, so the display-only class word is the neutral "Windows" (not "Endpoint", not "Server").
A client-only name stays Endpoint, a Server-only name stays Server, and no OS reading stays Endpoint, unchanged.
The Python class_word and the JS classOf twins agree (test_next275_gradual_roles_node.py RED 15), and the neutral word is
a real asset class, so Live's districts, class counts and the class-keyed tables all carry it."""
import re
from pathlib import Path

import pytest

from scanengine import likely_roles

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"


def _dev(smb_os=None, wazuh_os=None):
    return {"smb": None if smb_os is None else {"os": smb_os},
            "wazuh": None if wazuh_os is None else {"os": wazuh_os}}


@pytest.mark.parametrize("os_, want", [
    # the nxc/SMB shared-build strings: Server 2016 (14393), 2019 (17763), 2025 (26100)
    ("Windows 10 / Server 2016 Build 14393", "Windows"),
    ("Windows 10 / Server 2019 Build 17763", "Windows"),
    ("Windows 10 / Server 2025 Build 26100", "Windows"),
    ("Windows 11 / Server 2025 Build 26100 x64", "Windows"),
    ("wInDoWs 10 / sErVeR 2019 BuIlD 17763", "Windows"),
    # client only: 19041 is a real Windows 10 build, with no Server name
    ("Windows 10 Pro 19041", "Endpoint"),
    ("Windows 11 Pro", "Endpoint"),
    ("Windows 7 Professional", "Endpoint"),
    ("Windows 8.1", "Endpoint"),
    # Server only
    ("Windows Server 2016", "Server"),
    ("Windows Server 2019 Standard 17763", "Server"),
    ("Windows Server 2022", "Server"),
    # no reading at all, unchanged
    ("", "Endpoint"),
    (None, "Endpoint"),
    ("Unix", "Endpoint"),
    # the long s (U+017F) is not folded to "s" by the ASCII rules, and JS /server/i does not fold it either
    ("ſerver 2019", "Endpoint"),
    ("Windows 10 / ſerver 2019", "Endpoint"),
])
def test_the_class_word_of_a_shared_windows_build_is_neutral(os_, want):
    assert likely_roles.hint_class_word("windows", os_) == want


@pytest.mark.parametrize("smb_os, wazuh_os, want", [
    ("Windows 10 / Server 2019 Build 17763", None, "Windows"),
    (None, "Windows 10 / Server 2019 Build 17763", "Windows"),
    ("Windows 10 / Server 2019 Build 17763", "Windows Server 2019 Standard", "Windows"),
    ("Windows 10 Pro", "Windows Server 2022", "Windows"),
    ("Windows Server 2022", "Windows 10 Pro", "Windows"),
    ("Windows 10 Pro", None, "Endpoint"),
    (None, "Windows Server 2022", "Server"),
])
def test_both_os_readings_are_read_together(smb_os, wazuh_os, want):
    assert likely_roles.class_word("windows", _dev(smb_os, wazuh_os)) == want


def test_other_roles_keep_their_class_word():
    assert likely_roles.hint_class_word("linux", "Windows 10 / Server 2019 Build 17763") == "Server"
    assert likely_roles.hint_class_word("kiosk", "Windows 10 / Server 2019 Build 17763") is None


def _asset_classes() -> dict:
    """feed.js ASSET_CLASSES as {id: one}, in source order."""
    text = (UI / "feed.js").read_text()
    block = text[text.index("export const ASSET_CLASSES"):]
    block = block[:block.index("];") + 2]
    return dict(re.findall(r"id: '([^']+)'[^}]*?one: '([^']*)'", block))


def test_python_class_words_are_the_asset_class_words():
    """CLASS_WORD is the Python twin of ASSET_CLASSES' `one` column for every class class_word can return (internet and
    unknown are never a role's class word), so a shared build's word cannot drift."""
    classes = _asset_classes()
    assert set(likely_roles.CLASS_WORD) <= set(classes) - {"internet", "unknown"}
    assert all(one == classes[cls] for cls, one in likely_roles.CLASS_WORD.items())


@pytest.mark.parametrize("rel, marker, end", [
    ("icons.js", "export const ICON = {", "\n};"),
    ("model.js", "export const CLASS_SHAPE = {", "};"),
    ("dash/flow-2d/main.js", "const PHONE = {", "};"),
    ("dash/flow-2d/main.js", "const SHORT = {", "};"),
    ("dash/flow-2d/main.js", "const BANK_NAMES = {", "};"),
])
def test_every_asset_class_has_an_entry_in_each_class_keyed_table(rel, marker, end):
    """Every class ASSET_CLASSES names has its icon, map shape and flow-bank word (no class falls back to blank)."""
    ids = set(_asset_classes())
    text = (UI / rel).read_text()
    block = text[text.index(marker):]
    block = block[:block.index(end) + len(end)]
    keys = set(re.findall(r"([A-Za-z0-9_-]+)\s*:", block))
    assert ids <= keys, (rel, marker, sorted(ids - keys))


def test_every_asset_class_has_an_empty_state_bank():
    """empty.js mirrors the banks before the first scan, so the neutral class is there too."""
    ids = set(_asset_classes())
    text = (UI / "empty.js").read_text()
    block = text[text.index("const BANKS = ["):]
    block = block[:block.index("];") + 2]
    assert ids <= set(re.findall(r"\[\s*'([^']+)'", block))