"""L-2DEC-XDIST-ID: fail any run whose collected test ids hold a memory address (" at 0x<hex>", an object's default repr,
e.g. ids=repr over an iterator). Such an id differs between xdist workers, so only the full suite saw it (collection error);
this check stops focused runs too. Loaded by tests/conftest.py; tryfirst, so it sees ids that -k or -m would deselect.
Known limit: an id that varies by hash seed alone (a set's repr) is not caught here; xdist still reports it."""
import re

import pytest

ADDRESS = re.compile(r" at 0x[0-9a-fA-F]+")


def unstable_ids(nodeids):
    return [n for n in nodeids if ADDRESS.search(n)]


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(session, config, items):
    bad = unstable_ids(item.nodeid for item in items)
    if bad:
        raise pytest.UsageError(
            "L-2DEC-XDIST-ID: test id(s) hold a memory address, so xdist workers collect different ids; "
            "give these parameters stable ids (ids=[...] or a function returning text):\n  " + "\n  ".join(bad))
