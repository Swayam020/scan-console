"""NEXT 343 T6 (FRAGILE-TIERS-1N, spec v6 §2.2-2.4; amendment v6.1 §D; r1 pen rulings 2 Dec): which of the guard's
run-list tier templates one fragile device gets. "The stage may only narrow it" (v6 §2.3): `select` returns a subset of
the entries it is given, never anything else, and the guard still checks every `-t` against its own run list, its own
plan and the same rule, and re-hashes it (T7b, §D.3).

Pure: it imports scanengine.tiers alone (a static test pins it); no file, socket, process, clock or randomness. Only the
guard or the fragile stage may import it (stages/fragile.py, T8; a static test pins it). It never imports tierfilter
(T12): it reads any object with the §D TierTemplate attributes (path, sha256, template_id, severity, tags, vendor,
product, kev).

select(entries, *, tier, maker, product_ids, earned) -> tuple of batches, each a tuple of at most BATCH (10) entries.
`earned` (required, T6 r2): the class that earned the device's tier, passed to entry_allowed unchanged (the guard's own
judgement, never the stage's guess: T7a/T7b).
- Which entries: exactly those tiers.entry_allowed allows (the one shared rule; tiers.py holds it and the tables, r1
  ruling 1). select has no matching rule of its own: it reads each entry's fields once, asks entry_allowed about that
  one reading, and orders what is allowed.
- Order: the KEV entries first, then the rest (high/critical; infrastructure only), each in input order; one object, or
  one path, is chosen once (the first in that order wins [J]); then cut into batches of BATCH.
- Every entry returned `is` one of the entries given. Any tier but embedded or infrastructure gives nothing.
- Fail closed: `entries` not exactly a tuple or a list, a maker neither None nor exactly a str, or product_ids not
  exactly a tuple, list, frozenset or set of exact strs: nothing at all. An entry entry_allowed refuses, or whose fields
  cannot be read, is dropped. Never raises once called (any internal error gives nothing); a call without the required
  `earned` keyword is a TypeError at the call, by design.
- [J] The pattern ids are cut to those the product table names before the per-entry calls (an unknown id counts for
  nothing in entry_allowed too), so a long id list costs once per device, not once per entry."""
from scanengine.tiers import (DEEP_SEVERITIES, EMBEDDED, INFRASTRUCTURE, MAKER_VENDORS, PRODUCTS, SEVERITIES,
                              TEMPLATE_FIELDS, TEMPLATE_TIERS, TemplateEntry, entry_allowed)

TIERS = TEMPLATE_TIERS
BATCH = 10                                          # v6 §2.4: at most 10 templates per tier nuclei call
_ID_TYPES = (tuple, list, frozenset, set)
__all__ = ("BATCH", "DEEP_SEVERITIES", "EMBEDDED", "INFRASTRUCTURE", "MAKER_VENDORS", "PRODUCTS", "SEVERITIES", "TIERS",
           "entry_allowed", "select")


def _select(entries, tier, maker, product_ids, earned):
    if type(entries) not in (tuple, list):
        return ()
    if type(tier) is not str or tier not in TIERS:
        return ()
    if maker is not None and type(maker) is not str:
        return ()
    if type(product_ids) not in _ID_TYPES or any(type(pid) is not str for pid in product_ids):
        return ()
    ids = frozenset(pid for pid in product_ids if pid in PRODUCTS)
    first, then = [], []
    for entry in entries:
        try:
            reading = TemplateEntry(*(getattr(entry, name) for name in TEMPLATE_FIELDS))
        except Exception:  # broad: one unreadable entry (any internal error) is dropped, never the whole tier
            continue                                # fail closed: an entry that cannot be read is dropped
        if entry_allowed(reading, tier, maker, ids, earned=earned) is True:
            (first if reading.kev is True else then).append((entry, reading.path))
    chosen, seen_ids, seen_paths = [], set(), set()
    for entry, path in first + then:
        if id(entry) in seen_ids or path in seen_paths:
            continue
        seen_ids.add(id(entry))
        seen_paths.add(path)
        chosen.append(entry)
    return tuple(tuple(chosen[i:i + BATCH]) for i in range(0, len(chosen), BATCH))


def select(entries, *, tier, maker, product_ids, earned) -> tuple:
    """The batches of tier templates one device gets (module doc). Never raises: anything it cannot read gives ()."""
    try:
        return _select(entries, tier, maker, product_ids, earned)
    except Exception:  # broad: never raises: an unreadable selection gives no templates
        return ()
