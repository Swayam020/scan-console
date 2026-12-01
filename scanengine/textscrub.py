"""One scrub for text a device or a certificate supplies (NEXT 363, moved here by NEXT 353): the report prints it, so invisible and
direction characters never reach a client's page."""
from __future__ import annotations

import re

# C0 and DEL, C1, bidi overrides/isolates and marks, zero-width characters: none prints, and a right-to-left override
# would reorder a cell in the client's PDF. NEXT 385 (363 review nit 2): also the soft hyphen, the Arabic letter mark (a bidi
# mark), the Mongolian vowel separator, the line and paragraph separators, the word joiner and the invisible operators.
CTRL = re.compile("[\x00-\x1f\x7f-\x9f\u00ad\u061c\u180e\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064"
                  "\u2066-\u2069\ufeff]+")


def scrub(value, limit: int | None = None) -> str:
    """One value as report text: the host's own words, unchanged but for invisible and control characters made spaces, cut at
    `limit` characters. Markup is escaped by the template. A non-string is ''."""
    if not isinstance(value, str):
        return ""
    text = CTRL.sub(" ", value).strip()
    return text if limit is None or len(text) <= limit else text[:limit - 1].rstrip() + "…"
