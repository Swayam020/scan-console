"""The one piece of wording that has to be right wherever a number is printed: a count and its noun.

Kept here, in the engine package, because both halves of the product print counts — the console
pages (app/views.py, which re-exports this as a Jinja filter) and the report (scanengine/report.py,
which registers it as a filter on its own environment) — and a count printed in two places must
agree with its noun in both."""


def plural(n: int, word: str, many: str | None = None) -> str:
    """A count with the noun that agrees with it: `plural(1, "finding")` is "1 finding",
    `plural(2, "finding")` is "2 findings". `many` is for the nouns this one rule cannot build,
    like `plural(2, "address", "addresses")`. Zero is a plural, as it is in speech: a scan that
    found nothing found "0 findings"."""
    return f"{n} {word if n == 1 else (many or f'{word}s')}"
