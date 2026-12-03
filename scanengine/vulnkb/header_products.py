"""NEXT 461 Fix A: the product and version a web server's response already discloses.

httpx is asked for the Server header (``-web-server`` -> ``webserver``) and runs its tech detect
(``-tech-detect`` -> ``tech``). Both already sit in the run's httpx.json and on the device record, so
this module reads run data only: no probe is added and nothing new goes on the network (Fix A; the
template-tag change is Fix B, not here). The tech detect also reads what a served page says about
itself (a generator meta tag, a script's path), not only response headers, so the plain words the
report and the console use say "the web server's response", never "a header" (461-R1-3D MINOR-5).

Only a product this table knows, with a FULL version (major.minor.patch or longer, e.g.
``PHP/8.4.26``), is returned. A bare product name, a two-part version (``nginx/1.18``,
``Microsoft-IIS/10.0``) and a token that names no one version (``8.4.26 or later``) give nothing.
An unknown product name is never guessed. The rows a match produces stay banner evidence
(VULN-ACCURACY-29N): possible, "version banner only", never counted and never critical or high.
"""
import re
from dataclasses import dataclass

from scanengine.vulnkb.match_banner import inexact_version

# The marker a finding carries when its version came from a response header or the served page.
DISCLOSED_IN = "http-header"

# header product name (lower case) -> the NVD CPE vendor:product pairs a version under that name is
# filed under; each pair cites the NVD CPE its vendor names. Three products have a second real name
# in the KB (461-R1-3D MINOR-3 and r1 MINOR-1, read off /data/agentic/vulnkb/current.sqlite at
# 3 Dec): nginx is mostly f5:nginx (703 cpe matches, 41 distinct CVEs) with a few nginx:nginx (2)
# and, from 2024 on, f5:nginx_open_source (72 rows, 39 distinct CVEs, none of them also under the
# other two names); PHP has php:php (16,894) plus php_group:php (4, old PHP releases). All five
# pairs are looked up, so no set is missed. The other vendors that share the http_server product
# name (ibm, oracle, hp, ...) are different products, not Apache httpd, so an "Apache" response is
# never mapped to them. IIS is absent on purpose: its Server header carries a two-part version
# ("Microsoft-IIS/10.0"), which the full-version rule below never looks up.
HEADER_PRODUCTS = {
    "php": (("php", "php"), ("php_group", "php")),   # cpe:2.3:a:php:php and cpe:2.3:a:php_group:php
    "apache": (("apache", "http_server"),),          # cpe:2.3:a:apache:http_server (Apache httpd)
    "apache httpd": (("apache", "http_server"),),    # nmap's own product string for the same
    "apache http server": (("apache", "http_server"),),
    # cpe:2.3:a:nginx:nginx, cpe:2.3:a:f5:nginx and cpe:2.3:a:f5:nginx_open_source
    "nginx": (("nginx", "nginx"), ("f5", "nginx"), ("f5", "nginx_open_source")),
    "lighttpd": (("lighttpd", "lighttpd"),),         # cpe:2.3:a:lighttpd:lighttpd
}

# "Name/1.2.3" tokens anywhere in a Server header. A Server value may name several products
# ("Apache/2.4.6 (CentOS) PHP/5.4.16 OpenSSL/1.0.2k-fips"): every token is read (461-R1-3D MINOR-4).
_SERVER_TOKEN = re.compile(r"([A-Za-z][A-Za-z0-9 ._-]*?)\s*/\s*([0-9][0-9A-Za-z._+-]*)")
# A token whose own version is qualified by a range word is no one version ("8.4.26 or later").
_TAIL_RANGE = re.compile(r"\s+(?:or|and)\s+(?:later|earlier|older|newer|higher|lower|above|below|"
                         r"before|after)\b", re.IGNORECASE)
# A full version: at least major.minor.patch (461-DESIGN-3D ruling 4).
_FULL_VERSION = re.compile(r"^\d+\.\d+\.\d+[0-9A-Za-z._+-]*$")
_LABEL_MAX = 60                                       # the product text a client reads, bounded


@dataclass(frozen=True)
class HeaderProduct:
    name: str
    vendor: str
    product: str
    version: str
    banner: str          # the banner layer's text: the whole Server header (so a distro token in it
                         # still shows), or the tech entry for a tech match
    disclosed_as: str    # what the row says it saw, e.g. "PHP 8.4.26" (client-read, bounded)


def product_for_name(name) -> tuple[tuple[str, str], ...] | None:
    """The NVD (vendor, product) pairs a product name a header or nmap writes is filed under; None
    unless the table names it."""
    if not isinstance(name, str):
        return None
    return HEADER_PRODUCTS.get(re.sub(r"\s+", " ", name.strip().lower()))


def _entries(name: str, version: str, banner: str) -> list[HeaderProduct]:
    pairs = product_for_name(name)
    if pairs is None or not isinstance(version, str):
        return []
    version = version.strip()
    if not _FULL_VERSION.match(version) or inexact_version(version):
        return []
    label = f"{name.strip()} {version}"[:_LABEL_MAX]
    return [HeaderProduct(name=name.strip(), vendor=vendor, product=product, version=version,
                          banner=banner, disclosed_as=label) for vendor, product in pairs]


def header_versions(webserver, tech) -> list[HeaderProduct]:
    """Every (product, full version) the Server header and the tech entries disclose, in that order,
    once per (vendor, product): the Server header wins when both name the same product."""
    out: list[HeaderProduct] = []
    seen: set[tuple[str, str]] = set()

    def add(entries: list[HeaderProduct]) -> None:
        for entry in entries:
            if (entry.vendor, entry.product) in seen:
                continue
            seen.add((entry.vendor, entry.product))
            out.append(entry)

    if isinstance(webserver, str) and webserver:
        for m in _SERVER_TOKEN.finditer(webserver):
            if _TAIL_RANGE.match(webserver[m.end():]):
                continue                 # "PHP/8.4.26 or later": no one version (461-R1-3D NIT-1)
            add(_entries(m.group(1), m.group(2), webserver))
    for item in tech or []:
        if not isinstance(item, str):
            continue
        name, sep, version = item.partition(":")       # httpx tech entries are "Name:version"
        if not sep:
            continue
        add(_entries(name, version, item))
    return out
