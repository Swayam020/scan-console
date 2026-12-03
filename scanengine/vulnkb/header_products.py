"""NEXT 461 Fix A: the product and version an HTTP response header already discloses.

httpx is asked for the Server header (``-web-server`` -> ``webserver``) and runs its tech detect
(``-tech-detect`` -> ``tech``, which reads X-Powered-By among others). Both already sit in the run's
httpx.json and on the device record, so this module reads run data only: no probe is added and
nothing new goes on the network (Fix A; the template-tag change is Fix B, not here).

Only a header naming a product this table knows, with a FULL version (major.minor.patch or longer,
e.g. ``PHP/8.4.26``), is returned. A bare product name, a two-part version (``nginx/1.18``,
``Microsoft-IIS/10.0``) and a version that names no one version (``8.4 or later``) give nothing.
An unknown product name is never guessed. The rows a match produces stay banner evidence
(VULN-ACCURACY-29N): possible, "version banner only", never counted and never critical or high.
"""
import re
from dataclasses import dataclass

from scanengine.vulnkb.match_banner import inexact_version

# The marker a finding carries when its version came from a header, not from an nmap service probe.
DISCLOSED_IN = "http-header"

# header product name (lower case) -> NVD CPE vendor:product. Each row cites the NVD CPE its vendor
# names. IIS is absent on purpose: its Server header carries a two-part version
# ("Microsoft-IIS/10.0"), which the full-version rule below never looks up.
HEADER_PRODUCTS = {
    "php": ("php", "php"),                        # cpe:2.3:a:php:php
    "apache": ("apache", "http_server"),          # cpe:2.3:a:apache:http_server (Apache httpd)
    "apache httpd": ("apache", "http_server"),    # nmap's own product string for the same
    "apache http server": ("apache", "http_server"),
    "nginx": ("nginx", "nginx"),                  # cpe:2.3:a:nginx:nginx
    "lighttpd": ("lighttpd", "lighttpd"),         # cpe:2.3:a:lighttpd:lighttpd
}

# "Apache/2.4.52 (Ubuntu)": the first product token, its slash and a version. Only the first token
# is read (the rest of a Server header names other products).
_SERVER = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 ._-]*?)\s*/\s*([0-9][0-9A-Za-z._+-]*)")
# A full version: at least major.minor.patch (461-DESIGN-3D ruling 4).
_FULL_VERSION = re.compile(r"^\d+\.\d+\.\d+[0-9A-Za-z._+-]*$")


@dataclass(frozen=True)
class HeaderProduct:
    name: str
    vendor: str
    product: str
    version: str
    text: str        # the raw header text, so its distro token ("(Ubuntu)") still reads


def product_for_name(name) -> tuple[str, str] | None:
    """(vendor, product) for a product name a header or nmap writes; None unless the table names it."""
    if not isinstance(name, str):
        return None
    return HEADER_PRODUCTS.get(re.sub(r"\s+", " ", name.strip().lower()))


def _entry(name: str, version: str, text: str) -> HeaderProduct | None:
    vp = product_for_name(name)
    if vp is None or not isinstance(version, str):
        return None
    version = version.strip()
    if not _FULL_VERSION.match(version) or inexact_version(version):
        return None
    return HeaderProduct(name=name.strip(), vendor=vp[0], product=vp[1], version=version, text=text)


def header_versions(webserver, tech) -> list[HeaderProduct]:
    """Every (product, full version) the Server header and the tech entries disclose, in that order,
    once per product: the Server header wins when both name the same product and version."""
    out: list[HeaderProduct] = []
    seen: set[tuple[str, str]] = set()
    if isinstance(webserver, str) and webserver:
        m = _SERVER.match(webserver)
        if m is not None:
            entry = _entry(m.group(1), m.group(2), webserver)
            if entry is not None:
                out.append(entry)
                seen.add((entry.vendor, entry.product))
    for item in tech or []:
        if not isinstance(item, str):
            continue
        name, sep, version = item.partition(":")       # httpx tech entries are "Name:version"
        if not sep:
            continue
        entry = _entry(name, version, item)
        if entry is None or (entry.vendor, entry.product) in seen:
            continue
        out.append(entry)
        seen.add((entry.vendor, entry.product))
    return out
