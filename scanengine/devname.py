"""NEXT 397: the one reader of a device's own name, for every label the client text and the console print.

A name is what the device told us (NetBIOS, RDP, a certificate common name). A certificate or banner can also carry a bare
service word ("jgroups" on port 7800); nmap's word for one of the device's own ports is a service, not a device, so it is
skipped: the next name is tried, then the caller falls back to the address (or its role words). Twin: feed.js bestName.
Display only: samehost and the rules read `names` as they always did."""
from __future__ import annotations


def service_words(device: dict) -> frozenset:
    """Lower-cased service words of the device's own ports ("jgroups", "http-proxy"); nmap's "?" guess mark dropped."""
    ports = device.get("ports") if isinstance(device.get("ports"), list) else []
    return frozenset(p["service"].strip().rstrip("?").lower() for p in ports
                     if isinstance(p, dict) and isinstance(p.get("service"), str) and p["service"].strip().rstrip("?"))


def best_name(device: dict) -> str:
    """The first of NetBIOS, RDP, then the certificate names that is text and not a service word of this device; "" if none."""
    n = device.get("names") if isinstance(device.get("names"), dict) else {}
    tls = n.get("tls") if isinstance(n.get("tls"), list) else []
    words = service_words(device)
    for x in (n.get("netbios"), n.get("rdp"), *tls):
        if isinstance(x, str) and x.strip() and x.strip().lower() not in words:
            return x
    return ""
