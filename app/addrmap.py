"""The dashboard's address map: every address one run found, drawn on its /24 as 16 rows of 16.

One cell per address, so a merged device shows once per address it answered on and every cell
links to the device it belongs to. A cell carries what the dashboard colours it by (the worst
severity naming the device), its three-state agent and whether it is fragile. Only IPv4 is drawn:
a /24 grid has no sense for anything else, and an address we cannot parse is left off rather
than placed somewhere it is not.
"""
import ipaddress

from app import rundata
from app.web_hosts import _agent_state, _devices, _names, _role, _str_list, _text, _worst

BLOCKS_SHOWN = 4         # a dashboard is not the place for a /16: past four blocks, a count


def _cell(rd: rundata.RunData, device: dict, ip: str) -> dict:
    names = _names(device)
    return {"ip": ip, "device": device["id"],
            "label": names[0] if names else (_text(device, "vendor") or _role(device)),
            "worst": _worst(rundata.device_findings(rd, device["id"])),
            "agent": _agent_state(device), "fragile": bool(device.get("fragile"))}


def address_map(rd: rundata.RunData, limit: int = BLOCKS_SHOWN) -> dict:
    """`{"blocks": [...], "more": n}`: each block is one /24 in address order, as `network`,
    `base` (the first three octets and a dot) and 16 `rows` of `{"start", "cells"}`, a cell being
    None where nothing answered. `more` counts the /24s past `limit`."""
    nets: dict[ipaddress.IPv4Network, dict[int, dict]] = {}
    for device in _devices(rd):
        for ip in _str_list(device, "ips"):
            try:
                addr = ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            net = ipaddress.IPv4Network(f"{addr}/24", strict=False)
            nets.setdefault(net, {})[int(addr) & 0xFF] = _cell(rd, device, ip)
    blocks = []
    for net in sorted(nets)[:limit]:
        cells = nets[net]
        blocks.append({"network": str(net), "base": str(net.network_address).rsplit(".", 1)[0] + ".",
                       "rows": [{"start": r, "cells": [cells.get(r + c) for c in range(16)]}
                                for r in range(0, 256, 16)]})
    return {"blocks": blocks, "more": max(len(nets) - limit, 0)}
