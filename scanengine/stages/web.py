"""web: httpx confirms which candidate URLs really serve HTTP(S), then nuclei detection-only
templates run on those alone (the guard enforces tags, rate and no callbacks).

Candidates come from versions.json when the versions stage ran (service names and ssl-cert tell
http from https), else from ports.json by port number, so the quick profile (no versions stage)
still gets httpx. Without httpx, nuclei runs on the candidates as in M1. Fragile hosts get no
web probe of any kind.
"""
import json

from scanengine.parsers import jsonl, parse_httpx, parse_nuclei
from scanengine.scope import ip_key
from scanengine.stages import StageContext, StageResult, unusable_reason, usable

WEB_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8443, 8888}
TLS_FIRST_PORTS = {443, 8443}          # by number alone: try https, then plain http
NUCLEI_DIRS = ("http/technologies", "http/exposed-panels", "http/exposures",
               "http/misconfiguration", "ssl")
HTTPX_FLAGS = ("-json", "-silent", "-nc", "-title", "-tech-detect", "-status-code", "-tls-grab",
               "-web-server")


def web_urls(versions: dict) -> list[str]:
    urls = []
    for ip in sorted(versions, key=ip_key):
        for p in versions[ip]["ports"]:
            svc, scripts = p["service"], p["scripts"]
            if p["port"] == 5357 or not ("http" in svc or "http-title" in scripts or p["port"] in WEB_PORTS):
                continue
            tls = "ssl-cert" in scripts or "https" in svc or svc.startswith("ssl")
            urls.append(f"{'https' if tls else 'http'}://{ip}:{p['port']}")
    return urls


def port_urls(ports: dict) -> list[str]:
    """Candidates by port number only (no service names without the versions stage)."""
    urls = []
    for ip in sorted(ports, key=ip_key):
        for p in ports[ip]:
            if p["port"] in WEB_PORTS:
                schemes = ("https", "http") if p["port"] in TLS_FIRST_PORTS else ("http",)
                urls += [f"{s}://{ip}:{p['port']}" for s in schemes]
    return urls


def candidate_urls(versions: dict | None, ports: dict) -> list[str]:
    return web_urls(versions) if versions is not None else port_urls(ports)


def _read(ctx: StageContext, name: str) -> dict | None:
    path = ctx.run_dir / name
    return json.loads(path.read_text()) if path.exists() else None


def run(ctx: StageContext) -> StageResult:
    nuclei = bool(ctx.profile.get("nuclei", False))
    httpx = usable(ctx, "httpx") is not None
    if not httpx and not nuclei:
        return StageResult("skipped", reason=f"{unusable_reason(ctx, 'httpx')}; "
                                             "this profile does not run nuclei")
    # fragile hosts get discovery and port listing only, never a web probe
    keep = lambda table: {ip: v for ip, v in (table or {}).items()  # noqa: E731
                          if not ctx.scope.is_fragile(ip)}
    versions = _read(ctx, "versions.json")
    urls = candidate_urls(keep(versions) if versions is not None else None,
                          keep(_read(ctx, "ports.json")))
    counts: dict = {"urls": len(urls)}
    if httpx and urls:
        args = [a for url in urls for a in ("-u", url)] + [*HTTPX_FLAGS, "-o", "httpx.json"]
        rc = ctx.guard.call("httpx", args, "httpx.log")
        if rc != 0:
            return StageResult("failed", reason=f"httpx exited {rc}")
        asked = set(urls)
        answered = {f"{r['scheme']}://{r['ip']}:{r['port']}"
                    for r in parse_httpx(ctx.run_dir / "httpx.json")}
        urls = [u for u in urls if u in answered & asked]   # nuclei only where httpx got a reply
        counts |= {"confirmed": len(urls), "unparsed": jsonl(ctx.run_dir / "httpx.json")[1]}
    elif httpx:
        counts |= {"confirmed": 0, "unparsed": 0}
    if not nuclei:
        return StageResult("done", counts=counts)
    if not urls:
        return StageResult("done", counts=counts | {"findings": 0})
    args = [a for url in urls for a in ("-u", url)]
    for d in NUCLEI_DIRS:
        args += ["-t", d]
    args += ["-jle", "nuclei.jsonl", "-stats", "-si", "30", "-nc"]
    rc = ctx.guard.call("nuclei", args, "web.log")
    if rc != 0:
        return StageResult("failed", reason=f"nuclei exited {rc}")
    return StageResult("done", counts=counts | {
        "findings": len(parse_nuclei(ctx.run_dir / "nuclei.jsonl"))})
