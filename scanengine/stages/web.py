"""web: nuclei detection-only templates on the web services versions found.
httpx in front of nuclei arrives in M5; the guard enforces tags, rate and no callbacks."""
import json

from scanengine.parsers import parse_nuclei
from scanengine.scope import ip_key
from scanengine.stages import StageContext, StageResult

WEB_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8443, 8888}
NUCLEI_DIRS = ("http/technologies", "http/exposed-panels", "http/exposures",
               "http/misconfiguration", "ssl")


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


def run(ctx: StageContext) -> StageResult:
    if not ctx.profile.get("nuclei", False):
        return StageResult("skipped", reason="this profile does not run nuclei")
    versions = json.loads((ctx.run_dir / "versions.json").read_text())
    # fragile hosts get discovery and port listing only, never a web probe
    urls = web_urls({ip: v for ip, v in versions.items() if not ctx.scope.is_fragile(ip)})
    if not urls:
        return StageResult("done", counts={"urls": 0, "findings": 0})
    args = [a for url in urls for a in ("-u", url)]
    for d in NUCLEI_DIRS:
        args += ["-t", d]
    args += ["-jle", "nuclei.jsonl", "-stats", "-si", "30", "-nc"]
    rc = ctx.guard.call("nuclei", args, "web.log")
    if rc != 0:
        return StageResult("failed", reason=f"nuclei exited {rc}")
    return StageResult("done", counts={"urls": len(urls),
                                       "findings": len(parse_nuclei(ctx.run_dir / "nuclei.jsonl"))})
