"""GET /brand/logo: the console theme's logo, served once and cached, instead of a data: URI
repeated in every page (up to 512 KiB of base64 per click). Read-only, no parameters that pick a
file: it serves only the logo of the theme the console is wearing (Console.look), re-checked on
every read by scanengine.site.read_logo (no symlink, size cap, magic bytes matching the extension).

A logo may be an SVG. In an <img> an SVG cannot run script, but this URL could also be opened as a
document, so the response carries a sandboxing Content-Security-Policy and nosniff: opened
directly, an SVG still runs nothing on the console's origin. The printed report does not use this
route; it inlines the logo, because a report has to print with nothing fetched.
"""
import hashlib

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from app.console import LOGO_ROUTE, console
from scanengine.site import read_logo

router = APIRouter()

LOGO_CSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox"


@router.get(LOGO_ROUTE)
def brand_logo(request: Request):
    theme, _brand = console(request).look()
    if theme is None or theme.logo is None:
        raise HTTPException(status_code=404, detail="this console has no logo")
    try:
        data, mime = read_logo(theme.logo)
    except OSError:
        raise HTTPException(status_code=404, detail="this console has no logo")
    etag = '"' + hashlib.sha256(data).hexdigest()[:32] + '"'
    headers = {"Cache-Control": "private, max-age=86400", "ETag": etag,
               "Content-Security-Policy": LOGO_CSP, "X-Content-Type-Options": "nosniff"}
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)
    return Response(content=data, media_type=mime, headers=headers)
