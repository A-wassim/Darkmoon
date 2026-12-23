from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import config
from .routers import admin, auth, cves, darkweb, ransom

app = FastAPI(title="CTI platform", docs_url=None, redoc_url=None, openapi_url=None)
MAX_BODY = 1_000_000  # nothing the website sends comes close
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-cache",
}


@app.middleware("http")
async def guard(request: Request, call_next):
    # CSRF: other sites cannot add this header without a CORS preflight, which is never granted.
    if request.method not in ("GET", "HEAD") and request.headers.get("x-requested-with") != "cti":
        response = JSONResponse({"detail": "Missing X-Requested-With header"}, 403)
    elif "transfer-encoding" in request.headers or int(request.headers.get("content-length") or 0) > MAX_BODY:
        response = JSONResponse({"detail": "Request too large"}, 413)
    else:
        response = await call_next(request)
    response.headers.update(HEADERS)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


for module in (auth, darkweb, cves, ransom, admin):
    app.include_router(module.router)
app.mount("/", StaticFiles(directory=config.FRONTEND_DIR, html=True))
