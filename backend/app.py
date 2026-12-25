"""The server. See README.md for how to run it."""
import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from routers.reckoning_1971_roster import router
from shared import limiter
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

os.umask(0o077)  # the database holds contact details: owner only
MAX_BODY = 256 * 1024

SECRETS = (
    "BDFACTS_1971_ADMIN_TOKEN",
    "BDFACTS_1971_SEAL_SECRET",
    "RECKONING_1971_IDENTITY_HMAC_SECRET",
    "RECKONING_1971_IDENTITY_SALT",
    "ROSTER_1971_HASH_SALT",
)
ROUTES = ("/auth/", "/multilevel-", "/takedown", "/audit-chain/", "/admin/")

weak = [k for k in SECRETS if len((os.getenv(k) or "").strip()) < 32]
if weak:
    raise SystemExit(f"Missing or too short: {', '.join(weak)}. Run: python3 tools/new_env.py")
if "@" not in (os.getenv("RECKONING_1971_DESK_EMAIL") or ""):
    raise SystemExit("Set RECKONING_1971_DESK_EMAIL in .env to an address your editors read.")



class LimitBody:
    """Refuse large requests while they arrive, before anything parses them."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD"):
            return await self.app(scope, receive, send)
        for name, value in scope.get("headers") or ():
            if name.lower() == b"content-length":
                try:
                    if int(value.decode("ascii").strip()) > MAX_BODY:
                        return await JSONResponse({"detail": {"error": "TOO_LARGE"}}, status_code=413)(
                            scope, receive, send
                        )
                except (UnicodeDecodeError, ValueError):
                    pass
                break
        chunks, size = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return None
            size += len(message.get("body", b""))
            if size > MAX_BODY:
                return await JSONResponse({"detail": {"error": "TOO_LARGE"}}, status_code=413)(scope, receive, send)
            chunks.append(message.get("body", b""))
            if not message.get("more_body"):
                break
        body, sent = b"".join(chunks), False

        async def replay():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        return await self.app(scope, replay, send)


app = FastAPI(title="1971 names", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(LimitBody)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
router.routes = [r for r in router.routes if r.path.removeprefix(router.prefix).startswith(ROUTES)]
app.include_router(router)

root_dir = Path(__file__).resolve().parents[1]
places_dir = root_dir / "public" / "data" / "reckoning-1971"
if places_dir.is_dir():
    app.mount("/data/reckoning-1971", StaticFiles(directory=places_dir))

dist = root_dir / "dist"
if dist.is_dir():
    app.mount("/", StaticFiles(directory=dist, html=True))
