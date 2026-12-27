"""Public, read-only copy of the control room, for a hosted demo.

The control room has no login: it is made for one person on one computer. On a public address anybody
could press approve or the kill switch, so this wrapper refuses every request that is not a read and
says on the page what the visitor is looking at. It only serves the files of a finished demo run; the
hosted container holds no agent process and no target.

``PREFLIGHT_OUT=out uvicorn deploy.public_ui:app --host 0.0.0.0 --port 10000``
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from preflight.ui.server import STATIC
from preflight.ui.server import app as control_room

READ_ONLY = "This public demo is read-only. Run Preflight on your own computer to approve or stop a run."
BANNER = (
    '<div role="note" style="padding:8px 20px;background:#7a4b00;color:#fff;font-size:13px">'
    "<b>Recorded demo run, read-only.</b> This is the finished result of an offline run against our own "
    "synthetic target. The AI proposals are a replay of a recording, not a live model, and the approvals "
    "were made by a scripted stand-in, <b>demo-operator</b>. Buttons that decide something are off here."
    "</div>"
)

app = FastAPI(title="Preflight public demo", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def reads_only(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    if request.method not in ("GET", "HEAD"):
        return JSONResponse({"detail": READ_ONLY}, status_code=403)
    return await call_next(request)


@app.api_route("/", methods=["GET", "HEAD"])
def index() -> HTMLResponse:
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    return HTMLResponse(page.replace("<body>", "<body>\n" + BANNER, 1), headers={"Cache-Control": "no-store"})


app.mount("/", control_room)
