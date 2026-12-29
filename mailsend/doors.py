"""WHO MAY USE EACH DOOR, in one table, asked before anything of the request's body is read.

A door is a path and its methods as the router declares them. `application` is a caller whose certificate the proxy
verified, for this environment (rules.caller); OPEN asks nothing, and each OPEN line says why. The service does not
start when a door has no line or a line no door. Which tenant an application may send for is asked in send.send():
the tenant is named in the body.
"""
from __future__ import annotations

import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

from . import rules

OPEN = 'open'
DOORS = {
    'POST /v1/send': 'application',
    'GET /v1/health': OPEN,                     # yes and no, names, never a value: a monitor holds no certificate
    'GET /openapi.json': OPEN,                  # the contract, which is public
    'GET /docs': OPEN,                          # the same, drawn
    'GET /docs/oauth2-redirect': OPEN,          # a part of /docs
    'GET /redoc': OPEN,                         # the same, drawn
}


def environment() -> str | None:
    return (os.environ.get('MAIL_SEND_ENV') or '').strip() or None


def _application(request: Request) -> str:
    name = rules.identity_header(os.environ)
    return rules.caller(request.headers.get(name), environment(), name)


ASK = {'application': _application}


class Door(APIRoute):
    """A route that asks its line first. What the line's function answers is `request.state.who`."""

    def __init__(self, path, endpoint, **kw):
        super().__init__(path, endpoint, **kw)
        who, = {DOORS[f'{m} {path}'] for m in self.methods}       # a door with no line raises here
        answer, ask = self.app, ASK.get(who)

        async def asked(scope, receive, send):
            try:
                if ask:
                    request = Request(scope)
                    request.state.who = ask(request)
            except rules.Refused as x:
                await JSONResponse({'sent': False, 'error': x.detail}, status_code=x.status)(scope, receive, send)
                return
            await answer(scope, receive, send)
        self.app = asked


def check(app: FastAPI) -> None:
    """Each door has its line and each line its door, or the service does not start."""
    there = {f'{m} {r.path}' for r in app.routes for m in r.methods - {'HEAD'}}
    if there != DOORS.keys():
        raise SystemExit(f'doors and lines differ (mailsend/doors.py): {sorted(there ^ DOORS.keys())}')
