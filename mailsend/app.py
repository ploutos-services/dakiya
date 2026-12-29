"""THE DOOR — `mail-send`, every application's one way to send mail.

    POST /v1/send     send one message; the answer carries the record's id
    GET  /v1/health   no identity needed: the store, the environment, which keys are placed

No door reads the record back, and no door writes an inbox or a grant.

WHO MAY CALL is an application whose client certificate the TLS-terminating proxy in front
verified: the proxy writes `<identity header>: CN=<application>@<environment>` and destroys one
the client typed. The header's name is the setting MAIL_SEND_IDENTITY_HEADER (default
X-Client-Identity). Where the proxy must be the only way in, this process listens on a unix
socket in a directory only the proxy's user may enter; on a developer's box, on loopback.

    ./run.sh      MAIL_SEND_UDS behind the proxy, or MAIL_SEND_PORT on a developer's box;
                  run.sh refuses neither, both, and a port in production. Start it there,
                  not with uvicorn directly, which skips those checks.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os

import psycopg2
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from starlette.concurrency import run_in_threadpool

from . import doors, rules, store, trace
from . import send as sending

log = logging.getLogger('mailsend')
app = FastAPI(title='mail-send', version='1',
              description='A mail service: one door every application sends through.')
app.router.route_class = doors.Door       # who may use each door: doors.py
trace.install(app)      # one ID per request, in X-Request-ID and on every log line


def _commit() -> str | None:
    """The public commit this copy was installed from, where whoever installed it wrote it down."""
    try:
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'COMMIT'), encoding='ascii') as f:
            return f.read().strip() or None
    except FileNotFoundError:
        return None


COMMIT = _commit()


class Closed(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Sent(Closed):
    id: int
    gmail_id: str | None
    message_id: str
    sent_to: list[str]
    environment: str
    repeated: bool = False      # only beside a key: true, this letter had gone before and nothing was sent now


class NotSent(Closed):
    sent: bool | None           # null: it may have gone, or is going; the fields below say where to look
    error: str
    id: int | None = None
    message_id: str | None = None
    status: str | None = None   # the record's: `sending` may be asked again, `unsure` needs a person


class Health(Closed):
    status: str
    environment: str | None
    store: str
    keys: dict[str, bool]
    commit: str | None


def _refused(status: int, detail: str) -> JSONResponse:
    return JSONResponse({'sent': False, 'error': detail}, status_code=status)


def _may_have_gone(code: int, x: rules.Unsure | rules.Held, status: str) -> JSONResponse:
    return JSONResponse({'sent': None, 'error': str(x), 'id': x.row_id, 'message_id': x.message_id, 'status': status}, status_code=code)


_REFUSALS = {s: {'model': NotSent} for s in (403, 409, 411, 413, 422, 503)}


@app.post('/v1/send', responses={200: {'model': Sent}, 502: {'model': NotSent}, **_REFUSALS})
async def send(request: Request) -> JSONResponse:
    """SEND ONE MESSAGE for a tenant, from one of its inboxes. The caller may give every field;
    the door fills Reply-To, Date and Message-ID when it does not. Production
    sends exactly what was given; anywhere else no mail leaves the tenant — To and Reply-To are
    the tenant's address, Cc, Bcc and recipient headers go, the subject and the HTML's first
    paragraph say so. Refusals come in a fixed order — who calls (doors.py), the stated size, then the body, then the
    store's answers; from the grant check on, each leaves a `send` row. A letter named by the header Idempotency-Key
    goes at most once: asked again, the answer is what became of it. The send itself is
    synchronous (the store, Google, SMTP), so it runs in the thread pool, never on the event loop."""
    declared = request.headers.get('content-length', '')
    if not declared.isdigit():
        return _refused(411, 'a send states its Content-Length')
    if int(declared) > rules.MAX_BODY_BYTES:
        return _refused(413, f'a send is at most {rules.MAX_BODY_BYTES} bytes; this one states {declared}')
    raw = await request.body()
    if len(raw) > rules.MAX_BODY_BYTES:
        return _refused(413, f'a send is at most {rules.MAX_BODY_BYTES} bytes')
    try:
        body = json.loads(raw)
        ask = rules.ask_from(body)
        ask.key = rules.key_from(request.headers.get('idempotency-key'))
        ask.sha256 = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    except ValueError:
        return _refused(422, 'the body is not JSON')
    except rules.Refused as x:
        return _refused(x.status, x.detail)
    try:
        return JSONResponse(await run_in_threadpool(sending.send, request.state.who, ask, doors.environment()))
    except rules.Refused as x:
        return _refused(x.status, x.detail)
    except rules.GoogleRefused as x:
        return _refused(502, f'Google refused: {x}')
    except rules.MailOutRefused as x:
        return _refused(502, f'the mail-out door refused: {x}')
    except rules.Held as x:
        return _may_have_gone(409, x, x.status)
    except rules.Unsure as x:
        return _may_have_gone(502, x, 'unsure')


@app.get('/v1/health', responses={200: {'model': Health}, 503: {'model': Health}})
def health() -> JSONResponse:
    """No identity and no data: whether the store answers, which environment this deployment says
    it is, and for each inbox's key prefix whether EVERY value its account kind needs is placed
    (two for a Workspace inbox, three for a Gmail one, four for an smtp one, whose three files
    must also open and read) — names and yes/no only, never a value."""
    env = doors.environment()
    keys: dict[str, bool] = {}
    try:
        with store.connect() as conn, conn.cursor() as cur:
            cur.execute('SELECT DISTINCT key_env, account_kind FROM inbox WHERE NOT is_deleted ORDER BY key_env')
            for r in cur.fetchall():
                keys[r['key_env']] = rules.placed(r['account_kind'], r['key_env'], os.environ)
        state = 'ok'
    except (psycopg2.Error, rules.Refused) as x:        # the store's kind of failure; its words stay in the log
        log.warning('health: the store does not answer: %s', x)
        state = f'unreachable: {type(x).__name__}'
    ok = state == 'ok' and env is not None
    return JSONResponse({'status': 'ok' if ok else 'degraded', 'environment': env, 'store': state, 'keys': keys, 'commit': COMMIT},
                        status_code=200 if ok else 503)


doors.check(app)
