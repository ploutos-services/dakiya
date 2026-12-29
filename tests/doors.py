#!/usr/bin/env python3
"""EACH DOOR ASKS WHO CALLS BEFORE IT READS THE BODY, and a door the table does not name does not start.

No store, no network: the application is called in this process, and what it reads of a body is counted.

    python tests/doors.py
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
os.environ['MAIL_SEND_ENV'] = 'dev'
os.environ.pop('MAIL_SEND_DSN', None)
from fastapi import FastAPI

from mailsend import doors
from mailsend.app import app

fail = 0


def check(what, got, want):
    global fail
    ok = got == want
    print(f'  {what:<86} {"ok" if ok else "FAIL"}' + ('' if ok else f'\n      want {want!r}\n      got  {got!r}'))
    fail += 0 if ok else 1


def call(method, path, headers=(), body=b''):
    """(status, answer, pieces of the body that were read)"""
    read, sent = [], []

    async def receive():
        read.append(1)
        return {'type': 'http.request', 'body': body, 'more_body': False}

    async def send(m):
        sent.append(m)
    scope = {'type': 'http', 'http_version': '1.1', 'method': method, 'path': path, 'raw_path': path.encode(), 'query_string': b'', 'scheme': 'http',
             'root_path': '', 'headers': [(k.lower().encode(), v.encode()) for k, v in headers], 'client': ('127.0.0.1', 1), 'server': ('x', 80), 'state': {}}
    asyncio.run(app(scope, receive, send))
    text = b''.join(m.get('body', b'') for m in sent)
    try:
        said = json.loads(text)
    except ValueError:
        said = text
    return sent[0]['status'], said, len(read)


ME = ('X-Client-Identity', 'CN=billing@dev')
HUGE = ('Content-Length', str(10**9))
for who, headers in (('nobody', []), ('another environment', [('X-Client-Identity', 'CN=billing@production')]),
                     ('a header that names nobody', [('X-Client-Identity', 'CN=billing')])):
    for how, extra in (('', [('Content-Length', '2')]), (' with a body too large', [HUGE]), (' with no Content-Length', [])):
        status, said, read = call('POST', '/v1/send', [*headers, *extra], b'{}')
        check(f'{who}{how}: 403, and nothing of the body read', (status, said.get('sent') if isinstance(said, dict) else said, read), (403, False, 0))
check('a known caller with a body too large: 413', call('POST', '/v1/send', [ME, HUGE])[0], 413)
check('... with no Content-Length: 411', call('POST', '/v1/send', [ME])[0], 411)
check('... with a body that is not JSON: 422', call('POST', '/v1/send', [ME, ('Content-Length', '1')], b'x')[0], 422)
good = json.dumps({'tenant': 'acme', 'from': 'a@acme.example', 'acting_user': None, 'purpose': 'x', 'to': ['b@x.example'], 'html': 'x'}).encode()
for key in ('short', 'x' * 101, 'has a space in it', 'under_score_is_not_taken', ''):
    status, said, _ = call('POST', '/v1/send', [ME, ('Content-Length', str(len(good))), ('Idempotency-Key', key)], good)
    check(f'a key of the wrong shape ({key[:24]!r}): 422', (status, said['error'][:15]), (422, 'Idempotency-Key'))
check('a caller, a letter, and no store: 503', call('POST', '/v1/send', [ME, ('Content-Length', str(len(good)))], good)[0], 503)
del os.environ['MAIL_SEND_ENV']
check('a deployment that names no environment: 503, before the size', call('POST', '/v1/send', [ME, HUGE])[0], 503)
check('health asks nothing', call('GET', '/v1/health')[0], 503)
check('the contract asks nothing', call('GET', '/openapi.json')[0], 200)
check('a wrong method is the router\'s to answer', call('GET', '/v1/send')[0], 405)

spare = FastAPI()
spare.router.route_class = doors.Door
try:
    spare.get('/v1/spare')(lambda: None)
    check('a door with no line does not start', 'started', 'KeyError')
except KeyError as x:
    check('a door with no line does not start', x.args[0], 'GET /v1/spare')
for what, there in (('a line with no door does not start', FastAPI()), ('nor does a route added beside the table', app)):
    if there is app:
        app.router.add_route('/beside', lambda request: None)
    try:
        doors.check(there)
        check(what, 'started', 'SystemExit')
    except SystemExit:
        check(what, 'SystemExit', 'SystemExit')

print(f'\n{"doors: all hold" if not fail else f"{fail} FAILED"}')
sys.exit(1 if fail else 0)
