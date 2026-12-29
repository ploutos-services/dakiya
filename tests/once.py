#!/usr/bin/env python3
"""A LETTER WITH A KEY GOES ONCE, against a real PostgreSQL of this test's own.

    python tests/once.py            exit 0 all hold, 1 a check failed, 2 not measured: no PostgreSQL server programs here
    python tests/once.py --control  the index taken away: two asked in one moment both go, and this must say so

initdb and pg_ctl from PATH or /usr/lib/postgresql/*/bin, a unix socket in a temporary directory, no TCP; initdb refuses root.
What hands a letter over is a stand-in that counts; the doors to Google and SMTP are tests/smtp-drill.py's.
"""
import glob
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import psycopg2
import psycopg2.extras

from mailsend import rules, schema_migrate, send, store

fail = 0
CONTROL = '--control' in sys.argv[1:]
MANY = 16


def check(what, got, want):
    global fail
    ok = got == want
    print(f'  {what:<92} {"ok" if ok else "FAIL"}' + ('' if ok else f'\n      want {want!r}\n      got  {got!r}'))
    fail += 0 if ok else 1


def program(name):
    found = shutil.which(name) or next(iter(sorted(glob.glob(f'/usr/lib/postgresql/*/bin/{name}'), reverse=True)), None)
    if not found:
        print(f'NOT MEASURED: no {name} here')
        sys.exit(2)
    return found


went, lock = [], threading.Lock()


def deliver(end=None, wait=0.0):
    def d(cred, sender, raw, recipients):
        time.sleep(wait)
        if isinstance(end, rules.Undelivered):
            raise end
        with lock:
            went.append(raw)
        if end:
            raise end
        return 'queued as 1'
    return d


def asked(key, d=None, subject='Hello', app='billing', tenant='acme'):
    """What the door would answer, and how many letters went."""
    before = len(went)
    a = rules.Ask(tenant, None, rules.Message(from_address=f'desk@{tenant}.example', to=['a@x.example'], subject=subject, html='<p>x</p>', purpose='test'),
                  key, subject)
    try:
        r = send.send(app, a, 'production', ENV, d or deliver())
        said = ('sent', r['id'], r.get('repeated', False))
    except rules.Held as x:
        said = ('held', x.row_id, x.status)
    except rules.Unsure as x:
        said = ('unsure', x.row_id, x.message_id is not None)
    except rules.Undelivered:
        said = ('failed',)
    except rules.Refused as x:
        said = (x.status, x.detail) if x.status == 503 else (x.status,)
    return said, len(went) - before


def rows(where='true'):
    with store.connect(ENV) as c, c.cursor() as cur:
        cur.execute(f'SELECT id, status, idempotency_key FROM send WHERE {where} ORDER BY id')
        return cur.fetchall()


d = tempfile.mkdtemp(prefix='once-')
pg_ctl = program('pg_ctl')
try:
    subprocess.run([program('initdb'), '-D', f'{d}/data', '-A', 'trust', '-U', 'boot'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([pg_ctl, '-D', f'{d}/data', '-o', f"-k {d} -c listen_addresses=''", '-l', f'{d}/log', '-w', 'start'], check=True, stdout=subprocess.DEVNULL)
    ENV = {'MAIL_SEND_DSN': f'host={d} user=boot dbname=postgres'}
    for t in ('ACME', 'OTHER'):
        ENV |= {f'{t}_ADDRESS': 'localhost:25', f'{t}_CERT': __file__, f'{t}_KEY': __file__, f'{t}_CA': __file__}
    schema_migrate.DIR = os.path.join(os.path.dirname(os.path.abspath(schema_migrate.__file__)), 'migrations')
    conn = psycopg2.connect(ENV['MAIL_SEND_DSN'], cursor_factory=psycopg2.extras.RealDictCursor)
    schema_migrate.apply(conn)
    with conn.cursor() as cur:
        for t in ('acme', 'other'):
            cur.execute("INSERT INTO inbox (tenant, address, account_kind, key_env) VALUES (%s, %s, 'smtp', %s)", [t, f'desk@{t}.example', t.upper()])
            for a in ('billing', 'shop'):
                cur.execute("""INSERT INTO "grant" (application, tenant, verb, asked_by) VALUES (%s, %s, 'send', 'test')""", [a, t])
        if CONTROL:
            cur.execute('DROP INDEX send_key_one')
    conn.commit()

    if not CONTROL:
        said, n = asked('letter-number-0001')
        first = said[1]
        check('a letter with a key goes', (said, n), (('sent', first, False), 1))
        check('asked again, the first answer comes back and nothing goes', asked('letter-number-0001'), (('sent', first, True), 0))
        check('the key with another letter is refused', asked('letter-number-0001', subject='Another'), ((422,), 0))
        check('another application may use the same key', asked('letter-number-0001', app='shop')[1], 1)
        check('... and another tenant of the same application', asked('letter-number-0001', tenant='other')[1], 1)
        check('no key: two letters go, as before', [asked(None)[1], asked(None)[1]], [1, 1])
        check('... and their rows hold no key', {r['idempotency_key'] for r in rows()[-2:]}, {None})

        said, n = asked('letter-number-0002', deliver(rules.MailOutRefused('554 no')))
        check('a letter the door refused is failed', (said, n), (('failed',), 0))
        check('... and its key may try again', asked('letter-number-0002')[1], 1)
        check('a letter refused for its From', asked('letter-number-0003', tenant='nobody')[0], (403,))

        said, n = asked('letter-number-0004', deliver(TimeoutError('timed out')))
        row = said[1]
        check('a letter whose end nobody saw is unsure, and names its record', (said, n), (('unsure', row, True), 1))
        check('... its key is held, and nothing goes', asked('letter-number-0004'), (('held', row, 'unsure'), 0))
        check('... and the record says so', [r['status'] for r in rows(f'id = {row}')], ['unsure'])

        settle, store.settle = store.settle, lambda *a, **k: (_ for _ in ()).throw(psycopg2.OperationalError('the store went'))
        try:
            asked('letter-number-0005')
            check('a store that fails after the letter went is an error', 'answered', 'raised')
        except psycopg2.OperationalError:
            pass
        store.settle = settle
        said, n = asked('letter-number-0005')
        check('... the letter is not sent again', (said[0], said[2], n), ('held', 'sending', 0))

    for wait in (0.0, 0.2):
        key = f'one-moment-{wait}-0001'
        before = len(went)
        with ThreadPoolExecutor(MANY) as pool:
            all_said = [f.result()[0][0] for f in [pool.submit(asked, key, deliver(wait=wait)) for _ in range(MANY)]]
        check(f'{MANY} asked in one moment, a hand-over of {wait} s: one letter goes', len(went) - before, 1)
        check('... and everybody is told of it', set(all_said) <= {'sent', 'held'}, True)
    if not CONTROL:
        before = len(went)
        ends = [deliver(rules.MailOutRefused('451 later'), 0.05) if i % 2 else deliver(wait=0.05) for i in range(MANY)]
        with ThreadPoolExecutor(MANY) as pool:
            list(pool.map(lambda e: asked('refused-and-asked-again', e), ends))
        check('some refused and others asking with the same key: never two', len(went) - before <= 1, True)
finally:
    subprocess.run([pg_ctl, '-D', f'{d}/data', '-m', 'immediate', '-w', 'stop'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    shutil.rmtree(d, ignore_errors=True)

if CONTROL:
    print('control: without the index two letters go, and the test sees it' if len(went) > 2 else f'control: THE TEST SAW NOTHING ({len(went)} letters)')
    sys.exit(0 if len(went) > 2 else 1)
print(f'\n{"once: all hold" if not fail else f"{fail} FAILED"}')
sys.exit(1 if fail else 0)
