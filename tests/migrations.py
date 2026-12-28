#!/usr/bin/env python3
"""Which migrations a store takes: the package's or the folder MAIL_SEND_MIGRATIONS names, and never another
store's. No database: the store's record is a dictionary here."""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
SAY = """
import sys
sys.path.insert(0, sys.argv[1])
from mailsend import schema_migrate as m
class Cursor:
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def execute(self, q, *a): pass
    def fetchall(self): return [{'version': v, 'sha256': dict((n, s) for n, s, _ in m.on_disk()).get(v, '')} for v in sys.argv[2:]]
class Conn:
    def cursor(self): return Cursor()
    def commit(self): pass
pending, drifted = m.state(Conn())
print('pending', *[v for v, _, _ in pending])
"""
bad = 0


def check(what, want, folder, *record):
    global bad
    env = {**os.environ, 'MAIL_SEND_MIGRATIONS': folder}
    r = subprocess.run([sys.executable, '-c', SAY, ROOT, *record], capture_output=True, text=True, env=env, check=False)
    said = (r.stdout + r.stderr).strip()
    ok = want in said and (r.returncode != 0) == want.startswith('REFUSED')
    bad += not ok
    print(f'  {"ok  " if ok else "FAIL"} {what}' + ('' if ok else f': {said}'))


with tempfile.TemporaryDirectory() as ours, tempfile.TemporaryDirectory() as empty:
    for n in ('0001_ours', '0002_grants'):
        with open(f'{ours}/{n}.sql', 'w', encoding='utf-8') as f:
            f.write('SELECT 1;')
    check("the package's own, where nothing is named", 'pending 0001_schema', '')
    check('the folder that is named', 'pending 0001_ours 0002_grants', ours)
    check('… only what the store does not record', 'pending 0002_grants', ours, '0001_ours')
    check("another store's folder", 'REFUSED', '', '0001_ours', '0002_grants')
    check('an empty folder', 'REFUSED', empty)
sys.exit(1 if bad else 0)
