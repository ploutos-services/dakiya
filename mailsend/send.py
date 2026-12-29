"""ONE SEND, AND ITS RECORD.

`send()` is the only function that hands a message over — to Google for a `workspace` or
`gmail` inbox, to an SMTP submission door for an `smtp` one. Its writes are
transactions of its own: a refusal from the grant check on is recorded `refused` and committed,
and a send is recorded `sending` and committed BEFORE the way out is called, then settled `sent`,
`failed` (nothing left) or `unsure` (it may have) — so a crash leaves a row that says a send was attempted, and never
a mail with no row. A caller's key is held by its row from that first commit, so no two letters leave under one key.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import smtplib
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping

from . import rules, store


def _google(url: str, body: bytes, headers: dict, letter: bool = False) -> dict:
    """One call to Google. GoogleRefused where nothing can have left: every failure of a call that carries no letter,
    and of one that does, an answer of 4xx or a door never reached. Any other failure of a letter goes up as it is."""
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        text = e.read().decode('utf-8', 'replace')
        said = None
        try:
            err = json.loads(text)
            inner = err.get('error')
            said = err.get('error_description') or (inner.get('message') if isinstance(inner, dict) else inner)
        except (ValueError, AttributeError):
            pass
        words = f'{e.code}: {said or text[:300]}'
        if letter and not 400 <= e.code < 500:
            raise rules.Unsure(f'Google answered {words}') from None
        raise rules.GoogleRefused(words) from None
    except urllib.error.URLError as e:
        if letter and not isinstance(e.reason, (ConnectionRefusedError, socket.gaierror, ssl.SSLCertVerificationError)):
            raise
        raise rules.GoogleRefused(f'Google was not reached: {e.reason}') from None
    except (OSError, http.client.HTTPException, ValueError) as e:      # no answer, half of one, or one that is not JSON
        if letter:
            raise
        raise rules.GoogleRefused(f'Google did not answer: {type(e).__name__}: {e}') from None


def gmail_send(cred: rules.Credential, send_as: str, raw: bytes, recipients=None) -> str:
    """Google's way out: a token for the inbox (how, by its account kind), then base64url of the whole
    message, posted as `raw` for user `me`; Gmail's id back. Gmail reads the recipients from
    the headers, so `recipients` is not used."""
    token = _google('https://oauth2.googleapis.com/token',
                    urllib.parse.urlencode(rules.token_request(cred, send_as)).encode(),
                    {'Content-Type': 'application/x-www-form-urlencoded'}).get('access_token')
    if not token:
        raise rules.GoogleRefused('Google answered without a token')
    sent = _google('https://gmail.googleapis.com/gmail/v1/users/me/messages/send',
                   json.dumps({'raw': base64.urlsafe_b64encode(raw).decode()}).encode(),
                   {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}, letter=True)
    return sent['id']


def _letter(s: smtplib.SMTP, raw: bytes) -> str:
    """DATA, and the letter byte for byte: the door's own words for taking it. MailOutRefused where it certainly did not
    take it: no 354, or an answer of 4xx or 5xx to the whole letter. smtplib's own data() does not tell these apart."""
    code, said = s.docmd('DATA')
    if code != 354:
        raise rules.MailOutRefused(f'DATA refused: {code} {said.decode("utf-8", "replace")}')
    quoted = re.sub(rb'(?m)^\.', b'..', raw)
    try:
        s.send(quoted + (b'' if quoted.endswith(b'\r\n') else b'\r\n') + b'.\r\n')
        code, said = s.getreply()
    except (smtplib.SMTPException, OSError, ValueError) as e:
        raise rules.Unsure(f'the mail-out door took the letter and gave no answer: {type(e).__name__}: {e}') from None
    words = f'{code} {said.decode("utf-8", "replace")}'
    if 400 <= code <= 599:
        raise rules.MailOutRefused(f'DATA refused: {words}')
    if code != 250:
        raise rules.Unsure(f'the mail-out door took the letter and answered {words}')
    return said.decode('utf-8', 'replace')


def smtp_send(cred: rules.Credential, send_as: str, raw: bytes, recipients) -> str:
    """An `smtp` inbox's hand-over. STARTTLS (TLS 1.2 or above, the
    door verified against <P>_CA and its name checked against the host of <P>_ADDRESS),
    presenting this service's certificate, no AUTH. MAIL FROM the inbox, RCPT each envelope
    recipient; a refusal at either is RSET and QUIT with nothing handed over. Then the letter. One attempt, no
    retry. The door's 250 to it back — its "queued as …" — whatever becomes of the QUIT after it."""
    host, _, port = cred.values['address'].rpartition(':')
    s = None
    try:
        ctx = ssl.create_default_context(cafile=cred.values['ca'])
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cred.values['cert'], cred.values['key'])
        s = smtplib.SMTP(host, int(port), timeout=60)
        s.ehlo()
        if not s.has_extn('starttls'):
            raise rules.MailOutRefused(f'the mail-out door at {host}:{port} offers no STARTTLS: nothing was handed over')
        s.starttls(context=ctx)
        s.ehlo()
        code, said = s.mail(send_as)
        if code != 250:
            s.rset()
            raise rules.MailOutRefused(f'MAIL FROM:<{send_as}> refused: {code} {said.decode("utf-8", "replace")}')
        for r in recipients:
            code, said = s.rcpt(r)
            if code not in (250, 251):
                s.rset()
                raise rules.MailOutRefused(f'RCPT TO:<{r}> refused: {code} {said.decode("utf-8", "replace")}')
        return _letter(s, raw)
    except (smtplib.SMTPException, OSError, ValueError) as e:   # before the letter; ssl.SSLError is an OSError
        raise rules.MailOutRefused(f'the mail-out door was not reached: {e}') from None
    finally:
        if s is not None:
            try:
                s.quit()
            except (smtplib.SMTPException, OSError):            # the letter's fate is known already
                s.close()


def _again(row: dict, ask: rules.Ask) -> dict:
    """What became of the letter this key holds. Nothing is sent, and nothing is recorded."""
    if row['ask_sha256'] != ask.sha256:
        raise rules.Refused(422, f'Idempotency-Key: this key holds another letter (record {row["id"]}); a new letter takes a new key')
    if row['status'] != 'sent':
        raise rules.Held(row['id'], row['message_id'], row['status'])
    return {'id': row['id'], 'gmail_id': row['gmail_id'], 'message_id': row['message_id'],
            'sent_to': row['sent_to'], 'environment': row['environment'], 'repeated': True}


def send(application: str, ask: rules.Ask, env: str, environ: Mapping[str, str] | None = None,
         deliver=None) -> dict:
    """Send one message for `ask.tenant`, as `application`, and record that it was asked.

    `env` is this deployment's MAIL_SEND_ENV, already read; the caller's identity and the body's
    shape were proved before this is called. The rest of the refusals' order is here: the grant,
    the From inbox, the tenant's address off production, the parts' size, the credential,
    Google or the SMTP server. Raises Refused, GoogleRefused, MailOutRefused or Unsure, and the row says
    so; Held where the ask's key holds a letter whose end is not known, which leaves no row; an error of the store
    itself is not caught here (the caller answers 500)."""
    environ = os.environ if environ is None else environ
    inbox = eff = raw = held = None
    try:
        with store.connect(environ) as conn, conn.cursor() as cur:
            rules.authorise(application, ask.tenant, 'send', store.grants(cur, application))
            held = store.by_key(cur, application, ask.tenant, ask.key) if ask.key else None
            if not held:
                inbox = rules.inbox_for(store.inboxes(cur, ask.tenant), ask.tenant, ask.message.from_address)
                receives = rules.receives_at(env, ask.tenant, None if rules.is_production(env)
                                             else store.receives_at(cur, ask.tenant))
                rules.check_size(ask.message)
                eff = rules.effective(env, inbox, ask.message, receives)
                raw = rules.build_raw(inbox, eff, ask.message)
                cred = rules.key_for(inbox, environ)
    except rules.Refused as x:
        with store.connect(environ) as conn, conn.cursor() as cur:
            store.record(cur, application, ask, env, 'refused', x.detail, inbox, eff, raw)
        raise
    if held:
        return _again(held, ask)
    smtp = inbox.account_kind == 'smtp'
    deliver = deliver or (smtp_send if smtp else gmail_send)
    for _ in range(5):
        try:
            with store.connect(environ) as conn, conn.cursor() as cur:
                row_id = store.record(cur, application, ask, env, 'sending', None, inbox, eff, raw)
            break
        except store.Taken:         # asked twice in one moment. The other's row is committed; if it failed since, the key is free again
            with store.connect(environ) as conn, conn.cursor() as cur:
                held = store.by_key(cur, application, ask.tenant, ask.key)
            if held:
                return _again(held, ask)
    else:
        raise rules.Refused(503, 'Idempotency-Key: others are asking with this key; ask again')
    try:
        said = deliver(cred, inbox.address, raw, eff.recipients)
    except rules.Undelivered as x:
        with store.connect(environ) as conn, conn.cursor() as cur:
            store.settle(cur, row_id, 'failed', error=str(x)[:2000])
        raise
    except Exception as x:          # not known to have stayed here, so not called failed
        words = str(x) if isinstance(x, rules.Unsure) else f'{type(x).__name__}: {x}'
        with store.connect(environ) as conn, conn.cursor() as cur:
            store.settle(cur, row_id, 'unsure', error=words[:2000])
        raise rules.Unsure(words, row_id, eff.message_id) from x
    gmail_id, queue_id = (None, said) if smtp else (said, None)
    with store.connect(environ) as conn, conn.cursor() as cur:
        store.settle(cur, row_id, 'sent', gmail_id=gmail_id, queue_id=queue_id)
    return {'id': row_id, 'gmail_id': gmail_id, 'message_id': eff.message_id,
            'sent_to': eff.recipients, 'environment': env}
