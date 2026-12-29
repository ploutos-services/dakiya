-- A LETTER GOES ONCE. A caller may name a letter with a key; asked again with it, the service answers with what became
-- of that letter and hands nothing over.
--   idempotency_key  the caller's, from the header Idempotency-Key; null when none was sent
--   ask_sha256       of the body as it was asked, so that a key is never answered for another letter
--   status 'unsure'  the letter was being handed over and nobody saw how it ended: it may have gone
-- An old copy of the service runs on this store: it names neither column and writes no `unsure`.
SET LOCAL lock_timeout = '10s';     -- behind a long reader every send would wait too: give up, and be run again
ALTER TABLE send ADD COLUMN idempotency_key TEXT, ADD COLUMN ask_sha256 TEXT;
ALTER TABLE send DROP CONSTRAINT send_status_check;
ALTER TABLE send ADD CONSTRAINT send_status_check CHECK (status IN ('sending', 'sent', 'refused', 'failed', 'unsure'));
-- A letter that certainly did not go frees its key.
CREATE UNIQUE INDEX send_key_one ON send (application, tenant, idempotency_key)
    WHERE idempotency_key IS NOT NULL AND status IN ('sending', 'sent', 'unsure');
