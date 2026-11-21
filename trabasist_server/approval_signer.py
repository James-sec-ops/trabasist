"""Signing side of approvals. Needs the owner's passphrase.

Only the approval command and the tests import this module. The MCP server and the
executor must never import it (a test checks this).
"""
import hashlib
import hmac
import os
import unicodedata
from datetime import timedelta

from nacl.signing import SigningKey

from trabasist_server.approval_verify import (
    build_payload, command_sha256, fmt_time, key_fingerprint, parse_time, pin_path, utcnow)
from trabasist_server.db import get_connection, init_db
from trabasist_server.tools.audit import write_audit

SCRYPT_N = 2 ** 18
SCRYPT_R = 8
SCRYPT_P = 1
MIN_PASSPHRASE_CHARS = 16
MAX_FAILED_ATTEMPTS = 5
LOCK_SECONDS = 180


class ApprovalError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class LockedError(ApprovalError):
    def __init__(self, seconds):
        super().__init__("approval:locked", "Locked. Try again in %d seconds." % seconds)
        self.seconds = seconds


class BadPassphraseError(ApprovalError):
    def __init__(self, attempts_left, locked):
        msg = ("Wrong passphrase. Locked for %d seconds." % LOCK_SECONDS if locked
               else "Wrong passphrase. %d attempts left." % attempts_left)
        super().__init__("approval:bad-passphrase", msg)
        self.attempts_left = attempts_left
        self.locked = locked


def _valid_params(n, r, p):
    ok = all(isinstance(v, int) and not isinstance(v, bool) for v in (n, r, p))
    return ok and n & (n - 1) == 0 and 2 ** 10 <= n <= 2 ** 20 and 1 <= r <= 16 and 1 <= p <= 4


def derive_signing_key(passphrase, salt, n, r, p):
    """Passphrase -> scrypt -> Ed25519 signing key. Nothing derived here is ever stored."""
    if not _valid_params(n, r, p):
        raise ApprovalError("approval:bad-params", "Invalid scrypt parameters.")
    pw = unicodedata.normalize("NFKC", passphrase).encode("utf-8")
    seed = hashlib.scrypt(pw, salt=salt, n=n, r=r, p=p, maxmem=256 * n * r * p, dklen=32)
    return SigningKey(seed)


def _audit(summary, *, device="-", request_id=None, decision=None):
    command = "request %s" % request_id if request_id is not None else "-"
    write_audit("approval", device, command, summary, decision=decision)


def _rollback(conn):
    if conn.in_transaction:
        conn.rollback()


def _charge_attempt(conn, now):
    """Count the attempt before the passphrase is checked, so parallel guesses cannot dodge the limit."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("INSERT OR IGNORE INTO approval_lockout (id, failed_count) VALUES (1, 0)")
        row = conn.execute("SELECT failed_count, locked_until FROM approval_lockout "
                           "WHERE id = 1").fetchone()
        if row["locked_until"] and row["locked_until"] > fmt_time(now):
            remaining = int((parse_time(row["locked_until"]) - now).total_seconds())
            raise LockedError(max(1, remaining))
        if row["failed_count"] >= MAX_FAILED_ATTEMPTS:
            raise ApprovalError("approval:busy", "Too many attempts in progress. Try again shortly.")
        conn.execute("UPDATE approval_lockout SET failed_count = failed_count + 1, "
                     "locked_until = NULL WHERE id = 1")
        conn.commit()
    except Exception:
        _rollback(conn)
        raise


def _finish_attempt(conn, ok, now):
    conn.execute("BEGIN IMMEDIATE")
    try:
        if ok:
            conn.execute("UPDATE approval_lockout SET failed_count = 0, locked_until = NULL "
                         "WHERE id = 1")
            result = (MAX_FAILED_ATTEMPTS, False)
        else:
            count = conn.execute("SELECT failed_count FROM approval_lockout "
                                 "WHERE id = 1").fetchone()["failed_count"]
            if count >= MAX_FAILED_ATTEMPTS:
                until = fmt_time(now + timedelta(seconds=LOCK_SECONDS))
                conn.execute("UPDATE approval_lockout SET failed_count = 0, locked_until = ? "
                             "WHERE id = 1", (until,))
                result = (0, True)
            else:
                result = (MAX_FAILED_ATTEMPTS - count, False)
        conn.commit()
        return result
    except Exception:
        _rollback(conn)
        raise


def _authenticate(conn, passphrase, now):
    if not isinstance(passphrase, str):
        raise ApprovalError("approval:bad-input", "The passphrase must be text.")
    key = conn.execute("SELECT * FROM approval_keys WHERE id = 1").fetchone()
    if key is None:
        raise ApprovalError("approval:no-key", "No passphrase is set. Run --set-passphrase first.")
    _charge_attempt(conn, now)
    sk = derive_signing_key(passphrase, bytes.fromhex(key["salt"]),
                            key["scrypt_n"], key["scrypt_r"], key["scrypt_p"])
    ok = hmac.compare_digest(sk.verify_key.encode().hex(), key["public_key"])
    left, locked = _finish_attempt(conn, ok, now)
    if not ok:
        raise BadPassphraseError(left, locked)
    return sk


def _load_pending(conn, request_id, now):
    req = conn.execute("SELECT * FROM approval_requests WHERE id = ?", (request_id,)).fetchone()
    if req is None:
        raise ApprovalError("approval:no-request", "No such request.")
    if req["status"] != "pending":
        raise ApprovalError("approval:not-pending", "The request is %s, not pending." % req["status"])
    if req["expires_at"] <= fmt_time(now):
        raise ApprovalError("approval:expired", "The request has expired.")
    if command_sha256(req["command"]) != req["command_sha256"]:
        raise ApprovalError("approval:tampered", "The stored command does not match its hash.")
    return req


def setup_key(passphrase, *, conn=None, old_passphrase=None, n=SCRYPT_N, now=None):
    """Set or replace the approval passphrase. Replacing needs the old one. Returns the key fingerprint."""
    if not isinstance(passphrase, str) or len(passphrase.strip()) < MIN_PASSPHRASE_CHARS:
        raise ApprovalError("approval:weak-passphrase",
                            "The passphrase must be at least %d characters." % MIN_PASSPHRASE_CHARS)
    if not _valid_params(n, SCRYPT_R, SCRYPT_P):
        raise ApprovalError("approval:bad-params", "Invalid scrypt parameters.")
    now = now or utcnow()
    own = conn is None
    if own:
        init_db()
        conn = get_connection()
    try:
        existing = conn.execute("SELECT 1 FROM approval_keys WHERE id = 1").fetchone()
        if existing:
            if old_passphrase is None:
                raise ApprovalError("approval:old-passphrase-required",
                                    "Changing the passphrase needs the old one.")
            _authenticate(conn, old_passphrase, now)
        salt = os.urandom(16)
        sk = derive_signing_key(passphrase, salt, n, SCRYPT_R, SCRYPT_P)
        public_key = sk.verify_key.encode().hex()
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("INSERT OR REPLACE INTO approval_keys "
                         "(id, public_key, salt, scrypt_n, scrypt_r, scrypt_p) "
                         "VALUES (1, ?, ?, ?, ?, ?)",
                         (public_key, salt.hex(), n, SCRYPT_R, SCRYPT_P))
            conn.execute("UPDATE approval_requests SET status = 'denied' "
                         "WHERE status IN ('pending', 'approved')")
            conn.commit()
        except Exception:
            _rollback(conn)
            raise
        fingerprint = key_fingerprint(public_key)
        path = pin_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(fingerprint, encoding="ascii")
    finally:
        if own:
            conn.close()
    _audit("approval passphrase set" + (" (replaced)" if existing else ""),
           decision="approval-key-set")
    return fingerprint


def sign_request(request_id, passphrase, *, conn=None, now=None):
    """Sign one pending request after checking the passphrase. Returns the approval id."""
    if isinstance(request_id, bool) or not isinstance(request_id, int):
        raise ApprovalError("approval:bad-input", "The request id must be a number.")
    now = now or utcnow()
    own = conn is None
    if own:
        init_db()
        conn = get_connection()
    try:
        req = _load_pending(conn, request_id, now)
        device = req["device"]
        try:
            sk = _authenticate(conn, passphrase, now)
        except LockedError as exc:
            _audit("approval refused: locked (%ds left)" % exc.seconds, device=device,
                   request_id=request_id, decision="approval-locked")
            raise
        except BadPassphraseError as exc:
            _audit("approval refused: wrong passphrase (%s)" % (
                "now locked" if exc.locked else "%d left" % exc.attempts_left),
                device=device, request_id=request_id, decision="approval-bad-passphrase")
            raise
        conn.execute("BEGIN IMMEDIATE")
        try:
            req = _load_pending(conn, request_id, now)
            payload = build_payload(req["id"], req["device"], req["tier"],
                                    req["command_sha256"], req["expires_at"])
            signature = sk.sign(payload.encode("utf-8")).signature.hex()
            cur = conn.execute("INSERT INTO approvals (request_id, payload, signature) "
                               "VALUES (?, ?, ?)", (request_id, payload, signature))
            conn.execute("UPDATE approval_requests SET status = 'approved' "
                         "WHERE id = ? AND status = 'pending'", (request_id,))
            conn.commit()
            approval_id = cur.lastrowid
        except Exception:
            _rollback(conn)
            raise
    finally:
        if own:
            conn.close()
    _audit("approval signed (tier %d)" % req["tier"], device=device, request_id=request_id,
           decision="approval-signed")
    return approval_id
