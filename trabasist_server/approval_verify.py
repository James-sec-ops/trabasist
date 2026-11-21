"""Verify side of approvals: public key only. It can check an approval but never create one.

The server and the executor may import this module. The module that signs approvals
is separate and must never be imported by the server (a test checks this).
"""
import hashlib
import hmac
import json
import os
from collections import namedtuple
from datetime import datetime, timezone
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from trabasist_server.db import get_connection, init_db
from trabasist_server.tools.audit import write_audit

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
PAYLOAD_VERSION = 1
APPROVAL_TTL_SECONDS = 300

Verdict = namedtuple("Verdict", "ok code reason")


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def fmt_time(moment):
    return moment.strftime(TIME_FORMAT)


def parse_time(text):
    return datetime.strptime(text, TIME_FORMAT)


def command_sha256(command):
    return hashlib.sha256(str(command).encode("utf-8")).hexdigest()


def pin_path():
    env = os.environ.get("TRABASIST_APPROVAL_PIN")
    return Path(env) if env else Path.home() / ".trabasist" / "approval_key.sha256"


def key_fingerprint(public_key_hex):
    return hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()


def build_payload(request_id, device, tier, command_sha, expires_at):
    """The exact text that gets signed. Binds request, device, tier, command and expiry."""
    return json.dumps(
        {"v": PAYLOAD_VERSION, "request_id": request_id, "device": device, "tier": tier,
         "command_sha256": command_sha, "expires_at": expires_at},
        sort_keys=True, separators=(",", ":"))


def _refuse(code, reason):
    return Verdict(False, code, reason)


def _bad_input(request_id, device, tier, command):
    if isinstance(request_id, bool) or not isinstance(request_id, int):
        return True
    if isinstance(tier, bool) or not isinstance(tier, int) or tier not in (2, 3):
        return True
    return not isinstance(device, str) or not isinstance(command, str)


def _check(conn, request_id, device, tier, command, now):
    key = conn.execute("SELECT public_key FROM approval_keys WHERE id = 1").fetchone()
    if key is None:
        return _refuse("approval:no-key", "No approval passphrase has been set up.")
    public_key = key["public_key"]
    try:
        pinned = pin_path().read_text(encoding="ascii").strip()
    except OSError:
        return _refuse("approval:pin-missing", "The public key pin file is missing.")
    if not hmac.compare_digest(pinned, key_fingerprint(public_key)):
        return _refuse("approval:pin-mismatch", "The approval key does not match its pin.")
    req = conn.execute("SELECT * FROM approval_requests WHERE id = ?", (request_id,)).fetchone()
    if req is None:
        return _refuse("approval:no-request", "No such approval request.")
    if req["status"] == "used":
        return _refuse("approval:used", "This approval was already used.")
    if req["status"] != "approved":
        return _refuse("approval:no-approval", "The request is %s, not approved." % req["status"])
    appr = conn.execute("SELECT * FROM approvals WHERE request_id = ?", (request_id,)).fetchone()
    if appr is None:
        return _refuse("approval:no-approval", "There is no approval for this request.")
    if appr["used_at"] is not None:
        return _refuse("approval:used", "This approval was already used.")
    if req["expires_at"] <= fmt_time(now):
        return _refuse("approval:expired", "The approval has expired.")
    if device != req["device"]:
        return _refuse("approval:device-mismatch", "The approval is for a different device.")
    if tier != req["tier"]:
        return _refuse("approval:tier-mismatch", "The approval is for a different tier.")
    if command_sha256(command) != req["command_sha256"]:
        return _refuse("approval:command-mismatch", "The approval is for a different command.")
    if command_sha256(req["command"]) != req["command_sha256"]:
        return _refuse("approval:tampered", "The stored command does not match its hash.")
    expected = build_payload(req["id"], req["device"], req["tier"],
                             req["command_sha256"], req["expires_at"])
    if appr["payload"] != expected:
        return _refuse("approval:tampered", "The approval payload does not match the request.")
    try:
        VerifyKey(bytes.fromhex(public_key)).verify(expected.encode("utf-8"),
                                                    bytes.fromhex(appr["signature"]))
    except (BadSignatureError, ValueError):
        return _refuse("approval:bad-signature", "The approval signature is not valid.")
    return Verdict(True, "approval:ok", "Approved by the owner.")


def _verify_inner(request_id, device, tier, command, *, conn=None, now=None, consume=True):
    """Check one approval and, if it is good, mark it used. Never raises; refuses on any doubt."""
    if _bad_input(request_id, device, tier, command):
        return _refuse("approval:bad-input", "Invalid approval check input.")
    now = now or utcnow()
    own = conn is None
    if own:
        init_db()
        conn = get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        verdict = _check(conn, request_id, device, tier, command, now)
        if not (verdict.ok and consume):
            conn.rollback()
            return verdict
        used = conn.execute("UPDATE approvals SET used_at = ? WHERE request_id = ? "
                            "AND used_at IS NULL", (fmt_time(now), request_id)).rowcount
        marked = conn.execute("UPDATE approval_requests SET status = 'used' WHERE id = ? "
                              "AND status = 'approved'", (request_id,)).rowcount
        if used != 1 or marked != 1:
            conn.rollback()
            return _refuse("approval:used", "This approval was already used.")
        conn.commit()
        return verdict
    except Exception as exc:
        if conn.in_transaction:
            conn.rollback()
        return _refuse("approval:error", "Approval check failed safely (%s)." % type(exc).__name__)
    finally:
        if own:
            conn.close()


def verify_approval(request_id, device, tier, command, *, conn=None, now=None, consume=True):
    """Check one approval and, if it is good, mark it used. Every refusal and every use is audited."""
    verdict = _verify_inner(request_id, device, tier, command, conn=conn, now=now, consume=consume)
    if consume or not verdict.ok:
        try:
            rid = request_id if isinstance(request_id, int) and not isinstance(request_id, bool) else "?"
            write_audit("approval", device if isinstance(device, str) else "-",
                        "request %s" % rid, "approval check: %s" % verdict.reason,
                        decision=verdict.code)
        except Exception:
            pass
    return verdict
