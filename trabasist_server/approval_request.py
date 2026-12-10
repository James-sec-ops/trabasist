"""File a pending approval request. Imports no signing code.

check_device_command calls this when the policy decision is needs_approval. A request is only
a record of what is waiting. Only the owner's approval command can turn it into an approval.
"""
from datetime import timedelta

from trabasist_server.approval_verify import (
    APPROVAL_TTL_SECONDS, command_sha256, fmt_time, utcnow)
from trabasist_server.db import get_connection, init_db
from trabasist_server.tools.audit import write_audit

MAX_COMMAND_CHARS = 2000
MAX_PENDING = 20


def _result(request_id=None, expires_at=None, note=""):
    return {"approval_request_id": request_id, "approval_expires_at": expires_at,
            "approval_note": note}


def create_request(device, tier, command, *, conn=None, now=None, ttl_seconds=None, max_chars=None):
    """Return a dict with approval_request_id, approval_expires_at and approval_note. Never raises."""
    if (not isinstance(device, str) or not device.strip()
            or isinstance(tier, bool) or not isinstance(tier, int) or tier not in (2, 3)
            or not isinstance(command, str) or not command.strip()):
        return _result(note="No approval request was filed: invalid input.")
    limit = max_chars or MAX_COMMAND_CHARS
    if len(command) > limit:
        return _result(note="No approval request was filed: the command is longer than %d characters."
                       % limit)
    now = now or utcnow()
    sha = command_sha256(command)
    own = conn is None
    reused = False
    try:
        if own:
            init_db()
            conn = get_connection()
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("UPDATE approval_requests SET status = 'expired' "
                         "WHERE status IN ('pending', 'approved') AND expires_at <= ?",
                         (fmt_time(now),))
            row = conn.execute(
                "SELECT id, expires_at FROM approval_requests WHERE status = 'pending' "
                "AND device = ? AND tier = ? AND command_sha256 = ? AND expires_at > ?",
                (device, tier, sha, fmt_time(now))).fetchone()
            if row:
                request_id, expires_at, reused = row["id"], row["expires_at"], True
            else:
                pending = conn.execute("SELECT COUNT(*) AS n FROM approval_requests "
                                       "WHERE status = 'pending'").fetchone()["n"]
                if pending >= MAX_PENDING:
                    conn.rollback()
                    return _result(note="No approval request was filed: too many requests are "
                                        "waiting. The owner should clear or wait for them to expire.")
                expires_at = fmt_time(now + timedelta(seconds=ttl_seconds or APPROVAL_TTL_SECONDS))
                cur = conn.execute(
                    "INSERT INTO approval_requests (expires_at, device, tier, command, command_sha256) "
                    "VALUES (?, ?, ?, ?, ?)", (expires_at, device, tier, command, sha))
                request_id = cur.lastrowid
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
    except Exception as exc:
        return _result(note="No approval request was filed: it failed safely (%s)." % type(exc).__name__)
    finally:
        if own and conn is not None:
            conn.close()
    if not reused:
        try:
            write_audit("approval", device, "request %d" % request_id,
                        "approval requested (tier %d), waiting for the owner" % tier,
                        tier=tier, decision="approval-requested")
        except Exception:
            pass
    note = ("Waiting for the owner. Approval request %d is valid until %s UTC. The owner approves "
            "in a separate terminal with: python approve.py %d (or run trabasist-approve.cmd --watch "
            "from the project folder to review requests as they arrive). Claude cannot approve it. "
            "Tell Claude as soon as you have approved: the request expires at the time shown."
            % (request_id, expires_at, request_id))
    return _result(request_id, expires_at, note)
