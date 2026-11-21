"""approve.py - the owner's approval command.

Run this yourself in a terminal. It is not part of the MCP server and Claude cannot call it.
  python approve.py --set-passphrase   set or change the approval passphrase
  python approve.py --list             show pending requests
  python approve.py ID                 review and approve request ID
  python approve.py --deny ID          reject request ID
The passphrase is only ever typed at a hidden prompt, never given as an argument.
"""
import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from trabasist_server import approval_signer as signer  # noqa: E402
from trabasist_server.approval_verify import fmt_time, parse_time, pin_path, utcnow  # noqa: E402
from trabasist_server.db import get_connection, init_db  # noqa: E402
from trabasist_server.tools.audit import write_audit  # noqa: E402


def _safe_text(text):
    """Return (text safe to print, True if it had to be escaped)."""
    if text.isascii() and text.isprintable():
        return text, False
    return text.encode("unicode_escape").decode("ascii"), True


def _describe(req, now, out):
    shown, escaped = _safe_text(req["command"])
    left = int((parse_time(req["expires_at"]) - now).total_seconds())
    out("")
    out("Approval request %d" % req["id"])
    out("  Device : %s" % req["device"])
    out("  Tier   : %d" % req["tier"])
    out("  Command: %s" % shown)
    out("  SHA-256: %s..." % req["command_sha256"][:16])
    out("  Expires: in %d seconds" % left)
    if escaped:
        out("  WARNING: the command has control, newline or non-ASCII characters; shown escaped.")
    out("")
    out("Approving covers this exact command on this device, once, and expires with the request.")


def _connect():
    init_db()
    return get_connection()


def cmd_list(out, now):
    conn = _connect()
    try:
        conn.execute("UPDATE approval_requests SET status = 'expired' "
                     "WHERE status = 'pending' AND expires_at <= ?", (fmt_time(now),))
        conn.commit()
        rows = conn.execute("SELECT * FROM approval_requests WHERE status = 'pending' "
                            "ORDER BY id").fetchall()
    finally:
        conn.close()
    if not rows:
        out("No pending approval requests.")
        return 0
    for req in rows:
        shown, _ = _safe_text(req["command"])
        left = int((parse_time(req["expires_at"]) - now).total_seconds())
        out("%d  tier %d  %s  %s  (%ds left)" % (req["id"], req["tier"], req["device"], shown, left))
    return 0


def cmd_approve(request_id, ask, out, now):
    conn = _connect()
    try:
        req = conn.execute("SELECT * FROM approval_requests WHERE id = ?", (request_id,)).fetchone()
    finally:
        conn.close()
    if req is None:
        out("No such request: %d" % request_id)
        return 1
    if req["status"] != "pending":
        out("Request %d is %s, not pending." % (request_id, req["status"]))
        return 1
    if req["expires_at"] <= fmt_time(now):
        out("Request %d has expired. Ask Claude to check the command again for a new one." % request_id)
        return 1
    _describe(req, now, out)
    passphrase = ask("Passphrase to approve (empty to cancel): ")
    if not passphrase:
        out("Cancelled. Nothing was approved.")
        return 1
    out("Checking passphrase...")
    try:
        signer.sign_request(request_id, passphrase, now=now)
    except signer.ApprovalError as exc:
        out("Not approved: %s" % exc)
        return 1
    out("Approved request %d. It can be used once, within its time limit." % request_id)
    return 0


def cmd_deny(request_id, out):
    conn = _connect()
    try:
        req = conn.execute("SELECT * FROM approval_requests WHERE id = ?", (request_id,)).fetchone()
        if req is None:
            out("No such request: %d" % request_id)
            return 1
        changed = conn.execute("UPDATE approval_requests SET status = 'denied' "
                               "WHERE id = ? AND status = 'pending'", (request_id,)).rowcount
        conn.commit()
    finally:
        conn.close()
    if not changed:
        out("Request %d is %s, not pending." % (request_id, req["status"]))
        return 1
    write_audit("approval", req["device"], "request %d" % request_id,
                "request denied by the owner", decision="approval-denied")
    out("Denied request %d." % request_id)
    return 0


def cmd_set_passphrase(ask, out, n):
    conn = _connect()
    try:
        existing = conn.execute("SELECT 1 FROM approval_keys WHERE id = 1").fetchone() is not None
    finally:
        conn.close()
    old = None
    if existing:
        old = ask("Current passphrase: ")
        if not old:
            out("Cancelled.")
            return 1
    new = ask("New passphrase (at least %d characters, use several random words): "
              % signer.MIN_PASSPHRASE_CHARS)
    again = ask("Repeat the new passphrase: ")
    if new != again:
        out("The two entries do not match. Nothing was changed.")
        return 1
    out("Setting up the key (this takes a few seconds)...")
    try:
        fingerprint = signer.setup_key(new, old_passphrase=old, n=n)
    except signer.ApprovalError as exc:
        out("Not changed: %s" % exc)
        return 1
    out("Passphrase set. Key fingerprint: %s" % fingerprint[:16])
    out("Pin file: %s" % pin_path())
    if existing:
        out("Any outstanding requests were cancelled.")
    return 0


def main(argv=None, ask=None, out=print, now=None, scrypt_n=None):
    ask = ask or getpass.getpass
    n = scrypt_n or signer.SCRYPT_N
    parser = argparse.ArgumentParser(prog="approve.py", description="Trabasist owner approval command.")
    parser.add_argument("request_id", nargs="?", type=int, help="request to review and approve")
    parser.add_argument("--list", action="store_true", help="show pending requests")
    parser.add_argument("--deny", type=int, metavar="ID", help="reject a request")
    parser.add_argument("--set-passphrase", action="store_true", help="set or change the passphrase")
    args = parser.parse_args(argv)
    chosen = [args.request_id is not None, args.list, args.deny is not None, args.set_passphrase]
    if sum(chosen) != 1:
        out(parser.format_help())
        return 1
    now = now or utcnow()
    try:
        if args.list:
            return cmd_list(out, now)
        if args.deny is not None:
            return cmd_deny(args.deny, out)
        if args.set_passphrase:
            return cmd_set_passphrase(ask, out, n)
        return cmd_approve(args.request_id, ask, out, now)
    except KeyboardInterrupt:
        out("\nCancelled.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
