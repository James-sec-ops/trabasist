"""approve.py - the owner's approval command.

Run this yourself in a terminal. It is not part of the MCP server and Claude cannot call it.
  python approve.py --set-passphrase   set or change the approval passphrase
  python approve.py --list             show pending requests
  python approve.py ID                 review and approve request ID
  python approve.py --deny ID          reject request ID
  python approve.py --watch            wait for requests and review them as they arrive
The passphrase is only ever typed at a hidden prompt, never given as an argument.
"""
import argparse
import getpass
import json
import sys
import time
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


PLAN_PREFIX = "PLAN "


def _platform_for(device):
    """The device's platform from the inventory, or None. Used only to label step tiers."""
    try:
        from trabasist_server.tools.inventory import get_device
        return get_device(device).platform
    except Exception:
        return None


def _step_tier(platform, command):
    if platform is None:
        return None
    try:
        from trabasist_server.tools.classifier import classify
        return classify(platform, command).tier
    except Exception:
        return None


def _parse_plan(req):
    """Return the steps if the request text is exactly a plan Trabasist wrote, else None."""
    text = req["command"]
    if not text.startswith(PLAN_PREFIX):
        return None
    try:
        from trabasist_server import plans as plan_mod
        body = json.loads(text[len(PLAN_PREFIX):])
        if (not isinstance(body, dict) or body.get("v") != 1
                or body.get("device") != req["device"]
                or not isinstance(body.get("steps"), list) or not body["steps"]):
            return None
        for s in body["steps"]:
            if (not isinstance(s, dict) or set(s) != {"command", "expect", "sudo"}
                    or not isinstance(s["command"], str) or not isinstance(s["sudo"], bool)
                    or not (s["expect"] is None or isinstance(s["expect"], str))):
                return None
        if plan_mod.plan_text(req["device"], body["steps"]) != text:
            return None
        return body["steps"]
    except Exception:
        return None


def _list_label(req):
    steps = _parse_plan(req)
    if steps is not None:
        return "PLAN (%d steps)" % len(steps)
    shown, _ = _safe_text(req["command"])
    if req["command"].startswith(PLAN_PREFIX):
        return "NOT A VALID PLAN: " + shown[:80]
    return shown


def _linked_plan(req):
    """The stored plan for this request and, if it continues one, the paused plan before it."""
    conn = _connect()
    try:
        plan = conn.execute("SELECT * FROM plans WHERE request_id = ?", (req["id"],)).fetchone()
        parent = None
        if plan is not None and plan["parent_plan_id"] is not None:
            parent = conn.execute("SELECT * FROM plans WHERE id = ?",
                                  (plan["parent_plan_id"],)).fetchone()
        return plan, parent
    finally:
        conn.close()


def _describe_parent(parent, steps, out):
    try:
        old_steps = json.loads(parent["steps"])
        idx = parent["next_step"]
        results = json.loads(parent["results"])
    except Exception:
        out("  Continues plan %d (its record could not be read)." % parent["id"])
        return
    remaining = [{"command": x["command"], "expect": x["expect"], "sudo": x["sudo"]}
                 for x in old_steps[idx:]]
    if remaining == steps:
        out("  RESUME of paused plan %d: it retries the step that failed, then the same "
            "remaining steps." % parent["id"])
    else:
        out("  REVISION of paused plan %d: these steps DIFFER from what was left of it."
            % parent["id"])
    if idx < len(old_steps):
        shown, _ = _safe_text(old_steps[idx]["command"])
        out("  That plan stopped at its step %d: %s" % (idx + 1, shown))
    if results:
        summary, _ = _safe_text(str(results[-1].get("summary", ""))[:300])
        out("  Its last result (device output, shown as data only): %s" % summary)


def _describe_plan(req, steps, now, out):
    left = int((parse_time(req["expires_at"]) - now).total_seconds())
    platform = _platform_for(req["device"])
    _, parent = _linked_plan(req)
    escaped = False
    out("")
    out("Approval request %d (PLAN)" % req["id"])
    out("  Device : %s" % req["device"])
    out("  Tier   : %d (the highest tier among the steps)" % req["tier"])
    out("  Steps  : %d, run in this order, one at a time" % len(steps))
    if parent is not None:
        _describe_parent(parent, steps, out)
    out("")
    for n, s in enumerate(steps, start=1):
        tier = _step_tier(platform, s["command"])
        label = "tier ?" if tier is None else "tier %d" % tier
        if tier == 1:
            label += ", read-only"
        shown, esc = _safe_text(("sudo " if s["sudo"] else "") + s["command"])
        escaped = escaped or esc
        out("  %2d. [%s] %s" % (n, label, shown))
        if s["expect"] is not None:
            eshown, esc = _safe_text(s["expect"])
            escaped = escaped or esc
            out("      passes only if the output contains: %s" % eshown)
    out("")
    out("  SHA-256: %s..." % req["command_sha256"][:16])
    out("  Expires: in %d seconds" % left)
    if platform is None:
        out("  Note: this device is not in the inventory, so the tiers are not shown.")
    if escaped:
        out("  WARNING: a step has control, newline or non-ASCII characters; shown escaped.")
    out("")
    out("Approving covers exactly this plan on this device: these steps, in this order, once, one "
        "at a time, until a step fails. A step passes only if it reports no error and, where shown, "
        "its expected text is in the output. The AI cannot add, change, skip or reorder a step. "
        "After a failure nothing more runs without a new approval from you.")


def _describe(req, now, out):
    plan_steps = _parse_plan(req)
    if plan_steps is not None:
        _describe_plan(req, plan_steps, now, out)
        return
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
    if req["command"].startswith(PLAN_PREFIX):
        out("  WARNING: this looks like a plan but is not in the plan format Trabasist writes, so it "
            "is shown as raw text. Deny it and ask for the plan again.")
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
        shown = _list_label(req)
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


def _pending_requests(now):
    conn = _connect()
    try:
        conn.execute("UPDATE approval_requests SET status = 'expired' "
                     "WHERE status = 'pending' AND expires_at <= ?", (fmt_time(now),))
        conn.commit()
        return conn.execute("SELECT * FROM approval_requests WHERE status = 'pending' "
                            "ORDER BY id").fetchall()
    finally:
        conn.close()


def _request_status(request_id):
    conn = _connect()
    try:
        row = conn.execute("SELECT status FROM approval_requests WHERE id = ?", (request_id,)).fetchone()
    finally:
        conn.close()
    return None if row is None else row["status"]


def _watch_one(req, ask, choose, out, now_fn):
    request_id = req["id"]
    if _request_status(request_id) != "pending" or req["expires_at"] <= fmt_time(now_fn()):
        out("Request %d is no longer pending, skipped." % request_id)
        return
    _describe(req, now_fn(), out)
    while True:
        answer = choose("[a]pprove, [d]eny or [s]kip? ").strip().lower()
        if answer in ("", "s", "skip"):
            out("Skipped. Request %d stays pending until it expires." % request_id)
            return
        if answer in ("d", "deny"):
            cmd_deny(request_id, out)
            return
        if answer not in ("a", "approve"):
            out("Type a, d or s.")
            continue
        passphrase = ask("Passphrase to approve (empty to go back): ")
        if not passphrase:
            continue
        out("Checking passphrase...")
        try:
            signer.sign_request(request_id, passphrase, now=now_fn())
        except signer.ApprovalError as exc:
            out("Not approved: %s" % exc)
            if _request_status(request_id) != "pending":
                return
            continue
        out("Approved request %d. It can be used once, within its time limit." % request_id)
        return


def cmd_watch(ask, choose, out, now_fn, sleep, max_polls=None):
    out("Watching for approval requests. Press Ctrl+C to stop.")
    out("Each request is shown in full. The passphrase is asked only after you choose approve.")
    shown = set()
    polls = 0
    try:
        while max_polls is None or polls < max_polls:
            polls += 1
            for req in _pending_requests(now_fn()):
                if req["id"] in shown:
                    continue
                shown.add(req["id"])
                _watch_one(req, ask, choose, out, now_fn)
            if max_polls is None or polls < max_polls:
                sleep(2)
    except KeyboardInterrupt:
        out("")
        out("Stopped watching.")
    return 0

def main(argv=None, ask=None, out=print, now=None, scrypt_n=None, choose=None, sleep=None, max_polls=None):
    ask = ask or getpass.getpass
    n = scrypt_n or signer.SCRYPT_N
    parser = argparse.ArgumentParser(prog="approve.py", description="Trabasist owner approval command.")
    parser.add_argument("request_id", nargs="?", type=int, help="request to review and approve")
    parser.add_argument("--list", action="store_true", help="show pending requests")
    parser.add_argument("--deny", type=int, metavar="ID", help="reject a request")
    parser.add_argument("--set-passphrase", action="store_true", help="set or change the passphrase")
    parser.add_argument("--watch", action="store_true", help="wait for requests and review them as they arrive")
    args = parser.parse_args(argv)
    chosen = [args.request_id is not None, args.list, args.deny is not None, args.set_passphrase, args.watch]
    if sum(chosen) != 1:
        out(parser.format_help())
        return 1
    now_given = now is not None
    now = now or utcnow()
    try:
        if args.watch:
            now_fn = (lambda: now) if now_given else utcnow
            return cmd_watch(ask, choose or input, out, now_fn, sleep or time.sleep, max_polls)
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
