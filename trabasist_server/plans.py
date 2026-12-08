"""Phase 4 plan approval: validation and step-by-step state for an owner-approved plan.

A plan is an ordered list of steps for ONE device. It is filed as an approval request whose
text is the canonical plan, so the owner's single signature binds the device, the tier, the
exact steps and the expiry. This module never signs and never sends a command.

A step passes only on a mechanical check: no error note, and the optional expected text is in
the output. A failed step pauses the plan for good. Continuing needs the owner's approval of a
NEW plan, either a resume of the remaining steps or a revision. The AI cannot approve, edit or
skip anything.
"""
import json

from trabasist_server.approval_request import create_request
from trabasist_server.approval_verify import command_sha256, fmt_time, utcnow, verify_approval
from trabasist_server.db import get_connection, init_db
from trabasist_server.redact import redact
from trabasist_server.tools import ssh_conn
from trabasist_server.tools.audit import write_audit
from trabasist_server.tools.classifier import classify
from trabasist_server.tools import secret_guard
from trabasist_server.tools.policy import REFUSED, decide

PLAN_TTL_SECONDS = 1800
MAX_STEPS = 25
MAX_COMMAND_CHARS = 2000
MAX_EXPECT_CHARS = 200
MAX_PLAN_CHARS = 100000
RESULT_CHARS = 600
PLATFORMS = ("linux", "windows", "mikrotik")


def _refuse(reason, step=None):
    return {"status": "refused", "reason": reason, "step": step}


def _no(code, reason):
    return {"ok": False, "code": code, "reason": reason}


def _audit(device, plan_id, summary, decision, **meta):
    try:
        write_audit("plan", device, "plan %d" % plan_id, summary, decision=decision, **meta)
    except Exception:
        pass


def plan_text(device, steps):
    """The exact text that is filed, hashed and signed. Key order never changes it."""
    body = {"v": 1, "device": device,
            "steps": [{"command": s["command"], "expect": s["expect"], "sudo": s["sudo"]}
                      for s in steps]}
    return "PLAN " + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _normalize(dev, steps):
    if dev.platform not in PLATFORMS:
        return None, _refuse("plans are not available for %s devices yet" % dev.platform)
    if not isinstance(steps, list) or not steps:
        return None, _refuse("a plan needs a non-empty list of steps")
    if len(steps) > MAX_STEPS:
        return None, _refuse("a plan can have at most %d steps" % MAX_STEPS)
    out = []
    for n, raw in enumerate(steps, start=1):
        if not isinstance(raw, dict) or set(raw) - {"command", "sudo", "expect"}:
            return None, _refuse(
                "each step must be an object with command, and optionally sudo and expect", n)
        command = raw.get("command")
        sudo = raw.get("sudo", False)
        expect = raw.get("expect")
        if not isinstance(command, str) or not command.strip():
            return None, _refuse("command must be non-empty text", n)
        if len(command) > MAX_COMMAND_CHARS or any(ch in command for ch in "\r\n\x00"):
            return None, _refuse(
                "command must be one line of at most %d characters" % MAX_COMMAND_CHARS, n)
        found_secret = secret_guard.find_secret(dev.platform, command)
        if found_secret is not None:
            return None, _refuse(found_secret.reason, n)
        if not isinstance(sudo, bool):
            return None, _refuse("sudo must be true or false", n)
        if sudo and dev.platform != "linux":
            return None, _refuse("sudo only applies to Linux devices", n)
        if dev.platform == "windows" and not ssh_conn.windows_text_ok(command):
            return None, _refuse("Windows command text cannot contain a double quote or a "
                                 "percent sign, or end with a backslash", n)
        if expect is not None and (not isinstance(expect, str) or not expect
                                   or len(expect) > MAX_EXPECT_CHARS or not expect.isprintable()):
            return None, _refuse("expect must be short printable text", n)
        out.append({"command": command, "expect": expect, "sudo": sudo})
    return out, None


def _assess(dev, steps):
    rows, tier = [], 1
    for n, s in enumerate(steps, start=1):
        cls = classify(dev.platform, s["command"], getattr(dev, "address", None), getattr(dev, "mgmt_interface", None))
        decision = decide(cls, dev.tag, dev.change_mode)
        if decision.action == REFUSED:
            return None, 0, _refuse("step %d would be refused: %s" % (n, decision.reason), n)
        rows.append({"step": n, "command": redact(s["command"]), "sudo": s["sudo"],
                     "expect": s["expect"], "tier": cls.tier, "rule": cls.rule,
                     "policy": decision.action})
        tier = max(tier, cls.tier)
    if tier < 2:
        return None, 0, _refuse("every step is read-only, so no approval is needed: run them "
                                "one at a time with run_device_command")
    return rows, tier, None


def _get_plan(plan_id):
    if isinstance(plan_id, bool) or not isinstance(plan_id, int):
        return None
    init_db()
    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM plans WHERE id = ?", (plan_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_plan(dev, steps, *, case_id=None, parent_plan_id=None, now=None):
    """Validate a plan and file it for approval. Nothing is filed unless the whole plan is valid."""
    now = now or utcnow()
    norm, refusal = _normalize(dev, steps)
    if refusal:
        return refusal
    rows, tier, refusal = _assess(dev, norm)
    if refusal:
        return refusal
    if parent_plan_id is not None:
        parent = _get_plan(parent_plan_id)
        if parent is None:
            return _refuse("there is no such plan to continue")
        if parent["device"] != dev.name:
            return _refuse("the plan to continue is for a different device")
        if parent["status"] != "paused":
            return _refuse("only a paused plan can be continued")
        if case_id is None:
            case_id = parent["case_id"]
    text = plan_text(dev.name, norm)
    if len(text) > MAX_PLAN_CHARS:
        return _refuse("the plan is too long")
    req = create_request(dev.name, tier, text, now=now,
                         ttl_seconds=PLAN_TTL_SECONDS, max_chars=MAX_PLAN_CHARS)
    rid = req["approval_request_id"]
    if rid is None:
        return _refuse(req["approval_note"])
    init_db()
    conn = get_connection()
    try:
        row = conn.execute("SELECT id FROM plans WHERE request_id = ?", (rid,)).fetchone()
        reused = row is not None
        if reused:
            plan_id = row["id"]
        else:
            cur = conn.execute(
                "INSERT INTO plans (device, request_id, plan_sha256, tier, steps, case_id, "
                "parent_plan_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (dev.name, rid, command_sha256(text), tier, json.dumps(norm, sort_keys=True),
                 case_id, parent_plan_id))
            conn.commit()
            plan_id = cur.lastrowid
    finally:
        conn.close()
    if not reused:
        _audit(dev.name, plan_id,
               "plan filed: %d steps, tier %d, waiting for the owner" % (len(norm), tier),
               "plan-filed", tier=tier)
    return {"status": "filed", "plan_id": plan_id, "device": dev.name, "tier": tier,
            "steps": rows, "approval_request_id": rid,
            "approval_expires_at": req["approval_expires_at"],
            "approval_note": req["approval_note"], "parent_plan_id": parent_plan_id,
            "reused": reused}


def resume_plan(dev, parent_plan_id, *, now=None):
    """File a new plan from the failed step and everything after it. Needs a fresh approval."""
    parent = _get_plan(parent_plan_id)
    if parent is None:
        return _refuse("there is no such plan to continue")
    steps = json.loads(parent["steps"])[parent["next_step"]:]
    return create_plan(dev, steps, parent_plan_id=parent_plan_id, now=now)


def revise_plan(dev, parent_plan_id, steps, *, now=None):
    """File a new plan with different remaining steps. Needs a fresh approval."""
    return create_plan(dev, steps, parent_plan_id=parent_plan_id, now=now)


def _request_expired(request_id, now):
    init_db()
    conn = get_connection()
    try:
        row = conn.execute("SELECT expires_at FROM approval_requests WHERE id = ?",
                           (request_id,)).fetchone()
    finally:
        conn.close()
    return row is None or row["expires_at"] <= fmt_time(now)


def _end_approval(conn, request_id, now):
    """The plan is over (done or paused): its approval can never be used again."""
    conn.execute("UPDATE approvals SET used_at = ? WHERE request_id = ? AND used_at IS NULL",
                 (fmt_time(now), request_id))
    conn.execute("UPDATE approval_requests SET status = 'used' WHERE id = ? AND status = 'approved'",
                 (request_id,))


def _pause_interrupted(plan, now):
    entry = {"step": plan["next_step"] + 1, "passed": False, "at": fmt_time(now),
             "summary": "interrupted: the step was started but never reported a result"}
    conn = get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT results FROM plans WHERE id = ?", (plan["id"],)).fetchone()
        results = json.loads(row["results"])
        results.append(entry)
        changed = conn.execute(
            "UPDATE plans SET inflight = 0, status = 'paused', results = ? "
            "WHERE id = ? AND inflight = 1", (json.dumps(results), plan["id"])).rowcount
        if changed:
            _end_approval(conn, plan["request_id"], now)
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()
    _audit(plan["device"], plan["id"], "plan paused at step %d: interrupted" % entry["step"],
           "plan-paused")


def begin_step(plan_id, *, now=None):
    """Claim the next step of an approved plan. One step at a time, never two at once."""
    now = now or utcnow()
    plan = _get_plan(plan_id)
    if plan is None:
        return _no("plan:not-found", "No such plan.")
    if plan["status"] in ("paused", "done"):
        return _no("plan:" + plan["status"],
                   "The plan is %s; nothing more can run under it." % plan["status"])
    steps = json.loads(plan["steps"])
    if plan["inflight"]:
        if _request_expired(plan["request_id"], now):
            _pause_interrupted(plan, now)
            return _no("plan:paused", "A step was interrupted and the approval has expired; "
                                      "the plan is paused.")
        return _no("plan:step-in-flight", "A step of this plan is already running.")
    text = plan_text(plan["device"], steps)
    if command_sha256(text) != plan["plan_sha256"]:
        return _no("plan:tampered", "The stored plan does not match its hash.")
    idx = plan["next_step"]
    if idx >= len(steps):
        return _no("plan:done", "Every step has already run.")
    verdict = verify_approval(plan["request_id"], plan["device"], plan["tier"], text,
                              now=now, consume=False)
    if not verdict.ok:
        return _no(verdict.code, verdict.reason)
    conn = get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        claimed = conn.execute(
            "UPDATE plans SET inflight = 1, status = 'running' "
            "WHERE id = ? AND inflight = 0 AND next_step = ? AND status IN ('new', 'running')",
            (plan["id"], idx)).rowcount
        if claimed != 1:
            conn.rollback()
            return _no("plan:step-in-flight", "Another call claimed this step first.")
        conn.commit()
    except Exception as exc:
        if conn.in_transaction:
            conn.rollback()
        return _no("plan:error", "The plan could not be updated (%s)." % type(exc).__name__)
    finally:
        conn.close()
    return {"ok": True, "plan_id": plan["id"], "device": plan["device"], "index": idx,
            "total": len(steps), "step": steps[idx], "request_id": plan["request_id"],
            "tier": plan["tier"], "case_id": plan["case_id"]}


def finish_step(plan_id, index, passed, summary, *, now=None):
    """Record the claimed step's result. A pass advances; a failure pauses the plan for good."""
    now = now or utcnow()
    if (isinstance(index, bool) or not isinstance(index, int)
            or isinstance(plan_id, bool) or not isinstance(plan_id, int)):
        return _no("plan:bad-input", "The plan and step numbers must be whole numbers.")
    init_db()
    conn = get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM plans WHERE id = ?", (plan_id,)).fetchone()
        if (row is None or row["status"] != "running" or not row["inflight"]
                or row["next_step"] != index):
            conn.rollback()
            return _no("plan:not-in-flight", "That step is not the one running.")
        steps = json.loads(row["steps"])
        results = json.loads(row["results"])
        results.append({"step": index + 1, "passed": bool(passed), "at": fmt_time(now),
                        "summary": (redact(str(summary)) or "")[:RESULT_CHARS]})
        if passed:
            nxt = index + 1
            status = "done" if nxt >= len(steps) else "running"
            conn.execute("UPDATE plans SET next_step = ?, inflight = 0, status = ?, results = ? "
                         "WHERE id = ?", (nxt, status, json.dumps(results), row["id"]))
        else:
            nxt, status = index, "paused"
            conn.execute("UPDATE plans SET inflight = 0, status = 'paused', results = ? "
                         "WHERE id = ?", (json.dumps(results), row["id"]))
        if status in ("done", "paused"):
            _end_approval(conn, row["request_id"], now)
        conn.commit()
        device, total = row["device"], len(steps)
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()
    if status == "done":
        _audit(device, plan_id, "plan finished: all %d steps passed" % total, "plan-done")
    elif status == "paused":
        _audit(device, plan_id, "plan paused at step %d: the step failed" % (index + 1),
               "plan-paused")
    return {"ok": True, "plan_status": status, "completed": nxt, "total": total}


def _has_status_note(text):
    """True if the output ends with the exit-code or read-limit note that ssh_conn appends."""
    tail = text.rstrip()
    if not tail.endswith("]"):
        return False
    for marker in ("[exit code ", "[output cut at the read limit"):
        i = tail.rfind(marker)
        if i != -1 and (i == 0 or tail[i - 1] == "\n"):
            return True
    return False


def evaluate_step(step, output):
    """Mechanical pass/fail for one step. The AI's reading of the output plays no part."""
    text = output if isinstance(output, str) else ""
    if _has_status_note(text):
        return False, "the command reported a non-zero exit code or was cut off"
    expect = step.get("expect")
    if expect and expect not in text:
        return False, "the expected text was not in the output"
    return True, "ok"


def plan_status(plan_id, *, now=None):
    now = now or utcnow()
    plan = _get_plan(plan_id)
    if plan is None:
        return {"status": "not_found", "plan_id": plan_id}
    conn = get_connection()
    try:
        req = conn.execute("SELECT status, expires_at FROM approval_requests WHERE id = ?",
                           (plan["request_id"],)).fetchone()
    finally:
        conn.close()
    approval = req["status"] if req else "missing"
    if req and approval in ("pending", "approved") and req["expires_at"] <= fmt_time(now):
        approval = "expired"
    steps = json.loads(plan["steps"])
    nxt = plan["next_step"]
    rows = []
    for i, s in enumerate(steps):
        if i < nxt:
            state = "done"
        elif i == nxt and plan["status"] == "paused":
            state = "failed"
        elif i == nxt and plan["inflight"]:
            state = "running"
        elif i == nxt and plan["status"] != "done":
            state = "next"
        else:
            state = "pending"
        rows.append({"step": i + 1, "command": redact(s["command"]), "sudo": s["sudo"],
                     "expect": s["expect"], "state": state})
    return {"plan_id": plan["id"], "device": plan["device"], "plan_status": plan["status"],
            "tier": plan["tier"], "completed": nxt, "total": len(steps), "steps": rows,
            "results": json.loads(plan["results"]), "parent_plan_id": plan["parent_plan_id"],
            "approval_request_id": plan["request_id"], "approval": approval}
