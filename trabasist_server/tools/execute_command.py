"""Phase 3 and 4: run a free-form command on a Linux or Windows device, behind the gates.

Order: validate inputs, find the device, classify, policy gate, approval, audit intent,
send, redact, record. Nothing is sent unless the policy says allow, or the owner's
one-time approval for exactly this device, tier and command verifies and is consumed.
sudo (Linux only) is a flag: the command is classified without it, and the approval is
filed and checked on "sudo <command>". It is added by ssh_conn.run_exec at send time.
Windows devices refuse sudo, and text that cannot reach PowerShell exactly as given is
refused before any request is filed.
"""
from trabasist_server.redact import redact
from trabasist_server.tools import run_device_command as rd
from trabasist_server.tools import backup
from trabasist_server.tools import ssh_conn
from trabasist_server.tools.audit import write_audit
from trabasist_server.tools.classifier import classify
from trabasist_server.tools import secret_guard
from trabasist_server.tools.diag_common import check_case_open, record_diagnostic
from trabasist_server.tools.inventory import get_credentials, InventoryError
from trabasist_server.tools.policy import ALLOW, NEEDS_APPROVAL, decide

TOOL = "execute_device_command"


def _fail(status, dev, command, reason, meta, cls, **extra):
    meta = dict(meta)
    if status == "refused":
        meta["decision"] = "refused"
    res = rd._problem(status, dev.name, command, reason, command, tool=TOOL, **meta)
    res.update(tier=cls.tier, rule=cls.rule, executed=False, **extra)
    return res


def _backup_gate(dev, cls, command, meta):
    """Tier 2 and 3 commands need a pre-change backup of the device first (once per session).

    Returns None to go on, or the refusal to return. It runs before any approval is consumed,
    so a failed backup never wastes an approval.
    """
    if cls.tier < 2:
        return None
    res = backup.ensure_backup(dev)
    if res.ok:
        return None
    return _fail("refused", dev, command,
                 "pre-change backup failed (%s); the change was not run and no approval was used"
                 % res.detail, meta, cls, backup_failed=True)


def execute_device_command(device, command, approval_request_id=None, sudo=False, case_id=None) -> dict:
    """Run one free-form command if, and only if, the gates allow it."""
    check_case_open(case_id)
    tried = str(command)

    def bad(reason):
        return rd._problem("refused", device, tried, reason, tried, tool=TOOL)

    if not isinstance(command, str) or not command:
        return bad("command must be non-empty text")
    if not isinstance(sudo, bool):
        return bad("sudo must be true or false")
    if approval_request_id is not None and (isinstance(approval_request_id, bool) or not isinstance(approval_request_id, int)):
        return bad("approval_request_id must be a whole number")
    if any(ch in command for ch in "\r\n\x00"):
        return bad("command must be a single line")

    try:
        dev = rd._find_device(device)
    except InventoryError as exc:
        return bad(str(exc))

    if dev.platform not in ("linux", "windows", "mikrotik"):
        return rd._problem("refused", dev.name, command,
                           f"free-form execution is not available for {dev.platform} devices yet",
                           command, tool=TOOL, **rd._meta(dev))
    if dev.platform == "windows":
        if sudo:
            return rd._problem("refused", dev.name, command,
                               "sudo does not apply to Windows devices",
                               command, tool=TOOL, **rd._meta(dev))
        if not ssh_conn.windows_text_ok(command):
            return rd._problem(
                "refused", dev.name, command,
                "Windows command text cannot contain a double quote or a percent sign, or end "
                "with a backslash; use single quotes",
                command, tool=TOOL, **rd._meta(dev))

    if dev.platform == "mikrotik" and sudo:
        return rd._problem("refused", dev.name, command,
                           "sudo does not apply to MikroTik devices",
                           command, tool=TOOL, **rd._meta(dev))

    # Secret guard: a command that sets a secret is refused before anything is classified,
    # filed for approval or stored. The refusal shows the property name, never the value.
    found_secret = secret_guard.find_secret(dev.platform, command)
    if found_secret is not None:
        shown = found_secret.shown
        return rd._problem("refused", dev.name, shown, found_secret.reason, shown,
                           tool=TOOL, **rd._meta(dev))

    cls = classify(dev.platform, command, getattr(dev, "address", None), getattr(dev, "mgmt_interface", None))
    decision = decide(cls, dev.tag, dev.change_mode)
    meta = rd._meta(dev, cls, decision)

    approval_used = False
    # sudo is part of what the owner approves: file and verify "sudo <command>"
    approval_text = "sudo " + command if sudo else command
    if decision.action == NEEDS_APPROVAL:
        if approval_request_id is None:
            from trabasist_server.approval_request import create_request
            approval = create_request(dev.name, cls.tier, approval_text)
            audit_id = write_audit(
                TOOL, dev.name, command,
                f"NEEDS_APPROVAL: {decision.reason} (tier {cls.tier}, {cls.rule}); not executed",
                **meta)
            return {
                "status": "needs_approval", "device": dev.name,
                "command": redact(command)[:rd._MAX_FIELD],
                "tier": cls.tier, "rule": cls.rule, "decision": decision.action,
                "reason": decision.reason, "executed": False,
                "note": ("Not executed. The owner must approve this request in a separate "
                         "terminal with approve.py, then call this tool again with the "
                         "approval_request_id."),
                "audit_id": audit_id, "step_id": None, **approval,
            }
        gate = _backup_gate(dev, cls, command, meta)
        if gate is not None:
            return gate
        from trabasist_server.approval_verify import verify_approval
        verdict = verify_approval(approval_request_id, dev.name, cls.tier, approval_text)
        if not verdict.ok:
            return _fail("refused", dev, command,
                         f"approval not valid ({verdict.code})", meta, cls)
        approval_used = True
        meta = dict(meta, decision="approved")
    elif decision.action != ALLOW:
        return _fail("refused", dev, command, decision.reason, meta, cls)

    gate = _backup_gate(dev, cls, command, meta)
    if gate is not None:
        return gate

    write_audit(
        TOOL, dev.name, command,
        f"RUNNING: tier {cls.tier} ({cls.rule}); sudo={sudo}; "
        f"approval request {approval_request_id if approval_used else 'none'}",
        **meta)

    try:
        creds = get_credentials(dev.credentials)
        output = ssh_conn.run_exec(dev, creds, command, sudo=sudo)
    except (InventoryError, ssh_conn.DeviceConnectionError) as exc:
        reason = str(exc)
        if approval_used:
            reason += " (the approval was consumed; a new request is needed to retry)"
        return _fail("failed", dev, command, reason, meta, cls, approval_used=approval_used)

    output = redact(output) or ""
    rec = record_diagnostic(TOOL, dev.name, command, output, case_id, meta=meta)
    return {
        "status": "ok", "device": dev.name, "command": command, "sudo": sudo,
        "tier": cls.tier, "rule": cls.rule, "decision": decision.action,
        "approval_used": approval_used, "executed": True, "output": output,
        "audit_id": rec["audit_id"],
        "step_id": rec["step"]["step_id"] if rec["step"] else None,
    }
