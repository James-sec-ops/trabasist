"""Phase 3 step 1: Linux exec channel (ssh_conn.run_exec), with a fake paramiko client."""
import socket
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import paramiko  # noqa: E402
from trabasist_server.tools import ssh_conn  # noqa: E402

passed = failed = 0


def check(name, ok):
    global passed, failed
    if ok:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)


class FakeChan:
    def __init__(self, status):
        self.status = status
        self.closed = False

    def recv_exit_status(self):
        return self.status

    def close(self):
        self.closed = True


class FakeFile:
    def __init__(self, data, chan):
        self.data = data
        self.channel = chan

    def read(self, n):
        return self.data[:n]

    def close(self):
        pass


class FakeClient:
    script = {}
    created = []

    def __init__(self):
        self.policy = None
        self.hostkeys = None
        self.connect_kwargs = None
        self.exec_args = None
        self.chan = None
        self.closed = False
        FakeClient.created.append(self)

    def load_host_keys(self, path):
        self.hostkeys = path

    def set_missing_host_key_policy(self, policy):
        self.policy = policy

    def connect(self, address, **kw):
        if FakeClient.script.get("connect_error"):
            raise FakeClient.script["connect_error"]
        self.connect_kwargs = dict(kw, address=address)

    def exec_command(self, command, **kw):
        s = FakeClient.script
        if s.get("exec_error"):
            raise s["exec_error"]
        self.exec_args = (command, kw)
        self.chan = FakeChan(s.get("status", 0))
        return (FakeFile(b"", self.chan), FakeFile(s.get("out", b""), self.chan),
                FakeFile(s.get("err", b""), self.chan))

    def close(self):
        self.closed = True


PW = "s3cretpw"
tmp = tempfile.mkdtemp()
KH = str(Path(tmp) / "known_hosts")
Path(KH).write_text("# test\n")
CREDS = types.SimpleNamespace(username="trab", password=PW)
DEV = types.SimpleNamespace(name="kali-lab", platform="linux", address="10.0.0.5", port=22)
DEV_OTHER = types.SimpleNamespace(name="c1", platform="cisco", address="10.0.0.6", port=22)


def run(script, **kw):
    FakeClient.script = script
    FakeClient.created = []
    a = dict(command="systemctl restart nginx", device=DEV, kh=KH, sudo=False)
    a.update(kw)
    return ssh_conn.run_exec(a["device"], CREDS, a["command"], known_hosts=a["kh"], sudo=a["sudo"])


def failure(script, **kw):
    try:
        run(script, **kw)
    except Exception as exc:
        return exc
    return None


real_client = ssh_conn.paramiko.SSHClient
ssh_conn.paramiko.SSHClient = FakeClient
try:
    res = run({"out": b"ok\n"})
    cl = FakeClient.created[0]
    check("plain command sent exactly as given", cl.exec_args[0] == "systemctl restart nginx" and res == "ok")
    check("no PTY, timeout passed", cl.exec_args[1].get("get_pty") is False and cl.exec_args[1].get("timeout") == 30)
    check("keys and agent off, host keys from known_hosts",
          cl.connect_kwargs["look_for_keys"] is False and cl.connect_kwargs["allow_agent"] is False
          and cl.hostkeys == str(Path(KH)))
    check("unknown host keys are rejected", isinstance(cl.policy, paramiko.RejectPolicy))
    check("client closed after a run", cl.closed)

    run({"out": b""}, sudo=True)
    check("sudo adds only the fixed prefix",
          FakeClient.created[0].exec_args[0] == "sudo -n -- systemctl restart nginx")

    for label, bad in (("newline", "a\nb"), ("carriage return", "a\rb"), ("NUL", "a\x00b"),
                       ("empty", ""), ("too long", "x" * 2001), ("not text", None)):
        exc = failure({}, command=bad)
        check(f"{label} refused before connecting",
              isinstance(exc, ssh_conn.DeviceConnectionError) and not FakeClient.created)
    for bad in ("yes", 1):
        exc = failure({}, sudo=bad)
        check(f"sudo={bad!r} refused", isinstance(exc, ssh_conn.DeviceConnectionError) and not FakeClient.created)
    exc = failure({}, device=DEV_OTHER)
    check("unsupported platform refused", isinstance(exc, ssh_conn.DeviceConnectionError) and not FakeClient.created)
    exc = failure({}, kh=str(Path(tmp) / "nope"))
    check("missing known_hosts refused", isinstance(exc, ssh_conn.HostKeyRefused) and not FakeClient.created)

    exc = failure({"connect_error": paramiko.AuthenticationException("bad")})
    check("auth failure: fixed message, no password",
          str(exc) == "authentication failed" and PW not in str(exc) and FakeClient.created[0].closed)
    exc = failure({"exec_error": socket.timeout()})
    check("command timeout reported", "timed out" in str(exc) and FakeClient.created[0].closed)
    exc = failure({"connect_error": Exception("Host key for server does not match")})
    check("host key problem refused", isinstance(exc, ssh_conn.HostKeyRefused))
    exc = failure({"connect_error": ValueError(PW)})
    check("unexpected error: type name only, no secret",
          str(exc) == "ValueError during SSH session" and PW not in str(exc))

    res = run({"out": b"", "err": b"sudo: a password is required\n", "status": 1}, sudo=True)
    check("sudo without NOPASSWD shows exit code and reason",
          res.startswith("[exit code 1: sudo: a password is required"))
    res = run({"out": b"x\n", "status": 2})
    check("nonzero exit keeps output and adds exit code", res == "x\n[exit code 2]")
    res = run({"out": b"\x1b[31mred\x1b[0m\r\n"})
    check("ANSI and CR stripped", res == "red")

    res = run({"out": b"a" * (ssh_conn._MAX_READ + 10)})
    cl = FakeClient.created[0]
    check("huge output: truncated, channel closed, exit code unknown",
          "[output truncated]" in res and "exit code unknown" in res and cl.chan.closed
          and len(res) < ssh_conn.MAX_OUTPUT + 200)
finally:
    ssh_conn.paramiko.SSHClient = real_client

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
