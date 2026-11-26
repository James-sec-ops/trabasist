"""Phase 4 step 2: the Windows exec path in ssh_conn.run_exec, with a fake SSH client."""
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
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


class FakeStream:
    def __init__(self, data=b"", channel=None):
        self.data = data
        self.channel = channel

    def read(self, n=-1):
        return self.data if n < 0 else self.data[:n]

    def close(self):
        pass


class FakeChannel:
    def __init__(self, status):
        self.status = status

    def recv_exit_status(self):
        return self.status

    def close(self):
        pass


class FakeClient:
    sent = []
    timeouts = []
    out = b"ok"
    err = b""
    status = 0

    def load_host_keys(self, path):
        pass

    def set_missing_host_key_policy(self, policy):
        pass

    def connect(self, *args, **kwargs):
        pass

    def exec_command(self, command, timeout=None, get_pty=False):
        FakeClient.sent.append(command)
        FakeClient.timeouts.append(timeout)
        channel = FakeChannel(FakeClient.status)
        return FakeStream(), FakeStream(FakeClient.out, channel), FakeStream(FakeClient.err)

    def close(self):
        pass


ssh_conn.paramiko.SSHClient = FakeClient
KH = Path(tempfile.mkdtemp()) / "known_hosts"
KH.write_text("# fake\n", encoding="ascii")
CREDS = types.SimpleNamespace(username="u", password="p")
WIN = types.SimpleNamespace(address="127.0.0.1", port=2223, platform="windows")
LIN = types.SimpleNamespace(address="127.0.0.1", port=2222, platform="linux")
CISCO = types.SimpleNamespace(address="127.0.0.1", port=22, platform="cisco")


def reset(out=b"ok", err=b"", status=0):
    FakeClient.sent = []
    FakeClient.timeouts = []
    FakeClient.out, FakeClient.err, FakeClient.status = out, err, status


def run(device, cmd, **kw):
    return ssh_conn.run_exec(device, CREDS, cmd, known_hosts=KH, **kw)


def refused(device, cmd, **kw):
    reset()
    try:
        run(device, cmd, **kw)
    except ssh_conn.DeviceConnectionError:
        return FakeClient.sent == []
    return False


# Windows: sent through the PowerShell wrapper, text unchanged
reset()
out = run(WIN, "Get-Service -Name sshd")
check("Windows text is wrapped for PowerShell",
      FakeClient.sent == ['powershell.exe -NoProfile -NonInteractive -Command "Get-Service -Name sshd"']
      and out == "ok")
reset()
run(WIN, r"Remove-Item 'C:\temp\x.txt'")
check("single quotes and backslashes pass through unchanged",
      FakeClient.sent == ['powershell.exe -NoProfile -NonInteractive -Command "Remove-Item \'C:\\temp\\x.txt\'"'])
reset()
run(WIN, "whoami /groups | Select-String S-1-16")
check("a pipe is sent as given (the classifier decides its tier)", len(FakeClient.sent) == 1)

# Windows: refused before anything is sent
check("sudo refused on Windows", refused(WIN, "Get-Process", sudo=True))
check("sudo must be a bool", refused(WIN, "Get-Process", sudo="yes"))
for label, text in (("double quote", 'Write-Output "x"'),
                    ("percent sign", "Write-Output %PATH%"),
                    ("trailing backslash", "Get-ChildItem C:\\"),
                    ("newline", "a\nb"), ("carriage return", "a\rb"), ("NUL", "a\x00b"),
                    ("empty", ""), ("over 2000 characters", "a" * 2001)):
    check(f"Windows {label} refused, nothing sent", refused(WIN, text))
check("other platform refused", refused(CISCO, "show version"))

# Windows: output handling
reset(out=b"\x1b[31mred\x1b[0m\r\nline\r\n")
check("ANSI and CR stripped", run(WIN, "x") == "red\nline")
reset(out=b"", err=b"boom", status=1)
check("exit code note with stderr", run(WIN, "x") == "[exit code 1: boom]")
reset(out=b"", err=b"#< CLIXML\r\n<Objs/>", status=1)
check("CLIXML stderr is dropped", run(WIN, "x") == "[exit code 1]")
reset(out=b"x" * (ssh_conn.MAX_OUTPUT + 10))
check("long output is truncated", run(WIN, "x").endswith("[output truncated]"))

# windows_text_ok and the longer Windows timeout
check("windows_text_ok accepts plain text", ssh_conn.windows_text_ok("Get-Service -Name sshd"))
check("windows_text_ok accepts single quotes", ssh_conn.windows_text_ok("Remove-Item 'C:\\temp\\x.txt'"))
check("windows_text_ok refuses a double quote", not ssh_conn.windows_text_ok('a "b"'))
check("windows_text_ok refuses a percent sign", not ssh_conn.windows_text_ok("a %b%"))
check("windows_text_ok refuses a trailing backslash", not ssh_conn.windows_text_ok("dir C:\\"))
check("windows_text_ok refuses non-text", not ssh_conn.windows_text_ok(None))
reset()
run(WIN, "x")
check("Windows exec uses the longer timeout", FakeClient.timeouts == [ssh_conn._WIN_EXEC_TIMEOUT])
reset()
run(WIN, "x", timeout=500)
check("a longer caller timeout is kept", FakeClient.timeouts == [500])
reset()
run(LIN, "uptime")
check("Linux timeout unchanged", FakeClient.timeouts == [30])

# Linux behaviour is unchanged
reset()
run(LIN, "uptime")
check("Linux text sent as given", FakeClient.sent == ["uptime"])
reset()
run(LIN, "uptime", sudo=True)
check("Linux sudo prefix unchanged", FakeClient.sent == ["sudo -n -- uptime"])
reset()
run(LIN, 'echo "x"')
check("Linux still accepts a double quote", FakeClient.sent == ['echo "x"'])

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
