# Phase 3 step 3: execute_device_command is registered in server.py.
import ast
import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from trabasist_server import server  # noqa: E402

passed = failed = 0


def check(name, ok):
    global passed, failed
    if ok:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)


check("tool exists", callable(getattr(server, "execute_device_command", None)))
sig = inspect.signature(server.execute_device_command)
check("signature", list(sig.parameters) == ["device", "command", "approval_request_id", "sudo", "case_id"])
check("sudo defaults to false", sig.parameters["sudo"].default is False)
check("instructions use the same name as the parameter", "call it again with that approval_request_id" in server.INSTRUCTIONS)

real = server._execute_device_command
server._execute_device_command = lambda *a: ("called", a)
try:
    check("delegates with all arguments in order",
          server.execute_device_command("d", "c", 5, True, None) == ("called", ("d", "c", 5, True, None)))
finally:
    server._execute_device_command = real

check("instructions mention the new tool", "execute_device_command" in server.INSTRUCTIONS)
check("old 'nothing can be executed' text gone", "nothing can be executed yet" not in server.INSTRUCTIONS)

tree = ast.parse(Path(server.__file__).read_text(encoding="utf-8-sig"))
names = [n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
check("no tool can approve or sign",
      not [n for n in names if "approve" in n.lower() or "sign" in n.lower()])

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
