"""Trabasist test runner: one command, per-file counts, FAIL lines, real exit code."""
import argparse
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TESTS = ROOT / "tests"
SKIP_DEFAULT = {"test_windows_live.py", "test_add_device.py", "test_dns_lookup.py"}
FAIL_RE = re.compile(r"\bFAIL\b")
COUNT_RE = re.compile(r"(\d+) passed|passed (\d+)")
FAILCOUNT_RE = re.compile(r"failed (\d+)")
TRACE_RE = re.compile(r"^Traceback \(most recent call last\)", re.M)


def run_one(path, timeout):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONIOENCODING"] = "utf-8"
    start = time.time()
    try:
        p = subprocess.run(
            [sys.executable, str(path)], cwd=str(ROOT), env=env,
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout,
        )
        out = (p.stdout or "") + (p.stderr or "")
        code = p.returncode
        timed_out = False
    except subprocess.TimeoutExpired as e:
        out = ((e.stdout or b"").decode("utf-8", "replace")
               if isinstance(e.stdout, bytes) else (e.stdout or ""))
        code = None
        timed_out = True
    secs = time.time() - start
    fails = [ln.strip() for ln in out.splitlines()
             if FAIL_RE.search(ln) or re.search(r":\s*False\s*$", ln)]
    counts = [a or b for a, b in COUNT_RE.findall(out)]
    failcounts = [int(x) for x in FAILCOUNT_RE.findall(out)]
    if any(failcounts):
        fails.append("a count line reports failed tests")
    passed = sum(int(c) for c in counts) if counts else None
    if passed is None:
        n = len([ln for ln in out.splitlines() if re.match(r'\s*PASS\b|.*:\s*PASS\b|.*:\s*True\s*$', ln)])
        passed = n if n else None
    if timed_out:
        status = "TIMEOUT"
    elif code != 0:
        status = "ERROR"
    elif fails:
        status = "FAIL"
    elif TRACE_RE.search(out):
        status = "ERROR"
    elif passed is None:
        status = "OK (no count)"
    else:
        status = "OK"
    return status, passed, fails, secs, out, code


def main():
    ap = argparse.ArgumentParser(description="Run the Trabasist tests.")
    ap.add_argument("--all", action="store_true", help="include tests that need a VM or internet")
    ap.add_argument("--only", default="", help="run only files whose name contains this text")
    ap.add_argument("--timeout", type=int, default=600, help="seconds per file")
    ap.add_argument("-v", "--verbose", action="store_true", help="show full output of failing files")
    a = ap.parse_args()

    files = sorted(TESTS.glob("test_*.py"))
    if not a.all:
        files = [f for f in files if f.name not in SKIP_DEFAULT]
    if a.only:
        files = [f for f in files if a.only in f.name]
    if not files:
        print("No test files matched.")
        return 1

    total = 0
    bad = []
    nocount = []
    t0 = time.time()
    for f in files:
        status, passed, fails, secs, out, code = run_one(f, a.timeout)
        shown = "" if passed is None else str(passed)
        print("%-14s %-34s %5s  %5.1fs" % (status, f.name, shown, secs))
        if passed:
            total += passed
        if status == "OK (no count)":
            nocount.append(f.name)
        if status in ("FAIL", "ERROR", "TIMEOUT"):
            bad.append(f.name)
            for ln in fails[:10]:
                print("      " + ln)
            if status == "ERROR":
                print("      exit code: %s" % code)
            if a.verbose:
                print("      ---- output ----")
                for ln in out.splitlines():
                    print("      " + ln)
                print("      ---- end ----")

    print("")
    print("%d files, %d passed (counted), %.0fs" % (len(files), total, time.time() - t0))
    if nocount:
        print("No count line (exit 0): " + ", ".join(nocount))
    if bad:
        print("FAILED FILES: " + ", ".join(bad))
        return 1
    print("ALL CLEAN")
    return 0


if __name__ == "__main__":
    sys.exit(main())
