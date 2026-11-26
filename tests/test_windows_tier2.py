"""Phase 4 step 3: Windows Tier 2 classifier rules. Pure functions, nothing is run."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from trabasist_server.tools.classifier import classify  # noqa: E402
from trabasist_server.tools.policy import decide  # noqa: E402

passed = failed = 0


def check(name, ok):
    global passed, failed
    if ok:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)


def t2(cmd, rule):
    c = classify("windows", cmd)
    return c.tier == 2 and c.rule == rule


def t3(cmd):
    return classify("windows", cmd).tier == 3


# Stop-Service
check("Stop-Service is Tier 2", t2("Stop-Service -Name Spooler", "tier2:windows:stop-service"))
check("Stop-Service is case-insensitive", t2("stop-service -name Spooler", "tier2:windows:stop-service"))
for svc in ("sshd", "SSHD", "mpssvc", "BFE", "TermService", "rpcss", "winrm", "EventLog"):
    check(f"Stop-Service {svc} is Tier 3 (protected)", t3(f"Stop-Service -Name {svc}"))
check("Stop-Service with -Force is Tier 3", t3("Stop-Service -Name Spooler -Force"))
check("Stop-Service with a space in the name is Tier 3", t3("Stop-Service -Name Spo oler"))
check("Stop-Service with a trailing space is Tier 3", t3("Stop-Service -Name Spooler "))
check("Stop-Service chained is Tier 3", t3("Stop-Service -Name Spooler; whoami"))
check("Stop-Service with non-ASCII is Tier 3", t3("Stop-Service -Name Spooler\u00e9"))

# existing rules still work
check("Restart-Service still Tier 2", t2("Restart-Service -Name Spooler", "tier2:windows:restart-service"))
check("Start-Service still Tier 2", t2("Start-Service -Name Spooler", "tier2:windows:start-service"))
check("Restart-Service sshd still Tier 3", t3("Restart-Service -Name sshd"))

# Set-Service
for mode in ("Automatic", "Manual", "Disabled"):
    check(f"Set-Service {mode} is Tier 2",
          t2(f"Set-Service -Name Spooler -StartupType {mode}", "tier2:windows:set-service-startup"))
check("Set-Service lower-case mode is Tier 2",
      t2("set-service -name Spooler -startuptype manual", "tier2:windows:set-service-startup"))
check("Set-Service -StartupType Boot is Tier 3", t3("Set-Service -Name Spooler -StartupType Boot"))
check("Set-Service without -StartupType is Tier 3", t3("Set-Service -Name Spooler"))
check("Set-Service with -Status is Tier 3", t3("Set-Service -Name Spooler -StartupType Manual -Status Stopped"))
for svc in ("sshd", "mpssvc", "TermService"):
    check(f"Set-Service {svc} is Tier 3 (protected)",
          t3(f"Set-Service -Name {svc} -StartupType Disabled"))

# Install-WindowsFeature
check("Install-WindowsFeature is Tier 2",
      t2("Install-WindowsFeature -Name Web-Server", "tier2:windows:install-feature"))
check("Install-WindowsFeature with management tools is Tier 2",
      t2("Install-WindowsFeature -Name DNS -IncludeManagementTools", "tier2:windows:install-feature"))
check("Install-WindowsFeature -Restart is Tier 3", t3("Install-WindowsFeature -Name DNS -Restart"))
check("Install-WindowsFeature with both flags is Tier 3",
      t3("Install-WindowsFeature -Name DNS -IncludeManagementTools -Restart"))
check("Install-WindowsFeature with a list is Tier 3", t3("Install-WindowsFeature -Name Web-Server,DNS"))
check("Install-WindowsFeature with a quoted name is Tier 3", t3("Install-WindowsFeature -Name 'Web-Server'"))
check("Uninstall-WindowsFeature is Tier 3", t3("Uninstall-WindowsFeature -Name Web-Server"))

# everything else stays Tier 3
for cmd in ("Restart-Computer", "Stop-Computer", "Remove-Item C:\\temp\\x.txt",
            "New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 10.0.0.5 -PrefixLength 24",
            "Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 8.8.8.8",
            "net user Administrator x", "powershell -enc AAAA", "Get-Process | Stop-Process"):
    check(f"stays Tier 3: {cmd[:40]}", t3(cmd))

# other platforms are not affected
check("Linux does not accept Stop-Service", classify("linux", "Stop-Service -Name Spooler").tier == 3)
check("Cisco has no rules", classify("cisco", "Stop-Service -Name Spooler").tier == 3)

# policy interplay
c = classify("windows", "Stop-Service -Name Spooler")
check("lab with change mode on: allowed", decide(c, "lab", True).action == "allow")
check("lab with change mode off: refused", decide(c, "lab", False).action == "refused")
check("production: needs approval", decide(c, "production", True).action == "needs_approval")
check("Tier 3 on lab still needs approval",
      decide(classify("windows", "Restart-Computer"), "lab", True).action == "needs_approval")

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
