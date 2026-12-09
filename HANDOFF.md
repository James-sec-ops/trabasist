# Trabasist V2: Project Handoff

Project owner: James Nganga | Written: 8 December 2026 | Covers: Phases 0 to 4 complete; Phase 5 built through pack 1, the end-to-end plan test and the secret guard (5.2), with all MikroTik live testing deferred to the end of the project; Phase 6 onward not started
Repository: `github.com/James-sec-ops/trabasist`, branch `v2` (release target 2.0.0), folder `C:\Users\xtranet\trabasist`
Companion files: `Trabasist_V2_Scope.md` (scope v0.2, approved) and the repository's own `HANDOFF.md` (an identical copy of this file)

Use this file to start any new chat in the project. Read the scope for what V2 is. Read this file for where the build stands and how we work.

---

## 1. Where we are

| Phase | Work | Status |
|---|---|---|
| 0 | `v2` branch, baseline tests, 1.0.1 fixes, Windows half of `run_device_command` | Done |
| 1 | Command classifier, tiers, device tags, change mode off by default | Done (`d50ef45`) |
| 2 | Approval outside the chat, one-time approvals, audit log | Done (21 Nov 2026) |
| 3 | Linux execution with sudo, Kali first, then Ubuntu and other distros | Done on Kali (23 Nov). Open: Ubuntu or other distro check |
| 4 | Windows Server with admin rights, plus plan approval | Done and live-checked (27 Nov) |
| 5 | MikroTik: read, backup, configure, end-to-end plan | Built and tested against fakes only. Steps 1 to 4, pack 1, the end-to-end test and the secret guard (5.2) are committed and pushed. Live testing on RouterOS deferred to the end. Pack 2 (tunnels) not built |
| 6 | Cisco | Not started |
| 7 | Setup and quality: edit/remove devices, SSH keys, installed approve command, test runner | Not started |
| 8 | Security pass, README, release 2.0.0 | Not started |

Free-form commands run through `execute_device_command` on Linux, Windows and MikroTik devices. Ordered change sets run through plans (`propose_plan`, `run_plan_step`, `revise_plan`, `get_plan_status`) on the same three platforms. `check_device_command` only classifies and files requests. Cisco has no free-form execution and no classifier rules yet (everything is Tier 3 and execution is refused).

Decision (7 Dec): MikroTik live testing waits until the end. The laptop has no usable interfaces and no router hardware. A CHR 7.24.7 VM (the OVA, VM named `vm`) exists in VirtualBox but was not configured. Everything MikroTik below is unverified on real RouterOS.

---

## 2. How the safety model works now

- Every command gets a tier per platform. Tier 1 is read-only. Tier 2 is normal change. Tier 3 is critical. Unknown or ambiguous commands are Tier 3, never Tier 1. Chained, piped and encoded commands are at least Tier 3.
- Nothing is blocked by tier: Tier 3 means the owner must approve, not that it cannot be done. Any command can run as a single Tier 3 command with approval, or as a step in an approved plan (a plan is approved once as a whole).
- Devices carry a tag (`lab` or `production`, default `production`), a change mode flag (default off) and, new in Phase 5, an optional `mgmt_interface` (the port that carries the management session, hand-edited in `devices.json` for now), all read by `inventory.py`.
- Policy (`policy.decide`): Tier 1 runs automatically. Tier 2 runs automatically on a `lab` device with change mode on, and needs approval on `production`. Tier 3 always needs approval. Change mode off refuses change commands with no request filed.
- Approval is a signed, one-time record created only by the owner in a separate terminal command (`approve.py`). Claude can request approval and cannot give it. No MCP tool approves or signs, and tests check this (also for the plan tools).
- sudo (Linux only) is part of what is approved: the approval is filed and checked on `sudo <command>`. `sudo -n -- ` is added by the SSH layer at send time only. Windows and MikroTik devices refuse `sudo`.
- Windows command text must reach PowerShell exactly as approved. The SSH shell is `cmd.exe`, so free-form Windows text may not contain a double quote or a percent sign and may not end in a backslash; use single quotes (`ssh_conn.windows_text_ok`). MikroTik text is sent as given, one exec channel, no wrapper.
- Pre-change backup (new in Phase 5): before the first Tier 2 or Tier 3 change on a device in a server session, Trabasist saves a backup on the device. A failed backup blocks the change and uses no approval. See section 5.
- Management guard (new in Phase 5): the classifier gets the device's address and `mgmt_interface`, see section 4.
- Secret guard (new, 8 Dec): a command or plan step that sets a secret is refused outright on every platform, before it is classified, filed for approval or stored. It is not Tier 3: an approval cannot fix it, because the secret would already have passed through the chat. The owner sets the secret on the device. See section 5.

---

## 3. Phases 2 and 3 in brief (unchanged)

Phase 2 files: `trabasist_server/db.py` (approval tables, immutability triggers), `approval_verify.py` (public key only, `verify_approval`, audited), `approval_signer.py` (passphrase, scrypt, Ed25519, lockout; imported only by `approve.py` and tests), `approval_request.py` (`create_request`), and `approve.py` at the project root (`--set-passphrase`, `--list`, `ID`, `--deny ID`). Decisions: proof of approval is a long passphrase (16+ characters, never typed into chat); single-command approval lifetime 5 minutes; 5 wrong passphrases lock approving for 3 minutes (global); scrypt N=2^18, r=8, p=1; the key fingerprint is also pinned in `~/.trabasist/approval_key.sha256`.

Phase 3: `ssh_conn.run_exec` (one exec channel, no PTY, `RejectPolicy`, host keys from `known_hosts`, output ANSI-stripped and capped at `MAX_OUTPUT`, a nonzero exit adds an `[exit code N: ...]` note) and `tools/execute_command.py` (`execute_device_command(device, command, approval_request_id=None, sudo=False, case_id=None)`: validate, find device, classify, `policy.decide`, then refused / needs_approval (files a request, runs nothing) / approval verified and consumed immediately before sending / allowed). A connection failure after approval leaves the approval spent; a new request is needed to retry. Bounded `journalctl [-u svc] -n <1-500> --no-pager` is Tier 1.

Kali access: NAT with a port forward, `127.0.0.1:2222` to guest port 22. `kali-lab` is tag `lab`, change mode on, credentials `KALI`, account `tsread`, sudoers drop-in `/etc/sudoers.d/90-trabasist-lab` is `NOPASSWD: ALL` on the lab VM only.

---

## 4. Phase 4 and plan approval (unchanged), and Phase 5 changes

### Windows devices and access (Phase 4)

- Two inventory entries for the one VM so the elevation stays visible: `winserver1` (`127.0.0.1:2223`, tag `production`, change mode off, credentials `WINSERVER1`, limited account `trabread`, read-only) and `winserver1-admin` (same VM, tag `lab`, change mode on, credentials `WINSERVER1ADMIN`, Administrator).
- NAT with a VirtualBox port forward, host `127.0.0.1:2223` to guest port 22. The OpenSSH firewall rule `OpenSSH-Server-In-TCP` covers Private and Public (lab VM only).
- The default SSH shell is `cmd.exe`. Commands are wrapped as `powershell.exe -NoProfile -NonInteractive -Command "..."`. An Administrator SSH session is already elevated.
- A fresh `powershell.exe` over SSH takes about 20 to 25 seconds for some cmdlets on a cold VM. Named read commands use a 60 s limit, free-form Windows commands 180 s (`_WIN_MIN_TIMEOUT`, `_WIN_EXEC_TIMEOUT` in `ssh_conn.py`).

### Windows classifier rules (Phase 4)

Tier 2 (strict single shapes): `Restart-Service | Start-Service | Stop-Service -Name X`; `Set-Service -Name X -StartupType Automatic|Manual|Disabled`; `Install-WindowsFeature -Name X [-IncludeManagementTools]`. Protected services stay Tier 3: `sshd`, `winrm`, `dhcp`, `dnscache`, `nlasvc`, `netman`, `netprofm`, `lanmanserver`, `eventlog`, `mpssvc`, `bfe`, `termservice`, `rpcss`. Everything else is Tier 3.

### Plan approval (Phase 4)

A plan is an ordered list of steps for ONE device, approved once by the owner. Tools Claude can call (none can approve, sign, edit or skip a step): `propose_plan(device, steps, case_id=None)`, `run_plan_step(plan_id, case_id=None)`, `revise_plan(plan_id, steps)`, `get_plan_status(plan_id)`. Each step is `{command, expect?, sudo?}`.

- A plan is stored as an approval request whose text is `PLAN {canonical json}`. The existing signature binds device, tier (highest among the steps), the exact steps and the expiry. At most 25 steps, 2000 characters per step, `expect` up to 200 characters. Lifetime 30 minutes from filing.
- Filing is all or nothing. A plan with only read-only steps is refused. Filing the same plan twice returns the same plan.
- `plans` table: status `new`, `running`, `paused`, `done`; `next_step`; `inflight`; `results`; `parent_plan_id`. Triggers make the steps and links immutable and plans undeletable; the stored plan is re-hashed before every step.
- Each step: the approval is verified without consuming it, the step is claimed, re-classified and re-checked against the policy, then sent. A tier above the approved tier, or a policy that now refuses, fails the step before anything is sent.
- Pass or fail is mechanical (`evaluate_step`): the output must not end with an exit-code or read-limit note, and the optional `expect` text must be in the output. Claude's reading of the output plays no part.
- A failed step pauses the plan. Calling `run_plan_step` on a paused plan files a resume plan that needs a new approval. `revise_plan` files different remaining steps the same way.
- IMPORTANT for RouterOS: it often prints an error and still exits with status 0, so a step can "pass" by itself. Plans for MikroTik must include read-back steps with `expect` text (the example plan does). The end-to-end test shows a failing read-back pausing the plan.

---

## 5. Phase 5: MikroTik (steps 1 to 4, pack 1, end-to-end test)

### Commits on `v2`

| Commit | Work |
|---|---|
| `3f256a0`, `41c953b` | Step 1: MikroTik platform plumbing (all MikroTik commands Tier 3) and test fix |
| `82517c7` | Step 2: read-only commands (named list and generic print rule) |
| `e4f3cd6` | Step 3: Tier 2 rules with management-address guard (amended once to fix test fakes) |
| `dde9149` | Step 4: pre-change backup gate |
| `99e8c77` | Backup: Windows snapshot split into two steps |
| `ac6bc5d` | Blank-to-internet example plan and end-to-end test (fake RouterOS) |
| `13d24d5` | Pack 1: `mgmt_interface` guard and switching shapes (bridge ports, VLANs, bonding) |

### Files

New: `tools/mikrotik_read.py`, `tools/mikrotik_change.py`, `tools/mikrotik_switching.py`, `tools/backup.py`, `examples/mikrotik_internet_plan.json`.
Changed: `command_allowlist.py` (`PLATFORMS` now has `mikrotik`, built from `mikrotik_read.TABLE`), `classifier.py`, `ssh_conn.py` (`run_exec` accepts `mikrotik`; `run_command` routes `mikrotik` to `run_exec`), `execute_command.py`, `run_plan.py`, `run_device_command.py`, `plans.py`, `inventory.py` (`mgmt_interface`).

### Classifier

- Signature: `classify(platform, command, mgmt_address=None, mgmt_interface=None)`. All four call sites pass `getattr(dev, "address", None), getattr(dev, "mgmt_interface", None)` (`getattr` because older test fakes are `SimpleNamespace` devices without those fields). Any test that replaces `classify` with a fake must accept extra arguments (`lambda platform, command, *args: ...`).
- Order for `mikrotik`: Tier 1 exact allowlist text, then the generic read rule, then bad input or shell syntax (Tier 3), then `mikrotik_change` shapes, then `mikrotik_switching` shapes, then `tier3:unknown`. `_NO_RULES_YET` now holds only `cisco`.
- Tier 1, named: about 32 fixed read commands in `mikrotik_read.NAMED` (system, interfaces, bridge, addressing, routing, DHCP, firewall nat/filter, services, ntp, plus version pairs such as `wireless_v6` and `wifi_v7`).
- Tier 1, generic: exactly `<menu path> print [terse|detail|brief|without-paging|count-only]` where the path is in `READ_PATHS` (the named paths plus some extras). A menu missing on a given RouterOS version only returns an error from the router, which is harmless, so no version detection is needed. Menus that can show secrets are left out on purpose and stay Tier 3 (ppp secrets, users, wireless/wifi security, VPN clients, wireguard, BGP, OSPF interface authentication, VRRP, EoIP, GRE, SNMP, scripts, certificates). `/export` stays Tier 3 until `hide-sensitive` is verified on a real router.
- Tier 2 (`mikrotik_change`): strict `key=value` shapes, any key order, no quotes, no extra or repeated keys: `/ip address add`, `/ip pool add`, `/ip dhcp-server network add`, `/ip dhcp-server add`, `/ip dhcp-client add`, `/ip firewall nat add` (srcnat masquerade only), `/ip dns set`, `/system ntp client set`, `/system ntp client servers add`, `/ip route add` (default route allowed; gateway must be a plain IPv4 and not the management address). Only adding is Tier 2. Changing, removing, disabling or moving an existing object is Tier 3 (DNS and NTP `set` are the two exceptions). Firewall filter rules, users, passwords, services, reset and reboot are never Tier 2.
- Management-address guard: the inventory address is compared with new addresses and routes. If it is not a plain non-loopback IPv4 address (a hostname, or `127.0.0.1` of a port forward) the comparison is impossible, so address and route adds are Tier 3. A default route cannot be proven safe for the session; plan order (management changes last), the backup and the lab-only rule cover that.
- Pack 1 (`mikrotik_switching`): with `mgmt_interface` declared and not touched, Tier 2: `/interface bridge port add`, `/interface bridge vlan add`, `/interface bonding add`; `/interface vlan add` and `/interface bridge add` are Tier 2 regardless (a bridge add without a declared port carries a reminder in its reason). Without a declared port, or touching it, bridge port, bridge vlan and bonding are Tier 3 with a reason (needs approval, never blocked). Turning VLAN filtering on (`set`) is Tier 3.
- `/ping` is not Tier 1, so the example plan's final ping makes that plan Tier 3 (fine: a plan is approved as a unit).

### Pre-change backup (`tools/backup.py`)

- Decisions: applies to all platforms; a failed backup blocks the change (owner, 27 Nov); once per device per server process (restarting the server or Claude Desktop starts a new session); only Tier 2 and 3 trigger it.
- Where: `execute_device_command` calls the gate after the policy allows the change and before any approval is consumed (so a failed backup wastes no approval); plans call it in `run_plan_step` before the step is claimed, only when the plan's approval is `approved`. Tier 1 never triggers it. Failure results carry `backup_failed: true`.
- `ensure_backup(dev)` returns `BackupResult(ok, detail, name)`, never raises, caches only successes, audits every step (tool `pre_change_backup`, rule `backup:fixed`).
- The backup commands are built from fixed templates (only a digit timestamp varies) and matched against a strict pattern before sending. They are the only commands sent without the classifier; if anyone sends the same text free-form it is Tier 3. Backups stay on the device, never go into the chat, and are never deleted automatically (deleting is Tier 3; they pile up, clear old ones by hand, mind small-flash routers).
- Linux (all with sudo): `mkdir -p -m 700 /var/backups/trabasist`, `tar czf /var/backups/trabasist/etc-<ts>.tgz /etc`, `chmod 600` on it, `test -s` on it.
- Windows: two PowerShell steps into `C:\ProgramData\Trabasist\backups`. Step 1 (180 s): folder, `ipconfig /all`, `netsh advfirewall export`, services, then a check that no file for that timestamp is empty. Step 2 (600 s): `Get-WindowsFeature` to `features-<ts>.txt`, empty file throws. This is a configuration snapshot, not a full system backup. History: the first single-command version timed out at 180 s on a cold VM (audit 186); the two-step version passes in about 6 s warm.
- MikroTik: `/export file=trabasist-<ts>`, `/system backup save name=trabasist-<ts>`, then `/file print` (3 tries) expecting both files. Error words in the output block it even with exit status 0. Binary backups may be encrypted by default on newer RouterOS (unverified).
- Cisco and any other platform: no definition, so a change would be blocked (Cisco execution is refused anyway). Adding a vendor means one new definition in `_STEPS` and `_NAMES`.
- Test pattern: tests that fake devices and SSH stub the gate. After `import approve  # noqa: E402`, they set `_backup.ensure_backup = lambda dev, **kw: _backup.BackupResult(True, "stubbed in this test", None)` (done in `test_execute_command`, `test_run_plan`; `test_mikrotik_tier2` patches `ex.backup.ensure_backup`). `test_backup` tests the real gate logic.

### Live results (4 and 5 Dec 2026)

Kali: Tier 2 `systemctl restart cron` ran after backup steps 1 to 4 (audit 179 to 184); `/var/backups/trabasist` is `drwx------` root and the archive `-rw-------`. Windows: audit 190 to 193 show both backup steps ok, then `BACKUP OK`, then the Spooler restart; all four snapshot files non-empty. First Windows attempt refused after the 180 s timeout with no approval used (audit 186).

### Tests added (all against fakes, none on real RouterOS)

`test_mikrotik_plumbing` 40, `test_mikrotik_tier1` 188, `test_mikrotik_tier2` 113, `test_mikrotik_pack1` 56, `test_mikrotik_e2e` 19 (runs `examples/mikrotik_internet_plan.json` through the real plan code against a fake RouterOS, including a failing read-back and a revision), `test_backup` 62.

### Secret guard (5.2, 8 Dec 2026)

Commits on `v2`:

| Commit | Work |
|---|---|
| `fb41359` | patch 1: refuse secret-setting commands in execute_device_command, stronger redaction |
| `5c0a321` | patch 2: refuse plans with secret-setting steps |
| `86bc195` | patch 3: refuse secrets in check_device_command, tell Claude in the instructions |
| `bdb573e` | patch 4: stop secret-setting plan steps at run time |
| `ec87ccf` | patch 5: audit-safe wording |

Files: new `trabasist_server/tools/secret_guard.py`. Changed: `redact.py` (more secret names, quoted values now masked whole), `tools/execute_command.py`, `tools/run_device_command.py` (`check_device_command`), `plans.py` (`_normalize`, so `propose_plan`, `revise_plan` and resumes are covered), `tools/run_plan.py` (run time) and `server.py` (one sentence in `INSTRUCTIONS`).

How it works:
- `secret_guard.find_secret(platform, command)` returns a `Finding(name, reason, shown, code)` or `None`. It never raises and never returns the value.
- It catches, on every platform: `name=value` where the name is password, passwd, passphrase, secret, private-key, preshared-key, psk, md5-key, auth-key, authentication-key or community (with any prefix, such as `ipsec-secret=` or `wpa2-pre-shared-key=`). On Windows also `-Password`, `-AsPlainText`, `-SecureString`, `ConvertTo-SecureString` and `net user <name> <password>`. On Linux also `passwd`, `chpasswd`, `htpasswd`, `smbpasswd` and `useradd`/`usermod -p`.
- Four entry points: `execute_device_command`, `check_device_command`, plan filing (any bad step refuses the whole plan and files nothing) and `run_plan_step` (a plan filed before the guard existed: the step is not sent, the plan pauses).
- The refusal files no approval request. The message tells the person to set the secret on the device (console, Winbox or their own SSH session) and carry on.
- The audit log and the results show `[withheld by secret-guard rule: <label>]`, never the command.
- Wording rule for anything written to the audit log: `redact()` masks the word after secret, password, token and similar names when a space, `=` or `:` follows. Guard text uses labels with none of those (`password`, `ipsec-secret`) so the log stays readable. Patch 5 fixed the first version, which was garbled ("secret [REDACTED]").

Tests (all pass): `test_secret_guard` 93, `test_secret_guard_plans` 40, `test_secret_guard_check` 21, `test_secret_guard_runtime` 17, `test_secret_guard_audit` 136.

Live check on `kali-lab` (8 Dec, Claude Desktop): `chpasswd` was refused with no approval request (audit 195), and `systemctl restart cron` was classified Tier 2 and allowed (audit 196). The plan refusal was not tried live, because Claude declined to call the tool; it is covered by `test_secret_guard_plans` and `test_secret_guard_runtime`.

### Blank-to-internet reality

A factory-reset router with no configuration has no IP and no SSH. "Blank" means reset with no defaults, then a console or Winbox bootstrap: a management address on the LAN port, SSH enabled, and a full-rights user for Trabasist (password in `.env`, typed on the console, never through Claude). The example plan then does the rest. The README must say this.

---

## 6. Open items and what comes next

- **Order (8 Dec):** the secret guard is done. Next: (1) Phase 7 items; (2) pack 2 and Cisco; (3) MikroTik live testing at the end.
- **Secret guard: built (5.2).** Not covered: Cisco words (`enable secret`, `snmp-server community`, `key-string`), which come with Phase 6; any secret shape not listed in section 5 (it is still Tier 3 and the owner sees it at approval).
- **Pack 2 (not built):** WireGuard (interface Tier 2, router generates its own private key; peer add Tier 3; a narrow read of public keys only), hub-and-spoke example plans (one plan per router, since a plan is for one device), GRE, IPIP, EoIP and certificate-based IPsec as Tier 3 (they grant access). IPsec pre-shared keys: typed on the router by the owner. Packs 3 and 4 (dynamic routing without passwords, queues, DHCP relay, address lists) after that. Principle for Tier 2: add-only and grants no new access; anything that grants access stays Tier 3.
- **Phase 6 Cisco (not started):** same philosophy: a generic `show <known topic>` rule across IOS, IOS-XE and NX-OS variants, `show running-config` approval-only, backup as `copy running-config` to flash, nothing built for one platform only.
- **Phase 7:** `add_device.py` support for `mgmt_interface`, edit and remove devices, SSH keys, credential rotation, a proper test runner (no `PYTHONPATH` workaround; some old tests print FAIL and exit 0), installed `trabasist-approve` with `--watch`, stale `known_hosts` tidy, a `list_devices` tool. Planned order (8 Dec): the test runner first (one command, per-file counts, FAIL lines and real exit codes), then edit and remove devices with `mgmt_interface` in `add_device.py`, then the installed approve command with `--watch`, then SSH keys and credential rotation, then the small items.
- **Intermittent test:** `test_check_port` sometimes prints `FAIL  unreachable address is not open` and still exits 0; it depends on the network and passed on a later run. Several old tests print FAIL and exit 0, which the Phase 7 test runner fixes.
- **Unverified on real RouterOS (test at the end):** whether the exec channel and our strict host-key checks negotiate with RouterOS (especially v6); real output formats; whether `print` needs `without-paging` over exec; the menu paths and the version pairs; the error text of a missing menu; the `/export`, `/system backup save` and `/file print` backup steps; the `/ping` output; `hide-sensitive`. Planned test targets: a CHR in VirtualBox (RouterOS 7.24.7 OVA already downloaded, VM `vm`, not configured) and the LTE router (believed RouterOS 6) once available.
- **Ubuntu or another distro:** a second-distro check when a machine or VM is available. The classifier has apt, dnf and yum install patterns and systemctl and ip rules; pacman, zypper, ufw, firewalld, iptables, nft and nmcli have no rules yet (Tier 3).
- **Small known items:** a denied or expired plan keeps the status `new`; the approval screen has not been reviewed for a plan with many steps; it has not been checked whether `approve.py` re-classifies steps itself (if so, MikroTik address and route steps may show Tier 3 there, the safe direction).

---

## 7. Test baseline (8 Dec 2026, all passing)

Activate the venv first (`.\.venv\Scripts\Activate.ps1`; without it every import of `nacl`, `paramiko`, `dotenv` or `mcp` fails) and set the path (`$env:PYTHONPATH = (Get-Location).Path`). Run from the project folder. Use `-CaseSensitive`, and include `Error` so a crash cannot hide:

`Get-ChildItem tests\test_*.py | Where-Object { $_.Name -notin 'test_windows_live.py','test_add_device.py','test_dns_lookup.py' } | ForEach-Object { "== $($_.Name)"; python "tests\$($_.Name)" | Select-String -CaseSensitive 'FAIL|\d+ passed|Error' }`

| File | Passed |
|---|---|
| `test_plans` | 80 |
| `test_run_plan` | 45 |
| `test_approve_plan` | 26 |
| `test_windows_exec` | 30 |
| `test_windows_tier2` | 49 |
| `test_execute_command` | 44 |
| `test_execute_tool` | 8 |
| `test_server_tools` | 18 |
| `test_step4_wiring` | 31 |
| `test_linux_exec` | 24 |
| `test_ssh_conn` | 6 |
| `test_run_device_command` | 13 |
| `test_approval_e2e` | 26 |
| `test_approve_cli` | 24 |
| `test_approval_request` | 22 |
| `test_approval_core` | 35 |
| `test_approvals_schema` | 19 |
| `test_journal_tier1` | 32 |
| `test_classifier` | 30 |
| `test_policy` | 51 |
| `test_inventory` | 19 |
| `test_inventory_tags` | 24 |
| `test_add_device` | 25 (needs the Kali VM) |
| `test_backup` | 62 |
| `test_mikrotik_plumbing` | 40 |
| `test_mikrotik_tier1` | 188 |
| `test_mikrotik_tier2` | 113 |
| `test_mikrotik_pack1` | 56 |
| `test_mikrotik_e2e` | 19 |
| `test_secret_guard` | 93 |
| `test_secret_guard_plans` | 40 |
| `test_secret_guard_check` | 21 |
| `test_secret_guard_runtime` | 17 |
| `test_secret_guard_audit` | 136 |
| `test_windows_live` | 14 passed, 3 skipped (needs the Windows VM and the admin account) |

Others (all passing): `test_allowlist` 39, `test_allowlist_batch1` 104, `test_allowlist_batch2` 39, `test_allowlist_windows` 58, `test_device_setup` 31, `test_hostkey_setup` 26 (needs the Kali VM), `test_import_config` 63, `test_lookup_error_code` 25, `test_report` 36. Several older files print no count line (`check_port`, `close_case`, `diag_common`, `env_read`, `find_steps`, `import_config`, `log_step`, `lookup_error_code`, `open_case`, `ping_host`, `report`, `traceroute_host`, `wrong_hostkey`); check them by exit code. `test_ssh_conn`, `test_run_device_command`, `test_hostkey_setup` and `test_wrong_hostkey` need the Kali VM running; `test_dns_lookup` needs internet.

---

## 8. Known limits (state them in the README)

- The pin file raises the bar but is not absolute. Someone who can write both the database and the pin file, or edit the code, can swap the key. The design protects against attacks through the tools or the database, not against full control of the PC.
- Lockout only slows guessing through `approve.py`. Offline guessing from a copied database is slowed by scrypt and stopped by passphrase length.
- The classifier is a safety layer, not a guarantee. Change features are for lab devices first.
- `NOPASSWD: ALL` for the Trabasist account on a lab VM means anyone holding that SSH password has root on that VM. The Administrator login on the Windows lab VM is the same kind of exposure.
- An approval is spent when used, even if the connection then fails. A plan approval is spent when the plan ends or pauses, and a failed plan needs a new approval to continue. A failed backup uses no approval.
- A plan approval covers every step in the plan, so read the whole plan on the approval screen before approving. A Tier 3 step in the middle is covered by the same signature as the rest.
- Free-form execution and plans are Linux, Windows and MikroTik only. Windows free-form text may not contain a double quote or a percent sign or end in a backslash.
- Windows memory, services and event log checks need the Administrator entry (`winserver1-admin`); the limited account is denied.
- MikroTik and Cisco support is unverified on real hardware until the live tests at the end. RouterOS errors can arrive with exit status 0, so plans need read-back steps.
- The management guard cannot prove that a default route does not carry the session, and cannot compare against a hostname or loopback device address.
- Backups are never deleted by Trabasist and accumulate on the device. The Windows backup is a configuration snapshot, not a system image.
- A plan covers one device and at most 25 steps; a multi-site build is several plans.
- The secret guard refuses only the secret shapes it knows. Anything else is still Tier 3 and the owner sees the exact text at approval. Audit text depends on `redact()`, which is pattern-based.
- The guard runs when a plan is filed and again when each step runs, so a plan filed before the guard existed cannot send a secret.

---

## 9. Test targets

- `kali-lab`: Kali Linux VM in VirtualBox, NAT with port forward `127.0.0.1:2222`, account `tsread`, tag `lab`, change mode on.
- `winserver1`: Windows Server 2025 VM (Evaluation) with OpenSSH Server, NAT port forward `127.0.0.1:2223`, `production`, change mode off, limited account `trabread`.
- `winserver1-admin`: the same VM, Administrator, tag `lab`, change mode on. Backups land in `C:\ProgramData\Trabasist\backups`.
- MikroTik: CHR 7.24.7 OVA imported into VirtualBox as `vm`, not configured (no NAT forward, no Trabasist user, no `devices.json` entry). The LTE router (model and RouterOS version not yet known) is not available. Cisco: platform not yet chosen.
- Ubuntu machine or VM: for the other-distro checks, when available.
- Credentials are referred to by name in `devices.json` (`KALI`, `WINSERVER1`, `WINSERVER1ADMIN`) and live in `.env`. No secrets in plans, commands, case records, logs or the repository. The approval passphrase is not recorded anywhere in the project.

---

## 10. How we work

- One phase per chat inside the project. Update `HANDOFF.md` and this file at the end of each phase (they are identical copies).
- Changes to existing files go in as patch scripts written to a file under `$HOME` and run with `python`. Each script finds every marker exactly once in every file BEFORE writing anything, and refuses to write otherwise. Prefer single-line markers: files can have mixed line endings, and a multi-line marker once missed for that reason (the scripts convert `\n` to `\r\n` when a file is CRLF, which does not help a file with both). Do not nest triple quotes inside a patch script. New files are written with a `Test-Path` guard so nothing is overwritten. Helper scripts that already exist under `$HOME` (for example `show_audit.py`, `audit_rows.py`) are skipped by that guard, so use a new file name for a new script.
- Confirm the exact key names and function signatures in the real code before patching it. Send source files as attachments (copy them to a `$HOME\send` folder and drag them in); do not attach `.env` or `devices.json`. Clear the send folder first, since old copies there are stale.
- Run the affected tests, and the full list at the end of a step. Read the output BEFORE committing: do not put the commit in the same paste as the test run. Commit only on a clean run, and add files by name so stray files (`devices.json.bak*`) stay out.
- Test fakes: devices in older tests are `SimpleNamespace` objects without `address`, `port` or `mgmt_interface` (hence `getattr` at the `classify` call sites). A fake `classify` must take extra arguments. Tests that run real changes through `execute_device_command` or `run_plan_step` must stub the backup gate.
- Restart Claude Desktop after any change to `server.py` or the tools, because the server loads its code at start. This also starts a new backup session.
- The audit table is `audit_log` (columns `id, created_at, tool, device, command, result_summary, tier, decision, rule, tag, change_mode`). Check claims about what happened against it before changing code.
- PowerShell notes: `python -c "..."` with double quotes inside breaks, so write a script file instead. In `Select-String`, use single-quoted patterns. Typing the path of a `.py` file runs it with the default program; use `explorer /select,` or `Copy-Item` instead. Typing a folder path on its own does not change directory; use `Set-Location`. Relative paths in `[IO.File]` calls resolve against the wrong folder, so use Python for file edits. `add_device.py` starts with a BOM, so tests that parse source files must read with `utf-8-sig`. Git's LF to CRLF warnings are harmless. `<NUMBER>` in a command is a placeholder; PowerShell rejects the angle brackets.
- Developer diagnostic scripts under `$HOME` that call `ssh_conn.run_exec` directly bypass the gates by design. Keep them read-only and for the owner's own PC only.
- Test counts in new test files are reported by the files themselves; do not rely on a predicted number.
- The phase checks in scope section 8 are the definition of done.
- File delivery in this setup (8 Dec): files from the chat did not download. New files are written from PowerShell with a single-quoted here-string (`@'` ... `'@ | Set-Content -Encoding ascii`) and a `Test-Path` guard; files for Claude are copied with `Set-Clipboard` and pasted into the chat. Patch scripts stay in `$HOME`. Restart Claude Desktop from the tray (Quit, then open) after any change to the server or the tools.
- Guard and audit wording must avoid the words secret, password and token followed by a space, `=` or `:`, or `redact()` garbles them.
- Remove the old 27 Nov `handoff .md` from the project files: this file replaces it.
