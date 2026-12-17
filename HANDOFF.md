# Trabasist V2: Project Handoff

Project owner: James Nganga | Written: 18 December 2026 | Covers: Phases 0 to 4 complete; Phase 5 built through pack 1, the end-to-end plan test and the secret guard, tested against fakes only (MikroTik live testing deferred to the end); Phase 7 complete except credential rotation; Phase 6 (Cisco) and Phase 8 not started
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
| 5 | MikroTik: read, backup, configure, end-to-end plan, secret guard | Built and tested against fakes only. Live testing on RouterOS deferred to the end. Pack 2 (tunnels) not built |
| 6 | Cisco | Not started. Next (see section 7) |
| 7 | Setup and quality | Done 18 Dec, except credential rotation (not built). See section 6 |
| 8 | Security pass, README, release 2.0.0 | Not started |

Free-form commands run through `execute_device_command` on Linux, Windows and MikroTik devices. Ordered change sets run through plans (`propose_plan`, `run_plan_step`, `revise_plan`, `get_plan_status`) on the same three platforms. `check_device_command` only classifies and files requests. `list_devices` shows the inventory (name, platform, tag, change mode). Cisco has no free-form execution and no classifier rules yet (everything is Tier 3 and execution is refused).

---

## 2. How the safety model works

- Every command gets a tier per platform. Tier 1 is read-only. Tier 2 is normal change. Tier 3 is critical. Unknown or ambiguous commands are Tier 3, never Tier 1. Chained, piped and encoded commands are at least Tier 3.
- Nothing is blocked by tier: Tier 3 means the owner must approve, not that it cannot be done. Any command can run as a single Tier 3 command with approval, or as a step in an approved plan.
- Devices carry a tag (`lab` or `production`, default `production`), a change mode flag (default off) and an optional `mgmt_interface` (MikroTik), read by `inventory.py`.
- Policy (`policy.decide`): Tier 1 runs automatically. Tier 2 runs automatically on a `lab` device with change mode on, and needs approval on `production`. Tier 3 always needs approval. Change mode off refuses change commands with no request filed.
- Approval is a signed, one-time record created only by the owner in a separate terminal command (`approve.py`, or the `trabasist-approve.cmd` launcher). Claude can request approval and cannot give it. No MCP tool approves or signs, and tests check this (also for the plan tools and for `list_devices`).
- sudo (Linux only) is part of what is approved: the approval is filed and checked on `sudo <command>`. `sudo -n -- ` is added by the SSH layer at send time only. Windows and MikroTik devices refuse `sudo`.
- Windows command text must reach PowerShell exactly as approved. The SSH shell is `cmd.exe`, so free-form Windows text may not contain a double quote or a percent sign and may not end in a backslash; use single quotes (`ssh_conn.windows_text_ok`). MikroTik text is sent as given, one exec channel, no wrapper.
- Pre-change backup: before the first Tier 2 or Tier 3 change on a device in a server session, Trabasist saves a backup on the device. A failed backup blocks the change and uses no approval. See section 5.
- Management guard: the classifier gets the device's address and `mgmt_interface`. See section 5.
- Secret guard: a command or plan step that sets a secret is refused outright on every platform, before it is classified, filed for approval or stored. The owner sets the secret on the device. See section 5.

---

## 3. Phases 2 and 3 in brief

Phase 2 files: `trabasist_server/db.py` (approval tables, immutability triggers), `approval_verify.py` (public key only), `approval_signer.py` (passphrase, scrypt, Ed25519, lockout; imported only by `approve.py` and tests), `approval_request.py` (`create_request`), and `approve.py` at the project root (`--set-passphrase`, `--list`, `ID`, `--deny ID`, `--watch`). Decisions: proof of approval is a long passphrase (16+ characters, never typed into chat); single-command approval lifetime 5 minutes; 5 wrong passphrases lock approving for 3 minutes (global); scrypt N=2^18, r=8, p=1; the key fingerprint is also pinned in `~/.trabasist/approval_key.sha256`.

Phase 3: `ssh_conn.run_exec` (one exec channel, no PTY, `RejectPolicy`, host keys from `known_hosts`, output ANSI-stripped and capped at `MAX_OUTPUT`, a nonzero exit adds an `[exit code N: ...]` note) and `tools/execute_command.py` (`execute_device_command(device, command, approval_request_id=None, sudo=False, case_id=None)`: validate, find device, classify, `policy.decide`, then refused / needs_approval (files a request, runs nothing) / approval verified and consumed immediately before sending / allowed). A connection failure after approval leaves the approval spent. Bounded `journalctl [-u svc] -n <1-500> --no-pager` is Tier 1.

---

## 4. Phase 4: Windows Server and plan approval

### Windows devices and access
- Two inventory entries for the one VM so the elevation stays visible: `winserver1` (`127.0.0.1:2223`, tag `production`, change mode off, credentials `WINSERVER1`, limited account `trabread`, read-only) and `winserver1-admin` (same VM, tag `lab`, change mode on, credentials `WINSERVER1ADMIN`, Administrator).
- NAT with a VirtualBox port forward, host `127.0.0.1:2223` to guest port 22. The OpenSSH firewall rule `OpenSSH-Server-In-TCP` covers Private and Public (lab VM only).
- The default SSH shell is `cmd.exe`. Commands are wrapped as `powershell.exe -NoProfile -NonInteractive -Command "..."`. An Administrator SSH session is already elevated.
- A fresh `powershell.exe` over SSH takes about 20 to 25 seconds for some cmdlets on a cold VM. Named read commands use a 60 s limit, free-form Windows commands 180 s.

### Windows classifier rules
Tier 2 (strict single shapes): `Restart-Service | Start-Service | Stop-Service -Name X`; `Set-Service -Name X -StartupType Automatic|Manual|Disabled`; `Install-WindowsFeature -Name X [-IncludeManagementTools]`. Protected services stay Tier 3: `sshd`, `winrm`, `dhcp`, `dnscache`, `nlasvc`, `netman`, `netprofm`, `lanmanserver`, `eventlog`, `mpssvc`, `bfe`, `termservice`, `rpcss`. Everything else is Tier 3.

### Plan approval
A plan is an ordered list of steps for ONE device, approved once by the owner. Tools Claude can call (none can approve, sign, edit or skip a step): `propose_plan(device, steps, case_id=None)`, `run_plan_step(plan_id, case_id=None)`, `revise_plan(plan_id, steps)`, `get_plan_status(plan_id)`. Each step is `{command, expect?, sudo?}`.

- A plan is stored as an approval request whose text is `PLAN {canonical json}`. The signature binds device, tier (highest among the steps), the exact steps and the expiry. At most 25 steps, 2000 characters per step, `expect` up to 200 characters. Lifetime 30 minutes.
- Filing is all or nothing. A plan with only read-only steps is refused. Filing the same plan twice returns the same plan.
- `plans` table: status `new`, `running`, `paused`, `done`; `next_step`; `inflight`; `results`; `parent_plan_id`. Triggers make the steps and links immutable and plans undeletable; the stored plan is re-hashed before every step.
- Each step: the approval is verified without consuming it, the step is claimed, re-classified and re-checked against the policy, then sent. A tier above the approved tier, or a policy that now refuses, fails the step before anything is sent.
- Pass or fail is mechanical (`evaluate_step`): the output must not end with an exit-code or read-limit note, and the optional `expect` text must be in the output.
- A failed step pauses the plan. Calling `run_plan_step` on a paused plan files a resume plan that needs a new approval. `revise_plan` files different remaining steps the same way.
- IMPORTANT for RouterOS: it often prints an error and still exits with status 0. Plans for MikroTik must include read-back steps with `expect` text (the example plan does).

---

## 5. Phase 5: MikroTik, backup, secret guard

### Commits on `v2`
| Commit | Work |
|---|---|
| `3f256a0`, `41c953b` | Step 1: MikroTik platform plumbing |
| `82517c7` | Step 2: read-only commands (named list and generic print rule) |
| `e4f3cd6` | Step 3: Tier 2 rules with management-address guard |
| `dde9149`, `99e8c77` | Step 4: pre-change backup gate; Windows snapshot split in two steps |
| `ac6bc5d` | Blank-to-internet example plan and end-to-end test (fake RouterOS) |
| `13d24d5` | Pack 1: `mgmt_interface` guard and switching shapes |
| `fb41359`, `5c0a321`, `86bc195`, `bdb573e`, `ec87ccf` | Secret guard patches 1 to 5 |

### Files
New: `tools/mikrotik_read.py`, `tools/mikrotik_change.py`, `tools/mikrotik_switching.py`, `tools/backup.py`, `tools/secret_guard.py`, `examples/mikrotik_internet_plan.json`. Changed: `command_allowlist.py` (`PLATFORMS` has `mikrotik`), `classifier.py`, `ssh_conn.py`, `execute_command.py`, `run_plan.py`, `run_device_command.py`, `plans.py`, `inventory.py`, `redact.py`.

### Classifier
- Signature: `classify(platform, command, mgmt_address=None, mgmt_interface=None)`. All call sites pass `getattr(dev, "address", None), getattr(dev, "mgmt_interface", None)`. A test fake of `classify` must accept extra arguments (`lambda platform, command, *args: ...`).
- Order for `mikrotik`: Tier 1 exact allowlist text, then the generic read rule, then bad input or shell syntax (Tier 3), then `mikrotik_change` shapes, then `mikrotik_switching` shapes, then `tier3:unknown`. `_NO_RULES_YET` holds only `cisco`.
- Tier 1, generic MikroTik: `<menu path> print [terse|detail|brief|without-paging|count-only]` for paths in `READ_PATHS`. Menus that can show secrets stay Tier 3. `/export` stays Tier 3 until `hide-sensitive` is verified on a real router.
- Tier 2 MikroTik: strict `key=value` add shapes (address, pool, DHCP server and network and client, srcnat masquerade, DNS set, NTP client set and servers add, routes). Only adding is Tier 2 (DNS and NTP `set` excepted). Changing, removing, disabling or moving is Tier 3. Firewall filter rules, users, passwords, services, reset and reboot are never Tier 2.
- Management guard: the inventory address is compared with new addresses and routes. If it is not a plain non-loopback IPv4 (a hostname, or `127.0.0.1` of a port forward), address and route adds are Tier 3.
- Pack 1: with `mgmt_interface` declared and not touched, bridge port add, bridge vlan add and bonding add are Tier 2; `/interface vlan add` and `/interface bridge add` are Tier 2 regardless. Otherwise Tier 3 with a reason.
- Linux Tier 1 additions: bounded `journalctl`, and (new 18 Dec) read-only `ifconfig`: `ifconfig`, `ifconfig -a`, `ifconfig <one plain interface name>`. Anything else with ifconfig (up, down, address, other flags, chained) is Tier 3. Windows `ifconfig` is Tier 3.

### Pre-change backup (`tools/backup.py`)
- Applies to all platforms; a failed backup blocks the change; once per device per server process (restarting Claude Desktop starts a new session); only Tier 2 and 3 trigger it. Called after the policy allows the change and before any approval is consumed; plans call it in `run_plan_step` before the step is claimed.
- `ensure_backup(dev)` returns `BackupResult(ok, detail, name)`, never raises, caches only successes, audits every step (tool `pre_change_backup`).
- Backup commands come from fixed templates and are the only commands sent without the classifier. Backups stay on the device, never go into the chat, and are never deleted automatically.
- Linux (sudo): `/var/backups/trabasist/etc-<ts>.tgz` of `/etc`, mode 600 in a 700 folder. Windows: two PowerShell steps into `C:\ProgramData\Trabasist\backups` (configuration snapshot, not a system image). MikroTik: `/export file=` and `/system backup save name=`, then `/file print` expecting both files (unverified on RouterOS). Cisco: no definition yet, so a change would be blocked.
- Tests that fake devices and SSH must stub the gate: `_backup.ensure_backup = lambda dev, **kw: _backup.BackupResult(True, "stubbed in this test", None)`.

### Secret guard (`tools/secret_guard.py`)
- `find_secret(platform, command)` returns a `Finding(name, reason, shown, code)` or `None`, never the value. It catches `name=value` for password, passwd, passphrase, secret, private-key, preshared-key, psk, md5-key, auth-key, authentication-key and community (with any prefix); on Windows also `-Password`, `-AsPlainText`, `-SecureString`, `ConvertTo-SecureString` and `net user <name> <password>`; on Linux `passwd`, `chpasswd`, `htpasswd`, `smbpasswd` and `useradd`/`usermod -p`.
- Four entry points: `execute_device_command`, `check_device_command`, plan filing and `run_plan_step`. The refusal files no approval request. Audit text shows `[withheld by secret-guard rule: <label>]`, never the command.
- Not covered yet: Cisco words (`enable secret`, `snmp-server community`, `key-string`), which come with Phase 6.

### Blank-to-internet reality
A factory-reset router has no IP and no SSH. "Blank" means reset with no defaults, then a console or Winbox bootstrap: a management address on the LAN port, SSH enabled, and a full-rights user for Trabasist (password in `.env`, typed on the console, never through Claude). The example plan then does the rest. The README must say this.

---

## 6. Phase 7: setup and quality (done 18 Dec 2026)

### Commits on `v2`
| Commit | Work |
|---|---|
| `16a2f73` | Test runner `run_tests.py` |
| `f3b5b83` | 8 Dec HANDOFF.md pushed |
| `165be91` | `manage_device` edit and remove, `tools/device_manage.py`, `mgmt_interface` prompt in `add_device.py` |
| `7da4d6e` | `approve.py --watch` and the `trabasist-approve.cmd` launcher |
| `4076ef6`, `424f30f` | Audit labels: approved single runs and approved plan steps now say approved (not needs_approval) |
| `0ce1c07` | SSH key login: `keygen`, `activate-key`, `drop-password`, one shared auth helper |
| `2fd049a` | Tier 1 rule for read-only `ifconfig` (Linux) |
| `21e546d` | `LOGIN` column in `manage_device list` |
| `80ca124` | `list_devices` tool |

### Test runner
`python run_tests.py` runs every `tests\test_*.py`, sets `PYTHONPATH` itself, prints one line per file with the count, shows FAIL lines, and ends with `N files, M passed (counted), Ts` and `ALL CLEAN` or the failures. `python run_tests.py --only NAME` runs the files matching NAME. The exit code is real. Activate the venv first (`.\.venv\Scripts\Activate.ps1`).

### manage_device (terminal only, never an MCP tool)
`python -m trabasist_server.manage_device` with: `list` (name, address, port, platform, tag, change mode, login method, mgmt port), `edit NAME` (address, port, tag, change mode, mgmt port for MikroTik, saved login; becoming lab or turning change mode on needs the device name typed; an address or port change reads and confirms the new host key), `remove NAME` (keeps the login and host key if another device uses them; `.bak` files keep the previous copy), `keygen NAME`, `activate-key NAME`, `drop-password NAME`. Every change is audited (tool `manage_device`) with no password text.

### SSH key login
- `keygen NAME` creates an Ed25519 pair under `C:\Users\xtranet\.trabasist\keys` (outside the project; the inventory refuses a key file inside the project folder) and prints the public key and the install lines for the device. `activate-key NAME` does a test login with only the new key and saves `<LABEL>_KEY_FILE` in `.env` only if it passes; otherwise nothing changes. `drop-password NAME` removes the saved password and needs an active key. An optional `<LABEL>_KEY_PASSPHRASE` is supported.
- Decision (18 Dec): users may use a password, a key, or both. `kali-lab` is `key+password` and stays that way; `drop-password` is an optional command for key-only. `kali-lab` key: `KALI_KEY_FILE` in `.env`, key file `kali_ed25519_20261213-211958`.
- `list` LOGIN values: `key+password`, `key`, `password`, `missing`. It never prints a password or a key path.

### list_devices
Returns `name`, `platform`, `tag`, `change_mode` for each valid device, sorted, plus `count` and `skipped_entries` (invalid inventory entries). No address, port, credentials label, login method or management port. Read-only, one audit row, no approval role. Live check passed in Claude Desktop (18 Dec).

### Live checks (18 Dec, Claude Desktop, kali-lab)
`ifconfig` ran at once with no approval (Tier 1). `ifconfig eth0 down` filed approval request 20 and did not run; the owner denied it (it would have cut the NAT session). Earlier the same day `ifconfig` was Tier 3 and needed approvals 18 and 19.

### Decisions
- known_hosts tidy dropped: Trabasist uses the personal `C:\Users\xtranet\.ssh\known_hosts` (about 40 entries from ordinary ssh use). Unused entries are harmless because the connection looks up only the exact host and port of an inventory device. To remove one, the owner runs `ssh-keygen -R <host>`. Note in the README.
- Credential rotation is not built (scope 5.7). `manage_device edit` changes a saved login, and `keygen` plus `activate-key` replaces a key, which covers the manual cases.

---

## 7. Open items and what comes next

- **Order (8 Dec, still in force):** Phase 6 Cisco and pack 2, then Phase 8 (security pass, README, release), with MikroTik live testing at the end. Confirm with the owner at the start of the next chat.
- **Phase 6 Cisco (not started):** platform to be supplied (physical, GNS3 or Packet Tracer) and reachable by console or cable and resettable. Same philosophy as MikroTik: a generic `show <known topic>` rule across IOS, IOS-XE and NX-OS variants, `show running-config` approval-only, backup as `copy running-config` to flash, secret guard words for Cisco, `run_exec` and `command_allowlist.PLATFORMS` and `inventory` accept `cisco`, `_NO_RULES_YET` empties, `plans._normalize` accepts it, enable and config-mode handling (exec channel versus shell). Nothing built for one platform only.
- **Pack 2 (not built):** WireGuard (interface Tier 2, router generates its own private key; peer add Tier 3; a narrow read of public keys only), hub-and-spoke example plans (one plan per router), GRE, IPIP, EoIP and certificate-based IPsec as Tier 3. IPsec pre-shared keys typed on the router by the owner. Principle for Tier 2: add-only and grants no new access.
- **Credential rotation (Phase 7 leftover):** not built, see section 6.
- **Check in `ssh_conn.py`:** which login is tried first when a device has both a key and a password, and whether a key failure falls back to the password. Say so in the README. A successful run does not show which was used; only `activate-key`'s key-only test login proves the key works.
- **Install of the approve command:** `pyproject.toml` is untracked (pip install failed offline and setuptools was missing in the venv); the `trabasist-approve.cmd` launcher works without it. Decide in Phase 8 whether to commit a packaging file.
- **Unverified on real RouterOS (test at the end):** whether the exec channel and the strict host-key checks negotiate with RouterOS (especially v6); output formats; whether `print` needs `without-paging` over exec; menu paths and version pairs; the error text of a missing menu; the `/export`, `/system backup save` and `/file print` backup steps; the `/ping` output; `hide-sensitive`. Test targets: a CHR in VirtualBox (RouterOS 7.24.7 OVA downloaded, VM `vm`, not configured) and the LTE router (believed RouterOS 6) once available.
- **Ubuntu or another distro:** a second-distro check when a machine or VM is available. pacman, zypper, ufw, firewalld, iptables, nft and nmcli have no rules yet (Tier 3).
- **Small known items:** a denied or expired plan keeps the status `new`; the approval screen has not been reviewed for a plan with many steps; `approve.py` may re-classify steps itself (MikroTik address and route steps may show Tier 3 there, the safe direction); `test_check_port` is intermittent on network; `ifconfig` pattern covers Linux only.
- **README notes to write:** known limits (section 9), the key and password options, `drop-password` removes only the saved password and does not disable password login on the device, shared `known_hosts`, blank-router bootstrap, lab-first warning.

---

## 8. Test baseline (18 Dec 2026, all passing)

Run `python run_tests.py` from the project folder with the venv active. Last full run: **57 files, 2159 passed (counted), 286 s, ALL CLEAN.**

| File | Passed |
|---|---|
| test_allowlist | 39 |
| test_allowlist_batch1 | 104 |
| test_allowlist_batch2 | 39 |
| test_allowlist_windows | 58 |
| test_approval_core | 35 |
| test_approval_e2e | 26 |
| test_approval_request | 22 |
| test_approvals_schema | 19 |
| test_approve_cli | 24 |
| test_approve_plan | 26 |
| test_approve_watch | 18 |
| test_backup | 62 |
| test_check_port | 22 |
| test_classifier | 33 |
| test_close_case | 6 |
| test_device_setup | 31 |
| test_diag_common | 38 |
| test_env_read | 3 |
| test_execute_command | 45 |
| test_execute_tool | 8 |
| test_find_similar_cases | 8 |
| test_find_steps | 4 |
| test_hostkey_setup | 26 |
| test_import_config | 63 |
| test_inventory | 19 |
| test_inventory_tags | 24 |
| test_journal_tier1 | 32 |
| test_linux_exec | 24 |
| test_list_devices | 16 |
| test_log_step | 6 |
| test_lookup_error_code | 25 |
| test_manage_device | 79 |
| test_mikrotik_e2e | 19 |
| test_mikrotik_pack1 | 56 |
| test_mikrotik_plumbing | 40 |
| test_mikrotik_tier1 | 188 |
| test_mikrotik_tier2 | 113 |
| test_open_case | 5 |
| test_ping_host | 18 |
| test_plans | 80 |
| test_policy | 51 |
| test_report | 36 |
| test_run_device_command | 13 |
| test_run_plan | 47 |
| test_secret_guard | 93 |
| test_secret_guard_audit | 136 |
| test_secret_guard_check | 21 |
| test_secret_guard_plans | 40 |
| test_secret_guard_runtime | 17 |
| test_server_tools | 18 |
| test_ssh_conn | 6 |
| test_ssh_keys | 49 |
| test_step4_wiring | 31 |
| test_traceroute_host | 18 |
| test_windows_exec | 30 |
| test_windows_tier2 | 49 |
| test_wrong_hostkey | 1 |

Not in that run: `test_add_device`, `test_windows_live` and `test_dns_lookup` (they need a VM or internet); check how `run_tests.py` treats them and run them by hand when the VMs are up. `test_ssh_conn`, `test_run_device_command`, `test_hostkey_setup` and `test_wrong_hostkey` use the Kali VM or a local fake; read their output if a count looks low.

---

## 9. Known limits (state them in the README)

- The pin file raises the bar but is not absolute. Someone who can write both the database and the pin file, or edit the code, can swap the key. The design protects against attacks through the tools or the database, not against full control of the PC.
- Lockout only slows guessing through `approve.py`. Offline guessing from a copied database is slowed by scrypt and stopped by passphrase length.
- The classifier is a safety layer, not a guarantee. Change features are for lab devices first.
- `NOPASSWD: ALL` for the Trabasist account on a lab VM means anyone holding that login has root on that VM. The Administrator login on the Windows lab VM is the same kind of exposure.
- An approval is spent when used, even if the connection then fails. A plan approval is spent when the plan ends or pauses, and a failed plan needs a new approval. A failed backup uses no approval.
- A plan approval covers every step in the plan, so read the whole plan on the approval screen before approving.
- Free-form execution and plans are Linux, Windows and MikroTik only. Windows free-form text may not contain a double quote or a percent sign or end in a backslash.
- Windows memory, services and event log checks need the Administrator entry; the limited account is denied.
- MikroTik and Cisco support is unverified on real hardware until the live tests at the end. RouterOS errors can arrive with exit status 0, so plans need read-back steps.
- The management guard cannot prove that a default route does not carry the session, and cannot compare against a hostname or loopback device address.
- Backups are never deleted by Trabasist and accumulate on the device. The Windows backup is a configuration snapshot, not a system image.
- A plan covers one device and at most 25 steps; a multi-site build is several plans.
- The secret guard refuses only the secret shapes it knows. Anything else is still Tier 3 and the owner sees the exact text at approval. Audit text depends on `redact()`, which is pattern-based.
- A saved password means the device accepts password login from Trabasist. `drop-password` removes only the saved copy in `.env`; it does not turn off password login on the device.
- Trabasist shares the owner's personal `known_hosts`. Unused entries are harmless.

---

## 10. Test targets

- `kali-lab`: Kali Linux VM in VirtualBox, NAT with port forward `127.0.0.1:2222`, account `tsread`, tag `lab`, change mode on, login `key+password`.
- `winserver1`: Windows Server 2025 VM (Evaluation) with OpenSSH Server, NAT port forward `127.0.0.1:2223`, `production`, change mode off, limited account `trabread`, password.
- `winserver1-admin`: the same VM, Administrator, tag `lab`, change mode on, password. Backups land in `C:\ProgramData\Trabasist\backups`.
- MikroTik: CHR 7.24.7 OVA imported into VirtualBox as `vm`, not configured. The LTE router (model and RouterOS version not yet known) is not available. Cisco: platform not yet chosen.
- Ubuntu machine or VM: for the other-distro checks, when available.
- Credentials are referred to by name in `devices.json` (`KALI`, `WINSERVER1`, `WINSERVER1ADMIN`) and live in `.env`; the key file path is `KALI_KEY_FILE`. No secrets in plans, commands, case records, logs or the repository. The approval passphrase is not recorded anywhere in the project.

---

## 11. How we work

- One phase per chat inside the project. Update `HANDOFF.md` and this file at the end of each phase (they are identical copies). Remove older handoff files from the project files when a new one is added.
- Changes to existing files go in as patch scripts written to a file under `$HOME` and run with `python`. Each script finds every marker line exactly once BEFORE writing anything, and refuses to write otherwise; it refuses to run twice and keeps each file's line endings (match whole lines, not multi-line text). Do not nest triple quotes inside a patch script. New files are written from PowerShell with a single-quoted here-string (`@'` ... `'@ | Set-Content -Encoding ascii`) and a `Test-Path` guard. Use a new file name for each new script in `$HOME`.
- Confirm the exact key names and function signatures in the real code before patching it. Send source files as attachments (copy them to `$HOME\send`, clear it first, drag them in); do not attach `.env` or `devices.json`.
- Run the affected tests (`python run_tests.py --only NAME`), then the full run at the end of a step. Read the output BEFORE committing. Commit only on a clean run, and add files by name so stray files (`pyproject.toml`, `devices.json.bak*`, `.env`) stay out. Git's LF to CRLF warnings are harmless.
- Test fakes: devices in older tests are `SimpleNamespace` objects without `address`, `port` or `mgmt_interface`. A fake `classify` must take extra arguments. Tests that run real changes through `execute_device_command` or `run_plan_step` must stub the backup gate.
- Restart Claude Desktop from the tray (Quit, then open) after any change to `server.py` or the tools, because the server loads its code at start. This also starts a new backup session.
- The audit table is `audit_log` (columns `id, created_at, tool, device, command, result_summary, tier, decision, rule, tag, change_mode`). Check claims about what happened against it before changing code.
- Audit and guard wording must avoid the words secret, password and token followed by a space, `=` or `:`, or `redact()` garbles them.
- PowerShell notes: `python -c "..."` with double quotes inside breaks, so write a script file instead. Use single-quoted patterns in `Select-String`. Typing the path of a `.py` file runs it with the default program. Typing a folder path does not change directory; use `Set-Location`. After a restart, run `Set-Location C:\Users\xtranet\trabasist` and `.\.venv\Scripts\Activate.ps1`. `<NUMBER>` in a command is a placeholder; PowerShell rejects the angle brackets.
- Developer diagnostic scripts under `$HOME` that call `ssh_conn.run_exec` directly bypass the gates by design. Keep them read-only and for the owner's own PC only.
- Test counts in new test files are reported by the files themselves; do not rely on a predicted number.
- The phase checks in scope section 8 are the definition of done.
