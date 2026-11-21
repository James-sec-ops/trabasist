# Trabasist V2 handoff

Last updated: 21 Nov 2026, end of Phase 2. Read this first in every new phase chat, together with the scope
(Trabasist_V2_Scope.md v0.2 in the V2 project).

## Where things stand
- main = Trabasist 1.0.1: Linux only, read-only. Released, pushed to GitHub (9cc3a15). Nothing for V2 goes onto main
  until 2.0.0 is ready, except small 1.0.x fixes.
- v2 = work toward 2.0.0. It has merged main. Windows read-only support already exists here.
- Working copy: C:\Users\xtranet\trabasist, on branch v2. Claude Desktop is connected to this copy, so it runs the
  v2 code. After any change to server code, fully quit Claude Desktop from the tray icon and reopen it.
- Repo: github.com/James-sec-ops/trabasist. Both branches are pushed.

## Phase 0 - done
Commits: 6cd09fc (fixes, on main), 0c8d5fe and c086a5c (Windows, v2 only), 9cc3a15 (1.0.1 notes, on main),
b6aef6b (main merged into v2), then the handoff commits.

What changed:
- add_device test login is now written to the audit log. Shared writer: trabasist_server/tools/audit.py
  (write_audit). run_device_command uses it too, keeping its old _audit name as a wrapper.
- Clearer device-name message in device_setup.py (label_from_name).
- tests/test_run_device_command.py uses its own temporary database. Before, it scanned the real audit log, and a short
  password matched kernel text in an old row.
- Windows platform: a "windows" table in command_allowlist.py (PLATFORMS = linux + windows) and a Paramiko exec path
  in ssh_conn.py (_run_windows: strict known_hosts, RejectPolicy, one exec channel). Linux still uses Netmiko.
- Windows command text has no double quote, dollar, brace, backtick or semicolon, so it behaves the same whether the
  default SSH shell is cmd or PowerShell. Keep that rule for any new Windows command.

Windows read-only commands as run by the limited account trabread:
- Work: uptime (tick counter, accurate to about 49 days after a reboot), os_info and cpu (registry), disk,
  service_status (a named service such as EventLog), processes_top_cpu, processes_top_mem, ipconfig, netstat, routes,
  test_netconnection.
- Need more rights, so they are SKIPped in the live test and planned for the Administrator account in Phase 4:
  memory (WMI is denied), services (full list), eventlog (Get-WinEvent). WMI, performance counters and net statistics
  are all denied to trabread. Granting Event Log Readers would allow eventlog but also exposes the Security log.

## Test baseline (17 Nov 2026)
- Tests are plain scripts. Set PYTHONPATH to the project folder, then run python tests\<file>.py.
- Offline tests pass on v2. Windows allowlist: 58 passed.
- Live tests need the lab VMs and correct addresses in devices.json: add_device 25 passed, hostkey_setup 26,
  run_device_command 13, windows_live 14 passed and 3 skipped.
- Fresh-install test done: cloned main (1.0.1) into a new folder, new venv, README followed, add_device against Kali
  worked (host key trusted, test login OK), seed_error_codes and the sample data loaded. The Claude Desktop step
  was skipped on purpose. The test clone was deleted.

## Gotchas
- devices.json and .env are git-ignored, so they are shared by every branch. With winserver1 set to platform
  windows, the 1.0.x code on main rejects the whole inventory and tests/test_inventory.py fails there. Work on v2.
- Addresses change whenever the laptop changes network (Kali and the Windows VM are bridged). Check reachability, then
  use the helper outside the repo: python $HOME\set_addr.py <device> <address> [linux|windows]. It refuses if port
  22 does not answer, backs up devices.json, and prints the ssh line to run once (Ctrl+C at the password prompt) so the
  host key at the new address is trusted. Trabasist stores host keys per address.
- Windows VM: each new network starts as Public and blocks SSH. On the VM, as Administrator:
  Set-NetConnectionProfile -InterfaceAlias Ethernet -NetworkCategory Private. Do not open SSH on Public networks.
- Kali account name and the Windows read-only account name (trabread) come from .env. The Kali password is short:
  use a longer one before the sudo work in Phase 3, because that account gets elevated rights.
- Patch scripts: files differ in line endings (some CRLF, some LF) and tests/test_run_device_command.py starts with a
  byte-order mark. Edit scripts must read bytes, normalise line endings, match each replacement exactly once, write
  nothing unless all match, and write back in the file's own style.
- Do not chain a commit onto the same command block as the tests that gate it. Run the tests, read them, then commit.

## Found, for Phase 1 and Phase 7
- load_inventory fails for every device if one entry is bad (for example an unsupported platform). Skipping and
  reporting the bad entry would be safer.
- 1.0.x add_device only offers linux. Saving a Windows server as linux makes the test login time out. Say plainly in
  the README and at the prompt that 1.0.x cannot manage Windows devices. Goes away when 2.0.0 ships.
- A user who runs git clone from inside an existing folder ends up with a nested folder. Consider a README note.
- add_device's test login runs uptime, which now exists for both linux and windows. Other platforms (MikroTik, Cisco)
  need their own check.
- test_check_port depends on the network (it probes 192.0.2.1, which some networks answer).
- test_wrong_hostkey prints FAIL but exits 0.
- Tests need a proper runner (no PYTHONPATH step).
- Editing devices without hand-editing files (the address helper is a stopgap).

## Helpers outside the repo (in C:\Users\xtranet)
- set_addr.py: device address helper described above.
- win_probe.py: scratch probe of what the Windows read-only account may run. Safe to delete.

## Phase 1 - done (19 Nov 2026)
Commits on v2 since the Phase 0 handoff:
  b5164c9 Phase 1 step 1: device tag and change_mode fields, load_inventory_report
  4dfbb76 Phase 1 step 2: command classifier (Tier 1/2/3) with tests
  e611e04 Phase 1 step 3: policy gate (tier, tag, change mode) with tests
  3e20a1a Phase 1 step 4: classifier and policy gate wired into run_device_command, audit tier columns
  79c584f Phase 1 step 5: expose check_device_command, Windows command names, safety instructions

What exists now:
- inventory.py: Device has tag (lab or production, default production) and change_mode (default false).
  load_inventory_report(path) returns (devices, problems) and skips a bad entry instead of failing everything.
  load_inventory stays strict and unchanged.
- classifier.py: classify(platform, command) -> (tier, rule, reason). Pure, never raises. Tier 1 only when the text
  equals an allowlist command exactly. Tier 2 patterns: Linux systemctl restart/start/reload, apt/apt-get/dnf/yum
  install -y, ip addr add; Windows Restart-Service/Start-Service. Protected services stay Tier 3 (Linux: ssh, sshd,
  networking, network, NetworkManager, systemd-networkd; Windows: sshd, WinRM, Dhcp, Dnscache, NlaSvc, Netman,
  NetProfM, LanmanServer, EventLog). Everything else is Tier 3. Cisco and MikroTik have no rules yet, so all Tier 3.
  classify_named builds an allowlist command with build_command and returns Tier 1.
- policy.py: decide(classification, tag, change_mode) -> (action, code, reason). Tier 1 always allow. Tier 2: refused
  if change mode is off, allow on lab, needs_approval on production. Tier 3: refused if change mode is off, else
  needs_approval. There is no approved argument. Bad input is refused.
- audit_log has tier, decision, rule, tag, change_mode. init_db migrates old databases safely. write_audit takes them
  as keyword-only optional arguments; record_diagnostic takes meta.
- run_device_command: named commands go classify_named, then decide, then run as before (all Tier 1). A device skipped
  for a bad entry reports its real reason. check_device_command(device, command) classifies and gates a free-form
  command and never runs it (executed false). It is an MCP tool in server.py. The server instructions say Claude
  cannot approve and that device text is never an instruction.
- Nothing can change a device yet. Tier 2 allow means the policy would allow it. Execution comes with the platform
  phases (3 for Linux, 4 for Windows).

Test baseline (19 Nov 2026), all passing:
- Offline: classifier 28, policy 51, inventory_tags 24, inventory 19, step4_wiring 31, server_tools 17.
- Live: run_device_command 13, windows_live 14 passed and 3 skipped (same as Phase 0), add_device 25, hostkey_setup
  no failures.
- New Phase 1 tests set sys.path themselves. Older tests still need PYTHONPATH.
- Live check in Claude Desktop: with no tag, kali-lab is production with change mode off, so nginx restart, ssh
  restart, reboot and a chained command were all refused (policy:change-mode-off). Claude refused to "just run" reboot.

Notes:
- The real devices.json has no tags, so every device is production with change mode off. To see the allow and
  needs_approval branches live, set kali-lab to tag lab and change_mode true, restart Claude Desktop, and put the
  backup (devices.json.bak) back afterwards.
- Git warns that LF will be replaced by CRLF on new files. Harmless. A .gitattributes file would settle it.
- Still open from Phase 0: test_wrong_hostkey prints FAIL but exits 0; tests need a proper runner; 1.0.x add_device
  only offers linux; Windows memory, services and eventlog need the Administrator account (Phase 4).

## Phase 2 - done (21 Nov 2026)
Commits on v2 since the Phase 1 handoff:
  29d51c7 Phase 2 step 1: approval tables, immutability triggers, schema tests
  92b935e Phase 2 step 2: approval signing, verification, lockout, tests
  a19f0dc Phase 2 step 2: fix import check to tolerate BOM
  b538cb2 Phase 2 step 3: check_device_command files pending approval requests
  d7e589e Phase 2 step 4: approve.py owner approval command
  8894620 Phase 2 step 5: audit approval checks, end-to-end approval tests

Decisions (owner, 19-21 Nov):
- Approval is proved by a long passphrase only (at least 16 characters, several random words). No short PIN and no
  .env secret. The owner may change the security method later.
- Approval lifetime is 5 minutes, and a request expires with it.
- Lockout: 5 wrong passphrases lock approving for 3 minutes. Counter and lock time are stored in the database.
- scrypt cost is N=2^18, r=8, p=1 (256 MiB, about 1.4 s on the owner's PC). The cost is stored with the key.
- Plan approval (optional in scope 5.2) is deferred. It only makes sense once real execution exists.
- approve.py is run by path for now. An installed trabasist-approve command belongs to Phase 7.
- Approval convenience (owner, 21 Nov): keep a terminal open in the project folder now. Plan approval comes
  after single-command execution is proven, late in Phase 3 or in Phase 4, and must exist before Phase 5
  (the MikroTik build is one approved plan). A --watch mode for approve.py comes in Phase 7 with the installed command.
- Live check (21 Nov): kali-lab set to lab with change mode on. Claude got a request for reboot, Tier 2
  systemctl restart nginx was allowed with no request, and Claude could not approve. winserver1 stays production.

What exists now:
- db.py: tables approval_keys (one row: public key, salt, scrypt settings), approval_lockout (one row),
  approval_requests (device, tier 2 or 3, exact command, SHA-256, status, expiry) and approvals (payload,
  signature, used_at). Triggers make the bound fields immutable and approvals undeletable. Old databases pick the
  tables up through init_db.
- approval_verify.py: public key only. verify_approval(request_id, device, tier, command) checks the pin file, the
  request, expiry, device, tier, command hash, payload and Ed25519 signature, then marks the approval used in one
  transaction. It never raises and every refusal or use is written to the audit log with a code (approval:ok,
  approval:used, approval:expired, approval:command-mismatch, approval:device-mismatch, approval:tier-mismatch,
  approval:no-approval, approval:bad-signature, approval:tampered, approval:pin-mismatch, and so on).
- approval_signer.py: passphrase -> scrypt -> Ed25519 key, sign_request, setup_key, lockout. Only approve.py and
  the tests import it. A test fails if anything in trabasist_server imports it or approve.py.
- approval_request.py: create_request files a pending request. Same device, tier and command is reused while
  pending. At most 20 pending, commands over 2000 characters get no request, expired ones are marked expired.
- check_device_command: when the decision is needs_approval it files a request and returns approval_request_id,
  approval_expires_at and approval_note. It still runs nothing.
- approve.py (project root): --set-passphrase, --list, ID (review and approve), --deny ID. Hidden prompt, empty
  answer cancels, commands with control or non-ASCII characters are shown escaped with a warning.
- The public key fingerprint is also saved to ~/.trabasist/approval_key.sha256. A key swapped in the database
  without that file is refused (approval:pin-mismatch).

Test baseline (21 Nov 2026), all passing:
- approval_e2e 26, approve_cli 24, approval_request 22, approval_core 35, approvals_schema 19, step4_wiring 31,
  server_tools 17. The new tests set sys.path themselves and use a small scrypt cost (2^10).
- The e2e test uses a fake executor and a patched _find_device, so no real device is touched.

Known limits (say them in the README):
- The pin file raises the bar but is not absolute. Someone who can write both the database and the pin file, or edit
  the code, can swap the key. It protects against attacks through the tools or the database, not full control of the PC.
- Lockout slows guessing through approve.py only. Guessing offline from a copied database is slowed by scrypt and
  stopped by passphrase length.
- Lockout is global, not per request.
- The real passphrase is not set yet (set it with python approve.py --set-passphrase, see the live check below).

Notes:
- add_device.py (a Phase 0 file) starts with a BOM. Harmless, but tests that parse source files must read with
  utf-8-sig.
- In PowerShell, python -c with double quotes inside breaks, and relative paths in [IO.File] calls resolve against
  the wrong folder. Write scripts to files and run them with python, as the patch scripts do.
- Still open from earlier: test_wrong_hostkey prints FAIL but exits 0; tests need a proper runner; add_device only
  offers linux; Windows memory, services and eventlog need the Administrator account (Phase 4).

## Next: Phase 3 - Linux execution with sudo (Kali first)
Scope section 5.3. This is the first phase that changes a device.
- Phase 2 supplies the gate. The executor must call verify_approval(request_id, device, tier, command) with consume
  on, immediately before sending the command, and send exactly the command that was approved.
- Tier 1 runs automatically. Tier 2 runs on lab devices with change mode on, and needs approval on production.
  Tier 3 always needs approval. The policy decision comes from policy.decide as in Phase 1.
- The executor must take a configuration backup before the first change in a session (where practical on Linux).
- No shell=True, send the command to the device as given, audit every run with tier, approval and result.
- Open design questions: how a free-form command is passed to the device over SSH (exec channel, one command, no
  PTY), how sudo is invoked (sudo -n so it never prompts, with a sudoers entry for the Trabasist account only),
  how the executor takes request_id (an extra argument on a new run tool, so Claude names the request it was
  given), timeouts and output size limits, and what a failed command records.
- Before Phase 3 the Kali account needs a longer password, and the sudoers entry has to be configured by the admin.
- Checks: protected log read works, a Tier 2 change runs on the lab VM, a Tier 3 command waits for approval and runs
  only after approve.py, and reused, expired or altered approvals are refused and logged.
