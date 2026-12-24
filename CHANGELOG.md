# Changelog

## v0.6.0 (2026-12-25)

Parity completion for the 2026 CVE modules, relay workflows, TLS defaults,
NXC modules, and NetExec v1.6.0 features ported to Rust.

### New / completed workflows

- **CVE-2026-70229 relay (`ovt ntlm switcheroo`)** -- full signed-SASL
  same-record LDAP reauthentication relay. Opens a signed and sealed NTLM
  LDAP session, relays the victim Type 1 inside a signed SASL Bind, and
  stacks Type 3 plus an LDAP ModifyRequest in one signed SASL record.
  Aliases: `ldap-reauth`, `ldap-signing-relay`.
- **DPAPI backup keys (`ovt secrets backupkeys`)** -- remote
  `lsadump::backupkeys` parity over LSARPC `LsarRetrievePrivateData` with
  SMB session-key DES decryption. Exports PVK and DER certificate files.
- **Trust keys (`ovt secrets trust`)** -- derive inter-realm AES256, AES128
  and RC4 trust keys from a clear-text trust password or an
  `LSA_AUTH_INFORMATION` blob.
- **MSSQL relay (`ovt ntlm mssql-relay`)** -- relay workflows against MSSQL
  with a default `SELECT @@VERSION` query or custom SQL.
- **NXC modules (`ovt nxc --list-modules`, `--module <name>`)** -- built-in
  module registry (`smb-signing`, `smb-v1`, `smb-admin`, `safe-shares`,
  `ldap-rootdse`, `tombstone`, `add-user`, `modify-group`, `ldap-ous`,
  `password-never-expires`, `get-scriptpath`, `unconstrained-delegation`,
  `winrm`, `rpc`, `psql-databases`, `mssql-get-sid`, `mssql-list-backups`,
  `mssql-local-hashes`, `mssql-databases`). Third-party Python modules are not
  supported.
- **NetExec v1.6.0 -- PostgreSQL (`ovt nxc psql`)** -- full PostgreSQL v3
  client in `overthrone_core::proto::postgres`: SSLRequest probe, TLS
  (accept-any, matching psycopg `sslmode=prefer`), trust/cleartext/MD5 and
  SCRAM-SHA-256 authentication, simple query, `pg_read_binary_file` download,
  large-object upload, and version/superuser/database checks.
- **NetExec v1.6.0 -- MSSQL extraction** -- `ovt mssql get-sid`,
  `ovt mssql list-backups`, and `ovt mssql local-hashes` plus matching NXC
  modules. SQL login hashes are classified (MSSQL 2012/2014/2017+) with
  hashcat modes.
- **NetExec v1.6.0 -- LDAP modules** -- `tombstone` (query/secrets/restore/
  delete via LDAP deleted-objects control) backed by new core helpers
  (`search_deleted_objects`, `restore_deleted_object`, `purge_deleted_object`,
  `add_user`), `add-user`, `modify-group`, `ldap-ous`,
  `password-never-expires`, `get-scriptpath`, and `unconstrained-delegation`.
- **NetExec v1.6.0 -- `safe-shares`** -- enumerates shares and probes
  read/write access without creating a file (`check_share_write_safe`,
  `probe_directory_writable`).
- **NetExec-style NXC options** -- `-o KEY=VALUE` module options, `--query`,
  `--database`, `--get-file REMOTE LOCAL`, and `--put-file LOCAL REMOTE`
  for `psql`/`mssql` checks.
- **EDR signatures** -- added HarfangLab, Cynet, Wazuh, and ArcticWolf to the
  EDR bypass product database.
- **Kerberos relay hardening** -- AP-REQ replay cache (5 minute TTL) rejects
  duplicate tickets before network I/O. Added SMB2 session-setup and WebDAV
  target support to the Kerberos relay dispatcher.
- **WmiExec on Linux** -- removed non-Windows guards; the pure-Rust path runs
  on all platforms.

### Security fixes

- Core ADCS, ESC8, SCCM, CES and certighost clients verify TLS certificates by
  default. A global opt-in (`--insecure-tls` or `OVERTHRONE_INSECURE_TLS=1`)
  restores the old behavior for lab targets.
- Shared file-permission helper restricts saved credentials, sessions and
  exported keys on Unix (0600) and Windows (`icacls`).
- Golden SAML now signs assertions with the real RSA private key and puts the
  base64 DER certificate in KeyInfo. Invalid key material fails instead of
  falling back to a digest.

### Verification

- `cargo check --workspace --lib --bins`: pass.
- `cargo clippy --workspace --lib --bins -- -D warnings`: pass.
- `cargo fmt --all -- --check`: pass.
- `cargo test --workspace --lib`: 2,555 passed, 2 ignored (live-DC only), 0 failed (core 1,398 / relay 291 / reaper 249 / hunter 159 / pilot 121 / crawler 121 / forge 107 / scribe 73 / viewer 36).
- `cargo test -p overthrone --bins`: 232 CLI tests in each of the 2 binaries pass (464 total).
- Core tests that write `.kirbi` files in `%TEMP%` were run in separate short-lived processes because Microsoft Defender's `Behavior:Win32/Mimikatz.O` rule kills the long-lived test process. All of them pass.
- Live domain controller, Entra tenant, and EDR/AV verification was not run.

## v0.5.1 (2026-12-23)

Security hardening, two new 2026 AD CVE modules, an expanded Sherlock
database, and documentation cleanup.

### New CVE modules

- **`ovt exploit smsa-hijack`** (aliases `smsa`, `cve-2026-118148`) --
  CVE-2026-118148 sMSA link hijack to SPN jacking. Probes the DC build over
  SRVSVC, finds sMSAs with SPNs, and reports exposure in dry-run mode by
  default. `--exploit` creates a computer linked through
  `msDS-HostServiceAccount`, renames `dNSHostName` to move the victim SPN,
  creates an attacker computer, registers the freed SPN, and requests a
  TGT/TGS. Created computers are deleted by default; `--no-cleanup` keeps
  them. Fixed builds: 26100.33822, 20348.5870, 17763.9487, 14393.9688.
- **`ovt exploit ldap-signing-bypass`** (aliases `switcheroo`,
  `cve-2026-70229`) -- CVE-2026-70229 assessment. Checks LDAP 389/TCP and the
  DC build against the October 2026 fix (KB5126646), then prints operator
  steps. This is assessment and guidance only; the signed-SASL
  reauthentication relay itself is not automated.
- Added both modules to the TUI wizard attack list and dispatch table.
- Sherlock vulnerability database expanded from 30 to 38 entries with
  CVE-2026-118148, -70229, -69821, -123387, -142726, -134152, -118146, and
  -83666. These new entries are not CISA KEV-flagged.

### Security fixes

- WAC compromise, ADCS UAF, and CES enrollment clients now verify TLS
  certificates by default. `accept_self_signed` is an explicit opt-in, and
  CES provides `EnrolmentWebServiceClient::new_insecure()` for lab CAs.
- Removed fixed temporary computer passwords (`Exploit123!`) from RBCD and
  sAMAccountName spoofing. Omitting `--password` now generates a random
  24-character password. ResetNightmare defaults to a random reset password,
  and the playbook recipes no longer embed a fixed password.
- Saved sessions, CLI configs, CLI profiles, and cached Kerberos TGT files are
  written with owner-only permissions (0600) on Unix.
- Viewer Basic auth and CSRF checks now use constant-time comparison.
- Viewer WebSocket auth bypass now applies only to `/ws` with a loopback
  `Origin` header. API routes cannot bypass auth with an `Upgrade` header.
- Loopback Origin checks now parse the authority and reject suffix tricks
  such as `http://localhost.evil.com`.
- Updated the WAC HTTP user-agent to use the package version.
- Clippy cleanup in the new modules and a few pre-existing lint hits.

### Documentation

- Removed the status/backlog tickmark tables from `README.md`. Honest status
  and gaps now live in this changelog, `PARITY_AUDIT.md`, and
  `OVT_vs_Traditional_Tools_Comparison.md`.
- Added new CVE commands to `README.md` and the CVE matrix in
  `COMMAND_LIST.md`.
- Updated parity docs for v0.5.1, including new CVE modules and remaining gaps.

### Verification

- `cargo check --workspace --lib --bins`: pass.
- `cargo clippy --workspace --lib --bins -- -D warnings`: pass.
- `cargo test --workspace --lib`: 2,512 passed, 0 failed (core 1,362, relay 284, reaper 249, hunter 159, crawler 121, pilot 121, forge 107, scribe 73, viewer 36).
- Live domain controller and network testing was not run.

## v0.5.0 (2026-10-23)

Big one. Six brand new commands, two new relay protocols, real Kerberos
ticket capture on the SMB listener, and enough under-the-hood work to make
the whole toolset sit alongside Impacket and NetExec rather than trailing
them.

### New commands

- **`ovt zerologon`** - ZeroLogon (CVE-2020-1472), the full chain in pure Rust
  and native SMB2 with signed Netlogon. `check` runs the deterministic
  empty-machine-password test, `probe` does the non-destructive 1-in-256
  verification (`--max-attempts` to tune it), and `exploit` performs the full
  bypass and blanks the DC machine account password via
  `NetrServerPasswordSet2`. Won't touch the DC without `--force`, and on
  success it prints the post-exploitation steps (DCSync and password
  restoration) instead of leaving you on your own.
- **`ovt printnightmare`** - PrintNightmare spooler checks and delivery:
  `check`, `exploit` (DLL path against a writable driver dir), `list` to walk
  printers and drivers, `delete` to clean up the dropper afterwards. Runs
  over an authenticated SMB session, or drops back to a null session when you
  don't have credentials yet. Giving `--username` without `--password` is a
  hard error rather than a half-login.
- **`ovt adws`** - LDAP-free domain enumeration over Active Directory Web
  Services. `enum` pulls users, groups, computers, OUs and domain trust info
  in one authenticated sweep; `search` runs a raw query with a custom filter,
  base DN and attribute set. Works where LDAP ports are filtered or you'd
  rather not touch them.
- **`ovt ticket`** - describes a captured ticket straight from disk:
  KIRBI, ccache or raw AP-REQ. Shows realm, sname, etypes, kvno, and all the
  timestamps, and flags whether a ticket is a TGT. `--format json|human`
  overrides the global output format just for this command.
- **`ovt events`** - clear and export Windows event logs remotely through
  MS-EVEN (`ovt events clear`, `ovt events backup`). `clear` targets a log by
  name (default `System`) or a full path; `backup` pulls a log off the box to
  anywhere reachable. Useful for the cleanup half of an engagement.
- **`ovt playbook`** - twenty-six task-oriented engagement recipes across the
  usual kill chain, every one written with the exact flags the CLI accepts
  (nothing copy-pasted from docs that drifted).

### Also inside existing commands

- **`ovt ntlm leak`** - generates the named-leak file family
  (`.library-ms`, `.searchConnector-ms`, `.url`, `.website`, `.scf`, and a
  `.lnk` best effort) that make Explorer authenticate straight to an attacker
  share - CVE-2025-24054, CVE-2025-24071, CVE-2024-43451. `--output-dir`
  writes them to disk, `--formats` picks a subset, `--bundle` prints the
  whole set base64 for pasting.
- **`ovt dump-lsass`** - the minidump parser now separates Kerberos keys the
  way mimikatz ekeys does: AES-256, AES-128, RC4-HMAC, plus named and WDigest
  plaintext, all emitted in hashcat-ready lines.
- **`ovt hunt`** - the vulnerability DB picked up six 2026 CISA-KEV entries
  (CVE-2026-96951, -56155, -21533, -32202, -21510, -21513), and
  actively-exploited flags now count as findings even when no KB is missing.

### Relay engine

- **File share mode on the SMB listener** (`--share-root`) - serves a local
  directory over SMB2 like Impacket's smbserver.py, without Python. Shares
  advertise properly, sessions can create directories and read/write files
  directly onto your attack box, and NTLM credential capture still fires on
  every session setup.
- **Kerberos capture** (`--krb5-capture --ticket-dir <dir>`) - the listener
  now pulls Kerberos tickets straight out of NTLM/BIND exchanges on SMB, with
  or without a full relay. Every save is a real `.kirbi` you can reuse. Add
  `--krb-key <hex>` and tickets are decrypted inline into `ptt_*` files
  carrying the session key, ready for pass-the-ticket.
- **SMTP and IMAP relay targets** - `smtp://` (EHLO, AUTH NTLM, and a real
  mail transaction on success) and `imap://` (CAPABILITY, AUTHENTICATE NTLM,
  both server's challenge styles) fill out the relay surface, so the focused
  coerced-auth flows now work against mail servers too.

### Quality of life

- Full sweep across the command tree: a number of subcommands used to panic
  the instant you ran them (argument collisions flagged only on that node),
  including parts of `printnightmare`, `certighost`, `adcs esc14`, `adws`,
  `events backup`, `graph path`, and `ntlm leak`. All fixed together; every
  `--help` path now renders cleanly.
- Reporting: findings can be exported as HTML alongside the existing
  Markdown, JSON, and CSV options.
- Reference docs (`COMMAND_LIST.md`, `README.md`) were regenerated and
  cross-checked against the actual CLI output, and the playbook entries were
  re-audited one by one against what the binary actually accepts.

## v0.4.8 (2026-09-20)

### SMB shell is now a real smbclient

`ovt smb shell` no longer drops into a `C$`-rooted directory walker. It behaves
like `smbclient //host/share -U user%pass`:

- **Opens directly on a share.** `-s/--share <SHARE>` selects it explicitly; when
  omitted the first readable non-`IPC$` share is chosen and printed. `--path`
  sets the initial remote directory.
- **`-c "ls; get a.txt; exit"`** one-shot mode, matching `smbclient -c`.
- **Full file-management command set**: `ls`/`dir`, `cd`, `pwd`, `lcd`, `lpwd`,
  `get`, `put`, `mget`, `mput`, `more`/`cat`, `del`/`rm`, `mkdir`/`md`,
  `rmdir`/`rd`, `rename`/`mv`, `du`, `stat`/`allinfo`, `shares`, `use`,
  `showconnect`, `reconnect`, `help`, `exit`.
- **`recurse`, `prompt`, `mask`** toggles drive wildcard transfers and `du`
  exactly as they do in smbclient, plus `!<cmd>` for a local shell escape.
- `ls` now prints smbclient's attribute column (`D`/`A` + `H`/`S`/`R`), byte size
  and mtime, because `Smb2Connection::query_directory_detailed()` keeps the
  `SMB2_FILE_DIRECTORY_INFORMATION` timestamps that used to be discarded.
- The interactive REPL's `smb shell` action now enters this same shell with the
  session it already holds instead of printing a "use ovt smb shell" hint.

### SMB2 signing: algorithm auto-detection + diagnostics

Server 2022 (build 20348) and Server 2025 announce AES-128-GCM in the
`SMB2_ENCRYPTION_CAPABILITIES` negotiate context but do not always sign with
AES-GMAC, and the previous code responded by *disabling signature verification*
after three failures -- which silently gave up on integrity instead of fixing it.

- New `SigningVariant` enum models the four real (KDF context, algorithm)
  combinations: `SMBSigningKey`+preauth-hash with CMAC or GMAC, and the 3.0.x
  `SmbSign` context with CMAC or GMAC.
- On the first packet whose signature does not validate, the connection probes
  every candidate against that exact packet and **pins the winner for the rest
  of the session** -- for signing outgoing packets as well as verifying incoming
  ones. Verification is only disabled if *no* candidate validates.
- New `ovt smb sign-diag -t <host>` prints the NTLM exported session key, the
  cumulative 64-byte pre-auth integrity hash, the cipher-predicted variant, the
  detected variant and **every candidate signing key**, so the values can be
  compared byte-for-byte against Impacket/NetExec or Wireshark's SMB2 dissector
  (`KDF_CounterMode(exported_session_key, b"SMBSigningKey\x00", preauth_hash, 128)`).
  This is the capture-comparison workflow the signing investigation needed.

### `ovt smb shares` reports what the server actually advertises

The table was built from a hard-coded list whenever SRVSVC enumeration failed,
which is why a Server 2022 DC answered `3 shares found, 0 readable` -- the three
administrative shares OVT guessed -- while the server advertises five. Both
causes of the enumeration failure are fixed:

- **The signing key derivation.** A 3.1.1 session with no pre-auth hash derived
  its signing key from the `SMBSigningKey` label paired with a `SmbSign`
  context. No implementation derives that pair, so every signed request was
  rejected with `STATUS_ACCESS_DENIED`, the `IPC$` tree connect failed and the
  `srvsvc` enumeration with it. `derive_signing_key` now uses the 3.1.1
  label/context pair or the 3.0.x one, never a mixture.
- **Where the variant is pinned.** It is now pinned from the server's own signed
  `SESSION_SETUP` response, before the first request goes out, and `TREE_CONNECT`
  walks the remaining candidates when the server answers `STATUS_ACCESS_DENIED`
  -- a rejected signature is indistinguishable from a share-permission denial on
  the wire. Probing a candidate logs at debug, so a session that pins correctly
  prints no alarming warnings.

With enumeration working, the table carries only server-reported data:

- New `ShareInfo` holds the SRVSVC `SHARE_INFO_1` the server returned -- name,
  `shi1_type` and `shi1_remark` -- so `ovt smb shares` prints a real `Type`
  (`Disk`/`IPC`/`Print`/`Device`, the label `smbclient -L` uses) and a real
  `Remark` (`Remote Admin`, `Default share`, `Logon server share`, ...), the
  same three columns `netexec smb --shares` prints.
- `Permissions` is `READ,WRITE` / `READ` / `-`, from a real tree connect plus a
  write probe. The probe now deletes the file it creates, so checking a writable
  share no longer leaves `__overthrone_test_*.tmp` behind.
- A row that did not come from an enumeration is marked
  `ShareAccessResult::enumerated == false`, and the CLI says so explicitly: the
  well-known share list is only probed when enumeration is unavailable, and it is
  never presented as the server's own answer.
- **SMB3 encryption is enabled only when the server asks for it.** MS-SMB2 §2.2.6:
  a host with an "encrypt SMB traffic" policy sets `SMB2_SESSION_FLAG_ENCRYPT_DATA`
  in its final `SESSION_SETUP` response, and the session then encrypts with the
  3.1.1 `SMBC2SCipherKey`/`SMBS2CCipherKey` derivations (or the 3.0.x
  `SMB2AESCCM` + `ServerIn `/`ServerOut` contexts). OVT advertised the capability
  but never used it; it now honours the flag and otherwise stays in plaintext,
  like `smbclient` and NetExec.
- Live-verified against the Server 2022 build 20348 DC (`LAINOSCP.local`, SMB
  3.1.1, signing required, AES-128-GCM cipher): five shares enumerated with their
  real types and remarks, and `ADMIN$`/`C$` correctly report no access for a
  non-administrative user -- which the host's own SMB client confirms.

### SMB paths and share roots

- **A bare `--path` is the share, not a path inside `C$`.** `ovt smb ls --path
  SYSVOL` used to tree-connect to `C$` and look for a directory called `SYSVOL`,
  so it reported whatever `C$` happened to allow (usually `ACCESS_DENIED`) and
  never touched the share the user named. The first component of `--path` /
  `--remote` is the share name -- what the help text always said -- and
  `get`/`ls`/`rm`/`mkdir`/`put` now share one tested `split_share_path` helper.
  Leading and doubled separators are accepted (`//SYSVOL/scripts`), and a value
  with no share name is rejected with a hint instead of silently probing `C$`.
- **`ls` works at a share root.** Opening the root sends an SMB2 CREATE with an
  empty name, which left the request body at 56 bytes -- one below the
  `StructureSize` Windows validates -- so Server 2022 answered
  `STATUS_INVALID_PARAMETER` (MS-SMB2 §3.3.5.9). CREATE requests are padded now,
  which also fixes the first command in `ovt smb shell`, since the shell opens on
  the share root.
- Live-verified against the Server 2022 DC: `ls --path SYSVOL` lists the root,
  `ls --path SYSVOL/LAINOSCP.local/Policies` walks into a GPO,
  `smb shell -s SYSVOL -c "ls; cd LAINOSCP.local; ls; pwd"` navigates and returns,
  and `smb get --path SYSVOL/LAINOSCP.local/Policies/{...F9}/gpt.ini` downloads
  the real 22-byte file.

### `ovt smb shares` prints the host banner, not just a table

- **The banner `nxc smb <host>` prints is now the first three lines of the
  command**: the real OS build, the name and domain the server answered with,
  whether signing is required, whether SMB1 is still accepted, the negotiated
  dialect, the credential the session was opened with, and an explicit
  `Enumerated shares` marker before the table.
- **The OS string is read off the wire, never guessed.** New
  `smb2::NtlmVersion` decodes the `Version` field the server itself puts in its
  NTLM challenge (`major.minor.build`, MS-NLMP §2.2.2.2 offset 48) and maps the
  build to its release name, so a Server 2022 DC reports
  `Windows Server 2022 Build 20348`. When a server withholds the field the
  release implied by the LDAP domain functionality level is used, and if that is
  unavailable too the line says so rather than inventing a version.
- **`smb shell`'s `pwd` prints a real UNC path.** It rendered `\\hostSYSVOL\...`
  -- the backslash between host and share was missing.
- **NTSTATUS codes are named.** `0xC000003A` printed as `(UNKNOWN)`; the table now
  covers the file, path, handle, share and account statuses an SMB client
  actually hits (`OBJECT_PATH_NOT_FOUND`, `OBJECT_NAME_COLLISION`,
  `SHARING_VIOLATION`, `FILE_IS_A_DIRECTORY`, `PIPE_NOT_AVAILABLE`, ...).
  A stale `0xC0000071 => INVALID_SMB` mapping is gone: that code is
  `STATUS_PASSWORD_EXPIRED`.

### `ovt smb spider` walks shares instead of guessing at them

- **No default filter.** The command used to search a built-in list of fourteen
  "interesting" extensions, so a share full of files reported
  `No matching files found`. `--extensions` is now opt-in and defaults to empty;
  with no filter every file is reported, extension or not.
- **Shares come from the server.** The hard-coded ten-name candidate list (`C$`,
  `Users`, `Shares`, `Public`, ...) is gone. The walk covers every share SRVSVC
  advertises as a readable disk share, or exactly the shares named with the new
  `-s/--share SYSVOL,NETLOGON`.
- **Recursion is real and reported.** Every sub-folder is descended
  (`--max-depth`, default 10); files nested four levels inside a GPO are found.
  A folder that cannot be listed is printed with the server's own error instead
  of being skipped silently, a directory at the depth limit says so, and
  `--show-dirs` prints each directory as it is entered with its entry count.
- **Every line carries real metadata**: the DOS attribute column, the size and
  the last-write time from `SMB2_FILE_DIRECTORY_INFORMATION`, plus the full UNC
  path, followed by a per-share summary and a total (`5 file(s) in 16
  director(ies)`).
- **Content search reads UTF-16.** `--grep`/`--regex` compared UTF-8 bytes, so
  every Windows policy, registry or INF file -- all written as UTF-16LE --
  matched nothing. Files are now decoded as UTF-16LE/BE (BOM or a
  zero-high-byte heuristic) with a UTF-8 fallback before matching, which is what
  makes `--grep Password` find `GptTmpl.inf`.

### Priority-3 completeness

- **Removed dead duplicate modules.** `crates/overthrone-cli/src/commands/enum_commands/`
  (`smbclient.rs`, `rpcclient.rs`, `ldap.rs`, `mssql.rs`, ~1,150 lines) was never
  declared in the module tree, so it was not even compiled, while duplicating the
  live implementations in `commands/rpc.rs`, `commands/ldap.rs` and `cmd_mssql`.
  The directory is gone; the maintained implementations are the single source of
  truth.
- **`ovt rpc createdomuser` is no longer a stub.** It now issues
  `SamrCreateUser2InDomain` (opnum 50) for real, parses the returned user handle
  and RID, and then writes the initial password, reporting NTSTATUS on failure.
- **`ovt rpc deletedomuser` is no longer a stub.** It now issues `SamrDeleteUser`
  (opnum 35) against the opened user handle and reports the real status code.
- **`SmbSession::delete_dir` and `SmbSession::rename`** added, backed by a new
  `Smb2Connection::set_file_info()` (SMB2_SET_INFO, `FileRenameInformation`) and
  the `FILE_DELETE_ON_CLOSE` directory-delete path -- these are what smbclient's
  `rmdir` and `rename` use.
- **Wizard `target_hosts` is populated properly.** It used to keep only
  `dnsHostName`, so any computer without a forward record vanished from the
  attack path. It now merges domain controllers discovered through the
  `_ldap._tcp.dc._msdcs.<domain>` SRV records (the DNS equivalent of following
  the LDAP `serverReferenceBL` backlink), falls back to the NetBIOS
  `sAMAccountName` (`DC01$` -> `DC01`, plus the FQDN for DCs), resolves every
  candidate to an address, and de-duplicates the result.

### Tests

- 6 new unit tests for the signing variants, the GMAC nonce (including the
  SIGNED-bit regression), FILETIME/attribute rendering and
  `FILE_RENAME_INFORMATION` layout; 5 new tests for the `smbclient` shell's path
  normalisation, wildcard matcher and tokenizer; 4 new tests for the SAMR
  create/delete builders.
- 1,223 core library tests and 201 CLI tests pass.
- `ovt smb shares` live-tested against a Server 2022 DC, including the
  `SHARE_INFO_1` type/remark parsing and the probed-share marker.

## v0.4.7 (2026-09-17)

### SMB 3.1.1 Signing Fix (critical)

- **AES-GMAC nonce correction**: the SMB 3.1.1 GMAC packet-signing nonce is now
  built exactly as Samba and MS-SMB2 §3.1.4.1 specify -- `MessageId` (8 bytes,
  little-endian) followed by `Flags & SMB2_HDR_FLAG_REDIRECT` (plus
  `SMB2_HDR_FLAG_ASYNC` for SMB2_CANCEL). The previous code embedded the full
  Flags word, including the SIGNED bit (0x08), so every signature Windows
  computed differed from ours and our signed packets were rejected. This broke
  `ovt exec` and every signed SMB 3.1.1 operation against Server 2019/2022/2025.

### LDAP

- **RootDSE base DN auto-correction**: short domain names (e.g. `-d LAINOSCP`) are
  corrected to the real naming context via an authenticated RootDSE probe.
- **Paged-search referral fallback**: a paged search that returns `rc=10` now
  retries without the paging control instead of failing.
- **`ovt ldap search --detailed`**: renamed from `--verbose` to avoid colliding
  with the global `-v` flag.

### New

- **`ovt nxc`**: NetExec-style multi-protocol host triage (smb/ldap/winrm/rpc).

## v0.4.6 (2026-09-10)

### SMB2 Protocol Compliance (WS2019/2022/2025)

- **Session setup body layout fix**: SecurityMode changed from 2-byte `<H` to 1-byte `<B` per Impacket's `SMB2SessionSetup`, matching the actual on-wire format that Windows servers expect. SecurityBufferOffset corrected from 89 to 88 (header 64 + body 24). This was the root cause of `STATUS_INVALID_PARAMETER` (0xC000000D) on session setup.
- **CreditCharge**: Session setup requests now send CreditCharge=1 (matching Impacket default) instead of 0.
- **SPNEGO single-mechanism**: NTLM auth now lists only NTLMSSP in NegTokenInit MechTypes (was listing both NTLMSSP + Kerberos). Multi-mechanism caused server rejection.
- **SMB 3.1.1 re-enabled**: Negotiate now offers all 5 dialects including 3.1.1 (was disabled during debugging).
- **NegotiateContextOffset parsing**: Corrected from body[48] to body[60] for SMB 3.1.1 negotiate responses. NegotiateContextCount corrected from body[52] to body[6]. These offsets match the `SMB2Negotiate_Response` structure in Impacket.

## v0.4.5 (2026-09-02)

### Bug Fixes

- **SMB null session support**: `ovt smb shares --target <IP>` now works without credentials when the target allows null sessions. Uses anonymous NTLM logon when no `-u/-p` provided.
- **S4U impersonation**: Added `--impersonate`, `--altservice`, `--force-forwardable` flags to `ovt kerberos get-tgs` for constrained delegation abuse (S4U2Self + S4U2Proxy flow).
- **PtH auth error messages**: NTSTATUS error codes now mapped to human-readable descriptions (e.g., `STATUS_LOGON_FAILURE (0xC000006D): Invalid username or password`). 35+ error codes mapped.
- **Kerberos ticket auth for exec**: `ovt exec -A ticket` now works instead of returning "not supported". Loads ccache/kirbi and uses Kerberos session setup.
- **WinRM execution**: `--method winrm` now dispatches to the actual WinRM executor instead of falling back to smbexec.
- **MSSQL NT hash auth**: `ovt mssql` now accepts `-A hash` with `--nt-hash` for NTLM hash authentication.
- **LDAP stability**: Added retry logic with exponential backoff (3 retries) for LDAP connection resets and broken pipes.
- **DCSync with ticket auth**: Pilot executor now properly handles ticket-based authentication for DCSync operations.

### New Features

- **TUI Wizard rework**: `ovt wizard --tui` no longer requires credentials at launch. Fill them in the TUI Target Config tab (Tab key) or set via env vars (`OT_DC_HOST`, `OT_DOMAIN`, `OT_USERNAME`, `OT_PASSWORD`). The TUI collects inputs and passes them to module execution.
- **SecLists wordlist auto-discovery**: Commands that need wordlists (kerberoast, asreproast, user-enum, spray) now auto-detect SecLists installation paths. Set `OT_SECLISTS_DIR` for custom location. Checks 15+ common paths across Kali, Parrot, Ubuntu, Arch.
- **`--target-ip` flag for exec**: Bypass DNS resolution with `ovt exec --target DC01.local --target-ip 10.0.0.1`.
- **BloodHound collect subcommand**: `ovt blood-hound collect` subcommand added with `--collection`, `--output-dir`, `--zip` flags.
- **Detailed share permissions**: `ovt smb shares` now shows share type (Admin/Disk/IPC), permission flags, and read/write counts.
- **Wordlist discovery module**: New `wordlist_discovery.rs` in `overthrone-core/src/crypto/` for unified wordlist path resolution.

### Internal

- Added `format_ntstatus()` function mapping 35+ NTSTATUS codes to human-readable messages.
- Added `connect_anonymous()` to SmbSession for null session support.
- Updated `to_exec_context()` to handle Kerberos ticket authentication.
- Pilot executor SMB/LDAP connect now handles ticket auth context.
- All tests pass, build compiles clean.

## v0.4.4 (2026-08-29)

### WS2022/WS2025 Compliance

- Enhanced NTLM negotiate flags with NEGOTIATE_SIGN, NEGOTIATE_SEAL, NEGOTIATE_128, NEGOTIATE_KEY_EXCH, and NEGOTIATE_56 for WS2025 DC compatibility
- Added NTLM session key derivation in raw LDAP SASL backend for WS2025 LDAP signing enforcement
- Added Kerberos AS-REQ FAST armoring via anonymous PKINIT armor ticket (RFC 6806)
- Added anonymous PKINIT armor TGT support for FAST armoring
- Added hmac_md5 primitive for NTLM session key computation

### DPAPI Remote Extraction

- Implemented DPAPI backup key retrieval via active LDAP session (queries CN=Microsoft,CN=System for PKEY blob)
- Added PKEY blob parser supporting v1/v2 structures (version + GUID + keyMaterial)
- Added remote DPAPI masterkey file reading via SMB from target user profile directories

### UX Improvements

- Improved `ovt exec --method auto` to try all execution methods (SmbExec -> PsExec -> WmiExec) instead of only two
- Replaced `unreachable!()` in DCOM execution path with proper error message
- Added debug logging for auto-exec fallback chain

### Bug Fixes

- Fixed collapsible if clippy warning in DPAPI PKEY parsing
- Fixed constant assertion clippy warning in netlogon_rce test
- Fixed bool assertion clippy warning in timeroast test
- Fixed missing parallel_safe field in qlearner test fixture

## v0.4.3 (2026-08-26)

### Bug Fixes

- SMB2 IOCTL buffer overflow retry now uses full max_transact_size instead of re-capping to 65536
- NTLMv2 identity now uppercases both username AND domain per MS-NLMP section 3.3.2
- SMB signing failures use an atomic counter (threshold of 3) instead of permanently disabling on first failure
- cmd.exe metacharacter escaping now covers %, !, (, ), \r, \n in addition to ^, &, |, <, >, "
- WMIExec output filename includes millisecond timestamp and random ID to prevent collisions
- SASL NTLM bind extracts NetBIOS domain from server challenge target_info (AvId=2) instead of using caller-provided FQDN
- SMB2 directory listing validates NextEntryOffset is forward-progressing and within buffer bounds
- IOCTL STATUS_PENDING retries increased to 7 with exponential backoff for loaded DCs
- LDAP connection timeout increased from 10s to 30s for large forests with Entra Connect
- NTLMv2 MsvAvTargetName fallback chain: AvId=3 (DnsHostName), AvId=1 (NbComputerName), AvId=5 (DnsDomainName)
- SecretsDump boot key extraction tries all ControlSetNNN (001-016) if the active one fails
- SMB negotiate order optimized: tries 3.0.2 first (works on 95% of envs), falls back to 3.1.1
- SMB connect timeout increased from 10s to 15s, now configurable for WAN environments

### New Features

- TUI Wizard (ovt wizard --tui): Interactive click-based module selection with full mouse support
  - 76 modules across 11 categories (Credential, Ticket, Execution, Lateral, PostEx, CVE, Coercion, Enum, AMSI/EDR Bypass, PowerUpSQL, PowerView)
  - Mouse controls: scroll wheel navigation, left-click select, right-click toggle, drag to scroll
  - Target configuration form with editable fields for DC, Domain, Username, Password, NT Hash
  - Live execution log and scrollable results viewer
- CVE-2026-41089 (Netlogon RCE): Unauthenticated RCE via stack-based buffer overflow in MS-NRPC
- CVE-2026-27912 (ResetNightmare): Kerberos password reset privilege escalation via PAC_REQUESTOR_SID bypass
- CVE-2026-33826 (AD RCE): Remote code execution via DRS input validation flaw
- CVE-2026-62818 (AD CS UAF): Use-after-free RCE in Active Directory Certificate Services
- Fallback wordlist updated with 97 passwords (up from 30), including 2026 seasonal patterns and WS2022/WS2025 defaults

### Documentation

- Fixed GOAD-Light references from WS2025 to WS2019 across README, COMMAND_LIST, and POC_REPORT
- Updated COMMAND_LIST.md with TUI Wizard section including keyboard and mouse controls
- Updated README.md with TUI Wizard technique row and quick taste command
- Added v0.4.3 changelog

### Internal

- All 1098+ tests pass, clippy clean across all crates
- New module files: wizard_app.rs, wizard_runner.rs, ad_rce.rs, adcs_uaf.rs, netlogon_rce.rs, resetnightmare.rs
