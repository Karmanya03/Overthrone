//! NetExec-style multi-protocol host checker.
//!
//! `ovt nxc <protocol> <targets>` performs a single-shot, low-noise triage of a
//! host and reports the same fields traditional tooling does:
//!
//! * **smb**   -- SMB2/3 dialect, signing requirement, SMBv1 acceptance, and the
//!   host identity/functional level from the LDAP RootDSE.
//! * **ldap**  -- RootDSE identity, functional level, and whether an anonymous
//!   simple bind is accepted.
//! * **winrm** -- whether a WinRM HTTP listener answers with a 401 challenge.
//! * **rpc**   -- whether the DCE/RPC Endpoint Mapper (port 135) answers a bind.
//! * **psql**  -- PostgreSQL protocol probe (TLS, protocol version) and
//!   authenticated version/superuser/query/file checks.
//! * **mssql** -- TDS login, version, sysadmin check and optional SQL query.
//!
//! When credentials are supplied with the global `-u/-p/--nt-hash` flags the
//! checker also validates them and reports administrative access with the same
//! `(Pwn3d!)` marker NetExec uses.
//!
//! ## Modules
//!
//! `--list-modules` prints the built-in module registry and `--module <name>`
//! runs only the selected checks. Module options use `-o KEY=VALUE` (repeatable)
//! like NetExec's `-M <module> -o KEY=VALUE`. Modules are compiled-in Rust checks
//! (no dynamic loading); third-party NetExec Python modules are not supported.

use colored::Colorize;
use futures::stream::StreamExt;
use overthrone_core::mssql::{MssqlClient, MssqlConfig, mssql_hash_kind, mssql_hashcat_mode};
use overthrone_core::proto::postgres::{self, PostgresClient, PostgresConfig};
use overthrone_core::proto::{epm, ldap, netbios, smb, smb2};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::auth::{AuthData, Credentials};

// ===========================================================
//  CLI surface
// ===========================================================

/// Protocol to check. `all` runs every protocol against each target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum NxcProtocol {
    Smb,
    Ldap,
    Winrm,
    Rpc,
    Psql,
    Mssql,
    All,
}

impl std::fmt::Display for NxcProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Smb => "smb",
            Self::Ldap => "ldap",
            Self::Winrm => "winrm",
            Self::Rpc => "rpc",
            Self::Psql => "psql",
            Self::Mssql => "mssql",
            Self::All => "all",
        })
    }
}

const SMB_PORT: u16 = 445;
const LDAP_PORT: u16 = 389;
const WINRM_PORT: u16 = 5985;
const RPC_PORT: u16 = 135;
const PSQL_PORT: u16 = postgres::POSTGRES_PORT;
const MSSQL_PORT: u16 = 1433;

/// Extra per-run flags shared with protocol checks and modules.
#[derive(Debug, Clone, Default)]
pub struct NxcExtras {
    /// Raw `KEY=VALUE` module options from `-o/--option`.
    pub module_options: Vec<String>,
    /// SQL query for psql/mssql checks.
    pub query: Option<String>,
    /// Database to use (default: postgres for PSQL, master for MSSQL).
    pub database: Option<String>,
    /// Flat `[remote, local, ...]` pairs from `--get-file`.
    pub get_file: Vec<String>,
    /// Flat `[local, remote, ...]` pairs from `--put-file`.
    pub put_file: Vec<String>,
}

// ===========================================================
//  Built-in module registry
// ===========================================================

/// A compiled-in NXC module descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NxcModule {
    pub name: &'static str,
    /// Protocol this module belongs to; `All` means protocol-independent.
    pub protocol: NxcProtocol,
    pub description: &'static str,
    /// True when the module needs resolved credentials (validates auth).
    pub needs_creds: bool,
}

/// Registry of built-in modules. Keep in sync with [`run_module_check`].
pub const NXC_MODULES: &[NxcModule] = &[
    NxcModule {
        name: "smb-signing",
        protocol: NxcProtocol::Smb,
        description: "SMB2 signing requirement and dialect",
        needs_creds: false,
    },
    NxcModule {
        name: "smb-v1",
        protocol: NxcProtocol::Smb,
        description: "Probe whether the host still negotiates SMB1",
        needs_creds: false,
    },
    NxcModule {
        name: "smb-admin",
        protocol: NxcProtocol::Smb,
        description: "Validate credentials and check admin share access (Pwn3d!)",
        needs_creds: true,
    },
    NxcModule {
        name: "safe-shares",
        protocol: NxcProtocol::Smb,
        description: "Enumerate shares and test read/write access without writing files",
        needs_creds: true,
    },
    NxcModule {
        name: "ldap-rootdse",
        protocol: NxcProtocol::Ldap,
        description: "LDAP RootDSE identity, domain level and SASL mechanisms",
        needs_creds: false,
    },
    NxcModule {
        name: "tombstone",
        protocol: NxcProtocol::Ldap,
        description: "Query, restore, purge or harvest secrets from AD tombstones (options ACTION/ID/DN)",
        needs_creds: true,
    },
    NxcModule {
        name: "add-user",
        protocol: NxcProtocol::Ldap,
        description: "Add or delete a domain user (options NAME, PASSWORD, DELETE)",
        needs_creds: true,
    },
    NxcModule {
        name: "modify-group",
        protocol: NxcProtocol::Ldap,
        description: "Add or remove a user from a group (options GROUP, USER, ACTION)",
        needs_creds: true,
    },
    NxcModule {
        name: "ldap-ous",
        protocol: NxcProtocol::Ldap,
        description: "List organizational units with descriptions",
        needs_creds: true,
    },
    NxcModule {
        name: "password-never-expires",
        protocol: NxcProtocol::Ldap,
        description: "List accounts with DONT_EXPIRE_PASSWD (flags pwdLastSet=0)",
        needs_creds: true,
    },
    NxcModule {
        name: "get-scriptpath",
        protocol: NxcProtocol::Ldap,
        description: "List users with a logon scriptPath attribute",
        needs_creds: true,
    },
    NxcModule {
        name: "unconstrained-delegation",
        protocol: NxcProtocol::Ldap,
        description: "Flag accounts and computers with TRUSTED_FOR_DELEGATION",
        needs_creds: true,
    },
    NxcModule {
        name: "winrm",
        protocol: NxcProtocol::Winrm,
        description: "WinRM HTTP listener presence (401 challenge)",
        needs_creds: false,
    },
    NxcModule {
        name: "rpc",
        protocol: NxcProtocol::Rpc,
        description: "DCE/RPC Endpoint Mapper bind on port 135",
        needs_creds: false,
    },
    NxcModule {
        name: "psql-databases",
        protocol: NxcProtocol::Psql,
        description: "List non-template PostgreSQL databases",
        needs_creds: true,
    },
    NxcModule {
        name: "mssql-get-sid",
        protocol: NxcProtocol::Mssql,
        description: "Query the SQL server for its domain SID (NetExec mssql --get-sid)",
        needs_creds: true,
    },
    NxcModule {
        name: "mssql-list-backups",
        protocol: NxcProtocol::Mssql,
        description: "Enumerate database backups from msdb",
        needs_creds: true,
    },
    NxcModule {
        name: "mssql-local-hashes",
        protocol: NxcProtocol::Mssql,
        description: "Dump local SQL login password hashes with hashcat modes",
        needs_creds: true,
    },
    NxcModule {
        name: "mssql-databases",
        protocol: NxcProtocol::Mssql,
        description: "List databases with their owners",
        needs_creds: true,
    },
];

/// Format the built-in module list for `--list-modules`.
pub fn format_nxc_modules() -> String {
    let mut out = String::from(
        "Built-in NXC modules (compiled-in; third-party Python modules are not supported):\n",
    );
    for m in NXC_MODULES {
        out.push_str(&format!(
            "  {:<24} {:<7} {}{}\n",
            m.name,
            m.protocol.to_string(),
            m.description,
            if m.needs_creds { " [creds]" } else { "" }
        ));
    }
    out
}

/// Resolve requested module names, validating existence and protocol fit.
pub fn resolve_nxc_modules(
    protocol: NxcProtocol,
    requested: &[String],
) -> Result<Vec<&'static NxcModule>, String> {
    let mut out = Vec::new();
    for raw in requested {
        let name = raw.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        let module = NXC_MODULES.iter().find(|m| m.name == name).ok_or_else(|| {
            format!(
                "unknown module '{name}'; available: {}",
                NXC_MODULES
                    .iter()
                    .map(|m| m.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
        if protocol != NxcProtocol::All && protocol != module.protocol {
            return Err(format!(
                "module '{}' belongs to protocol {}, not {}",
                module.name, module.protocol, protocol
            ));
        }
        if !out.iter().any(|m: &&NxcModule| m.name == module.name) {
            out.push(module);
        }
    }
    Ok(out)
}

/// Parse `-o KEY=VALUE` tokens into an upper-cased option map.
pub fn parse_module_options(raw: &[String]) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    for item in raw {
        for token in item.split_whitespace() {
            if token.is_empty() {
                continue;
            }
            let Some((key, value)) = token.split_once('=') else {
                return Err(format!(
                    "invalid module option '{token}'; expected KEY=VALUE"
                ));
            };
            let key = key.trim().to_ascii_uppercase();
            if key.is_empty() {
                return Err(format!("invalid module option '{token}': empty key"));
            }
            map.insert(key, value.trim().to_string());
        }
    }
    Ok(map)
}

/// Pair flat `[a, b, ...]` CLI values into `(a, b)` tuples.
pub fn pair_file_args(values: &[String]) -> Result<Vec<(String, String)>, String> {
    if values.len() % 2 != 0 {
        return Err(format!(
            "--get-file/--put-file expects PAIRS of arguments, got {} value(s)",
            values.len()
        ));
    }
    let mut pairs = Vec::with_capacity(values.len() / 2);
    let mut it = values.iter();
    while let (Some(a), Some(b)) = (it.next(), it.next()) {
        pairs.push((a.clone(), b.clone()));
    }
    Ok(pairs)
}

// ===========================================================
//  Target expansion
// ===========================================================

/// Expand comma/whitespace separated targets, including IPv4 CIDR notation.
///
/// Network and broadcast addresses are omitted for prefixes `<= /30` so a
/// `/24` yields 254 hosts, matching NetExec's behaviour.
pub(crate) fn expand_targets(input: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in input {
        for part in raw.split([',', ' ', '\t', '\n']) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((addr, prefix)) = part.split_once('/')
                && let (Ok(ip), Ok(prefix)) = (addr.parse::<Ipv4Addr>(), prefix.parse::<u8>())
                && prefix <= 32
            {
                let base = u32::from(ip);
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                let network = base & mask;
                let broadcast = network | !mask;
                let (start, end) = if prefix <= 30 {
                    (network.saturating_add(1), broadcast.saturating_sub(1))
                } else {
                    (network, broadcast)
                };
                let mut cur = start;
                while cur <= end {
                    out.push(Ipv4Addr::from(cur).to_string());
                    if cur == end {
                        break;
                    }
                    cur += 1;
                }
                continue;
            }
            out.push(part.to_string());
        }
    }
    out.dedup();
    out
}

// ===========================================================
//  Report model
// ===========================================================

/// One protocol check against one host.
#[derive(Debug, Default)]
struct HostReport {
    protocol: &'static str,
    target: String,
    port: u16,
    host_name: Option<String>,
    /// Informational line (netexec's `[*]` row).
    info: Option<String>,
    /// Extra detail lines (query rows, module findings).
    extra: Vec<String>,
    /// Credential validation line (netexec's `[+]` row).
    cred: Option<String>,
    /// Administrative access confirmed.
    pwned: bool,
    /// Fatal error for this check (netexec's `[-]` row).
    error: Option<String>,
}

impl HostReport {
    fn new(protocol: &'static str, target: &str, port: u16) -> Self {
        Self {
            protocol,
            target: target.to_string(),
            port,
            ..Default::default()
        }
    }

    fn print(&self, only_positive: bool) {
        let host = self.host_name.as_deref().unwrap_or("");
        let head = format!(
            "{:<7} {:<15} {:<5} {:<15}",
            self.protocol, self.target, self.port, host
        );
        if let Some(info) = &self.info {
            println!("{} {} {}", head, "[*]".cyan().bold(), info.dimmed());
        }
        for line in &self.extra {
            println!("{} {} {}", head, "[*]".cyan().bold(), line.dimmed());
        }
        if let Some(cred) = &self.cred {
            let marker = if self.pwned {
                "[+]".green().bold().to_string()
            } else {
                "[+]".green().to_string()
            };
            println!("{} {} {}", head, marker, cred.green());
        }
        if let Some(err) = &self.error
            && !only_positive
        {
            println!("{} {} {}", head, "[-]".red().bold(), err.red());
        }
    }

    /// True when the check produced a usable result.
    fn is_positive(&self) -> bool {
        self.error.is_none() && (self.info.is_some() || self.cred.is_some())
    }
}

fn format_rows(columns: &[String], rows: &[Vec<Option<String>>]) -> Vec<String> {
    if columns.is_empty() {
        return Vec::new();
    }
    let header = columns.join(" | ");
    let mut out = vec![header.clone(), "-".repeat(header.len())];
    for row in rows {
        let vals: Vec<&str> = row.iter().map(|v| v.as_deref().unwrap_or("NULL")).collect();
        out.push(vals.join(" | "));
    }
    out
}

fn escape_ldap_filter(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            _ => out.push(ch),
        }
    }
    out
}

fn no_creds_report(protocol: &'static str, host: &str, port: u16) -> HostReport {
    let mut report = HostReport::new(protocol, host, port);
    report.error = Some("This module needs credentials (-u/-p or --nt-hash)".to_string());
    report
}

// ===========================================================
//  SMB checks
// ===========================================================

/// Build a NetBIOS-framed SMB1 `NEGOTIATE` request proposing SMB2 dialects too.
///
/// A server that still accepts SMB1 answers this with an `\xffSMB` negotiate
/// response; a server with SMB1 disabled drops the connection or answers with
/// `\xfeSMB` (SMB2). This mirrors how `smbclient -m NT1` and NetExec decide the
/// `SMBv1` column.
fn build_smb1_negotiate() -> Vec<u8> {
    let mut smb = Vec::with_capacity(64);
    smb.extend_from_slice(b"\xffSMB"); // Protocol
    smb.push(0x72); // Command = NEGOTIATE
    smb.extend_from_slice(&[0, 0, 0, 0]); // Status
    smb.push(0x18); // Flags
    smb.extend_from_slice(&[0x53, 0xc8]); // Flags2 (unicode + NT status)
    smb.extend_from_slice(&[0, 0]); // PID high
    smb.extend_from_slice(&[0u8; 8]); // Signature
    smb.extend_from_slice(&[0, 0]); // Reserved
    smb.extend_from_slice(&[0, 0]); // Tree ID
    smb.extend_from_slice(&[0, 0]); // Process ID
    smb.extend_from_slice(&[0, 0]); // User ID
    smb.extend_from_slice(&[0, 0]); // Multiplex ID
    smb.push(0); // WordCount
    let dialects: &[&[u8]] = &[b"\x02NT LM 0.12\x00", b"\x02SMB 2.002\x00"];
    let byte_count: usize = dialects.iter().map(|d| d.len()).sum();
    smb.extend_from_slice(&(byte_count as u16).to_le_bytes());
    for d in dialects {
        smb.extend_from_slice(d);
    }

    let mut framed = Vec::with_capacity(4 + smb.len());
    framed.push(0x00);
    let len = smb.len() as u32;
    framed.extend_from_slice(&len.to_be_bytes()[1..]);
    framed.extend_from_slice(&smb);
    framed
}

/// Convert an AD naming context (`DC=LAINOSCP,DC=local`) into a DNS domain
/// (`LAINOSCP.local`).
fn naming_context_to_dns(nc: &str) -> String {
    nc.split(',')
        .filter_map(|part| {
            let part = part.trim();
            part.strip_prefix("DC=")
                .or_else(|| part.strip_prefix("dc="))
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Probe whether the target still negotiates SMB1.
///
/// Returns `Some(true)` when the server replies with an SMB1 negotiate,
/// `Some(false)` when it answers with SMB2 or refuses, and `None` when the
/// probe could not run (port closed, timeout).
pub(crate) async fn probe_smb1(target: &str) -> Option<bool> {
    let addr = format!("{target}:{SMB_PORT}");
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .ok()?
    .ok()?;

    let req = build_smb1_negotiate();
    stream.write_all(&req).await.ok()?;

    let mut len_buf = [0u8; 4];
    let read = tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf)).await;
    let Ok(Ok(_)) = read else {
        return Some(false); // reset by peer => SMB1 disabled
    };
    let len = u32::from_be_bytes([0, len_buf[1], len_buf[2], len_buf[3]]) as usize;
    if !(4..=1 << 20).contains(&len) {
        return Some(false);
    }
    let mut body = vec![0u8; len];
    if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut body))
        .await
        .ok()?
        .is_err()
    {
        return Some(false);
    }
    Some(body.starts_with(b"\xffSMB"))
}

/// Check SMB: negotiate + identity, then optionally validate credentials.
async fn check_smb(target: &str, creds: &[Credentials]) -> HostReport {
    let mut report = HostReport::new("SMB", target, SMB_PORT);

    let neg = match netbios::smb_negotiate(target).await {
        Ok(n) => n,
        Err(e) => {
            report.error = Some(format!("SMB negotiate failed: {e}"));
            return report;
        }
    };

    // Host identity: the NTLM challenge AV_PAIRs (works unauthenticated even
    // when null sessions are disabled), enriched by the LDAP RootDSE when the
    // target also runs a directory service.
    let identity = smb2::Smb2Connection::probe_server_identity(target)
        .await
        .ok();
    let root = ldap::probe_rootdse_raw(target, false).await.ok();

    let host_name = identity
        .as_ref()
        .and_then(|i| i.dns_computer_name.clone())
        .or_else(|| identity.as_ref().and_then(|i| i.computer_name.clone()))
        .or_else(|| root.as_ref().and_then(|r| r.dns_host_name.clone()))
        .or_else(|| root.as_ref().and_then(|r| r.server_name.clone()));
    report.host_name = host_name.clone();

    // DNS domain: challenge first, then RootDSE, then derived from the naming
    // context when the DC does not publish `dnsDomainName`.
    let domain = identity
        .as_ref()
        .and_then(|i| i.dns_domain_name.clone())
        .or_else(|| identity.as_ref().and_then(|i| i.domain_name.clone()))
        .or_else(|| root.as_ref().and_then(|r| r.dns_domain_name.clone()))
        .or_else(|| {
            root.as_ref()
                .and_then(|r| r.default_naming_context.as_deref())
                .map(naming_context_to_dns)
        })
        .unwrap_or_default();
    let func_level = root
        .as_ref()
        .and_then(|r| r.domain_functionality.clone())
        .and_then(|s| s.parse::<u32>().ok());
    let os = func_level
        .map(ldap::domain_functionality_release)
        .unwrap_or("unknown");

    let smbv1 = probe_smb1(target).await;
    let smbv1_str = match smbv1 {
        Some(true) => "True".red().bold().to_string(),
        Some(false) => "False".to_string(),
        None => "unknown".to_string(),
    };
    let signing = neg.signing_required;

    report.info = Some(format!(
        "{os} (name:{name}) (domain:{domain}) (signing:{signing_req}) (SMBv1:{smbv1}) (dialect:{dialect})",
        name = host_name.clone().unwrap_or_else(|| "?".to_string()),
        domain = if domain.is_empty() {
            "?".to_string()
        } else {
            domain.clone()
        },
        signing_req = if signing { "True" } else { "False" },
        smbv1 = smbv1_str,
        dialect = neg.highest_dialect,
    ));

    // Credential validation (only when the operator supplied credentials).
    if let Some(c) = creds.first() {
        match try_smb_auth(target, c).await {
            Ok(pwned) => {
                report.cred = Some(cred_line(c, pwned));
                report.pwned = pwned;
            }
            Err(e) => report.error = Some(format!("SMB auth error: {e}")),
        }
    }

    report
}

fn cred_line(c: &Credentials, pwned: bool) -> String {
    let secret = match &c.auth {
        AuthData::Password(p) => p.clone(),
        AuthData::NtlmHash(h) => format!("[NT hash] {}", preview(h)),
        AuthData::KerberosTicket(t) => format!("[ticket] {}", preview(t)),
    };
    let domain = if c.domain.is_empty() { "." } else { &c.domain };
    if pwned {
        format!("{domain}\\{}:{secret} (Pwn3d!)", c.username)
    } else {
        format!("{domain}\\{}:{secret}", c.username)
    }
}

fn preview(s: &str) -> String {
    if s.len() <= 8 {
        s.to_string()
    } else {
        format!("{}...", &s[..8])
    }
}

/// Connect an SMB session with the given credentials.
async fn connect_smb(target: &str, c: &Credentials) -> Result<smb::SmbSession, String> {
    match &c.auth {
        AuthData::Password(p) => smb::SmbSession::connect(target, &c.domain, &c.username, p).await,
        AuthData::NtlmHash(h) => {
            smb::SmbSession::connect_with_hash(target, &c.domain, &c.username, h).await
        }
        AuthData::KerberosTicket(path) => {
            let ticket = smb::KerberosTicket::from_kirbi(path).map_err(|e| e.to_string())?;
            smb::SmbSession::connect_with_ticket(target, &c.domain, &c.username, ticket).await
        }
    }
    .map_err(|e| e.to_string())
}

/// Attempt SMB authentication and report whether administrative shares are
/// reachable (NetExec's `Pwn3d!` condition).
async fn try_smb_auth(target: &str, c: &Credentials) -> Result<bool, String> {
    let session = connect_smb(target, c).await?;
    Ok(session.check_admin_access().await.has_admin)
}

// ===========================================================
//  Other protocol checks
// ===========================================================

/// Check LDAP: RootDSE identity, functional level and anonymous-bind policy.
async fn check_ldap(target: &str) -> HostReport {
    let mut report = HostReport::new("LDAP", target, LDAP_PORT);

    let root = match ldap::probe_rootdse_raw(target, false).await {
        Ok(r) => r,
        Err(e) => {
            report.error = Some(format!("RootDSE probe failed: {e}"));
            return report;
        }
    };

    report.host_name = root
        .dns_host_name
        .clone()
        .or_else(|| root.server_name.clone());

    let func_level = root
        .domain_functionality
        .clone()
        .and_then(|s| s.parse::<u32>().ok());
    let os = func_level
        .map(ldap::domain_functionality_release)
        .unwrap_or("unknown");

    // `dnsDomainName` is often absent from the RootDSE; derive it from the
    // default naming context instead of printing a placeholder.
    let domain = root
        .dns_domain_name
        .clone()
        .or_else(|| {
            root.default_naming_context
                .as_deref()
                .map(naming_context_to_dns)
        })
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "?".into());

    report.info = Some(format!(
        "{os} (name:{name}) (domain:{domain}) (base:{base}) (sasl:{sasl})",
        name = report.host_name.clone().unwrap_or_else(|| "?".to_string()),
        domain = domain,
        base = root
            .default_naming_context
            .clone()
            .unwrap_or_else(|| "?".into()),
        sasl = if root.supported_sasl_mechanisms.is_empty() {
            "-".to_string()
        } else {
            root.supported_sasl_mechanisms.join("/")
        },
    ));

    report
}

/// Check WinRM: does an HTTP listener on 5985 answer with a 401 challenge?
async fn check_winrm(target: &str) -> HostReport {
    let mut report = HostReport::new("WINRM", target, WINRM_PORT);

    match winrm_probe(target, WINRM_PORT).await {
        Ok(Some(code)) => {
            let label = if code == 401 {
                "WinRM (401 Unauthorized -- WinRM present)".to_string()
            } else {
                format!("HTTP {code} from WinRM listener")
            };
            report.info = Some(label);
        }
        Ok(None) => {
            report.error = Some("no HTTP response on 5985".to_string());
        }
        Err(e) => {
            report.error = Some(e);
        }
    }
    report
}

async fn winrm_probe(target: &str, port: u16) -> Result<Option<u16>, String> {
    let addr = format!("{target}:{port}");
    let mut stream = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| format!("connect to {addr} timed out"))?
    .map_err(|e| format!("connect to {addr} failed: {e}"))?;

    let req = format!(
        "POST /wsman HTTP/1.1\r\nHost: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write failed: {e}"))?;

    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(4), stream.read_to_end(&mut buf)).await;

    if buf.is_empty() {
        return Ok(None);
    }
    let head = String::from_utf8_lossy(&buf);
    let code = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok());
    Ok(code)
}

/// Check the DCE/RPC Endpoint Mapper on port 135.
async fn check_rpc(target: &str) -> HostReport {
    let mut report = HostReport::new("RPC", target, RPC_PORT);
    match epm::probe_epm(target).await {
        Ok(msg) => {
            // `probe_epm` reports failures as descriptive strings; classify them
            // so a timeout is not counted as a usable result.
            let lower = msg.to_lowercase();
            if ["unreachable", "timeout", "rejected", "failed", "error"]
                .iter()
                .any(|needle| lower.contains(needle))
            {
                report.error = Some(msg);
            } else {
                report.info = Some(msg);
            }
        }
        Err(e) => report.error = Some(format!("EPM probe failed: {e}")),
    }
    report
}

/// Check PostgreSQL: unauth probe without credentials, full login/query/files
/// with credentials.
async fn check_psql(target: &str, creds: &[Credentials], extras: &NxcExtras) -> HostReport {
    let Some(c) = creds.first() else {
        let mut report = HostReport::new("PSQL", target, PSQL_PORT);
        match postgres::probe_postgres(target, PSQL_PORT, 5).await {
            Ok(probe) if probe.is_postgres => {
                let range = probe.version_range().unwrap_or("version unknown");
                report.info = Some(format!(
                    "PostgreSQL ({range}) (TLS-supported:{})",
                    probe.ssl_supported
                ));
            }
            Ok(_) => report.error = Some("Not a PostgreSQL service".to_string()),
            Err(e) => report.error = Some(format!("PSQL probe failed: {e}")),
        }
        return report;
    };
    authenticate_psql(target, c, extras).await
}

async fn authenticate_psql(target: &str, c: &Credentials, extras: &NxcExtras) -> HostReport {
    let mut report = HostReport::new("PSQL", target, PSQL_PORT);
    let password = match &c.auth {
        AuthData::Password(p) => p.clone(),
        AuthData::NtlmHash(_) => {
            report.error =
                Some("PostgreSQL does not support NT hash auth; use a password".to_string());
            return report;
        }
        AuthData::KerberosTicket(_) => {
            report.error = Some(
                "PostgreSQL Kerberos ticket auth is not supported in ovt nxc; use a password"
                    .to_string(),
            );
            return report;
        }
    };
    let database = extras
        .database
        .clone()
        .unwrap_or_else(|| "postgres".to_string());
    let config = PostgresConfig::new(target, &c.username, &password)
        .with_database(&database)
        .with_timeout(10);
    let mut client = match PostgresClient::connect(config).await {
        Ok(client) => client,
        Err(e) => {
            report.cred = Some(cred_line(c, false));
            report.error = Some(format!("PostgreSQL auth failed: {e}"));
            return report;
        }
    };
    let version = client.show_server_version().await.ok();
    let superuser = client.is_superuser().await.unwrap_or(false);
    report.info = Some(format!(
        "PostgreSQL {} (TLS-supported:{})",
        version.clone().unwrap_or_else(|| "unknown".to_string()),
        client.ssl
    ));
    report.cred = Some(cred_line(c, superuser));
    report.pwned = superuser;

    if let Some(q) = &extras.query {
        match client.query(q).await {
            Ok(res) => {
                if res.columns.is_empty() {
                    report.extra.push(format!(
                        "Query OK{}",
                        res.command_tag
                            .map(|t| format!(": {t}"))
                            .unwrap_or_default()
                    ));
                } else {
                    report.extra.extend(format_rows(&res.columns, &res.rows));
                    report
                        .extra
                        .push(format!("{} row(s) returned", res.rows.len()));
                }
            }
            Err(e) => report.extra.push(format!("Query failed: {e}")),
        }
    }

    match pair_file_args(&extras.get_file) {
        Ok(pairs) => {
            for (remote, local) in pairs {
                match client.read_file(&remote).await {
                    Ok(data) => match std::fs::write(&local, &data) {
                        Ok(()) => report.extra.push(format!(
                            "Downloaded: {remote} -> {local} ({} bytes)",
                            data.len()
                        )),
                        Err(e) => report.extra.push(format!("Failed to write {local}: {e}")),
                    },
                    Err(e) => report
                        .extra
                        .push(format!("Error downloading {remote}: {e}")),
                }
            }
        }
        Err(e) => report.extra.push(e),
    }
    match pair_file_args(&extras.put_file) {
        Ok(pairs) => {
            for (local, remote) in pairs {
                match std::fs::read(&local) {
                    Ok(data) => match client.write_file(&remote, &data).await {
                        Ok(()) => report.extra.push(format!(
                            "Uploaded: {local} -> {remote} ({} bytes)",
                            data.len()
                        )),
                        Err(e) => report.extra.push(format!("Error uploading {remote}: {e}")),
                    },
                    Err(e) => report.extra.push(format!("Failed to read {local}: {e}")),
                }
            }
        }
        Err(e) => report.extra.push(e),
    }
    report
}

fn mssql_config_for(
    target: &str,
    c: &Credentials,
    database: &str,
    proxy: Option<&str>,
) -> Result<MssqlConfig, String> {
    let cfg = MssqlConfig::new(target)
        .with_database(database)
        .with_proxy(proxy);
    match &c.auth {
        AuthData::Password(p) => Ok(cfg.with_ntlm_auth(&c.domain, &c.username, p)),
        AuthData::NtlmHash(h) => Ok(cfg.with_ntlm_hash_auth(&c.domain, &c.username, h)),
        AuthData::KerberosTicket(_) => Err(
            "MSSQL TDS authentication does not support Kerberos tickets; use a password or NT hash"
                .to_string(),
        ),
    }
}

/// Check MSSQL: TDS login, version, sysadmin and optional query.
async fn check_mssql(target: &str, creds: &[Credentials], extras: &NxcExtras) -> HostReport {
    let mut report = HostReport::new("MSSQL", target, MSSQL_PORT);
    let Some(c) = creds.first() else {
        report.error = Some("MSSQL needs credentials (-u/-p or --nt-hash)".to_string());
        return report;
    };
    let database = extras
        .database
        .clone()
        .unwrap_or_else(|| "master".to_string());
    let config = match mssql_config_for(target, c, &database, None) {
        Ok(cfg) => cfg,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    let mut client = match MssqlClient::connect(config).await {
        Ok(client) => client,
        Err(e) => {
            report.cred = Some(cred_line(c, false));
            report.error = Some(format!("MSSQL connect/auth failed: {e}"));
            return report;
        }
    };
    let version = client.get_version().await.ok().map(|v| {
        v.version_string
            .lines()
            .next()
            .unwrap_or("MSSQL")
            .trim()
            .to_string()
    });
    let admin = client
        .query("SELECT IS_SRVROLEMEMBER('sysadmin')")
        .await
        .ok()
        .and_then(|r| {
            r.rows
                .first()
                .and_then(|row| row.first().cloned())
                .flatten()
        })
        .is_some_and(|v| v == "1");
    report.info = Some(format!(
        "MSSQL {}",
        version.unwrap_or_else(|| "server".to_string())
    ));
    report.cred = Some(cred_line(c, admin));
    report.pwned = admin;

    if let Some(q) = &extras.query {
        match client.query(q).await {
            Ok(res) => {
                if res.columns.is_empty() {
                    report
                        .extra
                        .push(format!("Query OK ({} row(s) affected)", res.rows_affected));
                } else {
                    report.extra.extend(format_rows(&res.columns, &res.rows));
                    report
                        .extra
                        .push(format!("{} row(s) returned", res.rows.len()));
                }
            }
            Err(e) => report.extra.push(format!("Query failed: {e}")),
        }
    }
    if !extras.get_file.is_empty() || !extras.put_file.is_empty() {
        report.extra.push(
            "MSSQL file transfer is not implemented in ovt nxc; use psql or SMB (ovt smb get/put)"
                .to_string(),
        );
    }
    let _ = client.close().await;
    report
}

// ===========================================================
//  Built-in module runners
// ===========================================================

async fn connect_ldap(target: &str, c: &Credentials) -> Result<ldap::LdapSession, String> {
    match &c.auth {
        AuthData::Password(p) => {
            ldap::LdapSession::connect(target, &c.domain, &c.username, p, false)
                .await
                .map_err(|e| e.to_string())
        }
        AuthData::NtlmHash(h) => {
            ldap::LdapSession::connect_with_hash(target, &c.domain, &c.username, h, false)
                .await
                .map_err(|e| e.to_string())
        }
        AuthData::KerberosTicket(_) => Err(
            "LDAP modules need a password or NT hash; Kerberos ticket auth is not supported here"
                .to_string(),
        ),
    }
}

const TOMBSTONE_SECRET_ATTRS: &[(&str, &str)] = &[
    ("ms-Mcs-AdmPwd", "LAPS v1 password"),
    ("msLAPS-Password", "LAPS v2 password"),
    ("msLAPS-EncryptedPassword", "LAPS v2 encrypted password"),
    ("msFVE-RecoveryPassword", "BitLocker recovery password"),
    ("msFVE-RecoveryGuid", "BitLocker recovery GUID"),
];

fn entry_secret_value(entry: &ldap3::SearchEntry, attr: &str) -> Option<String> {
    if let Some(v) = ldap::search_entry_attr(entry, attr) {
        return Some(v);
    }
    for (key, vals) in &entry.bin_attrs {
        if key.eq_ignore_ascii_case(attr)
            && let Some(v) = vals.first()
        {
            return Some(hex::encode(v));
        }
    }
    None
}

async fn run_tombstone_module(
    host: &str,
    c: &Credentials,
    opts: &HashMap<String, String>,
) -> HostReport {
    let mut report = HostReport::new("LDAP", host, LDAP_PORT);
    let action = opts
        .get("ACTION")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "query".to_string());
    let mut session = match connect_ldap(host, c).await {
        Ok(s) => s,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    match action.as_str() {
        "query" | "secrets" => {
            let entries = match session.search_deleted_objects().await {
                Ok(entries) => entries,
                Err(e) => {
                    report.error = Some(format!(
                        "Could not query Deleted Objects (recycle bin may be disabled): {e}"
                    ));
                    return report;
                }
            };
            let entries: Vec<_> = entries
                .into_iter()
                .filter(|e| !e.dn.to_ascii_lowercase().starts_with("cn=deleted objects,"))
                .collect();
            if entries.is_empty() {
                report.info = Some("No objects are in a tombstone state".to_string());
                return report;
            }
            if action == "query" {
                for e in &entries {
                    let sam = ldap::search_entry_attr(e, "sAMAccountName")
                        .unwrap_or_else(|| "-".to_string());
                    let desc = ldap::search_entry_attr(e, "description").unwrap_or_default();
                    let name = ldap::search_entry_attr(e, "name").unwrap_or_default();
                    let id = ldap::tombstone_guid(&name).unwrap_or("-");
                    let deleted =
                        ldap::search_entry_attr(e, "isDeleted").unwrap_or_else(|| "TRUE".into());
                    let parent = ldap::search_entry_attr(e, "lastKnownParent").unwrap_or_default();
                    report.extra.push(format!(
                        "sAMAccountName: {sam} | description: {desc} | dn: {} | ID: {id} | isDeleted: {deleted} | lastKnownParent: {parent}",
                        e.dn
                    ));
                }
                report.info = Some(format!("Found {} deleted object(s)", entries.len()));
            } else {
                let mut found = 0usize;
                for e in &entries {
                    let sam = ldap::search_entry_attr(e, "sAMAccountName")
                        .unwrap_or_else(|| "-".to_string());
                    let name = ldap::search_entry_attr(e, "name").unwrap_or_default();
                    let id = ldap::tombstone_guid(&name).unwrap_or("-");
                    for (attr, label) in TOMBSTONE_SECRET_ATTRS {
                        if let Some(value) = entry_secret_value(e, attr) {
                            found += 1;
                            report.extra.push(format!(
                                "{label} | object: {sam} | ID: {id} | {attr}={value}"
                            ));
                        }
                    }
                }
                if found == 0 {
                    report.info = Some(format!(
                        "{} deleted object(s) scanned; no LAPS/BitLocker secrets found",
                        entries.len()
                    ));
                } else {
                    report.info = Some(format!(
                        "Found {found} secret value(s) on {} deleted object(s)",
                        entries.len()
                    ));
                }
            }
        }
        "restore" => {
            let id = opts.get("ID").map(String::as_str).unwrap_or("");
            if id.is_empty() {
                report.error = Some("ID option is required for ACTION=restore".to_string());
                return report;
            }
            let entries = match session.search_deleted_objects().await {
                Ok(entries) => entries,
                Err(e) => {
                    report.error = Some(format!("Deleted objects search failed: {e}"));
                    return report;
                }
            };
            let found = entries.into_iter().find(|e| {
                let name = ldap::search_entry_attr(e, "name").unwrap_or_default();
                name.eq_ignore_ascii_case(id)
                    || ldap::tombstone_guid(&name).is_some_and(|g| g.eq_ignore_ascii_case(id))
            });
            let Some(entry) = found else {
                report.error = Some(format!("The object was not found with id {id}"));
                return report;
            };
            let parent = ldap::search_entry_attr(&entry, "lastKnownParent").unwrap_or_default();
            let Some(original_dn) = ldap::original_dn_from_tombstone(&entry.dn, &parent) else {
                report.error = Some(format!(
                    "Could not derive the original DN for tombstone {}",
                    entry.dn
                ));
                return report;
            };
            match session
                .restore_deleted_object(&entry.dn, &original_dn)
                .await
            {
                Ok(()) => report.info = Some(format!("Restored {original_dn}")),
                Err(e) => report.error = Some(format!("Restore failed: {e}")),
            }
        }
        "delete" => {
            let dn = opts.get("DN").map(String::as_str).unwrap_or("");
            if dn.is_empty() {
                report.error = Some("DN option is required for ACTION=delete".to_string());
                return report;
            }
            match session.purge_deleted_object(dn).await {
                Ok(()) => report.info = Some(format!("Successfully deleted \"{dn}\"")),
                Err(e) => report.error = Some(format!("Delete failed: {e}")),
            }
        }
        other => {
            report.error = Some(format!(
                "Invalid ACTION '{other}'; use query, restore, delete or secrets"
            ));
        }
    }
    report
}

async fn run_add_user_module(
    host: &str,
    c: &Credentials,
    opts: &HashMap<String, String>,
) -> HostReport {
    let mut report = HostReport::new("LDAP", host, LDAP_PORT);
    let name = opts.get("NAME").map(String::as_str).unwrap_or("");
    let password = opts.get("PASSWORD").map(String::as_str);
    let delete = opts
        .get("DELETE")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    if name.is_empty() {
        report.error = Some("NAME option is required".to_string());
        return report;
    }
    if delete && password.is_some() {
        report.error = Some("PASSWORD cannot be combined with DELETE=True".to_string());
        return report;
    }
    if !delete && password.unwrap_or("").is_empty() {
        report.error = Some("PASSWORD option is required when adding a user".to_string());
        return report;
    }
    let mut session = match connect_ldap(host, c).await {
        Ok(s) => s,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    if delete {
        let filter = format!(
            "(&(objectCategory=person)(objectClass=user)(sAMAccountName={}))",
            escape_ldap_filter(name)
        );
        let entries = match session.custom_search(&filter, &["distinguishedName"]).await {
            Ok(e) => e,
            Err(e) => {
                report.error = Some(format!("LDAP user lookup failed: {e}"));
                return report;
            }
        };
        if entries.len() != 1 {
            report.error = Some(format!(
                "Expected one LDAP user named '{name}', found {}",
                entries.len()
            ));
            return report;
        }
        match session.delete_entry(&entries[0].dn).await {
            Ok(()) => report.info = Some(format!("Successfully deleted domain user '{name}'")),
            Err(e) => report.error = Some(format!("Failed to delete user '{name}': {e}")),
        }
    } else {
        match session
            .add_user(
                name,
                password.unwrap_or(""),
                opts.get("OU").map(String::as_str),
            )
            .await
        {
            Ok(dn) => report.info = Some(format!("Successfully added domain user '{name}' ({dn})")),
            Err(e) => report.error = Some(format!("Failed to add user '{name}': {e}")),
        }
    }
    report
}

async fn run_modify_group_module(
    host: &str,
    c: &Credentials,
    opts: &HashMap<String, String>,
) -> HostReport {
    let mut report = HostReport::new("LDAP", host, LDAP_PORT);
    let group = opts.get("GROUP").map(String::as_str).unwrap_or("");
    let user = opts.get("USER").map(String::as_str).unwrap_or("");
    if group.is_empty() || user.is_empty() {
        report.error = Some("GROUP and USER options are required".to_string());
        return report;
    }
    let action = opts
        .get("ACTION")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "add".to_string());
    if action != "add" && action != "remove" {
        report.error = Some(format!("Invalid ACTION '{action}'; use add or remove"));
        return report;
    }
    let mut session = match connect_ldap(host, c).await {
        Ok(s) => s,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    let group_dn = match session.resolve_sam_to_dn(group).await {
        Ok(dn) => dn,
        Err(e) => {
            report.error = Some(format!("Group '{group}' not found: {e}"));
            return report;
        }
    };
    let user_dn = match session.resolve_sam_to_dn(user).await {
        Ok(dn) => dn,
        Err(e) => {
            report.error = Some(format!("User '{user}' not found: {e}"));
            return report;
        }
    };
    let result = if action == "add" {
        session.add_member_to_group(&group_dn, &user_dn).await
    } else {
        session.remove_member_from_group(&group_dn, &user_dn).await
    };
    match result {
        Ok(()) => {
            report.info = Some(if action == "add" {
                format!("Added '{user}' to group '{group}'")
            } else {
                format!("Removed '{user}' from group '{group}'")
            })
        }
        Err(e) => report.error = Some(format!("Failed to modify group: {e}")),
    }
    report
}

async fn run_ldap_ous_module(host: &str, c: &Credentials) -> HostReport {
    let mut report = HostReport::new("LDAP", host, LDAP_PORT);
    let mut session = match connect_ldap(host, c).await {
        Ok(s) => s,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    let entries = match session
        .custom_search(
            "(objectClass=organizationalUnit)",
            &["name", "distinguishedName", "description"],
        )
        .await
    {
        Ok(e) => e,
        Err(e) => {
            report.error = Some(format!("OU search failed: {e}"));
            return report;
        }
    };
    for e in &entries {
        let name = ldap::search_entry_attr(e, "name").unwrap_or_default();
        let desc = ldap::search_entry_attr(e, "description").unwrap_or_default();
        report.extra.push(format!("{name} | {} | {desc}", e.dn));
    }
    report.info = Some(format!("Found {} organizational unit(s)", entries.len()));
    report
}

async fn run_password_never_expires_module(host: &str, c: &Credentials) -> HostReport {
    let mut report = HostReport::new("LDAP", host, LDAP_PORT);
    let mut session = match connect_ldap(host, c).await {
        Ok(s) => s,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    let filter = "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536))";
    let entries = match session
        .custom_search(
            filter,
            &[
                "sAMAccountName",
                "userAccountControl",
                "pwdLastSet",
                "distinguishedName",
            ],
        )
        .await
    {
        Ok(e) => e,
        Err(e) => {
            report.error = Some(format!("User search failed: {e}"));
            return report;
        }
    };
    for e in &entries {
        let sam = ldap::search_entry_attr(e, "sAMAccountName").unwrap_or_else(|| "-".into());
        let uac = ldap::search_entry_attr(e, "userAccountControl").unwrap_or_default();
        let pwd_last_set = ldap::search_entry_attr(e, "pwdLastSet").unwrap_or_default();
        let marker = if pwd_last_set == "0" {
            " [must change at next logon]"
        } else {
            ""
        };
        report.extra.push(format!(
            "{sam} | UAC={uac} | pwdLastSet={pwd_last_set}{marker} | {}",
            e.dn
        ));
    }
    report.info = Some(format!(
        "Found {} account(s) with password never expires",
        entries.len()
    ));
    report
}

async fn run_get_scriptpath_module(host: &str, c: &Credentials) -> HostReport {
    let mut report = HostReport::new("LDAP", host, LDAP_PORT);
    let mut session = match connect_ldap(host, c).await {
        Ok(s) => s,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    let filter = "(&(objectCategory=person)(objectClass=user)(scriptPath=*))";
    let entries = match session
        .custom_search(
            filter,
            &["sAMAccountName", "scriptPath", "distinguishedName"],
        )
        .await
    {
        Ok(e) => e,
        Err(e) => {
            report.error = Some(format!("scriptPath search failed: {e}"));
            return report;
        }
    };
    for e in &entries {
        let sam = ldap::search_entry_attr(e, "sAMAccountName").unwrap_or_else(|| "-".into());
        let script = ldap::search_entry_attr(e, "scriptPath").unwrap_or_default();
        report
            .extra
            .push(format!("{sam} | scriptPath: {script} | {}", e.dn));
    }
    report.info = Some(format!(
        "Found {} user(s) with a logon script",
        entries.len()
    ));
    report
}

async fn run_unconstrained_delegation_module(host: &str, c: &Credentials) -> HostReport {
    let mut report = HostReport::new("LDAP", host, LDAP_PORT);
    let mut session = match connect_ldap(host, c).await {
        Ok(s) => s,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    let filter = "(&(|(objectCategory=computer)(objectCategory=person))(userAccountControl:1.2.840.113556.1.4.803:=524288))";
    let entries = match session
        .custom_search(
            filter,
            &[
                "sAMAccountName",
                "dNSHostName",
                "userAccountControl",
                "objectClass",
                "servicePrincipalName",
            ],
        )
        .await
    {
        Ok(e) => e,
        Err(e) => {
            report.error = Some(format!("Delegation search failed: {e}"));
            return report;
        }
    };
    for e in &entries {
        let sam = ldap::search_entry_attr(e, "sAMAccountName").unwrap_or_else(|| "-".into());
        let dns = ldap::search_entry_attr(e, "dNSHostName").unwrap_or_default();
        let class = ldap::search_entry_attr(e, "objectClass").unwrap_or_default();
        let spn = ldap::search_entry_attr(e, "servicePrincipalName").unwrap_or_default();
        report.extra.push(format!(
            "{sam} | {dns} | objectClass: {class} | SPN: {spn} | TRUSTED_FOR_DELEGATION"
        ));
    }
    report.info = Some(format!(
        "Found {} account(s) with unconstrained delegation",
        entries.len()
    ));
    report
}

async fn run_safe_shares_module(host: &str, c: &Credentials) -> HostReport {
    let mut report = HostReport::new("SMB", host, SMB_PORT);
    let session = match connect_smb(host, c).await {
        Ok(s) => s,
        Err(e) => {
            report.error = Some(format!("SMB auth error: {e}"));
            return report;
        }
    };
    let shares = match session.list_shares_typed().await {
        Ok(s) => s,
        Err(e) => {
            report.error = Some(format!("Share enumeration failed: {e}"));
            return report;
        }
    };
    let mut readable_count = 0usize;
    let mut writable_count = 0usize;
    for share in &shares {
        let readable = session.check_share_read(&share.name).await;
        let writable = if readable {
            session.check_share_write_safe(&share.name).await
        } else {
            false
        };
        if readable {
            readable_count += 1;
        }
        if writable {
            writable_count += 1;
        }
        report.extra.push(format!(
            "{:<16} {:<7} read:{} write:{} {}",
            share.name,
            share.type_label(),
            if readable { "yes" } else { "no" },
            if writable { "yes" } else { "no" },
            share.remark
        ));
    }
    report.info = Some(format!(
        "{} share(s), {} readable, {} writable (no files written)",
        shares.len(),
        readable_count,
        writable_count
    ));
    report
}

async fn run_psql_databases_module(
    host: &str,
    c: &Credentials,
    opts: &HashMap<String, String>,
) -> HostReport {
    let mut report = HostReport::new("PSQL", host, PSQL_PORT);
    let password = match &c.auth {
        AuthData::Password(p) => p.clone(),
        _ => {
            report.error = Some(
                "PostgreSQL does not support NT hash or ticket auth; use a password".to_string(),
            );
            return report;
        }
    };
    let database = opts
        .get("DATABASE")
        .cloned()
        .unwrap_or_else(|| "postgres".to_string());
    let config = PostgresConfig::new(host, &c.username, &password)
        .with_database(&database)
        .with_timeout(10);
    let mut client = match PostgresClient::connect(config).await {
        Ok(client) => client,
        Err(e) => {
            report.error = Some(format!("PostgreSQL auth failed: {e}"));
            return report;
        }
    };
    match client
        .query("SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname")
        .await
    {
        Ok(res) => {
            report.extra.extend(format_rows(&res.columns, &res.rows));
            report.info = Some(format!("Found {} database(s)", res.rows.len()));
        }
        Err(e) => report.error = Some(format!("Database query failed: {e}")),
    }
    report
}

async fn run_mssql_module(
    host: &str,
    module: &str,
    c: &Credentials,
    opts: &HashMap<String, String>,
    database: &str,
) -> HostReport {
    let mut report = HostReport::new("MSSQL", host, MSSQL_PORT);
    let config = match mssql_config_for(host, c, database, None) {
        Ok(cfg) => cfg,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    let mut client = match MssqlClient::connect(config).await {
        Ok(client) => client,
        Err(e) => {
            report.error = Some(format!("MSSQL connect/auth failed: {e}"));
            return report;
        }
    };
    match module {
        "mssql-get-sid" => match client.get_domain_sid().await {
            Ok(sid) => report.info = Some(format!("Domain SID {sid}")),
            Err(e) => report.error = Some(format!("Failed to query domain SID: {e}")),
        },
        "mssql-list-backups" => match client.list_backups().await {
            Ok(res) => {
                if res.rows.is_empty() {
                    report.info = Some("No backups returned".to_string());
                } else {
                    for row in &res.rows {
                        let name = row.first().and_then(|v| v.as_deref()).unwrap_or("-").trim();
                        let encrypted = row.get(3).and_then(|v| v.as_deref()).unwrap_or("-").trim();
                        let path = row.get(2).and_then(|v| v.as_deref()).unwrap_or("-").trim();
                        report
                            .extra
                            .push(format!("{name:<20} {encrypted:<15} {path}"));
                    }
                    report.info = Some(format!("Found {} backup(s)", res.rows.len()));
                }
            }
            Err(e) => report.error = Some(format!("Backup enumeration failed: {e}")),
        },
        "mssql-local-hashes" => match client.list_local_logins().await {
            Ok(res) => {
                if res.rows.is_empty() {
                    report.info = Some("No SQL logins returned".to_string());
                } else {
                    for row in &res.rows {
                        let name = row.first().and_then(|v| v.as_deref()).unwrap_or("-");
                        let hash = row.get(2).and_then(|v| v.as_deref()).unwrap_or("");
                        if hash.eq_ignore_ascii_case("NULL") || hash.is_empty() {
                            continue;
                        }
                        let kind = row
                            .get(1)
                            .and_then(|v| v.as_deref())
                            .map(str::to_string)
                            .unwrap_or_else(|| mssql_hash_kind(hash).to_string());
                        let mode = mssql_hashcat_mode(hash)
                            .map(|m| format!(" (hashcat -m {m})"))
                            .unwrap_or_default();
                        report
                            .extra
                            .push(format!("{name:<16} {kind:<8} {hash}{mode}"));
                    }
                    report.info = Some(format!("Found {} SQL login(s)", res.rows.len()));
                }
            }
            Err(e) => report.error = Some(format!("Local hash dump failed: {e}")),
        },
        "mssql-databases" => {
            let opts_db = opts.get("DATABASE").map(String::as_str).unwrap_or("master");
            if opts_db != database {
                let _ = client
                    .query(&format!("USE [{}]", opts_db.replace(']', "]]")))
                    .await;
            }
            match client
                .query(
                    "SELECT name, SUSER_SNAME(owner_sid) AS owner FROM sys.databases ORDER BY name",
                )
                .await
            {
                Ok(res) => {
                    report.extra.extend(format_rows(&res.columns, &res.rows));
                    report.info = Some(format!("Found {} database(s)", res.rows.len()));
                }
                Err(e) => report.error = Some(format!("Database enumeration failed: {e}")),
            }
        }
        other => report.error = Some(format!("module '{other}' has no runner")),
    }
    let _ = client.close().await;
    report
}

// ===========================================================
//  Entry point
// ===========================================================

/// Run one selected module against a host.
async fn run_module_check(
    host: &str,
    module: &NxcModule,
    creds: &[Credentials],
    extras: &NxcExtras,
    opts: &HashMap<String, String>,
) -> HostReport {
    match module.name {
        "smb-signing" => {
            let mut report = HostReport::new("SMB", host, SMB_PORT);
            match netbios::smb_negotiate(host).await {
                Ok(neg) => {
                    report.info = Some(format!(
                        "signing:{} dialect:{}",
                        if neg.signing_required {
                            "required"
                        } else {
                            "not-required"
                        },
                        neg.highest_dialect
                    ));
                }
                Err(e) => report.error = Some(format!("SMB negotiate failed: {e}")),
            }
            report
        }
        "smb-v1" => {
            let mut report = HostReport::new("SMBv1", host, SMB_PORT);
            match probe_smb1(host).await {
                Some(true) => report.info = Some("SMBv1: True".to_string()),
                Some(false) => report.info = Some("SMBv1: False".to_string()),
                None => report.info = Some("SMBv1: unknown (port closed)".to_string()),
            }
            report
        }
        "smb-admin" => check_smb(host, creds).await,
        "safe-shares" => match creds.first() {
            Some(c) => run_safe_shares_module(host, c).await,
            None => no_creds_report("SMB", host, SMB_PORT),
        },
        "ldap-rootdse" => check_ldap(host).await,
        "tombstone" => match creds.first() {
            Some(c) => run_tombstone_module(host, c, opts).await,
            None => no_creds_report("LDAP", host, LDAP_PORT),
        },
        "add-user" => match creds.first() {
            Some(c) => run_add_user_module(host, c, opts).await,
            None => no_creds_report("LDAP", host, LDAP_PORT),
        },
        "modify-group" => match creds.first() {
            Some(c) => run_modify_group_module(host, c, opts).await,
            None => no_creds_report("LDAP", host, LDAP_PORT),
        },
        "ldap-ous" => match creds.first() {
            Some(c) => run_ldap_ous_module(host, c).await,
            None => no_creds_report("LDAP", host, LDAP_PORT),
        },
        "password-never-expires" => match creds.first() {
            Some(c) => run_password_never_expires_module(host, c).await,
            None => no_creds_report("LDAP", host, LDAP_PORT),
        },
        "get-scriptpath" => match creds.first() {
            Some(c) => run_get_scriptpath_module(host, c).await,
            None => no_creds_report("LDAP", host, LDAP_PORT),
        },
        "unconstrained-delegation" => match creds.first() {
            Some(c) => run_unconstrained_delegation_module(host, c).await,
            None => no_creds_report("LDAP", host, LDAP_PORT),
        },
        "winrm" => check_winrm(host).await,
        "rpc" => check_rpc(host).await,
        "psql-databases" => match creds.first() {
            Some(c) => run_psql_databases_module(host, c, opts).await,
            None => no_creds_report("PSQL", host, PSQL_PORT),
        },
        "mssql-get-sid" | "mssql-list-backups" | "mssql-local-hashes" | "mssql-databases" => {
            match creds.first() {
                Some(c) => {
                    let database = extras.database.as_deref().unwrap_or("master");
                    run_mssql_module(host, module.name, c, opts, database).await
                }
                None => no_creds_report("MSSQL", host, MSSQL_PORT),
            }
        }
        other => {
            let mut report = HostReport::new("NXC", host, 0);
            report.error = Some(format!("module '{other}' has no runner"));
            report
        }
    }
}

/// Run every protocol check requested for a single host.
async fn run_checks(
    host: &str,
    protocol: NxcProtocol,
    creds: &[Credentials],
    extras: &NxcExtras,
) -> Vec<HostReport> {
    match protocol {
        NxcProtocol::Smb => vec![check_smb(host, creds).await],
        NxcProtocol::Ldap => vec![check_ldap(host).await],
        NxcProtocol::Winrm => vec![check_winrm(host).await],
        NxcProtocol::Rpc => vec![check_rpc(host).await],
        NxcProtocol::Psql => vec![check_psql(host, creds, extras).await],
        NxcProtocol::Mssql => vec![check_mssql(host, creds, extras).await],
        NxcProtocol::All => vec![
            check_smb(host, creds).await,
            check_ldap(host).await,
            check_winrm(host).await,
            check_rpc(host).await,
            check_psql(host, creds, extras).await,
            check_mssql(host, creds, extras).await,
        ],
    }
}

/// Run either the protocol defaults or the selected built-in modules.
async fn run_checks_filtered(
    host: &str,
    protocol: NxcProtocol,
    creds: &[Credentials],
    modules: &[&'static NxcModule],
    extras: &NxcExtras,
    opts: &HashMap<String, String>,
) -> Vec<HostReport> {
    if modules.is_empty() {
        return run_checks(host, protocol, creds, extras).await;
    }
    let mut reports = Vec::with_capacity(modules.len());
    for module in modules {
        reports.push(run_module_check(host, module, creds, extras, opts).await);
    }
    reports
}

/// Run `ovt nxc <protocol> <targets>`.
pub async fn cmd_nxc(
    cli: &crate::Cli,
    protocol: NxcProtocol,
    targets: Vec<String>,
    only_positive: bool,
    modules: Vec<String>,
    list_modules: bool,
    extras: NxcExtras,
) -> i32 {
    crate::banner::print_module_banner("NXC");

    if list_modules {
        print!("{}", format_nxc_modules());
        return 0;
    }

    let hosts = expand_targets(&targets);
    if hosts.is_empty() {
        crate::banner::print_fail("No targets specified");
        return 1;
    }

    let selected = match resolve_nxc_modules(protocol, &modules) {
        Ok(m) => m,
        Err(e) => {
            crate::banner::print_fail(&e);
            return 1;
        }
    };

    let opts = match parse_module_options(&extras.module_options) {
        Ok(o) => o,
        Err(e) => {
            crate::banner::print_fail(&e);
            return 1;
        }
    };

    // Credentials are optional -- resolve quietly and fall back to unauthenticated.
    let creds = crate::resolve_credentials_from_cli(cli).unwrap_or_default();
    if let Some(m) = selected.iter().find(|m| m.needs_creds)
        && creds.is_empty()
    {
        crate::banner::print_fail(&format!(
            "module '{}' needs credentials (-u/-p or --nt-hash)",
            m.name
        ));
        return 1;
    }

    println!(
        "{}",
        format!(
            "Running {} module(s) against {} host(s){}{}",
            protocol,
            hosts.len(),
            if selected.is_empty() {
                String::new()
            } else {
                format!(
                    " [{}]",
                    selected
                        .iter()
                        .map(|m| m.name)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            },
            if creds.is_empty() {
                " (unauthenticated)".to_string()
            } else {
                format!(" ({} credential set(s))", creds.len())
            }
        )
        .bright_black()
    );
    println!();

    // Hosts are checked concurrently so sweeping a /24 stays practical; results
    // are printed as each host finishes, the way NetExec streams them.
    const CONCURRENCY: usize = 32;
    let mut positive = 0usize;

    let selected_for_stream = selected.clone();
    let extras_for_stream = extras.clone();
    let opts_for_stream = opts.clone();
    let mut stream = futures::stream::iter(hosts.iter().cloned())
        .map(move |host| {
            let creds = creds.clone();
            let selected = selected_for_stream.clone();
            let extras = extras_for_stream.clone();
            let opts = opts_for_stream.clone();
            async move {
                let reports =
                    run_checks_filtered(&host, protocol, &creds, &selected, &extras, &opts).await;
                (host, reports)
            }
        })
        .buffer_unordered(CONCURRENCY);

    while let Some((_host, reports)) = stream.next().await {
        for report in &reports {
            if report.is_positive() {
                positive += 1;
            }
            report.print(only_positive);
        }
    }

    println!();
    crate::banner::print_success(&format!(
        "{} usable result(s) across {} host(s)",
        positive,
        hosts.len()
    ));

    if positive == 0 { 1 } else { 0 }
}

// ===========================================================
//  Tests
// ===========================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_single_and_multi() {
        assert_eq!(expand_targets(&["10.0.0.1".into()]), vec!["10.0.0.1"]);
        let many = expand_targets(&["10.0.0.1,10.0.0.2 10.0.0.3".into()]);
        assert_eq!(many, vec!["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
    }

    #[test]
    fn expand_cidr_is_host_range() {
        let hosts = expand_targets(&["192.168.5.0/24".into()]);
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], "192.168.5.1");
        assert_eq!(hosts[253], "192.168.5.254");
    }

    #[test]
    fn expand_host_prefix_yields_both_addresses() {
        assert_eq!(
            expand_targets(&["10.0.0.0/31".into()]),
            vec!["10.0.0.0", "10.0.0.1"]
        );
        assert_eq!(expand_targets(&["10.0.0.5/32".into()]), vec!["10.0.0.5"]);
    }

    #[test]
    fn expand_dedups_and_keeps_hostnames() {
        let hosts = expand_targets(&["dc01.lab.local,dc01.lab.local,10.0.0.1".into()]);
        assert_eq!(hosts, vec!["dc01.lab.local", "10.0.0.1"]);
    }

    #[test]
    fn smb1_negotiate_has_nbss_and_protocol() {
        let req = build_smb1_negotiate();
        assert_eq!(req[0], 0x00, "NBSS session message");
        let declared = u32::from_be_bytes([0, req[1], req[2], req[3]]) as usize;
        assert_eq!(declared, req.len() - 4);
        assert_eq!(&req[4..8], b"\xffSMB", "SMB1 protocol id");
        assert_eq!(req[8], 0x72, "NEGOTIATE command");
    }

    #[test]
    fn cred_line_shows_pwned() {
        let c = Credentials {
            domain: "LAB".into(),
            username: "admin".into(),
            auth: AuthData::Password("P@ss".into()),
        };
        assert_eq!(cred_line(&c, false), "LAB\\admin:P@ss");
        assert_eq!(cred_line(&c, true), "LAB\\admin:P@ss (Pwn3d!)");
    }

    #[test]
    fn cred_line_masks_hash() {
        let c = Credentials {
            domain: String::new(),
            username: "u".into(),
            auth: AuthData::NtlmHash("aad3b435b51404ee".into()),
        };
        assert_eq!(cred_line(&c, false), ".\\u:[NT hash] aad3b435...");
    }

    #[test]
    fn naming_context_to_dns_converts_dc_components() {
        assert_eq!(
            naming_context_to_dns("DC=LAINOSCP,DC=local"),
            "LAINOSCP.local"
        );
        assert_eq!(
            naming_context_to_dns("DC=corp,DC=example,DC=com"),
            "corp.example.com"
        );
        assert_eq!(naming_context_to_dns("CN=Configuration"), "");
    }

    #[test]
    fn report_positive_only_when_no_error() {
        let mut r = HostReport::new("SMB", "10.0.0.1", 445);
        assert!(!r.is_positive());
        r.info = Some("something".into());
        assert!(r.is_positive());
        r.error = Some("boom".into());
        assert!(!r.is_positive());
    }

    #[test]
    fn module_registry_lists_expected_modules() {
        let txt = format_nxc_modules();
        for m in NXC_MODULES {
            assert!(txt.contains(m.name), "missing {}", m.name);
        }
        assert!(txt.contains("third-party Python modules are not supported"));
        assert!(
            NXC_MODULES
                .iter()
                .any(|m| m.name == "smb-admin" && m.needs_creds)
        );
        for expected in [
            "tombstone",
            "add-user",
            "modify-group",
            "ldap-ous",
            "password-never-expires",
            "get-scriptpath",
            "unconstrained-delegation",
            "safe-shares",
            "psql-databases",
            "mssql-get-sid",
            "mssql-list-backups",
            "mssql-local-hashes",
            "mssql-databases",
        ] {
            assert!(
                NXC_MODULES.iter().any(|m| m.name == expected),
                "missing new module {expected}"
            );
        }
    }

    #[test]
    fn resolve_modules_validates_names_and_protocols() {
        let mods = resolve_nxc_modules(NxcProtocol::Smb, &["smb-v1".into(), "smb-signing".into()])
            .unwrap();
        assert_eq!(mods.len(), 2);
        assert_eq!(mods[0].name, "smb-v1");

        // duplicate names collapse
        let mods =
            resolve_nxc_modules(NxcProtocol::All, &["winrm".into(), "WINRM".into()]).unwrap();
        assert_eq!(mods.len(), 1);

        assert!(resolve_nxc_modules(NxcProtocol::Smb, &["winrm".into()]).is_err());
        assert!(resolve_nxc_modules(NxcProtocol::Smb, &["nope".into()]).is_err());
        assert!(resolve_nxc_modules(NxcProtocol::All, &["tombstone".into()]).is_ok());
        assert!(resolve_nxc_modules(NxcProtocol::Smb, &["add-user".into()]).is_err());
        assert!(resolve_nxc_modules(NxcProtocol::Psql, &["psql-databases".into()]).is_ok());
        assert!(resolve_nxc_modules(NxcProtocol::Mssql, &["mssql-get-sid".into()]).is_ok());
    }

    #[test]
    fn protocols_display_new_values() {
        assert_eq!(NxcProtocol::Psql.to_string(), "psql");
        assert_eq!(NxcProtocol::Mssql.to_string(), "mssql");
    }

    #[test]
    fn parse_module_options_handles_tokens() {
        let opts = parse_module_options(&[
            "ACTION=query".to_string(),
            "NAME=alice PASSWORD=Secret123".to_string(),
        ])
        .unwrap();
        assert_eq!(opts.get("ACTION").map(String::as_str), Some("query"));
        assert_eq!(opts.get("NAME").map(String::as_str), Some("alice"));
        assert_eq!(opts.get("PASSWORD").map(String::as_str), Some("Secret123"));

        let opts = parse_module_options(&["delete=true".to_string()]).unwrap();
        assert_eq!(opts.get("DELETE").map(String::as_str), Some("true"));

        assert!(parse_module_options(&["NOT_AN_OPTION".to_string()]).is_err());
        assert!(parse_module_options(&["=value".to_string()]).is_err());
        assert!(parse_module_options(&[]).unwrap().is_empty());
    }

    #[test]
    fn pair_file_args_pairs_chunks() {
        let pairs = pair_file_args(&[
            "/remote/a".to_string(),
            "/local/a".to_string(),
            "/remote/b".to_string(),
            "/local/b".to_string(),
        ])
        .unwrap();
        assert_eq!(
            pairs,
            vec![
                ("/remote/a".to_string(), "/local/a".to_string()),
                ("/remote/b".to_string(), "/local/b".to_string())
            ]
        );
        assert!(pair_file_args(&["only-one".to_string()]).is_err());
        assert!(pair_file_args(&[]).unwrap().is_empty());
    }

    #[test]
    fn format_rows_handles_nulls() {
        let cols = vec!["a".to_string(), "b".to_string()];
        let rows = vec![vec![Some("1".to_string()), None]];
        let out = format_rows(&cols, &rows);
        assert_eq!(out[0], "a | b");
        assert_eq!(out[2], "1 | NULL");
        assert!(format_rows(&[], &[]).is_empty());
    }

    #[test]
    fn escape_ldap_filter_escapes_special_chars() {
        assert_eq!(escape_ldap_filter("a(b)c*d\\e"), "a\\28b\\29c\\2ad\\5ce");
        assert_eq!(escape_ldap_filter("alice"), "alice");
    }

    #[test]
    fn entry_secret_value_falls_back_to_bin_attrs() {
        let mut bin_attrs = HashMap::new();
        bin_attrs.insert(
            "msLAPS-EncryptedPassword".to_string(),
            vec![vec![0xde, 0xad]],
        );
        let entry = ldap3::SearchEntry {
            dn: "CN=x".to_string(),
            attrs: HashMap::new(),
            bin_attrs,
        };
        assert_eq!(
            entry_secret_value(&entry, "msLAPS-EncryptedPassword").as_deref(),
            Some("dead")
        );
        assert!(entry_secret_value(&entry, "description").is_none());
    }
}
