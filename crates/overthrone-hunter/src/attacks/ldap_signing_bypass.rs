//! CVE-2026-70229 -- LDAP signing bypass through reauthentication (NTLM relay).
//!
//! Before the October 2026 update, a domain controller accepted a relayed
//! NTLM authentication inside an LDAP SASL record that was signed with the
//! attacker's own pre-existing LDAP session key. A second LDAP operation
//! (for example a ModifyRequest that writes `msDS-AllowedToActOnBehalfOfOtherIdentity`
//! or `msDS-KeyCredentialLink`) stacked in the same SASL record executed after
//! the Bind switched the connection to the victim's identity.
//!
//! This module is the assessment and operator-guidance half:
//! - probes the DC build over SMB,
//! - checks whether LDAP 389/TCP is reachable (the bypass does not work over
//!   LDAPS 636/TCP),
//! - reports the fixed builds and the exact relay prerequisites.
//!
//! The relay itself needs a SASL-signing implementation that keeps the
//! attacker's session key across the relayed Bind and stacks the modify in the
//! same signed record. That flow is not automated in Overthrone yet; use the
//! published LDAP Switcheroo or upstream ntlmrelayx for the relay step.
//!
//! # Fixed builds (October 2026 update)
//! - Server 2025: 10.0.26100.33650 (KB5126646)
//! - Server 2022: 10.0.20348.5761
//! - Server 2019: 10.0.17763.9376
//! - Server 2016: 10.0.14393.9612
//! - Server 2012 R2: 6.3.9600.23470
//! - Server 2012: 6.2.9200.26434
//!
//! # References
//! - CVE-2026-70229: CVSS 8.1, patched 2026-10-13
//! - SpecterOps: "Signed, Sealed, and Relayed, NTLM-style" (2026-10-23)

use super::dc_version::{
    BuildVerdict, DcBuildProbe, DcCreds, probe_dc_build, verdict_from_build_only,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tracing::info;

/// Build families affected by the LDAP signing bypass.
const AFFECTED_BUILDS: &[u32] = &[9200, 9600, 14393, 17763, 20348, 26100];

/// First fixed `(build, ubr)` for each family. Newest family first.
pub const FIXED_BUILDS: &[(u32, u32)] = &[
    (26100, 33650),
    (20348, 5761),
    (17763, 9376),
    (14393, 9612),
    (9600, 23470),
    (9200, 26434),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapSigningBypassConfig {
    /// Target domain controller IP or hostname.
    pub target_dc: String,
    /// Domain FQDN (used for build-probe authentication).
    pub domain: String,
    /// Optional username for the authenticated build probe.
    pub username: String,
    /// Optional password or NT hash for the build probe.
    pub secret: String,
    /// Whether `secret` is an NT hash.
    pub use_hash: bool,
    /// TCP connect timeout in seconds.
    pub timeout: u64,
}

impl Default for LdapSigningBypassConfig {
    fn default() -> Self {
        Self {
            target_dc: String::new(),
            domain: String::new(),
            username: String::new(),
            secret: String::new(),
            use_hash: false,
            timeout: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapSigningBypassResult {
    /// Exposed: 389/TCP reachable and the build is not known to be patched.
    pub vulnerable: bool,
    /// Build verdict from the bare build number (UBR unknown over SRVSVC).
    pub verdict: BuildVerdict,
    /// Raw build probe result.
    pub build_probe: Option<DcBuildProbe>,
    /// Whether LDAP 389/TCP is reachable.
    pub ldap_389_open: Option<bool>,
    /// Detailed log.
    pub log: Vec<String>,
    /// Operator next steps (relay prerequisites).
    pub next_steps: Vec<String>,
}

/// Decide a verdict when both the build and UBR are known.
pub fn verdict_for_build_ubr(build: u32, ubr: u32) -> BuildVerdict {
    // Compare the (build, UBR) pair directly. Newer Windows updates use
    // 5-digit UBR values (e.g. 33650), which the packed build*10000+UBR helper
    // in dc_version clamps to 4 digits.
    for (family, patched_ubr) in FIXED_BUILDS {
        if build >= *family {
            return if build == *family && ubr < *patched_ubr {
                BuildVerdict::Vulnerable
            } else {
                BuildVerdict::Patched
            };
        }
    }
    BuildVerdict::Vulnerable
}

/// Human-readable fixed-build table for logs.
pub fn fixed_build_summary() -> String {
    FIXED_BUILDS
        .iter()
        .map(|(build, ubr)| format!("{build}.{ubr}"))
        .collect::<Vec<_>>()
        .join(", ")
}

async fn tcp_port_open(host: &str, port: u16, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port))).await,
        Ok(Ok(_))
    )
}

/// Assess a DC for CVE-2026-70229.
pub async fn assess_ldap_signing_bypass(
    config: &LdapSigningBypassConfig,
) -> LdapSigningBypassResult {
    let mut log = Vec::new();
    log.push(format!(
        "CVE-2026-70229: LDAP signing bypass via reauthentication -- dc={}",
        config.target_dc
    ));

    let creds = if config.username.is_empty() {
        None
    } else {
        Some(DcCreds {
            domain: &config.domain,
            username: &config.username,
            secret: &config.secret,
            use_hash: config.use_hash,
        })
    };
    let probe = probe_dc_build(&config.target_dc, creds).await;
    let verdict = verdict_from_build_only(probe.build, AFFECTED_BUILDS);
    log.push(format!("  DC build: {}", probe.summary()));
    log.push(format!(
        "  Build verdict: {verdict} (fixed builds: {})",
        fixed_build_summary()
    ));
    log.push(
        "  Note: the fix is a cumulative update; use the UBR to confirm patch level.".to_string(),
    );

    let timeout = Duration::from_secs(config.timeout.clamp(1, 60));
    let ldap_open = tcp_port_open(&config.target_dc, 389, timeout).await;
    log.push(format!("  LDAP 389/TCP reachable: {ldap_open}"));

    if !ldap_open {
        log.push(
            "  The bypass needs plain LDAP on 389/TCP; it does not work over LDAPS 636/TCP."
                .to_string(),
        );
    }

    let exposed = ldap_open && verdict != BuildVerdict::Patched;
    if exposed {
        log.push(
            "  Target is exposed to the LDAP signing bypass (build/UBR permitting)".to_string(),
        );
    } else if verdict == BuildVerdict::Patched {
        log.push("  Build is newer than the affected families -- not exposed".to_string());
    } else {
        log.push("  LDAP 389/TCP is closed -- technique not applicable".to_string());
    }

    let next_steps = vec![
        "1. Coerce a victim machine account over SMB to your relay listener (PrinterBug, PetitPotam, DFSCoerce).".to_string(),
        "2. Open a signed LDAP SASL session on 389/TCP with a session key you know (domain creds, or anonymous NTLM where accepted).".to_string(),
        "3. Relay the victim's NTLM NEGOTIATE/CHALLENGE/AUTHENTICATE and stack a ModifyRequest in the same SASL record that carries the final AUTHENTICATE.".to_string(),
        format!(
            "4. For RBCD write msDS-AllowedToActOnBehalfOfOtherIdentity on the target computer (or use shadow credentials): `ovt exploit ldap-signing-bypass --dc-ip {}` reports readiness only; run LDAP Switcheroo / patched ntlmrelayx for the relay step.",
            config.target_dc
        ),
        "5. Defenders: patch October 2026+, enforce LDAP signing AND channel binding together, reduce NTLM, restrict plain LDAP 389/TCP.".to_string(),
    ];

    info!(
        "CVE-2026-70229 assessment: dc={} verdict={verdict} ldap389={ldap_open} exposed={exposed}",
        config.target_dc
    );

    LdapSigningBypassResult {
        vulnerable: exposed,
        verdict,
        build_probe: Some(probe),
        ldap_389_open: Some(ldap_open),
        log,
        next_steps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_build_table_is_ordered_newest_first() {
        let mut sorted = FIXED_BUILDS.to_vec();
        sorted.sort_by(|a, b| b.0.cmp(&a.0));
        assert_eq!(sorted, FIXED_BUILDS);
        assert_eq!(FIXED_BUILDS[0], (26100, 33650));
        assert_eq!(FIXED_BUILDS[5], (9200, 26434));
    }

    #[test]
    fn verdict_with_ubr_detects_vulnerable_and_patched_ws2025() {
        assert_eq!(
            verdict_for_build_ubr(26100, 33451),
            BuildVerdict::Vulnerable
        );
        assert_eq!(verdict_for_build_ubr(26100, 33650), BuildVerdict::Patched);
        assert_eq!(verdict_for_build_ubr(26100, 40000), BuildVerdict::Patched);
    }

    #[test]
    fn verdict_with_ubr_handles_other_server_families() {
        assert_eq!(verdict_for_build_ubr(20348, 5760), BuildVerdict::Vulnerable);
        assert_eq!(verdict_for_build_ubr(20348, 5761), BuildVerdict::Patched);
        assert_eq!(verdict_for_build_ubr(17763, 9376), BuildVerdict::Patched);
        assert_eq!(verdict_for_build_ubr(14393, 9611), BuildVerdict::Vulnerable);
        assert_eq!(verdict_for_build_ubr(9600, 23470), BuildVerdict::Patched);
        assert_eq!(verdict_for_build_ubr(9200, 26434), BuildVerdict::Patched);
    }

    #[test]
    fn bare_build_number_is_unknown_for_affected_families() {
        for build in AFFECTED_BUILDS {
            assert_eq!(
                verdict_from_build_only(Some(*build), AFFECTED_BUILDS),
                BuildVerdict::Unknown
            );
        }
        assert_eq!(
            verdict_from_build_only(Some(30000), AFFECTED_BUILDS),
            BuildVerdict::Patched
        );
    }

    #[test]
    fn config_default_is_safe_and_times_out_quickly() {
        let cfg = LdapSigningBypassConfig::default();
        assert_eq!(cfg.timeout, 10);
        assert!(!cfg.use_hash);
        assert!(cfg.username.is_empty());
    }

    #[test]
    fn fixed_build_summary_contains_ws2025_fix() {
        let s = fixed_build_summary();
        assert!(s.contains("26100.33650"));
        assert!(s.contains("9200.26434"));
    }
}
