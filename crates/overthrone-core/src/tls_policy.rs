//! Global TLS verification policy for core HTTP/HTTPS clients.
//!
//! Certificate verification is **on by default**. Internal ADCS/SCCM/CES
//! deployments often use private CAs that are not in the OS trust store, so
//! callers can opt out explicitly with the CLI flag `--insecure-tls` or the
//! environment variable `OVERTHRONE_INSECURE_TLS=1`. Relay modules that have
//! their own per-target TLS verification mode are not affected.

use std::sync::atomic::{AtomicBool, Ordering};

static INSECURE_TLS: AtomicBool = AtomicBool::new(false);

/// True when invalid server certificates are explicitly accepted.
pub fn insecure_tls_enabled() -> bool {
    if let Ok(raw) = std::env::var("OVERTHRONE_INSECURE_TLS") {
        let v = raw.trim().to_ascii_lowercase();
        if matches!(v.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
    }
    INSECURE_TLS.load(Ordering::Relaxed)
}

/// Set the process-wide TLS verification override (usually from `--insecure-tls`).
pub fn set_insecure_tls(enabled: bool) {
    INSECURE_TLS.store(enabled, Ordering::Relaxed);
}

/// Apply the global TLS policy to a `reqwest` client builder.
pub fn apply_tls_policy(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    if insecure_tls_enabled() {
        builder
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
    } else {
        builder
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_flag(value: &str) -> bool {
        let v = value.trim().to_ascii_lowercase();
        matches!(v.as_str(), "1" | "true" | "yes" | "on")
    }

    #[test]
    fn flag_values_are_explicit() {
        assert!(parse_flag("1"));
        assert!(parse_flag("true"));
        assert!(parse_flag("YES"));
        assert!(!parse_flag("0"));
        assert!(!parse_flag(""));
    }

    #[test]
    fn default_policy_is_verify() {
        set_insecure_tls(false);
        // Only assert when the environment does not force the override.
        if std::env::var_os("OVERTHRONE_INSECURE_TLS").is_none() {
            assert!(!insecure_tls_enabled());
            let _builder = apply_tls_policy(reqwest::Client::builder());
        }
    }

    #[test]
    fn toggle_sets_policy() {
        set_insecure_tls(true);
        assert!(insecure_tls_enabled() || std::env::var_os("OVERTHRONE_INSECURE_TLS").is_some());
        set_insecure_tls(false);
    }
}
