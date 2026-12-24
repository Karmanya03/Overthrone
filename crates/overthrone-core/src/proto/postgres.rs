//! PostgreSQL wire protocol (v3) client.
//!
//! Ports the NetExec 1.6.0 `nxc psql` protocol: SSL capability probe,
//! protocol-version probe (PostgreSQL 18+ NegotiateProtocolVersion), password
//! authentication (trust, cleartext, MD5, SCRAM-SHA-256), simple queries and
//! server-side file read/write via `pg_read_binary_file` / large objects.

use crate::error::{OverthroneError, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// PostgreSQL default port.
pub const POSTGRES_PORT: u16 = 5432;

/// PostgreSQL SSLRequest message (length 8, code 80877103).
pub const SSL_REQUEST: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];

/// PostgreSQL protocol 3.0 version number.
pub const PROTOCOL_VERSION_3_0: u32 = 3 << 16;

/// Minor version used by the version probe (advertises a newer than known minor).
pub const PROBE_MINOR_VERSION: u16 = 9999;

type HmacSha256 = Hmac<Sha256>;

/// Client configuration for a PostgreSQL connection.
#[derive(Debug, Clone)]
pub struct PostgresConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub database: String,
    pub application_name: String,
    pub timeout_secs: u64,
    /// Try TLS first and fall back to plaintext when the server refuses it.
    pub prefer_tls: bool,
}

impl PostgresConfig {
    /// Build a config with defaults (port 5432, database `postgres`, TLS preferred).
    pub fn new(host: &str, user: &str, password: &str) -> Self {
        Self {
            host: host.to_string(),
            port: POSTGRES_PORT,
            user: user.to_string(),
            password: password.to_string(),
            database: "postgres".to_string(),
            application_name: "overthrone".to_string(),
            timeout_secs: 10,
            prefer_tls: true,
        }
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    pub fn with_database(mut self, database: &str) -> Self {
        self.database = database.to_string();
        self
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs;
        self
    }

    pub fn with_tls(mut self, prefer_tls: bool) -> Self {
        self.prefer_tls = prefer_tls;
        self
    }
}

/// Result of an unauthenticated PostgreSQL service probe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostgresProbe {
    pub is_postgres: bool,
    pub ssl_supported: bool,
    /// `(major, minor)` from a NegotiateProtocolVersion reply, when present.
    pub protocol_version: Option<(u16, u16)>,
}

impl PostgresProbe {
    /// NetExec's version-range label for the probed protocol version.
    pub fn version_range(&self) -> Option<&'static str> {
        let (_, minor) = self.protocol_version?;
        if minor >= 2 {
            Some("version >= 18")
        } else {
            Some("version < 18")
        }
    }
}

/// Result of a simple query (`Query` message) round-trip.
#[derive(Debug, Clone, Default)]
pub struct PostgresQueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub command_tag: Option<String>,
}

enum PostgresStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl PostgresStream {
    async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Self::Plain(s) => s.write_all(data).await,
            Self::Tls(s) => s.write_all(data).await,
        }
        .map_err(|e| OverthroneError::Connection {
            target: "PostgreSQL".to_string(),
            reason: format!("write failed: {e}"),
        })
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        match self {
            Self::Plain(s) => s.read_exact(buf).await,
            Self::Tls(s) => s.read_exact(buf).await,
        }
        .map_err(|e| OverthroneError::Connection {
            target: "PostgreSQL".to_string(),
            reason: format!("read failed: {e}"),
        })?;
        Ok(())
    }
}

/// Authenticated PostgreSQL client.
pub struct PostgresClient {
    stream: PostgresStream,
    pub config: PostgresConfig,
    pub ssl: bool,
    pub auth_method: String,
    params: HashMap<String, String>,
}

impl PostgresClient {
    /// Connect and authenticate. TLS is attempted when `prefer_tls` is set and
    /// the server answers `S` to the SSLRequest; otherwise the session is plain.
    pub async fn connect(config: PostgresConfig) -> Result<Self> {
        let addr = format!("{}:{}", config.host, config.port);
        let connect_fut = TcpStream::connect(&addr);
        let tcp =
            tokio::time::timeout(Duration::from_secs(config.timeout_secs.max(1)), connect_fut)
                .await
                .map_err(|_| OverthroneError::Connection {
                    target: addr.clone(),
                    reason: format!("connect timed out after {}s", config.timeout_secs),
                })?
                .map_err(|e| OverthroneError::Connection {
                    target: addr.clone(),
                    reason: format!("connect failed: {e}"),
                })?;
        let _ = tcp.set_nodelay(true);

        let (mut stream, ssl) = negotiate_transport(tcp, &config).await?;

        // StartupMessage: protocol 3.0 + key/value parameters + terminator.
        let mut body = Vec::new();
        body.extend_from_slice(&PROTOCOL_VERSION_3_0.to_be_bytes());
        push_cstring(&mut body, "user");
        push_cstring(&mut body, &config.user);
        push_cstring(&mut body, "database");
        push_cstring(&mut body, &config.database);
        push_cstring(&mut body, "application_name");
        push_cstring(&mut body, &config.application_name);
        push_cstring(&mut body, "client_encoding");
        push_cstring(&mut body, "UTF8");
        body.push(0);
        // StartupMessage has no type byte: [length:4][payload].
        let mut startup = Vec::with_capacity(4 + body.len());
        startup.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        startup.extend_from_slice(&body);
        stream.write_all(&startup).await?;

        let mut client = Self {
            stream,
            config,
            ssl,
            auth_method: String::new(),
            params: HashMap::new(),
        };
        client.authenticate().await?;
        Ok(client)
    }

    async fn authenticate(&mut self) -> Result<()> {
        let mut scram: Option<ScramSha256> = None;
        loop {
            let (mtype, body) = read_message_from(&mut self.stream).await?;
            match mtype {
                b'R' => {
                    if body.len() < 4 {
                        return Err(pg_proto_err("truncated AuthenticationRequest"));
                    }
                    let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    match code {
                        0 => {
                            if self.auth_method.is_empty() {
                                self.auth_method = "trust".to_string();
                            }
                        }
                        3 => {
                            self.auth_method = "cleartext".to_string();
                            let mut pw = self.config.password.as_bytes().to_vec();
                            pw.push(0);
                            write_message_to(&mut self.stream, b'p', &pw).await?;
                        }
                        5 => {
                            if body.len() < 8 {
                                return Err(pg_proto_err("truncated MD5 salt"));
                            }
                            self.auth_method = "md5".to_string();
                            let salt = [body[4], body[5], body[6], body[7]];
                            let response =
                                md5_auth_response(&self.config.user, &self.config.password, &salt);
                            let mut pw = response.into_bytes();
                            pw.push(0);
                            write_message_to(&mut self.stream, b'p', &pw).await?;
                        }
                        10 => {
                            // SASL mechanism list (NUL-terminated strings).
                            let mechs = parse_cstring_list(&body[4..]);
                            if !mechs.iter().any(|m| m == "SCRAM-SHA-256") {
                                return Err(OverthroneError::Auth(format!(
                                    "PostgreSQL server offered no supported SASL mechanism (got: {})",
                                    mechs.join(", ")
                                )));
                            }
                            self.auth_method = "scram-sha-256".to_string();
                            let client = ScramSha256::new(&self.config.user, &self.config.password);
                            let initial = client.client_first_message();
                            let mut msg = Vec::new();
                            push_cstring(&mut msg, "SCRAM-SHA-256");
                            msg.extend_from_slice(&(initial.len() as i32).to_be_bytes());
                            msg.extend_from_slice(initial.as_bytes());
                            write_message_to(&mut self.stream, b'p', &msg).await?;
                            scram = Some(client);
                        }
                        11 => {
                            let client = scram.as_mut().ok_or_else(|| {
                                pg_proto_err("SASLContinue before SASLInitialResponse")
                            })?;
                            let server_first = String::from_utf8_lossy(&body[4..]).to_string();
                            let final_msg = client.handle_server_first(&server_first)?;
                            write_message_to(&mut self.stream, b'p', final_msg.as_bytes()).await?;
                        }
                        12 => {
                            let client = scram
                                .as_mut()
                                .ok_or_else(|| pg_proto_err("SASLFinal before SASLContinue"))?;
                            let server_final = String::from_utf8_lossy(&body[4..]).to_string();
                            client.verify_server_final(&server_final)?;
                        }
                        other => {
                            return Err(OverthroneError::Auth(format!(
                                "PostgreSQL requested unsupported authentication method {other}"
                            )));
                        }
                    }
                }
                b'E' => return Err(OverthroneError::Auth(format_error_response(&body))),
                b'S' => {
                    if let Some((k, v)) = parse_parameter_status(&body) {
                        self.params.insert(k, v);
                    }
                }
                b'N' => {}
                b'K' => {}
                b'Z' => return Ok(()),
                _ => {}
            }
        }
    }

    /// Server-reported version string from the `server_version` parameter.
    pub fn server_version(&self) -> Option<&str> {
        self.params.get("server_version").map(String::as_str)
    }

    /// Run a simple query and collect the rows from all result sets.
    pub async fn query(&mut self, sql: &str) -> Result<PostgresQueryResult> {
        let mut body = Vec::with_capacity(sql.len() + 1);
        body.extend_from_slice(sql.as_bytes());
        body.push(0);
        write_message_to(&mut self.stream, b'Q', &body).await?;

        let mut result = PostgresQueryResult::default();
        loop {
            let (mtype, body) = read_message_from(&mut self.stream).await?;
            match mtype {
                b'T' => {
                    result.columns = parse_row_description(&body)?;
                }
                b'D' => {
                    result.rows.push(parse_data_row(&body)?);
                }
                b'C' => {
                    result.command_tag = Some(
                        parse_cstring_bytes(&body)
                            .map(|(s, _)| s)
                            .unwrap_or_default(),
                    );
                }
                b'E' => {
                    return Err(OverthroneError::Protocol {
                        protocol: "PostgreSQL".to_string(),
                        reason: format_error_response(&body),
                    });
                }
                b'S' => {
                    if let Some((k, v)) = parse_parameter_status(&body) {
                        self.params.insert(k, v);
                    }
                }
                b'Z' => break,
                b'N' | b'A' | b'1' | b'2' | b'3' | b'I' | b's' | b'K' => {}
                _ => {}
            }
        }
        Ok(result)
    }

    /// `SHOW server_version` as a single string.
    pub async fn show_server_version(&mut self) -> Result<String> {
        let res = self.query("SHOW server_version").await?;
        res.rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| v.clone())
            .ok_or_else(|| pg_proto_err("SHOW server_version returned no rows"))
    }

    /// True when the connected role has `rolsuper` (NetExec's PSQL Pwn3d check).
    pub async fn is_superuser(&mut self) -> Result<bool> {
        let res = self
            .query("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            .await?;
        Ok(res
            .rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| v.as_deref())
            .is_some_and(|v| v == "t" || v == "true" || v == "1"))
    }

    /// Read a server-side file with `pg_read_binary_file`.
    pub async fn read_file(&mut self, remote_path: &str) -> Result<Vec<u8>> {
        let sql = format!(
            "SELECT pg_read_binary_file({})",
            quote_sql_literal(remote_path)
        );
        let res = self.query(&sql).await?;
        let value = res
            .rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| v.clone())
            .ok_or_else(|| pg_proto_err("pg_read_binary_file returned no rows"))?;
        decode_bytea_text(&value)
    }

    /// Upload a server-side file using large objects (`lo_from_bytea`,
    /// `lo_export`, `lo_unlink`) -- the same sequence psycopg executes.
    pub async fn write_file(&mut self, remote_path: &str, data: &[u8]) -> Result<()> {
        let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
        let create = format!("SELECT lo_from_bytea(0, '\\x{hex}'::bytea)");
        let res = self.query(&create).await?;
        let oid = res
            .rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| v.clone())
            .ok_or_else(|| pg_proto_err("lo_from_bytea returned no OID"))?;
        let export = format!(
            "SELECT lo_export({}, {})",
            oid,
            quote_sql_literal(remote_path)
        );
        self.query(&export).await?;
        let unlink = format!("SELECT lo_unlink({oid})");
        self.query(&unlink).await?;
        Ok(())
    }
}

/// Probe a host for PostgreSQL without authenticating.
///
/// Mirrors NetExec's `create_conn_obj` + `probe_protocol_version`: sends an
/// SSLRequest to learn TLS support, then a startup packet advertising an
/// unknown minor protocol version to obtain a `NegotiateProtocolVersion` reply.
pub async fn probe_postgres(host: &str, port: u16, timeout_secs: u64) -> Result<PostgresProbe> {
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let addr = format!("{host}:{port}");

    let mut tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| OverthroneError::Connection {
            target: addr.clone(),
            reason: "connect timed out".to_string(),
        })?
        .map_err(|e| OverthroneError::Connection {
            target: addr.clone(),
            reason: format!("connect failed: {e}"),
        })?;
    tcp.write_all(&SSL_REQUEST)
        .await
        .map_err(|e| OverthroneError::Connection {
            target: addr.clone(),
            reason: format!("SSLRequest write failed: {e}"),
        })?;
    let mut resp = [0u8; 1];
    tokio::time::timeout(timeout, tcp.read_exact(&mut resp))
        .await
        .map_err(|_| OverthroneError::Connection {
            target: addr.clone(),
            reason: "SSL probe timed out".to_string(),
        })?
        .map_err(|e| OverthroneError::Connection {
            target: addr.clone(),
            reason: format!("SSL probe read failed: {e}"),
        })?;
    if resp[0] != b'S' && resp[0] != b'N' {
        return Ok(PostgresProbe::default());
    }
    let ssl_supported = resp[0] == b'S';
    drop(tcp);

    // Second connection: protocol-version probe with an unknown minor version.
    let probe_version = ((3u32) << 16) | PROBE_MINOR_VERSION as u32;
    let mut body = Vec::new();
    body.extend_from_slice(&probe_version.to_be_bytes());
    push_cstring(&mut body, "user");
    push_cstring(&mut body, "postgres");
    push_cstring(&mut body, "database");
    push_cstring(&mut body, "postgres");
    body.push(0);

    let mut tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| OverthroneError::Connection {
            target: addr.clone(),
            reason: "connect timed out".to_string(),
        })?
        .map_err(|e| OverthroneError::Connection {
            target: addr.clone(),
            reason: format!("connect failed: {e}"),
        })?;
    // StartupMessage has no type byte: [length:4][payload].
    let mut msg = Vec::with_capacity(4 + body.len());
    msg.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    msg.extend_from_slice(&body);
    tcp.write_all(&msg)
        .await
        .map_err(|e| OverthroneError::Connection {
            target: addr.clone(),
            reason: format!("probe write failed: {e}"),
        })?;

    let mut hdr = [0u8; 5];
    let read = tokio::time::timeout(timeout, tcp.read_exact(&mut hdr)).await;
    let Ok(Ok(_)) = read else {
        return Ok(PostgresProbe {
            is_postgres: false,
            ssl_supported,
            protocol_version: None,
        });
    };
    let mtype = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if !(4..=1_048_576).contains(&len) {
        return Ok(PostgresProbe {
            is_postgres: false,
            ssl_supported,
            protocol_version: None,
        });
    }
    let mut payload = vec![0u8; len - 4];
    if tokio::time::timeout(timeout, tcp.read_exact(&mut payload))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        return Ok(PostgresProbe {
            is_postgres: mtype == b'R' || mtype == b'E' || mtype == b'v',
            ssl_supported,
            protocol_version: None,
        });
    }

    let mut protocol_version = None;
    if mtype == b'v' && payload.len() >= 4 {
        let raw = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        protocol_version = Some(((raw >> 16) as u16, (raw & 0xffff) as u16));
    }

    Ok(PostgresProbe {
        is_postgres: matches!(mtype, b'R' | b'E' | b'v'),
        ssl_supported,
        protocol_version,
    })
}

// ===========================================================
// Transport / TLS
// ===========================================================

async fn negotiate_transport(
    tcp: TcpStream,
    config: &PostgresConfig,
) -> Result<(PostgresStream, bool)> {
    if !config.prefer_tls {
        return Ok((PostgresStream::Plain(tcp), false));
    }
    let mut tcp = tcp;
    tcp.write_all(&SSL_REQUEST)
        .await
        .map_err(|e| OverthroneError::Connection {
            target: config.host.clone(),
            reason: format!("SSLRequest failed: {e}"),
        })?;
    let mut resp = [0u8; 1];
    tcp.read_exact(&mut resp)
        .await
        .map_err(|e| OverthroneError::Connection {
            target: config.host.clone(),
            reason: format!("SSLRequest reply failed: {e}"),
        })?;
    match resp[0] {
        b'N' => Ok((PostgresStream::Plain(tcp), false)),
        b'S' => {
            let stream = wrap_postgres_tls(tcp, &config.host).await?;
            Ok((PostgresStream::Tls(Box::new(stream)), true))
        }
        other => Err(OverthroneError::Protocol {
            protocol: "PostgreSQL".to_string(),
            reason: format!("unexpected SSLRequest reply byte 0x{other:02x}"),
        }),
    }
}

async fn wrap_postgres_tls(
    tcp: TcpStream,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| pg_proto_err(&format!("TLS protocol versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert));
    let tls_config = builder.with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .or_else(|_| rustls::pki_types::ServerName::try_from("localhost".to_string()))
        .map_err(|e| pg_proto_err(&format!("invalid TLS server name: {e}")))?;
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| OverthroneError::Connection {
            target: host.to_string(),
            reason: format!("TLS handshake failed: {e}"),
        })
}

#[derive(Debug)]
struct AcceptAnyServerCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

// ===========================================================
// Wire helpers
// ===========================================================

fn pg_proto_err(reason: &str) -> OverthroneError {
    OverthroneError::Protocol {
        protocol: "PostgreSQL".to_string(),
        reason: reason.to_string(),
    }
}

/// Append a NUL-terminated string.
pub fn push_cstring(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

async fn write_message_to(stream: &mut PostgresStream, mtype: u8, body: &[u8]) -> Result<()> {
    let mut msg = Vec::with_capacity(5 + body.len());
    msg.push(mtype);
    msg.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    msg.extend_from_slice(body);
    stream.write_all(&msg).await
}

async fn read_message_from(stream: &mut PostgresStream) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if !(4..=64 * 1024 * 1024).contains(&len) {
        return Err(pg_proto_err(&format!("invalid message length {len}")));
    }
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        stream.read_exact(&mut body).await?;
    }
    Ok((hdr[0], body))
}

fn parse_cstring_bytes(data: &[u8]) -> Option<(String, usize)> {
    let nul = data.iter().position(|&b| b == 0)?;
    Some((String::from_utf8_lossy(&data[..nul]).to_string(), nul + 1))
}

fn parse_cstring_list(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = data;
    while let Some((s, used)) = parse_cstring_bytes(rest) {
        if s.is_empty() {
            break;
        }
        out.push(s);
        rest = &rest[used..];
    }
    out
}

fn parse_parameter_status(body: &[u8]) -> Option<(String, String)> {
    let (key, used) = parse_cstring_bytes(body)?;
    let (value, _) = parse_cstring_bytes(&body[used..])?;
    Some((key, value))
}

/// Parse RowDescription into column names.
pub fn parse_row_description(body: &[u8]) -> Result<Vec<String>> {
    if body.len() < 2 {
        return Err(pg_proto_err("truncated RowDescription"));
    }
    let count = u16::from_be_bytes([body[0], body[1]]) as usize;
    let mut pos = 2usize;
    let mut cols = Vec::with_capacity(count);
    for _ in 0..count {
        let (name, used) =
            parse_cstring_bytes(&body[pos..]).ok_or_else(|| pg_proto_err("bad field name"))?;
        pos += used;
        // table oid (4) + column attr (2) + type oid (4) + type size (2)
        // + type modifier (4) + format code (2)
        if pos + 18 > body.len() {
            return Err(pg_proto_err("truncated RowDescription field"));
        }
        pos += 18;
        cols.push(name);
    }
    Ok(cols)
}

/// Parse DataRow into nullable text values.
pub fn parse_data_row(body: &[u8]) -> Result<Vec<Option<String>>> {
    if body.len() < 2 {
        return Err(pg_proto_err("truncated DataRow"));
    }
    let count = u16::from_be_bytes([body[0], body[1]]) as usize;
    let mut pos = 2usize;
    let mut row = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 4 > body.len() {
            return Err(pg_proto_err("truncated DataRow column length"));
        }
        let len = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
        pos += 4;
        if len < 0 {
            row.push(None);
            continue;
        }
        let len = len as usize;
        if pos + len > body.len() {
            return Err(pg_proto_err("truncated DataRow value"));
        }
        row.push(Some(
            String::from_utf8_lossy(&body[pos..pos + len]).to_string(),
        ));
        pos += len;
    }
    Ok(row)
}

/// Format an ErrorResponse / NoticeResponse body into one readable line.
pub fn format_error_response(body: &[u8]) -> String {
    let mut severity = String::new();
    let mut message = String::new();
    let mut code = String::new();
    let mut detail = String::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let field = body[pos];
        pos += 1;
        if field == 0 {
            break;
        }
        let Some((value, used)) = parse_cstring_bytes(&body[pos..]) else {
            break;
        };
        pos += used;
        match field {
            b'S' | b'V' => {
                if severity.is_empty() {
                    severity = value;
                }
            }
            b'M' => message = value,
            b'C' => code = value,
            b'D' => detail = value,
            _ => {}
        }
    }
    let mut out = String::new();
    if !severity.is_empty() {
        out.push_str(&severity);
        out.push_str(": ");
    }
    out.push_str(&message);
    if !code.is_empty() {
        out.push_str(&format!(" (SQLSTATE {code})"));
    }
    if !detail.is_empty() {
        out.push_str(&format!(" -- {detail}"));
    }
    out.trim().to_string()
}

/// PostgreSQL MD5 password response: `md5(<md5_hex(password||user)><salt>)`.
pub fn md5_auth_response(user: &str, password: &str, salt: &[u8; 4]) -> String {
    let mut inner = Md5::new();
    inner.update(password.as_bytes());
    inner.update(user.as_bytes());
    let inner_hex: String = inner
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let mut outer = Md5::new();
    outer.update(inner_hex.as_bytes());
    outer.update(salt);
    let outer_hex: String = outer
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("md5{outer_hex}")
}

/// Quote a string as a PostgreSQL single-quoted literal.
pub fn quote_sql_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Decode a `bytea` value returned in text format (hex `\x...` or legacy
/// backslash-escape format).
pub fn decode_bytea_text(s: &str) -> Result<Vec<u8>> {
    if let Some(hex_part) = s.strip_prefix("\\x").or_else(|| s.strip_prefix("0x")) {
        return hex::decode(hex_part).map_err(|e| pg_proto_err(&format!("invalid bytea hex: {e}")));
    }
    // Legacy escape format: \\ -> \, octal \NNN, other backslash escapes literal.
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        if i + 1 >= bytes.len() {
            return Err(pg_proto_err("trailing backslash in bytea"));
        }
        if bytes[i + 1] == b'\\' {
            out.push(b'\\');
            i += 2;
        } else if i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val = ((bytes[i + 1] - b'0') as u16) * 64
                + ((bytes[i + 2] - b'0') as u16) * 8
                + (bytes[i + 3] - b'0') as u16;
            out.push(val as u8);
            i += 4;
        } else {
            out.push(bytes[i + 1]);
            i += 2;
        }
    }
    Ok(out)
}

// ===========================================================
// SCRAM-SHA-256 (RFC 5802 / RFC 7677)
// ===========================================================

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut out);
    out
}

/// Client-side SCRAM-SHA-256 state machine.
pub struct ScramSha256 {
    password: String,
    client_nonce: String,
    client_first_bare: String,
    server_signature: Option<[u8; 32]>,
    verified: bool,
}

impl ScramSha256 {
    /// Create a client with a random 18-byte base64 client nonce.
    pub fn new(username: &str, password: &str) -> Self {
        let raw: [u8; 18] = rand::random();
        Self::with_nonce(username, password, &STANDARD.encode(raw))
    }

    /// Create a client with a caller-supplied nonce (for tests / deterministic runs).
    pub fn with_nonce(username: &str, password: &str, client_nonce: &str) -> Self {
        // RFC 5802: `=` and `,` in the user name are escaped as =3D and =2C.
        let user = username.replace('=', "=3D").replace(',', "=2C");
        let bare = format!("n={user},r={client_nonce}");
        Self {
            password: password.to_string(),
            client_nonce: client_nonce.to_string(),
            client_first_bare: bare,
            server_signature: None,
            verified: false,
        }
    }

    /// `client-first-message`: gs2-header `n,,` + `client-first-message-bare`.
    pub fn client_first_message(&self) -> String {
        format!("n,,{}", self.client_first_bare)
    }

    /// Process `server-first-message` and return `client-final-message`.
    pub fn handle_server_first(&mut self, server_first: &str) -> Result<String> {
        let mut server_nonce = None;
        let mut salt_b64 = None;
        let mut iterations = None;
        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                server_nonce = Some(v.to_string());
            } else if let Some(v) = part.strip_prefix("s=") {
                salt_b64 = Some(v.to_string());
            } else if let Some(v) = part.strip_prefix("i=") {
                iterations = v.parse::<u32>().ok();
            }
        }
        let server_nonce =
            server_nonce.ok_or_else(|| pg_proto_err("SCRAM server-first missing r="))?;
        if !server_nonce.starts_with(&self.client_nonce) {
            return Err(OverthroneError::Auth(
                "SCRAM server nonce does not start with the client nonce".to_string(),
            ));
        }
        let salt = STANDARD
            .decode(salt_b64.ok_or_else(|| pg_proto_err("SCRAM server-first missing s="))?)
            .map_err(|e| pg_proto_err(&format!("SCRAM bad salt base64: {e}")))?;
        let iterations = iterations.ok_or_else(|| pg_proto_err("SCRAM server-first missing i="))?;
        if iterations == 0 || iterations > 1_000_000 {
            return Err(pg_proto_err("SCRAM iteration count out of range"));
        }

        let salted = pbkdf2_sha256(self.password.as_bytes(), &salt, iterations);
        let client_key = hmac_sha256(&salted, b"Client Key");
        let stored_key = sha256(&client_key);
        let client_final_without_proof = format!("c=biws,r={server_nonce}");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, server_first, client_final_without_proof
        );
        let client_signature = hmac_sha256(&stored_key, auth_message.as_bytes());
        let mut proof = [0u8; 32];
        for i in 0..32 {
            proof[i] = client_key[i] ^ client_signature[i];
        }
        let proof_b64 = STANDARD.encode(proof);
        let server_key = hmac_sha256(&salted, b"Server Key");
        self.server_signature = Some(hmac_sha256(&server_key, auth_message.as_bytes()));
        self.verified = false;
        Ok(format!("{client_final_without_proof},p={proof_b64}"))
    }

    /// Verify the server's `v=` signature from `server-final-message`.
    pub fn verify_server_final(&mut self, server_final: &str) -> Result<()> {
        let expected = self
            .server_signature
            .ok_or_else(|| pg_proto_err("SCRAM server-final before server-first"))?;
        let value = server_final
            .split(',')
            .find_map(|p| p.strip_prefix("v="))
            .ok_or_else(|| pg_proto_err("SCRAM server-final missing v="))?;
        let got = STANDARD
            .decode(value)
            .map_err(|e| pg_proto_err(&format!("SCRAM bad server signature base64: {e}")))?;
        if got.as_slice() != expected {
            return Err(OverthroneError::Auth(
                "SCRAM server signature verification failed".to_string(),
            ));
        }
        self.verified = true;
        Ok(())
    }

    /// True after the server signature has been verified.
    pub fn is_verified(&self) -> bool {
        self.verified
    }
}

// ===========================================================
// Tests
// ===========================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssl_request_bytes_match_protocol() {
        assert_eq!(SSL_REQUEST, [0, 0, 0, 8, 4, 210, 22, 47]);
        assert_eq!(
            u32::from_be_bytes([
                SSL_REQUEST[4],
                SSL_REQUEST[5],
                SSL_REQUEST[6],
                SSL_REQUEST[7]
            ]),
            80877103
        );
    }

    #[test]
    fn md5_auth_response_matches_formula() {
        let salt = [0x01, 0x02, 0x03, 0x04];
        let got = md5_auth_response("postgres", "secret", &salt);
        // Independent recomputation of md5(md5(password+user) hex + salt).
        let inner = format!("{:x}", Md5::digest(b"secretpostgres"));
        let outer = Md5::digest([inner.as_bytes(), &salt].concat());
        let expected = format!("md5{outer:x}");
        assert_eq!(got, expected);
        assert_eq!(got.len(), 35);
        assert_ne!(got, md5_auth_response("postgres", "secret", &[9, 9, 9, 9]));
    }

    #[test]
    fn scram_rfc7677_vector() {
        let mut client = ScramSha256::with_nonce("user", "pencil", "rOprNGfwEbeRWgbNEkqO");
        let client_first = client.client_first_message();
        assert_eq!(client_first, "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");

        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final = client.handle_server_first(server_first).unwrap();
        assert_eq!(
            client_final,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        client
            .verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .unwrap();
        assert!(client.is_verified());
    }

    #[test]
    fn scram_rejects_bad_server_signature() {
        let mut client = ScramSha256::with_nonce("user", "pencil", "rOprNGfwEbeRWgbNEkqO");
        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        client.handle_server_first(server_first).unwrap();
        let err = client
            .verify_server_final("v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .unwrap_err();
        assert!(err.to_string().contains("verification failed"));
    }

    #[test]
    fn scram_rejects_nonce_mismatch() {
        let mut client = ScramSha256::with_nonce("user", "pencil", "clientnonce");
        let err = client
            .handle_server_first("r=othernonce,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")
            .unwrap_err();
        assert!(err.to_string().contains("nonce"));
    }

    #[test]
    fn parse_row_description_and_data_row() {
        let mut rd = vec![0, 1];
        push_cstring(&mut rd, "server_version");
        rd.extend_from_slice(&0u32.to_be_bytes()); // table oid
        rd.extend_from_slice(&0u16.to_be_bytes()); // attr
        rd.extend_from_slice(&25u32.to_be_bytes()); // text oid
        rd.extend_from_slice(&(-1i16).to_be_bytes()); // size
        rd.extend_from_slice(&(-1i32).to_be_bytes()); // modifier
        rd.extend_from_slice(&0u16.to_be_bytes()); // format
        assert_eq!(parse_row_description(&rd).unwrap(), vec!["server_version"]);

        let mut dr = vec![0, 2];
        dr.extend_from_slice(&3i32.to_be_bytes());
        dr.extend_from_slice(b"abc");
        dr.extend_from_slice(&(-1i32).to_be_bytes());
        assert_eq!(
            parse_data_row(&dr).unwrap(),
            vec![Some("abc".to_string()), None]
        );
    }

    #[test]
    fn format_error_response_joins_fields() {
        let mut body = Vec::new();
        for (tag, val) in [
            (b'S', "FATAL"),
            (b'V', "FATAL"),
            (b'C', "28P01"),
            (b'M', "password authentication failed for user \"postgres\""),
        ] {
            body.push(tag);
            push_cstring(&mut body, val);
        }
        body.push(0);
        let msg = format_error_response(&body);
        assert!(msg.starts_with("FATAL: password authentication failed"));
        assert!(msg.contains("SQLSTATE 28P01"));
    }

    #[test]
    fn bytea_decode_hex_and_escape() {
        assert_eq!(decode_bytea_text("\\x414243").unwrap(), b"ABC");
        assert_eq!(decode_bytea_text("0x414243").unwrap(), b"ABC");
        assert_eq!(decode_bytea_text("A\\\\B").unwrap(), b"A\\B");
        assert_eq!(decode_bytea_text("\\101\\102").unwrap(), b"AB");
    }

    #[test]
    fn quote_sql_literal_escapes_quotes() {
        assert_eq!(quote_sql_literal("a'b"), "'a''b'");
        assert_eq!(quote_sql_literal("/tmp/x"), "'/tmp/x'");
    }

    #[test]
    fn probe_version_range_labels() {
        let p = PostgresProbe {
            is_postgres: true,
            ssl_supported: true,
            protocol_version: Some((3, 2)),
        };
        assert_eq!(p.version_range(), Some("version >= 18"));
        let p = PostgresProbe {
            protocol_version: Some((3, 0)),
            ..p
        };
        assert_eq!(p.version_range(), Some("version < 18"));
        assert_eq!(PostgresProbe::default().version_range(), None);
    }

    #[test]
    fn parse_parameter_status_and_mechanisms() {
        let mut body = Vec::new();
        push_cstring(&mut body, "server_version");
        push_cstring(&mut body, "16.2");
        assert_eq!(
            parse_parameter_status(&body),
            Some(("server_version".to_string(), "16.2".to_string()))
        );
        let mechs = parse_cstring_list(b"SCRAM-SHA-256\0SCRAM-SHA-256-PLUS\0\0");
        assert_eq!(mechs, vec!["SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"]);
    }

    #[tokio::test]
    async fn client_authenticates_and_queries_against_mock_server() {
        // Minimal mock backend: SSLRequest -> N, startup -> cleartext auth,
        // then answers SHOW server_version and pg_read_binary_file.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut ssl = [0u8; 8];
            sock.read_exact(&mut ssl).await.unwrap();
            sock.write_all(b"N").await.unwrap();

            let mut hdr = [0u8; 4];
            sock.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_be_bytes(hdr) as usize;
            let mut startup = vec![0u8; len - 4];
            sock.read_exact(&mut startup).await.unwrap();

            // AuthenticationCleartextPassword
            sock.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 3])
                .await
                .unwrap();
            let mut ph = [0u8; 5];
            sock.read_exact(&mut ph).await.unwrap();
            let plen = u32::from_be_bytes([ph[1], ph[2], ph[3], ph[4]]) as usize;
            let mut pw = vec![0u8; plen - 4];
            sock.read_exact(&mut pw).await.unwrap();
            assert_eq!(&pw[..pw.len() - 1], b"secret");

            // AuthenticationOk + ParameterStatus + ReadyForQuery
            sock.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut ps = Vec::new();
            push_cstring(&mut ps, "server_version");
            push_cstring(&mut ps, "16.2");
            let mut msg = vec![b'S'];
            msg.extend_from_slice(&((ps.len() + 4) as u32).to_be_bytes());
            msg.extend_from_slice(&ps);
            sock.write_all(&msg).await.unwrap();
            sock.write_all(&[b'Z', 0, 0, 0, 5, b'I']).await.unwrap();

            loop {
                let mut qh = [0u8; 5];
                if sock.read_exact(&mut qh).await.is_err() {
                    break;
                }
                let qlen = u32::from_be_bytes([qh[1], qh[2], qh[3], qh[4]]) as usize;
                let mut q = vec![0u8; qlen - 4];
                sock.read_exact(&mut q).await.unwrap();
                let sql = String::from_utf8_lossy(&q[..q.len() - 1]).to_string();
                if sql.contains("pg_read_binary_file") {
                    // RowDescription 1 col
                    let mut rd = vec![0, 1];
                    push_cstring(&mut rd, "pg_read_binary_file");
                    rd.extend_from_slice(&[0u8; 18]);
                    let mut out = vec![b'T'];
                    out.extend_from_slice(&((rd.len() + 4) as u32).to_be_bytes());
                    out.extend_from_slice(&rd);
                    // DataRow: \x4142
                    let val = b"\\x4142";
                    let mut dr = vec![0, 1];
                    dr.extend_from_slice(&(val.len() as i32).to_be_bytes());
                    dr.extend_from_slice(val);
                    out.push(b'D');
                    out.extend_from_slice(&((dr.len() + 4) as u32).to_be_bytes());
                    out.extend_from_slice(&dr);
                    let tag = b"SELECT 1\0";
                    out.push(b'C');
                    out.extend_from_slice(&((tag.len() + 4) as u32).to_be_bytes());
                    out.extend_from_slice(tag);
                    out.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
                    sock.write_all(&out).await.unwrap();
                } else if sql.contains("SHOW server_version") {
                    let mut rd = vec![0, 1];
                    push_cstring(&mut rd, "server_version");
                    rd.extend_from_slice(&[0u8; 18]);
                    let mut out = vec![b'T'];
                    out.extend_from_slice(&((rd.len() + 4) as u32).to_be_bytes());
                    out.extend_from_slice(&rd);
                    let val = b"16.2";
                    let mut dr = vec![0, 1];
                    dr.extend_from_slice(&(val.len() as i32).to_be_bytes());
                    dr.extend_from_slice(val);
                    out.push(b'D');
                    out.extend_from_slice(&((dr.len() + 4) as u32).to_be_bytes());
                    out.extend_from_slice(&dr);
                    out.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
                    sock.write_all(&out).await.unwrap();
                } else {
                    sock.write_all(&[b'Z', 0, 0, 0, 5, b'I']).await.unwrap();
                }
            }
        });

        let cfg = PostgresConfig::new("127.0.0.1", "postgres", "secret")
            .with_port(addr.port())
            .with_tls(true);
        let mut client = PostgresClient::connect(cfg).await.unwrap();
        assert!(!client.ssl);
        assert_eq!(client.auth_method, "cleartext");
        assert_eq!(client.server_version(), Some("16.2"));
        assert_eq!(client.show_server_version().await.unwrap(), "16.2");
        let data = client.read_file("/etc/hostname").await.unwrap();
        assert_eq!(data, b"AB");
        drop(client);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_rejects_bad_password() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut ssl = [0u8; 8];
            sock.read_exact(&mut ssl).await.unwrap();
            sock.write_all(b"N").await.unwrap();
            let mut hdr = [0u8; 4];
            sock.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_be_bytes(hdr) as usize;
            let mut startup = vec![0u8; len - 4];
            sock.read_exact(&mut startup).await.unwrap();
            sock.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 3])
                .await
                .unwrap();
            let mut ph = [0u8; 5];
            sock.read_exact(&mut ph).await.unwrap();
            let plen = u32::from_be_bytes([ph[1], ph[2], ph[3], ph[4]]) as usize;
            let mut pw = vec![0u8; plen - 4];
            sock.read_exact(&mut pw).await.unwrap();
            let mut err = Vec::new();
            err.push(b'S');
            push_cstring(&mut err, "FATAL");
            err.push(b'C');
            push_cstring(&mut err, "28P01");
            err.push(b'M');
            push_cstring(
                &mut err,
                "password authentication failed for user \"postgres\"",
            );
            err.push(0);
            let mut msg = vec![b'E'];
            msg.extend_from_slice(&((err.len() + 4) as u32).to_be_bytes());
            msg.extend_from_slice(&err);
            sock.write_all(&msg).await.unwrap();
        });

        let cfg = PostgresConfig::new("127.0.0.1", "postgres", "wrong")
            .with_port(addr.port())
            .with_tls(true)
            .with_timeout(5);
        let err = PostgresClient::connect(cfg).await.err().unwrap();
        assert!(err.to_string().contains("password authentication failed"));
        server.await.unwrap();
    }
}
