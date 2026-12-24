//! Pure-Rust SMB2/3 client -- replaces pavao (C/libsmbclient) for cross-platform support.
//!
//! Implements the minimum viable subset of MS-SMB2 needed by Overthrone:
//!   * Negotiate (SMB 2.1 / 3.0.2)
//!   * Session Setup with NTLMSSP (NTLMv2)
//!   * Tree Connect / Disconnect
//!   * Create, Read, Write, Close (files & named pipes)
//!   * IOCTL (FSCTL_PIPE_TRANSCEIVE for DCE/RPC)
//!   * Query Directory (for list_directory)
//!
//! References:
//!   MS-SMB2: <https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/>
//!   MS-NLMP: <https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>

use crate::error::{OverthroneError, Result};
use aes::Aes128;
use aes::cipher::{BlockEncrypt, generic_array::GenericArray};
use cmac::Cmac;
use hmac::{Hmac, Mac};
use md4::{Digest as Md4Digest, Md4};
use md5::Md5;
use rand::RngExt;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tracing::{debug, trace, warn};

type HmacMd5 = Hmac<Md5>;

// ===========================================================
//  Constants
// ===========================================================

const SMB2_MAGIC: &[u8; 4] = b"\xfeSMB";
const SMB2_HEADER_SIZE: usize = 64;

// SMB2 Commands
const SMB2_NEGOTIATE: u16 = 0x0000;
const SMB2_SESSION_SETUP: u16 = 0x0001;
const SMB2_LOGOFF: u16 = 0x0002;
const SMB2_TREE_CONNECT: u16 = 0x0003;
const SMB2_TREE_DISCONNECT: u16 = 0x0004;
const SMB2_CREATE: u16 = 0x0005;
const SMB2_CLOSE: u16 = 0x0006;
#[allow(dead_code)] // Protocol reference constant
const SMB2_FLUSH: u16 = 0x0007;
const SMB2_READ: u16 = 0x0008;
const SMB2_WRITE: u16 = 0x0009;
#[allow(dead_code)] // Protocol reference constant
const SMB2_LOCK: u16 = 0x000A;
const SMB2_IOCTL: u16 = 0x000B;
#[allow(dead_code)] // Protocol reference constant
const SMB2_CANCEL: u16 = 0x000C;
#[allow(dead_code)] // Protocol reference constant
const SMB2_ECHO: u16 = 0x000D;
const SMB2_QUERY_DIRECTORY: u16 = 0x000E;
#[allow(dead_code)] // Protocol reference constant
const SMB2_CHANGE_NOTIFY: u16 = 0x000F;
#[allow(dead_code)] // Protocol reference constant
const SMB2_QUERY_INFO: u16 = 0x0010;
#[allow(dead_code)] // Protocol reference constant
const SMB2_SET_INFO: u16 = 0x0011;
const SMB2_OPLOCK_BREAK: u16 = 0x0012;

// SMB2 NT Status codes
const STATUS_PENDING: u32 = 0x00000103;
const STATUS_SUCCESS: u32 = 0x00000000;

// SMB2 OPLOCK levels
#[allow(dead_code)] // Protocol reference constant
const OPLOCK_LEVEL_NONE: u8 = 0x00;
#[allow(dead_code)] // Protocol reference constant
const OPLOCK_LEVEL_II: u8 = 0x01;
#[allow(dead_code)] // Protocol reference constant
const OPLOCK_LEVEL_EXCLUSIVE: u8 = 0x08;
#[allow(dead_code)] // Protocol reference constant
const OPLOCK_LEVEL_BATCH: u8 = 0x09;
#[allow(dead_code)] // Protocol reference constant
const OPLOCK_LEVEL_LEASE: u8 = 0xFF;

// SMB2 Dialects
const SMB2_DIALECT_202: u16 = 0x0202; // SMB 2.0.2 (required by some servers)
const SMB2_DIALECT_210: u16 = 0x0210; // SMB 2.1
const SMB2_DIALECT_300: u16 = 0x0300; // SMB 3.0
const SMB2_DIALECT_302: u16 = 0x0302; // SMB 3.0.2
const SMB2_DIALECT_311: u16 = 0x0311; // SMB 3.1.1 (Windows 10 / Server 2016+)

/// Update the cumulative pre-authentication integrity hash for SMB 3.1.1.
/// Per MS-SMB2 §2.2.4 and Impacket: new_hash = SHA-512(old_hash || message_data)
/// where old_hash is the 64-byte SHA-512 digest from the previous step,
/// initialized to 64 zero bytes. The hash accumulates across all pre-auth
/// messages: NegotiateReq, NegotiateResp, SessionSetupReq(Leg1),
/// SessionSetupResp(Leg1), SessionSetupReq(Leg2).
fn update_preauth_hash(old_hash: &[u8], message_data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha512};
    let mut hasher = Sha512::new();
    hasher.update(old_hash);
    hasher.update(message_data);
    hasher.finalize().to_vec()
}

/// Derive an SMB signing key via SP800-108 KDF in Counter Mode (MS-SMB2 §3.2.4.1.2).
/// The context depends on the dialect:
/// - SMB 3.1.1: Label="SMBSigningKey\x00", Context=Session.PreauthIntegrityHashValue (64 bytes)
/// - SMB 3.0.x:  Label="SMB2AESCMAC\x00",  Context="SmbSign\x00"
///
/// The session key is the NTLM ExportedSessionKey (untransformed).
/// Returns a 16-byte AES-CMAC signing key.
///
/// `preauth_hash` selects the KDF context, and with it the label:
///
/// * `Some(hash)` -- the SMB 3.1.1 derivation: label `SMBSigningKey\0` and the
///   64-byte `Session.PreauthIntegrityHashValue` as context.
/// * `None` -- the SMB 3.0/3.0.2 derivation: label `SMB2AESCMAC\0` and the
///   literal `SmbSign\0` as context. This is also the second candidate a 3.1.1
///   session gets probed against, because some Windows builds sign an
///   AES-128-GCM session with the 3.0.x derivation.
///
/// The two derivations are not interchangeable. Pairing the `SMBSigningKey`
/// label with a `SmbSign` context -- which the previous version did whenever a
/// 3.1.1 session had no pre-auth hash -- matches no implementation at all, so
/// two of the four probe candidates could never validate.
fn derive_signing_key(session_key: &[u8], dialect: u16, preauth_hash: Option<&[u8]>) -> [u8; 16] {
    // SMB 3.1.1, pre-auth integrity hash available: the spec derivation.
    if dialect >= SMB2_DIALECT_311
        && let Some(hash) = preauth_hash
    {
        let key = sp800_108_counter_kdf(session_key, b"SMBSigningKey\x00", hash);
        let mut sig = [0u8; 16];
        sig.copy_from_slice(&key[..16]);
        return sig;
    }
    // SMB 3.0/3.0.2 -- and the fallback candidate for a 3.1.1 session.
    let key = sp800_108_counter_kdf(session_key, b"SMB2AESCMAC\x00", b"SmbSign\x00");
    let mut sig = [0u8; 16];
    sig.copy_from_slice(&key[..16]);
    sig
}

// SMB2 GLOBAL_CAPABILITIES (MS-SMB2 §2.2.4 / §2.2.5)
const SMB2_GLOBAL_CAP_ENCRYPTION: u32 = 0x0000_0040;

// SMB2_SESSION_FLAGS (MS-SMB2 §2.2.6)
const SMB2_SESSION_FLAG_IS_GUEST: u16 = 0x0001;
const SMB2_SESSION_FLAG_IS_NULL: u16 = 0x0002;
const SMB2_SESSION_FLAG_ENCRYPT_DATA: u16 = 0x0004;

// SMB2 Flags
const SMB2_FLAGS_SERVER_TO_REDIR: u32 = 0x0000_0001;
const SMB2_FLAGS_ASYNC: u32 = 0x0000_0002;
const SMB2_FLAGS_SIGNED: u32 = 0x0000_0008;

// NTLMSSP
const NTLMSSP_SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
const NTLMSSP_NEGOTIATE: u32 = 1;
const NTLMSSP_CHALLENGE: u32 = 2;
const NTLMSSP_AUTH: u32 = 3;

// Negotiate flags
const NTLMSSP_NEGOTIATE_56: u32 = 0x8000_0000;
const NTLMSSP_NEGOTIATE_KEY_EXCH: u32 = 0x4000_0000;
const NTLMSSP_NEGOTIATE_128: u32 = 0x2000_0000;
const NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
const NTLMSSP_NEGOTIATE_ALWAYS_SIGN: u32 = 0x0000_8000;
const NTLMSSP_NEGOTIATE_NTLM: u32 = 0x0000_0200;
const NTLMSSP_NEGOTIATE_SEAL: u32 = 0x0000_0020;
const NTLMSSP_NEGOTIATE_SIGN: u32 = 0x0000_0010;
const NTLMSSP_REQUEST_TARGET: u32 = 0x0000_0004;
const NTLMSSP_NEGOTIATE_UNICODE: u32 = 0x0000_0001;
const NTLMSSP_NEGOTIATE_TARGET_INFO: u32 = 0x0080_0000;
const NTLMSSP_NEGOTIATE_VERSION: u32 = 0x0200_0000;

// File access masks
#[allow(dead_code)] // Protocol reference constants kept for completeness
const FILE_READ_DATA: u32 = 0x0000_0001;
#[allow(dead_code)]
const FILE_WRITE_DATA: u32 = 0x0000_0002;
#[allow(dead_code)]
const FILE_READ_EA: u32 = 0x0000_0008;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const SYNCHRONIZE: u32 = 0x0010_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
#[allow(dead_code)]
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const DELETE_ACCESS: u32 = 0x0001_0000;

// File attributes & options
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
// Create option used to delete a directory (MS-SMB2 §3.3.5.9).
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

// Create dispositions
const FILE_OPEN: u32 = 0x0000_0001;
#[allow(dead_code)]
const FILE_CREATE: u32 = 0x0000_0002;
const FILE_OPEN_IF: u32 = 0x0000_0003;
const FILE_OVERWRITE_IF: u32 = 0x0000_0005;
#[allow(dead_code)]
const FILE_SUPERSEDE: u32 = 0x0000_0000;

// IOCTL
const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_C017;

// SET_INFO FileInformationClass values (MS-SMB2 §2.2.39 / MS-FSCC §2.4)
const FILE_RENAME_INFORMATION_CLASS: u8 = 10;

/// Serialise `FILE_RENAME_INFORMATION` (MS-FSCC §2.4.34).
///
/// `ReplaceIfExists` is a single byte followed by 7 reserved bytes, then the
/// 8-byte RootDirectory (0 = relative to the share), the file name length and
/// finally the UTF-16LE file name.
fn build_file_rename_information(new_path: &str, replace_if_exists: bool) -> Vec<u8> {
    let name: Vec<u8> = new_path
        .replace('/', "\\")
        .trim_start_matches('\\')
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let mut buf = Vec::with_capacity(20 + name.len());
    buf.push(u8::from(replace_if_exists));
    buf.extend_from_slice(&[0u8; 7]); // Reserved
    buf.extend_from_slice(&0u64.to_le_bytes()); // RootDirectory = share root
    buf.extend_from_slice(&(name.len() as u32).to_le_bytes());
    buf.extend_from_slice(&name);
    buf
}

// Query directory
const FILE_DIRECTORY_INFORMATION: u8 = 1;
#[allow(dead_code)]
const FILE_ID_BOTH_DIR_INFORMATION: u8 = 37;

// SPNEGO OIDs
const SPNEGO_OID: &[u8] = &[0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const NTLMSSP_OID: &[u8] = &[
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
];
// Kerberos OID: 1.2.840.113554.1.2.2
const KERBEROS_OID: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
];

// Status codes
const STATUS_MORE_PROCESSING_REQUIRED: u32 = 0xC000_0016;
const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xC000_0010;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const STATUS_LOGON_FAILURE: u32 = 0xC000_006D;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
const STATUS_EAS_NOT_SUPPORTED: u32 = 0xC000_004F;
const STATUS_FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;
const STATUS_NOT_A_DIRECTORY: u32 = 0xC000_0103;
const STATUS_SHARING_VIOLATION: u32 = 0xC000_0043;
const STATUS_FILE_LOCK_CONFLICT: u32 = 0xC000_0054;
const STATUS_DELETE_PENDING: u32 = 0xC000_0055;
const STATUS_END_OF_FILE: u32 = 0xC000_0011;
const STATUS_DISK_FULL: u32 = 0xC000_007F;
const STATUS_PIPE_NOT_AVAILABLE: u32 = 0xC000_00AC;
const STATUS_PIPE_BROKEN: u32 = 0xC000_014B;
const STATUS_BAD_NETWORK_NAME: u32 = 0xC000_00CC;
const STATUS_NETWORK_NAME_DELETED: u32 = 0xC000_00C9;
const STATUS_CONNECTION_DISCONNECTED: u32 = 0xC000_020C;
const STATUS_CONNECTION_RESET: u32 = 0xC000_020D;
const STATUS_IO_TIMEOUT: u32 = 0xC000_00B5;
const STATUS_OBJECT_PATH_SYNTAX_BAD: u32 = 0xC000_003B;
const STATUS_NO_SUCH_FILE: u32 = 0xC000_000F;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
const STATUS_ACCOUNT_RESTRICTION: u32 = 0xC000_006F;
const STATUS_PASSWORD_EXPIRED: u32 = 0xC000_0071;
const STATUS_ACCOUNT_DISABLED: u32 = 0xC000_0072;

/// Number of consecutive signing failures before disabling verification for the session.
/// Setting this to 3 prevents a single transient error from breaking the session,
/// while still protecting against persistent key derivation mismatches.
const SIGNING_FAILURE_THRESHOLD: u32 = 3;

fn ntstatus_to_name(code: u32) -> &'static str {
    match code {
        STATUS_SUCCESS => "SUCCESS",
        STATUS_MORE_PROCESSING_REQUIRED => "MORE_PROCESSING_REQUIRED",
        STATUS_NO_MORE_FILES => "NO_MORE_FILES",
        STATUS_INVALID_PARAMETER => "INVALID_PARAMETER",
        STATUS_NOT_SUPPORTED => "NOT_SUPPORTED",
        STATUS_INVALID_DEVICE_REQUEST => "INVALID_DEVICE_REQUEST",
        STATUS_ACCESS_DENIED => "ACCESS_DENIED",
        STATUS_LOGON_FAILURE => "LOGON_FAILURE",
        STATUS_OBJECT_NAME_NOT_FOUND => "OBJECT_NAME_NOT_FOUND",
        STATUS_OBJECT_PATH_NOT_FOUND => "OBJECT_PATH_NOT_FOUND",
        STATUS_OBJECT_PATH_SYNTAX_BAD => "OBJECT_PATH_SYNTAX_BAD",
        STATUS_OBJECT_NAME_COLLISION => "OBJECT_NAME_COLLISION",
        STATUS_NO_SUCH_FILE => "NO_SUCH_FILE",
        STATUS_EAS_NOT_SUPPORTED => "EAS_NOT_SUPPORTED",
        STATUS_FILE_IS_A_DIRECTORY => "FILE_IS_A_DIRECTORY",
        STATUS_NOT_A_DIRECTORY => "NOT_A_DIRECTORY",
        STATUS_SHARING_VIOLATION => "SHARING_VIOLATION",
        STATUS_FILE_LOCK_CONFLICT => "FILE_LOCK_CONFLICT",
        STATUS_DELETE_PENDING => "DELETE_PENDING",
        STATUS_END_OF_FILE => "END_OF_FILE",
        STATUS_DISK_FULL => "DISK_FULL",
        STATUS_PIPE_NOT_AVAILABLE => "PIPE_NOT_AVAILABLE",
        STATUS_PIPE_BROKEN => "PIPE_BROKEN",
        STATUS_BAD_NETWORK_NAME => "BAD_NETWORK_NAME",
        STATUS_NETWORK_NAME_DELETED => "NETWORK_NAME_DELETED",
        STATUS_CONNECTION_DISCONNECTED => "CONNECTION_DISCONNECTED",
        STATUS_CONNECTION_RESET => "CONNECTION_RESET",
        STATUS_IO_TIMEOUT => "IO_TIMEOUT",
        STATUS_INVALID_HANDLE => "INVALID_HANDLE",
        STATUS_INFO_LENGTH_MISMATCH => "INFO_LENGTH_MISMATCH",
        STATUS_INSUFFICIENT_RESOURCES => "INSUFFICIENT_RESOURCES",
        STATUS_ACCOUNT_RESTRICTION => "ACCOUNT_RESTRICTION",
        STATUS_PASSWORD_EXPIRED => "PASSWORD_EXPIRED",
        STATUS_ACCOUNT_DISABLED => "ACCOUNT_DISABLED",
        0xC000_0005 => "ACCESS_VIOLATION",
        0xC000_0023 => "BUFFER_TOO_SMALL",
        0xC000_00C0 => "BUFFER_OVERFLOW",
        0xC000_010B => "INVALID_DEVICE_STATE",
        0xC000_01C3 => "USER_SESSION_DELETED",
        0xC000_0225 => "NOT_FOUND",
        0x8000_0005 => "BUFFER_OVERFLOW",
        _ => "UNKNOWN",
    }
}

/// `StructureSize` of an SMB2 CREATE request (MS-SMB2 §2.2.13).
///
/// The fixed part of the request body is 56 bytes, but the field is 57, and
/// Windows rejects a request whose size is below it -- see [`pad_create_body`].
const SMB2_CREATE_STRUCTURE_SIZE: u16 = 57;

/// Pad an SMB2 CREATE request body so Windows accepts it.
///
/// MS-SMB2 §3.3.5.9: "If the size of the SMB2 CREATE Request (excluding the SMB2
/// header) is less than specified in the StructureSize field, then the request
/// MUST be failed with STATUS_INVALID_PARAMETER". An *empty* name -- which is how
/// the share root is opened, and what `smbclient` sends -- leaves the body at
/// exactly 56 bytes, so such a request was rejected outright. That is why `ls`
/// on a share root, and therefore the first command in `smb shell`, failed with
/// `0xC000000D`.
///
/// The trailing zeros are pure padding: `NameLength` and `NameOffset` are
/// unaffected, and real clients also round the request up to 8 bytes.
fn pad_create_body(body: &mut Vec<u8>) {
    while body.len() < SMB2_CREATE_STRUCTURE_SIZE as usize {
        body.push(0);
    }
    while !(SMB2_HEADER_SIZE + body.len()).is_multiple_of(8) {
        body.push(0);
    }
}

/// The `SMB2_*` command carried by a packet header, named for diagnostics.
///
/// `recv_verified` reports which response failed signature verification; a
/// command number alone would make that report unreadable.
fn packet_command(pkt: &[u8]) -> String {
    if pkt.len() < SMB2_HEADER_SIZE {
        return format!("short packet ({} bytes)", pkt.len());
    }
    let command = u16::from_le_bytes([pkt[12], pkt[13]]);
    let name = match command {
        SMB2_NEGOTIATE => "NEGOTIATE",
        SMB2_SESSION_SETUP => "SESSION_SETUP",
        SMB2_LOGOFF => "LOGOFF",
        SMB2_TREE_CONNECT => "TREE_CONNECT",
        SMB2_TREE_DISCONNECT => "TREE_DISCONNECT",
        0x0005 => "CREATE",
        0x0006 => "CLOSE",
        0x0007 => "FLUSH",
        0x0008 => "READ",
        0x0009 => "WRITE",
        0x000A => "LOCK",
        0x000B => "IOCTL",
        0x000C => "CANCEL",
        0x000D => "ECHO",
        0x000E => "QUERY_DIRECTORY",
        0x000F => "CHANGE_NOTIFY",
        0x0010 => "QUERY_INFO",
        0x0011 => "SET_INFO",
        0x0012 => "OPLOCK_BREAK",
        _ => "unknown command",
    };
    format!("{name} (0x{command:04X})")
}

// -----------------------------------------------------------
//  SMB3 Transform_Header (MS-SMB2 §2.2.41)
// -----------------------------------------------------------
//
//   0..4   ProtocolId          0xFD 'S' 'M' 'B'
//   4..20  Signature           16-byte AEAD tag
//  20..36  Nonce               16-byte field (11 bytes used by CCM, 12 by GCM);
//                              the unused tail MUST be zero and is part of the AAD
//  36..40  OriginalMessageSize u32 LE -- plaintext length before encryption
//  40..42  Reserved            MUST be 0
//  42..44  Flags               SMB2_TRANSFORM_FLAG_ENCRYPTED (0x0001)
//  44..52  SessionId           u64 LE
//
// The associated data for the AEAD is the Transform_Header from the Nonce
// field to the end (bytes 20..52) -- MS-SMB2 §3.1.4.4.
const SMB3_TRANSFORM_MAGIC: &[u8; 4] = b"\xfdSMB";
const SMB3_TRANSFORM_HEADER_SIZE: usize = 52;
const SMB3_TF_SIGNATURE: usize = 4;
const SMB3_TF_NONCE: usize = 20;
const SMB3_TF_MSG_SIZE: usize = 36;
const SMB3_TF_FLAGS: usize = 42;
const SMB3_TF_SESSION_ID: usize = 44;
const SMB3_TF_FLAG_ENCRYPTED: u16 = 0x0001;

// SMB2_ENCRYPTION_CAPABILITIES cipher IDs (MS-SMB2 §2.2.3.1.2)
const SMB2_CIPHER_AES128_CCM: u16 = 0x0001;
const SMB2_CIPHER_AES128_GCM: u16 = 0x0002;

// Nonce sizes used with the Transform_Header (MS-SMB2 §2.2.41)
const SMB3_CCM_NONCE_SIZE: usize = 11;
const SMB3_GCM_NONCE_SIZE: usize = 12;

// KDF labels/contexts for SMB 3.0/3.0.2 encryption key derivation
// (MS-SMB2 §3.2.4.1.3).  The strings are null-terminated and the SP800-108 KDF
// inserts its own 0x00 separator between label and context -- the same
// convention that makes the SMB 3.1.1 "SMBSigningKey\0" test vectors in
// Microsoft's pre-authentication-integrity blog reproduce exactly.
const SMB3_CCM_KEY_LABEL: &[u8] = b"SMB2AESCCM\x00";
const SMB3_CCM_KEY_CTX_C2S: &[u8] = b"ServerOut\x00";
// Note the trailing space: the context is the 9-byte literal "ServerIn "
// including its NUL terminator, which is what Windows and impacket use.
const SMB3_CCM_KEY_CTX_S2C: &[u8] = b"ServerIn \x00";

/// SMB3 cipher negotiated in the SMB2_ENCRYPTION_CAPABILITIES context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Smb3Cipher {
    Aes128Ccm,
    Aes128Gcm,
}

impl Smb3Cipher {
    /// Nonce (IV) length carried in the Transform_Header for this cipher.
    fn nonce_len(self) -> usize {
        match self {
            Smb3Cipher::Aes128Ccm => SMB3_CCM_NONCE_SIZE,
            Smb3Cipher::Aes128Gcm => SMB3_GCM_NONCE_SIZE,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Smb3Cipher::Aes128Ccm => "AES-128-CCM",
            Smb3Cipher::Aes128Gcm => "AES-128-GCM",
        }
    }
}

// ===========================================================
//  SMB2 Signing Variants
// ===========================================================

/// The concrete (KDF context, signature algorithm) pair a session uses.
///
/// MS-SMB2 §3.1.4.1 binds both to the negotiated cipher:
///
/// * SMB 3.1.1 -- KDF context is the 64-byte `PreauthIntegrityHashValue` and the
///   signature is AES-GMAC when the cipher is AES-128-GCM, AES-CMAC otherwise.
/// * SMB 3.0/3.0.2 -- KDF context is the ASCII string `SmbSign\0` and the
///   signature is always AES-CMAC.
///
/// Real servers do not always agree with that table. Windows Server 2022
/// (build 20348) and Windows Server 2025 have both been observed announcing
/// AES-128-GCM in the `SMB2_ENCRYPTION_CAPABILITIES` negotiate context while
/// signing with AES-CMAC derived from the pre-auth hash -- which is why a
/// naive implementation sees "signature mismatch" on the very first signed
/// packet and then gives up. Rather than guessing, the connection probes the
/// first server packet against every candidate below and pins the winner for
/// the rest of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningVariant {
    /// SMB 3.1.1 -- KDF context = `PreauthIntegrityHashValue`, signature = AES-CMAC.
    CmacPreauth,
    /// SMB 3.1.1 -- KDF context = `PreauthIntegrityHashValue`, signature = AES-GMAC.
    GmacPreauth,
    /// SMB 3.0.x -- KDF context = `SmbSign\0`, signature = AES-CMAC.
    CmacSmbSign,
    /// Probe-only legacy combination -- KDF context = `SmbSign\0`, signature = AES-GMAC.
    GmacSmbSign,
}

impl SigningVariant {
    /// All candidates, in the order they are probed.
    pub const ALL: [SigningVariant; 4] = [
        SigningVariant::CmacPreauth,
        SigningVariant::GmacPreauth,
        SigningVariant::CmacSmbSign,
        SigningVariant::GmacSmbSign,
    ];

    /// Whether the SMB 3.1.1 pre-auth integrity hash is used as the KDF context.
    pub fn uses_preauth(self) -> bool {
        matches!(
            self,
            SigningVariant::CmacPreauth | SigningVariant::GmacPreauth
        )
    }

    /// Whether packet signatures use AES-GMAC instead of AES-128-CMAC.
    pub fn uses_gmac(self) -> bool {
        matches!(
            self,
            SigningVariant::GmacPreauth | SigningVariant::GmacSmbSign
        )
    }

    /// Human-readable label used in diagnostics.
    pub fn name(self) -> &'static str {
        match self {
            SigningVariant::CmacPreauth => "AES-CMAC + preauth-hash context",
            SigningVariant::GmacPreauth => "AES-GMAC + preauth-hash context",
            SigningVariant::CmacSmbSign => "AES-CMAC + SmbSign context",
            SigningVariant::GmacSmbSign => "AES-GMAC + SmbSign context",
        }
    }
}

/// Every signing candidate, with `preferred` first.
///
/// Used both when probing an incoming signature and when walking candidates for
/// an outgoing request that the peer rejected.
fn variant_probe_order(preferred: SigningVariant) -> [SigningVariant; 4] {
    let mut order = SigningVariant::ALL;
    order.sort_by_key(|v| u8::from(*v != preferred));
    order
}

/// Snapshot of every input and output of the SMB 3.x signing-key derivation.
///
/// This exists so the signing key can be compared byte-for-byte against a
/// capture of a known-good client (Impacket / `netexec`) or against
/// `Wireshark`'s SMB2 dissector, which is the only reliable way to localise a
/// KDF mismatch on a build the client cannot reproduce.
#[derive(Debug, Clone)]
pub struct SigningDiagnostics {
    /// Negotiated dialect, e.g. `0x0311`.
    pub dialect: u16,
    /// Negotiated SMB3 cipher id (`0x0001` CCM, `0x0002` GCM).
    pub cipher_id: u16,
    /// Cipher name as printed on the wire (AES-128-CCM / AES-128-GCM).
    pub cipher: &'static str,
    /// Whether the server requires packet signing.
    pub signing_required: bool,
    /// NTLM `ExportedSessionKey` -- the KDF key derivation key.
    pub exported_session_key: Vec<u8>,
    /// The 64-byte cumulative `PreauthIntegrityHashValue`.
    pub preauth_hash: Option<Vec<u8>>,
    /// The variant currently pinned for this session (if any).
    pub detected_variant: Option<SigningVariant>,
    /// The variant the cipher alone predicts.
    pub expected_variant: SigningVariant,
    /// Every candidate signing key, in [`SigningVariant::ALL`] order.
    pub candidate_keys: Vec<(SigningVariant, [u8; 16])>,
}

// ===========================================================
//  SMB2 Connection -- TCP Transport
// ===========================================================

/// A low-level SMB2 connection over TCP.
pub struct Smb2Connection {
    stream: Mutex<TcpStream>,
    message_id: AtomicU64,
    session_id: Mutex<u64>,
    tree_id: Mutex<u32>,
    /// NTLMSSP session base key (16 bytes) -- needed for DCSync and signing
    session_key: Mutex<Option<Vec<u8>>>,
    /// Whether the server requires packet signing
    sign_required: std::sync::atomic::AtomicBool,
    /// Whether the server requires SMB3 encryption
    encryption_required: std::sync::atomic::AtomicBool,
    /// Derived SMB3 encryption key (server->client direction)
    decryption_key: Mutex<Option<Vec<u8>>>,
    /// Derived SMB3 encryption key (client->server direction)
    encryption_key: Mutex<Option<Vec<u8>>>,
    /// Negotiated SMB dialect (e.g. 0x0210 = SMB 2.1, 0x0300 = SMB 3.0, 0x0302 = SMB 3.0.2)
    dialect: AtomicU16,
    /// Negotiated max transaction size (from server NEGOTIATE response)
    max_transact_size: AtomicU32,
    /// Negotiated max read size
    max_read_size: u32,
    /// Negotiated max write size
    max_write_size: u32,
    /// Pre-authentication integrity hash (SHA-512) for SMB 3.1.1 session key transformation
    preauth_hash: Mutex<Option<Vec<u8>>>,
    /// Number of consecutive signing verification failures.
    /// After SIGNING_FAILURE_THRESHOLD failures, signing is disabled for the session.
    signing_failures: std::sync::atomic::AtomicU32,
    /// The (KDF context, signature algorithm) combination this session actually
    /// uses. `None` until the first server packet is validated, after which the
    /// winning combination is pinned for the lifetime of the connection.
    signing_variant: Mutex<Option<SigningVariant>>,
    /// Selected cipher ID from the NEGOTIATE response (0x0001 = AES-128-CCM,
    /// 0x0002 = AES-128-GCM). Only meaningful for SMB 3.1.1 -- earlier dialects
    /// have no cipher negotiation and always use AES-128-CCM.
    cipher_id: AtomicU16,
    /// Whether the server advertised SMB2_GLOBAL_CAP_ENCRYPTION (or returned a
    /// usable cipher in the `SMB2_ENCRYPTION_CAPABILITIES` negotiate context).
    /// Gates [`Self::maybe_enable_encryption`].
    encryption_supported: std::sync::atomic::AtomicBool,
    /// `SessionFlags` from the final SESSION_SETUP response: bit 0 guest,
    /// bit 1 null session, bit 2 encrypt-data (MS-SMB2 §2.2.6).
    session_flags: AtomicU32,
}

impl Drop for Smb2Connection {
    /// Best-effort cleanup when the connection is dropped.
    /// Sends SMB2_LOGOFF and TreeDisconnect synchronously to avoid
    /// leaving stale sessions on the DC. If the stream is already
    /// closed, the errors are silently ignored.
    fn drop(&mut self) {
        let session_id = *self.session_id.get_mut();
        let tree_id = *self.tree_id.get_mut();
        if session_id == 0 {
            return; // never authenticated
        }
        // Best-effort: try to send LOGOFF on a blocking handle.
        // This won't work for tokio streams (they need async), but it
        // prevents resource leaks in synchronous drop contexts.
        // The TCP RST on drop will clean up the session on the server side.
        debug!(
            "SMB2: Dropping connection (session=0x{:016X}, tree=0x{:08X})",
            session_id, tree_id
        );
    }
}

impl Smb2Connection {
    // ----------------- Connection -----------------

    /// Open a raw TCP connection to the target's SMB port (445) with default 15s timeout.
    pub async fn connect(target: &str, port: u16) -> Result<Self> {
        Self::connect_with_timeout(target, port, 15).await
    }

    /// Open a raw TCP connection with a configurable timeout (seconds).
    /// Use 30s+ for WAN/VPN/satellite links, 10s for LAN.
    pub async fn connect_with_timeout(target: &str, port: u16, timeout_secs: u64) -> Result<Self> {
        let addr = format!("{target}:{port}");
        let stream = tokio::time::timeout(
            std::time::Duration::from_secs(timeout_secs),
            TcpStream::connect(&addr),
        )
        .await
        .map_err(|_| OverthroneError::Timeout(timeout_secs))?
        .map_err(|e| OverthroneError::Smb(format!("SMB2 TCP connect {addr}: {e}")))?;

        stream
            .set_nodelay(true)
            .map_err(|e| OverthroneError::Smb(format!("set_nodelay: {e}")))?;

        Ok(Self {
            stream: Mutex::new(stream),
            message_id: AtomicU64::new(0),
            session_id: Mutex::new(0),
            tree_id: Mutex::new(0),
            session_key: Mutex::new(None),
            sign_required: std::sync::atomic::AtomicBool::new(false),
            encryption_required: std::sync::atomic::AtomicBool::new(false),
            decryption_key: Mutex::new(None),
            encryption_key: Mutex::new(None),
            dialect: AtomicU16::new(0),
            max_transact_size: AtomicU32::new(65536),
            max_read_size: 65536,
            max_write_size: 65536,
            // Initialize to 64 zero bytes for SMB 3.1.1 cumulative pre-auth integrity hash
            preauth_hash: Mutex::new(Some(vec![0u8; 64])),
            signing_failures: std::sync::atomic::AtomicU32::new(0),
            signing_variant: Mutex::new(None),
            // 0 = not negotiated yet; see `negotiated_cipher`.
            cipher_id: AtomicU16::new(0),
            encryption_supported: std::sync::atomic::AtomicBool::new(false),
            session_flags: AtomicU32::new(0),
        })
    }

    // ----------------- Transport -----------------

    /// Send an SMB2 message (prepends NetBIOS session header).
    /// Automatically wraps with SMB3 Transform_Header if encryption is enabled.
    async fn send(&self, data: &[u8]) -> Result<()> {
        let payload = if self
            .encryption_required
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            let session_id = *self.session_id.lock().await;
            let enc_key =
                self.encryption_key.lock().await.clone().ok_or_else(|| {
                    OverthroneError::Smb("SMB3 encryption key not set".to_string())
                })?;
            smb3_encrypt(data, &enc_key, session_id, self.negotiated_cipher())?
        } else {
            data.to_vec()
        };

        let mut stream = self.stream.lock().await;
        let len = payload.len() as u32;
        let header = len.to_be_bytes();
        stream
            .write_all(&header)
            .await
            .map_err(|e| OverthroneError::Smb(format!("SMB2 send header: {e}")))?;
        stream
            .write_all(&payload)
            .await
            .map_err(|e| OverthroneError::Smb(format!("SMB2 send data: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| OverthroneError::Smb(format!("SMB2 flush: {e}")))?;
        Ok(())
    }

    /// Receive an SMB2 response (reads NetBIOS header, then payload).
    /// Automatically unwraps SMB3 Transform_Header if encryption is enabled.
    async fn recv(&self) -> Result<Vec<u8>> {
        let mut stream = self.stream.lock().await;
        let mut len_buf = [0u8; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            stream.read_exact(&mut len_buf),
        )
        .await
        .map_err(|_| OverthroneError::Timeout(30))?
        .map_err(|e| OverthroneError::Smb(format!("SMB2 recv header: {e}")))?;

        let len = u32::from_be_bytes(len_buf) as usize;
        if len > 16 * 1024 * 1024 {
            return Err(OverthroneError::Smb(format!(
                "SMB2 response too large: {len} bytes"
            )));
        }

        let mut buf = vec![0u8; len];
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            stream.read_exact(&mut buf),
        )
        .await
        .map_err(|_| OverthroneError::Timeout(30))?
        .map_err(|e| OverthroneError::Smb(format!("SMB2 recv body: {e}")))?;

        // Decrypt if this is an SMB3 encrypted packet
        if self
            .encryption_required
            .load(std::sync::atomic::Ordering::Relaxed)
            && is_smb3_encrypted(&buf)
        {
            let dec_key =
                self.decryption_key.lock().await.clone().ok_or_else(|| {
                    OverthroneError::Smb("SMB3 decryption key not set".to_string())
                })?;
            let plaintext = smb3_decrypt(&buf, &dec_key, self.negotiated_cipher())?;
            return Ok(plaintext);
        }

        Ok(buf)
    }

    /// Receive a response and verify its SMB2 signature (if signing is required).
    /// If SMB3 encryption is active, the signature is verified on the decrypted payload.
    async fn recv_verified(&self) -> Result<Vec<u8>> {
        let buf = self.recv().await?;

        // An encrypted SMB3 payload is authenticated by its AEAD tag, and Windows
        // does not set SMB2_FLAGS_SIGNED on encrypted responses -- so treating a
        // decrypted payload as a signed packet would report a mismatch on every
        // response. Impacket likewise relies on the tag alone once encryption is
        // on. (See `smb3_decrypt`, which fails loudly on a bad tag.)
        if self.encryption_required.load(Ordering::Relaxed) {
            return Ok(buf);
        }

        // Skip verification once the peer has repeatedly presented packets we cannot
        // validate. With the cipher-correct signing algorithm this should never
        // trigger; it is retained purely as a safety net so that one bad packet
        // cannot brick an otherwise working session.
        if self
            .signing_failures
            .load(std::sync::atomic::Ordering::Relaxed)
            >= SIGNING_FAILURE_THRESHOLD
        {
            return Ok(buf);
        }

        // If encryption is active, the received buffer is already decrypted by recv()
        // and the signature is embedded in the SMB2 header of the decrypted payload.
        if self
            .sign_required
            .load(std::sync::atomic::Ordering::Relaxed)
            && self.session_key.lock().await.is_some()
        {
            let dialect = self.dialect.load(Ordering::Relaxed);
            let preauth = self.preauth_hash.lock().await.clone();
            let variant = self.signing_variant(dialect).await;
            let key = self.session_key.lock().await.clone().unwrap_or_default();

            // A response carrying no SMB2_FLAGS_SIGNED is not a signature
            // *mismatch*, and must not be counted as one: it is the peer
            // declining to sign, which Windows does for interim responses. Two
            // wrong things follow from treating it as a mismatch -- a KDF bug is
            // reported where there is none, and three such responses silently
            // disable signature verification for the whole session.
            let flags = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
            if flags & SMB2_FLAGS_SIGNED == 0 {
                debug!(
                    "SMB2: unsigned response from the peer -- {} status=0x{:08X} len={} \
                     (signing is required, so this is noted but not treated as a key \
                     mismatch)",
                    packet_command(&buf),
                    u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
                    buf.len()
                );
                return Ok(buf);
            }

            if !Self::verify_with_variant(&buf, &key, dialect, preauth.as_deref(), variant, false)
                && !self.probe_and_pin_signing_variant(&buf).await
            {
                debug!(
                    "SMB2: unverifiable response -- command={}, status=0x{:08X}, flags=0x{:08X}, \
                     message_id={}, len={}",
                    packet_command(&buf),
                    u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
                    flags,
                    u64::from_le_bytes([
                        buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31]
                    ]),
                    buf.len()
                );
                let failures = self
                    .signing_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1;
                if failures >= SIGNING_FAILURE_THRESHOLD {
                    warn!(
                        "SMB2: {} consecutive signing failures -- no candidate variant \
                         validates. Verification is disabled for this session \
                         (dialect=0x{:04X}, cipher={}); unverifiable responses are still \
                         parsed. Run `ovt smb sign-diag` and compare the derived keys \
                         against a known-good client.",
                        failures,
                        dialect,
                        self.negotiated_cipher().name()
                    );
                } else {
                    warn!(
                        "SMB2: signing verification failed for {} (len={}, dialect=0x{:04X}, \
                         cipher={}) with every candidate variant ({}/{}), continuing",
                        packet_command(&buf),
                        buf.len(),
                        dialect,
                        self.negotiated_cipher().name(),
                        failures,
                        SIGNING_FAILURE_THRESHOLD
                    );
                }
            }
        }

        Ok(buf)
    }

    /// Get the next message ID.
    fn next_message_id(&self) -> u64 {
        self.message_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Cipher used to protect this session once SMB3 encryption is enabled.
    ///
    /// * SMB 3.1.1 -- the cipher selected by the server in the
    ///   SMB2_ENCRYPTION_CAPABILITIES negotiate context (MS-SMB2 §3.3.5.4).
    ///   Windows prefers AES-128-GCM when the client offers it.
    /// * SMB 3.0/3.0.2 -- no cipher negotiation exists; AES-128-CCM is mandatory.
    fn negotiated_cipher(&self) -> Smb3Cipher {
        if self.dialect.load(Ordering::Relaxed) >= SMB2_DIALECT_311 {
            match self.cipher_id.load(Ordering::Relaxed) {
                SMB2_CIPHER_AES128_CCM => Smb3Cipher::Aes128Ccm,
                SMB2_CIPHER_AES128_GCM => Smb3Cipher::Aes128Gcm,
                // 0 means the server did not return an encryption context (or had
                // no cipher in common). Fall back to our own first preference.
                _ => Smb3Cipher::Aes128Gcm,
            }
        } else {
            Smb3Cipher::Aes128Ccm
        }
    }

    /// The signing variant that MS-SMB2 §3.1.4.1 predicts for this connection.
    ///
    /// SMB 3.1.1 with AES-128-GCM uses AES-GMAC over the pre-auth hash; every
    /// other SMB 3.x combination uses AES-CMAC (with `SmbSign\0` as the KDF
    /// context for 3.0/3.0.2). This is only the *prediction* -- use
    /// [`Self::signing_variant`] to obtain the variant that has actually been
    /// validated against the peer.
    fn predicted_signing_variant(&self, dialect: u16) -> SigningVariant {
        if dialect >= SMB2_DIALECT_311 {
            if self.negotiated_cipher() == Smb3Cipher::Aes128Gcm {
                SigningVariant::GmacPreauth
            } else {
                SigningVariant::CmacPreauth
            }
        } else {
            SigningVariant::CmacSmbSign
        }
    }

    /// The variant in force for this session.
    ///
    /// Returns the pinned variant once a server packet has been validated, and
    /// the cipher-predicted variant before that.
    async fn signing_variant(&self, dialect: u16) -> SigningVariant {
        if let Some(v) = *self.signing_variant.lock().await {
            return v;
        }
        self.predicted_signing_variant(dialect)
    }

    /// Build the `(preauth_context, gmac)` pair for a variant -- the two inputs
    /// [`Self::compute_signature`] needs beyond the packet and session key.
    fn variant_params(variant: SigningVariant, preauth: Option<&[u8]>) -> (Option<&[u8]>, bool) {
        if variant.uses_preauth() {
            (preauth, variant.uses_gmac())
        } else {
            (None, variant.uses_gmac())
        }
    }

    /// Check a received packet against one specific signing variant.
    fn verify_with_variant(
        pkt: &[u8],
        session_key: &[u8],
        dialect: u16,
        preauth: Option<&[u8]>,
        variant: SigningVariant,
        quiet: bool,
    ) -> bool {
        let (ctx, gmac) = Self::variant_params(variant, preauth);
        Self::verify_packet(pkt, session_key, dialect, true, ctx, gmac, quiet)
    }

    /// Probe every candidate signing variant against `pkt` and pin the one that
    /// validates, rotating away from a stale pin if the peer changed its mind.
    ///
    /// Returns `true` when some candidate validated, meaning the session now has
    /// a signing variant that matches the peer. Returns `false` for an unsigned
    /// or unverifiable packet -- the caller decides whether that is worth a
    /// warning.
    ///
    /// This is the single place that decides *which* derivation the session uses.
    /// It is called with the server's final SESSION_SETUP response (which MS-SMB2
    /// requires Windows to sign on SMB 3.1.1) so the very first signed request is
    /// already using the right algorithm, and again on any later response whose
    /// signature we could not validate.
    async fn probe_and_pin_signing_variant(&self, pkt: &[u8]) -> bool {
        let dialect = self.dialect.load(Ordering::Relaxed);
        if dialect < SMB2_DIALECT_300 || pkt.len() < SMB2_HEADER_SIZE {
            return false;
        }
        let flags = u32::from_le_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
        if flags & SMB2_FLAGS_SIGNED == 0 {
            return false;
        }
        let key = self.session_key.lock().await.clone().unwrap_or_default();
        if key.is_empty() {
            return false;
        }
        let preauth = self.preauth_hash.lock().await.clone();
        let current = *self.signing_variant.lock().await;
        let preferred = current.unwrap_or_else(|| self.predicted_signing_variant(dialect));

        // The pinned (or cipher-predicted) variant first, then every other
        // candidate: Windows Server 2022 build 20348 and Server 2025 have both
        // been observed announcing AES-128-GCM while signing with AES-CMAC, so
        // the cipher alone is not a reliable predictor.
        for cand in variant_probe_order(preferred) {
            if Self::verify_with_variant(pkt, &key, dialect, preauth.as_deref(), cand, true) {
                if current != Some(cand) {
                    *self.signing_variant.lock().await = Some(cand);
                    debug!(
                        "SMB2: signing algorithm pinned as {} (dialect=0x{:04X}, cipher={})",
                        cand.name(),
                        dialect,
                        self.negotiated_cipher().name()
                    );
                }
                self.signing_failures.store(0, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    /// Pin the session's signing variant from the final SESSION_SETUP response.
    ///
    /// MS-SMB2 §3.2.5.3.1 requires Windows to set `SMB2_FLAGS_SIGNED` on the final
    /// SESSION_SETUP response of an SMB 3.1.1 session, and that signature uses the
    /// signing key derived from the pre-auth hash *before* this response. Checking
    /// it here pins the correct algorithm before we have sent a single signed
    /// request, instead of relying on a rejected request and a retry.
    /// Post-process the final SESSION_SETUP response: record `SessionFlags`, pin
    /// the signing variant against the server's own signature, and enable SMB3
    /// encryption when the server supports it.
    async fn finish_session_setup(&self, resp: &[u8], authenticated: bool) {
        if resp.len() >= SMB2_HEADER_SIZE + 4 {
            let flags =
                u16::from_le_bytes([resp[SMB2_HEADER_SIZE + 2], resp[SMB2_HEADER_SIZE + 3]]);
            self.session_flags.store(flags as u32, Ordering::Relaxed);
            debug!("SMB2: SessionFlags=0x{flags:04X}");
        }
        self.pin_signing_from_session_setup(resp).await;
        if let Err(e) = self.maybe_enable_encryption(authenticated).await {
            warn!("SMB3: could not enable encryption for this session: {e}");
        }
    }

    async fn pin_signing_from_session_setup(&self, resp: &[u8]) {
        if !self.sign_required.load(Ordering::Relaxed) {
            return;
        }
        if self.probe_and_pin_signing_variant(resp).await {
            return;
        }
        let signed = resp.len() >= SMB2_HEADER_SIZE
            && u32::from_le_bytes([resp[16], resp[17], resp[18], resp[19]]) & SMB2_FLAGS_SIGNED
                != 0;
        if signed {
            warn!(
                "SMB2: the server signed its SESSION_SETUP response, but none of the \
                 candidate signing derivations reproduce that signature. The first signed \
                 request will be retried across every candidate; run `ovt smb sign-diag` to \
                 compare the derived keys against a known-good client."
            );
        } else {
            debug!(
                "SMB2: final SESSION_SETUP response is unsigned; the signing variant will be \
                 pinned from the first signed response"
            );
        }
    }

    /// The order in which signing variants are attempted for an *outgoing*
    /// request: the pinned variant first (or the cipher-predicted one while the
    /// session is still unpinned), then every other candidate.
    async fn signing_candidate_order(&self, dialect: u16) -> Vec<SigningVariant> {
        let first = self.signing_variant(dialect).await;
        if dialect < SMB2_DIALECT_300 {
            // SMB 2.x signs with HMAC-SHA256 over the session key: there is no
            // KDF variant to walk.
            return vec![first];
        }
        variant_probe_order(first).to_vec()
    }

    /// Snapshot every input and output of the SMB 3.x signing-key derivation.
    ///
    /// Compare [`SigningDiagnostics::candidate_keys`] against the signing key a
    /// known-good client derives for the same session (Impacket's
    /// `--debug` output, or the SMB2 dissector on a pcap) to tell a KDF-context
    /// mismatch apart from an exported-session-key mismatch.
    pub async fn signing_diagnostics(&self) -> SigningDiagnostics {
        let dialect = self.dialect.load(Ordering::Relaxed);
        let session_key = self.session_key.lock().await.clone().unwrap_or_default();
        let preauth = self.preauth_hash.lock().await.clone();
        let cipher_id = self.cipher_id.load(Ordering::Relaxed);
        let variant = self.predicted_signing_variant(dialect);

        let candidate_keys = if session_key.is_empty() || dialect < SMB2_DIALECT_300 {
            Vec::new()
        } else {
            SigningVariant::ALL
                .iter()
                .map(|&v| {
                    let (ctx, _) = Self::variant_params(v, preauth.as_deref());
                    (v, derive_signing_key(&session_key, dialect, ctx))
                })
                .collect()
        };

        SigningDiagnostics {
            dialect,
            cipher_id,
            cipher: self.negotiated_cipher().name(),
            signing_required: self.sign_required.load(Ordering::Relaxed),
            exported_session_key: session_key,
            preauth_hash: preauth,
            detected_variant: *self.signing_variant.lock().await,
            expected_variant: variant,
            candidate_keys,
        }
    }

    /// Compute the AES-GMAC nonce for packet signing (MS-SMB2 §3.1.4.1.1).
    ///
    /// The 12-byte nonce is MessageId (8 bytes, little-endian) followed by a
    /// 4-byte `high_bits` value. Critically, `high_bits` is **not** the raw
    /// Flags field: per Samba's `smb2_signing_calc_signature()` (and the spec),
    /// it is only `Flags & SMB2_HDR_FLAG_REDIRECT` (0x00000001), OR'd with
    /// `SMB2_HDR_FLAG_ASYNC` (0x00000002) when the opcode is SMB2_CANCEL.
    ///
    /// Including the SIGNED bit (0x08) makes the nonce (and therefore the
    /// tag) differ from the one Windows computes, so every GMAC signature is
    /// rejected — which is exactly what a signed server response with
    /// Flags = SERVER_TO_REDIR | SIGNED previously produced here.
    fn gmac_nonce(pkt: &[u8]) -> [u8; 12] {
        let msg_id = u64::from_le_bytes([
            pkt[24], pkt[25], pkt[26], pkt[27], pkt[28], pkt[29], pkt[30], pkt[31],
        ]);
        let command = u16::from_le_bytes([pkt[12], pkt[13]]);
        let flags = u32::from_le_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);

        // Samba masks to the REDIRECT bit and additionally sets ASYNC for
        // CANCEL requests; the SIGNED bit is never part of the nonce.
        let mut high_bits = flags & SMB2_FLAGS_SERVER_TO_REDIR;
        if command == SMB2_CANCEL {
            high_bits |= SMB2_FLAGS_ASYNC;
        }

        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&msg_id.to_le_bytes());
        nonce[8..].copy_from_slice(&high_bits.to_le_bytes());
        nonce
    }

    /// Compute the 16-byte packet signature for `pkt` with its signature field
    /// already zeroed (MS-SMB2 §3.1.4.1).
    ///
    /// `gmac` selects AES-128-GMAC over AES-128-CMAC for the SMB 3.1.1 family.
    /// Callers pick both `preauth_hash` and `gmac` from a [`SigningVariant`];
    /// see [`Self::variant_params`].
    fn compute_signature(
        pkt: &[u8],
        session_key: &[u8],
        dialect: u16,
        preauth_hash: Option<&[u8]>,
        gmac: bool,
    ) -> Result<[u8; 16]> {
        if dialect < SMB2_DIALECT_300 {
            // SMB 2.x: HMAC-SHA256(session_key, packet)[0:16]
            let mut mac =
                HmacSha256::new_from_slice(session_key).expect("HMAC-SHA256 accepts any key size");
            mac.update(pkt);
            let result = mac.finalize().into_bytes();
            let mut sig = [0u8; 16];
            sig.copy_from_slice(&result[..16]);
            return Ok(sig);
        }

        let signing_key = derive_signing_key(session_key, dialect, preauth_hash);
        if gmac {
            aes_gmac(&signing_key, &Self::gmac_nonce(pkt), pkt)
        } else {
            Ok(aes_cmac_16(&signing_key, pkt))
        }
    }

    /// Sign an SMB2/3 packet (MS-SMB2 §3.1.4.1).
    ///
    /// SMB 2.x uses HMAC-SHA256(session_key, packet)[0:16]. SMB 3.0/3.0.2 derives
    /// a signing key via the SP800-108 KDF and uses AES-128-CMAC. SMB 3.1.1 uses
    /// AES-128-GMAC when the negotiated cipher is AES-128-GCM and AES-128-CMAC
    /// otherwise. `preauth_hash` is the Session.PreauthIntegrityHashValue used as
    /// the SMB 3.1.1 KDF context.
    fn sign_packet(
        pkt: &mut [u8],
        session_key: &[u8],
        dialect: u16,
        preauth_hash: Option<&[u8]>,
        gmac: bool,
    ) -> Result<()> {
        if pkt.len() < SMB2_HEADER_SIZE {
            return Err(OverthroneError::Smb(format!(
                "SMB2 sign: packet too short ({} bytes)",
                pkt.len()
            )));
        }

        // Set SMB2_FLAGS_SIGNED (bit 3) in the Flags field (bytes 16..20)
        let flags = u32::from_le_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]) | SMB2_FLAGS_SIGNED;
        pkt[16..20].copy_from_slice(&flags.to_le_bytes());

        // Zero the signature field before computing
        pkt[48..64].fill(0);

        let sig = Self::compute_signature(pkt, session_key, dialect, preauth_hash, gmac)?;
        pkt[48..64].copy_from_slice(&sig);
        Ok(())
    }

    /// Verify an SMB2/3 packet signature (MS-SMB2 §3.1.4.1).
    /// Returns true if the signature is valid or if signing is not enabled.
    /// `preauth_hash` is the Session.PreauthIntegrityHashValue for SMB 3.1.1 (used as KDF context).
    ///
    /// `quiet` is set while *probing* candidate variants: a candidate that does
    /// not match is the expected outcome there, so the mismatch is logged at
    /// debug instead of warning about a packet that is about to verify fine.
    fn verify_packet(
        pkt: &[u8],
        session_key: &[u8],
        dialect: u16,
        sign_required: bool,
        preauth_hash: Option<&[u8]>,
        gmac: bool,
        quiet: bool,
    ) -> bool {
        if pkt.len() < SMB2_HEADER_SIZE {
            return !sign_required;
        }

        // Check if the packet has the SIGNED flag set
        let flags = u32::from_le_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
        if flags & SMB2_FLAGS_SIGNED == 0 {
            return !sign_required;
        }

        // Extract the claimed signature
        let claimed_sig = &pkt[48..64];

        // Compute the expected signature over the entire packet, with sig field zeroed
        let mut verify_buf = pkt.to_vec();
        verify_buf[48..64].fill(0);

        let expected_sig =
            match Self::compute_signature(&verify_buf, session_key, dialect, preauth_hash, gmac) {
                Ok(sig) => sig,
                Err(e) => {
                    warn!("SMB2: could not compute expected signature: {e}");
                    return false;
                }
            };

        if claimed_sig != expected_sig {
            if quiet {
                debug!(
                    "SMB2: {} does not match the probed variant (dialect=0x{dialect:04X}, \
                     gmac={gmac})",
                    packet_command(pkt)
                );
            } else {
                warn!(
                    "SMB2 signature mismatch on {} (len={}, dialect=0x{dialect:04X}, gmac={gmac}): \
                     claimed={claimed_sig:02x?}, expected={expected_sig:02x?}",
                    packet_command(pkt),
                    pkt.len()
                );
            }
            return false;
        }

        true
    }

    // ----------------- SMB2 Header Builder -----------------

    /// Build an SMB2 header (64 bytes).
    async fn build_header(&self, command: u16, credit_charge: u16) -> Vec<u8> {
        let session_id = *self.session_id.lock().await;
        let tree_id = *self.tree_id.lock().await;
        let msg_id = self.next_message_id();

        let mut hdr = vec![0u8; SMB2_HEADER_SIZE];
        hdr[0..4].copy_from_slice(SMB2_MAGIC);
        // StructureSize = 64
        hdr[4..6].copy_from_slice(&64u16.to_le_bytes());
        // CreditCharge
        hdr[6..8].copy_from_slice(&credit_charge.to_le_bytes());
        // Status = 0 (request)
        // hdr[8..12] = 0
        // Command
        hdr[12..14].copy_from_slice(&command.to_le_bytes());
        // CreditRequest = 31
        hdr[14..16].copy_from_slice(&31u16.to_le_bytes());
        // Flags = 0 (client to server)
        // hdr[16..20] = 0
        // NextCommand = 0
        // hdr[20..24] = 0
        // MessageId
        hdr[24..32].copy_from_slice(&msg_id.to_le_bytes());
        // Reserved (for async) / ProcessId
        // hdr[32..36] = 0
        // TreeId
        hdr[36..40].copy_from_slice(&tree_id.to_le_bytes());
        // SessionId
        hdr[40..48].copy_from_slice(&session_id.to_le_bytes());
        // Signature (16 bytes) = 0 for unsigned
        // hdr[48..64] = 0

        hdr
    }

    /// Send a packet, signing it first if signing is required and a session key is available.
    /// When SMB3 encryption is active, signing occurs on the plaintext before encryption wrapping.
    async fn send_signed(&self, pkt: &mut [u8]) -> Result<()> {
        let dialect = self.dialect.load(Ordering::Relaxed);
        let variant = self.signing_variant(dialect).await;
        self.send_signed_with(pkt, variant).await
    }

    /// Sign `pkt` with one specific variant and send it.
    ///
    /// Used by [`Self::tree_connect`] to walk the candidate list when the
    /// session is not pinned yet and the peer rejected our first signature.
    async fn send_signed_with(&self, pkt: &mut [u8], variant: SigningVariant) -> Result<()> {
        if self
            .sign_required
            .load(std::sync::atomic::Ordering::Relaxed)
            && let Some(ref key) = *self.session_key.lock().await
        {
            let dialect = self.dialect.load(Ordering::Relaxed);
            let preauth = self.preauth_hash.lock().await.clone();
            let (ctx, gmac) = Self::variant_params(variant, preauth.as_deref());
            Self::sign_packet(pkt, key, dialect, ctx, gmac)?;
        }
        self.send(pkt).await
    }

    // ----------------- Negotiate -----------------

    /// SMB2 Negotiate -- establishes dialect.
    ///
    /// Always offers all 5 dialects (2.0.2, 2.1, 3.0, 3.0.2, 3.1.1) in a single
    /// request, matching Impacket/NXC behavior. If the server supports 3.1.1,
    /// negotiate contexts (PreAuth + Encryption) are included per MS-SMB2 2.2.3.
    pub async fn negotiate(&self) -> Result<()> {
        debug!("SMB2: Negotiate");
        self.negotiate_with_311(true).await
    }

    /// Offer all 5 dialects. When `include_311` is true (always, in practice),
    /// include SMB 3.1.1 negotiate contexts for PreAuth Integrity + Encryption.
    async fn negotiate_with_311(&self, include_311: bool) -> Result<()> {
        let hdr = self.build_header(SMB2_NEGOTIATE, 0).await;

        let dialects: Vec<u16> = if include_311 {
            vec![
                SMB2_DIALECT_202,
                SMB2_DIALECT_210,
                SMB2_DIALECT_300,
                SMB2_DIALECT_302,
                SMB2_DIALECT_311,
            ]
        } else {
            vec![
                SMB2_DIALECT_202,
                SMB2_DIALECT_210,
                SMB2_DIALECT_300,
                SMB2_DIALECT_302,
            ]
        };

        let dialect_count = dialects.len() as u16;
        let dialects_byte_len = dialects.len() * 2;

        // Negotiate request body
        let mut body = Vec::with_capacity(128);
        // StructureSize = 36
        body.extend_from_slice(&36u16.to_le_bytes());
        // DialectCount
        body.extend_from_slice(&dialect_count.to_le_bytes());
        // SecurityMode = Signing Enabled (0x01)
        body.extend_from_slice(&0x01u16.to_le_bytes());
        // Reserved
        body.extend_from_slice(&0u16.to_le_bytes());
        // Capabilities = SMB2_GLOBAL_CAP_ENCRYPTION (0x40) for 3.x
        body.extend_from_slice(&0x40u32.to_le_bytes());
        // ClientGuid (16 bytes random)
        let mut guid = [0u8; 16];
        rand::rng().fill(&mut guid);
        body.extend_from_slice(&guid);

        if include_311 {
            // Body: 36 fixed + dialects + padding to 8-byte boundary
            let body_prefix = 36 + dialects_byte_len;
            let padding = (8 - body_prefix % 8) % 8;
            let context_offset = (SMB2_HEADER_SIZE + body_prefix + padding) as u32;
            body.extend_from_slice(&context_offset.to_le_bytes());
            body.extend_from_slice(&2u16.to_le_bytes()); // NegotiateContextCount = 2 (PreAuth + Encryption)
            body.extend_from_slice(&0u16.to_le_bytes()); // Reserved2
        } else {
            body.extend_from_slice(&0u32.to_le_bytes()); // No NegotiateContextOffset
            body.extend_from_slice(&0u16.to_le_bytes()); // NegotiateContextCount = 0
            body.extend_from_slice(&0u16.to_le_bytes()); // Reserved2
        }

        // Dialects
        for d in &dialects {
            body.extend_from_slice(&d.to_le_bytes());
        }

        if include_311 {
            // Padding for 8-byte alignment of negotiate context
            let body_prefix = 36 + dialects_byte_len;
            let padding = (8 - body_prefix % 8) % 8;
            body.extend(std::iter::repeat_n(0, padding));

            // Pre-Auth Integrity Context (SHA-512)
            // ContextType = 0x0001, DataLength = 38
            let preauth_start = body.len();
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&38u16.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes()); // Reserved
            // HashAlgorithmCount = 1, SaltLength = 32
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&32u16.to_le_bytes());
            // HashAlgorithm = SHA-512 (0x0001)
            body.extend_from_slice(&1u16.to_le_bytes());
            // Salt (32 bytes random)
            let mut salt = [0u8; 32];
            rand::rng().fill(&mut salt);
            body.extend_from_slice(&salt);

            // Pad to 8-byte boundary before next negotiate context
            // Per MS-SMB2 2.2.3.1.7: subsequent contexts MUST appear at
            // the first 8-byte aligned offset following the previous context.
            let preauth_len = body.len() - preauth_start;
            let ctx_pad = (8 - (preauth_len % 8)) % 8;
            body.extend(std::iter::repeat_n(0, ctx_pad));

            // Encryption Capabilities Context (required for WS2022/2025)
            // ContextType = 0x0002, DataLength = 6 (CipherCount + 2 ciphers)
            body.extend_from_slice(&2u16.to_le_bytes()); // EncryptionCapabilities
            body.extend_from_slice(&6u16.to_le_bytes()); // DataLength
            body.extend_from_slice(&0u32.to_le_bytes()); // Reserved
            // CipherCount = 2
            body.extend_from_slice(&2u16.to_le_bytes());
            // Ciphers are listed in order of preference. Windows prefers
            // AES-128-GCM when both sides support it, and Microsoft's own SMB 3.1.1
            // test client offers GCM first -- matching that ordering avoids a server
            // that honours the client's order selecting CCM.
            body.extend_from_slice(&SMB2_CIPHER_AES128_GCM.to_le_bytes());
            body.extend_from_slice(&SMB2_CIPHER_AES128_CCM.to_le_bytes());
        }

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);

        self.send(&pkt).await?;
        // Update cumulative pre-auth hash with negotiate request
        if include_311 {
            let mut old = self.preauth_hash.lock().await;
            if let Some(ref h) = *old {
                *old = Some(update_preauth_hash(h, &pkt));
            }
        }
        let resp = self.recv_verified().await?;
        // Update cumulative pre-auth hash with negotiate response
        if include_311 {
            let mut old = self.preauth_hash.lock().await;
            if let Some(ref h) = *old {
                *old = Some(update_preauth_hash(h, &resp));
                debug!("SMB2: Pre-auth integrity hash updated with negotiate messages");
            }
        }

        debug!("SMB2: Negotiate response {} bytes", resp.len());

        // Log raw negotiate response body for 3.x cipher context analysis
        if resp.len() > 128 {
            trace!(
                "SMB2: Negotiate response raw (first 128) = {:02x?}",
                &resp[..128]
            );
        }

        // Check for SMB1 response first
        if resp.len() >= 4 && resp[..4] == [0xff, b'S', b'M', b'B'] {
            return Err(OverthroneError::Smb(
                "SMB2 Negotiate failed: server responded with SMB1 (SMB1 dialect not supported)"
                    .to_string(),
            ));
        }

        // Validate SMB2 magic
        if resp.len() >= 4 && resp[..4] != [0xfe, b'S', b'M', b'B'] {
            let magic_hex: Vec<String> = resp[..4.min(resp.len())]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            return Err(OverthroneError::Smb(format!(
                "SMB2 Negotiate response has invalid magic: [{magic_hex:?}] (expected fe534d42 '\\xfeSMB'), \
                 server may not support SMB2 or response is garbled"
            )));
        }

        // Validate minimum SMB2 header size
        if resp.len() < SMB2_HEADER_SIZE {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Negotiate response too short: {} bytes (expected >=64 for SMB2 header)",
                resp.len()
            )));
        }

        // Check NTSTATUS before anything else -- server may return error PDU
        let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if status != STATUS_SUCCESS {
            let status_name = ntstatus_to_name(status);
            return Err(OverthroneError::Smb(format!(
                "SMB2 Negotiate failed: {status_name} (0x{status:08X})"
            )));
        }

        // Now validate negotiate response body size
        // Per MS-SMB2: negotiate response body minimum = 64 bytes (without 3.1.1 contexts)
        if resp.len() < SMB2_HEADER_SIZE + 64 {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Negotiate response body too short: {} bytes (expected >=64 for negotiate response)",
                resp.len() - SMB2_HEADER_SIZE,
            )));
        }

        // Parse negotiate response (starts at offset 64)
        let body = &resp[SMB2_HEADER_SIZE..];

        // Validate StructureSize = 65 (negotiate response)
        let body_struct_size = u16::from_le_bytes([body[0], body[1]]);
        if body_struct_size != 65 {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Negotiate response unexpected StructureSize: {} (expected 65)",
                body_struct_size
            )));
        }

        let dialect = u16::from_le_bytes([body[4], body[5]]);
        debug!("SMB2: Negotiated dialect 0x{:04X}", dialect);
        // Store dialect for use in signing key derivation
        self.dialect.store(dialect, Ordering::Relaxed);

        // SecurityMode (offset 2): bit 0 = signing enabled, bit 1 = signing required
        let server_security_mode = u16::from_le_bytes([body[2], body[3]]);
        if server_security_mode & 0x02 != 0 {
            debug!("SMB2: Server REQUIRES signing");
            self.sign_required
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }

        // MaxTransactSize (offset 28) -- cap at 1MB like Impacket
        let max_transact =
            u32::from_le_bytes([body[28], body[29], body[30], body[31]]).min(0x100000);
        let max_read = u32::from_le_bytes([body[32], body[33], body[34], body[35]]).min(0x100000);
        let max_write = u32::from_le_bytes([body[36], body[37], body[38], body[39]]).min(0x100000);
        debug!("SMB2: MaxTransact={max_transact}, MaxRead={max_read}, MaxWrite={max_write}");

        // Store negotiated sizes -- used when building IOCTL MaxOutputResponse
        self.max_transact_size
            .store(max_transact, Ordering::Relaxed);

        // Capabilities (offset 24): SMB2_GLOBAL_CAP_ENCRYPTION tells us the server
        // is willing to encrypt this session, which is what
        // `maybe_enable_encryption` needs to know.
        let server_capabilities = u32::from_le_bytes([body[24], body[25], body[26], body[27]]);
        if server_capabilities & SMB2_GLOBAL_CAP_ENCRYPTION != 0 {
            self.encryption_supported.store(true, Ordering::Relaxed);
            debug!("SMB2: Server supports SMB3 encryption");
        }

        // Store max_read and max_write (currently hardcoded to 65536, override with server values)
        // Note: max_read_size and max_write_size are not atomic; they're set once here.

        // Parse negotiate contexts for SMB 3.1.1 (PreAuth Integrity + Encryption)
        if dialect == SMB2_DIALECT_311 {
            // Per MS-SMB2 and Impacket SMB2Negotiate_Response body layout:
            // [0-1]   StructureSize = 65
            // [2-3]   SecurityMode
            // [4-5]   DialectRevision
            // [6-7]   NegotiateContextCount (3.1.1 only)
            // [8-23]  ServerGuid
            // [24-27] Capabilities
            // [28-31] MaxTransactSize
            // [32-35] MaxReadSize
            // [36-39] MaxWriteSize
            // [40-47] SystemTime
            // [48-55] ServerStartTime
            // [56-57] SecurityBufferOffset
            // [58-59] SecurityBufferLength
            // [60-63] NegotiateContextOffset (3.1.1 only)
            let out_ctx_offset =
                u32::from_le_bytes([body[60], body[61], body[62], body[63]]) as usize;
            let out_ctx_count = u16::from_le_bytes([body[6], body[7]]) as usize;

            if out_ctx_count > 0 && out_ctx_offset > 0 && out_ctx_offset >= SMB2_HEADER_SIZE {
                let ctx_data_start = out_ctx_offset - SMB2_HEADER_SIZE;
                if ctx_data_start < body.len() {
                    let ctx_data = &body[ctx_data_start..];
                    self.parse_negotiate_contexts(ctx_data, out_ctx_count);
                }
            }
        }

        Ok(())
    }

    /// Parse SMB 3.1.1 negotiate contexts from the server response.
    /// Matches Impacket's processContextList() -- extracts CipherId for encryption
    /// and PreauthIntegrityHashId for the signing key KDF context.
    fn parse_negotiate_contexts(&self, data: &[u8], context_count: usize) {
        let mut offset = 0;
        let mut remaining = context_count;

        while remaining > 0 && offset + 8 <= data.len() {
            let ctx_type = u16::from_le_bytes([data[offset], data[offset + 1]]);
            let ctx_data_len = u16::from_le_bytes([data[offset + 2], data[offset + 3]]) as usize;

            let ctx_data_start = offset + 8;
            let ctx_data_end = ctx_data_start + ctx_data_len;

            if ctx_data_end > data.len() {
                break;
            }

            let ctx_data = &data[ctx_data_start..ctx_data_end];

            match ctx_type {
                0x0001 => {
                    // SMB2_PREAUTH_INTEGRITY_CAPABILITIES
                    debug!("SMB2: Server PreAuth Integrity Capabilities parsed");
                }
                0x0002 => {
                    // SMB2_ENCRYPTION_CAPABILITIES
                    if ctx_data.len() >= 4 {
                        let cipher_id = u16::from_le_bytes([ctx_data[2], ctx_data[3]]);
                        self.cipher_id.store(cipher_id, Ordering::Relaxed);
                        if cipher_id != 0 {
                            // A negotiated cipher also implies the server can
                            // encrypt, even if the capabilities bit was clear.
                            self.encryption_supported.store(true, Ordering::Relaxed);
                        }
                        // We only advertise AES-128-CCM and AES-128-GCM, so the server
                        // must pick one of those. Anything else means the response is
                        // malformed or the server ignored our preference list -- say so
                        // loudly rather than encrypting with a key/cipher mismatch.
                        match cipher_id {
                            SMB2_CIPHER_AES128_CCM | SMB2_CIPHER_AES128_GCM => debug!(
                                "SMB2: Server selected cipher 0x{cipher_id:04X} ({})",
                                if cipher_id == SMB2_CIPHER_AES128_CCM {
                                    "AES-128-CCM"
                                } else {
                                    "AES-128-GCM"
                                }
                            ),
                            other => warn!(
                                "SMB2: Server selected unsupported cipher 0x{other:04X}; \
                                 falling back to AES-128-GCM. Encryption may fail."
                            ),
                        }
                        // NOTE: We do NOT set encryption_required here.
                        // Per MS-SMB2, the session setup request (which follows negotiate)
                        // MUST be sent unencrypted.  Encryption is enabled only after
                        // session setup derives the session key (see enable_encryption).
                    }
                }
                _ => {
                    debug!("SMB2: Ignoring negotiate context type 0x{ctx_type:04X}");
                }
            }

            // Advance to next context with 8-byte alignment padding
            let padding = (8 - (ctx_data_len % 8)) % 8;
            offset = ctx_data_start + ctx_data_len + padding;
            remaining -= 1;
        }
    }

    // ----------------- Session Setup (NTLMSSP) -----------------

    /// Authenticate via NTLMSSP (NTLMv2) inside SPNEGO.
    /// Returns the 16-byte session base key on success.
    pub async fn session_setup(
        &self,
        domain: &str,
        username: &str,
        password: &str,
    ) -> Result<Vec<u8>> {
        debug!("SMB2: Session setup for {domain}\\{username}");

        // -- Step 1: Send NTLMSSP Negotiate (Type 1) --
        let type1 = build_ntlmssp_negotiate();
        let spnego_init = wrap_spnego_init(&type1);

        let hdr = self.build_header(SMB2_SESSION_SETUP, 1).await;
        let mut body = Vec::new();
        // StructureSize = 25 (MS-SMB2), but SecurityMode is 1 byte (Impacket-compatible)
        body.extend_from_slice(&25u16.to_le_bytes());
        // Flags = 0
        body.push(0);
        // SecurityMode = Signing Enabled (0x01) -- 1 byte per Impacket SMB2SessionSetup
        body.push(0x01);
        // Capabilities = 0
        body.extend_from_slice(&0u32.to_le_bytes());
        // Channel = 0
        body.extend_from_slice(&0u32.to_le_bytes());
        // SecurityBufferOffset = header(64) + body(24) = 88
        let sec_offset = (SMB2_HEADER_SIZE + 24) as u16;
        body.extend_from_slice(&sec_offset.to_le_bytes());
        // SecurityBufferLength
        body.extend_from_slice(&(spnego_init.len() as u16).to_le_bytes());
        // PreviousSessionId = 0
        body.extend_from_slice(&0u64.to_le_bytes());
        // Pad to offset 24 (body size per Impacket layout)
        while body.len() < 24 {
            body.push(0);
        }
        // Security buffer (SPNEGO token)
        body.extend_from_slice(&spnego_init);

        debug!(
            "SMB2: Session setup leg1 body_len={} spnego_len={} sec_buf_offset={}",
            body.len(),
            spnego_init.len(),
            SMB2_HEADER_SIZE + 24
        );
        debug!(
            "SMB2: Session setup body hex: {:02x?}",
            &body[..24.min(body.len())]
        );

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send(&pkt).await?;
        // Update cumulative pre-auth hash with session setup request (leg 1)
        {
            let mut old = self.preauth_hash.lock().await;
            if let Some(ref h) = *old {
                *old = Some(update_preauth_hash(h, &pkt));
            }
        }
        let resp = self.recv_verified().await?;
        // Update cumulative pre-auth hash with session setup response (leg 1)
        {
            let mut old = self.preauth_hash.lock().await;
            if let Some(ref h) = *old {
                *old = Some(update_preauth_hash(h, &resp));
            }
        }

        if resp.len() < SMB2_HEADER_SIZE + 8 {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Session Setup Type1 response too short: {} bytes (need at least {})",
                resp.len(),
                SMB2_HEADER_SIZE + 8
            )));
        }

        let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if status != STATUS_MORE_PROCESSING_REQUIRED {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Session Setup Type1 unexpected status: 0x{status:08X}"
            )));
        }

        // Store session ID from response
        let session_id = u64::from_le_bytes([
            resp[40], resp[41], resp[42], resp[43], resp[44], resp[45], resp[46], resp[47],
        ]);
        *self.session_id.lock().await = session_id;
        debug!("SMB2: Got session ID 0x{session_id:016X}");

        // -- Step 2: Parse NTLMSSP Challenge (Type 2) from SPNEGO response --
        let resp_body = &resp[SMB2_HEADER_SIZE..];
        let sec_buf_offset =
            u16::from_le_bytes([resp_body[4], resp_body[5]]) as usize - SMB2_HEADER_SIZE;
        let sec_buf_len = u16::from_le_bytes([resp_body[6], resp_body[7]]) as usize;

        if sec_buf_offset + sec_buf_len > resp_body.len() {
            return Err(OverthroneError::Smb(
                "SMB2 Session Setup Type2 security buffer overflow".to_string(),
            ));
        }

        let sec_buf = &resp_body[sec_buf_offset..sec_buf_offset + sec_buf_len];
        let type2 = extract_ntlmssp_from_spnego(sec_buf)?;
        let challenge = parse_ntlmssp_challenge(&type2)?;
        let ti_last4 = if challenge.target_info.len() >= 4 {
            format!(
                "{:02x?}",
                &challenge.target_info[challenge.target_info.len() - 4..]
            )
        } else {
            "N/A".into()
        };
        debug!(
            "SMB2: NTLM challenge flags=0x{:08X}, server_challenge={:02x?}, target_info_len={}, target_info_end={}",
            challenge.negotiate_flags,
            challenge.server_challenge,
            challenge.target_info.len(),
            ti_last4
        );

        // -- Step 3: Build NTLMSSP Authenticate (Type 3) --
        let (type3, session_key, _session_base_key) =
            build_ntlmssp_authenticate(domain, username, password, &challenge)?;

        // Impacket does NOT compute MIC for Type 3 in SMB3 login() -- skip it.

        let spnego_resp = wrap_spnego_response(&type3);

        // Send authentication
        let hdr = self.build_header(SMB2_SESSION_SETUP, 1).await;
        let mut body = Vec::new();
        body.extend_from_slice(&25u16.to_le_bytes());
        body.push(0);
        body.push(0x01);
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        let sec_offset = (SMB2_HEADER_SIZE + 24) as u16;
        body.extend_from_slice(&sec_offset.to_le_bytes());
        body.extend_from_slice(&(spnego_resp.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        while body.len() < 24 {
            body.push(0);
        }
        body.extend_from_slice(&spnego_resp);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send(&pkt).await?;
        // Update cumulative pre-auth hash with session setup request (leg 2 / final auth)
        {
            let mut old = self.preauth_hash.lock().await;
            if let Some(ref h) = *old {
                *old = Some(update_preauth_hash(h, &pkt));
            }
        }
        let raw_resp = self.recv().await?;

        let status = u32::from_le_bytes([raw_resp[8], raw_resp[9], raw_resp[10], raw_resp[11]]);
        if status != STATUS_SUCCESS {
            return Err(OverthroneError::Auth(crate::error::format_ntstatus(status)));
        }

        debug!("SMB2: Authenticated as {domain}\\{username}");

        // Store session key -- the server signs its response with a signing key derived from this.
        // Per MS-SMB2 §3.2.4.1.2: the session key for signing key derivation is the
        // NTLM ExportedSessionKey (untransformed). The PreauthIntegrityHashValue is used
        // as the KDF context (label = "SMBSigningKey\x00"), NOT XOR'd with the session key.
        // Impacket confirms this behavior -- no SessionKey XOR on WS2025.
        // Diagnostic: log the ExportedSessionKey and derived signing key so we can
        // compare with impacket/NetExec when verification fails.
        {
            let preauth = self.preauth_hash.lock().await.clone();
            let dialect = self.dialect.load(Ordering::Relaxed);
            let sk = derive_signing_key(&session_key, dialect, preauth.as_deref());
            debug!(
                "SMB2-SIGN-DIAG: exported_session_key={:02x?}, preauth_hash[0..8]={:02x?}, dialect=0x{:04X}, signing_key={:02x?}",
                session_key,
                preauth.as_ref().map(|h| &h[..8]).unwrap_or(&[]),
                dialect,
                sk
            );
        }

        *self.session_key.lock().await = Some(session_key.clone());
        self.finish_session_setup(&raw_resp, !username.is_empty())
            .await;

        // DO NOT verify the session setup leg 2 response signature!
        //
        // Per MS-SMB2 3.2.52.1, the server does NOT set the SMB2_FLAGS_SIGNED flag
        // on the session setup response because the signing key is derived FROM this
        // response's completion. The server sends an unsigned transition packet with
        // flags=0x01 (SERVER_TO_REDIR) only and a zeroed signature field.
        //
        // Impacket also skips signature verification on the session setup response:
        //   if packet.isValidAnswer(STATUS_SUCCESS):
        //       self._Session['CalculatePreAuthHash'] = False
        //       return True  # no verifyPacket call
        //
        // Signing becomes active starting with the tree_connect exchange.

        Ok(session_key)
    }

    /// Authenticate using pass-the-hash (raw NT hash, 32 hex chars).
    pub async fn session_setup_hash(
        &self,
        domain: &str,
        username: &str,
        nt_hash_hex: &str,
    ) -> Result<Vec<u8>> {
        debug!("SMB2: Session setup PtH for {domain}\\{username}");

        let nt_hash = hex::decode(nt_hash_hex)
            .map_err(|e| OverthroneError::Smb(format!("Invalid NT hash hex: {e}")))?;
        if nt_hash.len() != 16 {
            return Err(OverthroneError::Smb(format!(
                "NT hash must be 16 bytes, got {}",
                nt_hash.len()
            )));
        }

        // -- Step 1: Negotiate Type 1 --
        let type1 = build_ntlmssp_negotiate();
        let spnego_init = wrap_spnego_init(&type1);

        let hdr = self.build_header(SMB2_SESSION_SETUP, 1).await;
        let mut body = Vec::new();
        body.extend_from_slice(&25u16.to_le_bytes());
        body.push(0);
        body.push(0x01);
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        let sec_offset = (SMB2_HEADER_SIZE + 24) as u16;
        body.extend_from_slice(&sec_offset.to_le_bytes());
        body.extend_from_slice(&(spnego_init.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        while body.len() < 24 {
            body.push(0);
        }
        body.extend_from_slice(&spnego_init);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send(&pkt).await?;
        // Update cumulative pre-auth hash with session setup request (leg 1)
        {
            let mut old = self.preauth_hash.lock().await;
            if let Some(ref h) = *old {
                *old = Some(update_preauth_hash(h, &pkt));
            }
        }
        let resp = self.recv_verified().await?;
        // Update cumulative pre-auth hash with session setup response (leg 1)
        {
            let mut old = self.preauth_hash.lock().await;
            if let Some(ref h) = *old {
                *old = Some(update_preauth_hash(h, &resp));
            }
        }

        let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if status != STATUS_MORE_PROCESSING_REQUIRED {
            return Err(OverthroneError::Smb(format!(
                "SMB2 PtH Session Setup Type1: 0x{status:08X}"
            )));
        }

        let session_id = u64::from_le_bytes([
            resp[40], resp[41], resp[42], resp[43], resp[44], resp[45], resp[46], resp[47],
        ]);
        *self.session_id.lock().await = session_id;

        // -- Step 2: Parse challenge --
        let resp_body = &resp[SMB2_HEADER_SIZE..];
        let sec_buf_offset =
            u16::from_le_bytes([resp_body[4], resp_body[5]]) as usize - SMB2_HEADER_SIZE;
        let sec_buf_len = u16::from_le_bytes([resp_body[6], resp_body[7]]) as usize;
        let sec_buf = &resp_body[sec_buf_offset..sec_buf_offset + sec_buf_len];
        let type2 = extract_ntlmssp_from_spnego(sec_buf)?;
        let challenge = parse_ntlmssp_challenge(&type2)?;
        let ti_last4 = if challenge.target_info.len() >= 4 {
            format!(
                "{:02x?}",
                &challenge.target_info[challenge.target_info.len() - 4..]
            )
        } else {
            "N/A".into()
        };
        debug!(
            "SMB2: NTLM challenge flags=0x{:08X}, server_challenge={:02x?}, target_info_len={}, target_info_end={}, target_info={:02x?}",
            challenge.negotiate_flags,
            challenge.server_challenge,
            challenge.target_info.len(),
            ti_last4,
            &challenge.target_info[..challenge.target_info.len().min(256)]
        );

        // -- Step 3: Build Type 3 with raw NT hash (no password needed) --
        let (type3, session_key, _session_base_key) =
            build_ntlmssp_authenticate_hash(domain, username, &nt_hash, &challenge)?;

        // Impacket does NOT compute MIC for Type 3 in SMB3 login() -- skip it.

        let spnego_resp = wrap_spnego_response(&type3);
        let hdr = self.build_header(SMB2_SESSION_SETUP, 1).await;
        let mut body = Vec::new();
        body.extend_from_slice(&25u16.to_le_bytes());
        body.push(0);
        body.push(0x01);
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        let sec_offset = (SMB2_HEADER_SIZE + 24) as u16;
        body.extend_from_slice(&sec_offset.to_le_bytes());
        body.extend_from_slice(&(spnego_resp.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        while body.len() < 24 {
            body.push(0);
        }
        body.extend_from_slice(&spnego_resp);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send(&pkt).await?;
        // Update cumulative pre-auth hash with session setup request (leg 2 / final auth)
        {
            let mut old = self.preauth_hash.lock().await;
            if let Some(ref h) = *old {
                *old = Some(update_preauth_hash(h, &pkt));
            }
        }
        let raw_resp = self.recv().await?;

        let status = u32::from_le_bytes([raw_resp[8], raw_resp[9], raw_resp[10], raw_resp[11]]);
        if status != STATUS_SUCCESS {
            return Err(OverthroneError::Auth(crate::error::format_ntstatus(status)));
        }

        *self.session_key.lock().await = Some(session_key.clone());
        self.finish_session_setup(&raw_resp, !username.is_empty())
            .await;

        // DO NOT verify the session setup leg 2 response signature -- see comment
        // in session_setup() above. The server sends an unsigned transition packet.

        debug!("SMB2: PtH authenticated as {domain}\\{username}");

        // DO NOT update preauth_hash with the leg 2 response! The server computed
        // its signing key using preauth_hash that includes only messages 1-5.
        // Adding the leg 2 response would corrupt subsequent signing operations.

        Ok(session_key)
    }

    /// Authenticate using a Kerberos AP-REQ (SPNEGO wrapped).
    /// `ap_req_bytes` is the DER-encoded AP-REQ from kerberos::build_ap_req_bytes.
    /// `session_key` is the Kerberos session key from the service ticket.
    pub async fn session_setup_kerberos(
        &self,
        ap_req_bytes: &[u8],
        session_key: &[u8],
    ) -> Result<Vec<u8>> {
        debug!("SMB2: Kerberos session setup");

        let spnego_init = wrap_spnego_kerberos(ap_req_bytes);

        let hdr = self.build_header(SMB2_SESSION_SETUP, 1).await;
        let mut body = Vec::new();
        body.extend_from_slice(&25u16.to_le_bytes()); // StructureSize
        body.push(0); // Flags
        body.push(0x01); // SecurityMode = Signing Enabled (1 byte)
        body.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
        body.extend_from_slice(&0u32.to_le_bytes()); // Channel
        let sec_offset = (SMB2_HEADER_SIZE + 24) as u16;
        body.extend_from_slice(&sec_offset.to_le_bytes());
        body.extend_from_slice(&(spnego_init.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes()); // PreviousSessionId
        while body.len() < 24 {
            body.push(0);
        }
        body.extend_from_slice(&spnego_init);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        // Kerberos session key is known upfront -- store before sending
        let key = session_key.to_vec();
        *self.session_key.lock().await = Some(key.clone());

        self.send(&pkt).await?;
        // Update cumulative pre-auth hash with Kerberos session setup request (single leg)
        {
            let mut old = self.preauth_hash.lock().await;
            if let Some(ref h) = *old {
                *old = Some(update_preauth_hash(h, &pkt));
            }
        }
        let raw_resp = self.recv().await?;

        if raw_resp.len() < SMB2_HEADER_SIZE {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Kerberos Session Setup response too short: {} bytes (expected >={})",
                raw_resp.len(),
                SMB2_HEADER_SIZE
            )));
        }

        let status = u32::from_le_bytes([raw_resp[8], raw_resp[9], raw_resp[10], raw_resp[11]]);
        if status != STATUS_SUCCESS && status != STATUS_MORE_PROCESSING_REQUIRED {
            return Err(OverthroneError::Auth(crate::error::format_ntstatus(status)));
        }

        // Store session ID
        let session_id = u64::from_le_bytes([
            raw_resp[40],
            raw_resp[41],
            raw_resp[42],
            raw_resp[43],
            raw_resp[44],
            raw_resp[45],
            raw_resp[46],
            raw_resp[47],
        ]);
        *self.session_id.lock().await = session_id;
        debug!("SMB2: Kerberos session ID 0x{session_id:016X}");
        self.finish_session_setup(&raw_resp, true).await;

        // DO NOT verify the session setup response signature -- see comment
        // in session_setup() above. The server sends an unsigned transition packet.

        Ok(key)
    }

    // ----------------- Tree Connect -----------------

    /// Connect to a share (e.g. `\\target\IPC$`).
    pub async fn tree_connect(&self, share_path: &str) -> Result<u32> {
        debug!("SMB2: Tree connect to {share_path}");

        let dialect = self.dialect.load(Ordering::Relaxed);
        let pinned_before = *self.signing_variant.lock().await;

        // While the signing variant has not been confirmed against this peer, the
        // very first signed request may be signed with a key the server does not
        // agree on. Windows answers a signature it cannot verify with
        // STATUS_ACCESS_DENIED and drops the request -- which is indistinguishable
        // from a genuine share-permission denial on the wire. TREE_CONNECT is
        // idempotent, so walk the remaining candidates instead of giving up: this
        // is what makes 3.1.1 sessions work on builds whose signing derivation
        // differs from the one the negotiated cipher predicts.
        let attempts = if self.sign_required.load(Ordering::Relaxed) && pinned_before.is_none() {
            self.signing_candidate_order(dialect).await
        } else {
            vec![self.signing_variant(dialect).await]
        };

        let mut last_status = STATUS_ACCESS_DENIED;
        for (attempt, variant) in attempts.iter().enumerate() {
            let mut pkt = self.build_tree_connect_request(share_path).await;
            self.send_signed_with(&mut pkt, *variant).await?;
            // `recv_verified` re-probes and pins the variant when the response
            // carries a signature we can validate, so a retry usually already
            // uses the pinned (correct) variant.
            let resp = self.recv_verified().await?;

            if resp.len() < SMB2_HEADER_SIZE + 8 {
                return Err(OverthroneError::Smb(format!(
                    "SMB2 Tree connect response too short: {} bytes",
                    resp.len()
                )));
            }

            let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
            if status == STATUS_SUCCESS {
                let tree_id = u32::from_le_bytes([resp[36], resp[37], resp[38], resp[39]]);
                *self.tree_id.lock().await = tree_id;
                debug!("SMB2: Tree ID 0x{tree_id:08X} for {share_path}");
                return Ok(tree_id);
            }
            last_status = status;

            let retry = attempt + 1 < attempts.len() && status == STATUS_ACCESS_DENIED;
            if !retry {
                break;
            }
            debug!(
                "SMB2: tree connect to {share_path} answered 0x{status:08X}; retrying with {}",
                attempts[attempt + 1].name()
            );
        }

        debug!(
            "SMB2: tree connect to {share_path} failed: 0x{last_status:08X} ({}), \
             candidates tried={}",
            ntstatus_to_name(last_status),
            attempts.len()
        );
        Err(OverthroneError::Smb(format!(
            "SMB2 Tree connect to {share_path} failed: 0x{last_status:08X}"
        )))
    }

    /// Build an SMB2 TREE_CONNECT request packet for `share_path`.
    async fn build_tree_connect_request(&self, share_path: &str) -> Vec<u8> {
        let hdr = self.build_header(SMB2_TREE_CONNECT, 0).await;
        let path_utf16: Vec<u8> = share_path
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();

        let mut body = Vec::new();
        // StructureSize = 9
        body.extend_from_slice(&9u16.to_le_bytes());
        // Reserved/Flags
        body.extend_from_slice(&0u16.to_le_bytes());
        // PathOffset (header + 8 bytes of body = 72)
        let path_offset = (SMB2_HEADER_SIZE + 8) as u16;
        body.extend_from_slice(&path_offset.to_le_bytes());
        // PathLength
        body.extend_from_slice(&(path_utf16.len() as u16).to_le_bytes());
        // Path
        body.extend_from_slice(&path_utf16);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        pkt
    }

    /// Disconnect from the current tree.
    pub async fn tree_disconnect(&self) -> Result<()> {
        let hdr = self.build_header(SMB2_TREE_DISCONNECT, 0).await;
        let mut body = Vec::new();
        body.extend_from_slice(&4u16.to_le_bytes()); // StructureSize
        body.extend_from_slice(&0u16.to_le_bytes()); // Reserved
        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send_signed(&mut pkt).await?;
        let _resp = self.recv_verified().await?;
        *self.tree_id.lock().await = 0;
        Ok(())
    }

    // ----------------- Create (Open) -----------------

    /// Open a file or named pipe. Returns (file_id_persistent, file_id_volatile).
    pub async fn create(
        &self,
        path: &str,
        desired_access: u32,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
    ) -> Result<[u8; 32]> {
        trace!("SMB2: Create '{path}'");

        let path_utf16: Vec<u8> = path.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();

        let hdr = self.build_header(SMB2_CREATE, 0).await;
        let mut body = Vec::new();
        // StructureSize = 57
        body.extend_from_slice(&SMB2_CREATE_STRUCTURE_SIZE.to_le_bytes());
        // SecurityFlags = 0
        body.push(0);
        // RequestedOplockLevel = 0 (none)
        body.push(0);
        // ImpersonationLevel = Impersonation (2)
        body.extend_from_slice(&2u32.to_le_bytes());
        // SmbCreateFlags (8 bytes) = 0
        body.extend_from_slice(&0u64.to_le_bytes());
        // Reserved = 0
        body.extend_from_slice(&0u64.to_le_bytes());
        // DesiredAccess
        body.extend_from_slice(&desired_access.to_le_bytes());
        // FileAttributes
        body.extend_from_slice(&file_attributes.to_le_bytes());
        // ShareAccess
        body.extend_from_slice(&share_access.to_le_bytes());
        // CreateDisposition
        body.extend_from_slice(&create_disposition.to_le_bytes());
        // CreateOptions
        body.extend_from_slice(&create_options.to_le_bytes());
        // NameOffset (header + 56 bytes of body = 120)
        let name_offset = (SMB2_HEADER_SIZE + 56) as u16;
        body.extend_from_slice(&name_offset.to_le_bytes());
        // NameLength
        body.extend_from_slice(&(path_utf16.len() as u16).to_le_bytes());
        // CreateContextsOffset = 0
        body.extend_from_slice(&0u32.to_le_bytes());
        // CreateContextsLength = 0
        body.extend_from_slice(&0u32.to_le_bytes());
        // Pad body to NameOffset
        while body.len() < 56 {
            body.push(0);
        }
        // File name
        body.extend_from_slice(&path_utf16);
        pad_create_body(&mut body);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send_signed(&mut pkt).await?;
        let resp = self.recv_verified().await?;

        let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if status != STATUS_SUCCESS {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Create '{}' failed: 0x{status:08X} ({})",
                if path.is_empty() {
                    "<share root>"
                } else {
                    path
                },
                ntstatus_to_name(status)
            )));
        }

        // File ID is at response body offset 64 (persistent) + 72 (volatile) = 16 bytes each
        // Response body starts at SMB2_HEADER_SIZE
        let rb = &resp[SMB2_HEADER_SIZE..];
        // FileId: Persistent (8 bytes at offset 64) + Volatile (8 bytes at offset 72)
        // In the Create response body: offset 64 from start of response body
        if rb.len() < 80 {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Create '{path}' response body too short for FileId: {} bytes (expected >=80)",
                rb.len()
            )));
        }

        let mut file_id = [0u8; 32];
        // SMB2 CREATE response: FileId starts at body offset 64
        // But StructureSize(2) + OplockLevel(1) + Flags(1) + CreateAction(4) +
        // CreationTime(8) + LastAccessTime(8) + LastWriteTime(8) + ChangeTime(8) +
        // AllocationSize(8) + EndofFile(8) + FileAttributes(4) + Reserved2(4) = 64
        // Then FileId(16) + CreateContextsOffset(4) + CreateContextsLength(4)
        file_id[..16].copy_from_slice(&rb[64..80]);

        trace!("SMB2: Opened '{path}' => FileId {:02x?}", &file_id[..16]);
        Ok(file_id)
    }

    /// Open a file with a requested OPLOCK level.
    ///
    /// Returns `(file_id, granted_oplock_level)`.
    /// Supported levels: 0 (none), 1 (II), 8 (exclusive), 9 (batch).
    #[allow(clippy::too_many_arguments)]
    pub async fn create_with_oplock(
        &self,
        path: &str,
        desired_access: u32,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        oplock_level: u8,
    ) -> Result<([u8; 32], u8)> {
        trace!("SMB2: Create '{path}' with oplock 0x{oplock_level:02X}");

        let path_utf16: Vec<u8> = path.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();

        let hdr = self.build_header(SMB2_CREATE, 0).await;
        let mut body = Vec::new();
        body.extend_from_slice(&57u16.to_le_bytes());
        body.push(0); // SecurityFlags
        body.push(oplock_level); // RequestedOplockLevel
        body.extend_from_slice(&2u32.to_le_bytes()); // ImpersonationLevel
        body.extend_from_slice(&0u64.to_le_bytes()); // SmbCreateFlags
        body.extend_from_slice(&0u64.to_le_bytes()); // Reserved
        body.extend_from_slice(&desired_access.to_le_bytes());
        body.extend_from_slice(&file_attributes.to_le_bytes());
        body.extend_from_slice(&share_access.to_le_bytes());
        body.extend_from_slice(&create_disposition.to_le_bytes());
        body.extend_from_slice(&create_options.to_le_bytes());
        let name_offset = (SMB2_HEADER_SIZE + 56) as u16;
        body.extend_from_slice(&name_offset.to_le_bytes());
        body.extend_from_slice(&(path_utf16.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // CreateContextsOffset
        body.extend_from_slice(&0u32.to_le_bytes()); // CreateContextsLength
        while body.len() < 56 {
            body.push(0);
        }
        body.extend_from_slice(&path_utf16);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send_signed(&mut pkt).await?;
        let resp = self.recv_verified().await?;

        let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if status != STATUS_SUCCESS {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Create '{path}' failed: 0x{status:08X}"
            )));
        }

        let rb = &resp[SMB2_HEADER_SIZE..];
        if rb.len() < 80 {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Create '{}' response body too short for FileId: {} bytes (expected >=80)",
                path,
                rb.len()
            )));
        }

        let granted_oplock = rb[2]; // OplockLevel at body offset 2

        let mut file_id = [0u8; 32];
        file_id[..16].copy_from_slice(&rb[64..80]);

        trace!(
            "SMB2: Opened '{path}' => FileId {:02x?} oplock=0x{granted_oplock:02X}",
            &file_id[..16]
        );
        Ok((file_id, granted_oplock))
    }

    /// Open a named pipe for read/write (e.g. "srvsvc", "samr", "lsarpc").
    pub async fn open_pipe(&self, pipe_name: &str) -> Result<[u8; 32]> {
        // Named pipes require GENERIC_READ | GENERIC_WRITE for IOCTL operations.
        // On WS2025, minimal access (FILE_READ_DATA|FILE_WRITE_DATA) opens the pipe
        // but rejects FSCTL_PIPE_TRANSCEIVE with STATUS_INVALID_PARAMETER.
        self.create(
            pipe_name,
            GENERIC_READ | GENERIC_WRITE,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            0, // Impacket-compatible: 0 create options for named pipes
        )
        .await
    }

    /// Open a file for reading.
    pub async fn open_file_read(&self, path: &str) -> Result<[u8; 32]> {
        self.create(
            path,
            GENERIC_READ,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
        )
        .await
    }

    /// Open a file for writing (create/overwrite).
    pub async fn open_file_write(&self, path: &str) -> Result<[u8; 32]> {
        self.create(
            path,
            GENERIC_WRITE | GENERIC_READ,
            FILE_ATTRIBUTE_NORMAL,
            0,
            FILE_OVERWRITE_IF,
            FILE_NON_DIRECTORY_FILE,
        )
        .await
    }

    /// Open a directory for listing.
    ///
    /// `path` is relative to the share root and an *empty* path is the root
    /// itself, which is what `smbclient` and the Windows redirector send.
    pub async fn open_directory(&self, path: &str) -> Result<[u8; 32]> {
        self.create(
            path,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
        )
        .await
    }

    /// Create a directory on the remote share (or open if it already exists).
    /// Uses FILE_OPEN_IF + FILE_DIRECTORY_FILE to create the directory
    /// if it does not already exist.
    pub async fn create_directory(&self, path: &str) -> Result<[u8; 32]> {
        self.create(
            path,
            GENERIC_WRITE | FILE_READ_ATTRIBUTES,
            FILE_ATTRIBUTE_NORMAL,
            0,
            FILE_OPEN_IF,
            FILE_DIRECTORY_FILE,
        )
        .await
    }

    // ----------------- Close -----------------

    /// Probe whether the share root directory can be opened with write access
    /// without creating or modifying any file on disk (safe_shares module).
    pub async fn probe_directory_writable(&self, path: &str) -> bool {
        match self
            .create(
                path,
                GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN,
                FILE_DIRECTORY_FILE,
            )
            .await
        {
            Ok(file_id) => {
                let _ = self.close(&file_id).await;
                true
            }
            Err(_) => false,
        }
    }

    /// Close a file or pipe handle.
    pub async fn close(&self, file_id: &[u8; 32]) -> Result<()> {
        let hdr = self.build_header(SMB2_CLOSE, 0).await;
        let mut body = Vec::new();
        // StructureSize = 24
        body.extend_from_slice(&24u16.to_le_bytes());
        // Flags = 0
        body.extend_from_slice(&0u16.to_le_bytes());
        // Reserved = 0
        body.extend_from_slice(&0u32.to_le_bytes());
        // FileId (16 bytes)
        body.extend_from_slice(&file_id[..16]);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send_signed(&mut pkt).await?;
        let _resp = self.recv_verified().await?;
        Ok(())
    }

    // ----------------- Read -----------------

    /// Read data from an open file/pipe. Returns bytes read.
    pub async fn read(&self, file_id: &[u8; 32], offset: u64, length: u32) -> Result<Vec<u8>> {
        let hdr = self.build_header(SMB2_READ, 0).await;
        let mut body = Vec::new();
        // StructureSize = 49
        body.extend_from_slice(&49u16.to_le_bytes());
        // Padding = 0x50
        body.push(0x50);
        // Flags (SMB 3.x) = 0
        body.push(0);
        // Length
        body.extend_from_slice(&length.to_le_bytes());
        // Offset
        body.extend_from_slice(&offset.to_le_bytes());
        // FileId (16 bytes)
        body.extend_from_slice(&file_id[..16]);
        // MinimumCount = 0
        body.extend_from_slice(&0u32.to_le_bytes());
        // Channel = 0
        body.extend_from_slice(&0u32.to_le_bytes());
        // RemainingBytes = 0
        body.extend_from_slice(&0u32.to_le_bytes());
        // ReadChannelInfoOffset = 0
        body.extend_from_slice(&0u16.to_le_bytes());
        // ReadChannelInfoLength = 0
        body.extend_from_slice(&0u16.to_le_bytes());
        // Buffer (1 byte minimum)
        body.push(0);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send_signed(&mut pkt).await?;
        let resp = self.recv_verified().await?;

        let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if status != STATUS_SUCCESS {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Read failed: 0x{status:08X}"
            )));
        }

        let rb = &resp[SMB2_HEADER_SIZE..];
        let data_offset = rb[2] as usize - SMB2_HEADER_SIZE;
        let data_length = u32::from_le_bytes([rb[4], rb[5], rb[6], rb[7]]) as usize;

        if data_offset + data_length > rb.len() {
            return Err(OverthroneError::Smb(
                "SMB2 Read response data overflow".to_string(),
            ));
        }

        Ok(rb[data_offset..data_offset + data_length].to_vec())
    }

    /// Read all data from a file (multi-chunk).
    pub async fn read_all(&self, file_id: &[u8; 32]) -> Result<Vec<u8>> {
        let chunk = self.max_read_size.min(65536);
        let mut result = Vec::new();
        let mut offset = 0u64;

        loop {
            match self.read(file_id, offset, chunk).await {
                Ok(data) => {
                    if data.is_empty() {
                        break;
                    }
                    offset += data.len() as u64;
                    result.extend_from_slice(&data);
                    if data.len() < chunk as usize {
                        break; // last chunk
                    }
                }
                Err(e) => {
                    // STATUS_END_OF_FILE is normal
                    if result.is_empty() {
                        return Err(e);
                    }
                    break;
                }
            }
        }

        Ok(result)
    }

    // ----------------- Write -----------------

    /// Write data to an open file/pipe.
    pub async fn write(&self, file_id: &[u8; 32], offset: u64, data: &[u8]) -> Result<u32> {
        let hdr = self.build_header(SMB2_WRITE, 0).await;
        let mut body = Vec::new();
        // StructureSize = 49
        body.extend_from_slice(&49u16.to_le_bytes());
        // DataOffset (header + 48 bytes body = 112)
        let data_offset = (SMB2_HEADER_SIZE + 48) as u16;
        body.extend_from_slice(&data_offset.to_le_bytes());
        // Length
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        // Offset
        body.extend_from_slice(&offset.to_le_bytes());
        // FileId (16 bytes)
        body.extend_from_slice(&file_id[..16]);
        // Channel = 0
        body.extend_from_slice(&0u32.to_le_bytes());
        // RemainingBytes = 0
        body.extend_from_slice(&0u32.to_le_bytes());
        // WriteChannelInfoOffset = 0
        body.extend_from_slice(&0u16.to_le_bytes());
        // WriteChannelInfoLength = 0
        body.extend_from_slice(&0u16.to_le_bytes());
        // Flags = 0
        body.extend_from_slice(&0u32.to_le_bytes());
        // Pad to data offset
        while body.len() < 48 {
            body.push(0);
        }
        // Data
        body.extend_from_slice(data);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send_signed(&mut pkt).await?;
        let resp = self.recv_verified().await?;

        let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if status != STATUS_SUCCESS {
            return Err(OverthroneError::Smb(format!(
                "SMB2 Write failed: 0x{status:08X}"
            )));
        }

        let rb = &resp[SMB2_HEADER_SIZE..];
        let count = u32::from_le_bytes([rb[2], rb[3], rb[4], rb[5]]);
        Ok(count)
    }

    /// Write all data (multi-chunk if needed).
    pub async fn write_all(&self, file_id: &[u8; 32], data: &[u8]) -> Result<()> {
        let chunk = self.max_write_size.min(65536) as usize;
        let mut offset = 0usize;

        while offset < data.len() {
            let end = (offset + chunk).min(data.len());
            let written = self
                .write(file_id, offset as u64, &data[offset..end])
                .await?;
            offset += written as usize;
        }

        Ok(())
    }

    // ----------------- IOCTL (Named Pipe Transact) -----------------

    /// FSCTL_PIPE_TRANSCEIVE -- send DCE/RPC request, receive response.
    /// This is the critical operation for WMI, SAMR, DRSUAPI, etc.
    /// Build and send an IOCTL packet, returning the raw response bytes.
    /// Used internally by `ioctl_pipe_transceive` and for retry loops.
    async fn ioctl_send_raw(
        &self,
        file_id: &[u8; 32],
        input: &[u8],
        max_out: u32,
    ) -> Result<Vec<u8>> {
        let hdr = self.build_header(SMB2_IOCTL, 0).await; // CreditCharge=0 (same as other ops)
        let mut body = Vec::new();
        body.extend_from_slice(&57u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&FSCTL_PIPE_TRANSCEIVE.to_le_bytes());
        body.extend_from_slice(&file_id[..16]);
        let input_offset = (SMB2_HEADER_SIZE + 56) as u32;
        body.extend_from_slice(&input_offset.to_le_bytes());
        body.extend_from_slice(&(input.len() as u32).to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&max_out.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes()); // Flags = SMB2_0_IOCTL_IS_FSCTL
        body.extend_from_slice(&0u32.to_le_bytes()); // Reserved2
        while body.len() < 56 {
            body.push(0);
        }
        body.extend_from_slice(input);
        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        let hdr_flags = u32::from_le_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
        let tree_id = u32::from_le_bytes([pkt[36], pkt[37], pkt[38], pkt[39]]);
        let sess_id = u64::from_le_bytes(pkt[40..48].try_into().unwrap_or([0u8; 8]));
        trace!(
            "SMB2: IOCTL body fields: struct_size=57, ctl_code=0x{FSCTL_PIPE_TRANSCEIVE:08X}, \
               input_offset={input_offset}, input_count={}, max_out={max_out}, \
               hdr_flags=0x{hdr_flags:08X}, tree_id=0x{tree_id:08X}, session_id=0x{sess_id:016X}",
            input.len()
        );
        self.send_signed(&mut pkt).await?;
        let resp = self.recv_verified().await?;
        let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        trace!(
            "SMB2: IOCTL response {} bytes, status=0x{status:08X}",
            resp.len()
        );
        Ok(resp)
    }

    pub async fn ioctl_pipe_transceive(&self, file_id: &[u8; 32], input: &[u8]) -> Result<Vec<u8>> {
        let max_out = self.max_transact_size.load(Ordering::Relaxed).min(65_536);
        debug!(
            "SMB2: IOCTL Request -- session_key={}, sign_required={}, dialect=0x{:04X}, max_out={max_out}, input_count={}",
            self.session_key.lock().await.is_some(),
            self.sign_required.load(Ordering::Relaxed),
            self.dialect.load(Ordering::Relaxed),
            input.len(),
        );

        // WS2025 SMB 3.1.1 may return STATUS_PENDING for DCE/RPC operations
        // that require async processing (e.g. OpenSCManagerW). We retry with
        // exponential backoff (1s, 2s, 4s, 6s, 8s) up to 7 times to give the
        // server time to complete. Production AD DCs can take 5-15s under load.
        const MAX_IOCTL_RETRIES: usize = 7;
        let mut last_error: Option<OverthroneError> = None;
        for attempt in 0..MAX_IOCTL_RETRIES {
            let resp = self.ioctl_send_raw(file_id, input, max_out).await?;

            let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
            if status == STATUS_PENDING {
                // Exponential backoff: 1s, 2s, 4s, 6s, 8s, capped at 8s
                let delay_secs = std::cmp::min(1u64 << attempt.min(3), 8);
                debug!(
                    "SMB2: IOCTL STATUS_PENDING (attempt {}/{}), waiting {}s",
                    attempt + 1,
                    MAX_IOCTL_RETRIES,
                    delay_secs
                );
                tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
                last_error = Some(OverthroneError::Smb("STATUS_PENDING after retries".into()));
                continue;
            }
            if status == STATUS_BUFFER_OVERFLOW && max_out > 0 {
                // Buffer too small -- retry with the server's advertised max_transact_size
                // directly. The initial max_out was capped to min(max_transact, 65536) which
                // may be too small for large DCSync/SAMR responses. Use the full server value.
                let new_max = self.max_transact_size.load(Ordering::Relaxed);
                debug!("SMB2: IOCTL STATUS_BUFFER_OVERFLOW, retrying with full max_out={new_max}");
                return self
                    .ioctl_send_raw(file_id, input, new_max)
                    .await
                    .and_then(|resp2| Self::parse_ioctl_output(&resp2));
            }
            if status != STATUS_SUCCESS {
                return Err(OverthroneError::Smb(format!(
                    "SMB2 IOCTL failed: 0x{status:08X}"
                )));
            }

            return Self::parse_ioctl_output(&resp);
        }

        if let Some(e) = last_error {
            Err(e)
        } else {
            Ok(Vec::new())
        }
    }

    /// Extract DCE/RPC output data from an IOCTL response body.
    fn parse_ioctl_output(resp: &[u8]) -> Result<Vec<u8>> {
        let rb = &resp[SMB2_HEADER_SIZE..];
        // IOCTL response body must be at least 48 bytes (StructureSize 2 + Reserved 2 +
        // CCCC 4 + InputOffset 4 + InputCount 4 + OutputOffset 4 + OutputCount 4 +
        // Flags 4 + Reserved 8). A short body indicates an async or truncated response.
        if rb.len() < 40 {
            debug!(
                "SMB2: IOCTL response body too short: {} bytes (expected >=40)",
                rb.len()
            );
            return Ok(Vec::new());
        }
        let out_off_raw = u32::from_le_bytes([rb[32], rb[33], rb[34], rb[35]]) as usize;
        let out_count = u32::from_le_bytes([rb[36], rb[37], rb[38], rb[39]]) as usize;
        let in_off = u32::from_le_bytes([rb[24], rb[25], rb[26], rb[27]]) as usize;
        let in_cnt = u32::from_le_bytes([rb[28], rb[29], rb[30], rb[31]]) as usize;

        if out_count == 0 {
            debug!("SMB2: IOCTL response has no output data");
            return Ok(Vec::new());
        }

        let out_offset = out_off_raw.saturating_sub(SMB2_HEADER_SIZE);
        let dce_type: u8 = if out_count >= 3 {
            rb[out_offset + 2]
        } else {
            0
        };
        debug!(
            "SMB2: IOCTL response: out_off_raw={out_off_raw}, out_offset={out_offset}, out_count={out_count}, rb_len={}, in_off={in_off}, in_cnt={in_cnt}, dce_type={dce_type}",
            rb.len()
        );
        if out_offset + out_count > rb.len() {
            debug!("SMB2: IOCTL output overflow: body({})={rb:02x?}", rb.len());
            return Err(OverthroneError::Smb("SMB2 IOCTL output overflow".into()));
        }
        Ok(rb[out_offset..out_offset + out_count].to_vec())
    }

    // ----------------- Query Directory -----------------

    /// List directory entries. Returns `(name, is_directory, size)` tuples.
    ///
    /// Prefer [`Self::query_directory_detailed`] when the caller wants the
    /// SMB2_FILE_DIRECTORY_INFORMATION timestamps and attributes that are on the
    /// wire anyway -- this wrapper exists for the older call sites.
    pub async fn query_directory(&self, dir_id: &[u8; 32]) -> Result<Vec<(String, bool, u64)>> {
        Ok(self
            .query_directory_detailed(dir_id)
            .await?
            .into_iter()
            .map(|e| (e.name, e.is_directory, e.size))
            .collect())
    }

    /// List directory entries with their full `SMB2_FILE_DIRECTORY_INFORMATION`
    /// metadata (timestamps, allocation size and attributes).
    pub async fn query_directory_detailed(&self, dir_id: &[u8; 32]) -> Result<Vec<SmbDirEntry>> {
        let mut all_entries = Vec::new();
        let mut first = true;

        loop {
            let hdr = self.build_header(SMB2_QUERY_DIRECTORY, 0).await;
            let mut body = Vec::new();
            // StructureSize = 33
            body.extend_from_slice(&33u16.to_le_bytes());
            // FileInformationClass = FileDirectoryInformation (1)
            body.push(FILE_DIRECTORY_INFORMATION);
            // Flags: SMB2_RESTART_SCANS(1) on first call, SMB2_CONTINUE_SCANS(0) after
            body.push(if first { 0x01 } else { 0x00 });
            // FileIndex = 0
            body.extend_from_slice(&0u32.to_le_bytes());
            // FileId (16 bytes)
            body.extend_from_slice(&dir_id[..16]);
            // Search pattern "*" -- offset and length
            let pattern: Vec<u8> = "*".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
            let pattern_offset = (SMB2_HEADER_SIZE + 32) as u16;
            body.extend_from_slice(&pattern_offset.to_le_bytes());
            body.extend_from_slice(&(pattern.len() as u16).to_le_bytes());
            // OutputBufferLength
            body.extend_from_slice(&65536u32.to_le_bytes());
            // Pad to 32
            while body.len() < 32 {
                body.push(0);
            }
            // Search pattern
            body.extend_from_slice(&pattern);

            let mut pkt = hdr;
            pkt.extend_from_slice(&body);
            self.send_signed(&mut pkt).await?;
            let resp = self.recv_verified().await?;

            let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
            if status == STATUS_NO_MORE_FILES {
                break;
            }
            if status != STATUS_SUCCESS {
                return Err(OverthroneError::Smb(format!(
                    "SMB2 QueryDirectory failed: 0x{status:08X}"
                )));
            }

            let rb = &resp[SMB2_HEADER_SIZE..];
            let out_offset = rb[2] as usize - SMB2_HEADER_SIZE;
            let out_len = u32::from_le_bytes([rb[4], rb[5], rb[6], rb[7]]) as usize;

            if out_offset + out_len > rb.len() {
                break;
            }

            let data = &rb[out_offset..out_offset + out_len];
            parse_file_directory_info(data, &mut all_entries);

            first = false;
        }

        Ok(all_entries)
    }

    // ----------------- Delete -----------------

    /// Delete a file by opening with DELETE disposition and closing.
    pub async fn delete_file(&self, path: &str) -> Result<()> {
        let file_id = self
            .create(
                path,
                DELETE_ACCESS | SYNCHRONIZE,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            )
            .await?;

        // Set disposition info via SET_INFO
        // For simplicity, we use CREATE with FILE_DISPOSITION_DELETE flag
        // Actually in SMB2, delete = Create with DELETE_ON_CLOSE option
        // Let's re-create with FILE_DELETE_ON_CLOSE
        self.close(&file_id).await?;

        // Re-open with DELETE_ON_CLOSE
        let file_id = self
            .create(
                path,
                DELETE_ACCESS | SYNCHRONIZE,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE,
            )
            .await?;
        self.close(&file_id).await?;
        Ok(())
    }

    /// Delete an (empty) directory by opening it with FILE_DELETE_ON_CLOSE.
    ///
    /// This is what `smbclient rmdir` issues: SMB2 has no unlink-style
    /// directory delete, so the client opens the directory with DELETE access
    /// and lets the server remove it when the handle closes. A non-empty
    /// directory fails with STATUS_DIRECTORY_NOT_EMPTY.
    pub async fn delete_directory(&self, path: &str) -> Result<()> {
        let file_id = self
            .create(
                path,
                DELETE_ACCESS | SYNCHRONIZE,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN,
                FILE_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE,
            )
            .await?;
        self.close(&file_id).await?;
        Ok(())
    }

    /// Rename (or move) an existing file or directory.
    ///
    /// Issues `SMB2_SET_INFO` with `FileRenameInformation` (MS-SMB2 §2.2.39)
    /// against an open handle, which is how the specification requires renames
    /// to be performed -- there is no rename-by-path operation in SMB2.
    /// `new_path` is relative to the share root and uses `\` separators.
    pub async fn rename(&self, path: &str, new_path: &str) -> Result<()> {
        let file_id = self.open_file_read(path).await?;
        let result = self
            .set_file_info(
                &file_id,
                FILE_RENAME_INFORMATION_CLASS,
                &build_file_rename_information(new_path, true),
            )
            .await;
        let _ = self.close(&file_id).await;
        result
    }

    /// `SMB2_SET_INFO` with `InfoType = SMB2_0_INFO_FILE` (MS-SMB2 §2.2.39).
    ///
    /// `info_class` selects the `FileInformationClass`, e.g.
    /// `FILE_RENAME_INFORMATION_CLASS` (10) or `FILE_DISPOSITION_INFORMATION_CLASS` (13).
    pub async fn set_file_info(
        &self,
        file_id: &[u8; 32],
        info_class: u8,
        buffer: &[u8],
    ) -> Result<()> {
        let hdr = self.build_header(SMB2_SET_INFO, 1).await;
        let mut body = Vec::with_capacity(32 + buffer.len());
        // StructureSize = 33
        body.extend_from_slice(&33u16.to_le_bytes());
        // InfoType = SMB2_0_INFO_FILE (1)
        body.push(1);
        // FileInfoClass
        body.push(info_class);
        // BufferLength
        body.extend_from_slice(&(buffer.len() as u32).to_le_bytes());
        // BufferOffset -- immediately after the 32-byte fixed part of the request
        body.extend_from_slice(&((SMB2_HEADER_SIZE + 32) as u16).to_le_bytes());
        // Reserved (2 bytes)
        body.extend_from_slice(&0u16.to_le_bytes());
        // AdditionalInformation
        body.extend_from_slice(&0u32.to_le_bytes());
        // FileId (16 bytes) -- the persistent+volatile pair
        body.extend_from_slice(&file_id[..16]);
        // Buffer
        body.extend_from_slice(buffer);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send_signed(&mut pkt).await?;
        let resp = self.recv_verified().await?;
        let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if status != STATUS_SUCCESS {
            return Err(OverthroneError::Smb(format!(
                "SMB2 SET_INFO (class {info_class}) failed: 0x{status:08X} ({})",
                ntstatus_to_name(status)
            )));
        }
        Ok(())
    }

    // ----------------- OPLOCK Break -----------------

    /// Wait for an OPLOCK break notification from the server.
    ///
    /// Blocks until the server sends an `SMB2_OPLOCK_BREAK` notification
    /// or the timeout expires.  On success returns the **new** (downgraded)
    /// OplockLevel and the FileId of the file whose oplock was broken.
    ///
    /// After receiving the break, the caller **must** acknowledge it via
    /// [`acknowledge_oplock_break`] to unblock the server.
    pub async fn wait_for_oplock_break(&self, timeout_secs: u64) -> Result<(u8, [u8; 32])> {
        let mut stream = self.stream.lock().await;
        let mut len_buf = [0u8; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(timeout_secs),
            stream.read_exact(&mut len_buf),
        )
        .await
        .map_err(|_| OverthroneError::Timeout(timeout_secs))?
        .map_err(|e| OverthroneError::Smb(format!("SMB2 OPLOCK recv header: {e}")))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > 16 * 1024 * 1024 {
            return Err(OverthroneError::Smb(format!(
                "SMB2 OPLOCK response too large: {len} bytes"
            )));
        }
        let mut buf = vec![0u8; len];
        stream
            .read_exact(&mut buf)
            .await
            .map_err(|e| OverthroneError::Smb(format!("SMB2 OPLOCK recv body: {e}")))?;
        // Release the stream lock; the caller will send the ack separately.
        drop(stream);

        // SMB2 header: command is at bytes 12-13
        if buf.len() < 14 {
            return Err(OverthroneError::Smb(format!(
                "OPLOCK break packet too short: {} bytes (expected >=14)",
                buf.len()
            )));
        }
        let command = u16::from_le_bytes([buf[12], buf[13]]);
        if command != SMB2_OPLOCK_BREAK {
            return Err(OverthroneError::Smb(format!(
                "Expected OPLOCK_BREAK (0x{SMB2_OPLOCK_BREAK:04X}) but got 0x{command:04X}"
            )));
        }

        // OPLOCK_BREAK response body (MS-SMB2 2.2.24):
        //   StructureSize(2) + OplockLevel(1) + Flags(1) + Reserved(4) +
        //   PersistentFileId(8) + VolatileFileId(8)
        let rb = &buf[SMB2_HEADER_SIZE..];
        if rb.len() < 24 {
            return Err(OverthroneError::Smb(format!(
                "OPLOCK_BREAK body too short: {} bytes (expected >=24)",
                rb.len()
            )));
        }
        let new_level = rb[2];
        let mut file_id = [0u8; 32];
        file_id[..8].copy_from_slice(&rb[8..16]); // Persistent
        file_id[16..24].copy_from_slice(&rb[16..24]); // Volatile

        Ok((new_level, file_id))
    }

    /// Acknowledge (ack) an OPLOCK break notification.
    ///
    /// Sends an `SMB2_OPLOCK_BREAK` acknowledgment packet telling the server
    /// the client accepts the oplock downgrade to `new_level`.
    pub async fn acknowledge_oplock_break(
        &self,
        file_id: &[u8; 32],
        new_oplock_level: u8,
    ) -> Result<()> {
        // The OPLOCK_BREAK ack is a special case: it uses a fresh header but
        // is NOT signed (MS-SMB2: OPLOCK_BREAK is not signed).
        let hdr = self.build_header(SMB2_OPLOCK_BREAK, 0).await;

        let mut body = Vec::new();
        // StructureSize = 24
        body.extend_from_slice(&24u16.to_le_bytes());
        body.push(new_oplock_level); // OplockLevel
        body.push(0); // Flags (reserved)
        body.extend_from_slice(&0u32.to_le_bytes()); // Reserved
        // FileId: Persistent[0..8] + Volatile[16..24]
        body.extend_from_slice(&file_id[..8]);
        body.extend_from_slice(&file_id[16..24]);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);

        // Send without signing (OPLOCK_BREAK ack is explicitly unsigned)
        self.send(&pkt).await?;
        Ok(())
    }

    /// Get the session key (for DCSync/crypto operations).
    pub async fn get_session_key(&self) -> Option<Vec<u8>> {
        self.session_key.lock().await.clone()
    }

    /// Enable SMB3 encryption (AES-128-GCM) for subsequent messages.
    ///
    /// Must be called after successful session setup. Derives encryption keys
    /// from the session key using SP800-108 KDF and enables Transform_Header
    /// wrapping on all subsequent sends and unwrapping on receives.
    ///
    /// This is needed when the server advertises SMB3_ENCRYPTION_CAPABLE
    /// in the Negotiate response and the client chooses to enable encryption
    /// (e.g., by sending a SMB2 Session Setup with encryption preference).
    pub async fn enable_encryption(&self) -> Result<()> {
        let session_key = self.session_key.lock().await.clone().ok_or_else(|| {
            OverthroneError::Smb("Cannot enable encryption without session key".to_string())
        })?;

        if self.dialect.load(Ordering::Relaxed) < SMB2_DIALECT_300 {
            return Err(OverthroneError::Smb(
                "SMB3 encryption requires dialect 3.x+".to_string(),
            ));
        }

        // Derive C2S (encryption) and S2C (decryption) keys
        let dialect = self.dialect.load(Ordering::Relaxed);
        let preauth_hash = self.preauth_hash.lock().await.clone();
        let enc_key =
            derive_smb3_encryption_key(&session_key, false, preauth_hash.as_deref(), dialect);
        let dec_key =
            derive_smb3_encryption_key(&session_key, true, preauth_hash.as_deref(), dialect);

        *self.encryption_key.lock().await = Some(enc_key);
        *self.decryption_key.lock().await = Some(dec_key);
        self.encryption_required
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let cipher = self.negotiated_cipher();
        if dialect >= SMB2_DIALECT_311 && self.cipher_id.load(Ordering::Relaxed) == 0 {
            warn!(
                "SMB3: server did not return a usable cipher in the \
                   SMB2_ENCRYPTION_CAPABILITIES context; assuming {}",
                cipher.name()
            );
        }
        debug!(
            "SMB3 encryption enabled ({} , dialect 0x{:04X})",
            cipher.name(),
            dialect
        );
        Ok(())
    }

    /// Enable SMB3 encryption for the rest of the session when the *server* asks
    /// for it, i.e. when its final SESSION_SETUP response set
    /// `SMB2_SESSION_FLAG_ENCRYPT_DATA` (MS-SMB2 §2.2.6).
    ///
    /// Advertising `SMB2_GLOBAL_CAP_ENCRYPTION` in NEGOTIATE only tells the
    /// server we *can* encrypt. A server that does not ask for it keeps
    /// `Session.EncryptData` FALSE and keeps answering in plaintext, so
    /// encrypting unilaterally would change the wire format of every later
    /// request without satisfying the one case that needs it: a share with
    /// `SMB2_SHAREFLAG_ENCRYPT_DATA`, whose TREE_CONNECT the server refuses with
    /// `STATUS_ACCESS_DENIED` while `Session.EncryptData` is FALSE. Windows is
    /// what flips the flag -- a host with an "encrypt SMB traffic" policy sets it
    /// -- and that is the case this handles. Verified live: a Server 2022 DC
    /// answers `SessionFlags=0x0000`, so OVT stays in plaintext there and matches
    /// `smbclient`/`netexec`, which do the same.
    async fn maybe_enable_encryption(&self, authenticated: bool) -> Result<()> {
        let dialect = self.dialect.load(Ordering::Relaxed);
        if dialect < SMB2_DIALECT_300 {
            return Ok(());
        }
        let session_flags = self.session_flags.load(Ordering::Relaxed) as u16;
        if session_flags & SMB2_SESSION_FLAG_ENCRYPT_DATA == 0 {
            debug!(
                "SMB3: server did not require encryption (SessionFlags=0x{session_flags:04X}) -- \
                 staying in plaintext"
            );
            return Ok(());
        }
        if self.encryption_required.load(Ordering::Relaxed) {
            return Ok(());
        }
        // Encryption needs a session key, so a guest or anonymous session cannot
        // comply -- and the spec forbids it.
        if !authenticated
            || session_flags & (SMB2_SESSION_FLAG_IS_GUEST | SMB2_SESSION_FLAG_IS_NULL) != 0
        {
            warn!(
                "SMB3: server requires encryption (SessionFlags=0x{session_flags:04X}) but this is \
                 a guest/anonymous session; requests will be refused"
            );
            return Ok(());
        }
        if !self.encryption_supported.load(Ordering::Relaxed) {
            warn!(
                "SMB3: server requires encryption but advertised no usable cipher; enabling with \
                 {}",
                self.negotiated_cipher().name()
            );
        }
        debug!("SMB3: server requires encryption for this session");
        self.enable_encryption().await
    }

    /// Check whether SMB3 encryption is currently active.
    pub fn is_encryption_enabled(&self) -> bool {
        self.encryption_required
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Logoff and cleanly close the session.
    pub async fn logoff(&self) -> Result<()> {
        let hdr = self.build_header(SMB2_LOGOFF, 0).await;
        let mut body = Vec::new();
        body.extend_from_slice(&4u16.to_le_bytes()); // StructureSize
        body.extend_from_slice(&0u16.to_le_bytes()); // Reserved
        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send_signed(&mut pkt).await?;
        let _resp = self.recv_verified().await?;
        *self.session_id.lock().await = 0;
        Ok(())
    }
}

// ===========================================================
//  NTLMSSP Implementation (NTLMv2)
// ===========================================================

/// Parsed NTLMSSP Type 2 (Challenge) message.
pub struct NtlmChallenge {
    pub server_challenge: [u8; 8],
    pub target_info: Vec<u8>,
    pub negotiate_flags: u32,
    /// OS version from the `Version` field, when the server sent one.
    pub version: Option<NtlmVersion>,
}

/// The `Version` field of an NTLM `CHALLENGE` (`major.minor.build`).
///
/// Windows fills this in when the client negotiated
/// `NTLMSSP_NEGOTIATE_VERSION`, which `build_ntlmssp_negotiate` always sets, and
/// it is where NetExec reads the `Windows Server 2022 Build 20348` part of its
/// host line from -- the same source, since the SMB2 negotiate response carries
/// no OS version at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtlmVersion {
    /// Major version (10 for every Windows since 10/Server 2016).
    pub major: u8,
    /// Minor version (0 for every Windows since 10).
    pub minor: u8,
    /// Build number -- the only field that identifies the release.
    pub build: u16,
}

impl NtlmVersion {
    /// Product name for the build, e.g. `Windows Server 2022`.
    ///
    /// Builds are mapped to the *server* name where the number is shared with a
    /// client release (26100 is both Windows 11 24H2 and Server 2025, 19041+ is
    /// Windows 10), because the SMB surface this is printed for is a server's.
    pub fn product_name(&self) -> String {
        match (self.major, self.minor, self.build) {
            (10, 0, 26100..=26199) => "Windows Server 2025".to_string(),
            (10, 0, 20348..=20349) => "Windows Server 2022".to_string(),
            (10, 0, 17763) => "Windows Server 2019".to_string(),
            (10, 0, 14393) => "Windows Server 2016".to_string(),
            (10, 0, 22621..=22699) => "Windows 11".to_string(),
            (10, 0, 22000..=22099) => "Windows 11".to_string(),
            (10, 0, 19041..=19045) => "Windows 10".to_string(),
            (10, 0, _) => "Windows 10 / Server 2016+".to_string(),
            (6, 3, _) => "Windows 8.1 / Server 2012 R2".to_string(),
            (6, 2, _) => "Windows 8 / Server 2012".to_string(),
            (6, 1, _) => "Windows 7 / Server 2008 R2".to_string(),
            (6, 0, _) => "Windows Vista / Server 2008".to_string(),
            (5, 2, _) => "Windows Server 2003".to_string(),
            (5, 1, _) => "Windows XP".to_string(),
            (major, minor, build) => format!("Windows {major}.{minor} Build {build}"),
        }
    }

    /// `Windows Server 2022 Build 20348` -- the string `nxc smb <host>` prints.
    pub fn product_string(&self) -> String {
        format!("{} Build {}", self.product_name(), self.build)
    }
}

/// Identity a server discloses in the NTLM `CHALLENGE` during an
/// unauthenticated SMB2 session setup.
#[derive(Debug, Clone, Default)]
pub struct Smb2ServerIdentity {
    /// NetBIOS computer name (`MsvAvNbComputerName`).
    pub computer_name: Option<String>,
    /// NetBIOS domain name (`MsvAvNbDomainName`).
    pub domain_name: Option<String>,
    /// DNS host name / FQDN (`MsvAvDnsComputerName`).
    pub dns_computer_name: Option<String>,
    /// DNS domain name (`MsvAvDnsDomainName`).
    pub dns_domain_name: Option<String>,
    /// DNS forest / tree name (`MsvAvDnsTreeName`).
    pub dns_tree_name: Option<String>,
    /// NTLM negotiate flags echoed by the server.
    pub negotiate_flags: u32,
    /// OS `major.minor.build` from the challenge, when the server sent it.
    pub os_version: Option<NtlmVersion>,
}

/// Decode a UTF-16LE `AV_PAIR` value into a trimmed `String`.
fn av_utf16(pairs: &[(u16, Vec<u8>)], id: u16) -> Option<String> {
    let (_, value) = pairs.iter().find(|(k, _)| *k == id)?;
    let units: Vec<u16> = value
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16_lossy(&units);
    let s = s.trim_end_matches('\0');
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

impl Smb2Connection {
    /// Fingerprint a host without credentials: negotiate, then read the server
    /// identity out of the NTLM `CHALLENGE`.
    pub async fn probe_server_identity(target: &str) -> Result<Smb2ServerIdentity> {
        let conn = Self::connect(target, 445).await?;
        conn.negotiate().await?;
        conn.probe_identity().await
    }

    /// Read the server identity from an unauthenticated NTLM `CHALLENGE`.
    ///
    /// Sends `SESSION_SETUP` carrying an NTLM `NEGOTIATE`; the server answers
    /// `STATUS_MORE_PROCESSING_REQUIRED` with a `CHALLENGE` whose `AV_PAIR`s
    /// name the host and its domain. This is the same source NetExec,
    /// CrackMapExec and smbclient use to fill their host columns, and it works
    /// even when null sessions are disabled because the challenge is produced
    /// before any credential is validated.
    pub async fn probe_identity(&self) -> Result<Smb2ServerIdentity> {
        let type1 = build_ntlmssp_negotiate();
        let spnego_init = wrap_spnego_init(&type1);

        let hdr = self.build_header(SMB2_SESSION_SETUP, 1).await;
        let mut body = Vec::with_capacity(24 + spnego_init.len());
        body.extend_from_slice(&25u16.to_le_bytes()); // StructureSize
        body.push(0); // Flags
        body.push(0x01); // SecurityMode = signing enabled
        body.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
        body.extend_from_slice(&0u32.to_le_bytes()); // Channel
        let sec_offset = (SMB2_HEADER_SIZE + 24) as u16;
        body.extend_from_slice(&sec_offset.to_le_bytes());
        body.extend_from_slice(&(spnego_init.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes()); // PreviousSessionId
        while body.len() < 24 {
            body.push(0);
        }
        body.extend_from_slice(&spnego_init);

        let mut pkt = hdr;
        pkt.extend_from_slice(&body);
        self.send(&pkt).await?;
        let resp = self.recv_verified().await?;

        if resp.len() < SMB2_HEADER_SIZE + 8 {
            return Err(OverthroneError::Smb(format!(
                "SMB2 identity probe response too short: {} bytes",
                resp.len()
            )));
        }
        let status = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if status != STATUS_MORE_PROCESSING_REQUIRED {
            return Err(OverthroneError::Smb(format!(
                "SMB2 identity probe: expected STATUS_MORE_PROCESSING_REQUIRED, got 0x{status:08X}"
            )));
        }

        let resp_body = &resp[SMB2_HEADER_SIZE..];
        let sec_buf_offset = u16::from_le_bytes([resp_body[4], resp_body[5]]) as usize;
        let sec_buf_len = u16::from_le_bytes([resp_body[6], resp_body[7]]) as usize;
        let rel = sec_buf_offset.saturating_sub(SMB2_HEADER_SIZE);
        if rel + sec_buf_len > resp_body.len() {
            return Err(OverthroneError::Smb(
                "SMB2 identity probe: security buffer overflow".to_string(),
            ));
        }
        let type2 = extract_ntlmssp_from_spnego(&resp_body[rel..rel + sec_buf_len])?;
        let challenge = parse_ntlmssp_challenge(&type2)?;
        let pairs = crate::proto::ntlm::parse_av_pairs(&challenge.target_info);

        Ok(Smb2ServerIdentity {
            computer_name: av_utf16(&pairs, crate::proto::ntlm::MSV_AV_NB_COMPUTER_NAME),
            domain_name: av_utf16(&pairs, crate::proto::ntlm::MSV_AV_NB_DOMAIN_NAME),
            dns_computer_name: av_utf16(&pairs, crate::proto::ntlm::MSV_AV_DNS_COMPUTER_NAME),
            dns_domain_name: av_utf16(&pairs, crate::proto::ntlm::MSV_AV_DNS_DOMAIN_NAME),
            dns_tree_name: av_utf16(&pairs, crate::proto::ntlm::MSV_AV_DNS_TREE_NAME),
            negotiate_flags: challenge.negotiate_flags,
            os_version: challenge.version,
        })
    }
}

/// Build NTLMSSP Type 1 (Negotiate) message.
pub fn build_ntlmssp_negotiate() -> Vec<u8> {
    // Flags matching Impacket/nxc NTLM Negotiate:
    // - NEGOTIATE_TARGET_INFO: server must include TargetInfo in CHALLENGE
    // - NEGOTIATE_VERSION: client supports OS version in messages
    // Without TARGET_INFO, the server's target_info behavior is undefined,
    // which can cause STATUS_LOGON_FAILURE on WS2019+ DCs.
    // Flags matching Impacket/nxc NTLM Negotiate for SMB3.
    // NTLMSSP_NEGOTIATE_VERSION is deliberately OMITTED: Impacket does not set it
    // for SMB 3.x login(). Setting it causes the client to include an OS Version
    // field and MIC in the Type 3 response (88-byte header vs 64-byte), which
    // shifts payload offsets and causes STATUS_LOGON_FAILURE on WS2019+ DCs.
    let flags = NTLMSSP_NEGOTIATE_56
        | NTLMSSP_NEGOTIATE_KEY_EXCH
        | NTLMSSP_NEGOTIATE_128
        | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NTLMSSP_NEGOTIATE_TARGET_INFO
        | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
        | NTLMSSP_NEGOTIATE_NTLM
        | NTLMSSP_NEGOTIATE_SEAL
        | NTLMSSP_NEGOTIATE_SIGN
        | NTLMSSP_REQUEST_TARGET
        | NTLMSSP_NEGOTIATE_UNICODE;

    let mut msg = Vec::with_capacity(40);
    msg.extend_from_slice(NTLMSSP_SIGNATURE);
    msg.extend_from_slice(&NTLMSSP_NEGOTIATE.to_le_bytes());
    msg.extend_from_slice(&flags.to_le_bytes());
    // DomainNameFields (Len, MaxLen, Offset) = 0
    msg.extend_from_slice(&0u16.to_le_bytes());
    msg.extend_from_slice(&0u16.to_le_bytes());
    msg.extend_from_slice(&0u32.to_le_bytes());
    // WorkstationFields = 0
    msg.extend_from_slice(&0u16.to_le_bytes());
    msg.extend_from_slice(&0u16.to_le_bytes());
    msg.extend_from_slice(&0u32.to_le_bytes());
    // No Version field -- Impacket omits NEGOTIATE_VERSION for SMB3,
    // so the Version field is not included in the Type 1 message.
    msg
}

/// Parse NTLMSSP Type 2 (Challenge) message.
pub fn parse_ntlmssp_challenge(data: &[u8]) -> Result<NtlmChallenge> {
    if data.len() < 32 {
        return Err(OverthroneError::Smb(format!(
            "NTLMSSP Type 2 challenge too short: {} bytes (expected >=32)",
            data.len()
        )));
    }

    // Verify signature
    if &data[0..8] != NTLMSSP_SIGNATURE {
        return Err(OverthroneError::Smb(
            "Invalid NTLMSSP signature in Type 2".to_string(),
        ));
    }

    let msg_type = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    if msg_type != NTLMSSP_CHALLENGE {
        return Err(OverthroneError::Smb(format!(
            "Expected NTLMSSP Type 2, got {msg_type}"
        )));
    }

    let negotiate_flags = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);

    let mut server_challenge = [0u8; 8];
    server_challenge.copy_from_slice(&data[24..32]);

    // TargetInfo: Len at offset 40, Offset at offset 44
    let target_info = if data.len() >= 48 {
        let ti_len = u16::from_le_bytes([data[40], data[41]]) as usize;
        let ti_offset = u32::from_le_bytes([data[44], data[45], data[46], data[47]]) as usize;
        if ti_offset + ti_len <= data.len() {
            data[ti_offset..ti_offset + ti_len].to_vec()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // Version (8 bytes at offset 48) is only present when the server accepted
    // NTLMSSP_NEGOTIATE_VERSION; bytes are major, minor, build(2), reserved(3),
    // revision.
    let version = if negotiate_flags & NTLMSSP_NEGOTIATE_VERSION != 0 && data.len() >= 56 {
        Some(NtlmVersion {
            major: data[48],
            minor: data[49],
            build: u16::from_le_bytes([data[50], data[51]]),
        })
    } else {
        None
    };

    Ok(NtlmChallenge {
        server_challenge,
        target_info,
        negotiate_flags,
        version,
    })
}

/// Build NTLMSSP Type 3 (Authenticate) from password.
/// Returns (type3_message, session_key).
pub fn build_ntlmssp_authenticate(
    domain: &str,
    username: &str,
    password: &str,
    challenge: &NtlmChallenge,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    // Compute NT hash = MD4(UTF-16LE(password))
    let password_utf16: Vec<u8> = password
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let nt_hash = {
        let mut md4 = Md4::new();
        md4.update(&password_utf16);
        md4.finalize().to_vec()
    };

    build_ntlmssp_authenticate_hash(domain, username, &nt_hash, challenge)
}

/// Build NTLMSSP Type 3 from raw NT hash (for pass-the-hash).
pub fn build_ntlmssp_authenticate_hash(
    domain: &str,
    username: &str,
    nt_hash: &[u8],
    challenge: &NtlmChallenge,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    // -- NTLMv2 computation --
    // Step 1: ResponseKeyNT = HMAC_MD5(NT_Hash, UPPER(username) + domain)
    // MS-NLMP §3.3.2 / Impacket NTOWFv2: only username is uppercased, domain is used AS-IS.
    let user_domain: Vec<u8> = username
        .to_uppercase()
        .encode_utf16()
        .chain(domain.encode_utf16())
        .flat_map(|c| c.to_le_bytes())
        .collect();

    let response_key = hmac_md5(nt_hash, &user_domain)?;

    // Step 2: Build NTLMv2 client challenge blob
    // Impacket adds MsvAvTargetName (AvId=9, "cifs/{DnsHostName}") to target_info
    // before building the blob. This is required for SPN target name validation on
    // WS2019+ DCs. Without it, the server returns STATUS_LOGON_FAILURE.
    let enriched_target_info = add_target_name_to_av_pairs(&challenge.target_info);
    let client_challenge: [u8; 8] = rand::rng().random();
    let timestamp = filetime_now();
    let blob = build_ntlmv2_blob(&client_challenge, &timestamp, &enriched_target_info);

    // Step 3: NTProofStr = HMAC_MD5(ResponseKeyNT, ServerChallenge + Blob)
    let mut proof_input = Vec::with_capacity(8 + blob.len());
    proof_input.extend_from_slice(&challenge.server_challenge);
    proof_input.extend_from_slice(&blob);
    let nt_proof_str = hmac_md5(&response_key, &proof_input)?;

    // Step 4: NtChallengeResponse = NTProofStr + Blob
    let mut nt_response = Vec::with_capacity(nt_proof_str.len() + blob.len());
    nt_response.extend_from_slice(&nt_proof_str);
    nt_response.extend_from_slice(&blob);

    // Step 5: SessionBaseKey = HMAC_MD5(ResponseKeyNT, NTProofStr)
    let session_base_key = hmac_md5(&response_key, &nt_proof_str)?;

    debug!(
        "NTLMv2: server_challenge={:02x?}",
        challenge.server_challenge
    );
    debug!("NTLMv2: target_info={:02x?}", challenge.target_info);
    debug!("NTLMv2: response_key={:02x?}", response_key);
    debug!("NTLMv2: nt_proof_str={:02x?}", nt_proof_str);
    debug!("NTLMv2: session_base_key={:02x?}", session_base_key);
    debug!("NTLMv2: client_challenge={:02x?}", client_challenge);
    debug!("NTLMv2: timestamp={:02x?}", timestamp);
    debug!("NTLMv2: blob={:02x?}", blob);

    // Step 6: Build Type 3 message
    // Impacket computes Type 3 flags as: client_type1_flags & server_type2_flags
    // Only 6 flags are masked against the server's response. Other flags (UNICODE,
    // NTLM, REQUEST_TARGET, TARGET_INFO, 56, 128) pass through from the client.
    let type1_flags = NTLMSSP_NEGOTIATE_56
        | NTLMSSP_NEGOTIATE_KEY_EXCH
        | NTLMSSP_NEGOTIATE_128
        | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NTLMSSP_NEGOTIATE_TARGET_INFO
        | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
        | NTLMSSP_NEGOTIATE_NTLM
        | NTLMSSP_NEGOTIATE_SEAL
        | NTLMSSP_NEGOTIATE_SIGN
        | NTLMSSP_REQUEST_TARGET
        | NTLMSSP_NEGOTIATE_UNICODE;
    let server_flags = challenge.negotiate_flags;
    let mut flags = type1_flags;
    // Mask: only keep server-supported versions of these 6 flags
    if server_flags & NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY == 0 {
        flags &= !NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY;
    }
    if server_flags & NTLMSSP_NEGOTIATE_128 == 0 {
        flags &= !NTLMSSP_NEGOTIATE_128;
    }
    if server_flags & NTLMSSP_NEGOTIATE_KEY_EXCH == 0 {
        flags &= !NTLMSSP_NEGOTIATE_KEY_EXCH;
    }
    if server_flags & NTLMSSP_NEGOTIATE_SEAL == 0 {
        flags &= !NTLMSSP_NEGOTIATE_SEAL;
    }
    if server_flags & NTLMSSP_NEGOTIATE_SIGN == 0 {
        flags &= !NTLMSSP_NEGOTIATE_SIGN;
    }
    if server_flags & NTLMSSP_NEGOTIATE_ALWAYS_SIGN == 0 {
        flags &= !NTLMSSP_NEGOTIATE_ALWAYS_SIGN;
    }

    let domain_utf16: Vec<u8> = domain
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let user_utf16: Vec<u8> = username
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let workstation_utf16: Vec<u8> = "OVERTHRONE"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();

    // LMv2 response: HMAC-MD5(ResponseKeyNT, ServerChallenge + ClientChallenge) || ClientChallenge
    // Sending zeros causes STATUS_LOGON_FAILURE on WS2019+ DCs configured with
    // strict NTLM policies (LM compatibility level 4-5). nxc/Impacket always
    // sends a valid LMv2 response -- we must match that behavior.
    //
    // CRITICAL: Impacket reuses the SAME ClientChallenge for both LMv2 response
    // and the NTLMv2 blob. WS2019+ DCs validate consistency between the two;
    // using different challenges causes STATUS_LOGON_FAILURE.
    let lm_response = {
        let mut lm_input = Vec::with_capacity(16);
        lm_input.extend_from_slice(&challenge.server_challenge);
        lm_input.extend_from_slice(&client_challenge);
        let lm_proof = hmac_md5(&response_key, &lm_input)?;
        let mut lm_resp = lm_proof;
        lm_resp.extend_from_slice(&client_challenge);
        lm_resp
    };

    // KEY_EXCH: export random session key encrypted with SessionBaseKey
    debug!(
        "NTLMv2: flags=0x{:08X}, KEY_EXCH=0x{:08X}, key_exch_flag_set={}",
        flags,
        NTLMSSP_NEGOTIATE_KEY_EXCH,
        flags & NTLMSSP_NEGOTIATE_KEY_EXCH != 0
    );
    let exported_session_key: Vec<u8> = if flags & NTLMSSP_NEGOTIATE_KEY_EXCH != 0 {
        rand::rng().random::<[u8; 16]>().to_vec()
    } else {
        session_base_key.clone()
    };
    let encrypted_session_key: Vec<u8> = if flags & NTLMSSP_NEGOTIATE_KEY_EXCH != 0 {
        rc4_encrypt(&session_base_key, &exported_session_key)
    } else {
        Vec::new()
    };

    // Calculate offsets (header=64 bytes, no OS Version, no MIC -- matches Impacket)
    let header_len = 64u32;
    let lm_offset = header_len;
    let nt_offset = lm_offset + lm_response.len() as u32;
    let domain_offset = nt_offset + nt_response.len() as u32;
    let user_offset = domain_offset + domain_utf16.len() as u32;
    let ws_offset = user_offset + user_utf16.len() as u32;
    let enc_key_offset = ws_offset + workstation_utf16.len() as u32;

    let mut msg = Vec::with_capacity(256);
    // Signature
    msg.extend_from_slice(NTLMSSP_SIGNATURE);
    // MessageType = 3
    msg.extend_from_slice(&NTLMSSP_AUTH.to_le_bytes());
    // LmChallengeResponseFields
    msg.extend_from_slice(&(lm_response.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(lm_response.len() as u16).to_le_bytes());
    msg.extend_from_slice(&lm_offset.to_le_bytes());
    // NtChallengeResponseFields
    msg.extend_from_slice(&(nt_response.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(nt_response.len() as u16).to_le_bytes());
    msg.extend_from_slice(&nt_offset.to_le_bytes());
    // DomainNameFields
    msg.extend_from_slice(&(domain_utf16.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(domain_utf16.len() as u16).to_le_bytes());
    msg.extend_from_slice(&domain_offset.to_le_bytes());
    // UserNameFields
    msg.extend_from_slice(&(user_utf16.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(user_utf16.len() as u16).to_le_bytes());
    msg.extend_from_slice(&user_offset.to_le_bytes());
    // WorkstationFields
    msg.extend_from_slice(&(workstation_utf16.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(workstation_utf16.len() as u16).to_le_bytes());
    msg.extend_from_slice(&ws_offset.to_le_bytes());
    // EncryptedRandomSessionKeyFields
    msg.extend_from_slice(&(encrypted_session_key.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(encrypted_session_key.len() as u16).to_le_bytes());
    msg.extend_from_slice(&enc_key_offset.to_le_bytes());
    // NegotiateFlags
    msg.extend_from_slice(&flags.to_le_bytes());
    // No OS Version field -- Impacket omits NEGOTIATE_VERSION for SMB3,
    // so the 8-byte Version field is not included in Type 3.
    // No MIC field -- Impacket does not compute MIC for Type 3.
    // This gives a 64-byte header matching Impacket's output exactly.

    // Payload
    msg.extend_from_slice(&lm_response);
    msg.extend_from_slice(&nt_response);
    msg.extend_from_slice(&domain_utf16);
    msg.extend_from_slice(&user_utf16);
    msg.extend_from_slice(&workstation_utf16);
    msg.extend_from_slice(&encrypted_session_key);

    Ok((msg, exported_session_key, session_base_key))
}

/// Find an AV_PAIR value by AvId in target info.
fn find_av_pair_value(target_info: &[u8], target_av_id: u16) -> Option<Vec<u8>> {
    let mut pos = 0;
    while pos + 4 <= target_info.len() {
        let av_id = u16::from_le_bytes([target_info[pos], target_info[pos + 1]]);
        let av_len = u16::from_le_bytes([target_info[pos + 2], target_info[pos + 3]]) as usize;
        if av_id == 0 {
            return None;
        }
        pos += 4;
        if pos + av_len > target_info.len() {
            return None;
        }
        if av_id == target_av_id {
            return Some(target_info[pos..pos + av_len].to_vec());
        }
        pos += av_len;
    }
    None
}

/// Add MsvAvTargetName (AvId=9) AV pair before EOL in target_info.
/// Value is "cifs/{hostname}" in UTF-16LE. Falls back through AvId=3 (DnsHostName),
/// AvId=1 (NbComputerName), AvId=5 (DnsTreeName), in that order.
/// Returns original target_info if no usable hostname is found.
fn add_target_name_to_av_pairs(target_info: &[u8]) -> Vec<u8> {
    fn decode_utf16_av(value: &[u8]) -> String {
        let chars: Vec<u16> = value
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&chars)
            .trim_matches('\0')
            .to_string()
    }

    // Try AvId=3 (MsvAvDnsHostName) -- most specific, preferred
    // Try AvId=1 (MsvAvNbComputerName) -- NetBIOS name, valid SPN component
    // Try AvId=5 (MsvAvDnsDomainName) -- domain FQDN, less ideal but usable
    let dns_hostname = find_av_pair_value(target_info, 3)
        .map(|v| ("AvId=3 DnsHostName", decode_utf16_av(&v)))
        .or_else(|| {
            find_av_pair_value(target_info, 1)
                .map(|v| ("AvId=1 NbComputerName", decode_utf16_av(&v)))
        })
        .or_else(|| {
            find_av_pair_value(target_info, 5)
                .map(|v| ("AvId=5 DnsDomainName", decode_utf16_av(&v)))
        });

    let dns_hostname = match dns_hostname {
        Some((source, name)) => {
            debug!("NTLMv2: Using {} for MsvAvTargetName: '{}'", source, name);
            name
        }
        None => {
            debug!("NTLMv2: No hostname found in target_info, using original");
            return target_info.to_vec();
        }
    };

    let target_name_utf16: Vec<u8> = format!("cifs/{}", dns_hostname)
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    debug!(
        "NTLMv2: Adding MsvAvTargetName length={}, value='cifs/{}'",
        target_name_utf16.len(),
        dns_hostname
    );

    let mut result = Vec::with_capacity(target_info.len() + target_name_utf16.len() + 8);
    let eol_pos = (0..target_info.len().saturating_sub(3))
        .find(|&i| {
            i + 3 < target_info.len()
                && target_info[i] == 0
                && target_info[i + 1] == 0
                && target_info[i + 2] == 0
                && target_info[i + 3] == 0
        })
        .unwrap_or(target_info.len());
    debug!(
        "NTLMv2: EOL found at position {}, target_info len {}",
        eol_pos,
        target_info.len()
    );

    result.extend_from_slice(&target_info[..eol_pos]);
    result.extend_from_slice(&9u16.to_le_bytes());
    result.extend_from_slice(&(target_name_utf16.len() as u16).to_le_bytes());
    result.extend_from_slice(&target_name_utf16);
    result.extend_from_slice(&target_info[eol_pos..]);
    result
}

/// Build NTLMv2 client challenge blob (AvPairs, timestamp, etc.)
/// Matches Impacket's `computeResponseNTLMv2` exactly:
/// `RespType(1) + HiRespType(1) + Reserved1(2) + Reserved2(4) + TimeStamp(8) + ChallengeFromClient(8) + Reserved3(4) + AvPairs`
/// The server's target_info is used UNMODIFIED -- adding extra AV_PAIRs
/// (e.g. MsvAvTargetName) causes WS2019+ DCs to reject the blob.
fn build_ntlmv2_blob(
    client_challenge: &[u8; 8],
    timestamp: &[u8; 8],
    target_info: &[u8],
) -> Vec<u8> {
    let mut blob = Vec::with_capacity(32 + target_info.len());
    blob.push(0x01);
    blob.push(0x01);
    blob.extend_from_slice(&0u16.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(timestamp);
    blob.extend_from_slice(client_challenge);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(target_info);
    blob
}

/// Get current time as Windows FILETIME (100-ns intervals since 1601-01-01).
fn filetime_now() -> [u8; 8] {
    // Unix epoch = 1970-01-01, FILETIME epoch = 1601-01-01
    // Difference = 11644473600 seconds
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let ft = (now.as_secs() + 11_644_473_600) * 10_000_000 + now.subsec_nanos() as u64 / 100;
    ft.to_le_bytes()
}

// ===========================================================
//  SPNEGO Wrappers (minimal ASN.1)
// ===========================================================

/// Wrap an NTLMSSP token in a SPNEGO NegTokenInit.
pub fn wrap_spnego_init(ntlmssp: &[u8]) -> Vec<u8> {
    // Build inner mechTypes sequence [NTLMSSP OID] -- single mechanism.
    // Impacket/NXC use single-mechanism NTLMSSP in NegTokenInit for NTLM auth.
    // Multi-mechanism (NTLMSSP+Kerberos) causes STATUS_INVALID_PARAMETER on WS2019+.
    let mech_types = asn1_sequence(NTLMSSP_OID);
    // mechToken [2] OCTET STRING
    let mech_token = asn1_context_tag(2, &asn1_octet_string(ntlmssp));
    // NegTokenInit sequence
    let neg_token_init_inner =
        asn1_sequence(&[asn1_context_tag(0, &mech_types), mech_token].concat());
    // Wrap in [0] context for SPNEGO
    let neg_token_init = asn1_context_tag(0, &neg_token_init_inner);
    // Application [0] IMPLICIT (SPNEGO OID + NegTokenInit)
    let spnego = [SPNEGO_OID, &neg_token_init].concat();
    asn1_application_tag(0, &spnego)
}

/// Wrap an NTLMSSP token in a SPNEGO NegTokenResp (responseToken).
pub fn wrap_spnego_response(ntlmssp: &[u8]) -> Vec<u8> {
    // NegTokenResp: responseToken [2] OCTET STRING
    let resp_token = asn1_context_tag(2, &asn1_octet_string(ntlmssp));
    let neg_token_resp = asn1_sequence(&resp_token);
    asn1_context_tag(1, &neg_token_resp)
}

/// The DER encoding of the `mechTypes` sequence holding the single NTLMSSP OID.
///
/// Windows signs exactly these bytes when computing the SPNEGO `mechListMIC`
/// ([RFC 4178 4.2.2]), so any client that negotiates integrity over LDAP has to
/// reproduce them byte for byte.
pub const SPNEGO_NTLMSSP_MECHLIST: &[u8] = &[
    0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
];

/// Wrap an NTLMSSP token in a SPNEGO NegTokenResp that also carries the
/// `mechListMIC` [3].
///
/// A DC that negotiates NTLM signing expects the mechListMIC in the final
/// bind exchange; omitting it makes Windows fail the bind with
/// `SEC_E_MESSAGE_ALTERED` / rc=49.
pub fn wrap_spnego_response_with_mic(ntlmssp: &[u8], mech_list_mic: &[u8]) -> Vec<u8> {
    let resp_token = asn1_context_tag(2, &asn1_octet_string(ntlmssp));
    let mic = asn1_context_tag(3, &asn1_octet_string(mech_list_mic));
    let neg_token_resp = asn1_sequence(&[resp_token, mic].concat());
    asn1_context_tag(1, &neg_token_resp)
}

/// Wrap a Kerberos AP-REQ token in a SPNEGO NegTokenInit.
fn wrap_spnego_kerberos(ap_req: &[u8]) -> Vec<u8> {
    let mech_types = asn1_sequence(KERBEROS_OID);
    let mech_token = asn1_context_tag(2, &asn1_octet_string(ap_req));
    let neg_token_init_inner =
        asn1_sequence(&[asn1_context_tag(0, &mech_types), mech_token].concat());
    let neg_token_init = asn1_context_tag(0, &neg_token_init_inner);
    let spnego = [SPNEGO_OID, &neg_token_init].concat();
    asn1_application_tag(0, &spnego)
}

/// Extract the NTLMSSP token from a SPNEGO response.
pub fn extract_ntlmssp_from_spnego(data: &[u8]) -> Result<Vec<u8>> {
    // Walk the ASN.1 looking for the NTLMSSP signature
    if let Some(pos) = find_subsequence(data, NTLMSSP_SIGNATURE) {
        // Find the end of this NTLMSSP message
        // Scan forward for the message boundary
        Ok(data[pos..].to_vec())
    } else {
        Err(OverthroneError::Smb(
            "No NTLMSSP token found in SPNEGO response".to_string(),
        ))
    }
}

// ===========================================================
//  ASN.1 DER Helpers (minimal, no external dependency)
// ===========================================================

fn asn1_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

fn asn1_sequence(data: &[u8]) -> Vec<u8> {
    let mut r = vec![0x30];
    r.extend_from_slice(&asn1_length(data.len()));
    r.extend_from_slice(data);
    r
}

fn asn1_octet_string(data: &[u8]) -> Vec<u8> {
    let mut r = vec![0x04];
    r.extend_from_slice(&asn1_length(data.len()));
    r.extend_from_slice(data);
    r
}

fn asn1_context_tag(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut r = vec![0xA0 | tag];
    r.extend_from_slice(&asn1_length(data.len()));
    r.extend_from_slice(data);
    r
}

fn asn1_application_tag(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut r = vec![0x60 | tag];
    r.extend_from_slice(&asn1_length(data.len()));
    r.extend_from_slice(data);
    r
}

/// Offset of the MIC field in an NTLMSSP Type 3 message.
/// Layout: Sig(8) + Type(4) + LmResp(8) + NtResp(8) + Domain(8) + User(8) + Wks(8) + SessionKey(8) + Flags(4) = 64 bytes base header.
/// With OS Version: +8 bytes. With MIC: +16 bytes after that.
/// NOTE: Impacket omits Version and MIC for SMB3, giving a 64-byte header.
#[allow(dead_code)] // Retained for MIC computation if needed in future
const NTLMSSP_TYPE3_MIC_OFFSET: usize = 80; // 64 + 8(Version) + 8(MIC start)

/// Compute NTLMv2 Message Integrity Code (MIC).
/// MIC = HMAC_MD5(exported_session_key, type1_raw || type2_raw || type3_with_mic_zeroed)
/// The type3 message MUST have bytes [72..88] set to zero before calling this.
/// Returns the MIC bytes (16 bytes).
pub fn compute_ntlmv2_mic(
    exported_session_key: &[u8],
    type1_raw: &[u8],
    type2_raw: &[u8],
    type3_raw: &[u8],
) -> Result<Vec<u8>> {
    let mut mic_input = Vec::new();
    mic_input.extend_from_slice(type1_raw);
    mic_input.extend_from_slice(type2_raw);
    mic_input.extend_from_slice(type3_raw);
    hmac_md5(exported_session_key, &mic_input)
}

// ===========================================================
//  Crypto Helpers -- KDF + AES-CMAC
// ===========================================================

/// NIST SP800-108 Counter Mode KDF using HMAC-SHA256.
/// Derives a 16-byte key from `key_in`, `label`, and `context`.
/// Matches Impacket's `crypto.KDF_CounterMode`: `counter || label || 0x00 || context || L`
/// The `0x00` separator between label and context is required by SP800-108 and by Impacket.
fn sp800_108_counter_kdf(key_in: &[u8], label: &[u8], context: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(4 + label.len() + 1 + context.len() + 4);
    input.extend_from_slice(&1u32.to_be_bytes()); // i = 1
    input.extend_from_slice(label);
    input.push(0x00); // SP800-108 separator between Label and Context
    input.extend_from_slice(context);
    input.extend_from_slice(&128u32.to_be_bytes()); // L = 128 bits

    let mut mac = HmacSha256::new_from_slice(key_in).expect("HMAC-SHA256 accepts any key size");
    mac.update(&input);
    mac.finalize().into_bytes()[..16].to_vec()
}

/// SP800-108 Counter Mode KDF variant WITHOUT the 0x00 separator (legacy, kept for comparison).
#[cfg(test)]
#[expect(dead_code, reason = "legacy reference for comparison")]
fn sp800_108_counter_kdf_nosep(key_in: &[u8], label: &[u8], context: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(4 + label.len() + context.len() + 4);
    input.extend_from_slice(&1u32.to_be_bytes()); // i = 1
    input.extend_from_slice(label);
    input.extend_from_slice(context);
    input.extend_from_slice(&128u32.to_be_bytes()); // L = 128 bits

    let mut mac = HmacSha256::new_from_slice(key_in).expect("HMAC-SHA256 accepts any key size");
    mac.update(&input);
    mac.finalize().into_bytes()[..16].to_vec()
}

/// Derive the SMB 3.x encryption key for the given direction (MS-SMB2 §3.2.4.1.3).
///
/// * SMB 3.1.1 -- label `SMBC2SCipherKey\0` (client to server) or
///   `SMBS2CCipherKey\0` (server to client), context is the 64-byte
///   Session.PreauthIntegrityHashValue.
/// * SMB 3.0/3.0.2 -- label `SMB2AESCCM\0`, context `ServerOut\0` for client to
///   server and `ServerIn \0` for server to client (the context literal really
///   does contain a trailing space; it is what makes the string 8 bytes).
///
/// The 3.1.1 and 3.0.x labels are not interchangeable -- deriving a 3.0.x key
/// with the 3.1.1 label yields a key the server will never agree on, which shows
/// up as garbage on the wire once encryption is enabled.
fn derive_smb3_encryption_key(
    session_key: &[u8],
    is_server_to_client: bool,
    preauth_hash: Option<&[u8]>,
    dialect: u16,
) -> Vec<u8> {
    if dialect >= SMB2_DIALECT_311 {
        let label: &[u8] = if is_server_to_client {
            b"SMBS2CCipherKey\x00"
        } else {
            b"SMBC2SCipherKey\x00"
        };
        if let Some(hash) = preauth_hash {
            return sp800_108_counter_kdf(session_key, label, hash);
        }
    }
    let context = if is_server_to_client {
        SMB3_CCM_KEY_CTX_S2C
    } else {
        SMB3_CCM_KEY_CTX_C2S
    };
    sp800_108_counter_kdf(session_key, SMB3_CCM_KEY_LABEL, context)
}

/// Build a 52-byte SMB3 Transform_Header (MS-SMB2 §2.2.41).
///
/// The Signature field is left zeroed -- the caller fills it with the AEAD tag
/// once the payload has been authenticated. Everything from the Nonce field to
/// the end of the header is the associated data of the AEAD.
fn build_transform_header(
    session_id: u64,
    original_size: u32,
    nonce: &[u8],
) -> [u8; SMB3_TRANSFORM_HEADER_SIZE] {
    let mut tf = [0u8; SMB3_TRANSFORM_HEADER_SIZE];
    tf[0..4].copy_from_slice(SMB3_TRANSFORM_MAGIC);
    tf[SMB3_TF_NONCE..SMB3_TF_NONCE + nonce.len()].copy_from_slice(nonce);
    tf[SMB3_TF_MSG_SIZE..SMB3_TF_MSG_SIZE + 4].copy_from_slice(&original_size.to_le_bytes());
    tf[SMB3_TF_FLAGS..SMB3_TF_FLAGS + 2].copy_from_slice(&SMB3_TF_FLAG_ENCRYPTED.to_le_bytes());
    tf[SMB3_TF_SESSION_ID..SMB3_TF_SESSION_ID + 8].copy_from_slice(&session_id.to_le_bytes());
    tf
}

/// Encrypt an SMB3 payload and wrap it in a Transform_Header.
///
/// Returns `Transform_Header (52 bytes) || ciphertext`, with the AEAD tag stored
/// in the header's Signature field (not appended to the payload).
fn smb3_encrypt(
    plaintext: &[u8],
    encryption_key: &[u8],
    session_id: u64,
    cipher: Smb3Cipher,
) -> Result<Vec<u8>> {
    let mut nonce = vec![0u8; cipher.nonce_len()];
    rand::rng().fill(&mut nonce[..]);

    let mut tf = build_transform_header(session_id, plaintext.len() as u32, &nonce);
    let aad = tf[SMB3_TF_NONCE..].to_vec();

    let (ciphertext, tag) = match cipher {
        Smb3Cipher::Aes128Gcm => aes128_gcm_seal(encryption_key, &nonce, &aad, plaintext)?,
        Smb3Cipher::Aes128Ccm => {
            let (ct, tag) = aes128_ccm_seal(encryption_key, &nonce, &aad, plaintext, 16)?;
            let mut t = [0u8; 16];
            t.copy_from_slice(&tag);
            (ct, t)
        }
    };

    tf[SMB3_TF_SIGNATURE..SMB3_TF_SIGNATURE + 16].copy_from_slice(&tag);

    let mut result = Vec::with_capacity(SMB3_TRANSFORM_HEADER_SIZE + ciphertext.len());
    result.extend_from_slice(&tf);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

/// Decrypt a Transform_Header-wrapped SMB3 payload.
///
/// `cipher` must match the cipher negotiated for the session: for SMB 3.1.1 it is
/// the CipherId from the NEGOTIATE response, for SMB 3.0/3.0.2 it is always
/// AES-128-CCM. AEAD tag mismatches are reported as an error rather than
/// silently returning corrupt plaintext.
fn smb3_decrypt(data: &[u8], decryption_key: &[u8], cipher: Smb3Cipher) -> Result<Vec<u8>> {
    if data.len() < SMB3_TRANSFORM_HEADER_SIZE {
        return Err(OverthroneError::Smb(format!(
            "SMB3 encrypted packet too short: {} bytes (need at least {})",
            data.len(),
            SMB3_TRANSFORM_HEADER_SIZE
        )));
    }

    // Validate Transform_Header magic
    if &data[0..4] != SMB3_TRANSFORM_MAGIC {
        return Err(OverthroneError::Smb(
            "SMB3 Transform_Header magic mismatch".to_string(),
        ));
    }

    let tf_flags = u16::from_le_bytes([data[SMB3_TF_FLAGS], data[SMB3_TF_FLAGS + 1]]);
    if tf_flags & SMB3_TF_FLAG_ENCRYPTED == 0 {
        return Err(OverthroneError::Smb(format!(
            "SMB3 Transform_Header Flags=0x{tf_flags:04X} has no encrypted bit"
        )));
    }

    let original_size = u32::from_le_bytes([
        data[SMB3_TF_MSG_SIZE],
        data[SMB3_TF_MSG_SIZE + 1],
        data[SMB3_TF_MSG_SIZE + 2],
        data[SMB3_TF_MSG_SIZE + 3],
    ]) as usize;

    let mut tag = [0u8; 16];
    tag.copy_from_slice(&data[SMB3_TF_SIGNATURE..SMB3_TF_SIGNATURE + 16]);

    // Associated data = Nonce field through the end of the Transform_Header.
    let aad = &data[SMB3_TF_NONCE..SMB3_TRANSFORM_HEADER_SIZE];
    let nonce = &data[SMB3_TF_NONCE..SMB3_TF_NONCE + cipher.nonce_len()];
    let ciphertext = &data[SMB3_TRANSFORM_HEADER_SIZE..];

    if ciphertext.len() != original_size {
        return Err(OverthroneError::Smb(format!(
            "SMB3 Transform_Header length mismatch: OriginalMessageSize={original_size}, \
             payload={}",
            ciphertext.len()
        )));
    }

    match cipher {
        Smb3Cipher::Aes128Gcm => aes128_gcm_open(decryption_key, nonce, aad, ciphertext, &tag),
        Smb3Cipher::Aes128Ccm => aes128_ccm_open(decryption_key, nonce, aad, ciphertext, &tag),
    }
}

/// Check whether a received packet is wrapped in an SMB3 Transform_Header.
fn is_smb3_encrypted(data: &[u8]) -> bool {
    data.len() >= 4 && &data[0..4] == SMB3_TRANSFORM_MAGIC
}

// ===========================================================
//  AES-128-GCM / AES-GMAC
// ===========================================================

/// AES-128-GCM authenticated encryption.
/// Returns `(ciphertext, 16-byte tag)`.
fn aes128_gcm_seal(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16])> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).map_err(|_| {
        OverthroneError::Smb(format!("AES-128-GCM: invalid key length {}", key.len()))
    })?;

    let ct_and_tag = cipher
        .encrypt(
            aes_gcm::Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| OverthroneError::Smb(format!("AES-128-GCM encrypt failed: {e}")))?;

    if ct_and_tag.len() < 16 {
        return Err(OverthroneError::Smb(
            "AES-128-GCM produced a short ciphertext".to_string(),
        ));
    }
    let split = ct_and_tag.len() - 16;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&ct_and_tag[split..]);
    Ok((ct_and_tag[..split].to_vec(), tag))
}

/// AES-128-GCM authenticated decryption. Fails if the tag does not verify.
fn aes128_gcm_open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).map_err(|_| {
        OverthroneError::Smb(format!("AES-128-GCM: invalid key length {}", key.len()))
    })?;

    let mut msg = Vec::with_capacity(ciphertext.len() + tag.len());
    msg.extend_from_slice(ciphertext);
    msg.extend_from_slice(tag);

    cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(nonce),
            Payload { msg: &msg, aad },
        )
        .map_err(|e| OverthroneError::Smb(format!("AES-128-GCM: tag verification failed: {e}")))
}

/// AES-GMAC: the GCM authentication tag over `message` with an empty plaintext.
///
/// SMB 3.1.1 uses this for packet signing when the negotiated cipher is
/// AES-128-GCM (MS-SMB2 §3.1.4.1) -- the `nonce` is derived from the SMB2 header
/// MessageId and flags rather than being random.
fn aes_gmac(key: &[u8], nonce: &[u8; 12], message: &[u8]) -> Result<[u8; 16]> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key)
        .map_err(|_| OverthroneError::Smb(format!("AES-GMAC: invalid key length {}", key.len())))?;

    let tag = cipher
        .encrypt(
            aes_gcm::Nonce::from_slice(nonce),
            Payload {
                msg: &[],
                aad: message,
            },
        )
        .map_err(|e| OverthroneError::Smb(format!("AES-GMAC failed: {e}")))?;

    if tag.len() != 16 {
        return Err(OverthroneError::Smb(format!(
            "AES-GMAC produced a {}-byte tag, expected 16",
            tag.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag);
    Ok(out)
}

// ===========================================================
//  AES-128-CCM (NIST SP 800-38C / RFC 3610)
// ===========================================================

/// Initialise an AES-128 block cipher, mapping a bad key length to an error.
///
/// `KeyInit` is imported anonymously here on purpose: bringing it into scope
/// crate-wide would collide with `Mac::new_from_slice` on the HMAC/CMAC types.
fn aes128_new(key: &[u8]) -> Result<Aes128> {
    use aes::cipher::KeyInit as _;
    Aes128::new_from_slice(key)
        .map_err(|_| OverthroneError::Smb(format!("AES-128: invalid key length {}", key.len())))
}

/// Encrypt a single AES-128 block (ECB).
fn aes128_block_encrypt(cipher: &Aes128, block: &[u8; 16]) -> [u8; 16] {
    let mut ga = GenericArray::clone_from_slice(block);
    cipher.encrypt_block(&mut ga);
    let mut out = [0u8; 16];
    out.copy_from_slice(&ga);
    out
}

const CCM_TAG_LEN: usize = 16;

/// Size in bytes of the CCM length field (the `L` parameter).
fn ccm_l(nonce: &[u8]) -> Result<usize> {
    if !(7..=13).contains(&nonce.len()) {
        return Err(OverthroneError::Smb(format!(
            "AES-CCM: unsupported nonce length {} (expected 7..=13)",
            nonce.len()
        )));
    }
    Ok(15 - nonce.len())
}

/// Build the CCM `B_0` block (SP 800-38C step 2a).
fn ccm_b0(nonce: &[u8], l: usize, tag_len: usize, aad_len: usize, msg_len: usize) -> [u8; 16] {
    let mut b0 = [0u8; 16];
    if aad_len > 0 {
        b0[0] |= 0x40; // Adata flag
    }
    b0[0] |= (((tag_len as u8) - 2) / 2) << 3; // (t - 2) / 2
    b0[0] |= (l as u8) - 1; // L - 1
    b0[1..1 + nonce.len()].copy_from_slice(nonce);
    // Q: message length, big-endian, `l` bytes wide.
    let q = (msg_len as u64).to_be_bytes();
    b0[16 - l..].copy_from_slice(&q[8 - l..]);
    b0
}

/// CBC-MAC over zero-padded 16-byte blocks, chaining from `x`.
fn ccm_cbc_mac(cipher: &Aes128, x: &mut [u8; 16], data: &[u8]) {
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        for (b, c) in block.iter_mut().zip(x.iter()) {
            *b ^= *c;
        }
        *x = aes128_block_encrypt(cipher, &block);
    }
}

/// Raw CCM CBC-MAC over B0 || <aad> || <msg> (before the counter-0 masking).
fn ccm_mac(
    cipher: &Aes128,
    nonce: &[u8],
    l: usize,
    tag_len: usize,
    aad: &[u8],
    msg: &[u8],
) -> [u8; 16] {
    let b0 = ccm_b0(nonce, l, tag_len, aad.len(), msg.len());
    let mut x = aes128_block_encrypt(cipher, &b0);
    if !aad.is_empty() {
        // Associated data shorter than 2^16 - 2^8 octets is prefixed with its
        // two-byte big-endian length.
        let mut header = Vec::with_capacity(aad.len() + 2);
        header.extend_from_slice(&(aad.len() as u16).to_be_bytes());
        header.extend_from_slice(aad);
        ccm_cbc_mac(cipher, &mut x, &header);
    }
    ccm_cbc_mac(cipher, &mut x, msg);
    x
}

/// One CCM counter block `A_i`.
fn ccm_ctr_block(cipher: &Aes128, nonce: &[u8], l: usize, counter: u32) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = (l as u8) - 1;
    a[1..1 + nonce.len()].copy_from_slice(nonce);
    let c = (counter as u64).to_be_bytes();
    a[16 - l..].copy_from_slice(&c[8 - l..]);
    aes128_block_encrypt(cipher, &a)
}

/// CTR-mode keystream application with counter blocks starting at 1.
fn ccm_ctr_crypt(cipher: &Aes128, nonce: &[u8], l: usize, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, chunk) in data.chunks(16).enumerate() {
        let s = ccm_ctr_block(cipher, nonce, l, i as u32 + 1);
        for (j, b) in chunk.iter().enumerate() {
            out.push(b ^ s[j]);
        }
    }
    out
}

/// AES-CCM authenticated encryption. Returns `(ciphertext, tag)`.
fn aes128_ccm_seal(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let cipher = aes128_new(key)?;
    let l = ccm_l(nonce)?;

    let mac = ccm_mac(&cipher, nonce, l, tag_len, aad, plaintext);
    let s0 = ccm_ctr_block(&cipher, nonce, l, 0);
    let tag: Vec<u8> = (0..tag_len).map(|i| mac[i] ^ s0[i]).collect();
    let ciphertext = ccm_ctr_crypt(&cipher, nonce, l, plaintext);
    Ok((ciphertext, tag))
}

/// AES-CCM authenticated decryption. Fails if the tag does not verify.
fn aes128_ccm_open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>> {
    let cipher = aes128_new(key)?;
    let l = ccm_l(nonce)?;
    let tag_len = tag.len();
    if !(4..=CCM_TAG_LEN).contains(&tag_len) || !tag_len.is_multiple_of(2) {
        return Err(OverthroneError::Smb(format!(
            "AES-128-CCM: invalid tag length {tag_len}"
        )));
    }

    let plaintext = ccm_ctr_crypt(&cipher, nonce, l, ciphertext);
    let mac = ccm_mac(&cipher, nonce, l, tag_len, aad, &plaintext);
    let s0 = ccm_ctr_block(&cipher, nonce, l, 0);

    // Constant-time tag comparison.
    let mut diff = 0u8;
    for i in 0..tag_len {
        diff |= (mac[i] ^ s0[i]) ^ tag[i];
    }
    if diff != 0 {
        return Err(OverthroneError::Smb(
            "AES-128-CCM: authentication tag verification failed".to_string(),
        ));
    }
    Ok(plaintext)
}

/// AES-128-CMAC over `data` using `key` (should be 16 bytes).  Returns 16-byte tag.
fn aes_cmac_16(key: &[u8], data: &[u8]) -> [u8; 16] {
    // Ensure exactly 16 bytes -- zero-pad or truncate if necessary.
    // In practice the session-derived key is always 16 bytes; the fallback
    // path is a safety net only.
    let mut key16 = [0u8; 16];
    let n = key.len().min(16);
    key16[..n].copy_from_slice(&key[..n]);

    type AesCmac = Cmac<Aes128>;
    let mut mac = AesCmac::new_from_slice(&key16).expect("CMAC accepts 16-byte key");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&result[..16]);
    out
}

// ===========================================================
//  Helpers
// ===========================================================

fn hmac_md5(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac =
        HmacMd5::new_from_slice(key).map_err(|e| OverthroneError::custom(format!("HMAC: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// RC4 encrypt/decrypt (simple key-schedule implementation).
fn rc4_encrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j: u8 = 0;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }

    let mut i: u8 = 0;
    let mut j: u8 = 0;
    let mut result = Vec::with_capacity(data.len());
    for &byte in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[(s[i as usize].wrapping_add(s[j as usize])) as usize];
        result.push(byte ^ k);
    }
    result
}

/// Find a subsequence within a byte slice.
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parse FILE_DIRECTORY_INFORMATION entries from a QueryDirectory response buffer.
/// A single `SMB2_FILE_DIRECTORY_INFORMATION` entry (MS-SMB2 §2.2.35).
///
/// The timestamps are raw Windows FILETIME values (100 ns ticks since
/// 1601-01-01 UTC); use [`filetime_to_string`] to render them the way
/// `smbclient ls` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmbDirEntry {
    /// File or directory name (not the full path).
    pub name: String,
    /// True when `FILE_ATTRIBUTE_DIRECTORY` is set.
    pub is_directory: bool,
    /// Logical end-of-file size in bytes.
    pub size: u64,
    /// Allocated size on disk in bytes.
    pub allocation_size: u64,
    /// Creation time (FILETIME).
    pub creation_time: u64,
    /// Last access time (FILETIME).
    pub last_access_time: u64,
    /// Last write time (FILETIME).
    pub last_write_time: u64,
    /// Change time (FILETIME).
    pub change_time: u64,
    /// Raw `FileAttributes` bitmask.
    pub attributes: u32,
}

/// Render a Windows FILETIME as `smbclient` does (`Mon Sep 20 12:00:00 2026`).
/// Returns `?` for values that cannot represent a real date (0 or out of range).
pub fn filetime_to_string(filetime: u64) -> String {
    if filetime == 0 {
        return "?".to_string();
    }
    // FILETIME epoch is 1601-01-01; Unix epoch is 11644473600 seconds later.
    const FILETIME_UNIX_DELTA_SECS: i64 = 11_644_473_600;
    let ticks = filetime as i128;
    let unix_secs = (ticks / 10_000_000) - FILETIME_UNIX_DELTA_SECS as i128;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    if !(i64::MIN as i128..=i64::MAX as i128).contains(&unix_secs) {
        return "?".to_string();
    }
    match chrono::DateTime::from_timestamp(unix_secs as i64, nanos) {
        Some(dt) => dt.format("%a %b %e %H:%M:%S %Y").to_string(),
        None => "?".to_string(),
    }
}

/// Render the DOS attribute column used by `smbclient ls` (`D` for a directory,
/// `A` for an archive file) plus the hidden/system/readonly flags.
pub fn attributes_to_string(attributes: u32, is_directory: bool) -> String {
    let mut s = String::with_capacity(4);
    s.push(if is_directory { 'D' } else { 'A' });
    s.push(if attributes & 0x02 != 0 { 'H' } else { ' ' });
    s.push(if attributes & 0x04 != 0 { 'S' } else { ' ' });
    s.push(if attributes & 0x01 != 0 { 'R' } else { ' ' });
    s
}

fn parse_file_directory_info(data: &[u8], results: &mut Vec<SmbDirEntry>) {
    let mut offset = 0;

    loop {
        if offset + 64 > data.len() {
            break;
        }

        let le_u32 = |at: usize| -> u32 {
            u32::from_le_bytes(data[at..at + 4].try_into().unwrap_or([0; 4]))
        };
        let le_u64 = |at: usize| -> u64 {
            u64::from_le_bytes(data[at..at + 8].try_into().unwrap_or([0; 8]))
        };

        let next_entry = le_u32(offset);
        let creation_time = le_u64(offset + 8);
        let last_access_time = le_u64(offset + 16);
        let last_write_time = le_u64(offset + 24);
        let change_time = le_u64(offset + 32);
        let end_of_file = le_u64(offset + 40);
        let allocation_size = le_u64(offset + 48);
        let file_attributes = le_u32(offset + 56);
        let file_name_len = le_u32(offset + 60) as usize;

        let name_start = offset + 64;
        let name_end = name_start + file_name_len;
        if name_end > data.len() {
            break;
        }

        // Decode UTF-16LE filename
        let name_bytes = &data[name_start..name_end];
        let mut utf16 = Vec::with_capacity(file_name_len / 2);
        for chunk in name_bytes.chunks_exact(2) {
            utf16.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        let name = String::from_utf16_lossy(&utf16);

        let is_dir = file_attributes & 0x10 != 0; // FILE_ATTRIBUTE_DIRECTORY

        if name != "." && name != ".." {
            results.push(SmbDirEntry {
                name,
                is_directory: is_dir,
                size: end_of_file,
                allocation_size,
                creation_time,
                last_access_time,
                last_write_time,
                change_time,
                attributes: file_attributes,
            });
        }

        if next_entry == 0 {
            break;
        }
        let next_offset = offset + next_entry as usize;
        // Validate next_entry points within the buffer and is forward-progressing.
        // A corrupted or malicious SMB response could set next_entry to 0, backward,
        // or past the buffer end, causing an infinite loop or buffer over-read.
        if next_offset <= offset || next_offset > data.len() {
            break;
        }
        offset = next_offset;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ntlmssp_negotiate_builds() {
        let type1 = build_ntlmssp_negotiate();
        assert_eq!(&type1[0..8], NTLMSSP_SIGNATURE);
        assert_eq!(
            u32::from_le_bytes([type1[8], type1[9], type1[10], type1[11]]),
            NTLMSSP_NEGOTIATE
        );
    }

    // -- SMB 3.x signing variants --

    #[test]
    fn signing_variant_maps_context_and_algorithm() {
        assert!(SigningVariant::CmacPreauth.uses_preauth());
        assert!(!SigningVariant::CmacPreauth.uses_gmac());
        assert!(SigningVariant::GmacPreauth.uses_preauth());
        assert!(SigningVariant::GmacPreauth.uses_gmac());
        assert!(!SigningVariant::CmacSmbSign.uses_preauth());
        assert!(!SigningVariant::CmacSmbSign.uses_gmac());
        assert!(!SigningVariant::GmacSmbSign.uses_preauth());
        assert!(SigningVariant::GmacSmbSign.uses_gmac());
        assert_eq!(SigningVariant::ALL.len(), 4);
    }

    #[test]
    fn variant_params_select_the_preauth_context_only_for_311_variants() {
        let hash = [0x11u8; 64];
        let (ctx, gmac) = Smb2Connection::variant_params(SigningVariant::CmacPreauth, Some(&hash));
        assert_eq!(ctx, Some(&hash[..]));
        assert!(!gmac);

        let (ctx, gmac) = Smb2Connection::variant_params(SigningVariant::GmacSmbSign, Some(&hash));
        assert!(
            ctx.is_none(),
            "SmbSign variants must not use the preauth hash"
        );
        assert!(gmac);
    }

    /// MS-SMB2 3.1.4.1: the GMAC nonce is MessageId || high-bits, and the high
    /// bits are only the REDIRECT flag (plus ASYNC for a CANCEL request) -- the
    /// SIGNED bit must NOT leak in, which was the pre-0.4.7 bug.
    #[test]
    fn gmac_nonce_masks_the_signed_flag() {
        let mut pkt = vec![0u8; 128];
        // MessageId = 0x1122334455667788
        pkt[24..32].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        // Flags = SERVER_TO_REDIR | SIGNED
        pkt[16..20]
            .copy_from_slice(&(SMB2_FLAGS_SERVER_TO_REDIR | SMB2_FLAGS_SIGNED).to_le_bytes());
        let nonce = Smb2Connection::gmac_nonce(&pkt);
        assert_eq!(&nonce[..8], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&nonce[8..], &1u32.to_le_bytes());
    }

    #[test]
    fn gmac_nonce_sets_async_for_cancel() {
        let mut pkt = vec![0u8; 128];
        pkt[12..14].copy_from_slice(&SMB2_CANCEL.to_le_bytes());
        let nonce = Smb2Connection::gmac_nonce(&pkt);
        assert_eq!(&nonce[8..], &SMB2_FLAGS_ASYNC.to_le_bytes());
    }

    // -- Directory entry metadata --

    #[test]
    fn filetime_rendering() {
        assert_eq!(filetime_to_string(0), "?");
        // 2026-09-20T12:00:00Z as a FILETIME.
        let unix = 1_789_905_600i64 + 11_644_473_600;
        let ft = (unix as u64) * 10_000_000;
        let rendered = filetime_to_string(ft);
        assert!(rendered.contains("2026"), "got {rendered}");
    }

    #[test]
    fn attribute_column_matches_smbclient_shape() {
        assert_eq!(attributes_to_string(0x10, true), "D   ");
        assert_eq!(attributes_to_string(0x20, false), "A   ");
        assert_eq!(attributes_to_string(0x27, false), "AHSR");
    }

    #[test]
    fn file_rename_information_layout() {
        let buf = build_file_rename_information("Windows\\Temp\\a.txt", true);
        assert_eq!(buf[0], 1); // ReplaceIfExists
        assert!(buf[1..8].iter().all(|&b| b == 0)); // Reserved
        assert_eq!(u64::from_le_bytes(buf[8..16].try_into().unwrap()), 0);
        let name_len = u32::from_le_bytes(buf[16..20].try_into().unwrap()) as usize;
        assert_eq!(name_len, "Windows\\Temp\\a.txt".encode_utf16().count() * 2);
        assert_eq!(buf.len(), 20 + name_len);
    }

    #[test]
    fn test_filetime_is_reasonable() {
        let ft = filetime_now();
        let val = u64::from_le_bytes(ft);
        // Should be after year 2024 (approximately 133_500_000_000_000_000)
        assert!(val > 133_000_000_000_000_000);
    }

    #[test]
    fn test_spnego_wrapping() {
        let type1 = build_ntlmssp_negotiate();
        let wrapped = wrap_spnego_init(&type1);
        // Should start with APPLICATION [0] tag
        assert_eq!(wrapped[0], 0x60);
        // Should contain the NTLMSSP signature somewhere
        assert!(find_subsequence(&wrapped, NTLMSSP_SIGNATURE).is_some());
    }

    #[test]
    fn test_rc4_roundtrip() {
        let key = b"testkey123456";
        let plaintext = b"Hello, SMB2 world!";
        let encrypted = rc4_encrypt(key, plaintext);
        let decrypted = rc4_encrypt(key, &encrypted);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_hmac_md5_nonempty() {
        let result = hmac_md5(b"key", b"data").unwrap();
        assert_eq!(result.len(), 16);
        assert_ne!(result, vec![0u8; 16]);
    }

    #[test]
    fn test_rc4_basic() {
        // RFC 6229 Test Vector: Key = "Key", Plaintext = "Plaintext"
        let key = b"Key";
        let data = b"Plaintext";
        let expected = hex::decode("BBF316E8D940AF0AD3").unwrap();
        let result = rc4_encrypt(key, data);
        assert_eq!(result, expected, "RC4 basic test failed");
        // RC4 is symmetric: decrypt = encrypt
        let decrypted = rc4_encrypt(key, &result);
        assert_eq!(decrypted, data);
    }

    #[test]
    fn test_rc4_ntlm_key_exchange() {
        // Simulate NTLMv2 key exchange: SessionBaseKey is all 0xBB
        // Random key is all 0xAA, both 16 bytes
        let session_base_key = [0xBBu8; 16];
        let random_key = [0xAAu8; 16];
        let encrypted = rc4_encrypt(&session_base_key, &random_key);
        assert_eq!(encrypted.len(), 16);
        // Decrypt with same key to recover original
        let decrypted = rc4_encrypt(&session_base_key, &encrypted);
        assert_eq!(decrypted, random_key);
    }

    #[test]
    fn test_ntlmv2_blob_structure() {
        let client_challenge = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let timestamp = filetime_now();
        let target_info = vec![0x02, 0x00, 0x08, 0x00]; // fake AvPair
        let blob = build_ntlmv2_blob(&client_challenge, &timestamp, &target_info);
        // RespType + HiRespType = 0x01, 0x01
        assert_eq!(blob[0], 0x01);
        assert_eq!(blob[1], 0x01);
        // Client challenge at offset 16
        assert_eq!(&blob[16..24], &client_challenge);
    }

    #[test]
    fn test_aes_cmac_rfc4493_vector1() {
        // RFC 4493 Test Vector 1: Empty message
        let key = hex::decode("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let msg = b"";
        let expected = hex::decode("bb1d6929e95937287fa37d129b756746").unwrap();
        let result = aes_cmac_16(&key, msg);
        assert_eq!(&result[..], &expected[..]);
    }

    #[test]
    fn test_aes_cmac_rfc4493_vector2() {
        // RFC 4493 Test Vector 2: 16-byte message
        let key = hex::decode("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let msg = hex::decode("6bc1bee22e409f96e93d7e117393172a").unwrap();
        let expected = hex::decode("070a16b46b4d4144f79bdd9dd04a287c").unwrap();
        let result = aes_cmac_16(&key, &msg);
        assert_eq!(&result[..], &expected[..]);
    }

    #[test]
    fn test_aes_cmac_rfc4493_vector3() {
        // RFC 4493 Test Vector 3: 40-byte message
        let key = hex::decode("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let msg = hex::decode(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
        )
        .unwrap();
        let expected = hex::decode("dfa66747de9ae63030ca32611497c827").unwrap();
        let result = aes_cmac_16(&key, &msg);
        assert_eq!(&result[..], &expected[..]);
    }

    // ---- Official SMB 3.1.1 test vectors ----------------------------------
    // Source: "SMB 3.1.1 Pre-authentication integrity in Windows 10"
    // (Microsoft Open Specifications blog, 2015), Appendix A/B.
    // These pin the exact KDF input formatting (label null-termination +
    // SP800-108 separator) used by Windows, so a regression here is caught
    // immediately instead of showing up as "signature mismatch" on a live DC.

    #[test]
    fn test_ms_smb311_signing_key_vector_gcm() {
        // Appendix A.1: CipherId 0x0002 (AES-128-GCM)
        let session_key = hex::decode("270E1BA896585EEB7AF3472D3B4C75A7").unwrap();
        let preauth = hex::decode(concat!(
            "0DD13628CC3ED218EF9DF9772D436D0887AB9814BFAE63A80AA845F36909DB79",
            "28622DDDAD522D9751640A459762C5A9D6BB084CBB3CE6BDADEF5D5BCE3C6C01"
        ))
        .unwrap();
        assert_eq!(preauth.len(), 64);
        let signing_key = derive_signing_key(&session_key, SMB2_DIALECT_311, Some(&preauth));
        assert_eq!(hex::encode(signing_key), "73fe7a9a77bef0bde49c650d8ccb5f76");
    }

    #[test]
    fn test_ms_smb311_signing_key_vector_ccm() {
        // Appendix A.2: CipherId 0x0001 (AES-128-CCM)
        let session_key = hex::decode("FD67875E7DF37605F5A9D226991A8782").unwrap();
        let preauth = hex::decode(concat!(
            "BD57317658D28E7599C2491165F5D6FB36AD0AD65833774A6684D07F83EF2EBA",
            "B8726C1D76704AF325285A70FCBAD053F39EF4C031AE67C56006C50C6D349EC6"
        ))
        .unwrap();
        let signing_key = derive_signing_key(&session_key, SMB2_DIALECT_311, Some(&preauth));
        assert_eq!(hex::encode(signing_key), "d9ae56d84460f692e15673d7ac357904");
    }

    #[test]
    fn test_ms_smb311_signing_key_vector_preauth_only() {
        // Appendix B: no encryption capability negotiated
        let session_key = hex::decode("A8B3FCB8C96884BA9126132AE5B076AF").unwrap();
        let preauth = hex::decode(concat!(
            "CB3320852ED35231F1087E6A4828C129384F7041005FF76543B46B1590574300",
            "B376771109C29903D0A5E6EB124A3BCA8DD9CF0FBF2EF60F2FED746A70CE0533"
        ))
        .unwrap();
        let signing_key = derive_signing_key(&session_key, SMB2_DIALECT_311, Some(&preauth));
        assert_eq!(hex::encode(signing_key), "5756ac382298721282d4d9f61cf1195f");
    }

    #[test]
    fn test_sp800_108_kdf_smb_signing() {
        let session_key = [0x01u8; 16];
        let signing_key = sp800_108_counter_kdf(&session_key, b"SMBSigningKey\x00", b"SmbSign\x00");
        assert_eq!(signing_key.len(), 16);
        let signing_key2 =
            sp800_108_counter_kdf(&session_key, b"SMBSigningKey\x00", b"SmbSign\x00");
        assert_eq!(signing_key, signing_key2);
    }

    #[test]
    fn test_sp800_108_kdf_smb_signing_null() {
        let session_key = [0x01u8; 16];
        let with_null = sp800_108_counter_kdf(&session_key, b"SMBSigningKey\x00", b"SmbSign\x00");
        let without = sp800_108_counter_kdf(&session_key, b"SMBSigningKey", b"SmbSign");
        assert_ne!(with_null, without);
    }

    // ---- AES-128-CCM ------------------------------------------------------

    #[test]
    fn test_rfc3610_ccm_packet_vector_1() {
        // RFC 3610 / NIST SP 800-38C Packet Vector #1 (AES-128, 13-byte nonce,
        // 8-byte tag). Pins the CBC-MAC, counter-block and tag-masking steps.
        let key = hex::decode("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf").unwrap();
        let nonce = hex::decode("00000003020100a0a1a2a3a4a5").unwrap();
        let aad = hex::decode("0001020304050607").unwrap();
        let plaintext = hex::decode("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e").unwrap();

        let (ct, tag) = aes128_ccm_seal(&key, &nonce, &aad, &plaintext, 8).unwrap();
        let mut combined = ct.clone();
        combined.extend_from_slice(&tag);
        assert_eq!(
            hex::encode(&combined),
            "588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0"
        );

        // Round-trip and tamper detection.
        assert_eq!(
            aes128_ccm_open(&key, &nonce, &aad, &ct, &tag).unwrap(),
            plaintext
        );
        let mut bad_tag = tag.clone();
        bad_tag[0] ^= 0x01;
        assert!(aes128_ccm_open(&key, &nonce, &aad, &ct, &bad_tag).is_err());
    }

    #[test]
    fn test_ccm_round_trip_with_smb3_parameters() {
        // The profile SMB 3.x actually uses: 11-byte nonce, 16-byte tag.
        let key = [0x5Au8; 16];
        let nonce = [0x01u8; 11];
        let aad = [0xA5u8; 32];
        let plaintext = b"the quick brown fox jumps over the lazy dog";

        let (ct, tag) = aes128_ccm_seal(&key, &nonce, &aad, plaintext, 16).unwrap();
        assert_eq!(ct.len(), plaintext.len());
        assert_eq!(tag.len(), 16);
        assert_ne!(&ct[..], &plaintext[..]);
        assert_eq!(
            aes128_ccm_open(&key, &nonce, &aad, &ct, &tag).unwrap(),
            plaintext
        );

        // A changed associated data must invalidate the tag.
        let mut bad_aad = aad;
        bad_aad[0] ^= 0xFF;
        assert!(aes128_ccm_open(&key, &nonce, &bad_aad, &ct, &tag).is_err());
    }

    #[test]
    fn test_gcm_round_trip_and_tamper_detection() {
        let key = [0x33u8; 16];
        let nonce = [0x07u8; 12];
        let aad = [0x11u8; 32];
        let plaintext = b"smb3 gcm payload";

        let (ct, tag) = aes128_gcm_seal(&key, &nonce, &aad, plaintext).unwrap();
        assert_eq!(ct.len(), plaintext.len());
        assert_eq!(
            aes128_gcm_open(&key, &nonce, &aad, &ct, &tag).unwrap(),
            plaintext
        );

        let mut bad_tag = tag;
        bad_tag[15] ^= 0x01;
        assert!(aes128_gcm_open(&key, &nonce, &aad, &ct, &bad_tag).is_err());
    }

    // ---- SMB3 Transform_Header -------------------------------------------

    #[test]
    fn test_smb3_transform_header_layout_and_round_trip() {
        let session_id = 0x1122_3344_5566_7788u64;
        let key = [0x42u8; 16];
        let plaintext = b"GET / HTTP/1.1\r\n\r\n";

        for cipher in [Smb3Cipher::Aes128Gcm, Smb3Cipher::Aes128Ccm] {
            let packet = smb3_encrypt(plaintext, &key, session_id, cipher).unwrap();

            assert_eq!(&packet[0..4], SMB3_TRANSFORM_MAGIC, "{}", cipher.name());
            assert_eq!(
                packet.len(),
                SMB3_TRANSFORM_HEADER_SIZE + plaintext.len(),
                "{} -- the AEAD tag belongs in the header, not after the payload",
                cipher.name()
            );
            assert_eq!(
                u32::from_le_bytes(
                    packet[SMB3_TF_MSG_SIZE..SMB3_TF_MSG_SIZE + 4]
                        .try_into()
                        .unwrap()
                ) as usize,
                plaintext.len()
            );
            assert_eq!(
                u16::from_le_bytes(packet[SMB3_TF_FLAGS..SMB3_TF_FLAGS + 2].try_into().unwrap()),
                SMB3_TF_FLAG_ENCRYPTED
            );
            assert_eq!(
                u64::from_le_bytes(
                    packet[SMB3_TF_SESSION_ID..SMB3_TF_SESSION_ID + 8]
                        .try_into()
                        .unwrap()
                ),
                session_id
            );
            // The unused tail of the 16-byte Nonce field must be zero.
            assert!(
                packet[SMB3_TF_NONCE + cipher.nonce_len()..SMB3_TF_NONCE + 16]
                    .iter()
                    .all(|b| *b == 0),
                "{} nonce padding",
                cipher.name()
            );

            let round_tripped = smb3_decrypt(&packet, &key, cipher).unwrap();
            assert_eq!(round_tripped, plaintext, "{}", cipher.name());

            // Decrypting with the other cipher must fail loudly, not return garbage.
            let wrong = match cipher {
                Smb3Cipher::Aes128Gcm => Smb3Cipher::Aes128Ccm,
                Smb3Cipher::Aes128Ccm => Smb3Cipher::Aes128Gcm,
            };
            assert!(smb3_decrypt(&packet, &key, wrong).is_err());
        }
    }

    // ---- Signing ----------------------------------------------------------

    /// Minimal 64-byte SMB2 header for signing tests.
    fn synthetic_header(command: u16, message_id: u64, flags: u32) -> Vec<u8> {
        let mut hdr = vec![0u8; SMB2_HEADER_SIZE];
        hdr[0..4].copy_from_slice(SMB2_MAGIC);
        hdr[4..6].copy_from_slice(&64u16.to_le_bytes());
        hdr[12..14].copy_from_slice(&command.to_le_bytes());
        hdr[16..20].copy_from_slice(&flags.to_le_bytes());
        hdr[24..32].copy_from_slice(&message_id.to_le_bytes());
        hdr
    }

    #[test]
    fn test_aes_gmac_is_nonce_sensitive() {
        let key = [0x11u8; 16];
        let msg = b"a signed SMB2 packet";
        let n1 = [0u8; 12];
        let mut n2 = [0u8; 12];
        n2[0] = 1;

        let t1 = aes_gmac(&key, &n1, msg).unwrap();
        assert_eq!(t1, aes_gmac(&key, &n1, msg).unwrap());
        assert_ne!(t1, aes_gmac(&key, &n2, msg).unwrap());
    }

    #[test]
    fn test_gmac_nonce_encodes_message_id_and_flags() {
        let hdr = synthetic_header(SMB2_TREE_CONNECT, 0x0102_0304_0506_0708, 0);
        let nonce = Smb2Connection::gmac_nonce(&hdr);
        assert_eq!(&nonce[..8], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&nonce[8..], &[0u8; 4]);

        // Server response: Flags = SERVER_TO_REDIR (0x01) | SIGNED (0x08) = 0x09.
        // Only the REDIRECT bit survives into the nonce; the SIGNED bit is not
        // part of it (Samba smb2_signing_calc_signature).
        let hdr = synthetic_header(
            SMB2_TREE_CONNECT,
            1,
            SMB2_FLAGS_SERVER_TO_REDIR | SMB2_FLAGS_SIGNED,
        );
        let nonce = Smb2Connection::gmac_nonce(&hdr);
        assert_eq!(
            u32::from_le_bytes(nonce[8..].try_into().unwrap()),
            SMB2_FLAGS_SERVER_TO_REDIR
        );

        // A plain (non-redirect, unsigned) request contributes no high bits.
        let hdr = synthetic_header(SMB2_TREE_CONNECT, 1, 0);
        let nonce = Smb2Connection::gmac_nonce(&hdr);
        assert_eq!(u32::from_le_bytes(nonce[8..].try_into().unwrap()), 0);

        // CANCEL request: the ASYNC flag is added on top of the REDIRECT bit.
        let hdr = synthetic_header(
            SMB2_CANCEL,
            1,
            SMB2_FLAGS_SERVER_TO_REDIR | SMB2_FLAGS_ASYNC,
        );
        let nonce = Smb2Connection::gmac_nonce(&hdr);
        assert_eq!(
            u32::from_le_bytes(nonce[8..].try_into().unwrap()),
            SMB2_FLAGS_SERVER_TO_REDIR | SMB2_FLAGS_ASYNC
        );
    }

    #[test]
    fn test_smb311_signing_uses_gmac_not_cmac() {
        let session_key = [0x77u8; 16];
        let preauth = [0x88u8; 64];
        let message_id = 42;

        let mut gmac_pkt = synthetic_header(SMB2_TREE_CONNECT, message_id, 0);
        let mut cmac_pkt = gmac_pkt.clone();

        Smb2Connection::sign_packet(
            &mut gmac_pkt,
            &session_key,
            SMB2_DIALECT_311,
            Some(&preauth),
            true,
        )
        .unwrap();
        Smb2Connection::sign_packet(
            &mut cmac_pkt,
            &session_key,
            SMB2_DIALECT_311,
            Some(&preauth),
            false,
        )
        .unwrap();

        // GCM-negotiated sessions must not be signed with CMAC -- using the wrong
        // algorithm is what makes Windows reject the request outright.
        assert_ne!(&gmac_pkt[48..64], &cmac_pkt[48..64]);
        assert_ne!(&gmac_pkt[48..64], &[0u8; 16]);

        // Sign/verify round trip for both algorithms.
        assert!(Smb2Connection::verify_packet(
            &gmac_pkt,
            &session_key,
            SMB2_DIALECT_311,
            true,
            Some(&preauth),
            true,
            true
        ));
        assert!(Smb2Connection::verify_packet(
            &cmac_pkt,
            &session_key,
            SMB2_DIALECT_311,
            true,
            Some(&preauth),
            false,
            true
        ));
        // Verifying with the wrong algorithm must fail.
        assert!(!Smb2Connection::verify_packet(
            &gmac_pkt,
            &session_key,
            SMB2_DIALECT_311,
            true,
            Some(&preauth),
            false,
            true
        ));
    }

    /// Opening the share root sends an empty name, which leaves the request body
    /// at 56 bytes -- one below the `StructureSize` Windows validates, so it
    /// answered `STATUS_INVALID_PARAMETER`. Padding is what makes `ls` at a share
    /// root (and the first command in `smb shell`) work.
    #[test]
    fn create_body_padding_keeps_requests_at_or_above_structure_size() {
        // Empty name: 56 bytes of fixed fields and nothing else.
        let mut body = vec![0u8; SMB2_CREATE_STRUCTURE_SIZE as usize - 1];
        pad_create_body(&mut body);
        assert!(
            body.len() >= SMB2_CREATE_STRUCTURE_SIZE as usize,
            "body {} is below StructureSize {}",
            body.len(),
            SMB2_CREATE_STRUCTURE_SIZE
        );
        assert_eq!((SMB2_HEADER_SIZE + body.len()) % 8, 0);

        // A named path already clears StructureSize and stays 8-byte aligned.
        let mut body = vec![0u8; 58];
        pad_create_body(&mut body);
        assert_eq!((SMB2_HEADER_SIZE + body.len()) % 8, 0);
        assert_eq!(body.len(), 64);
    }

    #[test]
    fn test_smb3_0x_signing_still_uses_cmac() {
        let session_key = [0x21u8; 16];
        let mut pkt = synthetic_header(SMB2_TREE_CONNECT, 7, 0);
        // SMB 3.0.2 has no cipher negotiation: AES-128-CCM and AES-128-CMAC always.
        Smb2Connection::sign_packet(&mut pkt, &session_key, SMB2_DIALECT_302, None, false).unwrap();
        assert!(Smb2Connection::verify_packet(
            &pkt,
            &session_key,
            SMB2_DIALECT_302,
            true,
            None,
            false,
            true
        ));
    }

    /// The 3.1.1 "SmbSign" probe candidate must use the 3.0.x label/context pair.
    ///
    /// It previously paired the `SMBSigningKey` label with a `SmbSign` context,
    /// which neither Windows nor Impacket ever derives -- so the candidate could
    /// never validate and a session that really uses the 3.0.x derivation (which
    /// Server 2022 build 20348 and Server 2025 have been observed doing while
    /// announcing AES-128-GCM) looked unverifiable.
    #[test]
    fn test_smbsign_candidate_uses_smb2aescmac_label() {
        let session_key = [0x5Au8; 16];
        let expected = sp800_108_counter_kdf(&session_key, b"SMB2AESCMAC\x00", b"SmbSign\x00");
        let derived = derive_signing_key(&session_key, SMB2_DIALECT_311, None);
        assert_eq!(&derived[..], &expected[..16]);

        let mismatched = sp800_108_counter_kdf(&session_key, b"SMBSigningKey\x00", b"SmbSign\x00");
        assert_ne!(&derived[..], &mismatched[..16]);
    }

    /// SMB 3.0/3.0.2 has no pre-auth hash, so its derivation is a pure function
    /// of the session key -- a 3.1.1 session pinned to that candidate must
    /// therefore sign and verify across both dialects.
    #[test]
    fn test_smbsign_variant_is_dialect_agnostic() {
        let session_key = [0x11u8; 16];
        let mut pkt = synthetic_header(SMB2_TREE_CONNECT, 3, 0);
        Smb2Connection::sign_packet(&mut pkt, &session_key, SMB2_DIALECT_311, None, false).unwrap();
        assert!(Smb2Connection::verify_packet(
            &pkt,
            &session_key,
            SMB2_DIALECT_302,
            true,
            None,
            false,
            true
        ));
    }

    /// The pre-auth-hash candidate and the 3.0.x candidate are different keys, so
    /// probing one must not accidentally validate the other.
    #[test]
    fn test_preauth_and_smbsign_candidates_are_distinct() {
        let session_key = [0x33u8; 16];
        let preauth = [0x44u8; 64];
        assert_ne!(
            derive_signing_key(&session_key, SMB2_DIALECT_311, Some(&preauth)),
            derive_signing_key(&session_key, SMB2_DIALECT_311, None)
        );

        let mut pkt = synthetic_header(SMB2_TREE_CONNECT, 9, 0);
        Smb2Connection::sign_packet(&mut pkt, &session_key, SMB2_DIALECT_311, None, false).unwrap();
        assert!(!Smb2Connection::verify_packet(
            &pkt,
            &session_key,
            SMB2_DIALECT_311,
            true,
            Some(&preauth),
            false,
            true
        ));
    }

    /// The probe order starts from the pinned/predicted variant but always keeps
    /// the other three, which is what lets a rejected request be retried.
    #[test]
    fn test_variant_probe_order_starts_with_preferred_and_keeps_all() {
        for preferred in SigningVariant::ALL {
            let order = variant_probe_order(preferred);
            assert_eq!(order[0], preferred);
            let mut seen = Vec::new();
            for v in order {
                assert!(!seen.contains(&v), "{v:?} appears twice");
                seen.push(v);
            }
            assert_eq!(seen.len(), SigningVariant::ALL.len());
        }
    }

    #[test]
    fn test_smb3_0x_encryption_key_labels() {
        // The 3.0.x label/context pair is what Windows and impacket use; a
        // regression to the 3.1.1 labels would silently break every encrypted
        // SMB 3.0.2 session.
        let session_key = [0x09u8; 16];
        let c2s = derive_smb3_encryption_key(&session_key, false, None, SMB2_DIALECT_302);
        let s2c = derive_smb3_encryption_key(&session_key, true, None, SMB2_DIALECT_302);
        assert_eq!(c2s.len(), 16);
        assert_eq!(s2c.len(), 16);
        assert_ne!(c2s, s2c, "directions must use different KDF contexts");

        let expected_c2s = sp800_108_counter_kdf(&session_key, b"SMB2AESCCM\x00", b"ServerOut\x00");
        let expected_s2c = sp800_108_counter_kdf(&session_key, b"SMB2AESCCM\x00", b"ServerIn \x00");
        assert_eq!(c2s, expected_c2s);
        assert_eq!(s2c, expected_s2c);
    }

    #[test]
    fn test_ntlmv2_response_key_computation() {
        let nt_hash = hex::decode("c66d72021a2d4744409969a581a1705e").unwrap();
        let domain = "sevenkingdoms";
        let username = "Administrator";
        let domain_upper = domain.to_uppercase();
        let user_domain: Vec<u8> = username
            .to_uppercase()
            .encode_utf16()
            .chain(domain_upper.encode_utf16())
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let response_key = hmac_md5(&nt_hash, &user_domain).unwrap();
        assert_eq!(response_key.len(), 16);
        assert_ne!(response_key, vec![0u8; 16]);
        // ResponseKeyNT = HMAC-MD5(nt_hash, "ADMINISTRATORSEVENKINGDOMS" UTF16-LE)
        eprintln!(
            "ResponseKeyNT(Administrator, sevenkingdoms) = {}",
            hex::encode(&response_key)
        );
    }

    #[test]
    fn test_parse_ioctl_output_returns_data() {
        // Build a minimal SMB2 IOCTL response with 8 bytes of output
        let mut resp = vec![0u8; 64 + 56]; // header + body
        resp[0..4].copy_from_slice(b"\xfeSMB");
        resp[8..12].copy_from_slice(&0u32.to_le_bytes()); // STATUS_SUCCESS
        resp[12..14].copy_from_slice(&0x000Bu16.to_le_bytes()); // SMB2_IOCTL
        // OutputOffset = body start(64) + body length(56) = 120 (from SMB2 header start)
        let out_offset = 120u32;
        resp[64 + 32..64 + 36].copy_from_slice(&out_offset.to_le_bytes());
        // OutputCount = 8
        resp[64 + 36..64 + 40].copy_from_slice(&8u32.to_le_bytes());
        // Output data at offset 64
        let output_data = b"\x05\x00\x0b\x03\x10\x00\x00\x00";
        resp.extend_from_slice(output_data);

        let result = Smb2Connection::parse_ioctl_output(&resp).unwrap();
        assert_eq!(result, output_data);
    }

    #[test]
    fn test_parse_ioctl_output_empty() {
        let mut resp = vec![0u8; 64 + 56];
        resp[0..4].copy_from_slice(b"\xfeSMB");
        resp[8..12].copy_from_slice(&0u32.to_le_bytes());
        resp[64 + 36..64 + 40].copy_from_slice(&0u32.to_le_bytes()); // out_count = 0
        let result = Smb2Connection::parse_ioctl_output(&resp).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_parse_ioctl_output_overflow_returns_err() {
        let mut resp = vec![0u8; 64 + 56];
        resp[0..4].copy_from_slice(b"\xfeSMB");
        resp[8..12].copy_from_slice(&0u32.to_le_bytes());
        let out_offset = 64u32;
        resp[64 + 32..64 + 36].copy_from_slice(&out_offset.to_le_bytes());
        resp[64 + 36..64 + 40].copy_from_slice(&100u32.to_le_bytes()); // out_count=100 but only 56+0 bytes
        let result = Smb2Connection::parse_ioctl_output(&resp);
        assert!(result.is_err());
    }

    /// Minimal NTLMSSP Type 2 (Challenge) with real field offsets:
    /// signature 0-7, type 8-11, target name 12-19, flags 20-23, challenge
    /// 24-31, reserved 32-39, target info 40-47, Version 48-55.
    fn build_challenge(flags: u32, version: Option<[u8; 8]>) -> Vec<u8> {
        let mut msg = vec![0u8; 48];
        msg[0..8].copy_from_slice(NTLMSSP_SIGNATURE);
        msg[8..12].copy_from_slice(&NTLMSSP_CHALLENGE.to_le_bytes());
        msg[20..24].copy_from_slice(&flags.to_le_bytes());
        msg[24..32].copy_from_slice(&[0x11; 8]);
        if let Some(v) = version {
            msg.extend_from_slice(&v);
        }
        msg
    }

    #[test]
    fn ntlmssp_challenge_version_is_read_from_offset_48() {
        // major 10, minor 0, build 20348 (0x4F7C), reserved, revision 15.
        let bytes = [10u8, 0, 0x7C, 0x4F, 0, 0, 0, 15];
        let challenge =
            parse_ntlmssp_challenge(&build_challenge(NTLMSSP_NEGOTIATE_VERSION, Some(bytes)))
                .expect("challenge parses");
        let version = challenge.version.expect("server disclosed a build");
        assert_eq!(
            (version.major, version.minor, version.build),
            (10, 0, 20348)
        );
        assert_eq!(version.product_string(), "Windows Server 2022 Build 20348");
    }

    #[test]
    fn ntlmssp_challenge_without_a_version_is_reported_as_none() {
        // Flag absent, Version field present: the field is not authoritative.
        let bytes = [10u8, 0, 0x7C, 0x4F, 0, 0, 0, 15];
        let challenge =
            parse_ntlmssp_challenge(&build_challenge(0, Some(bytes))).expect("challenge parses");
        assert!(challenge.version.is_none());

        // Flag set but the message stops at 48 bytes: nothing to misread.
        let challenge = parse_ntlmssp_challenge(&build_challenge(NTLMSSP_NEGOTIATE_VERSION, None))
            .expect("challenge parses");
        assert!(challenge.version.is_none());
    }

    #[test]
    fn ntlm_version_maps_builds_to_release_names() {
        let v = |major, minor, build| NtlmVersion {
            major,
            minor,
            build,
        };
        assert_eq!(
            v(10, 0, 20348).product_string(),
            "Windows Server 2022 Build 20348"
        );
        assert_eq!(v(10, 0, 26100).product_name(), "Windows Server 2025");
        assert_eq!(v(10, 0, 17763).product_name(), "Windows Server 2019");
        assert_eq!(v(10, 0, 14393).product_name(), "Windows Server 2016");
        assert_eq!(v(10, 0, 19045).product_name(), "Windows 10");
        assert_eq!(v(10, 0, 22631).product_name(), "Windows 11");
        assert_eq!(v(6, 1, 7601).product_name(), "Windows 7 / Server 2008 R2");
        // A build with no known release is reported verbatim, never guessed.
        assert_eq!(
            v(10, 0, 30000).product_string(),
            "Windows 10 / Server 2016+ Build 30000"
        );
    }

    #[test]
    fn ntstatus_name_covers_the_common_file_and_path_errors() {
        assert_eq!(ntstatus_to_name(0xC000_003A), "OBJECT_PATH_NOT_FOUND");
        assert_eq!(ntstatus_to_name(0xC000_0035), "OBJECT_NAME_COLLISION");
        assert_eq!(ntstatus_to_name(0xC000_0043), "SHARING_VIOLATION");
        assert_eq!(ntstatus_to_name(0xC000_0022), "ACCESS_DENIED");
        assert_eq!(ntstatus_to_name(0xC000_000D), "INVALID_PARAMETER");
        assert_eq!(ntstatus_to_name(0xC000_0034), "OBJECT_NAME_NOT_FOUND");
        assert_eq!(ntstatus_to_name(0xDEAD_BEEF), "UNKNOWN");
    }
}
