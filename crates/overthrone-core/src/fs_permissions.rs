//! Cross-platform credential-file permission hardening.
//!
//! On Unix, credential files are set to `0600` (owner read/write only).
//! On Windows, inheritance is removed and the current user is granted full
//! control via `icacls`, so the file does not keep inherited profile ACLs
//! that may include other local accounts. Failures are best-effort: callers
//! must not fail credential saving just because ACL hardening was refused.

use std::path::Path;

/// Restrict read access on a credential-bearing file to the current user.
pub fn restrict_file_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let Some(user) = std::env::var("USERNAME")
            .ok()
            .filter(|u| !u.trim().is_empty())
        else {
            return;
        };
        let grant = format!("{}:(F)", user.trim());
        let _ = std::process::Command::new("icacls")
            .arg(path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(&grant)
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restrict_existing_file_is_best_effort() {
        let path = std::env::temp_dir().join(format!(
            "overthrone-perm-test-{}-{}.tmp",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::write(&path, b"secret").expect("write temp file");
        restrict_file_permissions(&path);
        assert_eq!(std::fs::read(&path).expect("read temp file"), b"secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_file(&path);
    }
}
