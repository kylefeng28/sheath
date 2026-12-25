//! Destination classification is independent of executable search and trust.
use super::Cap;
use std::path::{Component, Path, PathBuf};

impl Cap {
    pub fn changes_path(self) -> bool {
        matches!(
            self,
            Self::WriteFile
                | Self::ModifyMeta
                | Self::AppendFile
                | Self::DeleteFile
                | Self::CreateDir
                | Self::DeleteDir
        )
    }

    pub fn binary_label(self) -> Option<&'static str> {
        match self {
            Self::WriteSystemBin => Some("write_system_bin"),
            Self::WriteUserBin => Some("write_user_bin"),
            _ => None,
        }
    }
}

// Keep this lexical. Unpipe must never resolve a script-supplied symlink.
// The concrete adapter checks physical aliases separately.
pub fn binary_cap(path: &Path, home: Option<&Path>) -> Option<Cap> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            c => normalized.push(c),
        }
    }
    if [
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/lib",
        "/usr/lib",
        "/usr/local/bin",
        "/opt/homebrew",
    ]
    .iter()
    .any(|root| normalized.starts_with(root))
    {
        Some(Cap::WriteSystemBin)
    } else if home.is_some_and(|home| normalized.starts_with(home.join(".local/bin"))) {
        Some(Cap::WriteUserBin)
    } else {
        None
    }
}
