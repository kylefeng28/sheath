//! Review descriptions belong to decoded operations, independent of the
//! caller and whether an operation appears inside a wrapper.
use super::{Archive, Cap, Metadata, Op, Service, Severity, Severity::*};

impl Cap {
    pub fn action(self) -> Option<(Severity, &'static str)> {
        Some(match self {
            Self::DeleteFile | Self::DeleteDir => (High, "remove files"),
            Self::WriteFile => (Medium, "modify files"),
            Self::AppendFile => (Medium, "append file"),
            Self::CreateDir => (Low, "create directory"),
            Self::SetClock => (High, "possible system clock change"),
            Self::Signal => (High, "send process signal"),
            Self::Network => (High, "network request"),
            Self::RunScript => (High, "execute code"),
            Self::RunCommand => (High, "launch another command"),
            _ => return None,
        })
    }

    pub fn permission(self, redirect: bool) -> &'static str {
        match self {
            Self::ReadFile if redirect => "read_file · stdin <- read",
            Self::WriteFile if redirect => "write_file · stdout -> create or truncate",
            Self::AppendFile if redirect => "append_file · stdout >>",
            Self::ReadFile => "read_file",
            Self::ReadDir => "read_dir",
            Self::ReadMeta => "read_meta",
            Self::ModifyMeta => "modify_meta",
            Self::ConfigureService => "configure_service",
            Self::WriteFile => "write_file",
            Self::WriteSystemBin | Self::WriteUserBin => self.binary_label().unwrap(),
            Self::AppendFile => "append_file",
            Self::DeleteFile => "delete_file (destructive)",
            Self::CreateDir => "create_dir",
            Self::DeleteDir => "delete_dir (destructive)",
            Self::Network => "network",
            Self::RunCommand => "run_command (child permissions unknown)",
            Self::RunScript => "run_script (script permissions unknown)",
            Self::SetClock | Self::Signal => self.action().unwrap().1,
            Self::SetEnv => "set_env",
            Self::Unknown => "unable to determine permissions",
        }
    }
}

impl Op<'_> {
    pub fn filter_actions(&self) -> impl Iterator<Item = &'static str> {
        match self {
            Self::Filter {
                inplace, review, ..
            } => [inplace.then_some("edit in place"), *review],
            _ => [None, None],
        }
        .into_iter()
        .flatten()
    }

    pub fn action(&self) -> Option<(Severity, &'static str)> {
        let risk = match self {
            Self::Archive(Archive::Inspect)
            | Self::Service(Service::Query)
            | Self::Metadata(Metadata::Inspect) => Low,
            Self::Execute
            | Self::Service(_)
            | Self::Script(_)
            | Self::Metadata(Metadata::Clear | Metadata::Delete(_) | Metadata::Set(_)) => High,
            Self::Link { .. }
            | Self::Archive(_)
            | Self::Metadata(_)
            | Self::Install { .. }
            | Self::Verification(_) => Medium,
            _ => return None,
        };
        Some((risk, self.label()?))
    }
}
