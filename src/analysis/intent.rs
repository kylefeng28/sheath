//! Review descriptions belong to decoded operations, independent of the
//! caller and whether an operation appears inside a wrapper.
use super::{
    Analysis, Archive, Cap, Compression, Metadata, Op, Service, Severity, Severity::*, Stream,
    Utility, Verification,
};

impl Cap {
    // An operation can raise this floor (e.g. an unidentified network request).
    pub fn severity(self) -> Severity {
        match self {
            Self::ReadFile | Self::ReadDir | Self::ReadMeta | Self::CreateDir => Low,
            Self::Unknown
            | Self::RunCommand
            | Self::RunScript
            | Self::WriteSystemBin
            | Self::WriteUserBin
            | Self::MountFilesystem
            | Self::ConfigureNetwork
            | Self::ChangeIdentity
            | Self::ModifyAccounts
            | Self::ConfigureService
            | Self::DeleteFile
            | Self::DeleteDir
            | Self::SetClock
            | Self::Signal => High,
            Self::ModifyMeta
            | Self::WriteFile
            | Self::AppendFile
            | Self::Network
            | Self::SetEnv => Medium,
        }
    }

    pub fn action(self) -> Option<(Severity, &'static str)> {
        Some(match self {
            Self::DeleteFile | Self::DeleteDir => (self.severity(), "remove files"),
            Self::WriteFile => (self.severity(), "modify files"),
            Self::AppendFile => (self.severity(), "append file"),
            Self::CreateDir => (self.severity(), "create directory"),
            Self::SetClock => (self.severity(), "possible system clock change"),
            Self::Signal => (self.severity(), "send process signal"),
            Self::Network => (High, "network request"),
            Self::RunScript => (self.severity(), "execute code"),
            Self::RunCommand => (self.severity(), "launch another command"),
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
            Self::MountFilesystem => "mount_filesystem",
            Self::ConfigureNetwork => "configure_network",
            Self::ChangeIdentity => "change_identity",
            Self::ModifyAccounts => "modify_accounts",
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
}

impl Analysis<'_> {
    pub fn has(&self, cap: Cap) -> bool {
        self.effects.iter().any(|e| e.cap == cap)
    }

    pub fn stream(&self) -> Option<Stream> {
        Some(match self.op {
            Op::Verification(Verification::Decode) => Stream::OpenSsl,
            Op::Archive(Archive::Stream) => Stream::Tar,
            Op::Compression(Compression::Transform(stream)) => stream,
            Op::DecodeBytes(decoder) => Stream::Decode(decoder),
            _ => return None,
        })
    }

    pub fn label(&self) -> Option<&str> {
        self.op.label().or(self.role)
    }

    pub fn action(&self) -> Option<(Severity, &'static str)> {
        let risk = match self.op {
            Op::ShellState(_) | Op::Digest(_)
                if self
                    .uncertainty
                    .iter()
                    .any(|r| *r != super::Reason::Runtime) =>
            {
                High
            }
            Op::ShellState(
                super::ShellState::KernelChange | super::ShellState::Dialog { password: true, .. },
            ) => High,
            Op::ShellState(super::ShellState::Dialog { .. }) => Medium,
            Op::ShellState(_) | Op::Digest(_) => self
                .effects
                .iter()
                .map(|e| e.cap.severity())
                .max()
                .unwrap_or(Low),
            Op::Git(ref git) => git.risk,
            Op::Integration(_) => High,
            Op::MacInstall(action) => action.risk(),
            Op::Utility(Utility::Libraries) if self.has(Cap::RunCommand) => High,
            Op::Utility(Utility::OpenFiles) if self.has(Cap::ReadDir) => Low,
            Op::Utility(Utility::LockDescriptor) => Low,
            Op::LinuxAdmin(action) => action.risk(),
            Op::Wrapper(_) => High,
            Op::Compression(_) if self.has(Cap::DeleteFile) => High,
            Op::Compression(_) => Medium,
            Op::DecodeBytes(_) if self.has(Cap::WriteFile) => {
                return Some((High, "write decoded output"));
            }
            Op::DecodeBytes(_) => return Some((Medium, "decode data")),
            Op::Archive(Archive::Inspect)
            | Op::Service(Service::Query)
            | Op::Metadata(Metadata::Inspect) => Low,
            Op::Execute
            | Op::Service(_)
            | Op::Script(_)
            | Op::Metadata(Metadata::Permissions {
                recursive: true, ..
            })
            | Op::Metadata(Metadata::Clear | Metadata::Delete(_) | Metadata::Set(_)) => High,
            Op::Link { .. }
            | Op::Archive(_)
            | Op::Metadata(_)
            | Op::Install { .. }
            | Op::Verification(_) => Medium,
            _ => return None,
        };
        Some((risk, self.op.label()?))
    }
}
