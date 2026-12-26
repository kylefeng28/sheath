//! Interpret Brush redirect nodes once. The execution adapter separately
//! restricts which forms and descriptor combinations it can safely freeze.
use super::{Cap, Severity};
use brush_parser::ast::{IoFileRedirectKind as Kind, IoRedirect};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Redirect {
    Read,
    ReadWrite,
    Replace,
    Append,
    Duplicate,
    Embedded,
}

impl Redirect {
    pub fn file(kind: &Kind) -> Self {
        match kind {
            Kind::Read => Self::Read,
            Kind::ReadAndWrite => Self::ReadWrite,
            Kind::Write | Kind::Clobber => Self::Replace,
            Kind::Append => Self::Append,
            Kind::DuplicateInput | Kind::DuplicateOutput => Self::Duplicate,
        }
    }

    pub fn of(node: &IoRedirect) -> Self {
        match node {
            IoRedirect::File(_, kind, _) => Self::file(kind),
            IoRedirect::OutputAndError(_, true) => Self::Append,
            IoRedirect::OutputAndError(_, false) => Self::Replace,
            IoRedirect::HereDocument(..) | IoRedirect::HereString(..) => Self::Embedded,
        }
    }

    pub fn caps(self) -> &'static [Cap] {
        match self {
            Self::Read => &[Cap::ReadFile],
            Self::ReadWrite => &[Cap::ReadFile, Cap::WriteFile],
            Self::Replace => &[Cap::WriteFile],
            Self::Append => &[Cap::AppendFile],
            Self::Duplicate | Self::Embedded => &[],
        }
    }

    pub fn action(self) -> Option<(Severity, &'static str)> {
        use Severity::*;
        Some(match self {
            Self::Read => (Low, "read file"),
            Self::ReadWrite => (Medium, "open for reading and writing"),
            Self::Replace => (High, "write or replace file"),
            Self::Append => Cap::AppendFile.action()?,
            Self::Duplicate => return None,
            Self::Embedded => (High, "embedded input not evaluated"),
        })
    }

    pub fn stdout(self, node: &IoRedirect) -> bool {
        matches!(self, Self::Append | Self::Replace)
            && matches!(
                node,
                IoRedirect::File(None | Some(1), ..) | IoRedirect::OutputAndError(..)
            )
    }
}
