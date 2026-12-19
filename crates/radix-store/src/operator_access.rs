use crate::{ConsoleError, ConsoleRole};

/// Managed browser operator level. Machine credentials keep their ConsoleRole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorLevel {
    Viewer,
    Operator,
    Admin,
}

impl OperatorLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    pub(crate) fn legacy_role(self) -> ConsoleRole {
        match self {
            Self::Viewer | Self::Operator => ConsoleRole::Viewer,
            Self::Admin => ConsoleRole::Admin,
        }
    }
}

impl From<ConsoleRole> for OperatorLevel {
    fn from(role: ConsoleRole) -> Self {
        match role {
            ConsoleRole::Viewer => Self::Viewer,
            ConsoleRole::Admin => Self::Admin,
        }
    }
}

/// Independent browser permissions. Discriminants are persisted in SQLite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OperatorCapability {
    Diagnostics = 1,
    Audit = 2,
    ChangePolicy = 4,
    IssueInvitation = 8,
    RevokeDevice = 16,
}

impl OperatorCapability {
    pub const ALL: [Self; 5] = [
        Self::Diagnostics,
        Self::Audit,
        Self::ChangePolicy,
        Self::IssueInvitation,
        Self::RevokeDevice,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Diagnostics => "diagnostics",
            Self::Audit => "audit",
            Self::ChangePolicy => "change_policy",
            Self::IssueInvitation => "issue_invitation",
            Self::RevokeDevice => "revoke_device",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|capability| capability.as_str() == value)
    }
}

const READS: u8 = OperatorCapability::Diagnostics as u8 | OperatorCapability::Audit as u8;
const ALL: u8 = READS
    | OperatorCapability::ChangePolicy as u8
    | OperatorCapability::IssueInvitation as u8
    | OperatorCapability::RevokeDevice as u8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperatorAccess {
    level: OperatorLevel,
    mask: u8,
}

impl OperatorAccess {
    pub fn new(
        level: OperatorLevel,
        capabilities: &[OperatorCapability],
    ) -> Result<Self, ConsoleError> {
        let mask = capabilities
            .iter()
            .fold(0, |mask, &capability| mask | capability as u8);
        let mask = if level == OperatorLevel::Admin {
            ALL
        } else {
            mask
        };
        Self::checked(level, mask).ok_or(ConsoleError::Invalid)
    }

    /// Default profile for the selected level in the console.
    pub fn standard(level: OperatorLevel) -> Self {
        let mask = match level {
            OperatorLevel::Viewer | OperatorLevel::Operator => READS,
            OperatorLevel::Admin => ALL,
        };
        Self { level, mask }
    }

    pub fn level(self) -> OperatorLevel {
        self.level
    }

    pub fn allows(self, capability: OperatorCapability) -> bool {
        self.mask & capability as u8 != 0
    }

    pub fn capabilities(self) -> impl Iterator<Item = OperatorCapability> {
        OperatorCapability::ALL
            .into_iter()
            .filter(move |&capability| self.allows(capability))
    }

    pub(crate) fn mask(self) -> u8 {
        self.mask
    }

    pub(crate) fn from_storage(level: &str, mask: u8, role: ConsoleRole) -> rusqlite::Result<Self> {
        OperatorLevel::parse(level)
            .filter(|level| level.legacy_role() == role)
            .and_then(|level| Self::checked(level, mask))
            .ok_or(rusqlite::Error::InvalidQuery)
    }

    fn checked(level: OperatorLevel, mask: u8) -> Option<Self> {
        let valid = match level {
            OperatorLevel::Viewer => mask & !READS == 0,
            OperatorLevel::Operator => mask & !ALL == 0,
            OperatorLevel::Admin => mask == ALL,
        };
        valid.then_some(Self { level, mask })
    }
}

impl Default for OperatorAccess {
    fn default() -> Self {
        Self {
            level: OperatorLevel::Viewer,
            mask: 0,
        }
    }
}
