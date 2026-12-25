use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// Product entitlements (`Cue < Act < Encore < Curtain`).
/// Administrator access uses a separate session type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    #[default]
    Cue,
    Act,
    Encore,
    Curtain,
}

impl Role {
    pub const ALL: [Self; 4] = [Self::Cue, Self::Act, Self::Encore, Self::Curtain];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cue => "cue",
            Self::Act => "act",
            Self::Encore => "encore",
            Self::Curtain => "curtain",
        }
    }

    pub const fn rank(self) -> u8 {
        match self {
            Self::Cue => 0,
            Self::Act => 1,
            Self::Encore => 2,
            Self::Curtain => 3,
        }
    }

    pub const fn allows(self, required: Self) -> bool {
        self.rank() >= required.rank()
    }
}

impl FromStr for Role {
    type Err = ();
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|r| r.as_str() == value)
            .ok_or(())
    }
}
