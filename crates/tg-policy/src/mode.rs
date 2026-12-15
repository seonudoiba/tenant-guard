use serde::Deserialize;

/// How decisions are applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Decide and log, but forward the original statement.
    #[default]
    Observe,
    /// Rewrite and refuse.
    Enforce,
    /// Enforce, and also refuse statements that filter on a different tenant.
    Strict,
}

impl Mode {
    pub fn enforces(self) -> bool {
        !matches!(self, Mode::Observe)
    }
}
