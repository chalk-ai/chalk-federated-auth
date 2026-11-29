//! A stored OAuth grant and the access token callers receive from it.

use chrono::{DateTime, Utc};

/// Skew applied to expiry checks: a token within this many seconds of expiry
/// is treated as expired, so a caller never sends one that lapses in flight.
pub const EXPIRY_SKEW_SECS: i64 = 60;

/// One subject's grant from a provider: what a service stores per connection.
#[derive(Clone, Debug)]
pub struct Grant {
    pub access_token: String,
    /// Absent when the provider issued none; the grant then lasts only as long
    /// as its access token.
    pub refresh_token: Option<String>,
    /// Absent when the provider sent no `expires_in`. Such a token is never
    /// refreshed on a timer, only after the upstream rejects it.
    pub expires_at: Option<DateTime<Utc>>,
    pub scopes: Vec<String>,
}

impl Grant {
    /// Whether the access token is expired, or within [`EXPIRY_SKEW_SECS`] of it.
    pub fn is_expired(&self) -> bool {
        match self.expires_at {
            Some(exp) => exp - chrono::Duration::seconds(EXPIRY_SKEW_SECS) <= Utc::now(),
            None => false,
        }
    }

    pub fn access(&self) -> AccessToken {
        AccessToken {
            token: self.access_token.clone(),
            expires_at: self.expires_at,
        }
    }
}

/// What [`crate::refresh::access_token`] hands out: never the refresh token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessToken {
    pub token: String,
    pub expires_at: Option<DateTime<Utc>>,
}

impl From<Grant> for AccessToken {
    fn from(grant: Grant) -> Self {
        Self {
            token: grant.access_token,
            expires_at: grant.expires_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(expires_in_secs: Option<i64>) -> Grant {
        Grant {
            access_token: "a".into(),
            refresh_token: None,
            expires_at: expires_in_secs.map(|s| Utc::now() + chrono::Duration::seconds(s)),
            scopes: vec![],
        }
    }

    #[test]
    fn expiry_applies_the_skew() {
        assert!(!grant(None).is_expired());
        assert!(!grant(Some(EXPIRY_SKEW_SECS + 30)).is_expired());
        assert!(grant(Some(EXPIRY_SKEW_SECS - 30)).is_expired());
        assert!(grant(Some(-1)).is_expired());
    }
}
