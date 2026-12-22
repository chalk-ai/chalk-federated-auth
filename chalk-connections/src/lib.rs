//! The OAuth connection engine shared by Chalk services.
//!
//! Extracted from chalk-mcp-gateway's `src/auth/oauth.rs` so the gateway, a
//! standalone chalk-controller or chalk-router, and the metadata plane's
//! connection broker refresh and classify grants the same way. Storage and
//! HTTP stay with each service: the engine reaches a stored grant through
//! [`refresh::GrantSlot`] and a provider's token endpoint through
//! [`refresh::Refresher`], so a service keeps its own tables, write fences
//! and egress policy.
//!
//! - [`grant`]: a stored grant and the access token handed to callers.
//! - [`refresh`]: [`refresh::access_token`], which returns a usable access
//!   token and refreshes it under the grant's lease so that only one caller
//!   at a time spends a (possibly rotating) refresh token.
//! - [`token_response`]: what a token endpoint's answer means: dead grants,
//!   rejected clients, transient failures, and providers that report errors
//!   with HTTP 200.

pub mod grant;
pub mod refresh;
pub mod token_response;

pub use grant::{AccessToken, Grant, EXPIRY_SKEW_SECS};
pub use refresh::{
    access_token, GrantSlot, RedeemFailure, RefreshError, RefreshLease, Refreshed, Refresher,
};
