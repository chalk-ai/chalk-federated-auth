//! Reading a token endpoint's answer: provider quirks and what an error means
//! for the stored grant.

use chrono::{DateTime, Utc};
use oauth2::basic::BasicErrorResponse;
use oauth2::{EmptyExtraTokenFields, RequestTokenError, StandardTokenResponse, TokenResponse};

use crate::grant::Grant;
use crate::refresh::{RedeemFailure, Refreshed};

/// OAuth error codes from a token endpoint that mean the refresh grant itself
/// is gone, so retrying it can never succeed: RFC 6749 §5.2 `invalid_grant`
/// (expired, revoked, or already-rotated refresh token), plus Slack's
/// equivalents, which arrive as `ok:false` errors (see
/// [`normalize_token_response`]): `invalid_auth`, `token_revoked`, and
/// `invalid_refresh_token`.
pub const DEAD_GRANT_ERRORS: &[&str] = &[
    "invalid_grant",
    "invalid_auth",
    "token_revoked",
    "invalid_refresh_token",
];

/// Provider error codes safe to show or log verbatim. Anything else becomes
/// `unknown_oauth_error`, so arbitrary provider text never reaches a caller.
const SAFE_ERROR_CODES: &[&str] = &[
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
    "access_denied",
    "server_error",
    "temporarily_unavailable",
    "ratelimited",
    "invalid_auth",
    "token_revoked",
    "invalid_refresh_token",
];

/// `code` when it is a known OAuth error code, else `unknown_oauth_error`.
pub fn safe_oauth_error(code: &str) -> &'static str {
    SAFE_ERROR_CODES
        .iter()
        .copied()
        .find(|known| *known == code)
        .unwrap_or("unknown_oauth_error")
}

/// Turn a Slack-style error — HTTP 200 with `{"ok": false, "error": "…"}`,
/// which Slack's `oauth.v2.access` / `oauth.v2.user.access` return instead
/// of an RFC 6749 §5.2 error — into the standard shape (HTTP 400,
/// `{"error": "…"}`), so the oauth2 client reports a server error with that
/// code rather than a token-response parse failure, and refresh failures are
/// classified like any other provider's (see [`DEAD_GRANT_ERRORS`]). Every
/// other response passes through untouched.
pub fn normalize_token_response(mut response: oauth2::HttpResponse) -> oauth2::HttpResponse {
    if response.status_code != oauth2::http::StatusCode::OK {
        return response;
    }
    let Ok(body) = serde_json::from_slice::<serde_json::Value>(&response.body) else {
        return response;
    };
    if body.get("ok") != Some(&serde_json::Value::Bool(false)) {
        return response;
    }
    let code = body
        .get("error")
        .and_then(|e| e.as_str())
        .filter(|e| !e.is_empty())
        .unwrap_or("unknown_error");
    response.status_code = oauth2::http::StatusCode::BAD_REQUEST;
    response.body = serde_json::to_vec(&serde_json::json!({
        "error": code,
        "error_description": format!("provider answered ok:false ({code})"),
    }))
    .unwrap_or_default();
    response
}

impl RedeemFailure {
    /// What a failed refresh request means for the stored grant. `detail` is
    /// the caller's safe description of `error` (never provider free text),
    /// kept for errors and logs.
    pub fn classify<RE: std::error::Error + 'static>(
        error: &RequestTokenError<RE, BasicErrorResponse>,
        detail: String,
    ) -> Self {
        match error {
            RequestTokenError::ServerResponse(response) => {
                let code = response.error().as_ref();
                if DEAD_GRANT_ERRORS.contains(&code) {
                    Self::DeadGrant(code.to_string())
                } else if code == "invalid_client" {
                    Self::InvalidClient(detail)
                } else {
                    Self::Transient(detail)
                }
            }
            _ => Self::Transient(detail),
        }
    }
}

/// The grant a successful token response carries. Scopes are empty when the
/// response names none; see [`Refreshed::from_response`] for refreshes.
pub fn grant_from_response<TT: oauth2::TokenType>(
    response: &StandardTokenResponse<EmptyExtraTokenFields, TT>,
) -> Grant {
    let expires_at: Option<DateTime<Utc>> = response
        .expires_in()
        .and_then(|d| chrono::Duration::from_std(d).ok())
        .map(|d| Utc::now() + d);

    let scopes: Vec<String> = response
        .scopes()
        .map(|s| s.iter().map(|s| s.to_string()).collect())
        .unwrap_or_default();

    Grant {
        access_token: response.access_token().secret().clone(),
        refresh_token: response.refresh_token().map(|t| t.secret().clone()),
        expires_at,
        scopes,
    }
}

impl Refreshed {
    /// A refresh response, remembering whether it named scopes: one that
    /// didn't keeps the stored grant's.
    pub fn from_response<TT: oauth2::TokenType>(
        response: &StandardTokenResponse<EmptyExtraTokenFields, TT>,
    ) -> Self {
        Self {
            grant: grant_from_response(response),
            scopes_returned: response.scopes().is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oauth2::basic::BasicErrorResponseType;
    use oauth2::http::{HeaderMap, StatusCode};

    fn response(status: StatusCode, body: serde_json::Value) -> oauth2::HttpResponse {
        oauth2::HttpResponse {
            status_code: status,
            headers: HeaderMap::new(),
            body: serde_json::to_vec(&body).unwrap(),
        }
    }

    #[test]
    fn slack_ok_false_becomes_a_standard_error() {
        let normalized = normalize_token_response(response(
            StatusCode::OK,
            serde_json::json!({"ok": false, "error": "token_revoked"}),
        ));
        assert_eq!(normalized.status_code, StatusCode::BAD_REQUEST);
        let body: serde_json::Value = serde_json::from_slice(&normalized.body).unwrap();
        assert_eq!(body["error"], "token_revoked");
    }

    #[test]
    fn other_responses_pass_through() {
        for (status, body) in [
            (
                StatusCode::OK,
                serde_json::json!({"ok": true, "access_token": "x"}),
            ),
            (StatusCode::OK, serde_json::json!({"access_token": "x"})),
            (StatusCode::BAD_REQUEST, serde_json::json!({"ok": false})),
        ] {
            let expected = serde_json::to_vec(&body).unwrap();
            let normalized = normalize_token_response(response(status, body));
            assert_eq!(normalized.status_code, status);
            assert_eq!(normalized.body, expected);
        }
    }

    #[test]
    fn unknown_codes_are_not_echoed() {
        assert_eq!(safe_oauth_error("invalid_grant"), "invalid_grant");
        assert_eq!(safe_oauth_error("<script>"), "unknown_oauth_error");
    }

    fn server_error(code: &str) -> RequestTokenError<std::io::Error, BasicErrorResponse> {
        let kind = match code {
            "invalid_grant" => BasicErrorResponseType::InvalidGrant,
            "invalid_client" => BasicErrorResponseType::InvalidClient,
            other => BasicErrorResponseType::Extension(other.to_string()),
        };
        RequestTokenError::ServerResponse(BasicErrorResponse::new(kind, None, None))
    }

    #[test]
    fn classification_follows_the_error_code() {
        for code in DEAD_GRANT_ERRORS {
            assert_eq!(
                RedeemFailure::classify(&server_error(code), "d".into()),
                RedeemFailure::DeadGrant(code.to_string())
            );
        }
        assert_eq!(
            RedeemFailure::classify(&server_error("invalid_client"), "d".into()),
            RedeemFailure::InvalidClient("d".into())
        );
        assert_eq!(
            RedeemFailure::classify(&server_error("temporarily_unavailable"), "d".into()),
            RedeemFailure::Transient("d".into())
        );
        let network: RequestTokenError<std::io::Error, BasicErrorResponse> =
            RequestTokenError::Request(std::io::Error::other("down"));
        assert_eq!(
            RedeemFailure::classify(&network, "d".into()),
            RedeemFailure::Transient("d".into())
        );
    }
}
