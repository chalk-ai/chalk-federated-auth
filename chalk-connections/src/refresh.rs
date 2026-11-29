//! Returning a usable access token, refreshing it under the grant's lease.
//!
//! Providers that rotate refresh tokens (Atlassian, among others) reject the
//! second use of one with `invalid_grant`. A service with several replicas
//! that refreshed the same grant at once would unlink a user whose refresh
//! actually succeeded elsewhere. [`access_token`] therefore refreshes only
//! while holding the grant's refresh lease, a row-level claim the service's
//! [`GrantSlot`] implements (a compare-and-swap on lease columns, not a
//! database lock, so it works through transaction-mode PgBouncer).
//!
//! The lease holder re-checks whether the grant it claimed still needs a
//! refresh, since a previous holder may have just finished, and refreshes only
//! if it does. Everyone else polls until the lease is released, then claims it
//! and finds the winner's token. A holder that dies leaves its lease to expire
//! after [`REFRESH_LEASE_TTL`]; the next claim after that refreshes as usual.

use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

use crate::grant::{AccessToken, Grant};

/// Upper bound on one token-endpoint refresh request. Kept well under
/// [`REFRESH_LEASE_TTL`] so a live lease holder gives up before its lease can
/// expire and let a second replica spend the same refresh token.
pub const REFRESH_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a refresh lease is held before another replica may take it over.
/// This is the recovery time after a replica dies mid-refresh.
pub const REFRESH_LEASE_TTL: Duration = Duration::from_secs(30);
/// How long a caller waits on another replica's lease before giving up with a
/// transient error: one full TTL plus slack, so a waiter can always take over
/// a dead holder's lease within one wait.
pub const REFRESH_WAIT: Duration = Duration::from_secs(35);
/// Poll interval while another replica holds the lease.
pub const REFRESH_POLL: Duration = Duration::from_millis(100);

/// Outcome of [`GrantSlot::try_acquire_refresh_lease`].
#[derive(Debug)]
pub enum RefreshLease {
    /// The caller holds the lease; the grant as of the claim.
    Acquired(Grant),
    /// Another caller holds an unexpired lease.
    Held,
    /// No grant: the subject is not connected.
    Missing,
}

/// One stored grant, as the service that owns its storage exposes it. The
/// slot carries the grant's key and any write fence the service applies, so
/// the engine never needs to know how grants are keyed.
#[async_trait]
pub trait GrantSlot: Send + Sync {
    type Error: Send + std::fmt::Display;

    /// What the grant belongs to, for logs (the gateway's backend name). It is
    /// logged as `backend` so existing log queries keep matching.
    fn owner_label(&self) -> &str;
    /// Whose grant this is, for logs. Logged as `user`.
    fn subject(&self) -> &str;

    async fn get(&self) -> Result<Option<Grant>, Self::Error>;
    /// Claim the grant's refresh lease for `owner` until `ttl` from now,
    /// unless another owner holds an unexpired one.
    async fn try_acquire_refresh_lease(
        &self,
        owner: Uuid,
        ttl: Duration,
    ) -> Result<RefreshLease, Self::Error>;
    /// Release `owner`'s lease. A no-op when `owner` no longer holds it.
    async fn release_refresh_lease(&self, owner: Uuid) -> Result<(), Self::Error>;
    /// Store a refreshed grant and release the lease, only while `owner` still
    /// holds it. `false` means a newer link or refresh owns the grant.
    async fn put_refreshed(&self, owner: Uuid, grant: &Grant) -> Result<bool, Self::Error>;
    /// Delete the grant, only while `owner` still holds its lease.
    async fn delete_leased(&self, owner: Uuid) -> Result<(), Self::Error>;
    /// Whether the grant is shared (the gateway's config-owned grants). A
    /// shared grant without a refresh token stays usable until it expires
    /// instead of being deleted as soon as it needs a refresh.
    async fn is_shared(&self) -> Result<bool, Self::Error>;
    /// The grant to return after [`Self::put_refreshed`] stored `written`. The
    /// default returns it; a slot whose reads are fenced re-reads instead.
    async fn after_refresh(&self, written: Grant) -> Result<Option<Grant>, Self::Error> {
        Ok(Some(written))
    }
}

/// A successful refresh response.
#[derive(Clone, Debug)]
pub struct Refreshed {
    /// The response's grant. A missing refresh token keeps the stored one,
    /// since some providers don't rotate it.
    pub grant: Grant,
    /// Whether the response named scopes; when it didn't, the stored ones stay.
    pub scopes_returned: bool,
}

/// Why a refresh request failed, and so what happens to the stored grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedeemFailure {
    /// The provider authoritatively rejected the grant; the code is kept for
    /// the log line. The grant is deleted and the subject must reconnect.
    DeadGrant(String),
    /// RFC 6749 `invalid_client`: the provider doesn't accept the client
    /// itself. See [`Refresher::forget_rejected_client`].
    InvalidClient(String),
    /// Network failure, a 5xx, an unparseable body, or any other error code:
    /// keep the grant and let a later call try again.
    Transient(String),
}

/// A provider's token endpoint, as the service reaches it.
#[async_trait]
pub trait Refresher: Send + Sync {
    type Error: Send;
    /// The resolved OAuth client (endpoints, credentials) a refresh uses.
    type Client: Send + Sync;

    /// The client that can redeem this grant's refresh token, or `None` when
    /// no client can (the grant's dynamically registered client is gone or its
    /// secret expired); the grant is then deleted so the subject reconnects.
    async fn client(&self) -> Result<Option<Self::Client>, Self::Error>;
    /// Spend `refresh_token`. Called under [`REFRESH_REQUEST_TIMEOUT`].
    async fn redeem(
        &self,
        client: &Self::Client,
        refresh_token: &str,
    ) -> Result<Refreshed, RedeemFailure>;
    /// The provider answered `invalid_client`. Return `true` when the client
    /// was confirmed bad and forgotten, which also strands the grant (its
    /// refresh token belongs to that client); `false` keeps both and the
    /// refresh fails with [`RefreshError::ClientRejected`].
    async fn forget_rejected_client(&self, client: &Self::Client) -> Result<bool, Self::Error>;
}

/// Why [`access_token`] could not return a token.
#[derive(Debug)]
pub enum RefreshError<E> {
    /// The slot or refresher failed.
    Store(E),
    /// Retry later: another refresh held the lease too long, the provider
    /// timed out, or it failed transiently.
    Unavailable,
    /// The upstream rejected a shared grant that has no refresh token. The
    /// grant stays connected; the caller receives the rejection.
    RejectedWithoutRefresh,
    /// The provider refused the client (`invalid_client`) and it was kept.
    /// Carries the safe description from [`RedeemFailure::InvalidClient`].
    ClientRejected(String),
    /// The grant changed while this call refreshed it and the new one is not
    /// usable yet; retry the request.
    LinkChanged,
}

impl<E> From<E> for RefreshError<E> {
    fn from(error: E) -> Self {
        Self::Store(error)
    }
}

/// A usable access token for `slot`'s grant, refreshing it first when it is
/// expired or is `rejected` (the token the upstream just answered 401 to).
/// `Ok(None)` when the subject has no grant, or the grant turned out dead and
/// was deleted, so the subject must reconnect.
///
/// When `rejected` is set but the stored grant already holds a different,
/// unexpired token (another call refreshed first), that token is returned
/// without spending the refresh token.
pub async fn access_token<S, R>(
    slot: &S,
    refresher: &R,
    rejected: Option<&str>,
) -> Result<Option<AccessToken>, RefreshError<S::Error>>
where
    S: GrantSlot,
    R: Refresher<Error = S::Error>,
{
    let Some(stored) = slot.get().await? else {
        return Ok(None);
    };
    if !stored.is_expired() && rejected != Some(stored.access_token.as_str()) {
        return Ok(Some(stored.into()));
    }
    refresh_coordinated(slot, refresher, rejected).await
}

async fn refresh_coordinated<S, R>(
    slot: &S,
    refresher: &R,
    rejected: Option<&str>,
) -> Result<Option<AccessToken>, RefreshError<S::Error>>
where
    S: GrantSlot,
    R: Refresher<Error = S::Error>,
{
    let owner = Uuid::new_v4();
    let deadline = tokio::time::Instant::now() + REFRESH_WAIT;
    loop {
        match slot
            .try_acquire_refresh_lease(owner, REFRESH_LEASE_TTL)
            .await?
        {
            RefreshLease::Missing => return Ok(None),
            RefreshLease::Held => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(RefreshError::Unavailable);
                }
                tokio::time::sleep(REFRESH_POLL).await;
            }
            RefreshLease::Acquired(current) => {
                let forced = rejected == Some(current.access_token.as_str());
                if !forced && !current.is_expired() {
                    slot.release_refresh_lease(owner).await?;
                    return Ok(Some(current.into()));
                }
                let result = refresh_leased(slot, refresher, owner, current, forced).await;
                if result.is_err() {
                    // Let the next caller retry now rather than after the TTL.
                    if let Err(e) = slot.release_refresh_lease(owner).await {
                        tracing::warn!(backend = %slot.owner_label(), "releasing refresh lease: {e}");
                    }
                }
                return result;
            }
        }
    }
}

/// Spend `stored`'s refresh token while holding `owner`'s lease. A dead grant
/// deletes it and yields `Ok(None)`; a transient failure errors and leaves the
/// grant for the next call to retry.
async fn refresh_leased<S, R>(
    slot: &S,
    refresher: &R,
    owner: Uuid,
    stored: Grant,
    forced: bool,
) -> Result<Option<AccessToken>, RefreshError<S::Error>>
where
    S: GrantSlot,
    R: Refresher<Error = S::Error>,
{
    let backend = slot.owner_label();
    let user = slot.subject();
    let Some(refresh_token) = stored.refresh_token.clone() else {
        // The refresh skew leaves time to obtain a replacement. A shared
        // grant with no refresh credential can still be used until it expires.
        if stored.expires_at.is_none_or(|expires| expires > Utc::now()) && slot.is_shared().await? {
            if forced {
                return Err(RefreshError::RejectedWithoutRefresh);
            }
            slot.release_refresh_lease(owner).await?;
            return Ok(Some(stored.into()));
        }
        // Expired (or rejected) and unrefreshable — drop it so the subject reconnects.
        slot.delete_leased(owner).await?;
        return authoritative_token(slot).await;
    };

    let Some(client) = refresher.client().await? else {
        // The client this grant was issued to is gone or its secret expired:
        // no other client can redeem the refresh token, so the subject
        // reconnects, which registers a new client.
        tracing::info!(
            backend = %backend,
            user = %user,
            "no usable DCR client for this token; unlinking so the user re-authorizes"
        );
        slot.delete_leased(owner).await?;
        return authoritative_token(slot).await;
    };

    let refreshed = match tokio::time::timeout(
        REFRESH_REQUEST_TIMEOUT,
        refresher.redeem(&client, &refresh_token),
    )
    .await
    {
        Ok(Ok(refreshed)) => refreshed,
        Ok(Err(RedeemFailure::DeadGrant(code))) => {
            tracing::warn!(
                backend = %backend,
                user = %user,
                error = %code,
                "refresh grant is dead; unlinking so the user re-authorizes"
            );
            // A reconnect meanwhile drops the lease, so it survives this.
            slot.delete_leased(owner).await?;
            return authoritative_token(slot).await;
        }
        Ok(Err(RedeemFailure::InvalidClient(detail))) => {
            if refresher.forget_rejected_client(&client).await? {
                // The refresh token belongs to the forgotten client, so it can't be
                // used with the next one: the subject reconnects against a new client.
                slot.delete_leased(owner).await?;
                return authoritative_token(slot).await;
            }
            return Err(RefreshError::ClientRejected(detail));
        }
        Ok(Err(RedeemFailure::Transient(detail))) => {
            tracing::warn!(backend = %backend, error = %detail, "OAuth refresh temporarily unavailable");
            return Err(RefreshError::Unavailable);
        }
        Err(_) => return Err(RefreshError::Unavailable),
    };

    let Refreshed {
        grant: mut new_grant,
        scopes_returned,
    } = refreshed;
    // Some IdPs don't rotate refresh tokens — keep the old one if absent.
    if new_grant.refresh_token.is_none() {
        new_grant.refresh_token = stored.refresh_token;
    }
    if !scopes_returned {
        new_grant.scopes = stored.scopes;
    }
    if !slot.put_refreshed(owner, &new_grant).await? {
        // A newer link or refresh owns the grant. Never hand out the obsolete token.
        return authoritative_token(slot).await;
    }
    Ok(slot.after_refresh(new_grant).await?.map(Into::into))
}

/// Return only an authoritative, usable token after losing a conditional write.
async fn authoritative_token<S: GrantSlot>(
    slot: &S,
) -> Result<Option<AccessToken>, RefreshError<S::Error>> {
    match slot.get().await? {
        None => Ok(None),
        Some(grant) if !grant.is_expired() => Ok(Some(grant.into())),
        Some(_) => Err(RefreshError::LinkChanged),
    }
}
