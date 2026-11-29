//! The refresh engine against an in-memory grant slot and a scripted provider.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chalk_connections::refresh::{REFRESH_LEASE_TTL, REFRESH_WAIT};
use chalk_connections::{
    access_token, AccessToken, Grant, GrantSlot, RedeemFailure, RefreshError, RefreshLease,
    Refreshed, Refresher,
};
use chrono::Utc;
use uuid::Uuid;

#[derive(Default)]
struct SlotState {
    grant: Option<Grant>,
    lease: Option<(Uuid, tokio::time::Instant)>,
    /// Make the next `put_refreshed` lose, as if a reconnect replaced the grant.
    lose_next_write: Option<Grant>,
}

#[derive(Clone, Default)]
struct MemSlot {
    state: Arc<Mutex<SlotState>>,
    shared: bool,
}

impl MemSlot {
    fn with(grant: Grant) -> Self {
        let slot = Self::default();
        slot.state.lock().unwrap().grant = Some(grant);
        slot
    }
    fn grant(&self) -> Option<Grant> {
        self.state.lock().unwrap().grant.clone()
    }
    fn hold_lease(&self, ttl: Duration) {
        self.state.lock().unwrap().lease =
            Some((Uuid::new_v4(), tokio::time::Instant::now() + ttl));
    }
    fn lease_held(&self) -> bool {
        self.state.lock().unwrap().lease.is_some()
    }
}

#[async_trait]
impl GrantSlot for MemSlot {
    type Error = String;
    fn owner_label(&self) -> &str {
        "github"
    }
    fn subject(&self) -> &str {
        "alice"
    }
    async fn get(&self) -> Result<Option<Grant>, String> {
        Ok(self.grant())
    }
    async fn try_acquire_refresh_lease(
        &self,
        owner: Uuid,
        ttl: Duration,
    ) -> Result<RefreshLease, String> {
        let mut s = self.state.lock().unwrap();
        let Some(grant) = s.grant.clone() else {
            return Ok(RefreshLease::Missing);
        };
        let now = tokio::time::Instant::now();
        if matches!(s.lease, Some((_, until)) if until > now) {
            return Ok(RefreshLease::Held);
        }
        s.lease = Some((owner, now + ttl));
        Ok(RefreshLease::Acquired(grant))
    }
    async fn release_refresh_lease(&self, owner: Uuid) -> Result<(), String> {
        let mut s = self.state.lock().unwrap();
        if matches!(s.lease, Some((o, _)) if o == owner) {
            s.lease = None;
        }
        Ok(())
    }
    async fn put_refreshed(&self, owner: Uuid, grant: &Grant) -> Result<bool, String> {
        let mut s = self.state.lock().unwrap();
        if let Some(replacement) = s.lose_next_write.take() {
            s.grant = Some(replacement);
            s.lease = None;
            return Ok(false);
        }
        if !matches!(s.lease, Some((o, _)) if o == owner) {
            return Ok(false);
        }
        s.grant = Some(grant.clone());
        s.lease = None;
        Ok(true)
    }
    async fn delete_leased(&self, owner: Uuid) -> Result<(), String> {
        let mut s = self.state.lock().unwrap();
        if matches!(s.lease, Some((o, _)) if o == owner) {
            s.grant = None;
            s.lease = None;
        }
        Ok(())
    }
    async fn is_shared(&self) -> Result<bool, String> {
        Ok(self.shared)
    }
}

/// A provider that answers each redeem with the next scripted outcome.
#[derive(Default)]
struct Provider {
    outcomes: Mutex<VecDeque<Result<Refreshed, RedeemFailure>>>,
    redeemed: Mutex<Vec<String>>,
    no_client: bool,
    forget_client: bool,
    forgotten: AtomicUsize,
    delay: Option<Duration>,
}

impl Provider {
    fn answering(outcomes: Vec<Result<Refreshed, RedeemFailure>>) -> Self {
        Self {
            outcomes: Mutex::new(outcomes.into()),
            ..Self::default()
        }
    }
    fn redeemed(&self) -> Vec<String> {
        self.redeemed.lock().unwrap().clone()
    }
}

#[async_trait]
impl Refresher for Provider {
    type Error = String;
    type Client = ();
    async fn client(&self) -> Result<Option<()>, String> {
        Ok((!self.no_client).then_some(()))
    }
    async fn redeem(&self, _: &(), refresh_token: &str) -> Result<Refreshed, RedeemFailure> {
        self.redeemed
            .lock()
            .unwrap()
            .push(refresh_token.to_string());
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }
        self.outcomes
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected redeem")
    }
    async fn forget_rejected_client(&self, _: &()) -> Result<bool, String> {
        self.forgotten.fetch_add(1, Ordering::SeqCst);
        Ok(self.forget_client)
    }
}

fn grant(access: &str, refresh: Option<&str>, expires_in_secs: Option<i64>) -> Grant {
    Grant {
        access_token: access.into(),
        refresh_token: refresh.map(Into::into),
        expires_at: expires_in_secs.map(|s| Utc::now() + chrono::Duration::seconds(s)),
        scopes: vec!["repo".into()],
    }
}

fn refreshed(access: &str, refresh: Option<&str>) -> Result<Refreshed, RedeemFailure> {
    Ok(Refreshed {
        grant: Grant {
            scopes: vec![],
            ..grant(access, refresh, Some(3600))
        },
        scopes_returned: false,
    })
}

fn token(result: Result<Option<AccessToken>, RefreshError<String>>) -> Option<String> {
    result.expect("access_token failed").map(|t| t.token)
}

#[tokio::test]
async fn fresh_grant_is_returned_without_a_refresh() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(3600)));
    let provider = Provider::default();
    assert_eq!(
        token(access_token(&slot, &provider, None).await),
        Some("a1".into())
    );
    assert!(provider.redeemed().is_empty());
}

#[tokio::test]
async fn missing_grant_is_not_connected() {
    let slot = MemSlot::default();
    assert_eq!(
        token(access_token(&slot, &Provider::default(), None).await),
        None
    );
}

#[tokio::test]
async fn expired_grant_refreshes_and_keeps_an_unrotated_refresh_token_and_scopes() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    let provider = Provider::answering(vec![refreshed("a2", None)]);
    assert_eq!(
        token(access_token(&slot, &provider, None).await),
        Some("a2".into())
    );
    assert_eq!(provider.redeemed(), vec!["r1"]);
    let stored = slot.grant().unwrap();
    assert_eq!(stored.refresh_token.as_deref(), Some("r1"));
    assert_eq!(stored.scopes, vec!["repo"]);
    assert!(!slot.lease_held());
}

#[tokio::test]
async fn rotated_refresh_token_and_returned_scopes_replace_the_stored_ones() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    let provider = Provider::answering(vec![Ok(Refreshed {
        grant: Grant {
            scopes: vec!["read".into()],
            ..grant("a2", Some("r2"), Some(3600))
        },
        scopes_returned: true,
    })]);
    access_token(&slot, &provider, None).await.unwrap();
    let stored = slot.grant().unwrap();
    assert_eq!(stored.refresh_token.as_deref(), Some("r2"));
    assert_eq!(stored.scopes, vec!["read"]);
}

#[tokio::test]
async fn a_rejected_token_forces_a_refresh_once() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(3600)));
    let provider = Provider::answering(vec![refreshed("a2", Some("r2"))]);
    assert_eq!(
        token(access_token(&slot, &provider, Some("a1")).await),
        Some("a2".into())
    );
    // A second caller that saw the same 401 gets the new token without a refresh.
    assert_eq!(
        token(access_token(&slot, &provider, Some("a1")).await),
        Some("a2".into())
    );
    assert_eq!(provider.redeemed(), vec!["r1"]);
}

#[tokio::test]
async fn concurrent_refreshes_spend_a_rotating_refresh_token_once() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    let provider = Arc::new(Provider {
        delay: Some(Duration::from_millis(250)),
        ..Provider::answering(vec![refreshed("a2", Some("r2"))])
    });
    let calls = (0..8).map(|_| {
        let (slot, provider) = (slot.clone(), provider.clone());
        tokio::spawn(async move { token(access_token(&slot, &*provider, None).await) })
    });
    for call in calls {
        assert_eq!(call.await.unwrap(), Some("a2".into()));
    }
    assert_eq!(provider.redeemed(), vec!["r1"]);
}

#[tokio::test(start_paused = true)]
async fn a_lease_held_past_the_wait_is_unavailable() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    slot.hold_lease(REFRESH_WAIT * 2);
    let result = access_token(&slot, &Provider::default(), None).await;
    assert!(matches!(result, Err(RefreshError::Unavailable)));
}

#[tokio::test(start_paused = true)]
async fn a_dead_holders_lease_is_taken_over_after_its_ttl() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    slot.hold_lease(REFRESH_LEASE_TTL);
    let provider = Provider::answering(vec![refreshed("a2", None)]);
    assert_eq!(
        token(access_token(&slot, &provider, None).await),
        Some("a2".into())
    );
}

#[tokio::test]
async fn a_dead_grant_is_deleted() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    let provider = Provider::answering(vec![Err(RedeemFailure::DeadGrant("invalid_grant".into()))]);
    assert_eq!(token(access_token(&slot, &provider, None).await), None);
    assert!(slot.grant().is_none());
}

#[tokio::test]
async fn a_transient_failure_keeps_the_grant_and_releases_the_lease() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    let provider = Provider::answering(vec![Err(RedeemFailure::Transient("HTTP 503".into()))]);
    let result = access_token(&slot, &provider, None).await;
    assert!(matches!(result, Err(RefreshError::Unavailable)));
    assert!(slot.grant().is_some());
    assert!(!slot.lease_held());
}

#[tokio::test(start_paused = true)]
async fn a_slow_token_endpoint_is_unavailable() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    let provider = Provider {
        delay: Some(Duration::from_secs(60)),
        ..Provider::answering(vec![refreshed("a2", None)])
    };
    let result = access_token(&slot, &provider, None).await;
    assert!(matches!(result, Err(RefreshError::Unavailable)));
    assert!(!slot.lease_held());
}

#[tokio::test]
async fn a_forgotten_client_strands_the_grant() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    let provider = Provider {
        forget_client: true,
        ..Provider::answering(vec![Err(RedeemFailure::InvalidClient(
            "invalid_client".into(),
        ))])
    };
    assert_eq!(token(access_token(&slot, &provider, None).await), None);
    assert!(slot.grant().is_none());
    assert_eq!(provider.forgotten.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_kept_client_fails_the_refresh_and_keeps_the_grant() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    let provider = Provider::answering(vec![Err(RedeemFailure::InvalidClient(
        "invalid_client".into(),
    ))]);
    let result = access_token(&slot, &provider, None).await;
    assert!(matches!(result, Err(RefreshError::ClientRejected(d)) if d == "invalid_client"));
    assert!(slot.grant().is_some());
}

#[tokio::test]
async fn no_usable_client_deletes_the_grant() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    let provider = Provider {
        no_client: true,
        ..Provider::default()
    };
    assert_eq!(token(access_token(&slot, &provider, None).await), None);
    assert!(slot.grant().is_none());
}

#[tokio::test]
async fn an_unrefreshable_private_grant_is_deleted_once_expired() {
    let slot = MemSlot::with(grant("a1", None, Some(-10)));
    assert_eq!(
        token(access_token(&slot, &Provider::default(), None).await),
        None
    );
    assert!(slot.grant().is_none());
}

#[tokio::test]
async fn an_unrefreshable_shared_grant_lives_until_it_expires() {
    // Inside the refresh skew, but not yet expired.
    let slot = MemSlot {
        shared: true,
        ..MemSlot::with(grant("a1", None, Some(30)))
    };
    assert_eq!(
        token(access_token(&slot, &Provider::default(), None).await),
        Some("a1".into())
    );
    assert!(!slot.lease_held());
    // Once the upstream rejects it, the caller gets the rejection and it stays linked.
    let result = access_token(&slot, &Provider::default(), Some("a1")).await;
    assert!(matches!(result, Err(RefreshError::RejectedWithoutRefresh)));
    assert!(slot.grant().is_some());
}

#[tokio::test]
async fn a_lost_write_returns_the_replacement_when_it_is_usable() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    slot.state.lock().unwrap().lose_next_write = Some(grant("relinked", Some("rx"), Some(3600)));
    let provider = Provider::answering(vec![refreshed("a2", None)]);
    assert_eq!(
        token(access_token(&slot, &provider, None).await),
        Some("relinked".into())
    );
}

#[tokio::test]
async fn a_lost_write_to_an_expired_replacement_asks_for_a_retry() {
    let slot = MemSlot::with(grant("a1", Some("r1"), Some(-10)));
    slot.state.lock().unwrap().lose_next_write = Some(grant("stale", Some("rx"), Some(-5)));
    let provider = Provider::answering(vec![refreshed("a2", None)]);
    let result = access_token(&slot, &provider, None).await;
    assert!(matches!(result, Err(RefreshError::LinkChanged)));
}
