//! Governed sessions for Substrate actors.
//!
//! Each actor gets one admitted session and, per brokered service, one grant.
//! The fleet decides every brokered request. A grant that was revoked is not
//! replaced until it would have expired, so revoking it stops the actor.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sendbox_governance::{
    AuthorityRef, Clock, CredentialGrant, Decision, DenyReason, GovernanceError, GrantId,
    GrantRequest, RequestContext, ServiceId, SessionRef,
};
use sendbox_security::provenance::TrustStore;
use thiserror::Error;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;

use crate::actor::ActorId;
use crate::client::{FleetClient, FleetError};
use crate::config::{AtespaceSettings, Config, Limits};
use crate::policy::{EgressRequest, Policy, PolicyError, Refusal, Route, trust_digest};

/// Substrate's gateway gives up after two seconds. Answering first keeps the
/// reason visible.
const DECISION_DEADLINE: Duration = Duration::from_millis(1500);
/// Renew a lease that ends sooner than this.
const RENEW_MARGIN_SECONDS: u64 = 10;
const END_CONCURRENCY: usize = 16;

#[derive(Debug, Error)]
pub enum GovernorError {
    #[error("fleet.trust: {0}")]
    Trust(String),
    #[error(transparent)]
    Governance(#[from] GovernanceError),
    #[error("governance service: {0}")]
    Fleet(#[from] FleetError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
}

struct Atespace {
    settings: AtespaceSettings,
    current: AsyncMutex<Option<Loaded>>,
}

struct Loaded {
    policy: Arc<Policy>,
    at_unix: u64,
}

struct Actor {
    last_used_unix: AtomicU64,
    state: AsyncMutex<ActorState>,
}

#[derive(Default)]
struct ActorState {
    session: Option<Session>,
    /// Sent for admission without a confirmed answer.
    unconfirmed: Option<SessionRef>,
    /// Services whose grant was revoked, until that grant would have expired.
    revoked_until: BTreeMap<ServiceId, u64>,
}

struct Session {
    id: SessionRef,
    policy: Arc<Policy>,
    grants: BTreeMap<ServiceId, CredentialGrant>,
}

/// A decision that may need another attempt with fresh state.
enum Attempt {
    Refused(Refusal),
    /// The profile or session is no longer current.
    Stale,
}

impl From<Refusal> for Attempt {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

pub struct Governor {
    client: Arc<FleetClient>,
    clock: Arc<dyn Clock>,
    authority: AuthorityRef,
    trust: TrustStore,
    atespaces: BTreeMap<String, Atespace>,
    limits: Limits,
    actors: Mutex<HashMap<ActorId, Arc<Actor>>>,
}

impl Governor {
    pub fn new(config: &Config, clock: Arc<dyn Clock>) -> Result<Self, GovernorError> {
        Ok(Self {
            client: Arc::new(FleetClient::new(&config.fleet)?),
            clock,
            authority: AuthorityRef {
                id: config.fleet.authority.clone(),
                trust_sha256: trust_digest(&config.fleet)?,
            },
            trust: config
                .fleet
                .trust
                .clone()
                .into_store()
                .map_err(GovernorError::Trust)?,
            atespaces: config
                .atespaces
                .iter()
                .map(|(name, settings)| {
                    let atespace = Atespace {
                        settings: settings.clone(),
                        current: AsyncMutex::new(None),
                    };
                    (name.clone(), atespace)
                })
                .collect(),
            limits: config.limits,
            actors: Mutex::default(),
        })
    }

    /// Loads and verifies every atespace's profile, and reports each problem.
    pub async fn check(&self) -> Vec<(String, GovernorError)> {
        let mut problems = Vec::new();
        for (name, atespace) in &self.atespaces {
            if let Err(error) = self.load(name, atespace).await {
                problems.push((name.clone(), error));
            }
        }
        problems
    }

    /// Decides one egress request. Anything but `Ok` must block it.
    pub async fn decide(&self, actor: &ActorId, request: &EgressRequest) -> Result<(), Refusal> {
        tokio::time::timeout(DECISION_DEADLINE, self.decide_unbounded(actor, request))
            .await
            .unwrap_or_else(|_| {
                tracing::warn!(%actor, "the fleet did not answer in time");
                Err(Refusal::Unavailable)
            })
    }

    async fn decide_unbounded(&self, id: &ActorId, request: &EgressRequest) -> Result<(), Refusal> {
        let atespace = self
            .atespaces
            .get(&id.atespace)
            .ok_or(Refusal::UngovernedAtespace)?;
        for _ in 0..2 {
            let policy = self.policy(&id.atespace, atespace).await?;
            let route = policy.route(request)?;
            let actor = self.actor(id)?;
            match self.attempt(id, &actor, &policy, route, request).await {
                Ok(()) => return Ok(()),
                Err(Attempt::Refused(refusal)) => return Err(refusal),
                Err(Attempt::Stale) => forget(atespace, &policy).await,
            }
        }
        Err(Refusal::Fleet(DenyReason::StalePolicy))
    }

    async fn policy(&self, name: &str, atespace: &Atespace) -> Result<Arc<Policy>, Refusal> {
        let mut current = atespace.current.lock().await;
        let now = self.clock.now_unix();
        if let Some(loaded) = current.as_ref()
            && now.saturating_sub(loaded.at_unix) < self.limits.profile_refresh_seconds
            && loaded.policy.profile.check_validity(now).is_ok()
        {
            return Ok(Arc::clone(&loaded.policy));
        }
        match self.load(name, atespace).await {
            Ok(policy) => {
                let policy = Arc::new(policy);
                *current = Some(Loaded {
                    policy: Arc::clone(&policy),
                    at_unix: now,
                });
                Ok(policy)
            }
            Err(error) => {
                tracing::error!(atespace = name, %error, "no usable governance profile");
                Err(match error {
                    GovernorError::Fleet(_) => Refusal::Unavailable,
                    _ => Refusal::NotAdmitted,
                })
            }
        }
    }

    async fn load(&self, name: &str, atespace: &Atespace) -> Result<Policy, GovernorError> {
        let (caller, record) = tokio::try_join!(
            self.client.whoami(),
            self.client.profile(&atespace.settings.profile)
        )?;
        Ok(Policy::verify(
            name,
            &atespace.settings,
            self.authority.clone(),
            &self.trust,
            caller.principal,
            record,
            self.clock.now_unix(),
        )?)
    }

    fn actor(&self, id: &ActorId) -> Result<Arc<Actor>, Refusal> {
        let now = self.clock.now_unix();
        let mut actors = self.actors.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(actor) = actors.get(id) {
            actor.last_used_unix.store(now, Ordering::Relaxed);
            return Ok(Arc::clone(actor));
        }
        if actors.len() >= self.limits.max_actors {
            return Err(Refusal::TooManyActors);
        }
        let actor = Arc::new(Actor {
            last_used_unix: AtomicU64::new(now),
            state: AsyncMutex::default(),
        });
        actors.insert(id.clone(), Arc::clone(&actor));
        Ok(actor)
    }

    async fn attempt(
        &self,
        id: &ActorId,
        actor: &Actor,
        policy: &Arc<Policy>,
        route: Route,
        request: &EgressRequest,
    ) -> Result<(), Attempt> {
        let service = match route {
            Route::Domain => {
                let mut state = actor.state.lock().await;
                self.session(id, &mut state, policy).await?;
                return Ok(());
            }
            Route::Service(service) => service,
        };
        // A lapsed grant is replaced once. The fleet is asked before that,
        // because only its answer tells a lapsed grant from a revoked one.
        for _ in 0..2 {
            let (context, max_expires_at_unix) = {
                let mut state = actor.state.lock().await;
                self.context(id, &mut state, policy, &service, request)
                    .await?
            };
            let decision = self
                .client
                .authorize(&context)
                .await
                .map_err(|error| fleet_failure(id, "authorize", &error))?;
            let reason = match decision {
                Decision::Allow(_) => return Ok(()),
                Decision::Deny { reason } => reason,
            };
            match reason {
                DenyReason::StalePolicy => return Err(Attempt::Stale),
                DenyReason::Revoked | DenyReason::Expired | DenyReason::LeaseExpired => {
                    let mut state = actor.state.lock().await;
                    let ours = drop_grant(&mut state, &service, &context.grant_id);
                    if reason == DenyReason::Revoked {
                        // Another request may have replaced the session, which
                        // revokes its grants; that is not an operator's act.
                        if !ours {
                            return Err(Attempt::Stale);
                        }
                        tracing::warn!(actor = %id, %service, grant = %context.grant_id,
                            "grant revoked; the service stays closed to this actor");
                        state.revoked_until.insert(service, max_expires_at_unix);
                        return Err(Refusal::Fleet(reason).into());
                    }
                }
                reason => return Err(Refusal::Fleet(reason).into()),
            }
        }
        Err(Refusal::Fleet(DenyReason::LeaseExpired).into())
    }

    /// The actor's session under `policy`, admitted if there is none yet.
    async fn session<'a>(
        &self,
        id: &ActorId,
        state: &'a mut ActorState,
        policy: &Arc<Policy>,
    ) -> Result<&'a mut Session, Attempt> {
        let outdated = state
            .session
            .take_if(|session| session.policy.binding_sha256 != policy.binding_sha256)
            .map(|session| session.id);
        for session in outdated.into_iter().chain(state.unconfirmed.take()) {
            self.end_in_background(session);
        }
        if state.session.is_none() {
            let session = fleet_server::state::os_random()
                .and_then(|bytes| SessionRef::new(format!("{:032x}", u128::from_be_bytes(bytes))))
                .map_err(|error| {
                    tracing::error!(%error, "cannot create a session id");
                    Refusal::Unavailable
                })?;
            state.unconfirmed = Some(session.clone());
            let admitted = self
                .client
                .admit(&session, &policy.binding, &policy.binding_sha256)
                .await;
            if let Err(error) = admitted {
                if error.status.is_some() {
                    state.unconfirmed = None;
                }
                return Err(fleet_failure(id, "admit", &error));
            }
            state.unconfirmed = None;
            tracing::info!(actor = %id, %session, profile = %policy.binding.profile.id,
                revision = policy.binding.profile.revision, "session admitted");
            state.session = Some(Session {
                id: session,
                policy: Arc::clone(policy),
                grants: BTreeMap::new(),
            });
        }
        state
            .session
            .as_mut()
            .ok_or(Attempt::Refused(Refusal::Unavailable))
    }

    /// The authorization request for one brokered call, with a live grant.
    async fn context(
        &self,
        id: &ActorId,
        state: &mut ActorState,
        policy: &Arc<Policy>,
        service: &ServiceId,
        request: &EgressRequest,
    ) -> Result<(RequestContext, u64), Attempt> {
        let now = self.clock.now_unix();
        state.revoked_until.retain(|_, until| now < *until);
        if state.revoked_until.contains_key(service) {
            return Err(Refusal::Fleet(DenyReason::Revoked).into());
        }
        let session = self.session(id, state, policy).await?;
        let grant = match session.grants.remove(service) {
            Some(grant) if now < grant.max_expires_at_unix => self.renewed(id, grant, now).await,
            _ => match self.issue(id, session, service).await {
                Ok(grant) => grant,
                Err(attempt) => {
                    // The fleet no longer accepts this session.
                    if matches!(attempt, Attempt::Stale)
                        && let Some(session) = state.session.take()
                    {
                        self.end_in_background(session.id);
                    }
                    return Err(attempt);
                }
            },
        };
        let context = RequestContext {
            grant_id: grant.grant_id.clone(),
            principal: grant.principal.clone(),
            project: grant.project.clone(),
            session: grant.session.clone(),
            binding_sha256: grant.binding_sha256,
            service: service.clone(),
            method: request.method.clone(),
            path: request.path.clone(),
        };
        let max_expires_at_unix = grant.max_expires_at_unix;
        session.grants.insert(service.clone(), grant);
        Ok((context, max_expires_at_unix))
    }

    /// Extends a lease that is about to end. A failure is not a decision: the
    /// fleet still judges the grant when it authorizes the request.
    async fn renewed(&self, id: &ActorId, grant: CredentialGrant, now: u64) -> CredentialGrant {
        let ending = now.saturating_add(RENEW_MARGIN_SECONDS) >= grant.lease_expires_at_unix;
        let extendable = now < grant.lease_expires_at_unix
            && grant.lease_expires_at_unix < grant.max_expires_at_unix;
        if !(ending && extendable) {
            return grant;
        }
        match self.client.renew(&grant.grant_id).await {
            Ok(renewed) => renewed,
            Err(error) => {
                tracing::warn!(actor = %id, grant = %grant.grant_id, %error, "grant not renewed");
                grant
            }
        }
    }

    async fn issue(
        &self,
        id: &ActorId,
        session: &Session,
        service: &ServiceId,
    ) -> Result<CredentialGrant, Attempt> {
        let binding = &session.policy.binding;
        let offered = session
            .policy
            .service(service)
            .ok_or(Refusal::Fleet(DenyReason::ServiceNotGranted))?;
        self.client
            .issue(&GrantRequest {
                principal: binding.principal.clone(),
                project: binding.project.clone(),
                session: session.id.clone(),
                binding: binding.clone(),
                service: service.clone(),
                methods: offered.effective_methods(),
                path_prefixes: offered.effective_path_prefixes(),
                max_ttl_seconds: session.policy.profile.grants.max_ttl_seconds,
            })
            .await
            .map_err(|error| fleet_failure(id, "issue a grant for", &error))
    }

    fn end_in_background(&self, session: SessionRef) {
        let client = Arc::clone(&self.client);
        tokio::spawn(async move { end(&client, &session).await });
    }

    /// Ends the sessions of idle actors. Actors that hold a revocation are
    /// kept until it lapses.
    pub async fn end_idle(&self) {
        let now = self.clock.now_unix();
        let mut idle = Vec::new();
        self.actors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, actor| {
                let last_used = actor.last_used_unix.load(Ordering::Relaxed);
                // Requests clone the entry under the same lock, so a count of
                // one means that none is running.
                if now.saturating_sub(last_used) < self.limits.session_idle_seconds
                    || Arc::strong_count(actor) > 1
                {
                    return true;
                }
                let Ok(mut state) = actor.state.try_lock() else {
                    return true;
                };
                idle.extend(state.take_sessions());
                state.revoked_until.retain(|_, until| now < *until);
                !state.revoked_until.is_empty()
            });
        self.end_all(idle).await;
    }

    /// Ends every session. Call once no more requests arrive.
    pub async fn shutdown(&self) {
        let actors =
            std::mem::take(&mut *self.actors.lock().unwrap_or_else(PoisonError::into_inner));
        let mut sessions = Vec::new();
        for actor in actors.into_values() {
            sessions.extend(actor.state.lock().await.take_sessions());
        }
        self.end_all(sessions).await;
    }

    async fn end_all(&self, sessions: Vec<SessionRef>) {
        let mut running = JoinSet::new();
        for session in sessions {
            if running.len() >= END_CONCURRENCY {
                running.join_next().await;
            }
            let client = Arc::clone(&self.client);
            running.spawn(async move { end(&client, &session).await });
        }
        while running.join_next().await.is_some() {}
    }
}

impl ActorState {
    fn take_sessions(&mut self) -> impl Iterator<Item = SessionRef> + use<> {
        self.session
            .take()
            .map(|session| session.id)
            .into_iter()
            .chain(self.unconfirmed.take())
    }
}

/// Removes the grant unless another request already replaced it.
fn drop_grant(state: &mut ActorState, service: &ServiceId, grant: &GrantId) -> bool {
    let Some(session) = &mut state.session else {
        return false;
    };
    let ours = session
        .grants
        .get(service)
        .is_some_and(|held| &held.grant_id == grant);
    if ours {
        session.grants.remove(service);
    }
    ours
}

async fn forget(atespace: &Atespace, policy: &Arc<Policy>) {
    atespace
        .current
        .lock()
        .await
        .take_if(|loaded| Arc::ptr_eq(&loaded.policy, policy));
}

async fn end(client: &FleetClient, session: &SessionRef) {
    match client.end(session).await {
        Ok(()) => tracing::info!(%session, "session ended"),
        // An unconfirmed admission that never happened.
        Err(FleetError {
            status: Some(404), ..
        }) => {}
        Err(error) => tracing::warn!(%session, %error, "session not ended"),
    }
}

/// A conflict means the profile or session moved on; a refusal is final; and
/// anything else is an unavailable authority.
fn fleet_failure(actor: &ActorId, action: &str, error: &FleetError) -> Attempt {
    tracing::warn!(%actor, action, %error, "the fleet refused or failed");
    match error.status {
        Some(409) => Attempt::Stale,
        Some(400 | 403 | 404) => Refusal::NotAdmitted.into(),
        _ => Refusal::Unavailable.into(),
    }
}
