//! One atespace's verified governance profile, and the decisions the adapter
//! can make from it without asking the fleet.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fleet_server::routes::v1::profiles::{ProfilePublication, ProfileRecord};
use sendbox_governance::profile::{PortCeiling, TransportProtocol};
use sendbox_governance::{
    AuthorityRef, CONTRACT_VERSION, CeilingAction, CredentialServiceProfile, DenyReason,
    GovernanceBinding, GovernanceError, GovernanceProfile, PrincipalId, RuntimeKind, ServiceId,
    Sha256Digest, canonical_digest,
};
use sendbox_security::provenance::{SubjectKind, TrustStore};
use serde::Serialize;
use thiserror::Error;

use crate::config::{AtespaceSettings, FleetSettings};
use crate::host;

/// The parts of a request the adapter reads. No other header is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRequest {
    pub method: String,
    /// Normalized destination host, without a port.
    pub host: String,
    pub port: u16,
    /// Path without its query.
    pub path: String,
}

/// Why a request was refused. The code is returned to the actor and logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    UnknownIdentity,
    UngovernedAtespace,
    InvalidRequest,
    DomainNotAllowed,
    PortNotAllowed,
    ServiceNotBrokered,
    NotAdmitted,
    Fleet(DenyReason),
    TooManyActors,
    Unavailable,
}

impl Refusal {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownIdentity => "unknown_identity",
            Self::UngovernedAtespace => "ungoverned_atespace",
            Self::InvalidRequest => "invalid_request",
            Self::DomainNotAllowed => "domain_not_allowed",
            Self::PortNotAllowed => "port_not_allowed",
            Self::ServiceNotBrokered => "service_not_brokered",
            Self::NotAdmitted => "not_admitted",
            Self::Fleet(reason) => reason.code(),
            Self::TooManyActors => "too_many_actors",
            Self::Unavailable => "authority_unavailable",
        }
    }

    /// Whether a retry can succeed without a policy change.
    #[must_use]
    pub const fn is_temporary(self) -> bool {
        matches!(
            self,
            Self::TooManyActors
                | Self::Unavailable
                | Self::Fleet(DenyReason::AuthorityUnavailable | DenyReason::StalePolicy)
        )
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

/// How a request that the profile permits is decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// The fleet authorizes every request to a brokered service.
    Service(ServiceId),
    /// The signed domain ceiling permits the destination.
    Domain,
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("the fleet returned an invalid profile: {0}")]
    Invalid(String),
    #[error("profile signature verification failed: {0}")]
    Signature(String),
    #[error("profile revision {served} is older than minimum_revision {minimum}")]
    Rollback { served: u64, minimum: u64 },
    #[error("the profile does not permit runtime `{0}`")]
    Runtime(&'static str),
    #[error("the profile does not offer credential service `{0}`")]
    Service(ServiceId),
    #[error("credential services `{0}` and `{1}` share one provider host")]
    AmbiguousServices(ServiceId, ServiceId),
    #[error(transparent)]
    Governance(#[from] GovernanceError),
}

/// Everything this adapter enforces, bound into each session it admits.
#[derive(Serialize)]
struct EffectivePolicy<'a> {
    enforcement: &'static str,
    atespace: &'a str,
    runtimes: &'a BTreeSet<RuntimeKind>,
    services: &'a BTreeSet<ServiceId>,
    default_action: CeilingAction,
    allowed_domains: &'a [String],
    allowed_ports: &'a [PortCeiling],
    denied_domains: &'a [String],
}

#[derive(Serialize)]
struct TrustDigestInput<'a> {
    threshold: usize,
    signers: BTreeSet<&'a str>,
}

/// Digest of the signer set, computed as SendBox hosts compute it.
pub fn trust_digest(fleet: &FleetSettings) -> Result<Sha256Digest, GovernanceError> {
    canonical_digest(&TrustDigestInput {
        threshold: fleet.trust.threshold,
        signers: fleet
            .trust
            .signers
            .iter()
            .map(|signer| signer.fingerprint.as_str())
            .collect(),
    })
}

#[derive(Debug)]
pub struct Policy {
    pub binding: GovernanceBinding,
    pub binding_sha256: Sha256Digest,
    pub profile: GovernanceProfile,
    /// Brokered services by provider host.
    services: BTreeMap<&'static str, ServiceId>,
}

impl Policy {
    /// Verifies what the fleet served against the operator's signers, then
    /// checks that the atespace fits the profile.
    pub fn verify(
        name: &str,
        settings: &AtespaceSettings,
        authority: AuthorityRef,
        trust: &TrustStore,
        principal: PrincipalId,
        record: ProfileRecord,
        now_unix: u64,
    ) -> Result<Self, PolicyError> {
        let publication = ProfilePublication {
            document: record.document,
            signatures: record.signatures,
        };
        let profile = publication
            .validate(&settings.profile)
            .map_err(|problem| PolicyError::Invalid(problem.detail))?;
        let bytes = publication.document.as_bytes();
        trust
            .verify(
                bytes,
                SubjectKind::Configuration,
                &publication.signatures.signatures,
                now_unix,
            )
            .map_err(|error| PolicyError::Signature(error.to_string()))?;
        let reference = profile.reference(bytes);
        if reference != record.reference {
            return Err(PolicyError::Invalid(
                "the reference does not match the document".to_owned(),
            ));
        }
        if profile.revision < settings.minimum_revision {
            return Err(PolicyError::Rollback {
                served: profile.revision,
                minimum: settings.minimum_revision,
            });
        }
        profile.check_validity(now_unix)?;
        if let Some(runtime) = settings
            .runtimes
            .iter()
            .find(|runtime| !profile.ceiling.runtimes.contains(runtime))
        {
            return Err(PolicyError::Runtime(runtime.code()));
        }
        let mut services = BTreeMap::new();
        for id in &settings.services {
            let host = profile
                .credential_service(id)
                .ok_or_else(|| PolicyError::Service(id.clone()))?
                .provider
                .target_host();
            if let Some(other) = services.insert(host, id.clone()) {
                return Err(PolicyError::AmbiguousServices(other, id.clone()));
            }
        }
        let network = &profile.ceiling.network;
        let binding = GovernanceBinding {
            contract_version: CONTRACT_VERSION,
            authority,
            profile: reference,
            principal,
            project: settings.project.clone(),
            effective_policy_sha256: canonical_digest(&EffectivePolicy {
                enforcement: "substrate-egress",
                atespace: name,
                runtimes: &settings.runtimes,
                services: &settings.services,
                default_action: network.default_action,
                allowed_domains: &network.allowed_domains,
                allowed_ports: &network.allowed_ports,
                denied_domains: &profile.denials.domains,
            })?,
            brokered_services: settings.services.iter().cloned().collect(),
            exceptions: Vec::new(),
        };
        Ok(Self {
            binding_sha256: binding.digest()?,
            binding,
            profile,
            services,
        })
    }

    #[must_use]
    pub fn service(&self, id: &ServiceId) -> Option<&CredentialServiceProfile> {
        self.profile.credential_service(id)
    }

    /// Routes a request to the fleet, permits it, or refuses it. Denials win
    /// over the allowlist, and a pattern that cannot be read is a refusal.
    pub fn route(&self, request: &EgressRequest) -> Result<Route, Refusal> {
        let host = request.host.as_str();
        if let Some(service) = self.services.get(host) {
            return if request.port == 443 {
                Ok(Route::Service(service.clone()))
            } else {
                Err(Refusal::PortNotAllowed)
            };
        }
        // The profile reserves this provider for its broker.
        if self
            .profile
            .credential_services
            .iter()
            .any(|service| service.deny_direct_egress && service.provider.target_host() == host)
        {
            return Err(Refusal::ServiceNotBrokered);
        }
        let network = &self.profile.ceiling.network;
        let denied = self
            .profile
            .denials
            .domains
            .iter()
            .any(|pattern| host::matches(pattern, host).unwrap_or(true));
        let allowed = network
            .allowed_domains
            .iter()
            .any(|pattern| host::matches(pattern, host).unwrap_or(false));
        if denied || !(allowed || network.default_action == CeilingAction::Allow) {
            return Err(Refusal::DomainNotAllowed);
        }
        let port_allowed = network.allowed_ports.is_empty()
            || network.allowed_ports.contains(&PortCeiling {
                protocol: TransportProtocol::Tcp,
                port: request.port,
            });
        if port_allowed {
            Ok(Route::Domain)
        } else {
            Err(Refusal::PortNotAllowed)
        }
    }
}
