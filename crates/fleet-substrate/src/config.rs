//! Adapter configuration: where to listen, which fleet decides, and which
//! atespaces are governed by which project and profile.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use fleet_server::config::ProfileTrust;
use fleet_server::oidc::trusted_url;
use sendbox_governance::{ProfileId, ProjectId, RuntimeKind, ServiceId};
use serde::Deserialize;
use thiserror::Error;

use crate::actor::valid_label;

const FORMAT: &str = "sendbox.fleet-substrate";
const VERSION: u32 = 1;
const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_REFRESH_SECONDS: u64 = 300;
const MIN_IDLE_SECONDS: u64 = 60;

#[derive(Debug, Error)]
#[error("{path}: {reason}")]
pub struct ConfigError {
    path: PathBuf,
    reason: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    format: String,
    version: u32,
    pub listen: SocketAddr,
    pub tls: TlsSettings,
    pub fleet: FleetSettings,
    /// Governed atespaces. Actors in any other atespace are refused.
    pub atespaces: BTreeMap<String, AtespaceSettings>,
    #[serde(default)]
    pub limits: Limits,
}

/// PEM files, read again while running so that short-lived certificates can
/// rotate. The certificate and key may be one file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSettings {
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    /// Authorities that issue the gateway's client certificate.
    pub client_ca: PathBuf,
    /// The only client allowed to ask for decisions.
    pub client_spiffe_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetSettings {
    /// `https://`, or `http://` to a loopback host for local testing.
    pub url: String,
    /// `FLEET_AUTHORITY_ID` of the fleet.
    pub authority: String,
    /// Service token of the adapter's worker principal, read on every call.
    pub token_file: PathBuf,
    /// Operator signers a profile must satisfy, whatever the fleet returns.
    pub trust: ProfileTrust,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtespaceSettings {
    pub project: ProjectId,
    pub profile: ProfileId,
    /// Refuses a fleet that serves an older revision.
    pub minimum_revision: u64,
    /// Runtimes that worker pools of this atespace use. Substrate does not
    /// report the sandbox class, so this is the operator's statement; the
    /// profile must permit every one of them.
    pub runtimes: BTreeSet<RuntimeKind>,
    /// Profile credential services the atespace may use.
    #[serde(default)]
    pub services: BTreeSet<ServiceId>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// How long a verified profile is used before it is fetched again.
    pub profile_refresh_seconds: u64,
    /// Sessions of actors that make no request for this long are ended.
    pub session_idle_seconds: u64,
    /// Actors with an open session; further actors are refused.
    pub max_actors: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            profile_refresh_seconds: 30,
            session_idle_seconds: 900,
            max_actors: 10_000,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let error = |reason: String| ConfigError {
            path: path.to_owned(),
            reason,
        };
        let mut text = String::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(MAX_CONFIG_BYTES + 1).read_to_string(&mut text))
            .map_err(|source| error(format!("cannot read: {source}")))?;
        if text.len() as u64 > MAX_CONFIG_BYTES {
            return Err(error(format!("exceeds {MAX_CONFIG_BYTES} bytes")));
        }
        Self::parse(&text).map_err(error)
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Self = serde_yaml_ng::from_str(text).map_err(|error| error.to_string())?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        if self.format != FORMAT || self.version != VERSION {
            return Err(format!("format must be `{FORMAT}` version {VERSION}"));
        }
        if !self.tls.client_spiffe_id.starts_with("spiffe://") {
            return Err("tls.client_spiffe_id must be a SPIFFE ID".to_owned());
        }
        if trusted_url(&self.fleet.url).is_none() {
            return Err(
                "fleet.url must use https (http only for a loopback host) without credentials, \
                 a query, or a fragment"
                    .to_owned(),
            );
        }
        if self.fleet.authority.is_empty() || self.fleet.authority == "local" {
            return Err("fleet.authority must be the fleet's FLEET_AUTHORITY_ID".to_owned());
        }
        self.fleet
            .trust
            .clone()
            .into_store()
            .map_err(|reason| format!("fleet.trust: {reason}"))?;
        if self.atespaces.is_empty() {
            return Err("atespaces must name at least one atespace".to_owned());
        }
        for (name, atespace) in &self.atespaces {
            atespace
                .validate(name)
                .map_err(|reason| format!("atespaces.{name}: {reason}"))?;
        }
        self.limits.validate()
    }
}

impl AtespaceSettings {
    fn validate(&self, name: &str) -> Result<(), String> {
        if !valid_label(name) {
            return Err("not an atespace name".to_owned());
        }
        if self.minimum_revision == 0 {
            return Err("minimum_revision must be at least 1".to_owned());
        }
        let substrate = |kind: &RuntimeKind| {
            matches!(
                kind,
                RuntimeKind::SubstrateGvisor | RuntimeKind::SubstrateMicrovm
            )
        };
        if self.runtimes.is_empty() || !self.runtimes.iter().all(substrate) {
            return Err(format!(
                "runtimes must list `{}`, `{}`, or both",
                RuntimeKind::SubstrateGvisor.code(),
                RuntimeKind::SubstrateMicrovm.code()
            ));
        }
        Ok(())
    }
}

impl Limits {
    fn validate(&self) -> Result<(), String> {
        if !(1..=MAX_REFRESH_SECONDS).contains(&self.profile_refresh_seconds) {
            return Err(format!(
                "limits.profile_refresh_seconds must be 1 to {MAX_REFRESH_SECONDS}"
            ));
        }
        if self.session_idle_seconds < MIN_IDLE_SECONDS {
            return Err(format!(
                "limits.session_idle_seconds must be at least {MIN_IDLE_SECONDS}"
            ));
        }
        if self.max_actors == 0 {
            return Err("limits.max_actors must be positive".to_owned());
        }
        Ok(())
    }
}
