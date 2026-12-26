//! Client for the fleet's `/v1` API. Every failure is explicit, and callers
//! turn it into a refusal.

use std::fmt;
use std::io::Read as _;
use std::path::PathBuf;
use std::time::Duration;

use fleet_server::routes::v1::profiles::ProfileRecord;
use reqwest::{Method, StatusCode, Url, header};
use sendbox_governance::api::{
    CallerIdentity, SessionAdmission, SessionAdmissionRequest, SessionEnd, SessionOutcome,
};
use sendbox_governance::{
    CredentialGrant, Decision, GovernanceBinding, GrantId, GrantRequest, ProfileId, RequestContext,
    SessionRef, Sha256Digest,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::config::FleetSettings;

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TOKEN_BYTES: u64 = 8 * 1024;
const MAX_DETAIL_CHARS: usize = 300;

/// Why a fleet call failed. `detail` never contains the bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetError {
    pub status: Option<u16>,
    pub detail: String,
}

impl FleetError {
    fn local(detail: impl Into<String>) -> Self {
        Self {
            status: None,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for FleetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(status) => write!(formatter, "HTTP {status}: {}", self.detail),
            None => formatter.write_str(&self.detail),
        }
    }
}

impl std::error::Error for FleetError {}

#[derive(Debug)]
pub struct FleetClient {
    http: reqwest::Client,
    base: Url,
    token_file: PathBuf,
}

impl FleetClient {
    pub fn new(settings: &FleetSettings) -> Result<Self, FleetError> {
        let base = Url::parse(&settings.url)
            .map_err(|error| FleetError::local(format!("fleet.url: {error}")))?;
        // reqwest is built without a crypto provider. Installing twice is
        // harmless.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .https_only(base.scheme() == "https")
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(TIMEOUT)
            .build()
            .map_err(|error| FleetError::local(format!("cannot build the client: {error}")))?;
        Ok(Self {
            http,
            base,
            token_file: settings.token_file.clone(),
        })
    }

    /// Read on every call so a rotated token takes effect at once.
    fn bearer(&self) -> Result<header::HeaderValue, FleetError> {
        let mut token = Zeroizing::new(String::new());
        std::fs::File::open(&self.token_file)
            .and_then(|file| file.take(MAX_TOKEN_BYTES).read_to_string(&mut token))
            .map_err(|error| {
                FleetError::local(format!(
                    "cannot read token file {}: {error}",
                    self.token_file.display()
                ))
            })?;
        let value = Zeroizing::new(format!("Bearer {}", token.trim()));
        let mut value = header::HeaderValue::from_str(&value)
            .map_err(|_| FleetError::local("the token file does not hold a bearer token"))?;
        value.set_sensitive(true);
        Ok(value)
    }

    async fn call<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<Vec<u8>, FleetError> {
        let mut url = self.base.clone();
        url.set_path(&format!("{}{path}", self.base.path().trim_end_matches('/')));
        let mut request = self
            .http
            .request(method, url)
            .header(header::AUTHORIZATION, self.bearer()?)
            .header(header::ACCEPT, "application/json");
        if let Some(body) = body {
            let body = serde_json::to_vec(body)
                .map_err(|error| FleetError::local(format!("encode request: {error}")))?;
            request = request
                .header(header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        let response = request
            .send()
            .await
            .map_err(|error| FleetError::local(format!("request failed: {}", chain(error))))?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .map_err(|error| FleetError::local(format!("read response: {}", chain(error))))?;
        if status.is_success() {
            Ok(bytes.to_vec())
        } else {
            Err(FleetError {
                status: Some(status.as_u16()),
                detail: problem_detail(status, &bytes),
            })
        }
    }

    async fn json<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T, FleetError> {
        let bytes = self.call(method, path, body).await?;
        serde_json::from_slice(&bytes)
            .map_err(|error| FleetError::local(format!("unexpected response body: {error}")))
    }

    pub async fn whoami(&self) -> Result<CallerIdentity, FleetError> {
        self.json(Method::GET, "/v1/whoami", None::<&()>).await
    }

    pub async fn profile(&self, id: &ProfileId) -> Result<ProfileRecord, FleetError> {
        self.json(Method::GET, &format!("/v1/profiles/{id}"), None::<&()>)
            .await
    }

    pub async fn admit(
        &self,
        session: &SessionRef,
        binding: &GovernanceBinding,
        binding_sha256: &Sha256Digest,
    ) -> Result<(), FleetError> {
        let admission: SessionAdmission = self
            .json(
                Method::POST,
                "/v1/sessions:admit",
                Some(&SessionAdmissionRequest {
                    session: session.clone(),
                    binding: binding.clone(),
                }),
            )
            .await?;
        if &admission.session == session && &admission.binding_sha256 == binding_sha256 {
            Ok(())
        } else {
            Err(FleetError::local(
                "the fleet admitted a different session or binding",
            ))
        }
    }

    pub async fn end(&self, session: &SessionRef) -> Result<(), FleetError> {
        self.call(
            Method::POST,
            &format!("/v1/sessions/{session}:end"),
            Some(&SessionEnd {
                outcome: SessionOutcome::Completed,
            }),
        )
        .await
        .map(drop)
    }

    pub async fn issue(&self, request: &GrantRequest) -> Result<CredentialGrant, FleetError> {
        let grant: CredentialGrant = self.json(Method::POST, "/v1/grants", Some(request)).await?;
        let digest = request
            .binding
            .digest()
            .map_err(|error| FleetError::local(error.to_string()))?;
        let within_request = grant.validate().is_ok()
            && grant.principal == request.principal
            && grant.project == request.project
            && grant.session == request.session
            && grant.service == request.service
            && grant.binding_sha256 == digest
            && grant.profile == request.binding.profile
            && grant.methods.is_subset(&request.methods)
            && grant
                .path_prefixes
                .iter()
                .all(|prefix| request.path_prefixes.contains(prefix));
        if within_request {
            Ok(grant)
        } else {
            Err(FleetError::local(
                "the fleet issued a grant outside the request",
            ))
        }
    }

    pub async fn renew(&self, grant: &GrantId) -> Result<CredentialGrant, FleetError> {
        let renewed: CredentialGrant = self
            .json(
                Method::POST,
                &format!("/v1/grants/{grant}:renew"),
                None::<&()>,
            )
            .await?;
        if renewed.validate().is_ok() && &renewed.grant_id == grant {
            Ok(renewed)
        } else {
            Err(FleetError::local("the fleet renewed a different grant"))
        }
    }

    pub async fn authorize(&self, context: &RequestContext) -> Result<Decision, FleetError> {
        let decision: Decision = self
            .json(Method::POST, "/v1/authorize", Some(context))
            .await?;
        match &decision {
            Decision::Allow(allowed) if allowed.grant_id != context.grant_id => {
                Err(FleetError::local("the fleet authorized a different grant"))
            }
            _ => Ok(decision),
        }
    }
}

/// The error with its causes; reqwest reports only "error sending request".
fn chain(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut text = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// A bounded, printable `detail` from an RFC 9457 problem body.
fn problem_detail(status: StatusCode, bytes: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|value| value.get("detail")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| {
            status
                .canonical_reason()
                .unwrap_or("request refused")
                .to_owned()
        })
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_DETAIL_CHARS)
        .collect()
}
