//! The adapter against a real fleet: a gateway client speaks Envoy's external
//! processing protocol over mutual TLS, and the fleet serves its HTTP API on
//! loopback with in-memory SQLite. All identities, keys, and credentials are
//! synthetic.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use actix_web::{HttpServer, web};
use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue};
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_client::ExternalProcessorClient;
use envoy_types::pb::envoy::service::ext_proc::v3::{
    HttpBody, HttpHeaders, ProcessingRequest, processing_request, processing_response,
};
use envoy_types::pb::google::protobuf::{Struct, Value as ProtoValue, value::Kind};
use fleet_server::auth::{self, FleetAuthenticator, token_from_bytes};
use fleet_server::config::{DatabaseUrl, TokenLimits};
use fleet_server::db::{Arg, Database};
use fleet_server::ratelimit::{Limits, RateLimiter};
use fleet_server::state::AppState;
use fleet_substrate::config::Config;
use fleet_substrate::governor::Governor;
use fleet_substrate::server;
use fleet_substrate::tls::Credentials;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    SanType,
};
use sendbox_governance::Clock;
use sendbox_security::provenance::{
    DetachedSignature, SignedSubject, SigningKeyMaterial, SubjectKind, TrustPolicy, TrustStore,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

const NOW: u64 = 1_800_000_000;
const AUTHORITY: &str = "fleet.example.com";
const PROJECT: &str = "github:example/service";
const PROJECT_PATH: &str = "github:example%2Fservice";
const OPERATOR: &str = "oidc:olivia@example.com";
const OWNER: &str = "oidc:owen@example.com";
const WORKER: &str = "worker:substrate-egress";
const GATEWAY: &str = "spiffe://cluster.local/ns/ate-system/sa/atenet-egress";
const ACTOR: &str = "spiffe://substrate-actor.local/worker-for-actor/team-a/agent-1";
const PROVIDER_KEY: &str = "synthetic-provider-key";

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Everything the adapter logs, at its most verbose level.
fn logs() -> &'static Mutex<Vec<u8>> {
    static LOGS: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
    struct Sink;
    impl Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            logs().lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut first = false;
    let buffer = LOGS.get_or_init(|| {
        first = true;
        Mutex::default()
    });
    if first {
        tracing_subscriber::fmt()
            .with_env_filter("fleet_substrate=trace")
            .with_ansi(false)
            .with_writer(|| Sink)
            .init();
    }
    buffer
}

fn profile_yaml(revision: u64, runtimes: &str) -> String {
    format!(
        r#"format: sendbox.governance-profile
version: 1
id: acme
revision: {revision}
not_before_unix: {}
expires_at_unix: {}
ceiling:
  runtimes: [{runtimes}]
  commands:
    default_action: deny
  network:
    default_action: deny
    allowed_domains: ["*.example.org"]
    allowed_ports: [{{ protocol: tcp, port: 443 }}]
denials:
  domains: [blocked.example.org]
credential_services:
  - id: anthropic
    provider: anthropic
    secret: SENDBOX_ANTHROPIC_API_KEY
  - id: openai
    provider: openai
    secret: SENDBOX_OPENAI_API_KEY
grants:
  lease_seconds: 60
  max_ttl_seconds: 3600
"#,
        NOW - 100,
        NOW + 30 * 86_400
    )
}

struct Fleet {
    url: String,
    http: reqwest::Client,
    clock: Arc<TestClock>,
    key: SigningKeyMaterial,
    tokens: HashMap<&'static str, String>,
    server: actix_web::dev::ServerHandle,
}

impl Fleet {
    async fn start() -> Self {
        let database = Database::connect(&DatabaseUrl::parse("sqlite::memory:").unwrap())
            .await
            .unwrap();
        database.migrate().await.unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(NOW)));
        let key = SigningKeyMaterial::generate().unwrap();
        let mut trust = TrustStore::new(TrustPolicy {
            allow_unsigned: false,
            threshold: 1,
            required_signers: Default::default(),
        });
        trust.add_identity(identity(&key)).unwrap();
        let mut tokens = HashMap::new();
        let mut tx = database.begin_write().await.unwrap();
        for (byte, principal, kind, operator) in [
            (1_u8, OPERATOR, "user", true),
            (2, OWNER, "user", false),
            (3, WORKER, "worker", false),
        ] {
            tx.execute(
                "INSERT INTO principals (id, kind, created_at_unix, is_operator) \
                 VALUES ($1, $2, $3, $4)",
                &[
                    principal.into(),
                    kind.into(),
                    Arg::from(0_i64),
                    operator.into(),
                ],
            )
            .await
            .unwrap();
            let (token, digest) = token_from_bytes(&[byte; 32]);
            tx.execute(
                "INSERT INTO api_tokens (id, principal_id, token_sha256, created_at_unix, \
                 expires_at_unix) VALUES ($1, $2, $3, $4, $5)",
                &[
                    format!("{byte:02x}").repeat(16).into(),
                    principal.into(),
                    digest.into(),
                    Arg::from(i64::try_from(NOW - 10).unwrap()),
                    Arg::from(i64::try_from(NOW + 7 * 86_400).unwrap()),
                ],
            )
            .await
            .unwrap();
            tokens.insert(principal, token);
        }
        tx.commit().await.unwrap();
        let state = web::Data::new(AppState {
            database: database.clone(),
            clock: clock.clone(),
            random: Arc::new(fleet_server::state::os_random),
            authority_id: AUTHORITY.to_owned(),
            profile_trust: Some(trust),
            tokens: TokenLimits::default(),
            audit_signer: None,
            limits: Arc::new(Limits {
                requests: RateLimiter::new(0),
                auth_failures: RateLimiter::new(0),
            }),
        });
        let authenticator = auth::shared(Arc::new(FleetAuthenticator::new(
            database,
            clock.clone(),
            None,
        )));
        let server = HttpServer::new(move || {
            fleet_server::server::app(state.clone(), authenticator.clone())
        })
        .workers(1)
        .disable_signals()
        .bind(("127.0.0.1", 0))
        .unwrap();
        let url = format!("http://{}", server.addrs()[0]);
        let server = server.run();
        let handle = server.handle();
        actix_web::rt::spawn(server);
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fleet = Self {
            url,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            clock,
            key,
            tokens,
            server: handle,
        };
        fleet.publish(3, "substrate-gvisor").await;
        fleet
            .call(
                OPERATOR,
                "POST",
                "/v1/projects",
                Some(json!({ "project": PROJECT, "owner": OWNER })),
            )
            .await;
        fleet
            .call(
                OWNER,
                "POST",
                &format!("/v1/projects/{PROJECT_PATH}/roles"),
                Some(json!({ "principal": WORKER, "role": "member" })),
            )
            .await;
        fleet
    }

    async fn call(&self, as_: &str, method: &str, path: &str, body: Option<Value>) -> Value {
        let mut request = self
            .http
            .request(method.parse().unwrap(), format!("{}{path}", self.url))
            .bearer_auth(&self.tokens[as_]);
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let bytes = response.bytes().await.unwrap();
        assert!(
            status.is_success(),
            "{method} {path}: {status} {}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    async fn publish(&self, revision: u64, runtimes: &str) {
        let document = profile_yaml(revision, runtimes);
        let signature = DetachedSignature::sign(
            SignedSubject::from_bytes(SubjectKind::Configuration, None, document.as_bytes()),
            &self.key,
            NOW - 10,
            None,
            BTreeMap::new(),
        )
        .unwrap();
        self.call(
            OPERATOR,
            "PUT",
            "/v1/profiles/acme",
            Some(json!({
                "document": document,
                "signatures": {
                    "format": "sendbox.governance-signatures",
                    "version": 1,
                    "signatures": [signature],
                }
            })),
        )
        .await;
    }

    async fn events(&self, event_type: &str) -> Vec<Value> {
        let page = self
            .call(OPERATOR, "GET", "/v1/audit/events?limit=200", None)
            .await;
        page["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["event_type"] == event_type)
            .cloned()
            .collect()
    }

    fn advance(&self, seconds: u64) {
        self.clock.0.fetch_add(seconds, Ordering::SeqCst);
    }
}

fn identity(key: &SigningKeyMaterial) -> sendbox_security::provenance::Identity {
    key.identity("Example operator", None, 0, None)
}

struct Authority(CertifiedIssuer<'static, KeyPair>);

impl Authority {
    fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        Self(CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap())
    }

    fn issue(&self, name: SanType, usage: ExtendedKeyUsagePurpose) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![name];
        params.extended_key_usages = vec![usage];
        let certificate = params.signed_by(&key, &self.0).unwrap();
        (certificate.pem(), key.serialize_pem())
    }

    /// Writes the client CA, and the adapter's key and certificate in one
    /// file, as Kubernetes pod certificates arrive.
    fn install(&self, dir: &Path) {
        let (certificate, key) = self.issue(
            SanType::DnsName("adapter.example.com".try_into().unwrap()),
            ExtendedKeyUsagePurpose::ServerAuth,
        );
        for (name, content) in [
            ("bundle.pem", format!("{key}{certificate}")),
            ("ca.crt", self.0.pem()),
        ] {
            std::fs::write(dir.join(name), content).unwrap();
        }
    }

    fn client(&self, spiffe_id: &str) -> Identity {
        let (certificate, key) = self.issue(
            SanType::URI(spiffe_id.try_into().unwrap()),
            ExtendedKeyUsagePurpose::ClientAuth,
        );
        Identity::from_pem(certificate, key)
    }
}

struct Adapter {
    address: String,
    authority: Authority,
    gateway: ExternalProcessorClient<Channel>,
    governor: Arc<Governor>,
    credentials: Arc<Credentials>,
    files: TempDir,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

/// `atespaces.team-a` as most tests use it.
const TEAM_A: &str = "    project: github:example/service
    profile: acme
    minimum_revision: 3
    runtimes: [substrate-gvisor]
    services: [anthropic]
";

fn configuration(fleet: &Fleet, trusted: &SigningKeyMaterial, team_a: &str, dir: &Path) -> Config {
    let path = |name: &str| dir.join(name).display().to_string();
    Config::parse(&format!(
        "format: sendbox.fleet-substrate
version: 1
listen: 127.0.0.1:0
tls:
  certificate: {}
  private_key: {}
  client_ca: {}
  client_spiffe_id: {GATEWAY}
fleet:
  url: {}
  authority: {AUTHORITY}
  token_file: {}
  trust: {}
atespaces:
  team-a:
{team_a}",
        path("bundle.pem"),
        path("bundle.pem"),
        path("ca.crt"),
        fleet.url,
        path("token"),
        json!({ "threshold": 1, "signers": [identity(trusted)] }),
    ))
    .unwrap()
}

impl Adapter {
    async fn start(fleet: &Fleet) -> Self {
        Self::start_with(fleet, &fleet.key, TEAM_A).await
    }

    async fn start_with(fleet: &Fleet, trusted: &SigningKeyMaterial, team_a: &str) -> Self {
        logs();
        let files = TempDir::new().unwrap();
        let authority = Authority::new();
        authority.install(files.path());
        std::fs::write(
            files.path().join("token"),
            format!("{}\n", fleet.tokens[WORKER]),
        )
        .unwrap();
        let config = configuration(fleet, trusted, team_a, files.path());
        let credentials = Arc::new(Credentials::load(config.tls.clone()).unwrap());
        let governor = Arc::new(Governor::new(&config, fleet.clock.clone()).unwrap());
        let listener = tokio::net::TcpListener::bind(config.listen).await.unwrap();
        let address = format!("https://{}", listener.local_addr().unwrap());
        let (stop, stopped) = oneshot::channel();
        let serving = (Arc::clone(&credentials), Arc::clone(&governor));
        let task = tokio::spawn(async move {
            server::serve(listener, serving.0, serving.1, async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
        });
        let channel = connect(&address, &authority, Some(authority.client(GATEWAY)))
            .connect()
            .await
            .unwrap();
        Self {
            address,
            authority,
            gateway: ExternalProcessorClient::new(channel),
            governor,
            credentials,
            files,
            stop: Some(stop),
            task,
        }
    }

    /// `Ok` when the gateway may continue, otherwise the status and body.
    async fn send(&self, message: ProcessingRequest) -> Result<(), (i32, String)> {
        let answer = self
            .gateway
            .clone()
            .process(tokio_stream::iter([message]))
            .await
            .unwrap()
            .into_inner()
            .message()
            .await
            .unwrap()
            .unwrap();
        match answer.response.unwrap() {
            processing_response::Response::RequestHeaders(headers) => {
                assert_eq!(headers.response, None, "the adapter must not mutate");
                Ok(())
            }
            processing_response::Response::ImmediateResponse(refusal) => Err((
                refusal.status.unwrap().code,
                String::from_utf8(refusal.body).unwrap(),
            )),
            other => panic!("unexpected answer {other:?}"),
        }
    }

    async fn request(&self, method: &str, url: &str) -> Result<(), (i32, String)> {
        self.send(message(ACTOR, method, url)).await
    }

    async fn stop(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        self.task.await.unwrap();
    }
}

fn connect(address: &str, authority: &Authority, identity: Option<Identity>) -> Endpoint {
    let mut tls = ClientTlsConfig::new()
        .domain_name("adapter.example.com")
        .ca_certificate(Certificate::from_pem(authority.0.pem()));
    if let Some(identity) = identity {
        tls = tls.identity(identity);
    }
    Endpoint::from_shared(address.to_owned())
        .unwrap()
        .timeout(Duration::from_secs(10))
        .tls_config(tls)
        .unwrap()
}

fn header(name: &str, value: &str) -> HeaderValue {
    let mut header = HeaderValue::default();
    header.key = name.to_owned();
    header.raw_value = value.as_bytes().to_vec();
    header
}

/// The message Substrate's gateway sends for one request.
fn message(actor: &str, method: &str, url: &str) -> ProcessingRequest {
    let (scheme, rest) = url.split_once("://").unwrap();
    let (authority, path) = rest.split_at(rest.find('/').unwrap());
    let mut map = HeaderMap::default();
    map.headers = vec![
        header(":method", method),
        header(":scheme", scheme),
        header(":authority", authority),
        header(":path", path),
        header("x-api-key", PROVIDER_KEY),
    ];
    let mut headers = HttpHeaders::default();
    headers.headers = Some(map);
    headers.end_of_stream = true;
    let mut identity = ProtoValue::default();
    identity.kind = Some(Kind::StringValue(actor.to_owned()));
    let mut attributes = Struct::default();
    attributes.fields.insert(
        "filter_state['dev.ate.actor.identity']".to_owned(),
        identity,
    );
    let mut message = ProcessingRequest::default();
    message
        .attributes
        .insert("envoy.filters.http.ext_proc".to_owned(), attributes);
    message.request = Some(processing_request::Request::RequestHeaders(headers));
    message
}

fn refused(result: Result<(), (i32, String)>, status: i32, code: &str) {
    let (actual, body) = result.expect_err(code);
    assert!(body.contains(code), "expected `{code}` in `{body}`");
    assert_eq!(actual, status, "{body}");
}

const MESSAGES: &str = "https://api.anthropic.com/v1/messages";

#[actix_web::test]
async fn the_fleet_decides_brokered_requests_and_never_sees_the_credential() {
    let fleet = Fleet::start().await;
    let adapter = Adapter::start(&fleet).await;

    assert_eq!(
        adapter
            .request("POST", &format!("{MESSAGES}?beta=synthetic-query"))
            .await,
        Ok(())
    );
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
    refused(
        adapter
            .request("POST", "https://api.anthropic.com/v1/files")
            .await,
        403,
        "path_not_granted",
    );
    refused(
        adapter.request("DELETE", MESSAGES).await,
        403,
        "method_not_granted",
    );
    refused(
        adapter
            .request("POST", "https://api.anthropic.com/v1/messages/%2e%2e/files")
            .await,
        403,
        "invalid_path",
    );

    let admitted = fleet.events("session.admitted").await;
    assert_eq!(admitted.len(), 1, "one session per actor");
    assert_eq!(admitted[0]["principal"], WORKER);
    assert_eq!(fleet.events("grant.issued").await.len(), 1);
    assert_eq!(fleet.events("request.authorized").await.len(), 5);

    let audit = fleet
        .call(OPERATOR, "GET", "/v1/audit/events?limit=200", None)
        .await
        .to_string();
    let logged = String::from_utf8(logs().lock().unwrap().clone()).unwrap();
    assert!(logged.contains("path_not_granted"), "refusals are logged");
    for secret in [PROVIDER_KEY, "synthetic-query", &fleet.tokens[WORKER]] {
        assert!(!audit.contains(secret), "audit contains {secret}");
        assert!(!logged.contains(secret), "logs contain {secret}");
    }

    adapter.stop().await;
    let ended = fleet.events("session.ended").await;
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0]["session"], admitted[0]["session"]);
}

#[actix_web::test]
async fn other_destinations_follow_the_signed_domain_ceiling() {
    let fleet = Fleet::start().await;
    let adapter = Adapter::start(&fleet).await;

    assert_eq!(
        adapter.request("GET", "https://docs.example.org/a").await,
        Ok(())
    );
    for (url, code) in [
        ("https://blocked.example.org/", "domain_not_allowed"),
        ("https://example.org/", "domain_not_allowed"),
        ("https://pastebin.example.com/", "domain_not_allowed"),
        ("http://docs.example.org/", "port_not_allowed"),
        ("https://docs.example.org:8443/", "port_not_allowed"),
        (
            "https://api.openai.com/v1/responses",
            "service_not_brokered",
        ),
        ("http://api.anthropic.com/v1/messages", "port_not_allowed"),
        ("https://192.0.2.1/", "invalid_request"),
    ] {
        refused(adapter.request("GET", url).await, 403, code);
    }
    refused(
        adapter
            .request("CONNECT", "https://docs.example.org/")
            .await,
        403,
        "invalid_request",
    );
    assert!(fleet.events("grant.issued").await.is_empty());
}

#[actix_web::test]
async fn unknown_identities_and_atespaces_are_refused() {
    let fleet = Fleet::start().await;
    let adapter = Adapter::start(&fleet).await;
    let actor = |id: &str| message(id, "POST", MESSAGES);

    refused(
        adapter
            .send(actor(
                "spiffe://substrate-actor.local/worker-for-actor/team-b/agent-1",
            ))
            .await,
        403,
        "ungoverned_atespace",
    );
    refused(
        adapter
            .send(actor("spiffe://substrate-actor.local/actor/team-a/agent-1"))
            .await,
        403,
        "unknown_identity",
    );
    let mut anonymous = actor(ACTOR);
    anonymous.attributes.clear();
    refused(adapter.send(anonymous).await, 403, "unknown_identity");
    let mut conflicting = actor(ACTOR);
    let other = actor("spiffe://substrate-actor.local/worker-for-actor/team-a/agent-2");
    conflicting.attributes.insert(
        "another-filter".to_owned(),
        other.attributes.into_values().next().unwrap(),
    );
    refused(adapter.send(conflicting).await, 403, "unknown_identity");
    let mut repeated = actor(ACTOR);
    if let Some(processing_request::Request::RequestHeaders(headers)) = &mut repeated.request {
        headers
            .headers
            .as_mut()
            .unwrap()
            .headers
            .push(header(":authority", "docs.example.org"));
    }
    refused(adapter.send(repeated).await, 403, "invalid_request");
    assert!(fleet.events("session.admitted").await.is_empty());

    let mut body = ProcessingRequest::default();
    body.request = Some(processing_request::Request::RequestBody(HttpBody::default()));
    let status = adapter
        .gateway
        .clone()
        .process(tokio_stream::iter([body]))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
}

#[actix_web::test]
async fn a_revoked_grant_is_not_replaced_until_it_would_have_expired() {
    let fleet = Fleet::start().await;
    let adapter = Adapter::start(&fleet).await;
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));

    let grant = fleet.events("grant.issued").await[0]["grant"]
        .as_str()
        .unwrap()
        .to_owned();
    fleet
        .call(
            OWNER,
            "POST",
            &format!("/v1/grants/{grant}:revoke"),
            Some(json!({ "reason": "operator_revoked" })),
        )
        .await;
    refused(adapter.request("POST", MESSAGES).await, 403, "revoked");
    // Neither a new profile revision nor an ended idle session lifts it.
    fleet.publish(4, "substrate-gvisor").await;
    fleet.advance(1000);
    adapter.governor.end_idle().await;
    refused(adapter.request("POST", MESSAGES).await, 403, "revoked");
    assert_eq!(fleet.events("grant.issued").await.len(), 1);
    assert_eq!(
        adapter
            .send(message(
                "spiffe://substrate-actor.local/worker-for-actor/team-a/agent-2",
                "POST",
                MESSAGES
            ))
            .await,
        Ok(()),
        "other actors keep working"
    );

    fleet.advance(3600);
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
}

#[actix_web::test]
async fn leases_are_renewed_and_lapsed_grants_replaced() {
    let fleet = Fleet::start().await;
    let adapter = Adapter::start(&fleet).await;
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
    fleet.advance(55);
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
    assert_eq!(fleet.events("grant.renewed").await.len(), 1);
    assert_eq!(fleet.events("grant.issued").await.len(), 1);
    fleet.advance(300);
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
    assert_eq!(fleet.events("grant.issued").await.len(), 2);
    assert_eq!(fleet.events("session.admitted").await.len(), 1);
}

#[actix_web::test]
async fn a_new_profile_revision_replaces_the_session_at_once() {
    let fleet = Fleet::start().await;
    let adapter = Adapter::start(&fleet).await;
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
    fleet.publish(4, "substrate-gvisor").await;
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
    let admitted = fleet.events("session.admitted").await;
    assert_eq!(admitted.len(), 2);

    // The next revision withdraws the runtime this atespace uses.
    fleet.publish(5, "kata").await;
    refused(adapter.request("POST", MESSAGES).await, 403, "not_admitted");
    fleet.advance(31);
    refused(
        adapter.request("GET", "https://docs.example.org/").await,
        403,
        "not_admitted",
    );
}

#[actix_web::test]
async fn a_rejected_token_and_an_unreachable_fleet_block_requests() {
    let fleet = Fleet::start().await;
    let adapter = Adapter::start(&fleet).await;
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));

    std::fs::write(adapter.files.path().join("token"), "not-a-token").unwrap();
    refused(
        adapter.request("POST", MESSAGES).await,
        503,
        "authority_unavailable",
    );
    std::fs::write(adapter.files.path().join("token"), &fleet.tokens[WORKER]).unwrap();
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));

    fleet.server.stop(false).await;
    refused(
        adapter.request("POST", MESSAGES).await,
        503,
        "authority_unavailable",
    );
    fleet.advance(31);
    refused(
        adapter.request("GET", "https://docs.example.org/").await,
        503,
        "authority_unavailable",
    );
}

#[actix_web::test]
async fn unusable_profiles_are_reported_and_refused() {
    let fleet = Fleet::start().await;
    let untrusted = SigningKeyMaterial::generate().unwrap();
    let microvm = TEAM_A.replace(
        "[substrate-gvisor]",
        "[substrate-gvisor, substrate-microvm]",
    );
    let newer = TEAM_A.replace("minimum_revision: 3", "minimum_revision: 4");
    let unknown = TEAM_A.replace("[anthropic]", "[mistral]");
    for (trusted, team_a, problem) in [
        (&untrusted, TEAM_A, "signature verification failed"),
        (&fleet.key, &microvm, "runtime `substrate-microvm`"),
        (&fleet.key, &newer, "older than minimum_revision 4"),
        (&fleet.key, &unknown, "credential service `mistral`"),
    ] {
        let adapter = Adapter::start_with(&fleet, trusted, team_a).await;
        let problems = adapter.governor.check().await;
        assert_eq!(problems.len(), 1);
        let message = problems[0].1.to_string();
        assert!(message.contains(problem), "{message}");
        refused(adapter.request("POST", MESSAGES).await, 403, "not_admitted");
    }
    let adapter = Adapter::start(&fleet).await;
    assert!(adapter.governor.check().await.is_empty());
}

#[actix_web::test]
async fn idle_sessions_are_ended() {
    let fleet = Fleet::start().await;
    let adapter = Adapter::start(&fleet).await;
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
    adapter.governor.end_idle().await;
    assert!(fleet.events("session.ended").await.is_empty());
    fleet.advance(901);
    adapter.governor.end_idle().await;
    assert_eq!(fleet.events("session.ended").await.len(), 1);
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
    assert_eq!(fleet.events("session.admitted").await.len(), 2);
}

#[actix_web::test]
async fn only_the_gateway_identity_can_ask() {
    let fleet = Fleet::start().await;
    let adapter = Adapter::start(&fleet).await;
    let stranger = Authority::new();
    for identity in [
        None,
        Some(stranger.client(GATEWAY)),
        Some(
            adapter
                .authority
                .client("spiffe://cluster.local/ns/team-a/sa/default"),
        ),
    ] {
        let channel = connect(&adapter.address, &adapter.authority, identity).connect_lazy();
        let result = ExternalProcessorClient::new(channel)
            .process(tokio_stream::iter([message(ACTOR, "POST", MESSAGES)]))
            .await;
        assert!(result.is_err());
    }
    assert!(fleet.events("session.admitted").await.is_empty());
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
}

#[actix_web::test]
async fn a_session_ended_elsewhere_is_replaced_once_its_grant_expires() {
    let fleet = Fleet::start().await;
    let adapter = Adapter::start(&fleet).await;
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
    let session = fleet.events("session.admitted").await[0]["session"]
        .as_str()
        .unwrap()
        .to_owned();
    fleet
        .call(
            WORKER,
            "POST",
            &format!("/v1/sessions/{session}:end"),
            Some(json!({ "outcome": "cancelled" })),
        )
        .await;
    fleet.advance(3601);
    assert_eq!(adapter.request("POST", MESSAGES).await, Ok(()));
    assert_eq!(fleet.events("session.admitted").await.len(), 2);
}

#[actix_web::test]
async fn a_fleet_that_does_not_answer_blocks_before_the_gateway_gives_up() {
    let mut fleet = Fleet::start().await;
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    fleet.url = format!("http://{}", silent.local_addr().unwrap());
    let adapter = Adapter::start(&fleet).await;
    let started = std::time::Instant::now();
    refused(
        adapter.request("POST", MESSAGES).await,
        503,
        "authority_unavailable",
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[actix_web::test]
async fn rotated_certificates_are_used_and_broken_files_ignored() {
    let fleet = Fleet::start().await;
    let adapter = Adapter::start(&fleet).await;
    let rotated = Authority::new();
    rotated.install(adapter.files.path());
    adapter.credentials.reload();
    let endpoint = connect(&adapter.address, &rotated, Some(rotated.client(GATEWAY)));
    assert!(endpoint.connect().await.is_ok());
    std::fs::write(adapter.files.path().join("bundle.pem"), "not a certificate").unwrap();
    adapter.credentials.reload();
    assert!(endpoint.connect().await.is_ok());
}
