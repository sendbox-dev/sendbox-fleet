//! Envoy external processing: turns a request's headers into a decision.
//!
//! The headers include credentials the gateway injected. Only the request
//! line is read; messages are never logged or stored.

use std::sync::Arc;

use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue};
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_server::ExternalProcessor;
use envoy_types::pb::envoy::service::ext_proc::v3::{
    HeadersResponse, ImmediateResponse, ProcessingRequest, ProcessingResponse, processing_request,
    processing_response,
};
use envoy_types::pb::envoy::r#type::v3::HttpStatus;
use envoy_types::pb::google::protobuf::value::Kind;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use crate::actor::ActorId;
use crate::governor::Governor;
use crate::host;
use crate::policy::{EgressRequest, Refusal};

const IDENTITY_ATTRIBUTE: &str = "filter_state['dev.ate.actor.identity']";
const FORBIDDEN: i32 = 403;
const SERVICE_UNAVAILABLE: i32 = 503;

pub struct Processor {
    governor: Arc<Governor>,
}

impl Processor {
    #[must_use]
    pub const fn new(governor: Arc<Governor>) -> Self {
        Self { governor }
    }

    async fn decide(&self, message: ProcessingRequest) -> Result<ProcessingResponse, Status> {
        let actor = identity(&message);
        let Some(processing_request::Request::RequestHeaders(headers)) = message.request else {
            // The gateway sends request headers only. Its filter fails closed
            // on an error.
            return Err(Status::invalid_argument("only request headers are handled"));
        };
        let request = headers.headers.as_ref().and_then(egress_request);
        let decision = match (&actor, &request) {
            (None, _) => Err(Refusal::UnknownIdentity),
            (_, None) => Err(Refusal::InvalidRequest),
            (Some(actor), Some(request)) => self.governor.decide(actor, request).await,
        };
        let actor = actor.map(|actor| actor.to_string());
        let host = request.as_ref().map(|request| request.host.as_str());
        Ok(match decision {
            Ok(()) => {
                tracing::debug!(actor, host, "egress allowed");
                allowed()
            }
            Err(refusal) => {
                tracing::info!(actor, host, reason = refusal.code(), "egress refused");
                refused(refusal)
            }
        })
    }
}

#[tonic::async_trait]
impl ExternalProcessor for Processor {
    type ProcessStream = ReceiverStream<Result<ProcessingResponse, Status>>;

    async fn process(
        &self,
        request: Request<Streaming<ProcessingRequest>>,
    ) -> Result<Response<Self::ProcessStream>, Status> {
        let mut messages = request.into_inner();
        let processor = Self::new(Arc::clone(&self.governor));
        let (sender, receiver) = mpsc::channel(1);
        tokio::spawn(async move {
            while let Ok(Some(message)) = messages.message().await {
                let answer = processor.decide(message).await;
                let failed = answer.is_err();
                if sender.send(answer).await.is_err() || failed {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(receiver)))
    }
}

/// The actor the gateway authenticated. Conflicting values are no identity.
fn identity(message: &ProcessingRequest) -> Option<ActorId> {
    let mut values = message
        .attributes
        .values()
        .filter_map(|attributes| attributes.fields.get(IDENTITY_ATTRIBUTE));
    let value = values.next()?;
    if values.any(|other| other != value) {
        return None;
    }
    match value.kind.as_ref()? {
        Kind::StringValue(id) => ActorId::from_spiffe(id),
        _ => None,
    }
}

fn egress_request(headers: &HeaderMap) -> Option<EgressRequest> {
    let method = single(headers, ":method")?;
    let authority = single(headers, ":authority")?;
    let path = single(headers, ":path")?;
    if method == "CONNECT" {
        return None;
    }
    let default_port = match single(headers, ":scheme")? {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let (host, port) = host::from_authority(authority)?;
    Some(EgressRequest {
        method: method.to_owned(),
        host,
        port: port.unwrap_or(default_port),
        path: path.split('?').next().unwrap_or_default().to_owned(),
    })
}

/// The value of a header that must appear exactly once.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = headers
        .headers
        .iter()
        .filter(|header| header.key.eq_ignore_ascii_case(name));
    let header = found.next()?;
    if found.next().is_some() {
        return None;
    }
    text(header)
}

/// Envoy fills either `value` or `raw_value`.
fn text(header: &HeaderValue) -> Option<&str> {
    if header.raw_value.is_empty() {
        Some(header.value.as_str())
    } else {
        std::str::from_utf8(&header.raw_value).ok()
    }
}

/// Continue without changing the request.
fn allowed() -> ProcessingResponse {
    respond(processing_response::Response::RequestHeaders(
        HeadersResponse::default(),
    ))
}

fn refused(refusal: Refusal) -> ProcessingResponse {
    let mut status = HttpStatus::default();
    status.code = if refusal.is_temporary() {
        SERVICE_UNAVAILABLE
    } else {
        FORBIDDEN
    };
    let mut response = ImmediateResponse::default();
    response.status = Some(status);
    response.body = format!("sendbox-fleet refused this request: {refusal}\n").into_bytes();
    response.details = format!("sendbox_fleet_{refusal}");
    respond(processing_response::Response::ImmediateResponse(response))
}

fn respond(answer: processing_response::Response) -> ProcessingResponse {
    let mut response = ProcessingResponse::default();
    response.response = Some(answer);
    response
}
