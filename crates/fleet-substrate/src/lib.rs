#![forbid(unsafe_code)]
//! Optional Agent Substrate adapter for sendbox-fleet.
//!
//! Substrate's egress gateway calls this service (Envoy `ext_proc`) for every
//! HTTP request an actor makes, after it authenticated the actor and applied
//! the actor's own `EgressPolicy`. The adapter admits a governed session per
//! actor, asks the fleet to authorize requests to brokered model providers,
//! and checks every other destination against the signed profile. It can only
//! refuse a request, never permit one the gateway refused, and any failure is
//! a refusal.
//!
//! The gateway injects provider credentials before it calls the adapter, so
//! this process sees them. It reads only the request line and the actor
//! identity, and it is a separate process from the fleet, which must never
//! receive a credential.

pub mod actor;
pub mod client;
pub mod config;
pub mod extproc;
pub mod governor;
pub mod host;
pub mod policy;
pub mod server;
pub mod tls;
