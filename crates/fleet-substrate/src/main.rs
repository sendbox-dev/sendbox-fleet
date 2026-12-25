#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use fleet_server::config::LOG_LEVEL_VAR;
use fleet_substrate::config::Config;
use fleet_substrate::governor::Governor;
use fleet_substrate::server;
use fleet_substrate::tls::Credentials;
use sendbox_governance::SystemClock;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::EnvFilter;

/// Applies sendbox-fleet governance to Agent Substrate egress.
#[derive(Debug, Parser)]
#[command(name = "sendbox-fleet-substrate", version)]
struct Cli {
    /// Adapter configuration file.
    #[arg(long, value_name = "FILE")]
    config: PathBuf,
    /// Verify the configuration, TLS files, and every atespace's profile
    /// against the fleet, then exit.
    #[arg(long)]
    check: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let filter = std::env::var(LOG_LEVEL_VAR).unwrap_or_else(|_| "info".to_owned());
    let filter = match EnvFilter::try_new(filter) {
        Ok(filter) => filter,
        Err(error) => return misconfigured(&format!("{LOG_LEVEL_VAR}: {error}")),
    };
    tracing_subscriber::fmt()
        .json()
        .with_current_span(false)
        .with_env_filter(filter)
        .init();
    let config = match Config::load(&cli.config) {
        Ok(config) => config,
        Err(error) => return misconfigured(&error.to_string()),
    };
    let credentials = match Credentials::load(config.tls.clone()) {
        Ok(credentials) => Arc::new(credentials),
        Err(error) => return misconfigured(&error.to_string()),
    };
    let governor = match Governor::new(&config, Arc::new(SystemClock)) {
        Ok(governor) => Arc::new(governor),
        Err(error) => return misconfigured(&error.to_string()),
    };
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(%error, "cannot start the runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        if cli.check {
            check(&governor).await
        } else {
            run(&config, credentials, governor).await
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "sendbox-fleet-substrate failed");
            ExitCode::FAILURE
        }
    }
}

fn misconfigured(error: &str) -> ExitCode {
    eprintln!("sendbox-fleet-substrate: configuration error: {error}");
    ExitCode::from(2)
}

type RunError = Box<dyn std::error::Error + Send + Sync>;

async fn check(governor: &Governor) -> Result<(), RunError> {
    let problems = governor.check().await;
    for (atespace, error) in &problems {
        tracing::error!(atespace, %error, "atespace is not usable");
    }
    if problems.is_empty() {
        tracing::info!("configuration is usable");
        Ok(())
    } else {
        Err(format!("{} atespaces are not usable", problems.len()).into())
    }
}

async fn run(
    config: &Config,
    credentials: Arc<Credentials>,
    governor: Arc<Governor>,
) -> Result<(), RunError> {
    let mut terminate = signal(SignalKind::terminate())?;
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|error| format!("cannot listen on {}: {error}", config.listen))?;
    tracing::info!(listen = %config.listen, atespaces = config.atespaces.len(), "listening");
    // Requests of an unusable atespace are refused; the others keep working.
    for (atespace, error) in governor.check().await {
        tracing::error!(atespace, %error, "requests are refused until this is fixed");
    }
    server::serve(listener, credentials, governor, async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    })
    .await?;
    Ok(())
}
