//! Runs the adapter: accepts the gateway, decides requests, ends idle
//! sessions, and ends all sessions on shutdown.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_server::ExternalProcessorServer;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::transport::Server;

use crate::extproc::Processor;
use crate::governor::Governor;
use crate::tls::{self, Credentials};

const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30);
/// Requests still running when shutdown starts.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const END_SESSIONS_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves until `shutdown` completes.
pub async fn serve(
    listener: TcpListener,
    credentials: Arc<Credentials>,
    governor: Arc<Governor>,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), tonic::transport::Error> {
    let maintenance = tokio::spawn(maintain(Arc::clone(&credentials), Arc::clone(&governor)));
    let (stop, stopped) = oneshot::channel::<()>();
    let server = Server::builder()
        .add_service(ExternalProcessorServer::new(Processor::new(Arc::clone(
            &governor,
        ))))
        .serve_with_incoming_shutdown(tls::accept(listener, credentials), async {
            let _ = stopped.await;
        });
    tokio::pin!(server);
    let result = tokio::select! {
        result = &mut server => result,
        () = shutdown => {
            let _ = stop.send(());
            tokio::time::timeout(DRAIN_TIMEOUT, &mut server)
                .await
                .unwrap_or_else(|_| {
                    tracing::warn!("requests were still running at shutdown");
                    Ok(())
                })
        }
    };
    maintenance.abort();
    if tokio::time::timeout(END_SESSIONS_TIMEOUT, governor.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("not every session was ended at shutdown");
    }
    result
}

async fn maintain(credentials: Arc<Credentials>, governor: Arc<Governor>) {
    let mut interval = tokio::time::interval(MAINTENANCE_INTERVAL);
    interval.tick().await;
    loop {
        interval.tick().await;
        credentials.reload();
        governor.end_idle().await;
    }
}
