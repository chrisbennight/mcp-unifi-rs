use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use tokio::{net::TcpListener, signal};
use tokio_util::sync::CancellationToken;
use tracing::info;
use tracing_subscriber::{EnvFilter, Layer, layer::SubscriberExt, util::SubscriberInitExt};
use unifi_server::{
    collector::{self, CollectionSettings},
    config::Settings,
    gateway_manifest,
    portable::{DirectHttpSettings, PortableSettings, build_direct_router, serve_stdio},
    server::{build_handler, build_router},
};

#[derive(Debug, Clone, Copy, Default, ValueEnum, PartialEq, Eq)]
enum Transport {
    #[default]
    Gateway,
    Stdio,
    Http,
    /// Run only the optional traffic collector, without an MCP listener.
    Collect,
}

#[derive(Debug, Parser)]
#[command(version, about = "Curated UniFi MCP server")]
struct Args {
    /// Connection mode: gateway, local stdio, or independently authenticated HTTP.
    #[arg(long, value_enum, default_value_t = Transport::Gateway)]
    transport: Transport,
    /// Check only the local liveness endpoint and exit.
    #[arg(long)]
    healthcheck: bool,
    /// Print the annotation-native gateway manifest scaffold and exit.
    #[arg(long)]
    emit_gateway_manifest: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if args.healthcheck {
        return healthcheck().await;
    }
    let surface = Settings::surface_from_env().context("invalid runtime surface")?;
    if args.emit_gateway_manifest {
        print!("{}", gateway_manifest(surface));
        return Ok(());
    }

    let collection = CollectionSettings::from_env()?;
    anyhow::ensure!(
        args.transport != Transport::Stdio || collection.is_none(),
        "continuous collection requires HTTP, gateway, or collect transport"
    );
    if args.transport == Transport::Collect {
        anyhow::ensure!(
            collection.is_some(),
            "collect transport requires collection enabled"
        );
        init_logging("info")?;
        let runtime = Settings::runtime_from_env()?;
        let cancellation = CancellationToken::new();
        let task = collector::start(collection, &runtime, &cancellation)?;
        shutdown(cancellation).await;
        if let Some(task) = task {
            task.await?;
        }
        return Ok(());
    }

    if args.transport != Transport::Gateway {
        let settings = PortableSettings::from_env()?;
        init_logging(&settings.log_level)?;
        let runtime = Settings::runtime_from_env().context("invalid controller configuration")?;
        let handler = build_handler(&runtime).context("build console clients")?;
        let cancellation = CancellationToken::new();
        if args.transport == Transport::Stdio {
            // Leave process signals to the OS in stdio mode. Tokio's blocking
            // stdin reader cannot be cancelled while waiting for another byte.
            // EOF is the cooperative shutdown path used by the parent client.
            return Box::pin(serve_stdio(
                &settings,
                handler,
                tokio::io::stdin(),
                tokio::io::stdout(),
                cancellation,
            ))
            .await;
        }
        let task = collector::start(collection, &runtime, &cancellation)?;
        let http = DirectHttpSettings::from_env()?;
        let router = build_direct_router(&settings, &http, handler, &cancellation);
        let listener = TcpListener::bind((http.host.as_str(), http.port))
            .await
            .context("bind listener")?;
        info!(address = %listener.local_addr()?, "UniFi MCP listening");
        let result = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown(cancellation.clone()))
            .await
            .context("serve HTTP");
        cancellation.cancel();
        if let Some(task) = task {
            task.await?;
        }
        return result;
    }

    let settings = Settings::from_env().context("invalid server configuration")?;
    init_logging(&settings.log_level)?;

    let handler = build_handler(&settings.runtime).context("build console clients")?;
    let cancellation = CancellationToken::new();
    let task = collector::start(collection, &settings.runtime, &cancellation)?;
    let router = build_router(&settings, handler, &cancellation).context("compose HTTP router")?;
    let listener = TcpListener::bind((settings.host.as_str(), settings.port))
        .await
        .context("bind listener")?;
    let address = listener.local_addr().context("read bound address")?;
    info!(%address, "UniFi MCP listening");
    // The approval page trusts only exact proxy socket addresses, so the
    // router needs each connection's peer address.
    let result = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown(cancellation.clone()))
    .await
    .context("serve HTTP");
    cancellation.cancel();
    if let Some(task) = task {
        task.await?;
    }
    result
}

async fn shutdown(cancellation: CancellationToken) {
    #[cfg(unix)]
    {
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = signal::ctrl_c() => (),
            _ = terminate.recv() => (),
        }
    }
    #[cfg(not(unix))]
    let _ = signal::ctrl_c().await;
    // Ending in-flight MCP streams lets graceful shutdown finish promptly.
    cancellation.cancel();
}

fn init_logging(level: &str) -> Result<()> {
    // The SDK logs complete requests, results and notifications, including
    // secret-bearing fields. A separate filter keeps those events disabled
    // even when an operator selects a more specific debug/trace directive.
    let logs = tracing_subscriber::fmt::layer()
        .json()
        .with_writer(std::io::stderr)
        .with_filter(EnvFilter::try_new(level).context("invalid log filter")?)
        .with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
            !metadata.target().starts_with("rmcp")
        }));
    tracing_subscriber::registry().with(logs).init();
    Ok(())
}

/// Map the configured bind address to the address the liveness probe dials.
///
/// A wildcard bind is reachable on loopback; a specific address or hostname
/// is only reachable on itself, so the probe must dial it directly.
fn probe_host(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) if address.is_unspecified() => "127.0.0.1".to_owned(),
        Ok(IpAddr::V6(address)) if address.is_unspecified() => "[::1]".to_owned(),
        Ok(IpAddr::V6(address)) => format!("[{address}]"),
        Ok(IpAddr::V4(address)) => address.to_string(),
        Err(_) => host.to_owned(),
    }
}

async fn healthcheck() -> Result<()> {
    let settings = Settings::listener_from_env().context("invalid listener configuration")?;
    let url = format!(
        "http://{}:{}/healthz",
        probe_host(&settings.host),
        settings.port
    );
    let response = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .context("build health client")?
        .get(url)
        .send()
        .await
        .context("health request")?;
    anyhow::ensure!(
        response.status().is_success(),
        "health endpoint is not ready"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::probe_host;

    #[test]
    fn wildcard_binds_probe_loopback() {
        assert_eq!(probe_host("0.0.0.0"), "127.0.0.1");
        assert_eq!(probe_host("::"), "[::1]");
    }

    #[test]
    fn specific_addresses_are_probed_directly() {
        assert_eq!(probe_host("192.0.2.7"), "192.0.2.7");
        assert_eq!(probe_host("2001:db8::7"), "[2001:db8::7]");
        assert_eq!(probe_host("127.0.0.1"), "127.0.0.1");
    }

    #[test]
    fn hostname_binds_are_probed_by_name() {
        assert_eq!(probe_host("unifi-mcp"), "unifi-mcp");
    }
}
