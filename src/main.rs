use tokio::net::{UdpSocket, TcpListener};
use tokio::signal;
use tokio::task::JoinHandle;
use anyhow::Result;
use log::{info, error};
use std::sync::Arc;

mod rules;
mod proxy;

use rules::RuleMatcher;

const LISTEN_ADDR: &str = "127.0.0.1:9999";
// const LISTEN_ADDR: &str = "0.0.0.0:53";

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize logger
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    info!("Starting DNS Hijack Proxy");

    // Initialize rules
    let matcher = Arc::new(RuleMatcher::get_rules()?);
    info!("Loaded hijack rules");

    // Check if we're running with proper privileges
    if let Err(e) = check_port_permission(LISTEN_ADDR) {
        error!("Failed to bind to {}: {}", LISTEN_ADDR, e);
        info!("You may need to run with administrator privileges to bind to port 53");
        info!("Alternatively, you can test with a different port using LISTEN_PORT=5353");
        return Err(e);
    }

    // Spawn UDP and TCP servers
    let (udp_handle, tcp_handle) = spawn_servers(LISTEN_ADDR, matcher).await?;

    // Wait for shutdown signal
    tokio::select! {
        _ = signal::ctrl_c() => {
            info!("Received shutdown signal");
        }
        result = udp_handle => {
            if let Err(e) = result {
                error!("UDP server error: {}", e);
            }
        }
        result = tcp_handle => {
            if let Err(e) = result {
                error!("TCP server error: {}", e);
            }
        }
    }

    info!("Shutting down DNS Hijack Proxy");
    Ok(())
}

async fn spawn_servers(
    listen_addr: &str,
    matcher: Arc<RuleMatcher>,
) -> Result<(JoinHandle<Result<()>>, JoinHandle<Result<()>>)> {
    let udp_listener = Arc::new(UdpSocket::bind(listen_addr).await?);
    info!("UDP server listening on {}", listen_addr);

    let tcp_listener = TcpListener::bind(listen_addr).await?;
    info!("TCP server listening on {}", listen_addr);

    let matcher_clone = matcher.clone();

    // Spawn UDP server
    let udp_handle = tokio::spawn(async move {
        udp_server_loop(udp_listener, matcher_clone).await
    });

    // Spawn TCP server
    let matcher_clone = matcher.clone();
    let tcp_handle = tokio::spawn(async move {
        tcp_server_loop(tcp_listener, matcher_clone).await
    });

    Ok((udp_handle, tcp_handle))
}

async fn udp_server_loop(
    socket: Arc<UdpSocket>,
    matcher: Arc<RuleMatcher>,
) -> Result<()> {
    let mut buf = [0u8; 512];

    loop {
        match socket.recv_from(&mut buf).await {
            Ok((size, client_addr)) => {
                let data = buf[..size].to_vec();
                let matcher_clone = matcher.clone();
                let socket_clone = socket.clone();

                // Process each query in a separate task for concurrency
                tokio::spawn(async move {
                    if let Err(e) = proxy::handle_udp_query(&socket_clone, &data, client_addr, &matcher_clone).await {
                        error!("UDP query error: {}", e);
                    }
                });
            }
            Err(e) => {
                error!("UDP receive error: {}", e);
            }
        }
    }
}

async fn tcp_server_loop(
    listener: TcpListener,
    matcher: Arc<RuleMatcher>,
) -> Result<()> {
    loop {
        match listener.accept().await {
            Ok((stream, client_addr)) => {
                let matcher_clone = matcher.clone();

                // Process each connection in a separate task
                tokio::spawn(async move {
                    if let Err(e) = proxy::handle_tcp_stream(stream, &matcher_clone).await {
                        error!("TCP stream error from {}: {}", client_addr, e);
                    }
                });
            }
            Err(e) => {
                error!("TCP accept error: {}", e);
            }
        }
    }
}

fn check_port_permission(addr: &str) -> Result<()> {
    let socket = std::net::UdpSocket::bind(addr)?;
    socket.set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::test;

    #[tokio::test]
    async fn test_server_spawn() {
        // This test would require root privileges to bind to port 53
        // For testing, we can use a high port
        let test_port = "127.0.0.1:5353";
        let matcher = Arc::new(RuleMatcher::get_rules().unwrap());

        let result = spawn_servers(test_port, matcher).await;
        assert!(result.is_ok());
    }
}