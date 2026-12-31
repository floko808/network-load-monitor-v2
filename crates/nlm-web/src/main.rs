//! Remote web front end for Network Load Monitor V2.

mod server;
mod state;

use clap::Parser;
use server::AppState;
use std::process::ExitCode;
use std::time::Duration;

const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\nNetwork Load Monitor V2 (Web UI)",
    "\nLicense: MIT"
);

#[derive(Parser, Debug)]
#[command(
    name = "network-monitor-web",
    version,
    long_version = LONG_VERSION,
    about = "Remote web interface for Network Load Monitor V2"
)]
struct Args {
    /// Address and port to listen on (use 0.0.0.0:<port> for remote access)
    #[arg(short, long, env = "NLM_LISTEN", default_value = "0.0.0.0:8620")]
    listen: String,

    /// Optional shared bearer token required for API/WebSocket requests
    #[arg(long, env = "NLM_AUTH_TOKEN")]
    auth_token: Option<String>,

    /// Maximum upload size for .pcap/.pcapng files in MiB
    #[arg(long, env = "NLM_MAX_UPLOAD_MB", default_value_t = 256)]
    max_upload_mb: usize,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let state = AppState::new(args.auth_token, args.max_upload_mb);

    // Background ticker drives capture window rotation, duration stop, and
    // async pcap-load progress updates.
    let tick_state = state.clone();
    let ticker = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(200));
        loop {
            interval.tick().await;
            let should_publish = {
                let mut c = tick_state.ctrl.lock().unwrap_or_else(|e| e.into_inner());
                c.tick()
            };
            if should_publish {
                tick_state.publish();
            }
        }
    });

    let app = server::router(state.clone());
    let listener = match tokio::net::TcpListener::bind(&args.listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: could not bind {}: {e}", args.listen);
            return ExitCode::FAILURE;
        }
    };

    eprintln!(
        "Network Load Monitor V2 web UI listening on http://{}",
        args.listen
    );
    if state.auth_token.is_some() {
        eprintln!("Authentication enabled (Bearer token required).");
    }

    let res = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    ticker.abort();
    if let Ok(mut c) = state.ctrl.lock() {
        c.stop_immediately();
    }

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: server failed: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
    eprintln!("Shutting down...");
}
