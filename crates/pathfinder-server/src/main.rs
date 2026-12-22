//! `pathfinder-server` binary entry point with graceful `SIGINT`/`SIGTERM` shutdown.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use pathfinder_core::PrivacyTier;
use pathfinder_server::{
    AppState, SecurityPolicy, ServerArgs, ServerBackend, build_router, sanitize_error_text,
};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {}", sanitize_error_text(&msg));
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args = ServerArgs::parse();
    let limits = args.validate()?;
    let api_token = args.resolve_api_token()?;
    let has_token = api_token.is_some();

    let backend = ServerBackend::from_args(&args.backend)?;
    let privacy_tier = backend.privacy_tier();
    let backend_label = backend.backend_label();
    let network = backend.network();

    if privacy_tier == PrivacyTier::PublicThirdParty {
        eprintln!(
            "[PRIVACY WARNING] Connected to PublicThirdParty backend ({backend_label}) - queried txids and scripts are visible to this third party."
        );
    }
    if !args.bind.ip().is_loopback() && !has_token {
        eprintln!(
            "[SECURITY WARNING] Listening on non-loopback address {} without a Bearer API token (--api-token-file / PATHFINDER_SERVER_API_TOKEN).",
            args.bind
        );
    }

    let security = SecurityPolicy::for_bind(
        args.bind,
        &args.allowed_host,
        &args.allowed_origin,
        api_token,
    );
    let state = AppState::new(backend, security, limits);
    let app = build_router(state);

    let listener = TcpListener::bind(args.bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", args.bind))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read bound socket address: {e}"))?;

    let auth_mode = if has_token {
        "bearer"
    } else if args.bind.ip().is_loopback() {
        "localhost-only"
    } else {
        "none (NON-LOOPBACK)"
    };

    eprintln!(
        "pathfinder-server v{} listening on http://{local_addr} | backend={backend_label} | network={network:?} | privacy={privacy_tier:?} | auth={auth_mode}{}",
        env!("CARGO_PKG_VERSION"),
        if limits.public_mode {
            " | public-mode=on"
        } else {
            ""
        }
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("server runtime error: {e}"))?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    eprintln!("pathfinder-server shutting down gracefully...");
}
