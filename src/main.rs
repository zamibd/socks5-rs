//! Binary entrypoint: parse CLI arguments and dispatch.
//!
//! The heavy lifting lives in the [`socks5`] library so it can be tested and
//! embedded; this binary is a thin shell around [`socks5::cli::run`].

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match socks5::cli::run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Logging may not be initialized yet, so also print to stderr.
            eprintln!("error: {e}");
            tracing::error!(error = %e, "fatal error");
            ExitCode::FAILURE
        }
    }
}
