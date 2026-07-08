//! Command-line interface: argument parsing and subcommand dispatch.

pub mod admin;
pub mod serve;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::error::Result;

/// Enterprise-grade SOCKS5 server.
#[derive(Debug, Parser)]
#[command(name = "socks5-rs", version, about, long_about = None)]
pub struct Cli {
    /// Path to the configuration file (yaml/toml/json).
    #[arg(
        short,
        long,
        env = "SOCKS5_CONFIG",
        default_value = "config.yaml",
        global = true
    )]
    pub config: PathBuf,

    /// Subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the server (foreground).
    Start {
        /// Write the process PID to this file (for `stop`/`reload`).
        #[arg(long, default_value = "socks5.pid")]
        pid_file: PathBuf,
    },
    /// Signal a running server to stop gracefully (SIGTERM).
    Stop {
        /// PID file written by `start`.
        #[arg(long, default_value = "socks5.pid")]
        pid_file: PathBuf,
    },
    /// Signal a running server to reload its configuration (SIGHUP).
    Reload {
        /// PID file written by `start`.
        #[arg(long, default_value = "socks5.pid")]
        pid_file: PathBuf,
    },
    /// Validate the configuration file and exit.
    ValidateConfig,
    /// Create/upgrade the database schema.
    Migrate,
    /// Print version information.
    Version,
    /// Hash a password with Argon2id (for admin/static-user config fields).
    HashPassword {
        /// The plaintext password to hash.
        password: String,
    },
    /// Manage users.
    Users {
        /// The user-management action to perform.
        #[command(subcommand)]
        action: admin::UserAction,
    },
    /// Print server / database statistics.
    Stats,
    /// Probe the liveness endpoint (used by container HEALTHCHECK). Exits 0 when
    /// the metrics/health server returns HTTP 200, non-zero otherwise.
    Healthcheck,
}

/// Parse arguments and execute the selected command.
pub async fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Start { pid_file } => serve::start(&cli.config, &pid_file).await,
        Command::Stop { pid_file } => admin::stop(&pid_file),
        Command::Reload { pid_file } => admin::reload(&pid_file),
        Command::ValidateConfig => admin::validate_config(&cli.config),
        Command::Migrate => admin::migrate(&cli.config).await,
        Command::Version => {
            println!("{} {}", crate::NAME, crate::VERSION);
            Ok(())
        }
        Command::HashPassword { password } => {
            println!("{}", crate::users::hash_password(&password)?);
            Ok(())
        }
        Command::Users { action } => admin::users(&cli.config, action).await,
        Command::Stats => admin::stats(&cli.config).await,
        Command::Healthcheck => admin::healthcheck(&cli.config).await,
    }
}
