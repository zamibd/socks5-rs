//! Administrative subcommands: process control, config validation, migrations,
//! and user management performed directly against the database.

use std::path::Path;

use chrono::Utc;
use clap::Subcommand;
use uuid::Uuid;

use crate::config::{Config, ConfigFormat};
use crate::db::{Database, ListParams, UserRepository};
use crate::error::{Error, Result};
use crate::users::hash_password;
use crate::users::model::{ResetCycle, User, UserStatus};

/// User-management actions.
#[derive(Debug, Subcommand)]
pub enum UserAction {
    /// Add a new user.
    Add {
        /// Login name.
        username: String,
        /// Password (prompted-safe alternative: pass via argument in scripts).
        password: String,
        /// Max simultaneous connections (0 = unlimited).
        #[arg(long, default_value_t = 0)]
        concurrent_limit: i64,
        /// Bandwidth quota in bytes (0 = unlimited).
        #[arg(long, default_value_t = 0)]
        bandwidth_limit: i64,
        /// Per-connection speed limit in bytes/sec (0 = unlimited).
        #[arg(long, default_value_t = 0)]
        speed_limit: i64,
    },
    /// List users.
    List {
        /// Maximum rows.
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
    /// Change a user's password.
    Passwd {
        /// Login name.
        username: String,
        /// New password.
        password: String,
    },
    /// Delete a user by UUID.
    Delete {
        /// User UUID.
        uuid: Uuid,
    },
    /// Show a single user by username.
    Show {
        /// Login name.
        username: String,
    },
}

/// `stop`: send SIGTERM to the PID recorded in `pid_file`.
#[cfg(unix)]
pub fn stop(pid_file: &Path) -> Result<()> {
    let pid = read_pid(pid_file)?;
    send_signal(pid, libc::SIGTERM)?;
    println!("sent SIGTERM to pid {pid}");
    Ok(())
}

/// `reload`: send SIGHUP to the PID recorded in `pid_file`.
#[cfg(unix)]
pub fn reload(pid_file: &Path) -> Result<()> {
    let pid = read_pid(pid_file)?;
    send_signal(pid, libc::SIGHUP)?;
    println!("sent SIGHUP to pid {pid}");
    Ok(())
}

/// `stop` relies on POSIX signals and is unavailable on non-Unix platforms.
#[cfg(not(unix))]
pub fn stop(_pid_file: &Path) -> Result<()> {
    Err(Error::other(
        "`stop` requires POSIX signals and is not supported on this platform; \
         terminate the foreground process directly (Ctrl-C)",
    ))
}

/// `reload` relies on POSIX signals and is unavailable on non-Unix platforms.
#[cfg(not(unix))]
pub fn reload(_pid_file: &Path) -> Result<()> {
    Err(Error::other(
        "`reload` requires POSIX signals and is not supported on this platform; \
         restart the process to apply configuration changes",
    ))
}

/// `validate-config`: load, validate, and echo the normalized config.
pub fn validate_config(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    let format = ConfigFormat::from_path(config_path)?;
    println!("configuration is valid\n");
    println!("{}", config.to_string_pretty(format)?);
    Ok(())
}

/// `migrate`: create/upgrade the schema.
pub async fn migrate(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    if !config.database.enabled {
        return Err(Error::Config("database is not enabled in config".into()));
    }
    let db = Database::connect(&config.database).await?;
    db.migrate().await?;
    println!("migrations applied successfully");
    Ok(())
}

/// `users`: dispatch a user-management action.
pub async fn users(config_path: &Path, action: UserAction) -> Result<()> {
    let config = Config::load(config_path)?;
    if !config.database.enabled {
        return Err(Error::Config("database is not enabled in config".into()));
    }
    let db = Database::connect(&config.database).await?;
    db.migrate().await?;

    match action {
        UserAction::Add {
            username,
            password,
            concurrent_limit,
            bandwidth_limit,
            speed_limit,
        } => {
            let now = Utc::now();
            let user = User {
                uuid: Uuid::new_v4(),
                tenant_id: Uuid::nil(),
                username: username.clone(),
                password_hash: hash_password(&password)?,
                status: UserStatus::Active,
                expires_at: None,
                connection_limit: 0,
                concurrent_limit,
                speed_limit,
                bandwidth_limit,
                upload_usage: 0,
                download_usage: 0,
                reset_cycle: ResetCycle::None,
                notes: None,
                tags: Vec::new(),
                created_at: now,
                updated_at: now,
            };
            db.create(&user).await?;
            println!("created user {username} ({})", user.uuid);
        }
        UserAction::List { limit } => {
            let list = db
                .list(&ListParams {
                    tenant_id: None,
                    limit,
                    offset: 0,
                })
                .await?;
            println!(
                "{:<38} {:<20} {:<10} {:>14}",
                "UUID", "USERNAME", "STATUS", "TOTAL BYTES"
            );
            for u in list {
                println!(
                    "{:<38} {:<20} {:<10} {:>14}",
                    u.uuid,
                    u.username,
                    u.status.as_str(),
                    u.total_usage()
                );
            }
        }
        UserAction::Passwd { username, password } => {
            let mut user = db
                .find_by_username(&username)
                .await?
                .ok_or_else(|| Error::other("user not found"))?;
            user.password_hash = hash_password(&password)?;
            db.update(&user).await?;
            println!("password updated for {username}");
        }
        UserAction::Delete { uuid } => {
            db.delete(uuid).await?;
            println!("deleted user {uuid}");
        }
        UserAction::Show { username } => {
            let user = db
                .find_by_username(&username)
                .await?
                .ok_or_else(|| Error::other("user not found"))?;
            println!("{}", serde_json::to_string_pretty(&user).unwrap());
        }
    }
    Ok(())
}

/// `stats`: print database-level statistics.
pub async fn stats(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    if !config.database.enabled {
        println!("database disabled; live stats are available at the /metrics endpoint");
        return Ok(());
    }
    let db = Database::connect(&config.database).await?;
    let total = <Database as UserRepository>::count(&db, None).await?;
    println!("total users: {total}");
    println!("live runtime metrics: {}/metrics", config.metrics.listen);
    Ok(())
}

/// `healthcheck`: connect to the local metrics/health server and verify that
/// the liveness probe returns HTTP 200. Designed for container HEALTHCHECKs on
/// minimal (distroless) images that ship no `curl`/`wget`.
pub async fn healthcheck(config_path: &Path) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Duration, timeout};

    let config = Config::load(config_path)?;
    // Prefer the dedicated metrics server; fall back to the API server. Both
    // expose `/livez`. Probe over loopback regardless of the configured bind.
    let port = if config.metrics.enabled {
        config.metrics.listen.port()
    } else if config.api.enabled {
        config.api.listen.port()
    } else {
        return Err(Error::other(
            "healthcheck: neither metrics nor api server is enabled",
        ));
    };
    let addr = format!("127.0.0.1:{port}");

    let probe = async {
        let mut stream = tokio::net::TcpStream::connect(&addr)
            .await
            .map_err(|e| Error::other(format!("healthcheck connect {addr}: {e}")))?;
        let request = "GET /livez HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: socks5-rs-healthcheck\r\nConnection: close\r\n\r\n";
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| Error::other(format!("healthcheck write: {e}")))?;
        let mut buf = [0u8; 64];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| Error::other(format!("healthcheck read: {e}")))?;
        let status = String::from_utf8_lossy(&buf[..n]);
        let first_line = status.lines().next().unwrap_or_default();
        if first_line.contains(" 200") {
            Ok(())
        } else {
            Err(Error::other(format!(
                "healthcheck: unexpected response: {first_line}"
            )))
        }
    };

    timeout(Duration::from_secs(3), probe)
        .await
        .map_err(|_| Error::other("healthcheck: timed out"))??;
    println!("ok");
    Ok(())
}

#[cfg(unix)]
fn read_pid(pid_file: &Path) -> Result<i32> {
    let content = std::fs::read_to_string(pid_file)
        .map_err(|e| Error::other(format!("cannot read pid file {}: {e}", pid_file.display())))?;
    content
        .trim()
        .parse::<i32>()
        .map_err(|e| Error::other(format!("invalid pid file contents: {e}")))
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn send_signal(pid: i32, sig: i32) -> Result<()> {
    // SAFETY: `libc::kill` is a thin POSIX syscall wrapper with no memory safety
    // requirements; we pass a plain integer pid and signal number.
    let rc = unsafe { libc::kill(pid, sig) };
    if rc != 0 {
        return Err(Error::other(format!(
            "failed to signal pid {pid}: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}
