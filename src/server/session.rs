//! Live-session registry: tracks active connections so the API can report them
//! and so graceful shutdown knows when all work has drained.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::Serialize;
use uuid::Uuid;

/// The kind of session.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[allow(missing_docs)]
pub enum SessionKind {
    Tcp,
    Udp,
    Bind,
}

/// A snapshot of a live session, safe to serialize for the API.
#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    /// Unique session id.
    pub id: u64,
    /// Session type.
    pub kind: SessionKind,
    /// Authenticated username.
    pub username: String,
    /// Owning user UUID.
    pub user_id: Uuid,
    /// Client source address.
    pub client: SocketAddr,
    /// Requested target ("host:port").
    pub target: String,
    /// When the session started.
    pub started_at: DateTime<Utc>,
    /// Bytes uploaded so far.
    pub uploaded: u64,
    /// Bytes downloaded so far.
    pub downloaded: u64,
}

/// Registry of active sessions keyed by session id.
pub struct SessionRegistry {
    next_id: AtomicU64,
    sessions: DashMap<u64, SessionInfo>,
}

impl SessionRegistry {
    /// Create an empty registry.
    pub fn new() -> Arc<SessionRegistry> {
        Arc::new(SessionRegistry {
            next_id: AtomicU64::new(1),
            sessions: DashMap::new(),
        })
    }

    /// Register a new session, returning an RAII handle that deregisters on drop.
    pub fn register(
        self: &Arc<Self>,
        kind: SessionKind,
        username: String,
        user_id: Uuid,
        client: SocketAddr,
        target: String,
    ) -> SessionHandle {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.sessions.insert(
            id,
            SessionInfo {
                id,
                kind,
                username,
                user_id,
                client,
                target,
                started_at: Utc::now(),
                uploaded: 0,
                downloaded: 0,
            },
        );
        SessionHandle {
            id,
            registry: self.clone(),
        }
    }

    /// Update byte counters for a session.
    pub fn update_bytes(&self, id: u64, uploaded: u64, downloaded: u64) {
        if let Some(mut s) = self.sessions.get_mut(&id) {
            s.uploaded = uploaded;
            s.downloaded = downloaded;
        }
    }

    /// Snapshot of all live sessions.
    pub fn snapshot(&self) -> Vec<SessionInfo> {
        self.sessions.iter().map(|e| e.value().clone()).collect()
    }

    /// Number of live sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Whether there are no live sessions.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    fn deregister(&self, id: u64) {
        self.sessions.remove(&id);
    }
}

/// RAII handle that removes its session from the registry when dropped.
pub struct SessionHandle {
    id: u64,
    registry: Arc<SessionRegistry>,
}

impl SessionHandle {
    /// The session id.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Update this session's byte counters.
    pub fn update_bytes(&self, uploaded: u64, downloaded: u64) {
        self.registry.update_bytes(self.id, uploaded, downloaded);
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        self.registry.deregister(self.id);
    }
}
