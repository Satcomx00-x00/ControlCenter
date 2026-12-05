//! Live registry of connected agents and the terminal sessions routed through them.

use std::{collections::HashMap, sync::Arc};

use cc_proto::{AgentId, FilesServerMessage, Metrics, ServerMessage, SessionId, TermServerMessage};
use tokio::sync::{RwLock, broadcast, mpsc};

/// Session id -> (owning agent, UI sink).
type Routes<M> = Arc<RwLock<HashMap<SessionId, (AgentId, mpsc::Sender<M>)>>>;
/// Agent -> (number of viewers, fan-out channel).
type Watchers = Arc<RwLock<HashMap<AgentId, (usize, broadcast::Sender<Metrics>)>>>;

#[derive(Clone)]
pub struct AgentHandle {
    /// Unique per connection, so a stale connection cannot unregister a newer one.
    pub conn_id: u64,
    pub tx: mpsc::Sender<ServerMessage>,
}

#[derive(Default, Clone)]
pub struct Hub {
    agents: Arc<RwLock<HashMap<AgentId, AgentHandle>>>,
    /// Terminal session -> (agent, UI sink).
    sessions: Routes<TermServerMessage>,
    /// File session -> (agent, UI sink).
    files: Routes<FilesServerMessage>,
    /// Live metrics per agent: (number of viewers, fan-out channel).
    metrics: Watchers,
}

impl Hub {
    /// Registers a connection, returning the one it replaces (if any) so the
    /// caller can close it.
    pub async fn register(&self, id: AgentId, handle: AgentHandle) -> Option<AgentHandle> {
        self.agents.write().await.insert(id, handle)
    }

    pub async fn unregister(&self, id: AgentId, conn_id: u64) {
        let mut agents = self.agents.write().await;
        if agents.get(&id).is_some_and(|h| h.conn_id == conn_id) {
            agents.remove(&id);
        }
        drop(agents);
        // Tell every terminal on this agent that it is gone.
        let mut sessions = self.sessions.write().await;
        let dead: Vec<SessionId> = sessions
            .iter()
            .filter(|(_, (a, _))| *a == id)
            .map(|(s, _)| *s)
            .collect();
        for s in dead {
            if let Some((_, tx)) = sessions.remove(&s) {
                let _ = tx.try_send(TermServerMessage::Exit {
                    code: None,
                    error: Some("agent disconnected".into()),
                });
            }
        }
        drop(sessions);
        let mut files = self.files.write().await;
        let dead: Vec<SessionId> = files
            .iter()
            .filter(|(_, (a, _))| *a == id)
            .map(|(s, _)| *s)
            .collect();
        for s in dead {
            if let Some((_, tx)) = files.remove(&s) {
                let _ = tx.try_send(FilesServerMessage::Closed {
                    error: Some("agent disconnected".into()),
                });
            }
        }
    }

    pub async fn agent(&self, id: AgentId) -> Option<AgentHandle> {
        self.agents.read().await.get(&id).cloned()
    }

    pub async fn online(&self) -> Vec<AgentId> {
        self.agents.read().await.keys().copied().collect()
    }

    pub async fn add_session(
        &self,
        session: SessionId,
        agent: AgentId,
        tx: mpsc::Sender<TermServerMessage>,
    ) {
        self.sessions.write().await.insert(session, (agent, tx));
    }

    pub async fn remove_session(&self, session: SessionId) {
        self.sessions.write().await.remove(&session);
    }

    /// Forwards a message from an agent to the UI of `session`, only if that
    /// session belongs to `agent` (an agent cannot write into other agents' terminals).
    pub async fn to_session(&self, agent: AgentId, session: SessionId, msg: TermServerMessage) {
        let tx = {
            let sessions = self.sessions.read().await;
            match sessions.get(&session) {
                Some((owner, tx)) if *owner == agent => tx.clone(),
                _ => return,
            }
        };
        // Backpressure: a slow browser slows this agent's reader, not the server.
        let _ = tx.send(msg).await;
    }
}

impl Hub {
    pub async fn add_files(
        &self,
        session: SessionId,
        agent: AgentId,
        tx: mpsc::Sender<FilesServerMessage>,
    ) {
        self.files.write().await.insert(session, (agent, tx));
    }

    pub async fn remove_files(&self, session: SessionId) {
        self.files.write().await.remove(&session);
    }

    /// Like `to_session`, for file sessions.
    pub async fn to_files(&self, agent: AgentId, session: SessionId, msg: FilesServerMessage) {
        let tx = {
            let files = self.files.read().await;
            match files.get(&session) {
                Some((owner, tx)) if *owner == agent => tx.clone(),
                _ => return,
            }
        };
        let _ = tx.send(msg).await;
    }

    /// Adds a metrics viewer. Returns the receiver and whether it is the first
    /// viewer (the caller then asks the agent to start sampling).
    pub async fn watch_metrics(&self, agent: AgentId) -> (broadcast::Receiver<Metrics>, bool) {
        let mut m = self.metrics.write().await;
        let entry = m
            .entry(agent)
            .or_insert_with(|| (0, broadcast::channel(16).0));
        entry.0 += 1;
        (entry.1.subscribe(), entry.0 == 1)
    }

    /// Removes a viewer. Returns true when it was the last one.
    pub async fn unwatch_metrics(&self, agent: AgentId) -> bool {
        let mut m = self.metrics.write().await;
        let Some(entry) = m.get_mut(&agent) else {
            return false;
        };
        entry.0 = entry.0.saturating_sub(1);
        if entry.0 == 0 {
            m.remove(&agent);
            true
        } else {
            false
        }
    }

    /// True when someone is watching this agent's metrics.
    pub async fn metrics_watched(&self, agent: AgentId) -> bool {
        self.metrics.read().await.contains_key(&agent)
    }

    pub async fn publish_metrics(&self, agent: AgentId, metrics: Metrics) {
        if let Some((_, tx)) = self.metrics.read().await.get(&agent) {
            let _ = tx.send(metrics);
        }
    }
}
