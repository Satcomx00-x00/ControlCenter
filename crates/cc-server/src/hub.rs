//! Live registry of connected agents and the terminal sessions routed through them.

use std::{collections::HashMap, sync::Arc};

use cc_proto::{AgentId, ServerMessage, SessionId, TermServerMessage};
use tokio::sync::{RwLock, mpsc};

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
    sessions: Arc<RwLock<HashMap<SessionId, (AgentId, mpsc::Sender<TermServerMessage>)>>>,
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
