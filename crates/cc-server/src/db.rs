//! SQLite storage. One connection behind a mutex: fine for ~200 machines.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use anyhow::Context;
use cc_proto::{AgentId, Inventory, Machine, MachineInfo, MachineStatus};
use rusqlite::{Connection, OptionalExtension, params};

#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

pub fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS operators (
    username   TEXT PRIMARY KEY,
    pw_hash    TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS enroll_tokens (
    token_hash TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL,
    uses_left  INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS agents (
    id          TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL,
    info        TEXT NOT NULL,
    status      TEXT,
    remote_addr TEXT,
    last_seen   INTEGER NOT NULL,
    created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS machine_tags (
    agent_id TEXT NOT NULL,
    tag      TEXT NOT NULL COLLATE NOCASE,
    PRIMARY KEY (agent_id, tag)
);
CREATE INDEX IF NOT EXISTS machine_tags_tag ON machine_tags (tag);
CREATE TABLE IF NOT EXISTS desktop_sessions (
    id           TEXT PRIMARY KEY,
    refresh_hash TEXT NOT NULL UNIQUE,
    operator     TEXT NOT NULL,
    agent_id     TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    revoked      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     INTEGER NOT NULL,
    actor  TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    detail TEXT
);
"#;

/// Columns added after the first release of a table.
fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    let has = |table: &str, column: &str| -> rusqlite::Result<bool> {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let names = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(names.iter().any(|n| n == column))
    };
    if !has("agents", "inventory")? {
        conn.execute_batch("ALTER TABLE agents ADD COLUMN inventory TEXT; ALTER TABLE agents ADD COLUMN inventory_at INTEGER;")?;
    }
    Ok(())
}

impl Db {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        Ok(Self(Arc::new(Mutex::new(conn))))
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> anyhow::Result<T> {
        let conn = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("database mutex poisoned"))?;
        Ok(f(&conn)?)
    }

    // ----- operators -----

    pub fn upsert_operator(&self, username: &str, pw_hash: &str) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO operators (username, pw_hash, created_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(username) DO UPDATE SET pw_hash = excluded.pw_hash",
                params![username, pw_hash, now()],
            )
            .map(|_| ())
        })
    }

    pub fn operator_hash(&self, username: &str) -> anyhow::Result<Option<String>> {
        self.with(|c| {
            c.query_row(
                "SELECT pw_hash FROM operators WHERE username = ?1",
                [username],
                |r| r.get(0),
            )
            .optional()
        })
    }

    // ----- enrollment tokens -----

    pub fn add_enroll_token(
        &self,
        token_hash: &str,
        expires_at: i64,
        uses: u32,
    ) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO enroll_tokens (token_hash, expires_at, uses_left, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![token_hash, expires_at, uses, now()],
            )
            .map(|_| ())
        })
    }

    /// Spends one use of the token. False if unknown, expired or used up.
    pub fn consume_enroll_token(&self, token_hash: &str) -> anyhow::Result<bool> {
        self.with(|c| {
            let changed = c.execute(
                "UPDATE enroll_tokens SET uses_left = uses_left - 1
                 WHERE token_hash = ?1 AND uses_left > 0 AND expires_at > ?2",
                params![token_hash, now()],
            )?;
            Ok(changed == 1)
        })
    }

    // ----- agents -----

    pub fn insert_agent(
        &self,
        id: AgentId,
        secret_hash: &str,
        info: &MachineInfo,
    ) -> anyhow::Result<()> {
        let info = serde_json::to_string(info)?;
        self.with(|c| {
            c.execute(
                "INSERT INTO agents (id, secret_hash, info, last_seen, created_at) VALUES (?1, ?2, ?3, ?4, ?4)",
                params![id.to_string(), secret_hash, info, now()],
            )
            .map(|_| ())
        })
    }

    pub fn agent_secret_hash(&self, id: AgentId) -> anyhow::Result<Option<String>> {
        self.with(|c| {
            c.query_row(
                "SELECT secret_hash FROM agents WHERE id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()
        })
    }

    pub fn agent_connected(
        &self,
        id: AgentId,
        info: &MachineInfo,
        remote_addr: &str,
    ) -> anyhow::Result<()> {
        let info = serde_json::to_string(info)?;
        self.with(|c| {
            c.execute(
                "UPDATE agents SET info = ?2, remote_addr = ?3, last_seen = ?4 WHERE id = ?1",
                params![id.to_string(), info, remote_addr, now()],
            )
            .map(|_| ())
        })
    }

    pub fn agent_status(&self, id: AgentId, status: &MachineStatus) -> anyhow::Result<()> {
        let status = serde_json::to_string(status)?;
        self.with(|c| {
            c.execute(
                "UPDATE agents SET status = ?2, last_seen = ?3 WHERE id = ?1",
                params![id.to_string(), status, now()],
            )
            .map(|_| ())
        })
    }

    pub fn touch_agent(&self, id: AgentId) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE agents SET last_seen = ?2 WHERE id = ?1",
                params![id.to_string(), now()],
            )
            .map(|_| ())
        })
    }

    /// All machines; `online` is filled in by the caller from the live hub.
    pub fn machines(&self) -> anyhow::Result<Vec<Machine>> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT id, info, status, remote_addr, last_seen FROM agents ORDER BY json_extract(info, '$.hostname')",
            )?;
            let rows = stmt.query_map([], |r| {
                let id: String = r.get(0)?;
                let info: String = r.get(1)?;
                let status: Option<String> = r.get(2)?;
                Ok((id, info, status, r.get::<_, Option<String>>(3)?, r.get::<_, i64>(4)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, info, status, remote_addr, last_seen) = row?;
                let (Ok(id), Ok(info)) = (id.parse(), serde_json::from_str(&info)) else { continue };
                out.push(Machine {
                    id,
                    info,
                    online: false,
                    last_seen,
                    remote_addr,
                    status: status.and_then(|s| serde_json::from_str(&s).ok()),
                    tags: Vec::new(),
                });
            }
            let mut stmt = c.prepare("SELECT agent_id, tag FROM machine_tags ORDER BY tag COLLATE NOCASE")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (id, tag) = row?;
                if let Some(m) = out.iter_mut().find(|m| m.id.to_string() == id) {
                    m.tags.push(tag);
                }
            }
            Ok(out)
        })
    }

    // ----- tags -----

    /// Replaces the tags of a machine (already normalized).
    pub fn set_tags(&self, id: AgentId, tags: &[String]) -> anyhow::Result<()> {
        let id = id.to_string();
        let mut conn = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("database mutex poisoned"))?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM machine_tags WHERE agent_id = ?1", [&id])?;
        for t in tags {
            tx.execute(
                "INSERT OR IGNORE INTO machine_tags (agent_id, tag) VALUES (?1, ?2)",
                params![id, t],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Adds `tag` to `add` and removes it from `remove`. Returns how many
    /// machines changed. Machines over the tag limit are skipped.
    pub fn tag_machines(
        &self,
        tag: &str,
        add: &[AgentId],
        remove: &[AgentId],
    ) -> anyhow::Result<usize> {
        let mut conn = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("database mutex poisoned"))?;
        let tx = conn.transaction()?;
        let mut changed = 0;
        for id in add {
            let count: i64 = tx.query_row(
                "SELECT count(*) FROM machine_tags WHERE agent_id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )?;
            let known: bool = tx.query_row(
                "SELECT count(*) FROM agents WHERE id = ?1",
                [id.to_string()],
                |r| r.get::<_, i64>(0),
            )? > 0;
            if known && (count as usize) < cc_proto::MAX_TAGS {
                changed += tx.execute(
                    "INSERT OR IGNORE INTO machine_tags (agent_id, tag) VALUES (?1, ?2)",
                    params![id.to_string(), tag],
                )?;
            }
        }
        for id in remove {
            changed += tx.execute(
                "DELETE FROM machine_tags WHERE agent_id = ?1 AND tag = ?2",
                params![id.to_string(), tag],
            )?;
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Every tag in use, with its number of machines.
    pub fn tag_counts(&self) -> anyhow::Result<Vec<cc_proto::TagCount>> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT min(tag), count(*) FROM machine_tags GROUP BY tag COLLATE NOCASE ORDER BY tag COLLATE NOCASE",
            )?;
            stmt.query_map([], |r| Ok(cc_proto::TagCount { tag: r.get(0)?, machines: r.get::<_, i64>(1)? as u32 }))?
                .collect()
        })
    }

    // ----- desktop sessions -----

    pub fn insert_desktop_session(
        &self,
        id: &str,
        refresh_hash: &str,
        operator: &str,
        agent: AgentId,
        expires_at: i64,
    ) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO desktop_sessions (id, refresh_hash, operator, agent_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, refresh_hash, operator, agent.to_string(), now(), expires_at],
            )
            .map(|_| ())
        })
    }

    /// Rotates a refresh token: if `old_hash` names a live session of `agent`
    /// whose operator still exists, replaces it with `new_hash` and returns the operator.
    pub fn rotate_desktop_refresh(
        &self,
        agent: AgentId,
        old_hash: &str,
        new_hash: &str,
    ) -> anyhow::Result<Option<String>> {
        self.with(|c| {
            let row: Option<(String, String)> = c
                .query_row(
                    "SELECT s.id, s.operator FROM desktop_sessions s JOIN operators o ON o.username = s.operator
                     WHERE s.refresh_hash = ?1 AND s.agent_id = ?2 AND s.revoked = 0 AND s.expires_at > ?3",
                    params![old_hash, agent.to_string(), now()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((id, operator)) = row else { return Ok(None) };
            c.execute("UPDATE desktop_sessions SET refresh_hash = ?2 WHERE id = ?1", params![id, new_hash])?;
            Ok(Some(operator))
        })
    }

    pub fn revoke_desktop_sessions(&self, operator: &str) -> anyhow::Result<usize> {
        self.with(|c| {
            c.execute(
                "UPDATE desktop_sessions SET revoked = 1 WHERE operator = ?1 AND revoked = 0",
                [operator],
            )
        })
    }

    // ----- inventory -----

    pub fn agent_inventory(&self, id: AgentId, inventory: &Inventory) -> anyhow::Result<()> {
        let text = serde_json::to_string(inventory)?;
        self.with(|c| {
            c.execute(
                "UPDATE agents SET inventory = ?2, inventory_at = ?3 WHERE id = ?1",
                params![id.to_string(), text, now()],
            )
            .map(|_| ())
        })
    }

    pub fn inventory(&self, id: AgentId) -> anyhow::Result<Option<Inventory>> {
        let text: Option<String> = self.with(|c| {
            c.query_row(
                "SELECT inventory FROM agents WHERE id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map(Option::flatten)
        })?;
        Ok(text.and_then(|t| serde_json::from_str(&t).ok()))
    }

    /// Ids of machines whose info, status or inventory contains every word of
    /// `query` (case-insensitive): hostname, OS, IP, software, user...
    pub fn search(&self, query: &str) -> anyhow::Result<Vec<AgentId>> {
        let words: Vec<String> = query.split_whitespace().map(|w| w.to_lowercase()).collect();
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT id, lower(info || ' ' || coalesce(status, '') || ' ' || coalesce(remote_addr, '') || ' ' || coalesce(inventory, '')
                    || ' ' || coalesce((SELECT group_concat(tag, ' ') FROM machine_tags t WHERE t.agent_id = agents.id), '')) FROM agents",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let mut out = Vec::new();
            for row in rows {
                let (id, text) = row?;
                if words.iter().all(|w| text.contains(w.as_str()))
                    && let Ok(id) = id.parse() {
                        out.push(id);
                    }
            }
            Ok(out)
        })
    }

    pub fn machine(&self, id: AgentId) -> anyhow::Result<Option<Machine>> {
        Ok(self.machines()?.into_iter().find(|m| m.id == id))
    }

    // ----- audit -----

    pub fn audit(&self, actor: &str, action: &str, target: Option<&str>, detail: Option<&str>) {
        let res = self.with(|c| {
            c.execute(
                "INSERT INTO audit (ts, actor, action, target, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![now(), actor, action, target, detail],
            )
        });
        if let Err(err) = res {
            tracing::error!(%err, actor, action, "failed to write audit record");
        }
        tracing::info!(target: "audit", actor, action, target, detail);
    }

    /// Newest first. `before` pages by id; `q` matches any text field;
    /// `target` keeps the records about one machine.
    pub fn audit_list(
        &self,
        before: Option<i64>,
        limit: u32,
        q: Option<&str>,
        target: Option<&str>,
    ) -> anyhow::Result<Vec<cc_proto::AuditEntry>> {
        // `!` escapes LIKE wildcards typed by the operator.
        let like = q.map(|q| {
            let q = q.replace('!', "!!").replace('%', "!%").replace('_', "!_");
            format!("%{q}%")
        });
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, ts, actor, action, target, detail FROM audit
                 WHERE (?1 IS NULL OR id < ?1)
                   AND (?2 IS NULL OR target = ?2)
                   AND (?3 IS NULL OR actor LIKE ?3 ESCAPE '!' OR action LIKE ?3 ESCAPE '!'
                        OR IFNULL(target, '') LIKE ?3 ESCAPE '!' OR IFNULL(detail, '') LIKE ?3 ESCAPE '!')
                 ORDER BY id DESC LIMIT ?4",
            )?;
            st.query_map(params![before, target, like, limit], |r| {
                Ok(cc_proto::AuditEntry {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    target: r.get(4)?,
                    detail: r.get(5)?,
                })
            })?
            .collect()
        })
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;

    #[test]
    fn upgrades_a_step2_database() {
        let path = std::env::temp_dir().join(format!("cc-db-{}.sqlite", uuid::Uuid::new_v4()));
        {
            // The agents table as created before step 3 (no inventory columns).
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE agents (id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, info TEXT NOT NULL,
                 status TEXT, remote_addr TEXT, last_seen INTEGER NOT NULL, created_at INTEGER NOT NULL);",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        let id = uuid::Uuid::new_v4();
        let info = MachineInfo {
            hostname: "h".into(),
            os: cc_proto::OsKind::Linux,
            os_version: "1".into(),
            arch: "x86_64".into(),
            agent_version: "0".into(),
            target: String::new(),
        };
        db.insert_agent(id, "hash", &info).unwrap();
        let inv = Inventory {
            hostname: "h".into(),
            ..Default::default()
        };
        db.agent_inventory(id, &inv).unwrap();
        assert_eq!(db.inventory(id).unwrap(), Some(inv));
        db.set_tags(id, &["a".into()]).unwrap();
        assert_eq!(db.machine(id).unwrap().unwrap().tags, vec!["a".to_string()]);
        drop(db);
        // Opening again is a no-op.
        Db::open(&path).unwrap();
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn audit_list_filters_and_pages() {
        let path = std::env::temp_dir().join(format!("cc-audit-{}.sqlite", uuid::Uuid::new_v4()));
        let db = Db::open(&path).unwrap();
        db.audit("alice", "shell.open", Some("m1"), Some("os_user=root"));
        db.audit("bob", "files.write", Some("m2"), Some("path=/tmp/50%_off"));
        db.audit("alice", "login", None, None);
        let all = db.audit_list(None, 10, None, None).unwrap();
        assert_eq!(
            all.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(),
            ["login", "files.write", "shell.open"]
        );
        assert_eq!(
            db.audit_list(None, 10, Some("ALICE"), None).unwrap().len(),
            2
        );
        assert_eq!(db.audit_list(None, 10, None, Some("m2")).unwrap().len(), 1);
        // '%' and '_' typed by the operator are literal characters
        assert_eq!(
            db.audit_list(None, 10, Some("50%_off"), None)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(db.audit_list(None, 10, Some("5_%"), None).unwrap().len(), 0);
        let page2 = db.audit_list(Some(all[0].id), 1, None, None).unwrap();
        assert_eq!(page2[0].action, "files.write");
        std::fs::remove_file(path).ok();
    }
}
