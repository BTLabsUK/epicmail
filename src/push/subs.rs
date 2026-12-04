//! Subscriptions: mailbox key -> push_id, in their own SQLite file so push works with either mail
//! store. The rows are mirrored in memory, so the post path reads no database. Writes commit
//! before they return; the map follows under the same lock, so the two agree.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use parking_lot::Mutex;
use rusqlite::{params, Connection};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS subs(
  mailbox TEXT PRIMARY KEY,
  push_id TEXT NOT NULL,
  updated_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS subs_age ON subs(updated_at);
"#;

struct Inner {
    conn: Connection,
    map: HashMap<String, String>,
}

/// The subscription table. Cloning shares it.
#[derive(Clone)]
pub struct Subs {
    inner: Arc<Mutex<Inner>>,
}

impl Subs {
    /// Open (and create) the database at `path` and load its rows.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch(SCHEMA)?;
        let mut map = HashMap::new();
        {
            let mut st = conn.prepare("SELECT mailbox, push_id FROM subs")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (m, p) = row?;
                map.insert(m, p);
            }
        }
        Ok(Self { inner: Arc::new(Mutex::new(Inner { conn, map })) })
    }

    /// The push_id set for `mailbox`. Memory only.
    pub fn get(&self, mailbox: &str) -> Option<String> {
        self.inner.lock().map.get(mailbox).cloned()
    }

    /// Subscriptions held.
    pub fn count(&self) -> usize {
        self.inner.lock().map.len()
    }

    /// Set `push_id` for each mailbox (replacing an earlier one) and stamp the rows `now`.
    /// Returns after the commit.
    pub async fn set(&self, mailboxes: Vec<String>, push_id: String, now: i64) -> Result<()> {
        self.run(move |inner| {
            let tx = inner.conn.transaction()?;
            {
                let mut st = tx.prepare_cached(
                    "INSERT INTO subs(mailbox, push_id, updated_at) VALUES(?1, ?2, ?3) \
                     ON CONFLICT(mailbox) DO UPDATE SET push_id=excluded.push_id, updated_at=excluded.updated_at",
                )?;
                for m in &mailboxes {
                    st.execute(params![m, push_id, now])?;
                }
            }
            tx.commit()?;
            for m in mailboxes {
                inner.map.insert(m, push_id.clone());
            }
            Ok(0)
        })
        .await
        .map(|_| ())
    }

    /// Delete the rows of these mailboxes. Returns after the commit.
    pub async fn clear(&self, mailboxes: Vec<String>) -> Result<()> {
        self.run(move |inner| {
            let tx = inner.conn.transaction()?;
            {
                let mut st = tx.prepare_cached("DELETE FROM subs WHERE mailbox=?1")?;
                for m in &mailboxes {
                    st.execute(params![m])?;
                }
            }
            tx.commit()?;
            for m in &mailboxes {
                inner.map.remove(m);
            }
            Ok(0)
        })
        .await
        .map(|_| ())
    }

    /// Delete the row of `mailbox` when it still holds `push_id` (the gateway said the id is
    /// unknown; a newer PushSet may have replaced it meanwhile). True when a row went.
    pub async fn remove_if(&self, mailbox: String, push_id: String) -> Result<bool> {
        self.run(move |inner| {
            let n = inner
                .conn
                .prepare_cached("DELETE FROM subs WHERE mailbox=?1 AND push_id=?2")?
                .execute(params![mailbox, push_id])?;
            if n > 0 {
                inner.map.remove(&mailbox);
            }
            Ok(n)
        })
        .await
        .map(|n| n > 0)
    }

    /// Delete rows not refreshed since `before` (unix ms). Returns the mailboxes that went.
    pub async fn prune(&self, before: i64) -> Result<Vec<String>> {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || -> rusqlite::Result<Vec<String>> {
            let inner = &mut *inner.lock();
            let doomed: Vec<String> = {
                let mut st = inner.conn.prepare_cached("SELECT mailbox FROM subs WHERE updated_at<?1")?;
                let rows = st.query_map(params![before], |r| r.get::<_, String>(0))?;
                rows.collect::<std::result::Result<_, _>>()?
            };
            inner.conn.prepare_cached("DELETE FROM subs WHERE updated_at<?1")?.execute(params![before])?;
            for m in &doomed {
                inner.map.remove(m);
            }
            Ok(doomed)
        })
        .await
        .map_err(|e| anyhow!("push store task: {e}"))?
        .map_err(|e| anyhow!("push store: {e}"))
    }

    /// Run `f` on a blocking thread with the connection and map locked.
    async fn run<F>(&self, f: F) -> Result<usize>
    where
        F: FnOnce(&mut Inner) -> rusqlite::Result<usize> + Send + 'static,
    {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || f(&mut inner.lock()))
            .await
            .map_err(|e| anyhow!("push store task: {e}"))?
            .map_err(|e| anyhow!("push store: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("push.db");
        (d, p)
    }

    #[tokio::test]
    async fn set_replace_clear_and_reload() {
        let (_d, p) = db();
        let s = Subs::open(&p).unwrap();
        assert_eq!(s.count(), 0);
        s.set(vec!["a".into(), "b".into()], "id1".into(), 1000).await.unwrap();
        assert_eq!(s.get("a").as_deref(), Some("id1"));
        assert_eq!(s.count(), 2);
        // A new PushSet replaces the old id.
        s.set(vec!["a".into()], "id2".into(), 2000).await.unwrap();
        assert_eq!(s.get("a").as_deref(), Some("id2"));
        assert_eq!(s.get("b").as_deref(), Some("id1"));
        // The rows are on disk: a second open sees them.
        drop(s);
        let s = Subs::open(&p).unwrap();
        assert_eq!(s.get("a").as_deref(), Some("id2"));
        assert_eq!(s.count(), 2);
        s.clear(vec!["a".into(), "missing".into()]).await.unwrap();
        assert_eq!(s.get("a"), None);
        assert_eq!(s.count(), 1);
        drop(s);
        assert_eq!(Subs::open(&p).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn remove_if_keeps_a_newer_id() {
        let (_d, p) = db();
        let s = Subs::open(&p).unwrap();
        s.set(vec!["a".into()], "old".into(), 1).await.unwrap();
        s.set(vec!["a".into()], "new".into(), 2).await.unwrap();
        assert!(!s.remove_if("a".into(), "old".into()).await.unwrap());
        assert_eq!(s.get("a").as_deref(), Some("new"));
        assert!(s.remove_if("a".into(), "new".into()).await.unwrap());
        assert_eq!(s.get("a"), None);
    }

    #[tokio::test]
    async fn prune_deletes_only_stale_rows_and_a_repeat_refreshes() {
        let (_d, p) = db();
        let s = Subs::open(&p).unwrap();
        s.set(vec!["old".into(), "kept".into()], "x".into(), 100).await.unwrap();
        // A repeat of the same PushSet refreshes the row's time.
        s.set(vec!["kept".into()], "x".into(), 900).await.unwrap();
        assert_eq!(s.prune(500).await.unwrap(), vec!["old".to_string()]);
        assert_eq!(s.get("old"), None);
        assert_eq!(s.get("kept").as_deref(), Some("x"));
        assert!(s.prune(500).await.unwrap().is_empty());
        drop(s);
        let s = Subs::open(&p).unwrap();
        assert_eq!(s.count(), 1);
    }
}
