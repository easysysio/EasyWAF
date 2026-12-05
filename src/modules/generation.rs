// =========================================================
// modules/generation.rs — EasyWAF
// When inspection's configuration last changed, and a cache
// of each site's configuration that forgets everything the
// moment it does.
//
// Reading a site's policy, rules and exclusions was three
// queries on every request, and at 138 rules it was 95% of
// what inspection cost. None of it changes except when an
// administrator clicks something.
//
// The difficulty was never the cache; it was knowing when to
// empty it. Those rows are written from about thirty places,
// so the database keeps a counter that triggers move on every
// write (migration 025), and this module compares it at most
// once a second. No handler takes part, so none can forget
// to.
// =========================================================

use sqlx::SqlitePool;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

/// How stale a module's view of the configuration may become.
///
/// One second: short enough that disabling a rule to stop it blocking somebody
/// has taken effect before they have finished reloading the page, and long
/// enough that the check is at most one small read a second however much
/// traffic is arriving.
pub const MAX_AGE: Duration = Duration::from_secs(1);

// ─── The generation ──────────────────────────────────────

struct Seen {
    value:   u64,
    checked: Option<Instant>,
}

/// One value per database file, shared by every module, so no module caches
/// against a different version of the same configuration than another. The
/// appliance has one database; tests open one each and run side by side, and
/// a number read from one must never be served for another.
static SEEN: OnceLock<Mutex<HashMap<PathBuf, Seen>>> = OnceLock::new();

fn seen() -> std::sync::MutexGuard<'static, HashMap<PathBuf, Seen>> {
    let cell = SEEN.get_or_init(|| Mutex::new(HashMap::new()));
    match cell.lock() {
        Ok(s)  => s,
        Err(p) => p.into_inner(),
    }
}

/// The entry for one database, made on first use.
fn entry<'a>(all: &'a mut HashMap<PathBuf, Seen>, file: &Path) -> &'a mut Seen {
    if !all.contains_key(file) {
        all.insert(file.to_path_buf(), Seen { value: 0, checked: None });
    }
    all.get_mut(file).expect("inserted above")
}

/// The configuration generation, read from the database at most once per
/// [`MAX_AGE`].
pub async fn current(db: &SqlitePool) -> u64 {
    let options = db.connect_options();
    let file = options.get_filename();
    {
        let mut all = seen();
        let s = entry(&mut all, file);
        match s.checked {
            Some(at) if at.elapsed() < MAX_AGE => return s.value,
            // Claimed before reading, so this request is the only one that
            // reads; every other goes on with the value it has for one more
            // second. Unclaimed, every request arriving while the read is in
            // flight would make its own, and under load they would all queue
            // for a database connection at once. The very first read is not
            // claimed: there is no value yet to go on with.
            Some(_) => s.checked = Some(Instant::now()),
            None => {}
        }
    }

    // The lock is not held across this await: a std mutex held through a query
    // would stall a runtime thread for its duration.
    let read = sqlx::query_scalar!(
        r#"SELECT value as "value!: i64" FROM config_generation WHERE id = 1"#
    )
    .fetch_one(db)
    .await;

    let mut all = seen();
    let s = entry(&mut all, file);
    match read {
        Ok(v)  => s.value = v as u64,
        // The last value is kept and the attempt still counts as a check, so a
        // database in trouble costs one read a second rather than one per
        // request, and inspection goes on using what it last knew — which beats
        // failing every request until the database recovers.
        Err(e) => tracing::warn!("Could not read the configuration generation: {e}"),
    }
    s.checked = Some(Instant::now());
    s.value
}

// ─── PerSite ─────────────────────────────────────────────

/// A value per site, valid for exactly one generation.
///
/// Held by each module that needs a site's configuration on every request. It
/// never serves an entry stored under a different generation, and moving to a
/// newer one forgets every site at once rather than site by site — a policy is
/// shared, so one write can change what many sites should see.
pub struct PerSite<T> {
    inner: RwLock<Entries<T>>,
}

struct Entries<T> {
    generation: u64,
    by_site:    HashMap<i64, Arc<T>>,
}

impl<T> PerSite<T> {
    pub fn new() -> Self {
        Self { inner: RwLock::new(Entries { generation: 0, by_site: HashMap::new() }) }
    }

    /// The value for this site if it was stored under this generation.
    pub fn get(&self, generation: u64, site_id: i64) -> Option<Arc<T>> {
        let e = self.inner.read().ok()?;
        if e.generation != generation {
            return None;
        }
        e.by_site.get(&site_id).cloned()
    }

    /// Store a value read at `generation`, and hand it back.
    ///
    /// A value read at an **older** generation than the cache already holds is
    /// returned but not kept. That happens when a slow read loses a race with a
    /// faster one that saw a newer write, and keeping it would put stale rows
    /// back after fresh ones had already replaced them.
    pub fn put(&self, generation: u64, site_id: i64, value: T) -> Arc<T> {
        let value = Arc::new(value);
        if let Ok(mut e) = self.inner.write() {
            if generation > e.generation {
                e.by_site.clear();
                e.generation = generation;
            }
            if generation == e.generation {
                e.by_site.insert(site_id, value.clone());
            }
        }
        value
    }
}

impl<T> Default for PerSite<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_is_served_only_for_the_generation_it_was_read_at() {
        let c: PerSite<&str> = PerSite::new();
        c.put(5, 1, "rules as of 5");
        assert_eq!(c.get(5, 1).as_deref(), Some(&"rules as of 5"));
        assert!(c.get(6, 1).is_none(), "a newer generation must not see the old rules");
        assert!(c.get(5, 2).is_none(), "another site has nothing cached");
    }

    #[test]
    fn a_newer_generation_forgets_every_site_at_once() {
        // A policy is shared: one write can change what several sites should
        // see, so moving on has to drop all of them, not only the one asked for.
        let c: PerSite<&str> = PerSite::new();
        c.put(5, 1, "site 1");
        c.put(5, 2, "site 2");
        c.put(6, 1, "site 1, newer");
        assert!(c.get(6, 2).is_none(), "site 2's entry from generation 5 survived");
        assert_eq!(c.get(6, 1).as_deref(), Some(&"site 1, newer"));
    }

    #[test]
    fn a_slow_read_from_an_older_generation_is_not_kept() {
        // Two requests race: the fast one reads after a write and stores 7; the
        // slow one started before the write and arrives with 6. Keeping it
        // would put the rules from before the write back.
        let c: PerSite<&str> = PerSite::new();
        c.put(7, 1, "after the write");
        let returned = c.put(6, 1, "before the write");
        assert_eq!(*returned, "before the write", "the caller still gets what it read");
        assert_eq!(c.get(7, 1).as_deref(), Some(&"after the write"),
                   "the stale read replaced the fresh one");
    }

    /// Two databases in one process each keep their own generation. Tests open
    /// one database apiece and run side by side, and a value read from one
    /// served for another let a test see a configuration it had not written.
    #[tokio::test]
    async fn each_database_keeps_its_own_generation() {
        let open = |tag: &str| {
            let path = std::env::temp_dir()
                .join(format!("easywaf-generation-{tag}-{}.db", std::process::id()));
            for sfx in ["", "-wal", "-shm"] { let _ = std::fs::remove_file(format!("{}{sfx}", path.display())); }
            path
        };
        let (pa, pb) = (open("a"), open("b"));
        let a = crate::db::init(&format!("sqlite://{}", pa.display())).await;
        let b = crate::db::init(&format!("sqlite://{}", pb.display())).await;
        sqlx::query("UPDATE config_generation SET value = 100 WHERE id = 1").execute(&a).await.unwrap();
        sqlx::query("UPDATE config_generation SET value = 200 WHERE id = 1").execute(&b).await.unwrap();

        // Read back to back, well inside one MAX_AGE.
        assert_eq!(current(&a).await, 100);
        assert_eq!(current(&b).await, 200, "one database was given another's generation");
        assert_eq!(current(&a).await, 100);

        a.close().await;
        b.close().await;
        for p in [pa, pb] {
            for sfx in ["", "-wal", "-shm"] { let _ = std::fs::remove_file(format!("{}{sfx}", p.display())); }
        }
    }

    /// Every write to what inspection reads must move the counter — this is the
    /// whole of the invalidation, so it is checked table by table and operation
    /// by operation rather than trusted.
    #[tokio::test]
    async fn every_write_to_what_inspection_reads_moves_the_generation() {
        let path = std::env::temp_dir()
            .join(format!("easywaf-generation-{}.db", std::process::id()));
        for sfx in ["", "-wal", "-shm"] { let _ = std::fs::remove_file(format!("{}{sfx}", path.display())); }
        let db = crate::db::init(&format!("sqlite://{}", path.display())).await;

        let value = || async {
            sqlx::query_scalar::<_, i64>("SELECT value FROM config_generation WHERE id = 1")
                .fetch_one(&db).await.unwrap()
        };

        let writes: &[(&str, &str)] = &[
            ("policies insert",   "INSERT INTO policies (name) VALUES ('g')"),
            ("policies update",   "UPDATE policies SET score_threshold = 11 WHERE name = 'g'"),
            ("sites insert",      "INSERT INTO sites (name, server_name, waf_policy_id)
                                   VALUES ('g', 'g.example', (SELECT id FROM policies WHERE name = 'g'))"),
            ("sites update",      "UPDATE sites SET enabled = 0 WHERE name = 'g'"),
            ("rules insert",      "INSERT INTO waf_rules (policy_id, name, pattern)
                                   VALUES ((SELECT id FROM policies WHERE name = 'g'), 'r', 'x')"),
            ("rules update",      "UPDATE waf_rules SET enabled = 0 WHERE name = 'r'"),
            ("exclusions insert", "INSERT INTO policy_rule_exclusions (policy_id, external_id)
                                   VALUES ((SELECT id FROM policies WHERE name = 'g'), 1)"),
            ("exclusions update", "UPDATE policy_rule_exclusions SET path_prefix = '/x'"),
            ("exclusions delete", "DELETE FROM policy_rule_exclusions"),
            ("ip rules insert",   "INSERT INTO ip_rules (policy_id, ip, list_type)
                                   VALUES ((SELECT id FROM policies WHERE name = 'g'), '203.0.113.9', 'block')"),
            ("ip rules update",   "UPDATE ip_rules SET list_type = 'allow'"),
            ("ip rules delete",   "DELETE FROM ip_rules"),
            ("list choice insert", "INSERT INTO ip_list_feeds (policy_id, id, enabled)
                                   VALUES ((SELECT id FROM policies WHERE name = 'g'), 'drop', 1)"),
            ("list choice update", "UPDATE ip_list_feeds SET response = 'block'"),
            ("list choice delete", "DELETE FROM ip_list_feeds"),
            ("upstream insert",   "INSERT INTO upstreams (site_id, url)
                                   VALUES ((SELECT id FROM sites WHERE name = 'g'), 'http://10.0.0.1')"),
            ("upstream update",   "UPDATE upstreams SET weight = 2"),
            ("upstream delete",   "DELETE FROM upstreams"),
            ("alias insert",      "INSERT INTO site_aliases (site_id, name)
                                   VALUES ((SELECT id FROM sites WHERE name = 'g'), 'www.g.example')"),
            ("alias delete",      "DELETE FROM site_aliases"),
            ("cert insert",       "INSERT INTO certs (name, domain, cert_pem, key_pem) VALUES ('c', 'g.example', 'a', 'b')"),
            ("cert replaced",     "UPDATE certs SET cert_pem = 'a2', key_pem = 'b2' WHERE name = 'c'"),
            ("cert delete",       "DELETE FROM certs WHERE name = 'c'"),
            ("rules delete",      "DELETE FROM waf_rules WHERE name = 'r'"),
            ("sites delete",      "DELETE FROM sites WHERE name = 'g'"),
            ("policies delete",   "DELETE FROM policies WHERE name = 'g'"),
        ];

        for (what, sql) in writes {
            let before = value().await;
            sqlx::raw_sql(sql).execute(&db).await.unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(value().await > before, "{what} did not move the generation");
        }

        // And the converse: traffic must not churn the cache.
        sqlx::raw_sql("INSERT INTO sites (name, server_name) VALUES ('t', 't.example')")
            .execute(&db).await.unwrap();
        let before = value().await;
        sqlx::raw_sql("INSERT INTO traffic_events (site_id, client_ip, method, host, path, status_code)
                       VALUES ((SELECT id FROM sites WHERE name = 't'),
                               '203.0.113.9', 'GET', 't.example', '/', 200)")
            .execute(&db).await.unwrap();
        assert_eq!(value().await, before, "recording traffic moved the generation");

        // Nor renewal bookkeeping on a certificate: it is written daily, and
        // only the certificate itself changes what the proxy serves.
        sqlx::raw_sql("INSERT INTO certs (name, domain, cert_pem, key_pem) VALUES ('k', 't.example', 'a', 'b')")
            .execute(&db).await.unwrap();
        let before = value().await;
        sqlx::raw_sql("UPDATE certs SET acme_last_attempt = '2026-09-28T00:00:00Z' WHERE name = 'k'")
            .execute(&db).await.unwrap();
        assert_eq!(value().await, before, "renewal bookkeeping moved the generation");

        db.close().await;
        for sfx in ["", "-wal", "-shm"] { let _ = std::fs::remove_file(format!("{}{sfx}", path.display())); }
    }
}
