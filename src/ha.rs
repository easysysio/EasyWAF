// =========================================================
// ha.rs — EasyWAF
// Configuration sync between nodes: one primary, replicas
// that copy it.
//
// Primary/replica, not multi-master — see
// docs/design/ha-config-sync.md. The primary is edited as
// any EasyWAF is. A replica polls it, and when what the
// primary holds has changed, makes its own configuration
// identical to it, live: in one transaction, after which
// the proxy reloads exactly as it does after an edit in the
// GUI. Traffic keeps flowing on the replica throughout.
//
// What travels is the configuration tables themselves, row
// for row, ids included. A replica holds no configuration of
// its own, so there is nothing for the primary's ids to
// collide with, and copying rows rather than translating
// them through the export format means an installed rule set
// arrives as the exact rules the primary enforces, at the
// version the primary holds — not whatever the channel now
// offers. The price is that both nodes must run the same
// EasyWAF: a replica compares the primary's columns with its
// own and refuses a copy whose schema differs.
//
// Every table is either synced or this node's own, and a test
// fails when one is neither, so a table added later has to be
// placed before it can ship.
//
// Per node, whatever the primary holds: traffic, the ACME
// account, the management certificate, the HA keys, and the
// settings that are this host's (export::LOCAL_SETTINGS). The
// cookie secret is the exception among those: a replica takes
// the primary's once, when it joins, so a session, a solved
// challenge or a site sign-in is good on either node.
// =========================================================

use serde::{Deserialize, Serialize};
use sqlx::{Connection, Row, SqlitePool};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, Ordering};

/// Tables copied from the primary, whole.
pub const SYNCED_TABLES: &[&str] = &[
    "auth_realms",
    "auth_users",
    "certs",
    "geoip_everywhere",
    "geoip_rules",
    "ip_list_feeds",
    "ip_rules",
    "policies",
    "policy_rule_exclusions",
    "policy_rule_set_previous",
    "policy_rule_sets",
    "policy_values",
    "site_aliases",
    "site_auth",
    "site_ports",
    "sites",
    "upstreams",
    "users",
    "waf_rules",
];

/// Tables that are this node's own. `settings` is split: the keys in
/// `export::EXPORTED_SETTINGS` travel and the rest stay. Nothing reads this
/// list but the test that every table is placed.
#[cfg(test)]
pub const LOCAL_TABLES: &[&str] = &[
    "acme_accounts",
    "config_generation",
    "ha_node",
    "ha_peers",
    "settings",
    "traffic_events",
];

/// Columns of synced tables that stay per node. When an account last signed
/// in is a fact about the node it signed in to, and carrying it would send a
/// new copy to every replica on every sign-in.
const LOCAL_COLUMNS: &[(&str, &str)] = &[("users", "last_login")];

/// The primary's default port for replicas.
pub const DEFAULT_PORT: u16 = 8444;

/// How often a replica asks. A change on the primary is in force on every
/// replica within this, and asking costs one small request when nothing
/// changed.
pub const POLL_SECS: u64 = 30;

// ─── Role ────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Standalone,
    Primary,
    Replica,
}

impl Role {
    fn from_str(s: &str) -> Self {
        match s {
            "primary" => Role::Primary,
            "replica" => Role::Replica,
            _ => Role::Standalone,
        }
    }
}

/// Held in memory because the proxy and every GUI request ask.
static ROLE: AtomicU8 = AtomicU8::new(0);
static PRIMARY: std::sync::RwLock<String> = std::sync::RwLock::new(String::new());

pub fn role() -> Role {
    match ROLE.load(Ordering::Relaxed) {
        1 => Role::Primary,
        2 => Role::Replica,
        _ => Role::Standalone,
    }
}

fn set_role(role: Role, primary: &str) {
    ROLE.store(match role { Role::Standalone => 0, Role::Primary => 1, Role::Replica => 2 }, Ordering::Relaxed);
    if let Ok(mut p) = PRIMARY.write() {
        *p = primary.to_string();
    }
}

/// The primary a replica copies, as it was entered when joining.
pub fn primary_address() -> String {
    PRIMARY.read().map(|p| p.clone()).unwrap_or_default()
}

/// Read this node's role into memory. At startup and after every change.
pub async fn load(db: &SqlitePool) {
    let row = sqlx::query("SELECT role, primary_address FROM ha_node WHERE id = 1")
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
    match row {
        Some(r) => set_role(
            Role::from_str(&r.get::<String, _>("role")),
            &r.get::<Option<String>, _>("primary_address").unwrap_or_default(),
        ),
        None => set_role(Role::Standalone, ""),
    }
}

// ─── What this node holds ────────────────────────────────

/// The `ha_node` row.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Node {
    pub role:            String,
    pub port:            i64,
    pub ca_name:         Option<String>,
    #[serde(skip)]
    pub ca_cert:         Option<String>,
    #[serde(skip)]
    pub ca_key:          Option<String>,
    #[serde(skip)]
    pub server_cert:     Option<String>,
    #[serde(skip)]
    pub server_key:      Option<String>,
    pub primary_address: Option<String>,
    pub name:            Option<String>,
    #[serde(skip)]
    pub client_cert:     Option<String>,
    #[serde(skip)]
    pub client_key:      Option<String>,
    pub applied_hash:    Option<String>,
    pub applied_at:      Option<String>,
    pub last_contact:    Option<String>,
    pub last_error:      Option<String>,
    pub primary_version: Option<String>,
}

pub async fn node(db: &SqlitePool) -> Node {
    let Ok(Some(r)) = sqlx::query("SELECT * FROM ha_node WHERE id = 1").fetch_optional(db).await else {
        return Node { role: "standalone".into(), port: DEFAULT_PORT as i64, ..Default::default() };
    };
    Node {
        role:            r.get("role"),
        port:            r.get("port"),
        ca_name:         r.get("ca_name"),
        ca_cert:         r.get("ca_cert"),
        ca_key:          r.get("ca_key"),
        server_cert:     r.get("server_cert"),
        server_key:      r.get("server_key"),
        primary_address: r.get("primary_address"),
        name:            r.get("name"),
        client_cert:     r.get("client_cert"),
        client_key:      r.get("client_key"),
        applied_hash:    r.get("applied_hash"),
        applied_at:      r.get("applied_at"),
        last_contact:    r.get("last_contact"),
        last_error:      r.get("last_error"),
        primary_version: r.get("primary_version"),
    }
}

/// Back to a node on its own: every key and certificate it held for sync is
/// forgotten, and its configuration stays as it is.
pub async fn reset(db: &SqlitePool) -> Result<(), String> {
    sqlx::query(
        "UPDATE ha_node SET role = 'standalone', ca_name = NULL, ca_cert = NULL, ca_key = NULL,
             server_cert = NULL, server_key = NULL, primary_address = NULL, name = NULL,
             client_cert = NULL, client_key = NULL, applied_hash = NULL, applied_at = NULL,
             last_contact = NULL, last_error = NULL, primary_version = NULL
         WHERE id = 1",
    )
    .execute(db)
    .await
    .map_err(|e| e.to_string())?;
    load(db).await;
    Ok(())
}

// ─── The snapshot ────────────────────────────────────────

/// Everything a replica takes from the primary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    /// The primary's EasyWAF, for the message when the schemas differ.
    pub version:  String,
    pub tables:   BTreeMap<String, Table>,
    /// The values of `export::EXPORTED_SETTINGS` the primary has set.
    pub settings: BTreeMap<String, String>,
    /// Taken by a replica when it joins, and only then.
    pub cookie_secret: String,
    /// The id of the primary's own management certificate, which does not
    /// travel. A site that uses it gets the replica's own instead.
    pub management_cert_id: Option<i64>,
}

/// One table: its column names, and each row as a JSON array in that order.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Table {
    pub columns: Vec<String>,
    /// A JSON array of rows, as SQLite's own `json_array` writes them. Kept as
    /// text: it goes back into SQLite through `json_each` and is never
    /// inspected on the way.
    pub rows: String,
}

impl Snapshot {
    /// The bytes sent, and so the bytes hashed. A BTreeMap orders its keys, so
    /// the same configuration always gives the same hash.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

pub fn hash(bytes: &[u8]) -> String {
    crate::channel::sha256_hex(bytes)
}

/// A table's columns, without the ones that stay per node.
async fn columns(db: &mut sqlx::SqliteConnection, table: &str) -> Result<Vec<String>, String> {
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info(?) ORDER BY cid")
        .bind(table)
        .fetch_all(&mut *db)
        .await
        .map_err(|e| format!("{table}: {e}"))?;
    if names.is_empty() {
        return Err(format!("this node has no table {table}"));
    }
    Ok(names
        .into_iter()
        .filter(|c| !LOCAL_COLUMNS.contains(&(table, c.as_str())))
        .collect())
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Read this node's configuration as a snapshot.
pub async fn snapshot(db: &SqlitePool) -> Result<Snapshot, String> {
    let mut conn = db.acquire().await.map_err(|e| e.to_string())?;
    let err = |e: sqlx::Error| e.to_string();

    // One read transaction, so the tables are read as of the same moment.
    sqlx::query("BEGIN").execute(&mut *conn).await.map_err(err)?;
    let result = async {
        let mut tables = BTreeMap::new();
        for table in SYNCED_TABLES {
            let cols = columns(&mut conn, table).await?;
            let list = cols.iter().map(|c| quoted(c)).collect::<Vec<_>>().join(", ");
            let filter = if *table == "certs" { " WHERE name <> ?" } else { "" };
            let sql = format!(
                "SELECT COALESCE(json_group_array(json(r)), '[]') FROM
                   (SELECT json_array({list}) AS r FROM {t}{filter} ORDER BY rowid)",
                t = quoted(table)
            );
            let mut q = sqlx::query_scalar::<_, String>(&sql);
            if *table == "certs" {
                q = q.bind(crate::cert::DEFAULT_CERT_NAME);
            }
            let rows = q.fetch_one(&mut *conn).await.map_err(|e| format!("{table}: {e}"))?;
            tables.insert(table.to_string(), Table { columns: cols, rows });
        }

        let mut settings = BTreeMap::new();
        for r in sqlx::query("SELECT key, value FROM settings").fetch_all(&mut *conn).await.map_err(err)? {
            let key: String = r.get("key");
            if crate::export::EXPORTED_SETTINGS.contains(&key.as_str()) {
                settings.insert(key, r.get::<String, _>("value"));
            }
        }
        let cookie_secret: String = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'cookie_secret'")
            .fetch_optional(&mut *conn).await.map_err(err)?.unwrap_or_default();
        let management_cert_id: Option<i64> = sqlx::query_scalar("SELECT id FROM certs WHERE name = ?")
            .bind(crate::cert::DEFAULT_CERT_NAME)
            .fetch_optional(&mut *conn).await.map_err(err)?;

        Ok(Snapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            tables,
            settings,
            cookie_secret,
            management_cert_id,
        })
    }
    .await;
    let _ = sqlx::query("COMMIT").execute(&mut *conn).await;
    result
}

/// How an apply went.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Applied {
    pub rows: usize,
}

/// Make this node's configuration the snapshot's, in one transaction.
///
/// `joining` is the first copy a node takes: it also adopts the primary's
/// cookie secret, and clears this node's traffic, whose site ids would
/// otherwise name the primary's sites.
///
/// Foreign keys are off on the connection that does it, so the tables can be
/// emptied and refilled in any order without cascades firing: a site
/// replaced by itself must not take its upstreams and its traffic with it.
/// They are checked before the commit instead, and anything they would
/// refuse rolls the whole copy back. The connection is taken out of the pool
/// and closed afterwards, so no other query ever runs with them off.
pub async fn apply(db: &SqlitePool, snap: &Snapshot, joining: bool) -> Result<Applied, String> {
    let pooled = db.acquire().await.map_err(|e| e.to_string())?;
    let mut conn = pooled.detach();
    let result = apply_on(&mut conn, snap, joining).await;
    if result.is_err() {
        let _ = sqlx::query("ROLLBACK").execute(&mut conn).await;
    }
    let _ = conn.close().await;
    result
}

async fn apply_on(conn: &mut sqlx::SqliteConnection, snap: &Snapshot, joining: bool) -> Result<Applied, String> {
    let err = |e: sqlx::Error| e.to_string();

    // The schemas first, before anything is written: every synced table, with
    // exactly this node's columns.
    let mut mine = BTreeMap::new();
    for table in SYNCED_TABLES {
        mine.insert(*table, columns(conn, table).await?);
    }
    let differs = SYNCED_TABLES.iter().any(|t| {
        snap.tables.get(*t).is_none_or(|theirs| {
            let mut a = theirs.columns.clone();
            let mut b = mine[t].clone();
            a.sort();
            b.sort();
            a != b
        })
    }) || snap.tables.keys().any(|t| !SYNCED_TABLES.contains(&t.as_str()));
    if differs {
        return Err(format!(
            "the primary runs EasyWAF {} and this node {}, and their configurations differ in shape. \
             Run the same version on both; this node keeps its current configuration until then",
            snap.version,
            env!("CARGO_PKG_VERSION")
        ));
    }

    sqlx::query("PRAGMA foreign_keys = OFF").execute(&mut *conn).await.map_err(err)?;
    sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await.map_err(err)?;

    // This node's own management certificate, kept aside while certs is
    // refilled. It goes back in under the id the primary's own had, so a site
    // that uses the primary's management certificate uses this node's.
    sqlx::query("DROP TABLE IF EXISTS temp.ha_own_cert").execute(&mut *conn).await.map_err(err)?;
    sqlx::query("CREATE TEMP TABLE ha_own_cert AS SELECT * FROM certs WHERE name = ?")
        .bind(crate::cert::DEFAULT_CERT_NAME)
        .execute(&mut *conn).await.map_err(err)?;
    // And when each account last signed in here.
    sqlx::query("DROP TABLE IF EXISTS temp.ha_own_logins").execute(&mut *conn).await.map_err(err)?;
    sqlx::query("CREATE TEMP TABLE ha_own_logins AS SELECT id, last_login FROM users")
        .execute(&mut *conn).await.map_err(err)?;

    let mut rows = 0usize;
    for table in SYNCED_TABLES {
        let t = &snap.tables[*table];
        sqlx::query(&format!("DELETE FROM {}", quoted(table))).execute(&mut *conn).await.map_err(err)?;
        let cols = t.columns.iter().map(|c| quoted(c)).collect::<Vec<_>>().join(", ");
        let values = (0..t.columns.len()).map(|i| format!("value ->> {i}")).collect::<Vec<_>>().join(", ");
        let done = sqlx::query(&format!(
            "INSERT INTO {} ({cols}) SELECT {values} FROM json_each(?) ORDER BY key",
            quoted(table)
        ))
        .bind(&t.rows)
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("{table}: {e}"))?;
        rows += done.rows_affected() as usize;
    }

    // The management certificate, back. Under the primary's id when that is
    // free, which it is unless the primary has none.
    let taken: i64 = match snap.management_cert_id {
        Some(id) => sqlx::query_scalar("SELECT COUNT(*) FROM certs WHERE id = ?")
            .bind(id).fetch_one(&mut *conn).await.map_err(err)?,
        None => 1,
    };
    if taken == 0 {
        sqlx::query("UPDATE temp.ha_own_cert SET id = ?")
            .bind(snap.management_cert_id).execute(&mut *conn).await.map_err(err)?;
    } else {
        sqlx::query("UPDATE temp.ha_own_cert SET id = (SELECT COALESCE(MAX(id), 0) + 1 FROM certs)")
            .execute(&mut *conn).await.map_err(err)?;
        // A site pointing at the primary's management certificate would
        // otherwise point at nothing.
        if let Some(id) = snap.management_cert_id {
            sqlx::query("UPDATE sites SET cert_id = (SELECT id FROM temp.ha_own_cert) WHERE cert_id = ?")
                .bind(id).execute(&mut *conn).await.map_err(err)?;
        }
    }
    sqlx::query("INSERT INTO certs SELECT * FROM temp.ha_own_cert").execute(&mut *conn).await.map_err(err)?;
    sqlx::query("UPDATE users SET last_login = (SELECT l.last_login FROM temp.ha_own_logins l WHERE l.id = users.id)")
        .execute(&mut *conn).await.map_err(err)?;
    sqlx::query("DROP TABLE temp.ha_own_cert").execute(&mut *conn).await.map_err(err)?;
    sqlx::query("DROP TABLE temp.ha_own_logins").execute(&mut *conn).await.map_err(err)?;

    // Settings: the synced keys become the primary's, and a key the primary
    // has not set goes back to its default here too.
    for key in crate::export::EXPORTED_SETTINGS {
        match snap.settings.get(*key) {
            Some(v) => {
                sqlx::query(
                    "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                )
                .bind(key).bind(v).execute(&mut *conn).await.map_err(err)?;
            }
            None => {
                sqlx::query("DELETE FROM settings WHERE key = ?").bind(key).execute(&mut *conn).await.map_err(err)?;
            }
        }
    }

    if joining {
        if snap.cookie_secret.len() < 64 {
            return Err("the primary sent no usable cookie secret".into());
        }
        sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES ('cookie_secret', ?, datetime('now'))
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(&snap.cookie_secret).execute(&mut *conn).await.map_err(err)?;
        // The primary renews certificates; a replica that also did would
        // duplicate every issuance.
        sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, '0', datetime('now'))
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(crate::routes::settings::KEY_ACME_RENEW_HERE)
        .execute(&mut *conn).await.map_err(err)?;
        sqlx::query("DELETE FROM traffic_events").execute(&mut *conn).await.map_err(err)?;
    } else {
        // What the cascade would have done: a site gone from the primary takes
        // its traffic with it here, as it did there.
        sqlx::query("DELETE FROM traffic_events WHERE site_id NOT IN (SELECT id FROM sites)")
            .execute(&mut *conn).await.map_err(err)?;
    }

    // The copy is what the primary holds, so it is consistent. Checked anyway:
    // a copy that is not stays out.
    let broken: Vec<String> = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&mut *conn).await.map_err(err)?
        .into_iter()
        .map(|r| format!("{} row {}", r.get::<String, _>(0), r.get::<Option<i64>, _>(1).unwrap_or(0)))
        .take(5)
        .collect();
    if !broken.is_empty() {
        return Err(format!("the copy refers to rows it does not hold: {}", broken.join(", ")));
    }

    sqlx::query("COMMIT").execute(&mut *conn).await.map_err(err)?;
    Ok(Applied { rows })
}

// ─── After a copy ────────────────────────────────────────

/// What a copy has to tell the running proxy, beyond the configuration
/// generation the writes already moved: the things that are read once into
/// memory, each refreshed the way the GUI page that edits it refreshes it.
#[derive(Clone)]
pub struct Reload {
    pub port_tx: tokio::sync::mpsc::Sender<crate::proxy::BindRequest>,
    pub logger:  crate::logging::Logger,
}

pub async fn after_apply(db: &SqlitePool, reload: &Reload) {
    if let Err(e) = crate::tls::reload(db).await {
        tracing::error!("Could not reload site certificates after a sync: {}", e);
    }
    crate::forwarded::reload(db).await;
    crate::smart_protect::load(db).await;
    crate::proxy::set_inspection_limit(crate::routes::settings::get_body_inspect_kb(db).await as usize * 1024);
    reload.logger.set_collector(crate::routes::settings::syslog_target(db).await);
    for port in crate::proxy::listen_ports(db).await {
        let _ = reload.port_tx.send(port).await;
    }
    crate::cert_watch::refresh(db).await;
    crate::routes::updates::refresh_waiting(db).await;
}

// ─── Primary: replicas ───────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct Peer {
    pub id:           i64,
    pub name:         String,
    pub joined:       bool,
    pub code_expires: Option<String>,
    pub enrolled_at:  Option<String>,
    pub last_seen:    Option<String>,
    pub last_address: Option<String>,
    pub last_version: Option<String>,
    pub last_hash:    Option<String>,
}

pub async fn peers(db: &SqlitePool) -> Vec<Peer> {
    sqlx::query(
        "SELECT id, name, fingerprint, code_expires, enrolled_at, last_seen, last_address, last_version, last_hash
         FROM ha_peers ORDER BY name",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| Peer {
        id:           r.get("id"),
        name:         r.get("name"),
        joined:       r.get::<Option<String>, _>("fingerprint").is_some(),
        code_expires: r.get("code_expires"),
        enrolled_at:  r.get("enrolled_at"),
        last_seen:    r.get("last_seen"),
        last_address: r.get("last_address"),
        last_version: r.get("last_version"),
        last_hash:    r.get("last_hash"),
    })
    .collect()
}

/// A replica's name: what the primary lists it as, and the name in the
/// certificate it is given.
pub fn valid_peer_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// How long a code to join is good for.
pub const CODE_MINUTES: i64 = 60;

/// Add a replica, or give one that has not joined yet a new code. Returns the
/// code, which is shown once and kept only as a hash.
pub async fn add_peer(db: &SqlitePool, name: &str) -> Result<String, String> {
    if !valid_peer_name(name) {
        return Err("a replica's name is 1 to 64 letters, digits, dots, dashes or underscores".into());
    }
    let n = node(db).await;
    let ca = n.ca_cert.ok_or("this node is not a primary")?;
    let (code, secret_hash) = crate::ha_net::new_code(&ca)?;
    let joined: Option<Option<String>> = sqlx::query_scalar("SELECT fingerprint FROM ha_peers WHERE name = ?")
        .bind(name).fetch_optional(db).await.map_err(|e| e.to_string())?;
    match joined {
        Some(Some(_)) => return Err(format!("{name} has already joined. Remove it first to give it a new code")),
        Some(None) => {
            sqlx::query("UPDATE ha_peers SET code_hash = ?, code_expires = datetime('now', ?) WHERE name = ?")
                .bind(&secret_hash).bind(format!("+{CODE_MINUTES} minutes")).bind(name)
                .execute(db).await.map_err(|e| e.to_string())?;
        }
        None => {
            sqlx::query("INSERT INTO ha_peers (name, code_hash, code_expires) VALUES (?, ?, datetime('now', ?))")
                .bind(name).bind(&secret_hash).bind(format!("+{CODE_MINUTES} minutes"))
                .execute(db).await.map_err(|e| e.to_string())?;
        }
    }
    Ok(code)
}

pub async fn remove_peer(db: &SqlitePool, id: i64) -> Result<String, String> {
    let name: Option<String> = sqlx::query_scalar("SELECT name FROM ha_peers WHERE id = ?")
        .bind(id).fetch_optional(db).await.map_err(|e| e.to_string())?;
    let name = name.ok_or("no such replica")?;
    sqlx::query("DELETE FROM ha_peers WHERE id = ?").bind(id).execute(db).await.map_err(|e| e.to_string())?;
    Ok(name)
}

/// Make this node the primary: a new certificate authority, the sync port's
/// certificate, and the listener.
pub async fn become_primary(db: &SqlitePool, port: u16, logger: crate::logging::Logger) -> Result<(), String> {
    if role() != Role::Standalone {
        return Err("only a node on its own can become the primary".into());
    }
    let keys = crate::ha_net::new_authority()?;
    sqlx::query(
        "UPDATE ha_node SET role = 'primary', port = ?, ca_name = ?, ca_cert = ?, ca_key = ?,
             server_cert = ?, server_key = ? WHERE id = 1",
    )
    .bind(port as i64).bind(&keys.ca_name).bind(&keys.ca_cert).bind(&keys.ca_key)
    .bind(&keys.server_cert).bind(&keys.server_key)
    .execute(db).await.map_err(|e| e.to_string())?;
    if let Err(e) = crate::ha_net::start_server(db.clone(), logger).await {
        let _ = reset(db).await;
        return Err(e);
    }
    load(db).await;
    tracing::info!(port, "This node is now the primary");
    Ok(())
}

/// Stop being the primary. Only once no replica is listed: one still
/// listed would go on asking a node that no longer answers.
pub async fn stop_primary(db: &SqlitePool) -> Result<(), String> {
    if role() != Role::Primary {
        return Err("this node is not the primary".into());
    }
    if !peers(db).await.is_empty() {
        return Err("remove every replica first".into());
    }
    crate::ha_net::stop_server();
    reset(db).await?;
    tracing::info!("This node is no longer the primary");
    Ok(())
}

// ─── Replica ─────────────────────────────────────────────

/// Join a primary: enrol with the code, then take the first copy.
///
/// Both have to work, or the node is left as it was. The first copy also
/// brings the primary's cookie secret, and the caller restarts EasyWAF to
/// sign with it: sessions signed with this node's old one belong to accounts
/// that no longer exist here.
pub async fn join(db: &SqlitePool, address: &str, code: &str) -> Result<(), String> {
    if role() != Role::Standalone {
        return Err("only a node on its own can join a primary".into());
    }
    let address = crate::ha_net::normalise_address(address)?;
    let enrolled = crate::ha_net::enrol(&address, code).await?;
    sqlx::query(
        "UPDATE ha_node SET role = 'replica', primary_address = ?, name = ?, ca_cert = ?,
             client_cert = ?, client_key = ?, applied_hash = NULL, applied_at = NULL,
             last_error = NULL, last_contact = datetime('now') WHERE id = 1",
    )
    .bind(&address).bind(&enrolled.name).bind(&enrolled.ca_cert)
    .bind(&enrolled.client_cert).bind(&enrolled.client_key)
    .execute(db).await.map_err(|e| e.to_string())?;

    match sync_once(db, None, true).await {
        Ok(_) => {
            load(db).await;
            tracing::info!(primary = %address, name = %enrolled.name, "Joined the primary as a replica");
            Ok(())
        }
        Err(e) => {
            let _ = reset(db).await;
            Err(format!(
                "joined, but the first copy failed: {e}. Remove {} on the primary and add it again",
                enrolled.name
            ))
        }
    }
}

/// Leave the primary. The configuration stays as it is and becomes this
/// node's own to edit, and this node renews certificates again.
pub async fn leave(db: &SqlitePool) -> Result<(), String> {
    if role() != Role::Replica {
        return Err("this node is not a replica".into());
    }
    reset(db).await?;
    sqlx::query("DELETE FROM settings WHERE key = ?")
        .bind(crate::routes::settings::KEY_ACME_RENEW_HERE)
        .execute(db).await.map_err(|e| e.to_string())?;
    tracing::info!("Left the primary; this node's configuration is its own again");
    Ok(())
}

/// Ask the primary once, and apply what it sends if it changed. Returns
/// whether anything was applied.
pub async fn sync_once(db: &SqlitePool, reload: Option<&Reload>, joining: bool) -> Result<bool, String> {
    let n = node(db).await;
    let audit = |result: &str, detail: &str| {
        if let Some(r) = reload {
            r.logger.audit(crate::audit::sync_line(
                "primary", "primary", n.primary_address.as_deref().unwrap_or(""), "/config", result, detail));
        }
    };
    let outcome: Result<bool, String> = async {
        let fetched = crate::ha_net::fetch(&n).await?;
        sqlx::query("UPDATE ha_node SET last_contact = datetime('now') WHERE id = 1")
            .execute(db).await.map_err(|e| e.to_string())?;
        let Some((bytes, digest)) = fetched else { return Ok(false) };
        let snap: Snapshot = serde_json::from_slice(&bytes)
            .map_err(|e| format!("the primary sent something this node cannot read: {e}"))?;
        let started = std::time::Instant::now();
        let applied = apply(db, &snap, joining).await?;
        sqlx::query(
            "UPDATE ha_node SET applied_hash = ?, applied_at = datetime('now'), primary_version = ? WHERE id = 1",
        )
        .bind(&digest).bind(&snap.version)
        .execute(db).await.map_err(|e| e.to_string())?;
        tracing::info!(
            hash = crate::channel::short(&digest), rows = applied.rows,
            ms = started.elapsed().as_millis() as u64,
            "Applied the primary's configuration"
        );
        if let Some(r) = reload {
            after_apply(db, r).await;
        }
        audit("ok", &format!("applied configuration {}, {} rows", crate::channel::short(&digest), applied.rows));
        Ok(true)
    }
    .await;
    let error = outcome.as_ref().err().cloned();
    let _ = sqlx::query("UPDATE ha_node SET last_error = ? WHERE id = 1").bind(&error).execute(db).await;
    if let Some(e) = &error {
        tracing::warn!("Sync with the primary failed, keeping the current configuration: {}", e);
        // Once per change of trouble, not every half minute of it.
        if n.last_error.as_deref() != Some(e.as_str()) {
            audit("failed", e);
        }
    }
    outcome
}

static SYNC_NOW: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Ask the replica task to sync now rather than at its next turn.
pub fn sync_now() {
    SYNC_NOW.notify_one();
}

/// The replica's loop. Runs on every node and does nothing unless this one
/// is a replica, so joining needs nothing started.
pub fn spawn_replica_task(db: SqlitePool, reload: Reload) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = tokio::time::sleep(std::time::Duration::from_secs(POLL_SECS)) => {}
                () = SYNC_NOW.notified() => {}
            }
            if role() == Role::Replica {
                let _ = sync_once(&db, Some(&reload), false).await;
            }
        }
    });
}

// ─── Tests ───────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    async fn scratch() -> SqlitePool {
        let url = format!(
            "sqlite://{}?mode=rwc",
            std::env::temp_dir()
                .join(format!("easywaf-ha-{}-{}.db", std::process::id(), rand::random::<u64>()))
                .display()
        );
        let db = crate::db::init(&url).await;
        crate::auth::ensure_secret(&db).await;
        db
    }

    #[tokio::test]
    async fn every_table_is_synced_or_local() {
        let db = scratch().await;
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(&db).await.unwrap();
        let unplaced: Vec<&String> = tables
            .iter()
            .filter(|t| !SYNCED_TABLES.contains(&t.as_str()) && !LOCAL_TABLES.contains(&t.as_str()))
            .collect();
        assert!(unplaced.is_empty(), "tables neither synced nor local: {unplaced:?} — place each in ha.rs");
        for t in SYNCED_TABLES.iter().chain(LOCAL_TABLES) {
            assert!(tables.contains(&t.to_string()), "ha.rs names {t}, which the schema does not have");
        }
    }

    async fn seed(db: &SqlitePool, sql: &str) {
        sqlx::raw_sql(sql).execute(db).await.unwrap();
    }

    #[tokio::test]
    async fn a_copy_makes_the_replica_the_primary() {
        let primary = scratch().await;
        let replica = scratch().await;
        crate::cert::resolve_management(&primary, "").await.unwrap();
        crate::cert::resolve_management(&replica, "").await.unwrap();

        seed(&primary, "
            INSERT INTO policies (name) VALUES ('shop-policy');
            INSERT INTO certs (name, cert_pem, key_pem) VALUES ('shop-cert', 'C', 'K');
            INSERT INTO sites (name, server_name, waf_policy_id, cert_id)
                VALUES ('Shop', 'shop.example', (SELECT id FROM policies WHERE name = 'shop-policy'),
                        (SELECT id FROM certs WHERE name = 'shop-cert'));
            INSERT INTO upstreams (site_id, url) VALUES ((SELECT id FROM sites WHERE name = 'Shop'), 'http://10.0.0.5');
            INSERT OR REPLACE INTO settings (key, value) VALUES ('trusted_proxies', '10.0.0.1');
            INSERT OR REPLACE INTO settings (key, value) VALUES ('tutorial_hidden', 'primary-only');
        ").await;
        seed(&replica, "
            INSERT INTO policies (name) VALUES ('old');
            INSERT INTO sites (name, server_name) VALUES ('Old', 'old.example');
            INSERT INTO traffic_events (site_id, path) VALUES ((SELECT id FROM sites WHERE name = 'Old'), '/x');
            INSERT OR REPLACE INTO settings (key, value) VALUES ('tutorial_hidden', 'replica-own');
        ").await;
        let own_cert: String = sqlx::query_scalar("SELECT cert_pem FROM certs WHERE name = ?")
            .bind(crate::cert::DEFAULT_CERT_NAME).fetch_one(&replica).await.unwrap();
        let generation = || async { sqlx::query_scalar::<_, i64>("SELECT value FROM config_generation WHERE id = 1")
            .fetch_one(&replica).await.unwrap() };
        let gen_before = generation().await;

        let snap = snapshot(&primary).await.unwrap();
        assert!(!snap.tables["certs"].rows.contains("easywaf\""), "the management certificate travelled");
        apply(&replica, &snap, true).await.unwrap();

        let sites: Vec<(String, String)> = sqlx::query_as(
            "SELECT s.name, p.name FROM sites s JOIN policies p ON p.id = s.waf_policy_id ORDER BY s.id")
            .fetch_all(&replica).await.unwrap();
        assert_eq!(sites, [("Shop".to_string(), "shop-policy".to_string())]);
        let upstream: String = sqlx::query_scalar("SELECT url FROM upstreams").fetch_one(&replica).await.unwrap();
        assert_eq!(upstream, "http://10.0.0.5", "the site's upstream did not survive the copy");
        let cert: String = sqlx::query_scalar(
            "SELECT c.name FROM sites s JOIN certs c ON c.id = s.cert_id").fetch_one(&replica).await.unwrap();
        assert_eq!(cert, "shop-cert");
        let still_own: String = sqlx::query_scalar("SELECT cert_pem FROM certs WHERE name = ?")
            .bind(crate::cert::DEFAULT_CERT_NAME).fetch_one(&replica).await.unwrap();
        assert_eq!(still_own, own_cert, "the replica lost its own management certificate");

        let setting = |k: &'static str| { let r = replica.clone(); async move {
            sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = ?")
                .bind(k).fetch_optional(&r).await.unwrap() } };
        assert_eq!(setting("trusted_proxies").await.as_deref(), Some("10.0.0.1"));
        assert_eq!(setting("tutorial_hidden").await.as_deref(), Some("replica-own"), "a local setting travelled");
        assert_eq!(setting("cookie_secret").await.as_deref(), Some(snap.cookie_secret.as_str()));
        assert_eq!(setting(crate::routes::settings::KEY_ACME_RENEW_HERE).await.as_deref(), Some("0"));
        let traffic: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM traffic_events").fetch_one(&replica).await.unwrap();
        assert_eq!(traffic, 0, "joining kept traffic whose site ids now name other sites");
        assert!(generation().await > gen_before, "the proxy would not reload");

        // The same configuration read back from the replica is the primary's.
        let again = snapshot(&replica).await.unwrap();
        assert_eq!(again.tables, snap.tables);
        assert_eq!(again.settings, snap.settings);
    }

    #[tokio::test]
    async fn a_later_copy_keeps_traffic_of_sites_that_stay() {
        let primary = scratch().await;
        let replica = scratch().await;
        seed(&primary, "
            INSERT INTO sites (name, server_name) VALUES ('A', 'a.example');
            INSERT INTO sites (name, server_name) VALUES ('B', 'b.example');
        ").await;
        apply(&replica, &snapshot(&primary).await.unwrap(), true).await.unwrap();
        seed(&replica, "
            INSERT INTO traffic_events (site_id, path) VALUES ((SELECT id FROM sites WHERE name = 'A'), '/a');
            INSERT INTO traffic_events (site_id, path) VALUES ((SELECT id FROM sites WHERE name = 'B'), '/b');
            UPDATE users SET last_login = '2026-12-01 10:00:00';
        ").await;
        seed(&primary, "DELETE FROM sites WHERE name = 'B'; UPDATE sites SET enabled = 0 WHERE name = 'A';").await;
        apply(&replica, &snapshot(&primary).await.unwrap(), false).await.unwrap();

        let paths: Vec<String> = sqlx::query_scalar("SELECT path FROM traffic_events").fetch_all(&replica).await.unwrap();
        assert_eq!(paths, ["/a"], "a site that stayed lost its traffic, or a removed one kept it");
        let enabled: i64 = sqlx::query_scalar("SELECT enabled FROM sites WHERE name = 'A'").fetch_one(&replica).await.unwrap();
        assert_eq!(enabled, 0);
    }

    #[tokio::test]
    async fn a_copy_from_a_different_schema_is_refused_and_changes_nothing() {
        let primary = scratch().await;
        let replica = scratch().await;
        seed(&primary, "INSERT INTO sites (name, server_name) VALUES ('A', 'a.example');").await;
        seed(&replica, "INSERT INTO sites (name, server_name) VALUES ('Mine', 'mine.example');").await;
        let mut snap = snapshot(&primary).await.unwrap();
        snap.version = "9.9.9".into();
        snap.tables.get_mut("sites").unwrap().columns.push("from_the_future".into());

        let e = apply(&replica, &snap, false).await.unwrap_err();
        assert!(e.contains("9.9.9") && e.contains("same version"), "{e}");
        let name: String = sqlx::query_scalar("SELECT name FROM sites").fetch_one(&replica).await.unwrap();
        assert_eq!(name, "Mine");
    }

    #[tokio::test]
    async fn a_failed_copy_rolls_back_whole() {
        let primary = scratch().await;
        let replica = scratch().await;
        seed(&primary, "
            INSERT INTO sites (name, server_name) VALUES ('A', 'a.example');
            INSERT INTO upstreams (site_id, url) VALUES ((SELECT id FROM sites WHERE name = 'A'), 'http://x');
        ").await;
        seed(&replica, "INSERT INTO sites (name, server_name) VALUES ('Mine', 'mine.example');").await;
        // An upstream of a site the copy does not hold.
        let mut snap = snapshot(&primary).await.unwrap();
        snap.tables.get_mut("sites").unwrap().rows = "[]".into();

        let e = apply(&replica, &snap, false).await.unwrap_err();
        assert!(e.contains("upstreams"), "{e}");
        let name: String = sqlx::query_scalar("SELECT name FROM sites").fetch_one(&replica).await.unwrap();
        assert_eq!(name, "Mine", "half a copy was left in place");
        // And the pool's connections still enforce foreign keys.
        let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys").fetch_one(&replica).await.unwrap();
        assert_eq!(fk, 1);
    }

    #[tokio::test]
    async fn the_same_configuration_hashes_the_same() {
        let db = scratch().await;
        seed(&db, "INSERT INTO sites (name, server_name) VALUES ('A', 'a.example');").await;
        let a = hash(&snapshot(&db).await.unwrap().to_bytes());
        let b = hash(&snapshot(&db).await.unwrap().to_bytes());
        assert_eq!(a, b);
        seed(&db, "UPDATE users SET last_login = datetime('now')").await;
        assert_eq!(a, hash(&snapshot(&db).await.unwrap().to_bytes()), "a sign-in changed the configuration");
        seed(&db, "UPDATE sites SET enabled = 0").await;
        assert_ne!(a, hash(&snapshot(&db).await.unwrap().to_bytes()));
    }
}
