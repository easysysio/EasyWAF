-- =========================================================
-- 047 — configuration sync between nodes
--
-- ha_node is this node's own part in it: its role, and the keys and
-- certificates it holds for it. One row. A primary holds the certificate
-- authority that signs its replicas' certificates and the certificate its
-- sync port presents; a replica holds that authority's certificate, which is
-- the only one it trusts, and the certificate it proves itself with.
--
-- ha_peers is the primary's list of replicas. A replica is added with a
-- one-time code (stored hashed, with an expiry) and, once it has joined, is
-- known by the fingerprint of the certificate it was given. Removing the row
-- is what refuses it.
--
-- Neither table travels: both are this node's, and a replica's copy of the
-- primary's configuration never touches them.
-- =========================================================

CREATE TABLE IF NOT EXISTS ha_node (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    role            TEXT    NOT NULL DEFAULT 'standalone'
                    CHECK (role IN ('standalone', 'primary', 'replica')),
    -- Primary: the port replicas connect to.
    port            INTEGER NOT NULL DEFAULT 8444,
    ca_name         TEXT,
    ca_cert         TEXT,
    ca_key          TEXT,
    server_cert     TEXT,
    server_key      TEXT,
    -- Replica: where the primary is, and who this node is to it.
    primary_address TEXT,
    name            TEXT,
    client_cert     TEXT,
    client_key      TEXT,
    applied_hash    TEXT,
    applied_at      TEXT,
    last_contact    TEXT,
    last_error      TEXT,
    primary_version TEXT
);

INSERT OR IGNORE INTO ha_node (id) VALUES (1);

CREATE TABLE IF NOT EXISTS ha_peers (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL UNIQUE,
    code_hash    TEXT,
    code_expires TEXT,
    fingerprint  TEXT    UNIQUE,
    enrolled_at  TEXT,
    last_seen    TEXT,
    last_address TEXT,
    last_version TEXT,
    last_hash    TEXT,
    created_at   TEXT    NOT NULL DEFAULT (datetime('now'))
);
