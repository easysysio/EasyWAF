// =========================================================
// routes/ha.rs — EasyWAF
// Settings → High Availability: a primary and its replicas.
//
// Administrator-only. On a node on its own, the page offers
// the two ways in: become the primary, or join one. On the
// primary it lists the replicas and adds new ones; on a
// replica it says how far behind the primary it is.
//
// The guard below is the other half: a replica's GUI is
// read-only, because whatever is changed there is undone by
// the next copy from the primary.
// =========================================================

use crate::ha::{self, Role};
use crate::routes::flash_redirect;
use crate::{auth::Admin, error::Result, AppState};
use axum::{
    extract::{Path, Query, State},
    response::{Html, IntoResponse, Response},
    Form,
};
use axum_extra::extract::cookie::SignedCookieJar;
use serde::Deserialize;
use std::collections::HashMap;
use tera::Context;

#[derive(Debug, Deserialize)]
pub struct HaQuery {
    pub result: Option<String>,
    pub msg:    Option<String>,
}

// ─── get_ha ──────────────────────────────────────────────

/// GET /ha
pub async fn get_ha(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    Admin(session): Admin,
    Query(q): Query<HaQuery>,
) -> Result<Response> {
    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    // The page says it itself, at more length.
    ctx.remove("ha_replica_of");
    ctx.insert("title", "High Availability");
    ctx.insert("url", "/ha");
    ctx.insert("result", &q.result.unwrap_or_default());
    ctx.insert("msg", &q.msg.unwrap_or_default());

    let node = ha::node(&state.db).await;
    ctx.insert("ha_role", &ha::role());
    ctx.insert("node", &node);
    ctx.insert("default_port", &ha::DEFAULT_PORT);
    ctx.insert("poll_secs", &ha::POLL_SECS);
    ctx.insert("code_minutes", &ha::CODE_MINUTES);
    ctx.insert("version", env!("CARGO_PKG_VERSION"));

    if ha::role() == Role::Primary {
        // What a replica in step has applied: the configuration as it is now.
        let current = ha::snapshot(&state.db).await.map(|s| ha::hash(&s.to_bytes())).unwrap_or_default();
        let peers: Vec<serde_json::Value> = ha::peers(&state.db)
            .await
            .into_iter()
            .map(|p| {
                let in_step = p.last_hash.as_deref() == Some(current.as_str());
                let same_version = p.last_version.as_deref().is_none_or(|v| v.is_empty() || v == env!("CARGO_PKG_VERSION"));
                serde_json::json!({
                    "id": p.id, "name": p.name, "joined": p.joined, "code_expires": p.code_expires,
                    "enrolled_at": p.enrolled_at, "last_seen": p.last_seen, "last_address": p.last_address,
                    "last_version": p.last_version, "in_step": in_step, "same_version": same_version,
                })
            })
            .collect();
        ctx.insert("peers", &peers);
    }
    Ok(Html(state.tera.render("ha.html", &ctx)?).into_response())
}

// ─── Primary ─────────────────────────────────────────────

/// POST /ha/primary — become the primary.
pub async fn post_primary(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    Admin(session): Admin,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Response> {
    let port = match form.get("port").map(|p| p.trim().parse::<u16>()) {
        Some(Ok(p)) if p >= 1 => p,
        None => ha::DEFAULT_PORT,
        _ => return flash_redirect("/ha", "failed", "The port is a number from 1 to 65535"),
    };
    if port == state.config.proxy.gui_port || port == state.config.proxy.gui_tls_port {
        return flash_redirect("/ha", "failed", &format!("Port {port} is the management interface's own"));
    }
    let in_use: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sites WHERE listen_port = ? OR tls_port = ?
         OR id IN (SELECT site_id FROM site_ports WHERE port = ?)",
    )
    .bind(port as i64).bind(port as i64).bind(port as i64)
    .fetch_one(&state.db).await.unwrap_or(0);
    if in_use > 0 {
        return flash_redirect("/ha", "failed", &format!("Port {port} is a site's: choose another for replicas"));
    }
    match ha::become_primary(&state.db, port, state.logger.clone()).await {
        Ok(()) => {
            tracing::info!(by = %session.username, port, "Made this node the primary");
            flash_redirect("/ha", "success", &format!(
                "This node is the primary, listening for replicas on port {port}. Add a replica to get its code"))
        }
        Err(e) => flash_redirect("/ha", "failed", &e),
    }
}

/// POST /ha/primary/stop — back to a node on its own.
pub async fn post_primary_stop(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    Admin(_session): Admin,
) -> Result<Response> {
    match ha::stop_primary(&state.db).await {
        Ok(()) => flash_redirect("/ha", "success", "This node is on its own again. Its configuration is unchanged"),
        Err(e) => flash_redirect("/ha", "failed", &format!("Not changed: {e}")),
    }
}

/// POST /ha/replicas/add — a code for a new replica, shown once.
pub async fn post_replica_add(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    Admin(session): Admin,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Response> {
    let name = form.get("name").map(|n| n.trim().to_string()).unwrap_or_default();
    match ha::add_peer(&state.db, &name).await {
        Ok(code) => {
            tracing::info!(by = %session.username, replica = %name, "Issued a code for a replica to join");
            // Rendered here rather than redirected with: a code in a URL ends
            // up in the browser's history.
            let mut ctx = Context::new();
            crate::routes::who_context(&mut ctx, &session);
            ctx.insert("title", "High Availability");
            ctx.insert("url", "/ha");
            ctx.insert("name", &name);
            ctx.insert("code", &code);
            ctx.insert("code_minutes", &ha::CODE_MINUTES);
            ctx.insert("port", &ha::node(&state.db).await.port);
            Ok(Html(state.tera.render("ha_code.html", &ctx)?).into_response())
        }
        Err(e) => flash_redirect("/ha", "failed", &e),
    }
}

/// POST /ha/replicas/{id}/remove
pub async fn post_replica_remove(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    Admin(session): Admin,
    Path(id): Path<i64>,
) -> Result<Response> {
    match ha::remove_peer(&state.db, id).await {
        Ok(name) => {
            tracing::info!(by = %session.username, replica = %name, "Removed a replica");
            flash_redirect("/ha", "success", &format!(
                "{name} removed. It keeps serving the configuration it has, and the primary refuses it from now on"))
        }
        Err(e) => flash_redirect("/ha", "failed", &e),
    }
}

// ─── Replica ─────────────────────────────────────────────

/// POST /ha/join — join a primary, then restart to sign with its key.
pub async fn post_join(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    Admin(session): Admin,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Response> {
    let address = form.get("address").map(String::as_str).unwrap_or("");
    let code = form.get("code").map(String::as_str).unwrap_or("");
    if form.get("confirm").map(String::as_str) != Some("1") {
        return flash_redirect("/ha", "failed",
            "Tick the box to confirm that this node's configuration is to be replaced by the primary's");
    }
    if let Err(e) = ha::join(&state.db, address, code).await {
        return flash_redirect("/ha", "failed", &format!("Not joined: {e}"));
    }
    tracing::warn!(by = %session.username, primary = %ha::primary_address(),
                   "Joined a primary — restarting to sign sessions with its key");
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        crate::backup::request_restart();
    });
    let mut ctx = Context::new();
    ctx.insert("heading", "Joined the primary");
    ctx.insert("joined", &true);
    ctx.insert("primary", &ha::primary_address());
    ctx.insert("next", "/ha");
    ctx.insert("next_name", "High Availability");
    Ok(Html(state.tera.render("restarting.html", &ctx)?).into_response())
}

/// POST /ha/sync — ask the primary now.
pub async fn post_sync(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    Admin(_session): Admin,
) -> Result<Response> {
    if ha::role() != Role::Replica {
        return flash_redirect("/ha", "failed", "This node is not a replica");
    }
    ha::sync_now();
    // Long enough for an unchanged configuration to be confirmed, which is
    // the common case, so the page shows the answer rather than a guess.
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let n = ha::node(&state.db).await;
    match n.last_error {
        Some(e) => flash_redirect("/ha", "failed", &format!("The primary was asked, and: {e}")),
        None => flash_redirect("/ha", "success", "The primary was asked; this node has its configuration"),
    }
}

/// POST /ha/leave — stop copying the primary.
pub async fn post_leave(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    Admin(session): Admin,
) -> Result<Response> {
    match ha::leave(&state.db).await {
        Ok(()) => {
            tracing::warn!(by = %session.username, "Left the primary");
            flash_redirect("/ha", "success",
                "This node is on its own. It keeps the configuration it had, which can be changed here again. \
                 Remove it from the primary's list too")
        }
        Err(e) => flash_redirect("/ha", "failed", &e),
    }
}

// ─── replica_guard ───────────────────────────────────────

/// What a replica still does for itself: signing in and out, its own part in
/// HA, and what concerns only this node or only reads — its blocked
/// addresses, its downloads of rule, list and country updates, a snapshot or
/// an export of its database, and testing a directory from here.
fn allowed_on_replica(path: &str) -> bool {
    const EXACT: &[&str] = &[
        "/login", "/logout", "/ha/sync", "/ha/leave", "/smart-protect/unblock", "/tutorial/hide",
        "/backup/take", "/backup/export", "/updates/lists/apply", "/updates/geo/apply", "/updates/geo/revert",
    ];
    if EXACT.contains(&path) {
        return true;
    }
    let parts: Vec<&str> = path.split('/').collect();
    matches!(
        parts.as_slice(),
        ["", "updates", _, "fetch"] | ["", "updates", _, "upload"] | ["", "realms", _, "test"] | ["", "backup", "stored", _]
    )
}

/// Refuse a change on a replica, saying where to make it.
pub async fn replica_guard(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let reading = matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD);
    if reading || ha::role() != Role::Replica || allowed_on_replica(req.uri().path()) {
        return next.run(req).await;
    }
    // Back to the page the form was on, which is where the message belongs.
    let from = req
        .headers()
        .get(axum::http::header::REFERER)
        .and_then(|v| v.to_str().ok())
        .and_then(|r| r.find("://").map(|i| &r[i + 3..]))
        .and_then(|r| r.find('/').map(|i| r[i..].to_string()));
    let back = crate::routes::safe_back(from.as_deref(), "/");
    let back = back.split('?').next().unwrap_or("/").to_string();
    flash_redirect(&back, "failed", &format!(
        "This node is a replica of {}: its configuration comes from there. Make the change on the primary",
        ha::primary_address()))
    .unwrap_or_else(|e| e.into_response())
}

#[cfg(test)]
mod tests {
    use super::allowed_on_replica;

    #[test]
    fn a_replica_allows_only_what_is_its_own() {
        for p in ["/login", "/ha/leave", "/smart-protect/unblock", "/updates/rules/fetch", "/realms/corp/test",
                  "/backup/export", "/backup/stored/easywaf-x.db"] {
            assert!(allowed_on_replica(p), "{p} is refused on a replica");
        }
        for p in ["/sites/create", "/policy/x/update", "/settings/update", "/ha/primary", "/ha/join",
                  "/accounts/create", "/backup/import/apply", "/updates/settings", "/realms/corp/update",
                  "/updates/rules/fetch/x"] {
            assert!(!allowed_on_replica(p), "{p} is allowed on a replica");
        }
    }
}
