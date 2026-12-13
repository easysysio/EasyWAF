// =========================================================
// routes/accounts.rs — EasyWAF
// Managing who may sign in, and what they may do.
//
// Every action here can lock somebody out, so the module is
// built around one question asked before each of them: would
// this leave the installation with no enabled administrator
// whose password is kept here? See `other_enabled_admins`.
// That is the only guard the GUI cannot recover from getting
// wrong — everything else is fixable by an administrator who
// can still sign in.
//
// An account either has a password here or takes it from a
// directory realm, which is asked at each sign-in. Who may
// sign in and as what is decided here either way: nobody in
// a directory has an account until one is made for them.
// =========================================================

use crate::auth::{
    end_all_sessions, is_known_role, Admin, ROLES, ROLE_ADMIN, ROLE_VIEWER,
};
use crate::gateway::LdapConfig;
use crate::routes::account::{MAX_PASSWORD_BYTES, MIN_PASSWORD_LEN};
use crate::routes::flash_redirect;
use crate::{error::Result, AppState};
use axum::{
    extract::{Path, Query, State},
    response::{Html, IntoResponse, Response},
    Form,
};
use axum_extra::extract::cookie::SignedCookieJar;
use bcrypt::{hash, DEFAULT_COST};
use serde::{Deserialize, Serialize};
use tera::Context;

use super::policy::FlashQuery;

/// The account first-run setup creates, `admin` unless another name was
/// typed. It cannot be deleted, so an installation always has the account it
/// was set up with; it can be suspended once there is another administrator.
/// Ids are never reused, so no later account takes its place.
const FIRST_ACCOUNT: i64 = 1;

// ─── Models ──────────────────────────────────────────────

/// One account, as the list shows it.
#[derive(Debug, Serialize)]
pub struct Account {
    pub id:         i64,
    pub username:   String,
    pub role:       String,
    pub enabled:    bool,
    pub created_at: String,
    /// `None` for an account that has never signed in, and for one that last
    /// did so before 0.8.0 started recording it. Shown as "never" either way,
    /// which is honest about not knowing rather than inventing a date.
    pub last_login: Option<String>,
    /// The directory realm asked for this account's password. `None` when the
    /// password is kept here.
    pub realm:      Option<String>,
    /// The signed-in administrator's own row, which the page treats
    /// differently: you cannot delete or suspend yourself.
    pub is_self:    bool,
    /// The account first-run setup created. See [`FIRST_ACCOUNT`].
    pub is_first:   bool,
}

// ─── Forms ───────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct NewAccountForm {
    pub username:         String,
    /// The directory realm to take the password from. Empty keeps one here.
    #[serde(default)]
    pub realm:            String,
    /// Not sent by the form for an account in a directory.
    #[serde(default)]
    pub password:         String,
    #[serde(default)]
    pub confirm_password: String,
    pub role:             String,
}

#[derive(Debug, Deserialize)]
pub struct RoleForm {
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct PasswordForm {
    pub password:         String,
    pub confirm_password: String,
}

// ─── other_enabled_admins ────────────────────────────────

/// How many enabled administrators with a password kept here there are
/// *besides* this account.
///
/// One whose password is in a directory does not count: a directory that is
/// down, or whose settings were saved wrong, signs in nobody, and there would
/// be no administrator left able to sign in and put it right.
///
/// The one question worth asking before deleting, suspending or demoting
/// anyone. Zero means the action would leave nobody able to administer the
/// installation, and no administrator means no way to undo it — the only
/// remedy would be editing the database by hand.
///
/// Counted rather than assumed: "there is surely another admin" is exactly the
/// belief that is wrong at 2am on a machine with one account.
async fn other_enabled_admins(db: &sqlx::SqlitePool, exclude_id: i64) -> Result<i64> {
    let n = sqlx::query_scalar!(
        r#"SELECT COUNT(*) as "n!: i64" FROM users
           WHERE role = ? AND enabled = 1 AND realm_id IS NULL AND id != ?"#,
        ROLE_ADMIN, exclude_id
    )
    .fetch_one(db)
    .await?;
    Ok(n)
}

/// Refuse an action that would remove the last enabled administrator.
///
/// Returns the message to show, or `None` when the action is safe.
async fn would_orphan(db: &sqlx::SqlitePool, target_id: i64, what: &str) -> Result<Option<String>> {
    if other_enabled_admins(db, target_id).await? > 0 {
        return Ok(None);
    }
    // Only a problem if the target is currently such an administrator —
    // demoting a viewer removes none.
    let is_admin: i64 = sqlx::query_scalar!(
        r#"SELECT COUNT(*) as "n!: i64" FROM users
           WHERE id = ? AND role = ? AND enabled = 1 AND realm_id IS NULL"#,
        target_id, ROLE_ADMIN
    )
    .fetch_one(db)
    .await?;

    if is_admin == 0 {
        return Ok(None);
    }
    Ok(Some(format!(
        "Refused: this is the only enabled administrator whose password is kept in \
         EasyWAF, and {what} would leave nobody able to administer this installation \
         when a directory cannot be reached. Create or enable another one first."
    )))
}

// ─── get_accounts ────────────────────────────────────────

/// GET /accounts — every account, with what it may do and when it last signed in.
pub async fn get_accounts(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Admin(session): Admin,
    Query(flash): Query<FlashQuery>,
) -> Result<Response> {
    let rows = sqlx::query!(
        r#"SELECT u.id as "id!", u.username, u.role as "role!", u.enabled as "enabled!: i64",
                  u.created_at as "created_at!", u.last_login, r.name as "realm?: String"
           FROM users u LEFT JOIN auth_realms r ON r.id = u.realm_id
           ORDER BY u.role, u.username"#
    )
    .fetch_all(&state.db)
    .await?;

    let accounts: Vec<Account> = rows
        .into_iter()
        .map(|r| Account {
            is_self:    r.id == session.user_id,
            is_first:   r.id == FIRST_ACCOUNT,
            id:         r.id,
            username:   r.username,
            role:       r.role,
            enabled:    r.enabled != 0,
            created_at: r.created_at,
            last_login: r.last_login,
            realm:      r.realm,
        })
        .collect();

    // Shown on the page so an administrator can see whether they are the last
    // one before trying something the guard will refuse.
    let admin_count = accounts.iter()
        .filter(|a| a.role == ROLE_ADMIN && a.enabled && a.realm.is_none())
        .count();

    let directories: Vec<String> = sqlx::query_scalar!(
        r#"SELECT name as "name!" FROM auth_realms WHERE kind = 'ldap' ORDER BY name"#
    )
    .fetch_all(&state.db)
    .await?;

    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",       "Accounts");
    ctx.insert("url",         "/accounts");
    ctx.insert("accounts",    &accounts);
    ctx.insert("admin_count", &admin_count);
    ctx.insert("directories", &directories);
    ctx.insert("roles",       &ROLES);
    ctx.insert("min_length",  &MIN_PASSWORD_LEN);
    ctx.insert("result",      &flash.result.unwrap_or_default());
    ctx.insert("msg",         &flash.msg.unwrap_or_default());

    Ok((jar, Html(state.tera.render("accounts.html", &ctx)?)).into_response())
}

// ─── post_account_create ─────────────────────────────────

/// POST /accounts/create — add an account, with a password kept here or one a
/// directory is asked for.
pub async fn post_account_create(
    State(state): State<AppState>,
    Admin(session): Admin,
    Form(form): Form<NewAccountForm>,
) -> Result<Response> {
    let back = "/accounts";
    let username = form.username.trim();

    if username.is_empty() {
        return flash_redirect(back, "failed", "A username is required.");
    }
    if !is_known_role(&form.role) {
        return flash_redirect(back, "failed", "Choose a role of admin or viewer.");
    }

    let (password_hash, realm_id) = if form.realm.is_empty() {
        if let Some(msg) = check_password(&form.password, &form.confirm_password) {
            return flash_redirect(back, "failed", &msg);
        }
        let hashed = hash(&form.password, DEFAULT_COST)
            .map_err(|e| crate::error::AppError::Internal(format!("password hashing failed: {e}")))?;
        (hashed, None)
    } else {
        match directory_with(&state.db, &form.realm, username).await? {
            Ok(id)   => (String::new(), Some(id)),
            Err(msg) => return flash_redirect(back, "failed", &msg),
        }
    };

    let done = sqlx::query!(
        "INSERT INTO users (username, password_hash, role, realm_id) VALUES (?, ?, ?, ?)",
        username, password_hash, form.role, realm_id
    )
    .execute(&state.db)
    .await;

    match done {
        Ok(_) => {
            tracing::info!(by = %session.username, account = username, role = %form.role,
                           realm = %form.realm, "Account created");
            flash_redirect(back, "success", &if form.realm.is_empty() {
                format!("Created {username} as {}.", form.role)
            } else {
                format!("Created {username} as {}. They sign in with their password in {}.",
                        form.role, form.realm)
            })
        }
        Err(e) if e.to_string().contains("UNIQUE") =>
            flash_redirect(back, "failed", &format!("An account named {username} already exists.")),
        Err(e) => flash_redirect(back, "failed", &format!("Could not create the account: {e}")),
    }
}

/// The id of a directory realm in which `username` is somebody, or why not.
///
/// The directory is asked now, so a mistyped name is found while the person
/// typing it is looking, and not as a sign-in that never works.
async fn directory_with(
    db: &sqlx::SqlitePool,
    realm: &str,
    username: &str,
) -> Result<std::result::Result<i64, String>> {
    let Some(r) = sqlx::query!(
        r#"SELECT id as "id!", config as "config!" FROM auth_realms WHERE name = ? AND kind = 'ldap'"#,
        realm
    )
    .fetch_optional(db)
    .await?
    else {
        return Ok(Err(format!("There is no directory realm named {realm}.")));
    };
    let cfg: LdapConfig = serde_json::from_str(&r.config).unwrap_or_default();
    let steps = crate::gateway::ldap_probe(&cfg, username, "").await;
    match steps.iter().find(|s| !s.ok) {
        Some(s) => Ok(Err(format!("Not created. {}: {}", s.what, s.detail))),
        None    => Ok(Ok(r.id)),
    }
}

// ─── post_account_role ───────────────────────────────────

/// Change what an account may do.
///
/// Ends its sessions: the role is read from the row on every request, so the
/// change already takes effect immediately — but a demoted administrator
/// holding an open page should be made to sign in again rather than discover
/// the change as a sudden 403 on their next click.
pub async fn post_account_role(
    State(state): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
    Form(form): Form<RoleForm>,
) -> Result<Response> {
    let back = "/accounts";

    if !is_known_role(&form.role) {
        return flash_redirect(back, "failed", "Choose a role of admin or viewer.");
    }
    if form.role == ROLE_VIEWER
        && let Some(msg) = would_orphan(&state.db, id, "demoting it").await?
    {
        return flash_redirect(back, "failed", &msg);
    }

    let done = sqlx::query!("UPDATE users SET role = ? WHERE id = ?", form.role, id)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return flash_redirect(back, "failed", "That account no longer exists.");
    }
    end_all_sessions(&state.db, id).await?;

    tracing::info!(by = %session.username, account = id, role = %form.role, "Role changed");
    flash_redirect(back, "success",
        &format!("Role changed to {}. That account has been signed out.", form.role))
}

// ─── post_account_toggle ─────────────────────────────────

/// Suspend or restore an account.
///
/// Suspending keeps the row, and with it the account's history and whatever
/// the audit trail will later attribute to it. Deleting loses both, so this is
/// the action to reach for when someone leaves.
pub async fn post_account_toggle(
    State(state): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
) -> Result<Response> {
    let back = "/accounts";

    if id == session.user_id {
        return flash_redirect(back, "failed",
            "An account cannot suspend itself. Ask another administrator.");
    }

    let enabled: i64 = match sqlx::query_scalar!(
        r#"SELECT enabled as "enabled!: i64" FROM users WHERE id = ?"#, id
    )
    .fetch_optional(&state.db)
    .await?
    {
        Some(v) => v,
        None    => return flash_redirect(back, "failed", "That account no longer exists."),
    };

    if enabled == 1
        && let Some(msg) = would_orphan(&state.db, id, "suspending it").await?
    {
        return flash_redirect(back, "failed", &msg);
    }

    let now = if enabled == 1 { 0 } else { 1 };
    sqlx::query!("UPDATE users SET enabled = ? WHERE id = ?", now, id)
        .execute(&state.db)
        .await?;

    // A suspended account must not keep a session it already holds.
    if now == 0 {
        end_all_sessions(&state.db, id).await?;
    }

    tracing::info!(by = %session.username, account = id, enabled = now, "Account availability changed");
    flash_redirect(back, "success", if now == 0 {
        "Account suspended and signed out. Its history is kept; restore it at any time."
    } else {
        "Account restored. It can sign in again."
    })
}

// ─── post_account_password ───────────────────────────────

/// Set another account's password.
///
/// No current password is asked for, because an administrator resetting an
/// account they do not own does not have it — that is the point. The account
/// is signed out everywhere, so a password reset ends whatever sessions the
/// old password left behind.
pub async fn post_account_password(
    State(state): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
    Form(form): Form<PasswordForm>,
) -> Result<Response> {
    let back = "/accounts";

    if in_directory(&state.db, id).await? {
        return flash_redirect(back, "failed",
            "That account's password is in a directory, and is changed there.");
    }
    if let Some(msg) = check_password(&form.password, &form.confirm_password) {
        return flash_redirect(back, "failed", &msg);
    }

    let password_hash = hash(&form.password, DEFAULT_COST)
        .map_err(|e| crate::error::AppError::Internal(format!("password hashing failed: {e}")))?;

    let done = sqlx::query!(
        "UPDATE users SET password_hash = ? WHERE id = ?", password_hash, id
    )
    .execute(&state.db)
    .await?;
    if done.rows_affected() == 0 {
        return flash_redirect(back, "failed", "That account no longer exists.");
    }
    end_all_sessions(&state.db, id).await?;

    tracing::info!(by = %session.username, account = id, "Password reset by an administrator");
    flash_redirect(back, "success",
        "Password set. That account has been signed out everywhere.")
}

// ─── post_account_signout ────────────────────────────────

/// End every session an account holds, without changing anything else.
///
/// For the laptop left on a train: the password is still good, and the person
/// should not have to change it to close the sessions it opened.
pub async fn post_account_signout(
    State(state): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
) -> Result<Response> {
    let back = "/accounts";

    let exists: i64 = sqlx::query_scalar!(
        r#"SELECT COUNT(*) as "n!: i64" FROM users WHERE id = ?"#, id
    )
    .fetch_one(&state.db)
    .await?;
    if exists == 0 {
        return flash_redirect(back, "failed", "That account no longer exists.");
    }

    end_all_sessions(&state.db, id).await?;
    tracing::info!(by = %session.username, account = id, "Sessions ended");

    flash_redirect(back, "success", if id == session.user_id {
        "Signed out everywhere. This browser included — you will be asked to sign in again."
    } else {
        "That account has been signed out everywhere."
    })
}

// ─── post_account_delete ─────────────────────────────────

/// POST /accounts/{id}/delete — remove an account for good. Never one's own,
/// the one first-run setup created, or the last administrator.
pub async fn post_account_delete(
    State(state): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
) -> Result<Response> {
    let back = "/accounts";

    if id == FIRST_ACCOUNT {
        return flash_redirect(back, "failed",
            "The account EasyWAF was set up with cannot be deleted. Suspend it instead.");
    }

    if id == session.user_id {
        return flash_redirect(back, "failed",
            "An account cannot delete itself. Ask another administrator, or suspend it instead.");
    }
    if let Some(msg) = would_orphan(&state.db, id, "deleting it").await? {
        return flash_redirect(back, "failed", &msg);
    }

    let done = sqlx::query!("DELETE FROM users WHERE id = ?", id)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return flash_redirect(back, "failed", "That account no longer exists.");
    }

    tracing::info!(by = %session.username, account = id, "Account deleted");
    flash_redirect(back, "success", "Account deleted.")
}

// ─── Helpers ─────────────────────────────────────────────

/// Whether an account takes its password from a directory. False for one that
/// does not exist.
pub async fn in_directory(db: &sqlx::SqlitePool, id: i64) -> Result<bool> {
    let n = sqlx::query_scalar!(
        r#"SELECT COUNT(*) as "n!: i64" FROM users WHERE id = ? AND realm_id IS NOT NULL"#, id
    )
    .fetch_one(db)
    .await?;
    Ok(n > 0)
}

/// The password rules, shared with first-run setup and self-service change so
/// there is one answer to "what makes a password acceptable".
fn check_password(password: &str, confirm: &str) -> Option<String> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Some(format!("Password must be at least {MIN_PASSWORD_LEN} characters."));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Some(format!(
            "Password must be at most {MAX_PASSWORD_BYTES} bytes — bcrypt ignores anything beyond that."
        ));
    }
    if password != confirm {
        return Some("The two passwords do not match.".to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::SqlitePool;

    /// A table of accounts: (id, role, enabled).
    async fn db_with(users: &[(i64, &str, i64)]) -> SqlitePool {
        let db = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::raw_sql(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL,
                password_hash TEXT NOT NULL DEFAULT '', role TEXT NOT NULL,
                enabled INTEGER NOT NULL, session_epoch INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT '', last_login TEXT, realm_id INTEGER);"
        ).execute(&db).await.unwrap();
        for (id, role, enabled) in users {
            sqlx::query("INSERT INTO users (id,username,role,enabled) VALUES (?,?,?,?)")
                .bind(id).bind(format!("u{id}")).bind(*role).bind(enabled)
                .execute(&db).await.unwrap();
        }
        db
    }

    #[tokio::test]
    async fn the_only_admin_cannot_be_removed() {
        // The state that has no remedy: no administrator means no way to undo
        // it from the GUI at all.
        let db = db_with(&[(1, ROLE_ADMIN, 1), (2, ROLE_VIEWER, 1)]).await;
        assert!(would_orphan(&db, 1, "deleting it").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn one_of_two_admins_can_be_removed() {
        let db = db_with(&[(1, ROLE_ADMIN, 1), (2, ROLE_ADMIN, 1)]).await;
        assert!(would_orphan(&db, 1, "deleting it").await.unwrap().is_none());
        assert!(would_orphan(&db, 2, "deleting it").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_suspended_admin_does_not_count_as_one() {
        // The trap: two admin rows, but only one can actually sign in, so
        // removing that one leaves nobody. Counting rows rather than *enabled*
        // rows would allow it.
        let db = db_with(&[(1, ROLE_ADMIN, 1), (2, ROLE_ADMIN, 0)]).await;
        assert!(would_orphan(&db, 1, "deleting it").await.unwrap().is_some(),
                "a suspended admin was counted as a remaining administrator");
    }

    #[tokio::test]
    async fn an_admin_in_a_directory_does_not_count_as_one() {
        // With the directory down, only the password kept here signs anybody
        // in, so the one account that has it must stay.
        let db = db_with(&[(1, ROLE_ADMIN, 1), (2, ROLE_ADMIN, 1)]).await;
        sqlx::query("UPDATE users SET realm_id = 7 WHERE id = 2").execute(&db).await.unwrap();
        assert!(would_orphan(&db, 1, "deleting it").await.unwrap().is_some(),
                "the last password kept here could be removed");
        assert!(would_orphan(&db, 2, "deleting it").await.unwrap().is_none(),
                "an account in a directory could not be removed");
        assert!(in_directory(&db, 2).await.unwrap() && !in_directory(&db, 1).await.unwrap());
    }

    #[tokio::test]
    async fn removing_a_viewer_is_never_orphaning() {
        // Even when there is exactly one admin, acting on a viewer removes no
        // administrator and must not be refused.
        let db = db_with(&[(1, ROLE_ADMIN, 1), (2, ROLE_VIEWER, 1)]).await;
        assert!(would_orphan(&db, 2, "deleting it").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn removing_an_already_suspended_admin_is_allowed() {
        // It is not an enabled administrator, so it is not the one holding the
        // installation up — refusing here would strand a suspended account
        // that can never be deleted.
        let db = db_with(&[(1, ROLE_ADMIN, 1), (2, ROLE_ADMIN, 0)]).await;
        assert!(would_orphan(&db, 2, "deleting it").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_installation_with_no_admin_at_all_refuses_nothing() {
        // Nothing to protect. Reaching this state should be impossible, and if
        // it happens the guard must not also block the repair.
        let db = db_with(&[(1, ROLE_VIEWER, 1)]).await;
        assert!(would_orphan(&db, 1, "deleting it").await.unwrap().is_none());
    }

    #[test]
    fn the_password_rules_are_the_same_ones_setup_uses() {
        assert!(check_password("short", "short").is_some());
        assert!(check_password("longenough123", "different").is_some(), "mismatch not caught");
        assert!(check_password("longenough123", "longenough123").is_none());
        // bcrypt silently ignores past 72 bytes, so a longer password would
        // not mean what the person typing it thinks it means.
        let too_long = "a".repeat(MAX_PASSWORD_BYTES + 1);
        assert!(check_password(&too_long, &too_long).is_some());
    }
}
