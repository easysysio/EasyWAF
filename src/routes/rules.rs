// =========================================================
// routes/rules.rs — EasyWAF
// WAF rule management: list, create, toggle, delete, and
// install from the rule sets in the rules/ directory or the
// published channel.
//
// The rule sets are the only source of catalogue rules. A
// second list written here would not merely drift: a rule
// and its copy would both match, so a request would score
// twice and halve the policy's block threshold for it.
//
// Rule files use TOML format. Each file contains an array of
// [[rules]] tables with fields: id, name, description, zone,
// pattern, score, action.  The id field becomes external_id
// in the DB — used to prevent duplicate imports.
// =========================================================

use crate::{
    auth::{Admin, Viewer},
    error::{AppError, Result},
    AppState,
};
use axum::{
    extract::{Path, Query, State},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use axum_extra::extract::cookie::SignedCookieJar;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use sqlx::SqlitePool;
use tera::Context;

// ─── Models ──────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct Rule {
    pub id:          i64,
    pub name:        String,
    pub description: String,
    pub zone:        String,
    pub pattern:     String,
    pub score:       i64,
    pub action:      String,
    pub enabled:     bool,
}

#[derive(Debug, Serialize)]
pub struct PolicyHeader {
    pub name:            String,
    pub rule_engine:     String,
    pub score_threshold: i64,
}

// ─── Forms ───────────────────────────────────────────────

#[derive(Deserialize)]
pub struct RuleForm {
    pub name:        String,
    pub description: Option<String>,
    pub zone:        String,
    pub pattern:     String,
    pub score:       Option<String>,
    pub action:      String,
    /// Only sent by the edit form; absent on create (new rules default enabled).
    pub enabled:     Option<String>,
}

/// Form submitted by the bulk-action bar.
///
/// `ids` is a comma-separated string of rule IDs built by JavaScript
/// before form submission (e.g. "12,45,67").  We use a single field
/// rather than repeated `ids=X` fields because serde_urlencoded (which
/// axum's Form extractor uses) does not map repeated keys into Vec<T>.
///
/// `bulk_action` is one of: "enable", "disable", "delete".
#[derive(Deserialize)]
pub struct BulkForm {
    #[serde(default)]
    pub ids:         String,
    pub bulk_action: String,
}

// ─── get_rules ───────────────────────────────────────────

/// List all rules for a policy, with summary counts.
pub async fn get_rules(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Viewer(session): Viewer,
    Path(policy_name): Path<String>,
    Query(flash): Query<crate::routes::policy::FlashQuery>,
) -> Result<Response> {

    let policy = fetch_policy_header(&state, &policy_name).await?;
    let rules  = fetch_rules(&state, policy.name.clone()).await?;

    let total_rules   = rules.len();
    let enabled_rules = rules.iter().filter(|r| r.enabled).count();

    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",         "WAF Rules");
    ctx.insert("url",           "/policy");
    ctx.insert("policy",        &policy);
    ctx.insert("rules",         &rules);
    ctx.insert("total_rules",   &total_rules);
    ctx.insert("enabled_rules", &enabled_rules);

    // Custom rules are per policy, and an administrator who has written or
    // cloned a set of them usually wants the same protection on their other
    // policies. Copying is how every other set reaches a policy, so it is how
    // these do too.
    let custom_count: i64 = sqlx::query_scalar!(
        r#"SELECT COUNT(*) as "n!: i64" FROM waf_rules
           WHERE policy_id = (SELECT id FROM policies WHERE name = ?)
             AND external_id IS NULL"#,
        policy.name
    )
    .fetch_one(&state.db)
    .await
    .unwrap_or(0);
    let others = sqlx::query!(
        r#"SELECT id as "id!", name FROM policies WHERE name != ? ORDER BY name"#,
        policy.name
    )
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|r| serde_json::json!({ "id": r.id, "name": r.name }))
    .collect::<Vec<_>>();
    ctx.insert("custom_count",   &custom_count);
    ctx.insert("other_policies", &others);
    ctx.insert("result", &flash.result.unwrap_or_default());
    ctx.insert("msg",    &flash.msg.unwrap_or_default());

    Ok((jar, Html(state.tera.render("policy_rules.html", &ctx)?)).into_response())
}

// ─── get_rule_new ────────────────────────────────────────

/// Render the create-rule form for a policy.
pub async fn get_rule_new(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Admin(session): Admin,
    Path(policy_name): Path<String>,
) -> Result<Response> {

    let policy = fetch_policy_header(&state, &policy_name).await?;

    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",    "Add Rule");
    ctx.insert("url",      "/policy");
    ctx.insert("policy",   &policy);

    Ok((jar, Html(state.tera.render("rule_create.html", &ctx)?)).into_response())
}

// ─── post_rule_create ────────────────────────────────────

/// Handle rule creation form submission.
/// Validates pattern is a valid regex before saving.
pub async fn post_rule_create(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path(policy_name): Path<String>,
    Form(form): Form<RuleForm>,
) -> Result<Response> {

    let redirect = format!("/policy/{}/rules", policy_name);

    // Validate the regex pattern before saving to avoid storing broken rules.
    if crate::modules::values::check(&form.pattern).is_err() {
        return Ok(Redirect::to(
            &format!("{}?error=Invalid+regex+pattern", redirect)
        ).into_response());
    }
    let Some(zone) = crate::modules::targets::canonical(&form.zone) else {
        return Ok(Redirect::to(&format!("{redirect}?error={}", not_a_zone(&form.zone))).into_response());
    };

    let description = form.description.unwrap_or_default();
    let score: i64  = form.score.as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);

    // Look up the policy id from its name.
    let policy_id: i64 = sqlx::query_scalar!(
        "SELECT id as \"id!\" FROM policies WHERE name = ?",
        policy_name
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("Policy '{}' not found", policy_name)))?;

    sqlx::query!(
        "INSERT INTO waf_rules
         (policy_id, name, description, zone, pattern, score, action)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        policy_id,
        form.name,
        description,
        zone,
        form.pattern,
        score,
        form.action,
    )
    .execute(&state.db)
    .await?;

    Ok(Redirect::to(&redirect).into_response())
}

/// The message, ready for a query string, for a zone that is not one.
fn not_a_zone(zone: &str) -> String {
    let text = format!(
        "{zone:?} is not a zone. Use ANY, URL, ARGS, BODY or HEADERS for whole text, or PATH, ARG, \
         ARG:name, ARG_NAME, HEADER, HEADER:Name, HEADER_NAME, COOKIE, COOKIE:name, COOKIE_NAME or \
         METHOD for one value at a time, joined with | for several."
    );
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

// ─── post_rule_toggle ────────────────────────────────────

/// Toggle a rule's enabled flag on/off.
pub async fn post_rule_toggle(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path((policy_name, rule_id)): Path<(String, i64)>,
) -> Result<Response> {

    // Flip the enabled bit: 1 → 0, 0 → 1.
    sqlx::query!(
        "UPDATE waf_rules SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END
         WHERE id = ?",
        rule_id
    )
    .execute(&state.db)
    .await?;

    Ok(Redirect::to(&format!("/policy/{}/rules", policy_name)).into_response())
}

// ─── post_rule_delete ────────────────────────────────────

/// Delete a rule permanently.
pub async fn post_rule_delete(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path((policy_name, rule_id)): Path<(String, i64)>,
) -> Result<Response> {

    sqlx::query!("DELETE FROM waf_rules WHERE id = ?", rule_id)
        .execute(&state.db)
        .await?;

    Ok(Redirect::to(&format!("/policy/{}/rules", policy_name)).into_response())
}

// ─── post_rule_state ─────────────────────────────────────

/// Delete one rule from a policy, from the catalogue on the policy's own page.
///
/// The other way out is unticking it, which switches it off, and the two do
/// not survive the same things: `install_set` updates a rule it finds and
/// never writes `enabled`, so a rule switched off stays off through every
/// update of its set, while a deleted one is inserted again the next time that
/// set is installed or updated. The message says so rather than leaving it to
/// be discovered.
pub async fn post_rule_state(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path(policy_name): Path<String>,
    Form(raw): Form<HashMap<String, String>>,
) -> Result<Response> {

    let back = format!("/policy/{policy_name}/edit?tab=rules");
    let policy_id: i64 = sqlx::query_scalar!(
        r#"SELECT id as "id!" FROM policies WHERE name = ?"#, policy_name
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("Policy '{policy_name}' not found")))?;

    // "disable:913005" — the action and the rule in one button, so a row needs
    // no form of its own inside a form it cannot nest in.
    let (action, id) = match raw.get("do").and_then(|v| v.split_once(':')) {
        Some((a, id)) => (a.to_string(), id.trim().parse::<i64>().ok()),
        None          => (String::new(), None),
    };
    let external_id = match id {
        Some(id) => id,
        None => return crate::routes::flash_redirect(&back, "failed", "No rule was named"),
    };

    let rule = sqlx::query!(
        r#"SELECT id as "id!", name as "name!", rule_set
           FROM waf_rules WHERE policy_id = ? AND external_id = ?"#,
        policy_id, external_id
    )
    .fetch_optional(&state.db)
    .await?;
    let rule = match rule {
        Some(r) => r,
        None => return crate::routes::flash_redirect(&back, "failed", &format!(
            "{external_id} is not in {policy_name}, so there was nothing to change")),
    };

    // What a set will do about it later, which is the whole reason there are
    // two ways out rather than one.
    let from_set = rule.rule_set.clone().unwrap_or_default();

    let msg = match action.as_str() {
        // Switching a rule on and off is the tick beside it, which is a
        // selection like any other and is applied with the rest of them.
        // Deleting one is not undoable by re-ticking, so it is its own button
        // and happens on its own.
        "remove" => {
            sqlx::query!("DELETE FROM waf_rules WHERE id = ?", rule.id)
                .execute(&state.db).await?;
            if from_set.is_empty() {
                format!("{external_id} — {} removed from {policy_name}", rule.name)
            } else {
                format!("{external_id} — {} removed from {policy_name}. It belongs to \
                         {from_set}, so installing or updating that set adds it back — \
                         switch it off instead to keep it out", rule.name)
            }
        }
        other => return crate::routes::flash_redirect(&back, "failed", &format!(
            "'{other}' is not something that can be done to a rule")),
    };

    crate::routes::flash_redirect(&back, "success", &msg)
}

// ─── post_bulk_rules ─────────────────────────────────────

/// Handle the bulk-action form: enable, disable, or delete a set of rules
/// identified by their IDs. Silently ignores empty ID lists.
pub async fn post_bulk_rules(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path(policy_name): Path<String>,
    Form(form): Form<BulkForm>,
) -> Result<Response> {

    let redirect = format!("/policy/{}/rules", policy_name);

    // Parse the comma-separated IDs string into a Vec<i64>.
    // Skip empty strings and non-numeric tokens silently.
    let ids: Vec<i64> = form.ids
        .split(',')
        .filter_map(|s| s.trim().parse::<i64>().ok())
        .collect();

    // Nothing selected — just redirect back without doing anything.
    if ids.is_empty() {
        return Ok(Redirect::to(&redirect).into_response());
    }

    match form.bulk_action.as_str() {
        "enable" => {
            for id in &ids {
                sqlx::query!("UPDATE waf_rules SET enabled = 1 WHERE id = ?", id)
                    .execute(&state.db)
                    .await?;
            }
        }
        "disable" => {
            for id in &ids {
                sqlx::query!("UPDATE waf_rules SET enabled = 0 WHERE id = ?", id)
                    .execute(&state.db)
                    .await?;
            }
        }
        "delete" => {
            for id in &ids {
                sqlx::query!("DELETE FROM waf_rules WHERE id = ?", id)
                    .execute(&state.db)
                    .await?;
            }
        }
        other => {
            tracing::warn!(action = other, "Unknown bulk action — ignored");
        }
    }

    Ok(Redirect::to(&redirect).into_response())
}

// ─── DB helpers ──────────────────────────────────────────

/// Fetch a lightweight policy header (name + engine settings) for page context.
async fn fetch_policy_header(state: &AppState, name: &str) -> Result<PolicyHeader> {
    let r = sqlx::query!(
        "SELECT name, rule_engine,
                score_threshold as \"score_threshold!\"
         FROM policies WHERE name = ?",
        name
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("Policy '{}' not found", name)))?;

    Ok(PolicyHeader {
        name:            r.name,
        rule_engine:     r.rule_engine,
        score_threshold: r.score_threshold,
    })
}

/// Fetch all rules for a policy, ordered by id.
async fn fetch_rules(state: &AppState, policy_name: String) -> Result<Vec<Rule>> {
    let rows = sqlx::query!(
        "SELECT wr.id          as \"id!\",
                wr.name,
                wr.description,
                wr.zone,
                wr.pattern,
                wr.score       as \"score!\",
                wr.action,
                wr.enabled     as \"enabled!: bool\"
         FROM   waf_rules wr
         JOIN   policies  p  ON p.id = wr.policy_id
         WHERE  p.name = ?
         ORDER  BY wr.id",
        policy_name
    )
    .fetch_all(&state.db)
    .await?;

    Ok(rows.into_iter().map(|r| Rule {
        id:          r.id,
        name:        r.name,
        description: r.description,
        zone:        r.zone,
        pattern:     r.pattern,
        score:       r.score,
        action:      r.action,
        enabled:     r.enabled,
    }).collect())
}

// ─── install_set ─────────────────────────────────────────

/// Install a version of a rule set into a policy, replacing what it holds.
///
/// Every imported rule the policy holds for this set is overwritten —
/// `pattern`, `score`, `action`, `zone`, `name`, `description` — while `id`,
/// `enabled` and `policy_id` are preserved. That is safe unconditionally, not
/// merely usually: an imported row cannot carry a customisation, because
/// customising means cloning into a separate row that is no longer imported
/// and that this never touches.
///
/// `enabled` surviving is the point of doing it this way rather than deleting
/// and re-importing. An administrator who turned a noisy rule off expects it to
/// stay off across an update; a delete-and-reimport would quietly turn it back
/// on, which is the same class of surprise as an edit being reverted.
///
/// Rules new in this version are inserted, and the set's rules it no longer
/// contains are removed. Kept, they went on matching and scoring: a set rebuilt
/// from upstream, where rules are renumbered and retired every release, would
/// score one attack under an old number and a new one. The rules removed are
/// in the snapshot taken first, so putting the previous version back restores
/// them. A clone is a custom rule, not the set's, and is never touched.
pub async fn install_set(
    db: &SqlitePool,
    policy_id: i64,
    set_id: &str,
    version: i64,
    toml_text: &str,
) -> Result<usize> {
    // Every rule's keys and zones, before anything is written. A set written
    // for a newer EasyWAF would otherwise install rules that never run, or
    // that run without part of what they say. The keys first, so that one this
    // version does not read is named rather than reported as a parse error.
    if let Some((id, key)) = unread_key(toml_text) {
        return Err(AppError::Refused(format!(
            "{set_id} v{version} needs a newer EasyWAF: rule {id} has {key:?}, which this version \
             ({}) does not read. Upgrade, then apply it.",
            env!("CARGO_PKG_VERSION")
        )));
    }
    let file: RuleFile = toml::from_str(toml_text)
        .map_err(|e| AppError::Internal(format!("rule set could not be parsed: {e}")))?;
    if let Some((id, zone)) = file.rules.iter().find_map(|r| r.unreadable_zone().map(|z| (r.id, z))) {
        return Err(AppError::Refused(format!(
            "{set_id} v{version} needs a newer EasyWAF: rule {id} reads the zone {zone:?}, which this \
             version ({}) does not. Upgrade, then apply it.",
            env!("CARGO_PKG_VERSION")
        )));
    }
    if let Some((id, name)) = file.rules.iter().find_map(|r| r.unknown_list().map(|t| (r.id, t))) {
        return Err(AppError::Refused(format!(
            "{set_id} v{version} needs a newer EasyWAF: rule {id} reads the list {name:?}, which this \
             version ({}) does not know. Upgrade, then apply it.",
            env!("CARGO_PKG_VERSION")
        )));
    }
    if let Some((id, name)) = file.rules.iter().find_map(|r| r.unknown_transform().map(|t| (r.id, t))) {
        return Err(AppError::Refused(format!(
            "{set_id} v{version} needs a newer EasyWAF: rule {id} names the decoding {name:?}, which this \
             version ({}) does not apply. Upgrade, then apply it.",
            env!("CARGO_PKG_VERSION")
        )));
    }

    // Before a single row is overwritten. An update that turns out to refuse
    // legitimate traffic can then be undone, which is what makes applying one
    // a decision rather than a gamble.
    snapshot_before_update(db, policy_id, set_id, version).await?;

    let mut touched = 0usize;
    for rule in &file.rules {
        let description = rule.description.clone().unwrap_or_default();

        let existing: Option<i64> = sqlx::query_scalar!(
            r#"SELECT id as "id!" FROM waf_rules
               WHERE policy_id = ? AND external_id = ?"#,
            policy_id, rule.id
        )
        .fetch_optional(db)
        .await?;

        match existing {
            Some(id) => {
                let (conditions, transforms) = (rule.conditions_json(), rule.transforms_column());
                sqlx::query!(
                    "UPDATE waf_rules
                     SET name = ?, description = ?, zone = ?, pattern = ?,
                         score = ?, action = ?, rule_set = ?, negate = ?, conditions = ?, transforms = ?,
                         imported_pattern = ?, imported_score = ?, imported_action = ?
                     WHERE id = ?",
                    rule.name, description, rule.zone, rule.pattern,
                    rule.score, rule.action, set_id, rule.negate, conditions, transforms,
                    rule.pattern, rule.score, rule.action, id
                )
                .execute(db)
                .await?;
            }
            None => {
                let (conditions, transforms) = (rule.conditions_json(), rule.transforms_column());
                sqlx::query!(
                    "INSERT INTO waf_rules
                     (policy_id, name, description, zone, pattern, score, action, negate, conditions,
                      transforms, external_id, rule_set, imported_pattern, imported_score, imported_action)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    policy_id, rule.name, description, rule.zone, rule.pattern,
                    rule.score, rule.action, rule.negate, conditions, transforms, rule.id, set_id,
                    rule.pattern, rule.score, rule.action
                )
                .execute(db)
                .await?;
            }
        }
        touched += 1;
    }

    let keep: Vec<String> = file.rules.iter().map(|r| r.id.to_string()).collect();
    let removed = sqlx::query(
        "DELETE FROM waf_rules
         WHERE policy_id = ? AND rule_set = ? AND external_id IS NOT NULL
           AND instr(',' || ? || ',', ',' || external_id || ',') = 0",
    )
    .bind(policy_id)
    .bind(set_id)
    .bind(keep.join(","))
    .execute(db)
    .await?
    .rows_affected();
    if removed > 0 {
        tracing::info!(policy_id, set_id, version, removed, "Removed the rules this version of the set no longer has");
    }

    let name = file.set.as_ref().and_then(|s| s.name.clone()).unwrap_or_else(|| set_id.to_string());
    sqlx::query!(
        "INSERT INTO policy_rule_sets (policy_id, set_id, name, version, installed_at)
         VALUES (?, ?, ?, ?, datetime('now'))
         ON CONFLICT(policy_id, set_id) DO UPDATE SET
             name = excluded.name, version = excluded.version,
             installed_at = excluded.installed_at",
        policy_id, set_id, name, version
    )
    .execute(db)
    .await?;

    Ok(touched)
}

// ─── Rollback ────────────────────────────────────────────

/// One rule as it stood before an update, which is all a rollback needs.
///
/// `enabled` is deliberately absent: switching a rule off is the operator's
/// decision and no update touches it, so no rollback restores it either.
#[derive(Debug, Serialize, Deserialize)]
struct PreviousRule {
    external_id: i64,
    name:        String,
    description: String,
    zone:        String,
    pattern:     String,
    score:       i64,
    action:      String,
    /// Absent from what versions before conditions recorded, which had none.
    #[serde(default)]
    negate:      bool,
    #[serde(default = "no_conditions")]
    conditions:  String,
    /// Absent from what versions before decodings recorded, which had none.
    #[serde(default)]
    transforms:  String,
}

fn no_conditions() -> String {
    "[]".into()
}

/// What a policy could put back, for the page to offer it.
#[derive(Debug, Serialize)]
pub struct Previous {
    pub set_id:      String,
    pub version:     i64,
    pub replaced_by: i64,
    pub taken_at:    String,
    pub rules:       usize,
}

/// Keep the rules a set is about to overwrite, and the version they belonged
/// to.
///
/// Only when the policy already holds the set: a first install replaces
/// nothing, so there is nothing to go back to and an empty snapshot would be a
/// button that undid an installation into an emptiness nobody asked for.
async fn snapshot_before_update(
    db:        &SqlitePool,
    policy_id: i64,
    set_id:    &str,
    incoming:  i64,
) -> Result<()> {
    let held: Option<i64> = sqlx::query_scalar!(
        "SELECT version FROM policy_rule_sets WHERE policy_id = ? AND set_id = ?",
        policy_id, set_id
    )
    .fetch_optional(db)
    .await?;
    let Some(held) = held else { return Ok(()) };
    if held == incoming {
        // Re-applying the same version overwrites nothing worth keeping, and
        // recording it would replace a real way back with a no-op.
        return Ok(());
    }

    let rows = sqlx::query!(
        r#"SELECT external_id as "external_id!", name as "name!",
                  COALESCE(description, '') as "description!: String",
                  zone as "zone!", pattern as "pattern!",
                  score as "score!", action as "action!",
                  negate as "negate!: bool", conditions as "conditions!", transforms as "transforms!"
           FROM waf_rules
           WHERE policy_id = ? AND rule_set = ? AND external_id IS NOT NULL"#,
        policy_id, set_id
    )
    .fetch_all(db)
    .await?;

    let previous: Vec<PreviousRule> = rows.into_iter().map(|r| PreviousRule {
        external_id: r.external_id,
        name:        r.name,
        description: r.description,
        zone:        r.zone,
        pattern:     r.pattern,
        score:       r.score,
        action:      r.action,
        negate:      r.negate,
        conditions:  r.conditions,
        transforms:  r.transforms,
    }).collect();
    if previous.is_empty() {
        return Ok(());
    }

    let json = serde_json::to_string(&previous)
        .map_err(|e| AppError::Internal(format!("could not record the previous rules: {e}")))?;

    sqlx::query!(
        "INSERT INTO policy_rule_set_previous
           (policy_id, set_id, version, replaced_by, rules, taken_at)
         VALUES (?, ?, ?, ?, ?, datetime('now'))
         ON CONFLICT(policy_id, set_id) DO UPDATE SET
             version = excluded.version, replaced_by = excluded.replaced_by,
             rules = excluded.rules, taken_at = excluded.taken_at",
        policy_id, set_id, held, incoming, json
    )
    .execute(db)
    .await?;

    Ok(())
}

/// What this policy could put back, if anything.
pub async fn previous_versions(db: &SqlitePool, policy_id: i64) -> Result<Vec<Previous>> {
    let rows = sqlx::query!(
        r#"SELECT set_id as "set_id!", version as "version!",
                  replaced_by as "replaced_by!", taken_at as "taken_at!",
                  rules as "rules!"
           FROM policy_rule_set_previous WHERE policy_id = ? ORDER BY set_id"#,
        policy_id
    )
    .fetch_all(db)
    .await?;

    Ok(rows.into_iter().map(|r| Previous {
        set_id:      r.set_id,
        version:     r.version,
        replaced_by: r.replaced_by,
        taken_at:    r.taken_at,
        rules:       serde_json::from_str::<Vec<PreviousRule>>(&r.rules)
                         .map(|v| v.len())
                         .unwrap_or(0),
    }).collect())
}

/// Put back the version an update replaced.
///
/// Restores each rule as it was, deletes the ones the newer version added, and
/// puts the set's recorded version back. Two things it deliberately does not
/// touch: a rule's **enabled** state, which is the operator's and which no
/// update changes either, and any rule **cloned** from the set, which is this
/// installation's own and is not part of any version.
///
/// One step. The snapshot is consumed, because a way back that could be taken
/// twice would take the second step into a version nobody recorded.
pub async fn revert_set(
    db:        &SqlitePool,
    policy_id: i64,
    set_id:    &str,
) -> std::result::Result<(i64, usize, usize), String> {
    let row = sqlx::query!(
        r#"SELECT version as "version!", rules as "rules!"
           FROM policy_rule_set_previous WHERE policy_id = ? AND set_id = ?"#,
        policy_id, set_id
    )
    .fetch_optional(db)
    .await
    .map_err(|e| e.to_string())?;

    let Some(row) = row else {
        return Err(format!("nothing is recorded for {set_id} that could be put back"));
    };
    let previous: Vec<PreviousRule> = serde_json::from_str(&row.rules)
        .map_err(|e| format!("the recorded rules could not be read: {e}"))?;

    let mut restored = 0usize;
    for r in &previous {
        let done = sqlx::query!(
            "UPDATE waf_rules
             SET name = ?, description = ?, zone = ?, pattern = ?, score = ?, action = ?,
                 negate = ?, conditions = ?, transforms = ?,
                 imported_pattern = ?, imported_score = ?, imported_action = ?
             WHERE policy_id = ? AND rule_set = ? AND external_id = ?",
            r.name, r.description, r.zone, r.pattern, r.score, r.action,
            r.negate, r.conditions, r.transforms,
            r.pattern, r.score, r.action,
            policy_id, set_id, r.external_id
        )
        .execute(db)
        .await
        .map_err(|e| e.to_string())?
        .rows_affected();

        // A rule the newer version removed.
        if done == 0 {
            sqlx::query!(
                "INSERT INTO waf_rules
                   (policy_id, name, description, zone, pattern, score, action, negate, conditions,
                    transforms, external_id, rule_set, imported_pattern, imported_score, imported_action)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                policy_id, r.name, r.description, r.zone, r.pattern, r.score, r.action,
                r.negate, r.conditions, r.transforms,
                r.external_id, set_id, r.pattern, r.score, r.action
            )
            .execute(db)
            .await
            .map_err(|e| e.to_string())?;
        }
        restored += 1;
    }

    // Whatever the newer version added and the old one never had.
    let keep: Vec<String> = previous.iter().map(|r| r.external_id.to_string()).collect();
    let keep = keep.join(",");
    let removed = sqlx::query(
        "DELETE FROM waf_rules
         WHERE policy_id = ? AND rule_set = ? AND external_id IS NOT NULL
           AND instr(',' || ? || ',', ',' || external_id || ',') = 0",
    )
    .bind(policy_id)
    .bind(set_id)
    .bind(&keep)
    .execute(db)
    .await
    .map_err(|e| e.to_string())?
    .rows_affected() as usize;

    sqlx::query!(
        "UPDATE policy_rule_sets SET version = ?, installed_at = datetime('now')
         WHERE policy_id = ? AND set_id = ?",
        row.version, policy_id, set_id
    )
    .execute(db)
    .await
    .map_err(|e| e.to_string())?;

    sqlx::query!(
        "DELETE FROM policy_rule_set_previous WHERE policy_id = ? AND set_id = ?",
        policy_id, set_id
    )
    .execute(db)
    .await
    .map_err(|e| e.to_string())?;

    Ok((row.version, restored, removed))
}

// ─── backfill_rule_sets ──────────────────────────────────

/// Adopt rules that were imported before sets were tracked.
///
/// 015 added `rule_set` and `policy_rule_sets` and backfilled neither, so an
/// installation upgraded from 0.5.x has rules but no record of where they came
/// from. Such a policy is never offered an update — `available()` reads
/// `policy_rule_sets`, which is empty — and the Rule Sets page offers to
/// install sets whose rules are already there. The whole update mechanism is
/// inert on exactly the installations that have been running longest.
///
/// **A set is adopted only when the policy holds all of it, unchanged.** Both
/// halves of that matter:
///
/// - *All of it.* The rule catalogue lets an operator take individual rules. A
///   policy holding 5 of 18 chose 5; adopting it would let the next update
///   install the other 13 and change what is enforced.
/// - *Unchanged.* Imported rules were editable before 0.6.0, so an edited rule
///   may be someone's deliberate correction. Adopting it would let an update
///   overwrite that edit silently, which is the drift this design exists to
///   prevent.
///
/// Anything else is left alone and logged. The operator can still adopt it from
/// the Rule Sets page by pressing Install, which is an explicit act with a
/// confirmation on it — the point is that this migration never makes that
/// decision on their behalf.
///
/// Runs on every start rather than behind a flag. Adopted rules no longer match
/// `rule_set IS NULL`, so it is naturally idempotent, and an installation that
/// is fixed later heals on its next restart instead of having missed its one
/// chance.
pub async fn backfill_rule_sets(db: &SqlitePool) -> Result<()> {
    let dir = crate::rules_update::rules_source();
    let dir = dir.as_path();
    if !dir.exists() {
        return Ok(());
    }

    // Nothing to adopt is the normal case after the first run.
    let orphans: i64 = sqlx::query_scalar!(
        r#"SELECT COUNT(*) as "n!: i64" FROM waf_rules
           WHERE external_id IS NOT NULL AND rule_set IS NULL"#
    )
    .fetch_one(db)
    .await
    .unwrap_or(0);
    if orphans == 0 {
        return Ok(());
    }

    let policies = sqlx::query!(r#"SELECT id as "id!", name as "name!" FROM policies"#)
        .fetch_all(db)
        .await?;

    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(e)  => e,
        Err(_) => return Ok(()),
    };

    let mut adopted = 0usize;
    while let Ok(Some(entry)) = entries.next_entry().await {
        let path = entry.path();
        if !is_rule_file(&path) {
            continue;
        }
        let Ok(text) = tokio::fs::read_to_string(&path).await else { continue };
        let Ok(file) = toml::from_str::<RuleFile>(&text) else { continue };
        let Some(set) = file.set.as_ref() else { continue };
        if file.rules.is_empty() {
            continue;
        }

        for policy in &policies {
            // What this policy holds of the set, and has not already claimed.
            let mut held = 0usize;
            let mut differs = false;
            for rule in &file.rules {
                let row = sqlx::query!(
                    r#"SELECT pattern, zone, action FROM waf_rules
                       WHERE policy_id = ? AND external_id = ? AND rule_set IS NULL"#,
                    policy.id, rule.id
                )
                .fetch_optional(db)
                .await?;

                if let Some(row) = row {
                    held += 1;
                    if row.pattern != rule.pattern
                        || row.zone != rule.zone
                        || row.action != rule.action
                    {
                        differs = true;
                    }
                }
            }

            if held == 0 {
                continue;
            }
            if held != file.rules.len() || differs {
                tracing::info!(
                    policy = %policy.name, set = %set.id, held, total = file.rules.len(), differs,
                    "Rule set left unclaimed: the policy holds part of it, or rules that \
                     differ from what shipped. Install it from the Rule Sets page to adopt \
                     it deliberately."
                );
                continue;
            }

            for rule in &file.rules {
                sqlx::query!(
                    "UPDATE waf_rules SET rule_set = ?
                     WHERE policy_id = ? AND external_id = ? AND rule_set IS NULL",
                    set.id, policy.id, rule.id
                )
                .execute(db)
                .await?;
            }

            let name = set.name.clone().unwrap_or_else(|| set.id.clone());
            sqlx::query!(
                "INSERT INTO policy_rule_sets (policy_id, set_id, name, version, installed_at)
                 VALUES (?, ?, ?, ?, datetime('now'))
                 ON CONFLICT(policy_id, set_id) DO NOTHING",
                policy.id, set.id, name, set.version
            )
            .execute(db)
            .await?;

            tracing::info!(
                policy = %policy.name, set = %set.id, version = set.version,
                rules = file.rules.len(),
                "Adopted a rule set imported before sets were tracked"
            );
            adopted += 1;
        }
    }

    if adopted > 0 {
        tracing::info!(
            adopted,
            "Rule sets adopted — these policies can now be offered updates"
        );
    }
    Ok(())
}

// ─── uninstall_set ───────────────────────────────────────

/// Remove a rule set from a policy. Returns (rules removed, clones kept).
///
/// The mirror of `install_set`, and deliberately not a mirror of everything it
/// wrote. Two things survive:
///
/// **Clones.** A clone is an ordinary custom rule that happens to record where
/// it came from; the operator wrote it, an update never touches it, and neither
/// does this. Deleting someone's own rule because it was once copied from a set
/// they are removing would be the most surprising thing this button could do.
///
/// **Their provenance.** A surviving clone keeps `rule_set` and
/// `cloned_from_*`, so reinstalling the set later resumes telling it when the
/// original has moved on. The columns describe where the rule came from, which
/// is still true after the set is gone.
///
/// Rules the operator disabled go with the set. Disabling one is a decision
/// about a set that is installed; removing the set answers that question at a
/// level above it.
pub async fn uninstall_set(
    db: &SqlitePool,
    policy_id: i64,
    set_id: &str,
) -> Result<(usize, usize)> {
    // Clones are no longer in the set, so they are counted by where they came
    // from. They are kept: a clone is the administrator's own rule, and
    // removing a set should not delete work that merely started there.
    let clones: i64 = sqlx::query_scalar!(
        r#"SELECT COUNT(*) as "n!: i64" FROM waf_rules
           WHERE policy_id = ? AND cloned_from_set = ? AND external_id IS NULL"#,
        policy_id, set_id
    )
    .fetch_one(db)
    .await?;

    let removed = sqlx::query!(
        "DELETE FROM waf_rules
         WHERE policy_id = ? AND rule_set = ? AND external_id IS NOT NULL",
        policy_id, set_id
    )
    .execute(db)
    .await?
    .rows_affected();

    // The policy no longer holds it, so it stops being something to update and
    // becomes something to install again.
    sqlx::query!(
        "DELETE FROM policy_rule_sets WHERE policy_id = ? AND set_id = ?",
        policy_id, set_id
    )
    .execute(db)
    .await?;

    tracing::info!(policy_id, set_id, removed, clones, "Uninstalled a rule set");
    Ok((removed as usize, clones as usize))
}

// ─── TOML rule file structs ───────────────────────────────

/// Top-level structure of a TOML rule file.
#[derive(Deserialize)]
struct RuleFile {
    /// Which set this is. Optional so a file written before sets described
    /// themselves still parses; such a file imports with no set recorded and
    /// simply cannot be offered updates.
    set:   Option<RuleFileSet>,
    rules: Vec<RuleFileDef>,
}

/// The `[set]` header: what this file is, and which version of it.
#[derive(Deserialize, Clone)]
struct RuleFileSet {
    id:      String,
    name:    Option<String>,
    version: i64,
}

/// A single rule definition inside a TOML file.
#[derive(Deserialize, Clone)]
struct RuleFileDef {
    id:          i64,
    name:        String,
    description: Option<String>,
    zone:        String,
    pattern:     String,
    score:       i64,
    action:      String,
    /// Whether the first condition holds when the pattern matches nothing.
    #[serde(default)]
    negate:      bool,
    /// The decodings the first condition's values are matched after.
    #[serde(default)]
    transforms:  Vec<String>,
    /// The conditions after the first, all of which must hold too.
    #[serde(default, rename = "and")]
    and:         Vec<crate::modules::targets::Condition>,
}

impl RuleFileDef {
    /// The further conditions as the database's `conditions` column holds them.
    fn conditions_json(&self) -> String {
        serde_json::to_string(&self.and).unwrap_or_else(|_| "[]".into())
    }

    /// The first condition's decodings as the `transforms` column holds them,
    /// each spelled as EasyWAF names it.
    fn transforms_column(&self) -> String {
        self.transforms.iter()
            .map(|t| crate::modules::transforms::Transform::parse(t).map_or(t.as_str(), |t| t.name()))
            .collect::<Vec<_>>()
            .join(",")
    }

    /// The first list the rule's patterns name, its conditions' included, that
    /// this version does not know.
    fn unknown_list(&self) -> Option<&str> {
        std::iter::once(self.pattern.as_str())
            .chain(self.and.iter().map(|c| c.pattern.as_str()))
            .flat_map(crate::modules::values::named_in)
            .find(|n| crate::modules::values::find(n).is_none())
    }

    /// The first decoding the rule names, its conditions' included, that this
    /// version does not apply.
    fn unknown_transform(&self) -> Option<&str> {
        std::iter::once(&self.transforms)
            .chain(self.and.iter().map(|c| &c.transforms))
            .flatten()
            .map(String::as_str)
            .find(|t| crate::modules::transforms::Transform::parse(t).is_none())
    }

    /// The first zone the rule names, its conditions' included, that this
    /// version does not read.
    fn unreadable_zone(&self) -> Option<&str> {
        std::iter::once(self.zone.as_str())
            .chain(self.and.iter().map(|c| c.zone.as_str()))
            .find(|z| crate::modules::targets::parse_zone(z).is_none())
    }

    /// Whether this version reads every zone the rule names and applies every
    /// decoding.
    fn readable(&self) -> bool {
        self.unreadable_zone().is_none() && self.unknown_transform().is_none() && self.unknown_list().is_none()
    }
}

/// The keys a rule in a set file may have. A key beyond these is something a
/// newer EasyWAF reads, and a rule installed without it would match more, or
/// less, than it was written to.
const RULE_KEYS: &[&str] = &["id", "name", "description", "zone", "pattern", "score", "action", "negate",
                             "transforms", "and"];
const CONDITION_KEYS: &[&str] = &["zone", "pattern", "negate", "transforms"];

/// A key in one of a set file's rules that this version does not read, as
/// `(rule id, key)`.
fn unread_key(toml_text: &str) -> Option<(i64, String)> {
    let table: toml::Table = toml_text.parse().ok()?;
    for rule in table.get("rules")?.as_array()? {
        let Some(rule) = rule.as_table() else { continue };
        let id = rule.get("id").and_then(|v| v.as_integer()).unwrap_or(0);
        if let Some(k) = rule.keys().find(|k| !RULE_KEYS.contains(&k.as_str())) {
            return Some((id, k.clone()));
        }
        for c in rule.get("and").and_then(|v| v.as_array()).into_iter().flatten() {
            if let Some(k) = c.as_table().and_then(|c| c.keys().find(|k| !CONDITION_KEYS.contains(&k.as_str()))) {
                return Some((id, format!("and.{k}")));
            }
        }
    }
    None
}

// ─── Rule files ──────────────────────────────────────────

/// Whether a path is a rule set: `<something>.rules.toml`.
///
/// The double extension is deliberate. `.rules` says what the file is — which
/// matters most once sets are published and downloaded on their own — while
/// `.toml` keeps editors highlighting and validating it, which matters when
/// the content is regular expressions being edited by hand.
fn is_rule_file(path: &std::path::Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".rules.toml"))
}

// ─── Rule Library (catalog) ──────────────────────────────
//
// The catalog presents every rule found in the rules/ directory,
// grouped by category, each with a checkbox. Rules already present
// in the policy are pre-checked. Saving the form syncs the policy
// to the selection: checked rules are added, unchecked catalog rules
// are removed. This is the "pick the rules applicable to me" UI.

/// One rule as shown in the catalog.
/// `pub` so other route modules (e.g. policy creation) can render the catalog.
#[derive(Serialize)]
pub struct CatalogRule {
    pub external_id: i64,
    pub name:        String,
    pub description: String,
    pub zone:        String,
    pub pattern:     String,
    pub score:       i64,
    pub action:      String,
    pub added:       bool,   // already present in this policy
    /// Present but switched off, so it is in the policy and matches nothing.
    /// Meaningless unless `added`.
    pub off:         bool,
}

/// A group of catalog rules sharing a source file / CRS category.
#[derive(Serialize)]
pub struct CatalogCategory {
    pub title:       String, // friendly name, e.g. "SQL Injection"
    pub code:        String, // numeric CRS-style prefix, e.g. "942"
    /// What tells this set apart on the page: its file name, `942-sqli`. The
    /// code cannot, because a set's paranoia-level-2 companion shares it —
    /// `942-sqli-pl2` — and ticking one would tick both.
    pub key:         String,
    /// The set these rules belong to, when the file declares one.
    ///
    /// Carried so a category can be chosen whole. Taking every rule in a set
    /// one at a time and installing the set are not the same act: the second
    /// records what the policy holds and can be offered updates, the first
    /// leaves eighteen rules that nothing will ever correct.
    pub set_id:      Option<String>,
    /// `basic` or `optional`, for labelling. Empty when unknown.
    pub tier:        String,
    pub total:       usize,
    pub added_count: usize,
    /// Whether the policy holds this as an installed set, rather than as
    /// rules that happen to be all of it. Only the first can be offered an
    /// update, so the two look different on the page.
    pub set_added:   bool,
    pub rules:       Vec<CatalogRule>,
    /// Where the set comes from — "OWASP CRS", "ET Open" — read from the
    /// prefix of its name, and the name without it. The picker groups sets
    /// under their source, so the prefix would only repeat the heading.
    pub source:      String,
    pub short_title: String,
    /// The group this set sits in, said on its first and last set so the
    /// template can open and close the group around them.
    pub source_first: bool,
    pub source_last:  bool,
    pub source_sets:  usize,
    pub source_rules: usize,
}

/// What the picker calls a set with no source prefix in its name.
const OTHER_SOURCE: &str = "Other";

/// A set's source and its name without the source: "OWASP CRS: SQL
/// injection" → ("OWASP CRS", "SQL injection"). A name with no prefix is
/// filed under Other and keeps its whole name.
fn split_source(title: &str) -> (String, String) {
    match title.split_once(": ") {
        Some((src, rest)) if !src.trim().is_empty() && !rest.trim().is_empty() =>
            (src.trim().to_string(), rest.trim().to_string()),
        _ => (OTHER_SOURCE.to_string(), title.to_string()),
    }
}

/// Order the sets by source and then by name, Other last, and mark where
/// each source's group starts and ends.
fn group_by_source(categories: &mut [CatalogCategory]) {
    categories.sort_by_key(|c| {
        (c.source == OTHER_SOURCE, c.source.to_lowercase(), c.short_title.to_lowercase())
    });
    let mut start = 0;
    while start < categories.len() {
        let src = categories[start].source.clone();
        let end = categories[start..].iter().position(|c| c.source != src)
            .map_or(categories.len(), |n| start + n);
        let rules = categories[start..end].iter().map(|c| c.total).sum();
        for (i, c) in categories[start..end].iter_mut().enumerate() {
            c.source_first = i == 0;
            c.source_last  = start + i + 1 == end;
            c.source_sets  = end - start;
            c.source_rules = rules;
        }
        start = end;
    }
}

/// The set name from a rule file path: `942-sqli.rules.toml` → `942-sqli`.
fn rule_set_stem(path: &std::path::Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".rules.toml"))
        .unwrap_or("")
        .to_string()
}

/// Derive a friendly (code, title) pair from a rule file stem like
/// "942-sqli" → ("942", "SQL Injection").
fn category_title(file_stem: &str) -> (String, String) {
    let mut parts = file_stem.splitn(2, '-');
    let code = parts.next().unwrap_or("").to_string();
    let slug = parts.next().unwrap_or("");

    let title = match slug {
        "sqli"     => "SQL Injection",
        "xss"      => "Cross-Site Scripting",
        "lfi"      => "Local File Inclusion",
        "rfi"      => "Remote File Inclusion",
        "rce"      => "Remote Code Execution",
        "php"      => "PHP Injection",
        "protocol" => "Protocol Enforcement",
        "scanners" => "Scanners & Bots",
        other      => other,
    };

    (code, title.to_string())
}

// ─── Parsed rule files ────────────────────────────────────

/// A rule file as last parsed, with the modification time and length the file
/// had when it was read.
struct ParsedFile {
    modified: Option<std::time::SystemTime>,
    len:      u64,
    file:     std::sync::Arc<RuleFile>,
}

/// Every rule file the catalogue has parsed, by path.
///
/// The catalogue is read on every view of the pages that offer rules, and the
/// published sets run to more than a megabyte of TOML; parsing all of it each
/// time was most of what those pages cost the server. A file is parsed again
/// when its time or length changes, which is what a channel download or a
/// replaced file does to it.
static PARSED: std::sync::OnceLock<std::sync::Mutex<HashMap<std::path::PathBuf, ParsedFile>>> =
    std::sync::OnceLock::new();

/// The rule file at `path`, parsed — from memory unless the file has changed
/// since it was last read. The error says why the file could not be read or
/// parsed.
fn parsed_rule_file(path: &std::path::Path) -> std::result::Result<std::sync::Arc<RuleFile>, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    let modified = meta.modified().ok();
    let len = meta.len();
    let cache = PARSED.get_or_init(|| std::sync::Mutex::new(HashMap::new()));

    {
        let held = match cache.lock() {
            Ok(h)  => h,
            Err(p) => p.into_inner(),
        };
        if let Some(seen) = held.get(path)
            && seen.modified.is_some()
            && seen.modified == modified
            && seen.len == len
        {
            return Ok(seen.file.clone());
        }
    }

    // Read and parsed without the lock, so one slow file does not hold up a
    // page reading another.
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let file: RuleFile = toml::from_str(&text).map_err(|e| e.to_string())?;
    let file = std::sync::Arc::new(file);

    let mut held = match cache.lock() {
        Ok(h)  => h,
        Err(p) => p.into_inner(),
    };
    held.insert(path.to_path_buf(), ParsedFile { modified, len, file: file.clone() });
    Ok(file)
}

/// Read all rule definitions from the rules/ directory into a flat map
/// keyed by external_id. Used by the catalog POST handler for additions.
/// Which set each catalogue rule belongs to, by its number — the one thing
/// the import needs from the catalogue, without handing out how rule files
/// are read.
pub(crate) fn catalogue_sets() -> HashMap<i64, String> {
    read_rule_defs()
        .into_iter()
        .filter_map(|(id, (_, set))| set.map(|s| (id, s)))
        .collect()
}

fn read_rule_defs() -> HashMap<i64, (RuleFileDef, Option<String>)> {
    let mut map = HashMap::new();
    let dir = crate::rules_update::rules_source();
    let dir = dir.as_path();
    if !dir.exists() {
        return map;
    }

    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !is_rule_file(&path) {
                continue;
            }
            let Ok(parsed) = parsed_rule_file(&path) else { continue };
            // The set is carried alongside each rule so a rule taken singly
            // from the library still records where it came from. Without it
            // those rows have an external_id and no set, which is the exact
            // signature of a leftover from a renumbering — indistinguishable
            // from real debris in anything that goes looking for it.
            let set_id = parsed.set.as_ref().map(|s| s.id.clone());
            // A rule in a zone this version does not read is not offered: it
            // would be added and never run.
            for rule in parsed.rules.iter().filter(|r| r.readable()) {
                map.insert(rule.id, (rule.clone(), set_id.clone()));
            }
        }
    }
    map
}

/// Read all rule files from disk and group them into catalog categories,
/// marking each rule's `added` flag against the given set of external_ids.
/// Pure file I/O — no database access — so it is reusable by any handler.
/// Pass an empty set (e.g. for a brand-new policy) to get all rules unchecked.
pub fn read_catalog_categories(held: &Held) -> Result<Vec<CatalogCategory>> {
    let dir = crate::rules_update::rules_source();
    let dir = dir.as_path();
    let mut categories = Vec::new();
    if !dir.exists() {
        return Ok(categories);
    }

    // Tiers come from the manifest beside the sets, so an optional set can be
    // labelled as one rather than sitting unmarked among the rest.
    let tiers: HashMap<String, String> = {
        let manifest = std::fs::read_to_string(crate::rules_update::cache_dir().join("sets.toml"))
            .or_else(|_| std::fs::read_to_string("rules/sets.toml"))
            .unwrap_or_default();
        crate::rules_update::parse_manifest(&manifest)
            .into_iter()
            .map(|s| (s.id, s.tier))
            .collect()
    };

    // Collect and sort rule sets so categories appear in a stable order.
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| AppError::Internal(format!("Cannot read rules dir: {}", e)))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    files.sort();

    for path in files {
        // file_stem() leaves the ".rules" of "942-sqli.rules.toml" behind, which
        // would make the category read "sqli.rules" instead of "SQL Injection".
        let stem = rule_set_stem(&path);

        let parsed = match parsed_rule_file(&path) {
            Ok(f)  => f,
            Err(e) => {
                tracing::warn!(file = %path.display(), "Cannot read rule file: {}", e);
                continue;
            }
        };

        // The set's own name where it gives one — "OWASP CRS: SQL injection",
        // "ET Open: exploits" — which says where the rules come from; the
        // name made from the file's for a file that does not.
        let (code, fallback) = category_title(&stem);
        let title = parsed.set.as_ref().and_then(|s| s.name.clone()).unwrap_or(fallback);

        let mut rules = Vec::new();
        let mut added_count = 0;
        for r in parsed.rules.iter().filter(|r| r.readable()) {
            // Present and off is not the same as present: the tick means the
            // rule applies here, and one switched off applies to nothing. It
            // is shown unticked, with a label saying it is still in the policy.
            let off   = held.off.contains(&r.id);
            let added = held.rules.contains(&r.id) && !off;
            if added {
                added_count += 1;
            }
            rules.push(CatalogRule {
                off,
                external_id: r.id,
                name:        r.name.clone(),
                description: r.description.clone().unwrap_or_default(),
                zone:        r.zone.clone(),
                pattern:     r.pattern.clone(),
                score:       r.score,
                action:      r.action.clone(),
                added,
            });
        }

        let total = rules.len();
        let set_id = parsed.set.as_ref().map(|s| s.id.clone());
        let tier = set_id
            .as_ref()
            .and_then(|id| tiers.get(id).cloned())
            .unwrap_or_default();
        let set_added = set_id.as_ref().is_some_and(|id| held.sets.contains(id));
        let (source, short_title) = split_source(&title);
        categories.push(CatalogCategory {
            title, code, key: stem, set_id, tier, total, added_count, set_added, rules,
            source, short_title,
            source_first: false, source_last: false, source_sets: 0, source_rules: 0,
        });
    }

    group_by_source(&mut categories);
    Ok(categories)
}

/// What a policy already holds, as the catalogue needs to know it.
///
/// Three questions about the same policy, answered together. A brand-new
/// policy holds nothing, which is what `default()` is for.
#[derive(Default)]
pub struct Held {
    /// External ids of the rules in the policy.
    pub rules: HashSet<i64>,
    /// Of those, the ones switched off: in the policy, matching nothing.
    pub off:   HashSet<i64>,
    /// Sets the policy holds as sets, rather than as rules that are all of one.
    pub sets:  HashSet<String>,
}

/// Read what a policy holds.
pub async fn held(db: &sqlx::SqlitePool, policy_id: i64) -> Result<Held> {
    let rows = sqlx::query!(
        r#"SELECT external_id as "external_id!", enabled as "enabled!: i64"
           FROM waf_rules WHERE policy_id = ? AND external_id IS NOT NULL"#,
        policy_id
    )
    .fetch_all(db)
    .await?;

    let mut h = Held { sets: installed_sets(db, policy_id).await?, ..Default::default() };
    for r in rows {
        h.rules.insert(r.external_id);
        if r.enabled == 0 {
            h.off.insert(r.external_id);
        }
    }
    Ok(h)
}

/// Build the grouped catalog for an existing policy, pre-checking the rules
/// it already contains.
async fn load_catalog(state: &AppState, policy_id: i64) -> Result<Vec<CatalogCategory>> {
    read_catalog_categories(&held(&state.db, policy_id).await?)
}

/// The set ids this policy holds as installed sets.
pub async fn installed_sets(db: &sqlx::SqlitePool, policy_id: i64) -> Result<HashSet<String>> {
    Ok(sqlx::query_scalar!(
        r#"SELECT set_id as "set_id!" FROM policy_rule_sets WHERE policy_id = ?"#,
        policy_id
    )
    .fetch_all(db)
    .await?
    .into_iter()
    .collect())
}

/// Put the rules identified by `ids` (external_ids) into the given policy.
///
/// A rule already there and switched off is switched back on: the tick beside
/// it means "this applies here", and a rule that is present and off does not
/// apply, so ticking it has to do something. Returns how many were inserted
/// and how many were switched back on.
/// Used by both the catalog sync and the policy-creation flow.
pub async fn add_rules_by_external_ids(
    state:     &AppState,
    policy_id: i64,
    ids:       &HashSet<i64>,
) -> Result<Added> {
    let mut count = Added::default();
    if ids.is_empty() {
        return Ok(count);
    }

    let defs = read_rule_defs();

    for id in ids {
        let (def, set_id) = match defs.get(id) {
            Some(d) => (&d.0, d.1.clone()),
            None    => continue, // unknown id — ignore
        };

        // Already here: nothing to insert, but a rule switched off is switched
        // on, which is the whole of what re-ticking it can mean.
        let existing = sqlx::query!(
            r#"SELECT id as "id!", enabled as "enabled!: i64"
               FROM waf_rules WHERE policy_id = ? AND external_id = ?"#,
            policy_id, id
        )
        .fetch_optional(&state.db)
        .await?;
        if let Some(row) = existing {
            if row.enabled == 0 {
                sqlx::query!("UPDATE waf_rules SET enabled = 1 WHERE id = ?", row.id)
                    .execute(&state.db)
                    .await?;
                count.switched_on += 1;
            }
            continue;
        }

        let desc = def.description.as_deref().unwrap_or("");
        let (conditions, transforms) = (def.conditions_json(), def.transforms_column());
        // rule_set records provenance; it does not make the policy *hold* the
        // set. That is what policy_rule_sets is for, and it is deliberately not
        // written here — a policy that took three rules out of eighteen chose
        // three, and an update must not arrive and install the other fifteen.
        sqlx::query!(
            "INSERT INTO waf_rules
             (policy_id, name, description, zone, pattern, score, action, negate, conditions,
              transforms, external_id, rule_set, imported_pattern, imported_score, imported_action)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            policy_id,
            def.name,
            desc,
            def.zone,
            def.pattern,
            def.score,
            def.action,
            def.negate,
            conditions,
            transforms,
            def.id,
            set_id,
            // What the rule looked like on import — see migration 008.
            def.pattern,
            def.score,
            def.action,
        )
        .execute(&state.db)
        .await?;
        count.inserted += 1;
    }

    Ok(count)
}

/// What [`add_rules_by_external_ids`] did: rules put in, and rules already
/// there that were switched back on. They read differently on the page, and a
/// policy where nothing was inserted has still changed if one came back on.
#[derive(Default, Clone, Copy)]
pub struct Added {
    pub inserted:    usize,
    pub switched_on: usize,
}

/// Switch off the rules identified by `ids` (external_ids) in this policy.
///
/// Off rather than deleted, deliberately. `install_set` updates a rule it
/// finds and never writes `enabled`, so a rule switched off here stays off
/// through every later update of its set, while a deleted one would come back
/// with the next update and match again with nobody told.
pub async fn switch_off_by_external_ids(
    db:        &sqlx::SqlitePool,
    policy_id: i64,
    ids:       &HashSet<i64>,
) -> Result<usize> {
    let mut off = 0usize;
    for id in ids {
        let n = sqlx::query!(
            "UPDATE waf_rules SET enabled = 0
             WHERE policy_id = ? AND external_id = ? AND enabled = 1",
            policy_id, id
        )
        .execute(db)
        .await?
        .rows_affected();
        off += n as usize;
    }
    Ok(off)
}

// ─── get_rules_catalog ───────────────────────────────────

/// Render the rule-library selection page for a policy.
pub async fn get_rules_catalog(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Viewer(session): Viewer,
    Path(policy_name): Path<String>,
) -> Result<Response> {

    let policy = fetch_policy_header(&state, &policy_name).await?;

    let policy_id: i64 = sqlx::query_scalar!(
        "SELECT id as \"id!\" FROM policies WHERE name = ?",
        policy_name
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("Policy '{}' not found", policy_name)))?;

    let catalog = load_catalog(&state, policy_id).await?;

    let total_available: usize = catalog.iter().map(|c| c.total).sum();
    let total_added:     usize = catalog.iter().map(|c| c.added_count).sum();

    // The picker says when the channel was last read and why it could not be,
    // so a set missing from the list reads as a channel that was unreachable
    // rather than a set that does not exist.
    let (checked, check_error) = crate::rules_update::status(&state.db).await;

    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",           "Rule Library");
    ctx.insert("url",             "/policy");
    ctx.insert("policy",          &policy);
    ctx.insert("catalog",         &catalog);
    ctx.insert("total_available", &total_available);
    ctx.insert("total_added",     &total_added);
    ctx.insert("checked",         &checked.unwrap_or_default());
    ctx.insert("check_error",     &check_error.unwrap_or_default());

    Ok((jar, Html(state.tera.render("rule_catalog.html", &ctx)?)).into_response())
}

// ─── apply_selection ─────────────────────────────────────

/// What applying a rule-picker selection did, so each page can word its own
/// message without deciding what happened.
#[derive(Debug, Default)]
pub struct Applied {
    pub installed:    usize,
    pub added:        usize,
    pub switched_on:  usize,
    pub switched_off: usize,
    /// Sets that could not be installed, each with the reason.
    pub failed:       Vec<String>,
}

impl Applied {
    /// Rules that now apply and did not before — inserted, or found present
    /// and switched back on. One number, because to somebody reading the
    /// message the two are the same event.
    pub fn total(&self) -> usize {
        self.added + self.switched_on
    }

    /// Each thing that happened, named. A page that reports only what it added
    /// leaves somebody who unticked a rule wondering whether it took.
    pub fn summary(&self) -> Vec<String> {
        let mut did = Vec::new();
        if self.installed > 0 {
            did.push(format!("{} rule set(s) installed", self.installed));
        }
        if self.added > 0 {
            did.push(format!("{} rule(s) added", self.added));
        }
        if self.switched_on > 0 {
            did.push(format!("{} rule(s) switched back on", self.switched_on));
        }
        if self.switched_off > 0 {
            did.push(format!("{} rule(s) switched off", self.switched_off));
        }
        did
    }
}

/// Apply a rule-picker selection to a policy.
///
/// **One implementation for every page that carries the picker.** There were
/// two, and they disagreed about both halves of the job, which is the kind of
/// difference nobody sees until a policy is quietly protecting nothing:
///
/// * Unticking a rule **switches it off** rather than deleting it. A deleted
///   rule is inserted again by the next update of its set and starts matching
///   with nobody told; a rule switched off stays off through the update, which
///   is what unticking it was meant to mean.
/// * A set chosen here is **installed through the verified path**, so the
///   policy records which version of it it holds. Adding a set's rules without
///   recording the set left the Rule Sets page reporting a version for rules
///   that were not there, and left rollback and automatic updates working from
///   holdings that had no rules behind them.
///
/// Sets are installed before rules are switched off, so a set that carries a
/// rule the same submission unticked ends with that rule off rather than on.
pub async fn apply_selection(
    state:     &AppState,
    policy_id: i64,
    ids:       &HashSet<i64>,
    off:       &HashSet<i64>,
    set_ids:   &str,
) -> Result<Applied> {
    let mut out = Applied::default();

    for set_id in set_ids.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match crate::rules_update::apply(&state.db, policy_id, set_id).await {
            Ok(_)  => out.installed += 1,
            Err(e) => out.failed.push(format!("{set_id} ({e})")),
        }
    }

    let added = add_rules_by_external_ids(state, policy_id, ids).await?;
    out.added       = added.inserted;
    out.switched_on = added.switched_on;
    out.switched_off = switch_off_by_external_ids(&state.db, policy_id, off).await?;

    Ok(out)
}

// ─── post_rules_catalog ──────────────────────────────────

/// What the picker submits: the ticked rules, the sets ticked whole, and the
/// rules present in the policy that were unticked.
#[derive(Deserialize)]
pub struct CatalogForm {
    #[serde(default)]
    pub ids: String,
    #[serde(default)]
    pub set_ids: String,
    #[serde(default)]
    pub off_ids: String,
}

/// Sync the policy's rules to the catalog selection.
///
/// The Rule Library is one of three pages carrying the same picker, and it now
/// does what the other two do — see [`apply_selection`], which owns the rules
/// about what unticking means and what installing a set records. This page is
/// only the part that differs: where it came from and where it goes back to.
pub async fn post_rules_catalog(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path(policy_name): Path<String>,
    Form(form): Form<CatalogForm>,
) -> Result<Response> {

    let back = format!("/policy/{policy_name}/rules");

    let policy_id: i64 = sqlx::query_scalar!(
        "SELECT id as \"id!\" FROM policies WHERE name = ?",
        policy_name
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("Policy '{}' not found", policy_name)))?;

    let list = |field: &str| -> HashSet<i64> {
        field.split(',').filter_map(|p| p.trim().parse::<i64>().ok()).collect()
    };
    let ids = list(&form.ids);
    let off = list(&form.off_ids);

    let applied = apply_selection(&state, policy_id, &ids, &off, &form.set_ids).await?;

    tracing::info!(
        policy = %policy_name,
        sets = applied.installed,
        added = applied.added,
        switched_on = applied.switched_on,
        switched_off = applied.switched_off,
        "Rule Library selection applied"
    );

    // "Nothing happened" has more than one cause, and they do not read the
    // same: nothing was ticked, everything ticked was already here, or a set
    // was chosen and refused.
    let did = applied.summary();
    let msg = if !did.is_empty() {
        format!("{} in {policy_name}", did.join(", "))
    } else if !applied.failed.is_empty() {
        format!("Nothing was changed in {policy_name}")
    } else if ids.is_empty() && off.is_empty() {
        "Nothing selected, so nothing was changed".to_string()
    } else {
        format!(
            "Nothing new — {} rule(s) selected, and {policy_name} already holds every one",
            ids.len()
        )
    };
    crate::routes::updates::refresh_waiting(&state.db).await;

    if applied.failed.is_empty() {
        crate::routes::flash_redirect(&back, "success", &msg)
    } else {
        crate::routes::flash_redirect(&back, "failed", &format!(
            "{msg}. These rule sets could not be installed: {}. A set comes from the \
             signed channel — check Settings → Updates, or tick individual rules, \
             which are read from this installation's own copy.",
            applied.failed.join("; ")))
    }
}

// ─── Global Rule Editor ──────────────────────────────────
//
// A top-level view (sidebar: Security Policy → Rule Editor) that lists
// every rule across all policies and lets each one be edited, toggled,
// or deleted. Editing rule fields (pattern, score, etc.) is only
// available here and via the per-policy pages share the same handlers.

/// One row in the global rule list, including its owning policy.
#[derive(Serialize)]
pub struct EditorRule {
    pub id:          i64,
    pub policy_name: String,
    pub name:        String,
    pub zone:        String,
    pub pattern:     String,
    pub score:       i64,
    pub action:      String,
    pub enabled:     bool,
}

/// A group of rules sharing a category, for the collapsible editor view.
#[derive(Serialize)]
pub struct EditorGroup {
    pub title:   String, // friendly category name, or "Custom / Manual"
    pub code:    String, // CRS-style code, or "custom"
    pub total:   usize,
    pub enabled: usize,
    /// How many policies these rows belong to.
    ///
    /// A rule is a row per policy, so two policies holding one set produce two
    /// rows for every rule in it. The count above is rows, and reading it as
    /// rules is wrong by exactly that factor — a set of 18 showed as 36. The
    /// header says how many policies are in play when it is more than one,
    /// rather than presenting a number that means something else.
    pub policies: usize,
    pub rules:   Vec<EditorRule>,
}

/// Full detail of a single rule for the edit form.
#[derive(Serialize)]
pub struct RuleDetail {
    pub id:          i64,
    pub policy_name: String,
    pub name:        String,
    pub description: String,
    pub zone:        String,
    pub pattern:     String,
    pub score:       i64,
    pub action:      String,
    pub enabled:     bool,
}

// ─── get_all_rules ───────────────────────────────────────

/// Render the global rule list, grouped into collapsible category panels.
/// Categories come from the rule files (via external_id); rules without a
/// known external_id are placed in a "Custom / Manual" group at the end.
/// Flash, plus the rule to open the page on.
#[derive(Debug, Deserialize)]
pub struct AllRulesQuery {
    pub result: Option<String>,
    pub msg:    Option<String>,
    /// Expand this rule's group and scroll to it.
    pub focus:  Option<i64>,
}

/// A custom rule whose pattern is already matched by an imported one.
#[derive(Debug, Serialize)]
pub struct DuplicateRule {
    pub id:          i64,
    pub policy_name: String,
    pub name:        String,
    pub score:       i64,
    /// "clone" or "custom" — what the operator should weigh when deciding.
    pub origin:      String,
}

/// Custom rules that duplicate an imported one, by pattern, in the same policy.
///
/// Every matching rule adds its score, so a duplicate is not cosmetic: the pair
/// scores twice and the policy's block threshold is effectively halved for that
/// pattern. A request scoring 8 against a threshold of 10 passes; the same
/// request scoring 8 twice does not.
///
/// Matched on the pattern rather than the name, because the names drifted apart
/// while the patterns stayed identical — which is exactly how this went
/// unnoticed.
///
/// Listed, never removed. A custom rule is the operator's, and deleting one
/// because it resembles a shipped rule is not a decision to make on their
/// behalf.
async fn duplicate_rules(db: &SqlitePool) -> Vec<DuplicateRule> {
    sqlx::query!(
        r#"SELECT c.id          as "id!",
                  p.name        as "policy_name!",
                  c.name        as "name!",
                  c.score       as "score!",
                  c.cloned_from_external_id
           FROM   waf_rules c
           JOIN   policies  p ON p.id = c.policy_id
           WHERE  c.external_id IS NULL
             AND  EXISTS (SELECT 1 FROM waf_rules s
                          WHERE s.policy_id   = c.policy_id
                            AND s.external_id IS NOT NULL
                            AND s.pattern     = c.pattern)
           ORDER BY p.name, c.name"#
    )
    .fetch_all(db)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| DuplicateRule {
        id:          r.id,
        policy_name: r.policy_name,
        name:        r.name,
        score:       r.score,
        origin:      if r.cloned_from_external_id.is_some() { "clone" } else { "custom" }.to_string(),
    })
    .collect()
}

pub async fn get_all_rules(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Viewer(session): Viewer,
    Query(q): Query<AllRulesQuery>,
) -> Result<Response> {

    // Categories come from what each rule says it belongs to, which the
    // database records as of the last install or update. The rule files on disk
    // are a build-time snapshot and go stale the moment a set is updated from
    // the channel: a rule added in a newer version is not in them, so grouping
    // by them would file a correctly-installed rule under "Custom / Manual".
    //
    // The files are consulted only as a fallback, for a rule that has no set
    // recorded — one imported before sets were tracked, whose policy
    // `backfill_rule_sets` declined to claim — so those do not all collapse
    // into Custom.
    let set_names = sqlx::query!(
        r#"SELECT DISTINCT set_id as "set_id!", name as "name!" FROM policy_rule_sets"#
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let name_of: HashMap<String, String> =
        set_names.into_iter().map(|r| (r.set_id, r.name)).collect();

    // The disk snapshot, for rules with no set recorded.
    let cats = read_catalog_categories(&Held::default()).unwrap_or_default();
    let mut cat_of: HashMap<i64, (String, String)> = HashMap::new();
    for c in &cats {
        for r in &c.rules {
            cat_of.insert(r.external_id, (c.code.clone(), c.title.clone()));
        }
    }

    // Fetch every rule with its policy name and external_id.
    let rows = sqlx::query!(
        "SELECT wr.id          as \"id!\",
                p.name         as \"policy_name!\",
                wr.name,
                wr.zone,
                wr.pattern,
                wr.score       as \"score!\",
                wr.action,
                wr.enabled     as \"enabled!: bool\",
                wr.external_id,
                wr.rule_set
         FROM   waf_rules wr
         JOIN   policies  p ON p.id = wr.policy_id
         ORDER  BY p.name, wr.id"
    )
    .fetch_all(&state.db)
    .await?;

    // Bucket rules by category code.
    let mut buckets: HashMap<String, Vec<EditorRule>> = HashMap::new();
    let custom_code = "custom".to_string();

    // set_id -> title, so a group can be named without consulting the files.
    let mut titles: HashMap<String, String> = HashMap::new();
    // Lowest external_id seen in each group, which orders the bands by
    // number: 913 before 920 before 930.
    let mut lowest: HashMap<String, i64> = HashMap::new();

    for r in rows {
        let code = match (&r.rule_set, r.external_id) {
            // What the rule says it belongs to. Authoritative and current.
            (Some(set), _) => {
                titles.entry(set.clone()).or_insert_with(|| {
                    name_of.get(set).cloned().unwrap_or_else(|| set.clone())
                });
                set.clone()
            }
            // No set recorded: fall back to the build-time snapshot.
            (None, Some(id)) => match cat_of.get(&id) {
                Some((code, title)) => {
                    titles.entry(code.clone()).or_insert_with(|| title.clone());
                    code.clone()
                }
                None => custom_code.clone(),
            },
            (None, None) => custom_code.clone(),
        };
        if let Some(id) = r.external_id {
            let e = lowest.entry(code.clone()).or_insert(id);
            *e = (*e).min(id);
        }
        buckets.entry(code).or_default().push(EditorRule {
            id:          r.id,
            policy_name: r.policy_name,
            name:        r.name,
            zone:        r.zone,
            pattern:     r.pattern,
            score:       r.score,
            action:      r.action,
            enabled:     r.enabled,
        });
    }

    // Assemble in band order — the lowest rule id in each group — then Custom
    // last. Ordering by the ids rather than by the order the files happened to
    // be read keeps a set in its familiar place even when the files are absent.
    let mut order: Vec<(String, String)> = titles
        .iter()
        .map(|(code, title)| (code.clone(), title.clone()))
        .collect();
    order.sort_by_key(|(code, _)| lowest.get(code).copied().unwrap_or(i64::MAX));

    let mut groups: Vec<EditorGroup> = Vec::new();
    for (code, title) in &order {
        if let Some(rules) = buckets.remove(code) {
            let enabled = rules.iter().filter(|r| r.enabled).count();
            let policies = rules
                .iter()
                .map(|r| r.policy_name.as_str())
                .collect::<std::collections::HashSet<_>>()
                .len();
            groups.push(EditorGroup {
                title:   title.clone(),
                code:    code.clone(),
                total:   rules.len(),
                enabled,
                policies,
                rules,
            });
        }
    }
    if let Some(rules) = buckets.remove(&custom_code) {
        let enabled = rules.iter().filter(|r| r.enabled).count();
        let policies = rules
            .iter()
            .map(|r| r.policy_name.as_str())
            .collect::<std::collections::HashSet<_>>()
            .len();
        groups.push(EditorGroup {
            title:   "Custom / Manual".to_string(),
            code:    custom_code.clone(),
            policies,
            total:   rules.len(),
            enabled,
            rules,
        });
    }

    let total:   usize = groups.iter().map(|g| g.total).sum();
    let enabled: usize = groups.iter().map(|g| g.enabled).sum();

    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",         "Rule Editor");
    ctx.insert("url",           "/rules");
    ctx.insert("groups",        &groups);
    ctx.insert("total_rules",   &total);
    ctx.insert("enabled_rules", &enabled);
    ctx.insert("result",        &q.result.unwrap_or_default());
    ctx.insert("msg",           &q.msg.unwrap_or_default());
    ctx.insert("focus",         &q.focus.unwrap_or(0));
    ctx.insert("duplicates",    &duplicate_rules(&state.db).await);

    Ok((jar, Html(state.tera.render("rules_all.html", &ctx)?)).into_response())
}

// ─── get_rule_edit_global ────────────────────────────────

/// Render the edit form for a single rule (by global id).
pub async fn get_rule_edit_global(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Viewer(session): Viewer,
    Path(id): Path<i64>,
) -> Result<Response> {

    let r = sqlx::query!(
        "SELECT wr.id      as \"id!\",
                p.name     as \"policy_name!\",
                wr.name,
                wr.description,
                wr.zone,
                wr.pattern,
                wr.score   as \"score!\",
                wr.action,
                wr.enabled as \"enabled!: bool\",
                wr.external_id,
                wr.rule_set,
                wr.cloned_from_set,
                wr.cloned_from_external_id,
                wr.cloned_from_version,
                wr.negate  as \"negate!: bool\",
                wr.conditions as \"conditions!\",
                wr.transforms as \"transforms!\",
                wr.policy_id as \"policy_id!\"
         FROM   waf_rules wr
         JOIN   policies  p ON p.id = wr.policy_id
         WHERE  wr.id = ?",
        id
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("Rule {} not found", id)))?;

    let rule = RuleDetail {
        id:          r.id,
        policy_name: r.policy_name,
        name:        r.name,
        description: r.description,
        zone:        r.zone,
        pattern:     r.pattern,
        score:       r.score,
        action:      r.action,
        enabled:     r.enabled,
    };

    let mut ctx = Context::new();
    // An imported rule is shown but not editable, so the page has to say which
    // it is — a form whose fields silently refuse to save is worse than one
    // that explains itself.
    ctx.insert("imported",     &r.external_id.is_some());
    ctx.insert("external_id",  &r.external_id);
    ctx.insert("rule_set",     &r.rule_set);
    ctx.insert("cloned_from",  &r.cloned_from_external_id);
    ctx.insert("cloned_ver",   &r.cloned_from_version);
    // Shown, not edited here: a rule with several conditions comes from a set
    // or an import.
    ctx.insert("negate",       &r.negate);
    ctx.insert("conditions",   &crate::modules::targets::read_conditions(&r.conditions).unwrap_or_default());
    ctx.insert("transforms",   &crate::modules::targets::transforms_from_column(&r.transforms));

    // Where this rule does not actually run.
    //
    // A rule that is enabled and yet silent for some paths or clients is the
    // kind of thing found during an incident rather than before one, so the
    // page that shows the rule is where it has to be said. Matched the same
    // way the engine matches: by catalogue number when the rule has one, by
    // row id when it does not.
    let excluded_on = sqlx::query!(
        "SELECT e.path_prefix as \"path_prefix!\", e.client_cidr
         FROM   policy_rule_exclusions e
         WHERE  e.policy_id = ?
           AND  (   (e.external_id IS NOT NULL AND e.external_id = ?)
                 OR (e.rule_id     IS NOT NULL AND e.rule_id     = ?))
         ORDER  BY e.path_prefix, e.client_cidr",
        r.policy_id, r.external_id, id
    )
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|row| {
        serde_json::json!({
            "prefix": row.path_prefix,
            "client": row.client_cidr.unwrap_or_default(),
        })
    })
    .collect::<Vec<_>>();
    ctx.insert("excluded_on", &excluded_on);

    // Where the set has got to since the fork. The version was recorded at
    // clone time precisely to answer this, and stopping at "so you can tell
    // when the set has moved on" asks the reader to carry two numbers from two
    // pages in their head — which is the same as not recording it.
    let origin_set = r.cloned_from_set.clone().or_else(|| r.rule_set.clone());
    ctx.insert("origin_set", &origin_set);
    let set_now: Option<i64> = match (&origin_set, r.cloned_from_version) {
        (Some(set), Some(_)) => sqlx::query_scalar!(
            "SELECT version FROM policy_rule_sets WHERE policy_id = ? AND set_id = ?",
            r.policy_id, set
        )
        .fetch_optional(&state.db)
        .await?,
        _ => None,
    };
    // Decided here rather than in the template. Tera reads a compound
    // condition mixing truthiness with a comparison as something other than
    // what it looks like — it rendered nothing with set_now=2 and
    // cloned_ver=1 — and a notice that silently fails to appear is worse than
    // no notice, because the page then looks like it checked.
    let set_moved_on = matches!(
        (set_now, r.cloned_from_version),
        (Some(now), Some(forked)) if now > forked
    );
    ctx.insert("set_now",      &set_now);
    ctx.insert("set_moved_on", &set_moved_on);
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",    "Edit Rule");
    ctx.insert("url",      "/rules");
    ctx.insert("rule",     &rule);

    Ok((jar, Html(state.tera.render("rule_edit.html", &ctx)?)).into_response())
}

// ─── post_rule_update_global ─────────────────────────────

/// Save edits to a single rule. Validates the regex before saving.
pub async fn post_rule_update_global(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path(id): Path<i64>,
    Form(form): Form<RuleForm>,
) -> Result<Response> {

    // Reject invalid regex so we never store a broken pattern.
    if crate::modules::values::check(&form.pattern).is_err() {
        return Ok(Redirect::to(
            &format!("/rules/{}/edit?error=Invalid+regex+pattern", id)
        ).into_response());
    }
    let Some(zone) = crate::modules::targets::canonical(&form.zone) else {
        return Ok(Redirect::to(&format!("/rules/{id}/edit?error={}", not_a_zone(&form.zone))).into_response());
    };

    let description = form.description.unwrap_or_default();
    let score: i64  = form.score.as_deref().and_then(|s| s.parse().ok()).unwrap_or(5);
    let enabled     = form.enabled.is_some();

    // An imported rule's content is not editable. Updating a set overwrites
    // every imported rule it owns, so an edit made here would be silently
    // reverted by the next update — and the administrator would have no way to
    // know it had happened.
    //
    // Cloning is the supported route: it produces an ordinary custom rule that
    // updates never touch. This makes drift structurally impossible rather than
    // something to detect later, so applying an update needs no comparison and
    // has no case where the comparison could be wrong.
    //
    // `enabled` is deliberately still writable below for custom rules; for
    // imported ones the toggle route handles it, since turning a rule off is a
    // subscription decision rather than a content edit.
    let imported: Option<i64> =
        sqlx::query_scalar!("SELECT external_id FROM waf_rules WHERE id = ?", id)
            .fetch_optional(&state.db)
            .await?
            .flatten();

    if imported.is_some() {
        return Ok(Redirect::to(&format!(
            "/rules/{id}/edit?error=This+rule+came+from+a+rule+set+and+cannot+be+edited.+\
             Clone+it+to+make+a+version+you+can+change."
        ))
        .into_response());
    }

    sqlx::query!(
        "UPDATE waf_rules
         SET name = ?, description = ?, zone = ?, pattern = ?,
             score = ?, action = ?, enabled = ?
         WHERE id = ?",
        form.name, description, zone, form.pattern,
        score, form.action, enabled, id,
    )
    .execute(&state.db)
    .await?;

    // Back to the list with the rule named and pointed at. A clone is bucketed
    // by external_id, which it does not have, so it leaves the category its
    // original sits in and lands in "Custom / Manual" at the bottom — collapsed,
    // like every group. Without the message, a rule someone has just edited
    // would appear to be gone.
    Ok(Redirect::to(&format!(
        "/rules?focus={}&result=success&msg={}",
        id,
        urlencoding::encode(&format!("Saved '{}'", form.name.trim()))
    ))
    .into_response())
}

// ─── post_rule_clone ─────────────────────────────────────

/// POST /rules/{id}/clone — copy an imported rule into an editable custom one.
///
/// The clone is not a special kind of rule: `external_id` is cleared, so it is
/// an ordinary custom rule that rule-set updates never touch and the editor
/// treats like any other. The fork point is recorded only so an update notice
/// can say "your custom rule was forked from SQLi v2, the set is now v4" — a
/// nudge for a person, never an automatic merge.
///
/// The original is left enabled. Disabling it is a separate decision, and
/// doing it here would mean a click labelled "clone" quietly changed what the
/// policy enforces.
/// Redirect back to a rules page carrying a flash message.
fn rules_flash(path: &str, result: &str, msg: &str) -> Result<Response> {
    Ok(Redirect::to(&format!(
        "{path}?result={result}&msg={}", urlencoding::encode(msg)
    )).into_response())
}

// ─── share_custom_rules ──────────────────────────────────

/// Copy a policy's custom rules into another policy.
///
/// Copies, not references. That is how every set already reaches a policy —
/// installing one writes its rules into that policy — and it is what lets the
/// two diverge afterwards, which is the point of having separate policies.
///
/// A rule is skipped when the target already holds one with the same zone and
/// pattern. That is exactly the condition under which both would match the
/// same request and both would add their score, which is how a 4-point request
/// came to score 17 in this project's own history. Pressing the button twice
/// therefore copies nothing the second time.
///
/// Returns (copied, skipped).
async fn share_custom_rules(
    db: &SqlitePool,
    from_policy: i64,
    to_policy: i64,
) -> Result<(usize, usize)> {
    let rules = sqlx::query!(
        r#"SELECT name, description as "description!", zone, pattern,
                  score as "score!", action, enabled as "enabled!: i64",
                  negate as "negate!: bool", conditions as "conditions!", transforms as "transforms!",
                  cloned_from_set, cloned_from_external_id, cloned_from_version
           FROM   waf_rules
           WHERE  policy_id = ? AND external_id IS NULL
           ORDER  BY id"#,
        from_policy
    )
    .fetch_all(db)
    .await?;

    let (mut copied, mut skipped) = (0usize, 0usize);
    for r in rules {
        let clash: i64 = sqlx::query_scalar!(
            r#"SELECT COUNT(*) as "n!: i64" FROM waf_rules
               WHERE policy_id = ? AND zone = ? AND pattern = ? AND negate = ? AND conditions = ?
                 AND transforms = ?"#,
            to_policy, r.zone, r.pattern, r.negate, r.conditions, r.transforms
        )
        .fetch_one(db)
        .await?;
        if clash > 0 {
            skipped += 1;
            continue;
        }

        // external_id stays NULL: the copy is a custom rule in the target too,
        // so no update will ever overwrite it. Provenance travels with it, so
        // a rule that began as a clone still says what it was forked from.
        sqlx::query!(
            "INSERT INTO waf_rules
             (policy_id, name, description, zone, pattern, score, action, negate, conditions, transforms,
              enabled, rule_set, cloned_from_set, cloned_from_external_id, cloned_from_version)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)",
            to_policy, r.name, r.description, r.zone, r.pattern, r.score,
            r.action, r.negate, r.conditions, r.transforms, r.enabled, r.cloned_from_set, r.cloned_from_external_id,
            r.cloned_from_version
        )
        .execute(db)
        .await?;
        copied += 1;
    }

    tracing::info!(from_policy, to_policy, copied, skipped, "Copied custom rules");
    Ok((copied, skipped))
}

// ─── post_share_custom_rules ─────────────────────────────

pub async fn post_share_custom_rules(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path(policy_name): Path<String>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Response> {

    let back = format!("/policy/{policy_name}/rules");

    let from: i64 = match sqlx::query_scalar!(
        "SELECT id FROM policies WHERE name = ?", policy_name
    )
    .fetch_optional(&state.db)
    .await?
    {
        Some(Some(id)) => id,
        _ => return Ok(Redirect::to("/policy").into_response()),
    };

    // Comma-separated, because a repeated form field collapses to its last
    // value when collected into a HashMap — three ticked policies would have
    // meant one.
    let targets: Vec<i64> = form
        .get("targets")
        .map(|v| v.split(',').filter_map(|p| p.trim().parse().ok()).collect())
        .unwrap_or_default();

    if targets.is_empty() {
        return rules_flash(&back, "failed", "Select at least one policy to copy into.");
    }

    let (mut copied, mut skipped, mut into) = (0usize, 0usize, 0usize);
    for target in targets {
        if target == from {
            continue;
        }
        let (c, s) = share_custom_rules(&state.db, from, target).await?;
        copied += c;
        skipped += s;
        into += 1;
    }

    let msg = match (copied, skipped) {
        (0, 0) => "There were no custom rules to copy.".to_string(),
        (0, s) => format!(
            "Nothing copied — all {s} rule(s) are already present, by pattern, in \
             the policies selected. Copying them again would have made both match \
             the same request and both add their score."
        ),
        (c, 0) => format!("Copied {c} custom rule(s) into {into} policy(ies)."),
        (c, s) => format!(
            "Copied {c} custom rule(s) into {into} policy(ies). {s} were skipped \
             because a rule with the same pattern was already there."
        ),
    };
    rules_flash(&back, "success", &msg)
}

pub async fn post_rule_clone(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path(id): Path<i64>,
) -> Result<Response> {

    let src = sqlx::query!(
        r#"SELECT policy_id as "policy_id!", name, description, zone, pattern,
                  score as "score!", action, external_id, rule_set,
                  negate as "negate!: bool", conditions as "conditions!", transforms as "transforms!"
           FROM waf_rules WHERE id = ?"#,
        id
    )
    .fetch_optional(&state.db)
    .await?;

    let Some(src) = src else {
        return Ok(Redirect::to("/rules?error=No+such+rule").into_response());
    };

    // Cloning a custom rule is a reasonable thing to want, but it is not what
    // this button is for and the copy would be indistinguishable from the
    // original — so it is refused rather than quietly duplicating.
    let Some(external_id) = src.external_id else {
        return Ok(Redirect::to(
            "/rules?error=That+rule+is+already+a+custom+rule+and+can+be+edited+directly",
        )
        .into_response());
    };

    // The version of the set at the moment of cloning, when it is known.
    let version: Option<i64> = match src.rule_set.as_deref() {
        Some(set) => sqlx::query_scalar!(
            "SELECT version FROM policy_rule_sets WHERE policy_id = ? AND set_id = ?",
            src.policy_id, set
        )
        .fetch_optional(&state.db)
        .await?,
        None => None,
    };

    let name = format!("{} (custom)", src.name);
    // rule_set is left NULL: a clone is a custom rule, and belongs to no set.
    // Giving it the origin's set id would make it a member of that set for
    // everything that reads the column — it would group under the set in the
    // rule list, and keep pointing at it after the set was uninstalled. Where
    // it came from is provenance, and lives in cloned_from_set.
    let new_id = sqlx::query!(
        "INSERT INTO waf_rules
         (policy_id, name, description, zone, pattern, score, action, negate, conditions,
          transforms, enabled, rule_set, cloned_from_set, cloned_from_external_id,
          cloned_from_version)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, ?, ?, ?)",
        src.policy_id, name, src.description, src.zone, src.pattern,
        src.score, src.action, src.negate, src.conditions, src.transforms, src.rule_set, external_id, version
    )
    .execute(&state.db)
    .await?
    // Taken from the INSERT's own result rather than a following
    // `SELECT last_insert_rowid()`: that value is per connection, and a pool
    // hands the second query to whichever connection is free, so it returned
    // the id of an unrelated earlier insert and the redirect landed on
    // somebody else's rule.
    .last_insert_rowid();

    tracing::info!(from = id, to = new_id, external_id, "Cloned an imported rule");
    Ok(Redirect::to(&format!("/rules/{new_id}/edit")).into_response())
}

// ─── post_rule_toggle_global ─────────────────────────────

/// Toggle a rule's enabled flag, returning to the global list.
pub async fn post_rule_toggle_global(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path(id): Path<i64>,
) -> Result<Response> {

    sqlx::query!(
        "UPDATE waf_rules SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END
         WHERE id = ?",
        id
    )
    .execute(&state.db)
    .await?;

    Ok(Redirect::to("/rules").into_response())
}

// ─── post_rule_delete_global ─────────────────────────────

/// Delete a rule, returning to the global list.
pub async fn post_rule_delete_global(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path(id): Path<i64>,
) -> Result<Response> {

    sqlx::query!("DELETE FROM waf_rules WHERE id = ?", id)
        .execute(&state.db)
        .await?;

    Ok(Redirect::to("/rules").into_response())
}

// ─── Custom rule creation (global) ───────────────────────

/// Form for creating a custom rule from the Rule Editor.
/// Unlike the per-policy create form, this one chooses the target policy.
#[derive(Deserialize)]
pub struct CustomRuleForm {
    pub policy:      String,          // target policy name
    pub name:        String,
    pub description: Option<String>,
    pub zone:        String,
    pub pattern:     String,
    pub score:       Option<String>,
    pub action:      String,
}

// ─── get_custom_rule_new ─────────────────────────────────

/// Render the "create custom rule" form, with a policy picker.
pub async fn get_custom_rule_new(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Admin(session): Admin,
) -> Result<Response> {

    // Policy names for the dropdown.
    let policies = sqlx::query_scalar!("SELECT name FROM policies ORDER BY name")
        .fetch_all(&state.db)
        .await?;

    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",    "Add Custom Rule");
    ctx.insert("url",      "/rules");
    ctx.insert("policies", &policies);

    Ok((jar, Html(state.tera.render("rule_custom_new.html", &ctx)?)).into_response())
}

// ─── post_custom_rule_create ─────────────────────────────

/// Create a custom rule (no external_id) in the chosen policy.
/// Validates the regex and that the target policy exists.
pub async fn post_custom_rule_create(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Form(form): Form<CustomRuleForm>,
) -> Result<Response> {

    // Reject an invalid regex before saving.
    if crate::modules::values::check(&form.pattern).is_err() {
        return Ok(Redirect::to("/rules/new?error=Invalid+regex+pattern").into_response());
    }
    let Some(zone) = crate::modules::targets::canonical(&form.zone) else {
        return Ok(Redirect::to(&format!("/rules/new?error={}", not_a_zone(&form.zone))).into_response());
    };

    // Resolve the target policy by name.
    let policy_id: i64 = sqlx::query_scalar!(
        "SELECT id as \"id!\" FROM policies WHERE name = ?",
        form.policy
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("Policy '{}' not found", form.policy)))?;

    let description = form.description.unwrap_or_default();
    let score: i64  = form.score.as_deref().and_then(|s| s.parse().ok()).unwrap_or(5);

    // external_id is left NULL → the rule appears in the "Custom / Manual" group.
    sqlx::query!(
        "INSERT INTO waf_rules
         (policy_id, name, description, zone, pattern, score, action)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        policy_id,
        form.name,
        description,
        zone,
        form.pattern,
        score,
        form.action,
    )
    .execute(&state.db)
    .await?;

    Ok(Redirect::to("/rules").into_response())
}


// ─── Tests ───────────────────────────────────────────────

#[cfg(test)]
mod rollback_tests {
    use super::*;

    const V1: &str = r#"
[set]
id = "demo"
name = "Demo"
version = 1

[[rules]]
id = 990001
name = "First"
zone = "ARGS"
pattern = "one"
score = 5
action = "score"

[[rules]]
id = 990002
name = "Second"
zone = "ARGS"
pattern = "two"
score = 5
action = "score"
"#;

    /// v2 corrects a rule, adds one, and leaves the other alone — which is
    /// what an update does.
    const V2: &str = r#"
[set]
id = "demo"
name = "Demo"
version = 2

[[rules]]
id = 990001
name = "First, corrected"
zone = "ARGS"
pattern = "one-but-wider"
score = 9
action = "block"

[[rules]]
id = 990002
name = "Second"
zone = "ARGS"
pattern = "two"
score = 5
action = "score"

[[rules]]
id = 990003
name = "Third, new in v2"
zone = "ARGS"
pattern = "three"
score = 5
action = "score"
"#;

    async fn fixture(name: &str) -> (SqlitePool, i64) {
        let path = std::env::temp_dir()
            .join(format!("easywaf-rollback-{}-{name}.db", std::process::id()));
        for sfx in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{sfx}", path.display()));
        }
        let db = crate::db::init(&format!("sqlite://{}", path.display())).await;
        sqlx::raw_sql("INSERT INTO policies (name) VALUES ('websites')")
            .execute(&db)
            .await
            .expect("policy");
        let id: i64 = sqlx::query_scalar("SELECT id FROM policies WHERE name = 'websites'")
            .fetch_one(&db)
            .await
            .unwrap();
        (db, id)
    }

    async fn rule(db: &SqlitePool, policy: i64, external: i64) -> Option<(String, i64, String)> {
        sqlx::query_as::<_, (String, i64, String)>(
            "SELECT pattern, score, action FROM waf_rules
             WHERE policy_id = ? AND external_id = ?",
        )
        .bind(policy)
        .bind(external)
        .fetch_optional(db)
        .await
        .unwrap()
    }

    /// A set written for a newer EasyWAF is refused before a row is written:
    /// installed, its rules would never run.
    #[tokio::test]
    async fn a_set_using_a_zone_this_version_cannot_read_is_refused() {
        let (db, policy) = fixture("zones").await;
        let newer = V1.replace(r#"zone = "ARGS""#, r#"zone = "BODY_PART:file""#);
        let e = install_set(&db, policy, "demo", 1, &newer).await.expect_err("installed");
        assert!(e.to_string().contains("needs a newer EasyWAF") && e.to_string().contains("BODY_PART:file"), "{e}");
        assert!(rule(&db, policy, 990001).await.is_none(), "a rule was written before the refusal");

        let targeted = V1.replace(r#"zone = "ARGS""#, r#"zone = "ARG:q|COOKIE""#);
        install_set(&db, policy, "demo", 1, &targeted).await.expect("a set using targeted zones");
    }

    /// A key in a rule that this version does not read is refused; one it
    /// reads — conditions — is stored with the rule.
    #[tokio::test]
    async fn a_rules_conditions_are_installed_and_an_unknown_key_refused() {
        let (db, policy) = fixture("conditions").await;
        let first = r#"pattern = "one""#;
        assert!(V1.contains(first));

        let unknown = V1.replacen(first, &format!("{first}\nlimit = 5"), 1);
        let e = install_set(&db, policy, "demo", 1, &unknown).await.expect_err("installed");
        assert!(e.to_string().contains("\"limit\""), "{e}");

        // A condition goes after the rule's last key: a [[rules.and]] table takes
        // every key below it until the next table.
        let last = "action = \"score\"\n";
        assert!(V1.contains(last));
        let bad = V1.replacen(last, &format!("{last}[[rules.and]]\nzone = \"METHOD\"\npattern = \"x\"\ncount = 2\n"), 1);
        let e = install_set(&db, policy, "demo", 1, &bad).await.expect_err("installed");
        assert!(e.to_string().contains("and.count"), "{e}");

        let with = V1.replacen(first, &format!("{first}\nnegate = true"), 1)
            .replacen(last, &format!("{last}[[rules.and]]\nzone = \"METHOD\"\npattern = \"^POST$\"\n"), 1);
        install_set(&db, policy, "demo", 1, &with).await.expect("a set using conditions");
        let (negate, conditions): (bool, String) = sqlx::query_as(
            "SELECT negate, conditions FROM waf_rules WHERE policy_id = ? AND external_id = 990001")
            .bind(policy).fetch_one(&db).await.unwrap();
        assert!(negate);
        assert_eq!(conditions, r#"[{"zone":"METHOD","pattern":"^POST$"}]"#);
    }

    /// A rule's decodings are stored with it, one this version does not apply
    /// refuses the set, and putting an update back restores the decodings the
    /// rule had.
    #[tokio::test]
    async fn a_rules_decodings_are_installed_refused_when_unknown_and_put_back() {
        let (db, policy) = fixture("decodings").await;
        let first = r#"pattern = "one""#;
        let unknown = V1.replacen(first, &format!("{first}\ntransforms = [\"sqlHexDecode\"]"), 1);
        let e = install_set(&db, policy, "demo", 1, &unknown).await.expect_err("installed");
        assert!(e.to_string().contains("\"sqlHexDecode\""), "{e}");

        let last = "action = \"score\"\n";
        let v1 = V1.replacen(first, &format!("{first}\ntransforms = [\"urlDecodeUni\", \"cmdLine\"]"), 1)
            .replacen(last, &format!("{last}[[rules.and]]\nzone = \"ARG\"\npattern = \"x\"\ntransforms = [\"replaceComments\"]\n"), 1);
        install_set(&db, policy, "demo", 1, &v1).await.expect("a set using decodings");
        let stored = || async {
            sqlx::query_as::<_, (String, String)>(
                "SELECT transforms, conditions FROM waf_rules WHERE policy_id = ? AND external_id = 990001")
                .bind(policy).fetch_one(&db).await.unwrap()
        };
        assert_eq!(stored().await, ("urlDecodeUni,cmdLine".to_string(),
                                    r#"[{"zone":"ARG","pattern":"x","transforms":["replaceComments"]}]"#.to_string()));

        install_set(&db, policy, "demo", 2, V2).await.expect("v2");
        assert_eq!(stored().await.0, "", "v2's rule has no decodings");
        revert_set(&db, policy, "demo").await.expect("revert");
        assert_eq!(stored().await.0, "urlDecodeUni,cmdLine", "putting v1 back lost its decodings");
    }

    /// A rule a new version no longer has leaves the policy with it, unless it
    /// was cloned — the clone is the operator's. Putting the old version back
    /// brings it back.
    #[tokio::test]
    async fn an_update_removes_what_the_new_version_dropped() {
        let (db, policy) = fixture("dropped").await;
        install_set(&db, policy, "demo", 2, V2).await.expect("v2");
        sqlx::raw_sql("INSERT INTO waf_rules (policy_id, name, zone, pattern, score, action, cloned_from_external_id)
                       VALUES (1, 'my copy of Second', 'ARGS', 'two', 5, 'score', 990002)")
            .execute(&db).await.unwrap();

        let second = "[[rules]]\nid = 990002\nname = \"Second\"\nzone = \"ARGS\"\npattern = \"two\"\nscore = 5\naction = \"score\"\n\n";
        assert!(V2.contains(second), "the fixture changed shape");
        let v3 = V2.replace(second, "").replace("version = 2", "version = 3");
        install_set(&db, policy, "demo", 3, &v3).await.expect("v3");
        assert!(rule(&db, policy, 990002).await.is_none(), "a rule v3 dropped is still enforcing");
        assert!(rule(&db, policy, 990001).await.is_some() && rule(&db, policy, 990003).await.is_some());
        let clones: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM waf_rules WHERE cloned_from_external_id = 990002")
            .fetch_one(&db).await.unwrap();
        assert_eq!(clones, 1, "a clone of the dropped rule was removed with it");

        revert_set(&db, policy, "demo").await.expect("rollback");
        assert!(rule(&db, policy, 990002).await.is_some(), "putting v2 back did not restore its rule");
    }

    #[tokio::test]
    async fn an_update_can_be_put_back() {
        let (db, policy) = fixture("cycle").await;

        install_set(&db, policy, "demo", 1, V1).await.expect("v1");
        assert!(previous_versions(&db, policy).await.unwrap().is_empty(),
                "a first install recorded something to go back to");

        install_set(&db, policy, "demo", 2, V2).await.expect("v2");
        assert_eq!(rule(&db, policy, 990001).await.unwrap().0, "one-but-wider");
        assert!(rule(&db, policy, 990003).await.is_some(), "v2 did not add its rule");

        let offered = previous_versions(&db, policy).await.unwrap();
        assert_eq!(offered.len(), 1);
        assert_eq!((offered[0].version, offered[0].replaced_by, offered[0].rules), (1, 2, 2));

        let (back_to, restored, removed) = revert_set(&db, policy, "demo").await.expect("revert");
        assert_eq!((back_to, restored, removed), (1, 2, 1),
                   "should restore two rules and remove the one v2 added");

        assert_eq!(rule(&db, policy, 990001).await.unwrap(),
                   ("one".to_string(), 5, "score".to_string()));
        assert!(rule(&db, policy, 990003).await.is_none(), "v2's rule survived the rollback");
        let held: i64 = sqlx::query_scalar("SELECT version FROM policy_rule_sets WHERE policy_id = ?")
            .bind(policy).fetch_one(&db).await.unwrap();
        assert_eq!(held, 1, "the recorded version did not go back");

        // One step only: the way back is consumed, not a history to walk.
        assert!(previous_versions(&db, policy).await.unwrap().is_empty());
        assert!(revert_set(&db, policy, "demo").await.is_err(),
                "a second rollback went somewhere nobody recorded");

        db.close().await;
    }

    /// The state the Rule Library could leave a policy in before 0.13.4: the
    /// set recorded as held, and not one rule of it present. Migration 034
    /// forgets the holding — and must not touch a set whose rules are merely
    /// switched off, which is a decision somebody made and not the same thing
    /// at all.
    #[tokio::test]
    async fn a_set_with_no_rules_left_is_not_reported_as_held() {
        let (db, policy) = fixture("empty-holding").await;
        install_set(&db, policy, "demo", 1, V1).await.expect("v1");

        let held = |db: SqlitePool| async move {
            let n: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM policy_rule_sets WHERE set_id = 'demo'")
                .fetch_one(&db).await.unwrap();
            (n, db)
        };
        let (n, db) = held(db).await;
        assert_eq!(n, 1, "install did not record the set");

        // What the old Rule Library did: delete the rules, leave the holding.
        sqlx::query("DELETE FROM waf_rules WHERE policy_id = ?")
            .bind(policy).execute(&db).await.unwrap();
        let path: String = sqlx::query_scalar("SELECT file FROM pragma_database_list WHERE name = 'main'")
            .fetch_one(&db).await.unwrap();
        db.close().await;

        // Starting up is what repairs it.
        let db = crate::db::init(&format!("sqlite://{path}")).await;
        let (n, db) = held(db).await;
        assert_eq!(n, 0,
            "a policy still reports holding a set it has not one rule of, so its \
             Rule Sets page says a version is up to date for rules that are gone");

        // And the case that must survive: the rules are there, switched off.
        install_set(&db, policy, "demo", 1, V1).await.expect("reinstall");
        sqlx::query("UPDATE waf_rules SET enabled = 0 WHERE policy_id = ?")
            .bind(policy).execute(&db).await.unwrap();
        db.close().await;

        let db = crate::db::init(&format!("sqlite://{path}")).await;
        let (n, db) = held(db).await;
        assert_eq!(n, 1,
            "switching every rule of a set off gave up the set, but off is a \
             decision that survives updates and the policy does hold it");
        db.close().await;
    }

    #[tokio::test]
    async fn a_rule_switched_off_stays_off_through_a_rollback() {
        // An update never writes `enabled`, and neither does going back from
        // one: whether a rule runs is the operator's decision, not a property
        // of the version.
        let (db, policy) = fixture("enabled").await;
        install_set(&db, policy, "demo", 1, V1).await.expect("v1");
        sqlx::raw_sql("UPDATE waf_rules SET enabled = 0 WHERE external_id = 990001")
            .execute(&db).await.expect("switch off");

        install_set(&db, policy, "demo", 2, V2).await.expect("v2");
        let after_update: i64 = sqlx::query_scalar(
            "SELECT enabled FROM waf_rules WHERE external_id = 990001")
            .fetch_one(&db).await.unwrap();
        assert_eq!(after_update, 0, "the update switched a rule back on");

        revert_set(&db, policy, "demo").await.expect("revert");
        let after_revert: i64 = sqlx::query_scalar(
            "SELECT enabled FROM waf_rules WHERE external_id = 990001")
            .fetch_one(&db).await.unwrap();
        assert_eq!(after_revert, 0, "the rollback switched a rule back on");

        db.close().await;
    }

    #[tokio::test]
    async fn a_cloned_rule_is_not_part_of_any_version() {
        // Clones are this installation's own — an update leaves them and so
        // does a rollback, which is the whole point of cloning to tune.
        let (db, policy) = fixture("clone").await;
        install_set(&db, policy, "demo", 1, V1).await.expect("v1");
        sqlx::raw_sql(
            "INSERT INTO waf_rules (policy_id, name, zone, pattern, score, action)
             SELECT id, 'My own', 'ARGS', 'mine', 3, 'score' FROM policies",
        )
        .execute(&db).await.expect("clone");

        install_set(&db, policy, "demo", 2, V2).await.expect("v2");
        revert_set(&db, policy, "demo").await.expect("revert");

        let mine: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM waf_rules WHERE name = 'My own'")
            .fetch_one(&db).await.unwrap();
        assert_eq!(mine, 1, "a rollback deleted a rule the operator wrote");

        db.close().await;
    }
}

#[cfg(test)]
mod source_tests {
    use super::*;

    fn set(title: &str, total: usize) -> CatalogCategory {
        let (source, short_title) = split_source(title);
        CatalogCategory {
            title: title.into(), code: String::new(), key: title.into(), set_id: None,
            tier: String::new(),
            total, added_count: 0, set_added: false, rules: Vec::new(), source, short_title,
            source_first: false, source_last: false, source_sets: 0, source_rules: 0,
        }
    }

    #[test]
    fn a_source_is_the_prefix_of_a_set_name() {
        assert_eq!(split_source("OWASP CRS: SQL injection"),
                   ("OWASP CRS".into(), "SQL injection".into()));
        assert_eq!(split_source("Local rules"), ("Other".into(), "Local rules".into()));
        assert_eq!(split_source(": nothing before"), ("Other".into(), ": nothing before".into()));
    }

    #[test]
    fn sets_are_grouped_by_source_with_other_last() {
        let mut c = vec![
            set("OWASP CRS: SQL injection", 5), set("Local rules", 1),
            set("ET Open: exploits", 7), set("OWASP CRS: cross-site scripting", 3),
            set("EasyWAF: WordPress", 2),
        ];
        group_by_source(&mut c);
        let order: Vec<_> = c.iter().map(|c| c.title.as_str()).collect();
        assert_eq!(order, ["EasyWAF: WordPress", "ET Open: exploits",
                           "OWASP CRS: cross-site scripting", "OWASP CRS: SQL injection",
                           "Local rules"]);
        let crs: Vec<_> = c.iter().filter(|c| c.source == "OWASP CRS").collect();
        assert!(crs[0].source_first && !crs[0].source_last);
        assert!(!crs[1].source_first && crs[1].source_last);
        assert!(crs.iter().all(|c| c.source_sets == 2 && c.source_rules == 8));
        assert!(c[0].source_first && c[0].source_last && c[0].source_rules == 2);
    }
}
