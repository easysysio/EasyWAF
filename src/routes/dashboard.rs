// =========================================================
// routes/dashboard.rs — EasyWAF
// Dashboard: summary counts + recent traffic stats, an
// hourly requests chart, and a per-site breakdown of what
// was passed, challenged and blocked over the last 24 hours.
// =========================================================

use crate::{auth::{Viewer}, error::Result, AppState};
use axum::{
    extract::{Query, State},
    response::{Html, IntoResponse, Response},
};
use axum_extra::extract::cookie::SignedCookieJar;
use crate::clock::{self, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tera::Context;

// ─── TrafficSummary ──────────────────────────────────────

#[derive(Debug, Serialize)]
struct TrafficSummary {
    total:      i64,
    passed:     i64,
    challenged: i64,
    blocked:    i64,
    /// Allowed, but the WAF matched rules on them. Disjoint from `passed`, so
    /// the four still sum to `total`.
    detected:   i64,
    /// The subset of `detected` that only got through because the policy is
    /// not enforcing. This is the number DetectionOnly exists to produce.
    would_block: i64,
}

// ─── HourBucket ──────────────────────────────────────────

/// One bar of the requests chart: an hour of the last 24, or a minute of the
/// hour the chart is zoomed into. Every slot is present, including empty ones,
/// so the x-axis spans the whole period rather than collapsing quiet stretches.
#[derive(Debug, Serialize)]
struct HourBucket {
    /// Label in UTC, "HH:MM" — matches the timestamps stored by SQLite.
    hour:       String,
    /// The same slot as "YYYY-MM-DD HH:MM", the form Traffic Monitor and the
    /// zoom filter on. Without it the chart knows which bar was clicked but
    /// not which hour it stands for, and "14:00" alone is ambiguous across a
    /// 24-hour window that spans midnight.
    key:        String,
    passed:     i64,
    challenged: i64,
    blocked:    i64,
}

// ─── SiteTraffic ─────────────────────────────────────────

/// One row of the per-site traffic breakdown shown on the dashboard.
/// Every enabled or disabled site appears, including ones with no traffic,
/// so a site that is configured but idle is visible rather than missing.
#[derive(Debug, Serialize)]
struct SiteTraffic {
    name:        String,
    server_name: String,
    total:       i64,
    passed:      i64,
    challenged:  i64,
    blocked:     i64,
    /// Shares of this site's requests, whole percent, for the mix bar.
    /// All three are 0 when the site saw no traffic in the window.
    passed_pct:     i64,
    challenged_pct: i64,
    blocked_pct:    i64,
}

// ─── get_dashboard ───────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct DashboardQuery {
    /// "YYYY-MM-DD HH:00" in UTC, set by clicking an hour's bar: the requests
    /// chart zooms into that hour's minutes. The other panels keep the 24 hours.
    pub hour: Option<String>,
}

pub async fn get_dashboard(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Viewer(session): Viewer,
    Query(query): Query<DashboardQuery>,
) -> Result<Response> {

    // Summary counts.
    let sites_count: i64 =
        sqlx::query_scalar!("SELECT COUNT(*) FROM sites")
            .fetch_one(&state.db).await?;

    let certs_count: i64 =
        sqlx::query_scalar!("SELECT COUNT(*) FROM certs")
            .fetch_one(&state.db).await?;

    let policies_count: i64 =
        sqlx::query_scalar!("SELECT COUNT(*) FROM policies")
            .fetch_one(&state.db).await?;

    // One window shared by every panel below. Truncating to the top of the
    // hour makes it exactly the 24 buckets the chart draws, so the totals, the
    // per-site table and the chart cannot disagree with each other.
    let window_start = window_start();

    // Traffic stats — last 24 hours.
    let totals = sqlx::query!(
        r#"SELECT COUNT(*)                  as "total!: i64",
                  COALESCE(SUM(blocked), 0) as "blocked!: i64",
                  COALESCE(SUM(
                      CASE WHEN blocked = 0
                            AND block_reason LIKE 'challenge:%'
                           THEN 1 ELSE 0 END
                  ), 0)                     as "challenged!: i64",
                  COALESCE(SUM(
                      CASE WHEN blocked = 0 AND detection IS NOT NULL
                           THEN 1 ELSE 0 END
                  ), 0)                     as "detected!: i64",
                  COALESCE(SUM(
                      CASE WHEN blocked = 0
                            AND detection IN ('would_block', 'would_challenge')
                           THEN 1 ELSE 0 END
                  ), 0)                     as "would_block!: i64"
           FROM traffic_events
           WHERE timestamp >= ?"#,
        window_start
    )
    .fetch_one(&state.db)
    .await?;

    let traffic = TrafficSummary {
        total:      totals.total,
        // Detected requests were allowed, but calling them "passed" alongside
        // ordinary traffic is what hid them. The four are disjoint and sum to
        // total, so the verdict chart still adds up.
        passed:     totals.total - totals.blocked - totals.challenged - totals.detected,
        challenged: totals.challenged,
        blocked:    totals.blocked,
        detected:   totals.detected,
        would_block: totals.would_block,
    };

    // Per-site breakdown and hourly chart for the same 24-hour window.
    let site_traffic = fetch_site_traffic(&state, &window_start).await?;
    let zoom         = query.hour.as_deref().and_then(hour_start);
    let chart        = match zoom {
        Some(hour) => fetch_chart(&state, hour, 60, Duration::minutes(1)).await?,
        None       => fetch_chart(&state, window_hour_start(), 24, Duration::hours(1)).await?,
    };

    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",          "Dashboard");
    ctx.insert("url",            "/");
    ctx.insert("sites_number",   &sites_count);
    ctx.insert("certs_number",   &certs_count);
    ctx.insert("policy_number",  &policies_count);
    ctx.insert("traffic",        &traffic);
    ctx.insert("site_traffic",   &site_traffic);
    ctx.insert("chart",          &chart);
    ctx.insert("zoom_hour",      &zoom.map(|h| clock::format(h, clock::SQL_MINUTE)).unwrap_or_default());

    // Sites that are enabled and serving with no policy attached.
    //
    // WafModule and GeoIpModule both return Pass outright when a site has no
    // waf_policy_id, so such a site is proxied without any inspection at all.
    // Said on the dashboard because a muted "None" in the sites list reads as
    // a neutral absence rather than as the only state in which the product
    // does nothing.
    let unprotected = sqlx::query!(
        r#"SELECT name as "name!" FROM sites
           WHERE enabled = 1 AND waf_policy_id IS NULL
           ORDER BY name"#
    )
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|r| r.name)
    .collect::<Vec<_>>();
    ctx.insert("unprotected_sites", &unprotected);

    Ok((jar, Html(state.tera.render("dashboard.html", &ctx)?)).into_response())
}

// ─── DB helpers ──────────────────────────────────────────

/// Count each site's requests over the last 24 hours, split into passed,
/// challenged and blocked.
///
/// A LEFT JOIN keeps sites with no traffic in the result, and the time window
/// sits in the JOIN rather than a WHERE clause so an idle site still reports a
/// zero row instead of dropping out. The site and the window together are what
/// the `(site_id, timestamp)` index answers, so each site's count reads only
/// that site's requests in the window rather than everything it ever logged.
///
/// Challenges are logged with `blocked = 0` and a `challenge:` reason, so they
/// are counted separately here and excluded from `passed` — a visitor shown a
/// CAPTCHA was neither cleanly allowed through nor blocked outright.
async fn fetch_site_traffic(state: &AppState, window_start: &str) -> Result<Vec<SiteTraffic>> {
    let rows = sqlx::query!(
        r#"SELECT s.name                       as "name!",
                  s.server_name                as "server_name!",
                  COUNT(t.id)                  as "total!: i64",
                  COALESCE(SUM(t.blocked), 0)  as "blocked!: i64",
                  COALESCE(SUM(
                      CASE WHEN t.blocked = 0
                            AND t.block_reason LIKE 'challenge:%'
                           THEN 1 ELSE 0 END
                  ), 0)                        as "challenged!: i64"
           FROM sites s
           LEFT JOIN traffic_events t
                  ON t.site_id = s.id
                 AND t.timestamp >= ?
           GROUP BY s.id, s.name, s.server_name
           ORDER BY "total!: i64" DESC, s.name"#,
        window_start
    )
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::new();
    for r in rows {
        out.push(SiteTraffic {
            name:        r.name,
            server_name: r.server_name,
            total:       r.total,
            passed:      r.total - r.blocked - r.challenged,
            challenged:  r.challenged,
            blocked:        r.blocked,
            // Blocked and challenged are the figures worth being exact about;
            // passed takes the rounding remainder so the mix bar fills its
            // track instead of leaving a gap of a percent or two.
            passed_pct:     100 - percent_of(r.challenged, r.total)
                                - percent_of(r.blocked, r.total),
            challenged_pct: percent_of(r.challenged, r.total),
            blocked_pct:    percent_of(r.blocked, r.total),
        });
    }
    Ok(out)
}

/// Bucket traffic into `slots` slots of `step` from `start` — 24 hours, or the
/// 60 minutes of a zoomed hour — split into passed, challenged and blocked.
///
/// Slots with no traffic are filled in with zeros rather than skipped: the
/// query only returns slots that have rows, and a chart built straight from
/// that would silently compress a quiet night into a narrow, misleading axis.
async fn fetch_chart(state: &AppState, start: Utc, slots: i64, step: Duration) -> Result<Vec<HourBucket>> {
    // The slot key SQLite groups by: a minute's own, or its hour's.
    let group = if step < Duration::hours(1) { "%Y-%m-%d %H:%M" } else { "%Y-%m-%d %H:00" };
    let from  = clock::format(start, clock::SQL);
    let until = clock::format(start + step * slots as i32, clock::SQL);
    let rows = sqlx::query!(
        r#"SELECT strftime(?1, timestamp)               as "slot!: String",
                  COUNT(*)                              as "total!: i64",
                  COALESCE(SUM(blocked), 0)             as "blocked!: i64",
                  COALESCE(SUM(
                      CASE WHEN blocked = 0
                            AND block_reason LIKE 'challenge:%'
                           THEN 1 ELSE 0 END
                  ), 0)                                 as "challenged!: i64"
           FROM traffic_events
           WHERE timestamp >= ?2 AND timestamp < ?3
           GROUP BY 1"#,
        group, from, until
    )
    .fetch_all(&state.db)
    .await?;

    let counts: HashMap<String, (i64, i64, i64)> =
        rows.into_iter().map(|r| (r.slot, (r.total, r.challenged, r.blocked))).collect();
    Ok(fill_slots(start, slots, step, &counts))
}

/// Every slot in order, oldest first, with its counts or zeros. SQLite writes
/// timestamps in UTC, so the keys are built in UTC too or they would never match.
fn fill_slots(start: Utc, slots: i64, step: Duration,
              counts: &HashMap<String, (i64, i64, i64)>) -> Vec<HourBucket> {
    (0..slots).map(|i| {
        let slot = start + step * i as i32;
        let key  = clock::format(slot, clock::SQL_MINUTE);
        let (total, challenged, blocked) = counts.get(&key).copied().unwrap_or((0, 0, 0));
        HourBucket {
            hour:       clock::format(slot, time::macros::format_description!("[hour]:[minute]")),
            key,
            passed:     total - blocked - challenged,
            challenged,
            blocked,
        }
    }).collect()
}

/// The hour a `?hour=` value names, if it is the start of one; anything else
/// leaves the chart on the 24 hours rather than zooming somewhere unasked.
fn hour_start(raw: &str) -> Option<Utc> {
    clock::parse_utc(raw.trim(), clock::SQL_MINUTE).filter(|t| t.minute() == 0)
}

// ─── Window helpers ──────────────────────────────────────

/// Start of the oldest hour the dashboard reports on: 23 hours back, truncated
/// to the top of that hour, which together with the current partial hour makes
/// 24 buckets.
fn window_hour_start() -> Utc {
    let approx = clock::now() - Duration::hours(23);
    approx.replace_time(time::Time::MIDNIGHT + Duration::hours(approx.hour().into()))
}

/// The same instant as a SQLite datetime string, for comparing against the
/// `timestamp` column.
fn window_start() -> String {
    clock::format(window_hour_start(), clock::SQL)
}

// ─── percent_of ──────────────────────────────────────────

/// Whole-percent share of `part` in `total`, guarding against divide-by-zero
/// for a site that saw no traffic in the window.
fn percent_of(part: i64, total: i64) -> i64 {
    if total <= 0 {
        return 0;
    }
    (part * 100) / total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_starts_on_the_hour_twenty_three_hours_back() {
        let start = window_hour_start();
        assert_eq!((start.minute(), start.second(), start.nanosecond()), (0, 0, 0));
        let back = clock::now() - start;
        assert!(back >= Duration::hours(23) && back < Duration::hours(24), "{back} back");
        // The form SQLite's own timestamps take, so the comparison is as text.
        assert!(window_start().ends_with(":00:00") && window_start().len() == 19);
    }

    #[test]
    fn a_zoomed_hour_is_sixty_minutes_keyed_as_sqlite_groups_them() {
        let start = hour_start("2026-12-10 14:00").expect("an hour start");
        let counts = HashMap::from([("2026-12-10 14:07".to_string(), (5, 1, 2))]);
        let minutes = fill_slots(start, 60, Duration::minutes(1), &counts);
        assert_eq!(minutes.len(), 60);
        assert_eq!((minutes[0].key.as_str(), minutes[59].key.as_str()),
                   ("2026-12-10 14:00", "2026-12-10 14:59"));
        let busy = &minutes[7];
        assert_eq!((busy.hour.as_str(), busy.passed, busy.challenged, busy.blocked), ("14:07", 2, 1, 2));
        assert_eq!(minutes.iter().map(|b| b.passed + b.challenged + b.blocked).sum::<i64>(), 5);
    }

    #[test]
    fn hours_are_keyed_on_the_hour() {
        let start = hour_start("2026-12-09 23:00").unwrap();
        let hours = fill_slots(start, 24, Duration::hours(1), &HashMap::new());
        assert_eq!((hours[0].key.as_str(), hours[1].key.as_str(), hours[1].hour.as_str()),
                   ("2026-12-09 23:00", "2026-12-10 00:00", "00:00"));
    }

    #[test]
    fn only_the_start_of_an_hour_zooms() {
        assert!(hour_start("2026-12-10 14:30").is_none());
        assert!(hour_start("yesterday").is_none());
        assert!(hour_start("").is_none());
    }
}
