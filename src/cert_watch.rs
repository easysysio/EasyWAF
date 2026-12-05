// =========================================================
// cert_watch.rs — EasyWAF
// Which certificates in use have expired, or are about to.
//
// A certificate that expires takes its sites down for every
// client, and nothing on the box fails: the proxy goes on
// presenting it and the browsers refuse it. The navigation
// says so on every page, which is the one place an operator
// is certain to look.
//
// Kept in memory and read on every page: the navigation
// renders everywhere, and what is in use changes only when a
// certificate, a site or the management certificate does.
// Expiry is stored as an instant and compared at render, so a
// certificate is counted as expired the moment it is, not at
// the next refresh.
// =========================================================

use sqlx::SqlitePool;
use std::sync::RwLock;

/// Fewer days than this left counts as expiring. Let's Encrypt certificates
/// renew at 30, so one in use that gets this close is either uploaded, and so
/// never renewed, or failing to renew.
pub const SOON_DAYS: i64 = 14;

/// The label the management interface is listed under, alongside site names.
pub const MANAGEMENT: &str = "management interface";

/// One certificate that something serves.
#[derive(Debug, Clone, serde::Serialize, PartialEq)]
pub struct InUse {
    pub cert:    String,
    /// What serves it: enabled sites with TLS, and the management interface.
    pub used_by: Vec<String>,
    /// Its leaf certificate's expiry, in seconds since the epoch.
    pub expires: i64,
}

/// A certificate in use that has expired or is about to, as a page shows it.
#[derive(Debug, Clone, serde::Serialize, PartialEq)]
pub struct Problem {
    pub cert:      String,
    pub used_by:   Vec<String>,
    pub expired:   bool,
    /// Whole days left, while it has not expired.
    pub days_left: i64,
    /// Whole days since it expired, once it has.
    pub days_ago:  i64,
}

static IN_USE: RwLock<Vec<InUse>> = RwLock::new(Vec::new());

/// Re-read what is in use. Called whenever the served certificates are
/// reloaded, and hourly, so that nothing that changes them is missed.
pub async fn refresh(db: &SqlitePool) {
    let rows = sqlx::query!(
        r#"SELECT c.name as "cert!", c.cert_pem, s.name as "site!"
           FROM   sites s JOIN certs c ON c.id = s.cert_id
           WHERE  s.enabled = 1 AND s.tls_port IS NOT NULL
           ORDER  BY s.name"#
    )
    .fetch_all(db)
    .await;
    let Ok(rows) = rows else { return };

    let mut served: Vec<(String, Option<String>, String)> =
        rows.into_iter().map(|r| (r.cert, r.cert_pem, r.site)).collect();

    let mgmt = crate::routes::settings::get_management_cert(db).await;
    if let Ok(Some(pem)) = sqlx::query_scalar!("SELECT cert_pem FROM certs WHERE name = ?", mgmt)
        .fetch_optional(db)
        .await
    {
        served.push((mgmt, pem, MANAGEMENT.to_string()));
    }

    let list = collect(served);
    if let Ok(mut cell) = IN_USE.write() {
        *cell = list;
    }
}

/// Group (certificate, PEM, user) rows by certificate, reading each expiry
/// once. A PEM that cannot be read is left out: the certificate page reports
/// that on its own, and a guessed date would be a false alarm or none.
fn collect(rows: Vec<(String, Option<String>, String)>) -> Vec<InUse> {
    let mut out: Vec<InUse> = Vec::new();
    for (cert, pem, user) in rows {
        if let Some(entry) = out.iter_mut().find(|e| e.cert == cert) {
            entry.used_by.push(user);
            continue;
        }
        let Some(expires) = pem.as_deref().and_then(crate::routes::certs::leaf_expiry) else {
            continue;
        };
        out.push(InUse { cert, used_by: vec![user], expires });
    }
    out
}

/// The certificates in use that have expired or will within [`SOON_DAYS`] of
/// `now`, expired first and then soonest first.
pub fn problems_at(list: &[InUse], now: i64) -> Vec<Problem> {
    let mut out: Vec<Problem> = list
        .iter()
        .filter(|c| c.expires - now < SOON_DAYS * 86_400)
        .map(|c| Problem {
            cert:      c.cert.clone(),
            used_by:   c.used_by.clone(),
            expired:   c.expires <= now,
            days_left: (c.expires - now).div_euclid(86_400).max(0),
            days_ago:  (now - c.expires).div_euclid(86_400).max(0),
        })
        .collect();
    out.sort_by_key(|p| (!p.expired, p.days_left, -p.days_ago));
    out
}

pub fn problems() -> Vec<Problem> {
    let list = IN_USE.read().map(|l| l.clone()).unwrap_or_default();
    problems_at(&list, crate::clock::unix_now())
}

/// How many certificates in use have expired, and how many are expiring: the
/// navigation's two counts.
pub fn counts() -> (usize, usize) {
    let p = problems();
    let expired = p.iter().filter(|p| p.expired).count();
    (expired, p.len() - expired)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    fn served(cert: &str, expires: i64, by: &[&str]) -> InUse {
        InUse { cert: cert.into(), used_by: by.iter().map(|s| s.to_string()).collect(), expires }
    }

    #[test]
    fn only_expired_and_nearly_expired_certificates_are_problems() {
        let now = 1_800_000_000;
        let list = [
            served("fine",    now + 60 * DAY, &["a"]),
            served("edge",    now + SOON_DAYS * DAY, &["b"]),
            served("soon",    now + 3 * DAY + 5, &["c"]),
            served("gone",    now - 2 * DAY, &["d", "e"]),
            served("just",    now, &["f"]),
        ];
        let p = problems_at(&list, now);
        let names: Vec<&str> = p.iter().map(|p| p.cert.as_str()).collect();
        assert_eq!(names, ["gone", "just", "soon"], "expired first, then soonest");
        assert!(p[0].expired && p[1].expired && !p[2].expired);
        assert_eq!((p[0].days_ago, p[1].days_ago), (2, 0));
        assert_eq!(p[0].used_by, ["d", "e"]);
        assert_eq!(p[2].days_left, 3);
    }

    #[test]
    fn a_certificate_used_twice_is_counted_once() {
        let (pem, _) = crate::routes::certs::tests::sample();
        let rows = vec![
            ("shared".to_string(), Some(pem.clone()), "one".to_string()),
            ("shared".to_string(), Some(pem), "two".to_string()),
            ("unreadable".to_string(), Some("not a pem".to_string()), "three".to_string()),
            ("empty".to_string(), None, "four".to_string()),
        ];
        let list = collect(rows);
        assert_eq!(list.len(), 1, "an unreadable certificate is not guessed at");
        assert_eq!(list[0].used_by, ["one", "two"]);
    }
}
