// =========================================================
// routes/certs.rs — EasyWAF
// Certificate management.
// Cert and key PEM are stored directly in the database —
// no filesystem involvement.
// =========================================================

use crate::routes::flash_redirect;
use crate::{auth::{Admin, Viewer}, error::Result, AppState};
use axum::{
    extract::{Path, Query, State},
    response::{Html, IntoResponse, Response},
    Form,
};
use axum_extra::extract::cookie::SignedCookieJar;
use serde::{Deserialize, Serialize};
use tera::Context;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

// ─── Models ──────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct Cert {
    /// Sites currently serving this certificate. Shown in the list, and the
    /// reason deletion is refused.
    pub used_by: Vec<String>,
    /// True for the management interface's own certificate, which cannot be
    /// deleted.
    pub is_management: bool,
    pub id:         i64,
    pub name:       String,
    pub domain:     Option<String>,
    pub not_before: Option<String>,
    pub not_after:  Option<String>,
    /// Whole days left, read from the certificate; negative once expired.
    /// None when the stored PEM cannot be read.
    pub days_left:  Option<i64>,
    /// Issued here by Let's Encrypt, and so renewed automatically.
    pub auto_renew: bool,
}

// ─── Forms ───────────────────────────────────────────────

/// Requesting a certificate from Let's Encrypt rather than uploading one.
#[derive(Deserialize)]
pub struct AcmeForm {
    pub domain: String,
    /// What to store it under. Defaults to the domain.
    pub name:   Option<String>,
}

#[derive(Deserialize)]
pub struct CertForm {
    pub name:     String,
    pub cert_pem: String,
    pub key_pem:  String,
}

#[derive(Deserialize)]
pub struct FlashQuery {
    pub result: Option<String>,
    pub msg:    Option<String>,
}

// ─── get_certs ───────────────────────────────────────────

pub async fn get_certs(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Viewer(session): Viewer,
    Query(flash): Query<FlashQuery>,
) -> Result<Response> {

    let certs = fetch_certs(&state).await?;

    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",    "Certificate Management");
    ctx.insert("url",      "/certs");
    ctx.insert("certs",    &certs);
    ctx.insert("cert_problems", &crate::cert_watch::problems());
    ctx.insert("soon_days", &crate::cert_watch::SOON_DAYS);
    ctx.insert("result",   &flash.result.unwrap_or_default());
    ctx.insert("msg",      &flash.msg.unwrap_or_default());

    Ok((jar, Html(state.tera.render("certs.html", &ctx)?)).into_response())
}

// ─── get_cert_new ────────────────────────────────────────

pub async fn get_cert_new(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Admin(session): Admin,
    Query(flash): Query<FlashQuery>,
) -> Result<Response> {

    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",    "Add Certificate");
    ctx.insert("url",      "/certs");
    // A rejected pair redirects back here. Without this the form returned
    // blank and said nothing, so an unusable certificate looked like a save
    // that had simply not happened.
    ctx.insert("result",   &flash.result.unwrap_or_default());
    ctx.insert("msg",      &flash.msg.unwrap_or_default());

    Ok((jar, Html(state.tera.render("cert_create.html", &ctx)?)).into_response())
}

// ─── post_cert_create ────────────────────────────────────

pub async fn post_cert_create(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Form(form): Form<CertForm>,
) -> Result<Response> {

    let name = form.name.trim().to_string();
    if name.is_empty() {
        return flash_redirect("/certs", "failed", "Certificate name is required");
    }

    // Checked before anything is stored. Storing an unusable pair means the
    // site it is assigned to silently stops serving HTTPS — or worse, if the
    // two halves are individually valid but unrelated, binds the port and
    // fails every handshake, which looks like a working configuration.
    if let Err(e) = crate::tls::validate_pem(&form.cert_pem, &form.key_pem) {
        return flash_redirect("/certs/new", "failed", &format!("Not usable: {e}"));
    }

    // Parse the certificate to extract metadata.
    let (domain, not_before, not_after) = parse_cert_pem(&form.cert_pem);

    // Whether this name is already here, and whether it was being renewed, is
    // read before the write so the result can say what actually happened.
    let existing = sqlx::query!(
        r#"SELECT id as "id!", acme_domain FROM certs WHERE name = ?"#,
        name
    )
    .fetch_optional(&state.db)
    .await?;
    let was_acme = existing
        .as_ref()
        .and_then(|r| r.acme_domain.as_deref())
        .is_some_and(|d| !d.trim().is_empty());

    // Updated in place, never replaced. `INSERT OR REPLACE` deletes the
    // conflicting row and inserts a new one, which takes a new id — and
    // sites.cert_id is ON DELETE SET NULL, so uploading a renewed certificate
    // under its existing name silently detached it from every site using it.
    // The only symptom was HTTPS quietly not being served after a restart.
    //
    // acme_domain is cleared deliberately rather than left alone. Uploading a
    // certificate over an ACME-managed name means taking it over by hand, and
    // leaving the column set would have the renewal task overwrite the upload
    // a few weeks later. That was already the effect of INSERT OR REPLACE,
    // which dropped the column by omission; now it is a decision instead of a
    // side effect.
    sqlx::query!(
        "INSERT INTO certs (name, domain, not_before, not_after, cert_pem, key_pem, acme_domain)
         VALUES (?, ?, ?, ?, ?, ?, NULL)
         ON CONFLICT(name) DO UPDATE SET
             domain = excluded.domain, not_before = excluded.not_before,
             not_after = excluded.not_after, cert_pem = excluded.cert_pem,
             key_pem = excluded.key_pem, acme_domain = NULL",
        name, domain, not_before, not_after, form.cert_pem, form.key_pem,
    )
    .execute(&state.db)
    .await?;

    // The SNI map holds the previous PEM until rebuilt. Before this, a
    // replaced certificate went on being served for the life of the process —
    // which was invisible, because the upload reported success.
    crate::tls::reload(&state.db).await?;

    let msg = match (existing.is_some(), was_acme) {
        (false, _)    => format!("Certificate {name} saved"),
        (true, false) => format!("Certificate {name} replaced — sites using it now serve the new one"),
        (true, true)  => format!(
            "Certificate {name} replaced — sites using it now serve the new one, and it is \
             no longer renewed automatically. Request it again from Let's Encrypt to put \
             renewal back."
        ),
    };
    flash_redirect("/certs", "success", &msg)
}

// ─── post_cert_delete ────────────────────────────────────

pub async fn post_cert_delete(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path(name): Path<String>,
) -> Result<Response> {

    // The management interface is served with this one. Deleting it leaves the
    // GUI running on a certificate that no longer exists anywhere, and the next
    // start generates a replacement with a different fingerprint — so every
    // browser that had accepted the old one is met by a fresh warning, which is
    // indistinguishable from being locked out by anyone who does not know a
    // certificate was replaced underneath them.
    //
    // Refused rather than warned about: there is no reason to delete it, since
    // a start with it missing simply makes another.
    if name == crate::routes::settings::get_management_cert(&state.db).await {
        // Worded for which case it is. Telling someone who has already
        // uploaded their own certificate to "upload your own" reads as though
        // the page has not noticed what they did.
        let how = if name == crate::cert::DEFAULT_CERT_NAME {
            "To replace it, upload your own under Certificates and select it as the \
             Management Certificate under Settings — this one then becomes deletable."
        } else {
            "Select a different Management Certificate under Settings first; this one \
             becomes deletable once it is no longer in use."
        };
        return flash_redirect(
            "/certs",
            "failed",
            &format!("'{name}' is what the management interface is served with. {how}"),
        );
    }

    // `sites.cert_id` is ON DELETE SET NULL and sqlx enables foreign keys, so
    // deleting a certificate in use silently unsets it — and a site with an
    // HTTPS port but no certificate stops binding that port. The site keeps
    // working over plain HTTP, so nothing looks wrong until someone tries the
    // HTTPS one.
    let in_use: Vec<String> = sqlx::query_scalar!(
        r#"SELECT s.name as "name!" FROM sites s
           JOIN certs c ON c.id = s.cert_id
           WHERE c.name = ? ORDER BY s.name"#,
        name
    )
    .fetch_all(&state.db)
    .await?;

    if !in_use.is_empty() {
        return flash_redirect(
            "/certs",
            "failed",
            &format!(
                "'{}' is in use by {}: {}. Assign a different certificate there first — \
                 deleting it would stop {} serving HTTPS.",
                name,
                if in_use.len() == 1 { "one site" } else { "these sites" },
                in_use.join(", "),
                if in_use.len() == 1 { "it" } else { "them" },
            ),
        );
    }

    let deleted = sqlx::query!("DELETE FROM certs WHERE name = ?", name)
        .execute(&state.db)
        .await?
        .rows_affected();

    if deleted == 0 {
        return flash_redirect("/certs", "failed", &format!("No certificate named '{name}'"));
    }

    // The in-memory SNI map still holds it until rebuilt, which would keep a
    // deleted certificate being served for as long as the process lives.
    crate::tls::reload(&state.db).await?;

    flash_redirect("/certs", "success", &format!("Certificate {name} deleted"))
}

// ─── Helpers ─────────────────────────────────────────────

async fn fetch_certs(state: &AppState) -> Result<Vec<Cert>> {
    let rows = sqlx::query!(
        "SELECT id as \"id!\", name, domain, not_before, not_after, cert_pem, acme_domain
         FROM certs ORDER BY name"
    )
    .fetch_all(&state.db)
    .await?;

    let mgmt = crate::routes::settings::get_management_cert(&state.db).await;

    // One query for every certificate rather than one per row: the list is
    // small, but a per-row query in a loop is the shape that stops being small
    // without anyone noticing.
    let usage = sqlx::query!(
        r#"SELECT c.name as "cert_name!", s.name as "site_name!"
           FROM sites s JOIN certs c ON c.id = s.cert_id
           ORDER BY s.name"#
    )
    .fetch_all(&state.db)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| Cert {
            used_by: usage
                .iter()
                .filter(|u| u.cert_name == r.name)
                .map(|u| u.site_name.clone())
                .collect(),
            is_management: r.name == mgmt,
            days_left:  r.cert_pem.as_deref().and_then(leaf_expiry)
                .map(|t| (t - crate::clock::unix_now()).div_euclid(86_400)),
            auto_renew: r.acme_domain.is_some_and(|d| !d.trim().is_empty()),
            id:         r.id,
            name:       r.name,
            domain:     r.domain,
            not_before: r.not_before,
            not_after:  r.not_after,
        })
        .collect())
}

/// What the upload form stores: domain and validity, read from the certificate
/// itself so the list does not depend on what the operator typed.
pub(crate) fn parse_cert_pem(pem: &str) -> (Option<String>, Option<String>, Option<String>) {
    match inspect("", pem, false) {
        Ok(d) => (d.subject.common_name, Some(d.not_before), Some(d.not_after)),
        Err(_) => (None, None, None),
    }
}

// ─── get_cert_acme ───────────────────────────────────────

/// GET /certs/request — the Let's Encrypt request form.
///
/// Separate from the upload page: they are two different things to do, and one
/// page offering both meant the Let's Encrypt route was reachable only by
/// pressing a button labelled "Upload Certificate".
pub async fn get_cert_acme(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Admin(session): Admin,
    Query(flash): Query<FlashQuery>,
) -> Result<Response> {

    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",    "Request Certificate");
    ctx.insert("url",      "/certs");
    // Said on arrival rather than on submit: a form that cannot succeed should
    // say so before it is filled in.
    ctx.insert("acme_configured", &crate::acme::config(&state.db).await?.is_some());
    ctx.insert("result",   &flash.result.unwrap_or_default());
    ctx.insert("msg",      &flash.msg.unwrap_or_default());

    Ok((jar, Html(state.tera.render("cert_acme.html", &ctx)?)).into_response())
}

// ─── post_cert_acme ──────────────────────────────────────

/// POST /certs/acme — obtain a Let's Encrypt certificate for a domain.
///
/// The same issuance a site can trigger, reached from the place certificates
/// are managed. It does not assign the result to anything: this is for the
/// operator who wants a certificate first and will attach it afterwards, or who
/// needs one for a name that is not a site yet.
pub async fn post_cert_acme(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Form(form): Form<AcmeForm>,
) -> Result<Response> {

    // Trimmed the same way a site's server name is, so a pasted URL does not
    // become a domain nobody can issue for.
    let domain = form
        .domain
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_lowercase();

    if domain.is_empty() || !domain.contains('.') {
        return flash_redirect("/certs/request", "failed", "Enter a fully-qualified domain name");
    }

    if domain.starts_with('*') {
        return flash_redirect(
            "/certs/request",
            "failed",
            "Wildcards need a DNS-01 challenge, which EasyWAF does not implement. \
             Issue that certificate elsewhere and upload it here.",
        );
    }

    if crate::acme::config(&state.db).await?.is_none() {
        return flash_redirect(
            "/certs/request",
            "failed",
            "Set an ACME contact address under Settings before requesting a certificate",
        );
    }

    let name = match form.name.as_deref().map(str::trim) {
        Some(n) if !n.is_empty() => n.to_string(),
        _                        => domain.clone(),
    };

    // One name here: this is the certificates page, where a certificate is
    // requested for a domain typed into a box. A site's own button asks for
    // every name that site answers for.
    match crate::acme::issue_and_store(&state.db, std::slice::from_ref(&domain), &name).await {
        Ok(_) => flash_redirect(
            "/certs",
            "success",
            &format!("Issued a certificate for {domain}, stored as '{name}'"),
        ),
        Err(e) => flash_redirect("/certs/request", "failed", &format!("{e}")),
    }
}

// ─── post_cert_letsencrypt ───────────────────────────────

/// POST /certs/{name}/letsencrypt — replace an uploaded certificate with a
/// Let's Encrypt one for the same names, stored under the same name.
///
/// Every site using it keeps using it, and from then on it is renewed like any
/// certificate issued here. The old one is replaced only once the new one has
/// been issued, so a failed request changes nothing.
pub async fn post_cert_letsencrypt(
    State(state): State<AppState>,
    _jar: SignedCookieJar,
    _: Admin,
    Path(name): Path<String>,
) -> Result<Response> {
    let back = format!("/certs/{}", urlencoding::encode(&name));

    let row = sqlx::query!("SELECT cert_pem, acme_domain FROM certs WHERE name = ?", name)
        .fetch_optional(&state.db)
        .await?;
    let Some(row) = row else {
        return flash_redirect("/certs", "failed", "No such certificate");
    };
    if row.acme_domain.is_some_and(|d| !d.trim().is_empty()) {
        return flash_redirect(&back, "failed", "This certificate already renews automatically");
    }
    let detail = match row.cert_pem.as_deref().map(|p| inspect(&name, p, true)) {
        Some(Ok(d)) => d,
        _ => return flash_redirect(&back, "failed", "The stored certificate could not be read"),
    };
    let names = match letsencrypt_names(&detail) {
        Ok(n)  => n,
        Err(e) => return flash_redirect(&back, "failed", &format!("Let's Encrypt cannot replace this certificate. {e}")),
    };

    match crate::acme::config(&state.db).await? {
        None => return flash_redirect(
            &back,
            "failed",
            "Set an ACME contact address under Settings before requesting a certificate",
        ),
        // Staging certificates are not trusted, and this one may be: replacing
        // it would break every site using it until the next renewal.
        Some(a) if a.directory == crate::acme::STAGING_DIRECTORY => return flash_redirect(
            &back,
            "failed",
            "Settings points Let's Encrypt at its staging directory, whose certificates browsers \
             do not trust. Replacing this certificate with one would break the sites using it. \
             Switch the directory to production first.",
        ),
        Some(_) => {}
    }

    match crate::acme::issue_and_store(&state.db, &names, &name).await {
        Ok(_) => {
            tracing::info!(cert = %name, names = %names.join(" "), "Uploaded certificate replaced by Let's Encrypt");
            flash_redirect(
                &back,
                "success",
                &format!("Replaced with a Let's Encrypt certificate for {}. It now renews automatically.",
                         names.join(", ")),
            )
        }
        Err(e) => flash_redirect(&back, "failed", &format!("{e}")),
    }
}

// ─── get_cert_detail ─────────────────────────────────────

/// GET /certs/{name} — everything the stored certificate says about itself.
///
/// Read from the PEM on every load rather than from the `certs` columns. Those
/// are a snapshot taken at upload and hold only three fields; the certificate
/// is the authority on its own contents, and reading it cannot drift.
pub async fn get_cert_detail(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Viewer(session): Viewer,
    Path(name): Path<String>,
    Query(flash): Query<FlashQuery>,
) -> Result<Response> {

    let row = sqlx::query!(
        "SELECT name as \"name!\", cert_pem, key_pem, acme_domain,
                acme_last_attempt, acme_last_error, acme_next_attempt,
                acme_failures as \"acme_failures!\"
         FROM certs WHERE name = ?",
        name
    )
    .fetch_optional(&state.db)
    .await?;

    let row = match row {
        Some(r) => r,
        None => return flash_redirect("/certs", "failed", "No such certificate"),
    };

    let mut ctx = Context::new();
    crate::routes::who_context(&mut ctx, &session);
    ctx.insert("title",    &format!("Certificate: {}", row.name));
    ctx.insert("url",      "/certs");
    ctx.insert("name",     &row.name);
    ctx.insert("result",   &flash.result.unwrap_or_default());
    ctx.insert("msg",      &flash.msg.unwrap_or_default());

    // Renewal state. Without it there is nothing to distinguish a certificate
    // renewing quietly from one failing quietly, until it expires.
    ctx.insert("acme_domain",       &row.acme_domain);
    ctx.insert("acme_last_attempt", &row.acme_last_attempt);
    ctx.insert("acme_last_error",   &row.acme_last_error);
    ctx.insert("acme_next_attempt", &row.acme_next_attempt);
    ctx.insert("acme_failures",     &row.acme_failures);

    // An uploaded certificate is never renewed. What switching it to Let's
    // Encrypt would request, or why it cannot be, is worked out here so the
    // page can say so before anyone presses anything.
    let acme = crate::acme::config(&state.db).await?;
    ctx.insert("acme_configured", &acme.is_some());
    ctx.insert("acme_staging", &acme.is_some_and(|a| a.directory == crate::acme::STAGING_DIRECTORY));

    match row.cert_pem.as_deref() {
        Some(pem) if !pem.trim().is_empty() => {
            match inspect(&row.name, pem, row.key_pem.is_some_and(|k| !k.trim().is_empty())) {
                Ok(detail) => {
                    match letsencrypt_names(&detail) {
                        Ok(names) => ctx.insert("le_names", &names),
                        Err(why)  => ctx.insert("le_blocker", &why),
                    }
                    ctx.insert("cert", &detail);
                }
                // Shown rather than redirected away from: a certificate that
                // cannot be parsed is exactly the one an operator has come to
                // this page to understand.
                Err(e) => ctx.insert("parse_error", &e),
            }
        }
        _ => ctx.insert("parse_error", &"No certificate is stored under this name".to_string()),
    }

    Ok((jar, Html(state.tera.render("cert_detail.html", &ctx)?)).into_response())
}

// ─── Certificate inspection ──────────────────────────────

/// The distinguished-name fields worth showing an operator.
///
/// Every one is optional because every one genuinely is: a certificate need
/// carry nothing but a subject alternative name, and many modern ones carry
/// little else.
#[derive(Debug, Serialize)]
pub struct NameFields {
    pub common_name:         Option<String>,
    pub organization:        Option<String>,
    pub organizational_unit: Option<String>,
    pub locality:            Option<String>,
    pub state:               Option<String>,
    pub country:             Option<String>,
    pub email:               Option<String>,

    /// True when nothing at all was present, so the page can say so instead of
    /// rendering a table of empty rows.
    ///
    /// A stored field rather than a method: Tera reads the serialised struct
    /// and cannot call one, so a method here would silently evaluate as absent
    /// in the template and the branch would never be taken.
    pub is_empty: bool,
}

/// Everything the detail page shows about a stored certificate.
///
/// Note what is absent: nothing here is derived from the private key, and the
/// key is never read. The page reports only whether one is stored.
#[derive(Debug, Serialize)]
pub struct CertDetail {
    pub name:        String,
    pub subject:     NameFields,
    pub issuer:      NameFields,
    pub not_before:  String,
    pub not_after:   String,
    pub days_left:   i64,
    pub expired:     bool,
    pub not_yet_valid: bool,
    pub self_signed: bool,
    pub serial:      String,
    pub sig_alg:     String,
    pub key_type:    String,
    pub sans:        Vec<String>,
    /// The DNS names among `sans`: what a Let's Encrypt replacement asks for.
    pub dns_names:   Vec<String>,
    /// Whether `sans` holds an IP address, which Let's Encrypt is not asked for.
    pub has_ip_names: bool,
    pub fingerprint: String,
    pub chain_len:   usize,
    pub has_key:     bool,
}

/// Read the leaf certificate of a stored PEM chain.
///
/// Parsed in-process rather than by running `openssl`, which is what this
/// replaced. Shelling out made an undeclared external binary a requirement for
/// a certificate to display its own details, and failed silently to empty
/// fields when it was missing — the container image installs
/// `ca-certificates` with `--no-install-recommends`, so it is not safe to
/// assume the binary is there.
pub fn inspect(name: &str, cert_pem: &str, has_key: bool) -> std::result::Result<CertDetail, String> {
    let chain_len = cert_pem.matches("-----BEGIN CERTIFICATE-----").count();

    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
        .map_err(|e| format!("not a PEM certificate: {e}"))?;
    let (_, cert) = X509Certificate::from_der(&pem.contents)
        .map_err(|e| format!("certificate could not be parsed: {e}"))?;

    let validity  = cert.validity();
    let days_left = (validity.not_after.timestamp() - ::time::OffsetDateTime::now_utc().unix_timestamp())
        / 86_400;

    let mut sans = Vec::new();
    let mut dns_names = Vec::new();
    let mut has_ip_names = false;
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for gn in &ext.value.general_names {
            match gn {
                GeneralName::DNSName(n)   => {
                    sans.push((*n).to_string());
                    dns_names.push(n.to_lowercase());
                }
                GeneralName::IPAddress(b) => {
                    sans.push(render_ip(b));
                    has_ip_names = true;
                }
                GeneralName::RFC822Name(n) => sans.push(format!("email:{n}")),
                GeneralName::URI(u)       => sans.push(format!("URI:{u}")),
                _ => {}
            }
        }
    }

    Ok(CertDetail {
        name:          name.to_string(),
        subject:       name_fields(cert.subject()),
        issuer:        name_fields(cert.issuer()),
        not_before:    validity.not_before.to_string(),
        not_after:     validity.not_after.to_string(),
        days_left,
        expired:       !validity.is_valid() && days_left < 0,
        not_yet_valid: !validity.is_valid() && days_left >= 0,
        // Compared as issued-by-itself. A real check would verify the
        // signature against its own key; the name comparison is what an
        // operator is actually asking ("did this come from a CA?") and cannot
        // mislead in the direction that matters — a CA-issued certificate is
        // never reported as self-signed.
        self_signed:   cert.subject() == cert.issuer(),
        serial:        cert.raw_serial_as_string(),
        sig_alg:       algorithm_name(&cert.signature_algorithm.algorithm),
        key_type:      key_description(&cert),
        sans,
        dns_names,
        has_ip_names,
        fingerprint:   fingerprint(&pem.contents),
        chain_len,
        has_key,
    })
}

/// When the leaf certificate of a PEM chain expires, in seconds since the epoch.
pub fn leaf_expiry(cert_pem: &str) -> Option<i64> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).ok()?;
    let (_, cert) = X509Certificate::from_der(&pem.contents).ok()?;
    Some(cert.validity().not_after.timestamp())
}

/// The names a Let's Encrypt certificate replacing this one would be issued
/// for: every DNS name it covers, so no site using it loses a name. Refused
/// when Let's Encrypt cannot cover the same ground, because a replacement
/// that dropped a name would break whatever relied on it.
pub fn letsencrypt_names(d: &CertDetail) -> std::result::Result<Vec<String>, String> {
    let mut names = d.dns_names.clone();
    if names.is_empty()
        && let Some(cn) = d.subject.common_name.as_deref()
        && cn.contains('.') && !cn.contains(' ')
    {
        names.push(cn.to_lowercase());
    }
    names.dedup();
    if names.is_empty() {
        return Err("It names no domain to request a certificate for.".into());
    }
    if let Some(w) = names.iter().find(|n| n.starts_with('*')) {
        return Err(format!(
            "It covers the wildcard {w}, which Let's Encrypt issues only through a DNS-01 \
             challenge, and EasyWAF does not implement that."
        ));
    }
    if d.has_ip_names {
        return Err("It also covers an IP address, which a Let's Encrypt replacement would drop.".into());
    }
    Ok(names)
}

/// Pull the named attributes out of a distinguished name.
fn name_fields(n: &X509Name) -> NameFields {
    let first = |mut it: std::vec::IntoIter<&str>| it.next().map(|s| s.to_string());
    let collect = |vals: Vec<&str>| first(vals.into_iter());

    let mut f = NameFields {
        common_name:         collect(n.iter_common_name().filter_map(|a| a.as_str().ok()).collect()),
        organization:        collect(n.iter_organization().filter_map(|a| a.as_str().ok()).collect()),
        organizational_unit: collect(n.iter_organizational_unit().filter_map(|a| a.as_str().ok()).collect()),
        locality:            collect(n.iter_locality().filter_map(|a| a.as_str().ok()).collect()),
        state:               collect(n.iter_state_or_province().filter_map(|a| a.as_str().ok()).collect()),
        country:             collect(n.iter_country().filter_map(|a| a.as_str().ok()).collect()),
        email:               collect(n.iter_email().filter_map(|a| a.as_str().ok()).collect()),
        is_empty:            false,
    };

    f.is_empty = f.common_name.is_none()
        && f.organization.is_none()
        && f.organizational_unit.is_none()
        && f.locality.is_none()
        && f.state.is_none()
        && f.country.is_none()
        && f.email.is_none();
    f
}

/// Resolve an algorithm OID to its short name, e.g. `sha256WithRSAEncryption`.
///
/// Falls back to the dotted OID when the registry does not know it, which is
/// still more useful than nothing — it can be looked up.
fn algorithm_name(oid: &x509_parser::der_parser::Oid) -> String {
    x509_parser::oid_registry::format_oid(oid, oid_registry())
}

/// Algorithm and size, e.g. "RSA 2048-bit" — the part of a key that is public
/// information and worth seeing.
fn key_description(cert: &X509Certificate) -> String {
    match cert.public_key().parsed() {
        Ok(PublicKey::RSA(k))     => format!("RSA {}-bit", k.key_size()),
        Ok(PublicKey::EC(k))      => format!("EC {}-bit", k.key_size()),
        Ok(PublicKey::DSA(_))     => "DSA".to_string(),
        Ok(PublicKey::GostR3410(_)) | Ok(PublicKey::GostR3410_2012(_)) => "GOST".to_string(),
        Ok(PublicKey::Unknown(_)) | Err(_) => "unknown".to_string(),
    }
}

/// SHA-256 over the DER, colon-separated — the form every other tool prints,
/// so it can be compared by eye against a browser or `openssl`.
fn fingerprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Render a SAN IP address, which arrives as raw bytes.
fn render_ip(bytes: &[u8]) -> String {
    match bytes.len() {
        4  => format!("IP:{}", std::net::Ipv4Addr::from(<[u8; 4]>::try_from(bytes).unwrap())),
        16 => format!("IP:{}", std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap())),
        _  => "IP:<malformed>".to_string(),
    }
}


#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build a certificate carrying every field the detail page shows, so the
    /// test asserts the mapping rather than a hand-pasted fixture that nobody
    /// can regenerate.
    pub(crate) fn sample() -> (String, String) {
        use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "shop.example.com");
        dn.push(DnType::OrganizationName, "Example Ltd");
        dn.push(DnType::OrganizationalUnitName, "Web Operations");
        dn.push(DnType::LocalityName, "Tel Aviv");
        dn.push(DnType::StateOrProvinceName, "Tel Aviv District");
        dn.push(DnType::CountryName, "IL");
        params.distinguished_name = dn;
        params.subject_alt_names = vec![
            SanType::DnsName("shop.example.com".try_into().unwrap()),
            SanType::IpAddress(std::net::IpAddr::from([192, 0, 2, 10])),
        ];

        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn detail_for(sans: Vec<rcgen::SanType>, cn: Option<&str>) -> CertDetail {
        use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        if let Some(cn) = cn {
            dn.push(DnType::CommonName, cn);
        }
        params.distinguished_name = dn;
        params.subject_alt_names = sans;
        let key = KeyPair::generate().unwrap();
        inspect("c", &params.self_signed(&key).unwrap().pem(), true).unwrap()
    }

    #[test]
    fn lets_encrypt_is_asked_for_every_name_the_certificate_covers() {
        use rcgen::SanType::DnsName;
        let d = detail_for(vec![DnsName("WWW.Example.com".try_into().unwrap()),
                                DnsName("example.com".try_into().unwrap())], Some("ignored.example"));
        assert_eq!(letsencrypt_names(&d).unwrap(), ["www.example.com", "example.com"]);

        let cn_only = detail_for(vec![], Some("old.example.com"));
        assert_eq!(letsencrypt_names(&cn_only).unwrap(), ["old.example.com"],
                   "a certificate with no alternative names falls back to its common name");
    }

    #[test]
    fn lets_encrypt_is_not_asked_when_it_cannot_cover_the_same_names() {
        use rcgen::SanType::{DnsName, IpAddress};
        let wild = detail_for(vec![DnsName("*.example.com".try_into().unwrap())], None);
        assert!(letsencrypt_names(&wild).unwrap_err().contains("wildcard"));

        let ip = detail_for(vec![DnsName("example.com".try_into().unwrap()),
                                 IpAddress(std::net::IpAddr::from([192, 0, 2, 1]))], None);
        assert!(letsencrypt_names(&ip).unwrap_err().contains("IP address"));

        let nameless = detail_for(vec![], Some("Example Ltd"));
        assert!(letsencrypt_names(&nameless).is_err());
    }

    #[test]
    fn a_leaf_expiry_is_read_from_the_first_certificate() {
        let (pem, _) = sample();
        let d = inspect("c", &pem, true).unwrap();
        let at = leaf_expiry(&pem).unwrap();
        assert_eq!((at - crate::clock::unix_now()) / 86_400, d.days_left);
        assert!(leaf_expiry("not a certificate").is_none());
    }

    #[test]
    fn reads_every_distinguished_name_field() {
        let (pem, _) = sample();
        let d = inspect("shop", &pem, true).unwrap();

        assert_eq!(d.subject.common_name.as_deref(), Some("shop.example.com"));
        assert_eq!(d.subject.organization.as_deref(), Some("Example Ltd"));
        assert_eq!(d.subject.organizational_unit.as_deref(), Some("Web Operations"));
        assert_eq!(d.subject.locality.as_deref(), Some("Tel Aviv"));
        assert_eq!(d.subject.state.as_deref(), Some("Tel Aviv District"));
        assert_eq!(d.subject.country.as_deref(), Some("IL"));
        assert!(!d.subject.is_empty);
    }

    #[test]
    fn reads_names_dates_and_shape() {
        let (pem, _) = sample();
        let d = inspect("shop", &pem, true).unwrap();

        assert!(d.sans.contains(&"shop.example.com".to_string()));
        assert!(d.sans.contains(&"IP:192.0.2.10".to_string()));
        assert!(d.self_signed, "issued by itself");
        assert!(!d.expired && !d.not_yet_valid);
        assert!(d.days_left > 0);
        assert_eq!(d.chain_len, 1);
        assert!(d.has_key);
        // 32 bytes, colon-separated and upper-case, so it can be compared by
        // eye against a browser or openssl.
        assert_eq!(d.fingerprint.split(':').count(), 32);
        assert_eq!(d.fingerprint, d.fingerprint.to_uppercase());
    }

    #[test]
    fn a_certificate_with_no_subject_reports_it_as_a_serialised_field() {
        // Tera reads the serialised struct and cannot call a method, so
        // is_empty has to survive serialisation as a field with the right
        // value, or the template's "no subject name" branch never fires and
        // the page renders an empty table instead.
        use rcgen::{CertificateParams, DistinguishedName, KeyPair, SanType};

        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new(); // deliberately empty
        params.subject_alt_names =
            vec![SanType::DnsName("only.example.com".try_into().unwrap())];
        let key = KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();

        let d = inspect("bare", &pem, false).unwrap();
        assert!(d.subject.is_empty, "no DN attributes were set");

        let v = serde_json::to_value(&d.subject).unwrap();
        assert_eq!(
            v.get("is_empty").and_then(|b| b.as_bool()),
            Some(true),
            "must serialise as a field Tera can read"
        );
    }

    #[test]
    fn garbage_is_an_error_rather_than_a_panic() {
        assert!(inspect("x", "not a certificate", false).is_err());
        assert!(inspect("x", "", false).is_err());
    }
}
