// =========================================================
// assets.rs — EasyWAF
// Templates and static files, compiled into the binary.
//
// EasyWAF is meant to be one executable. Before this, it
// also needed templates/ and static/ sitting beside it in
// the right working directory, and getting that wrong did
// not fail at startup — it failed on the first page load,
// as a panic or a stack of 404s with no stylesheet.
//
// In a debug build these are read from disk at runtime, so
// editing a template still only needs a restart. A release
// build embeds them, which is what ships.
// =========================================================

use axum::{
    extract::Path,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
};
use rust_embed::Embed;

/// Tera templates. Flat directory, so the embedded name is the file name and
/// matches what `render()` and `{% extends %}` already ask for.
#[derive(Embed)]
#[folder = "templates/"]
pub struct Templates;

/// CSS, JS and icons served under `/static`.
#[derive(Embed)]
#[folder = "static/"]
pub struct Static;

/// Build the Tera instance from the embedded templates.
///
/// Replaces `Tera::new("templates/**/*.html")`, which globbed the working
/// directory. An error here is fatal for the same reason it was before: every
/// page of the GUI is a template, so a broken one is not something to discover
/// per request.
pub fn tera() -> Result<tera::Tera, tera::Error> {
    let mut tera = tera::Tera::default();

    let mut items = Vec::new();
    for name in Templates::iter() {
        let file = match Templates::get(&name) {
            Some(f) => f,
            // Cannot happen: the name came from iter(). Skipped rather than
            // unwrapped so a future change to rust-embed cannot turn it into a
            // panic at startup.
            None => continue,
        };
        match String::from_utf8(file.data.into_owned()) {
            Ok(text) => items.push((name.to_string(), text)),
            Err(_)   => {
                return Err(tera::Error::msg(format!("template {name} is not valid UTF-8")))
            }
        }
    }

    if items.is_empty() {
        return Err(tera::Error::msg(
            "no templates were embedded — the build did not include templates/",
        ));
    }

    tera.add_raw_templates(items)?;

    // Registered here rather than by the caller, so every Tera instance built
    // from this function is complete. The layout every page extends calls
    // version(), so an instance without it renders nothing at all — and the
    // failure is at render time, on a page, not at startup.
    tera.register_function("version", app_version);
    tera.register_filter("utc", UtcTime);

    Ok(tera)
}

// ─── Times ───────────────────────────────────────────────

/// `{{ when | utc }}` — a UTC timestamp as a `<time>` element, which the
/// layout's script rewrites into the viewer's own time zone.
///
/// Everything EasyWAF stores is UTC. Printed as stored, a time reads wrong to
/// anyone elsewhere: somebody reading 09:00 at 12:51 on their own clock has
/// every reason to think the appliance's time is off, and the page should not
/// make them work out an offset to see that it is not.
///
/// Converted in the browser rather than on the server because the browser is
/// the one thing that knows the viewer's zone — the appliance's own zone is
/// often UTC on a server, and would be the wrong answer for an administrator
/// in another country anyway. What is sent stays correct without the script:
/// the text is the UTC value, labelled UTC, and the tooltip keeps it
/// afterwards, so a time on a page can still be matched to a line in a log.
struct UtcTime;

impl tera::Filter for UtcTime {
    fn filter(
        &self,
        value: &tera::Value,
        _args: &std::collections::HashMap<String, tera::Value>,
    ) -> tera::Result<tera::Value> {
        Ok(tera::Value::String(time_element(value.as_str().unwrap_or_default())))
    }

    /// The element is built from parsed digits, and anything that did not
    /// parse is escaped before it is returned — so the output is safe to
    /// insert without escaping it a second time, which would print the tags.
    fn is_safe(&self) -> bool {
        true
    }
}

/// Build the element. Accepts what EasyWAF writes: SQLite's
/// `YYYY-MM-DD HH:MM:SS`, the hour keys `YYYY-MM-DD HH:MM`, and RFC 3339.
/// Seconds are shown only when the value had them, so an hour stays an hour.
pub(crate) fn time_element(raw: &str) -> String {
    use crate::clock::{self, SQL, SQL_MINUTE};

    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    let parsed = clock::parse_rfc3339(raw)
        .map(|t| (t, true))
        .or_else(|| clock::parse_utc(raw, SQL).map(|t| (t, true)))
        .or_else(|| clock::parse_utc(raw, SQL_MINUTE).map(|t| (t, false)));

    let Some((t, seconds)) = parsed else {
        // Not a time this knows. Shown as it was, escaped, rather than dropped:
        // a value nobody can read is better than one that silently vanished.
        return tera::escape_html(raw);
    };
    let shown = clock::format(t, if seconds { SQL } else { SQL_MINUTE });
    format!(
        r#"<time class="ts" datetime="{}"{} title="{shown} UTC">{shown} UTC</time>"#,
        clock::format(t, clock::ISO),
        if seconds { r#" data-s="1""# } else { "" },
    )
}

/// Tera function returning the crate version, usable as `{{ version() }}` in
/// any template.
///
/// Read from the binary, so the version a page shows cannot differ from the
/// one running: a version written into a template has to be bumped with
/// Cargo.toml, and drifts.
fn app_version(_args: &std::collections::HashMap<String, tera::Value>) -> tera::Result<tera::Value> {
    Ok(tera::Value::String(env!("CARGO_PKG_VERSION").to_string()))
}

/// GET /static/{*path} — serve an embedded asset.
///
/// Everything the interface's pages load comes from here, including the
/// libraries under `vendor/`: it depends on no other host.
pub async fn serve_static(Path(path): Path<String>) -> Response {
    // A path that climbs out cannot reach anything — the embedded set is a
    // fixed list of names, not a directory — but it is rejected rather than
    // looked up, so the intent is refused rather than merely failing.
    if path.contains("..") {
        return StatusCode::NOT_FOUND.into_response();
    }

    // The libraries under vendor/ are fixed releases that only change with the
    // binary, so a browser may keep them for a day without asking; a megabyte
    // re-sent on every page would be the alternative. EasyWAF's own files are
    // revalidated each time, so a changed stylesheet is never served stale.
    let cache = if path.starts_with("vendor/") { "public, max-age=86400" } else { "no-cache" };

    match Static::get(&path) {
        Some(file) => (
            [
                (header::CONTENT_TYPE, file.metadata.mimetype().to_string()),
                (header::CACHE_CONTROL, cache.to_string()),
            ],
            file.data.into_owned(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interface_loads_nothing_from_another_host() {
        // An appliance with no internet access must still have a working
        // interface, and no outside host may be able to change what runs in an
        // administrator's browser. A link the reader may click is fine; a
        // script, stylesheet, font or image fetched to render the page is not.
        for name in Templates::iter() {
            let text = String::from_utf8(Templates::get(&name).unwrap().data.into_owned()).unwrap();
            for tag in ["<script", "<link", "<img", "<iframe"] {
                for (at, _) in text.match_indices(tag) {
                    let end = text[at..].find('>').map_or(text.len(), |e| at + e);
                    let element = &text[at..end];
                    assert!(
                        !element.contains("http://") && !element.contains("https://") && !element.contains("\"//"),
                        "{name} loads something from another host: {element}"
                    );
                }
            }
        }
        // And what they do load is in the binary.
        for needed in ["vendor/bootstrap/css/bootstrap.min.css", "vendor/jquery/jquery-3.6.0.min.js",
                       "vendor/font-awesome/fonts/fontawesome-webfont.woff2", "vendor/chartjs/chart.umd.min.js",
                       "vendor/datatables/jquery.dataTables.min.js", "vendor/metismenu/metisMenu.min.js",
                       "vendor/fonts/fonts.css", "vendor/fonts/inter-latin.woff2"] {
            assert!(Static::get(needed).is_some(), "{needed} is not embedded");
        }
    }

    #[test]
    fn every_template_is_embedded_and_compiles() {
        // Tera parses on add, so this also catches a template with broken
        // syntax — which otherwise surfaces as a panic at startup.
        let tera = tera().expect("templates should build");
        let names: Vec<_> = tera.get_template_names().collect();

        assert!(names.len() >= 20, "expected the full template set, got {}", names.len());
        for required in ["layout_default.html", "settings.html", "policy_rule_sets.html"] {
            assert!(names.contains(&required), "{required} is missing from the binary");
        }
    }

    #[test]
    fn the_static_assets_are_embedded_with_types() {
        for (name, expected) in [
            ("css/easywaf.css", "text/css"),
            ("js/easywaf.js",   "javascript"),
            ("favicon.svg",     "image/svg+xml"),
        ] {
            let file = Static::get(name).unwrap_or_else(|| panic!("{name} is not embedded"));
            let mime = file.metadata.mimetype();
            assert!(
                mime.contains(expected),
                "{name} served as {mime}, which does not look like {expected}"
            );
            assert!(!file.data.is_empty(), "{name} is empty");
        }
    }

    #[test]
    fn the_traffic_table_renders_every_verdict_state() {
        // Including detection = null, which is every row written before the
        // column existed. Tera resolves a missing field at render time, so a
        // mistake here is not a compile error — it is a 500 on the page an
        // operator opens when something is going wrong.
        let tera = tera().expect("templates should build");
        let mut ctx = tera::Context::new();

        let event = |path: &str, blocked: bool, detection: Option<&str>,
                     listed: Option<&str>| {
            serde_json::json!({
                "id": 1, "timestamp": "2026-09-07 12:00:00", "site_name": "s",
                "client_ip": "1.2.3.4", "method": "GET", "host": "h", "path": path,
                "status_code": 200, "response_ms": 4, "blocked": blocked,
                "block_reason": null, "waf_score": 9, "country": null,
                "detection": detection,
                // Whether this client is already on a list. A row that is
                // shows a badge; one that is not offers to put it on one.
                "listed": listed,
                // The site's policy, which the list and exclusion buttons
                // act on and whose reach they state.
                "policy": "websites", "policy_sites": 3,
                // One rule already excluded for this client and one not, so
                // both the marker and the offer to exclude are rendered.
                "matched_rules": [
                    {"id": 913015, "name": "Scanner probe", "score": 4, "excluded": false},
                    {"id": 942100, "name": "SQLi union",    "score": 5, "excluded": true},
                ],
            })
        };

        ctx.insert("events", &vec![
            event("/pre-0.6.11", false, None, None),          // the upgrade case
            event("/clean",      false, None, None),
            event("/observed",   false, Some("observed"), None),
            event("/would",      false, Some("would_block"), None),
            event("/wouldch",    false, Some("would_challenge"), None),
            event("/blocked",    true,  None, None),
            // Both list states, so the badges are rendered rather than only
            // the branch that offers to add one.
            event("/on-block",   false, None, Some("block")),
            event("/on-allow",   false, None, Some("allow")),
            // A site with no policy: no lists, nothing to exclude, so neither
            // offer may be rendered for it.
            {
                let mut e = event("/no-policy", false, None, None);
                e["policy"] = serde_json::Value::Null;
                e["policy_sites"] = serde_json::json!(0);
                e
            },
        ]);
        ctx.insert("stats", &serde_json::json!({
            "total": 6, "blocked": 1, "allowed": 5, "avg_response": 4 }));
        ctx.insert("sites",   &Vec::<String>::new());
        // Chart data too, so the chart block is rendered rather than skipped —
        // it reads fields off each bucket, and a missing one is a render-time
        // failure, not a compile-time one.
        ctx.insert("chart", &vec![
            serde_json::json!({ "hour": "2026-09-08 10:00", "total": 9, "blocked": 2, "detected": 3 }),
            serde_json::json!({ "hour": "2026-09-08 11:00", "total": 4, "blocked": 0, "detected": 0 }),
        ]);
        ctx.insert("username",    "t");
        ctx.insert("title",       "Traffic");
        ctx.insert("url",         "/traffic");
        ctx.insert("sel_site",    "");
        ctx.insert("sel_blocked", "");
        ctx.insert("sel_hours",   &24);
        ctx.insert("sel_hour",    "");
        ctx.insert("result",      "success");
        ctx.insert("msg",         "Rule excluded.");

        let html = tera.render("traffic.html", &ctx)
            .unwrap_or_else(|e| panic!("traffic.html failed to render: {e:#?}"));

        assert!(html.contains("WOULD BLOCK"),   "a would-block row lost its verdict");
        // Deliberately not the word "detected": it reads as "DetectionOnly", so
        // an enforcing policy showing it would look as if it had stopped
        // enforcing.
        assert!(html.contains("SCORED"),        "an observed row lost its verdict");
        assert!(!html.contains("DETECTED"),
                "the ambiguous label is back — it reads as DetectionOnly");
        assert!(html.contains("BLOCKED"),       "a blocked row lost its verdict");
        assert!(html.contains("PASS"),          "a clean row lost its verdict");
        // A client already on a list says so; one that is not is offered both
        // ways. Asserted because a row that renders but shows neither would
        // pass every check above while the feature was invisible.
        assert!(html.contains("refused before any rule runs, on every site using it"),
                "a blocklisted client lost its badge");
        assert!(html.contains("skips the WAF, the country rules and the challenge, on every site using it"),
                "an allowlisted client lost its badge");
        assert!(html.contains("/iplists/add"),
                "an unlisted client is not offered block or allow");

        // The chart's three series must all reach the page, or an hour of
        // detected traffic is drawn as ordinary traffic.
        for series in ["'Allowed'", "'Detected'", "'Blocked'"] {
            assert!(html.contains(series), "the chart is missing its {series} series");
        }
        // The fix has to be reachable from the row that showed the problem,
        // and a rule already excluded must say so instead of offering again.
        assert!(html.contains("exclude for this IP"),
                "no way to exclude a rule from the row that matched it");
        assert!(html.contains("excluded for this IP"),
                "an already-excluded rule is not marked as such");
        assert!(html.contains("/exclusions/from-traffic"),
                "the exclude button posts nowhere");
    }

    #[test]
    fn a_site_with_no_policy_is_reported_as_uninspected() {
        // The one state in which EasyWAF inspects nothing: both modules return
        // Pass before looking at the request. It showed only as a muted "None"
        // in the sites list, which reads as a neutral absence. These assertions
        // exist so it cannot quietly become one again.
        let tera = tera().expect("templates should build");

        // Dashboard: names the sites, and says nothing when there are none.
        let mut ctx = tera::Context::new();
        for (k, v) in [("username", "t"), ("title", "Dashboard"), ("url", "/")] {
            ctx.insert(k, v);
        }
        for k in ["sites_number", "certs_number", "policy_number"] { ctx.insert(k, &0); }
        ctx.insert("traffic", &serde_json::json!({
            "total": 0, "passed": 0, "challenged": 0, "blocked": 0,
            "detected": 0, "would_block": 0 }));
        ctx.insert("site_traffic", &Vec::<String>::new());
        ctx.insert("chart", &Vec::<String>::new());

        ctx.insert("unprotected_sites", &vec!["docs.example", "repo.example"]);
        let html = tera.render("dashboard.html", &ctx).expect("dashboard renders");
        assert!(html.contains("no inspection at all"), "the warning is missing");
        assert!(html.contains("docs.example") && html.contains("repo.example"),
                "the warning does not name the sites");

        ctx.insert("unprotected_sites", &Vec::<String>::new());
        let clean = tera.render("dashboard.html", &ctx).expect("dashboard renders");
        assert!(!clean.contains("no inspection at all"),
                "the warning shows when every site has a policy");

        // Site settings: the same fact, next to the control that causes it.
        let mut sctx = tera::Context::new();
        for (k, v) in [("username", "t"), ("title", "Site"), ("url", "/sites"),
                       ("result", ""), ("msg", ""),
                       ("http_ports", "80"), ("https_ports", "")] {
            sctx.insert(k, v);
        }
        sctx.insert("policies", &Vec::<String>::new());
        sctx.insert("certs",    &Vec::<String>::new());
        sctx.insert("exclusion_count", &0);
        sctx.insert("rate_limit", &serde_json::json!({
            "mode": "DetectionOnly", "requests": 1200, "window": 300, "action": "challenge" }));
        let site = |pid: Option<i64>| serde_json::json!({
            "id": 1, "name": "s", "server_name": "s.example", "aliases": "",
            "target": "http://a",
            // One backend, in rotation: the shape almost every site has.
            "upstreams": [{ "id": 1, "url": "http://a", "weight": 1,
                            "enabled": true, "failures": 0, "out_for": null }],
            "enabled": true, "listen_port": 80, "tls_port": null, "cert_id": null,
            "tls_redirect": false, "waf_policy_id": pid, "hsts": false,
            "x_frame": false, "x_frame_value": "SAMEORIGIN",
            "x_content_type": false, "xss_protection": false, "affinity": false });

        sctx.insert("site", &site(None));
        let none = tera.render("site_settings.html", &sctx).expect("site settings render");
        assert!(none.contains("This site is not inspected"), "no warning without a policy");

        // The rate limit shows what is saved, and the page offers to preview it.
        for (what, why) in [
            (r#"value="DetectionOnly" selected"#, "the limit's mode is not the one saved"),
            (r#"value="1200""#,                   "the limit's number is not the one saved"),
            (r#"value="300" selected"#,           "the limit's window is not the one saved"),
            (r#"value="challenge" selected"#,     "the limit's action is not the one saved"),
            (r#"id="rate-preview""#,              "the settings page offers no preview"),
            ("/sites/s/rate-preview",             "the preview asks for another site's traffic"),
        ] {
            assert!(none.contains(what), "{why}");
        }

        // ── The pool, and the states a backend can be in ──
        //
        // A backend silently out of the rotation is the thing an operator has
        // no other way to learn, so every state is rendered here: the page is
        // where it has to be legible.
        let mut pool = sctx.clone();
        let mut many = site(Some(3));
        many["upstreams"] = serde_json::json!([
            { "id": 1, "url": "http://a:3000", "weight": 3, "enabled": true,
              "failures": 0, "out_for": null },
            { "id": 2, "url": "http://b:3000", "weight": 1, "enabled": true,
              "failures": 2, "out_for": null },
            { "id": 3, "url": "http://c:3000", "weight": 1, "enabled": true,
              "failures": 3, "out_for": 24 },
            { "id": 4, "url": "http://d:3000", "weight": 1, "enabled": false,
              "failures": 0, "out_for": null },
        ]);
        pool.insert("site", &many);
        let html = tera.render("site_settings.html", &pool).expect("pool render");
        for (what, why) in [
            ("in rotation",       "a healthy backend is not said to be in rotation"),
            ("failing",           "a backend with failures against it looks healthy"),
            ("2 in a row",        "the failures counted against a backend are not shown"),
            ("out</span>",        "an ejected backend is not marked"),
            ("tried again in 24s", "an ejected backend does not say when it is tried again"),
            ("switched off",      "a backend switched off looks like one in rotation"),
            ("b:3000",            "a backend is missing from the field"),
        ] {
            assert!(html.contains(what), "{why}");
        }
        // The state sits beside the field, not in a panel repeating its URLs
        // and weights: one place is about backends, and it is the one you edit.
        assert!(!html.contains("<th>Weight</th>"),
                "the pool is listed twice, in the field and in a table");

        // The field is the pool, on both pages and in the same words: every
        // backend on its own line, its weight when it is not 1, and `off` when
        // it is parked. A page that showed only the first would make the rest
        // disappear the moment somebody saved it.
        //
        // Matched on the part of each line that survives escaping — Tera turns
        // the slashes of a URL into entities, which the browser turns back.
        for line in ["a:3000 3", "b:3000", "c:3000", "d:3000 off"] {
            assert!(html.contains(line), "the field does not carry {line}");
        }
        assert!(html.contains(r#"name="target""#),
                "a site with a pool has no upstream field");
        assert!(none.contains(r#"name="target""#),
                "a site with one backend lost its upstream field");

        // The same fields, from the same file, on the page that creates one.
        let mut fresh = tera::Context::new();
        for (k, v) in [("username", "t"), ("title", "New site"), ("url", "/sites"),
                       ("result", ""), ("msg", "")] {
            fresh.insert(k, v);
        }
        fresh.insert("policies", &Vec::<String>::new());
        fresh.insert("certs",    &Vec::<String>::new());
        fresh.insert("rate_limit", &serde_json::json!({
            "mode": "Off", "requests": 600, "window": 60, "action": "block" }));
        let create = tera.render("site_create.html", &fresh)
            .unwrap_or_else(|e| panic!("site_create.html failed to render: {e:#?}"));
        for (what, why) in [
            (r#"name="target""#,   "no upstream field when creating a site"),
            (r#"name="affinity""#, "session affinity cannot be set when creating a site"),
            (r#"name="aliases""#,  "no aliases field when creating a site"),
            ("weight",             "the create page does not mention weights"),
            (r#"value="Off" selected"#, "a new site's rate limit is not off"),
        ] {
            assert!(create.contains(what), "{why}");
        }
        assert!(!create.contains(r#"id="rate-preview""#),
                "a site that does not exist yet is offered a preview of its traffic");
        assert!(!create.contains("IN ROTATION"),
                "a site that does not exist yet is reporting rotation state");

        sctx.insert("site", &site(Some(3)));
        let with = tera.render("site_settings.html", &sctx).expect("site settings render");
        assert!(!with.contains("This site is not inspected"),
                "the warning shows on a site that does have a policy");
    }

    #[test]
    fn the_ip_lists_page_renders_every_published_list_state() {
        // Every state a published list can be in, because each is a different
        // branch of the template and Tera only finds a missing field when that
        // branch is rendered — on the page an operator opens to find out why an
        // address was refused.
        let tera = tera().expect("templates should build");
        let mut ctx = tera::Context::new();
        for (k, v) in [("username", "t"), ("title", "IP Lists"), ("url", "/iplists"),
                       ("search", ""), ("result", ""), ("msg", ""),
                       ("feeds_error", ""), ("feeds_fetched", "2026-09-16 06:00"),
                       ("feeds_fetch_error", "channel unreachable"),
                       ("sel_policy", "websites"),
                       ("reach", "every site using websites (2 sites)")] {
            ctx.insert(k, v);
        }
        ctx.insert("policies", &vec!["nextcloud", "websites"]);
        ctx.insert("sites", &vec!["a.example", "b.example"]);
        ctx.insert("show_picker", &true);
        ctx.insert("back", "");
        ctx.insert("entries", &Vec::<String>::new());
        ctx.insert("allowed", &0);
        ctx.insert("blocked", &0);
        ctx.insert("feeds_check", &true);

        let feed = |id: &str, enabled: bool, response: &str, error: Option<&str>,
                    offered: bool, unreadable: usize| {
            serde_json::json!({
                "id": id, "name": format!("{id} name"), "description": "what it covers",
                "licence": "CC0", "attribution": "Someone", "version": "2026091601",
                "entries": 1432, "enabled": enabled, "response": response,
                "overrides": 2, "all_choice": null, "from_all": false,
                "ranges": 1400, "unreadable": unreadable, "error": error,
                "offered": offered,
            })
        };
        ctx.insert("feeds", &vec![
            feed("off-list",       false, "challenge", None, true, 0),
            feed("block-list",     true,  "block",     None, true, 0),
            feed("challenge-list", true,  "challenge", None, true, 3),
            feed("broken-list",    true,  "block",     Some("its file does not match the signed manifest"), true, 0),
            feed("gone-list",      true,  "challenge", Some("the channel no longer publishes this list"), false, 0),
        ]);

        let html = tera.render("iplists.html", &ctx)
            .unwrap_or_else(|e| panic!("iplists.html failed to render: {e:#?}"));

        // ── The All policies view ───────────────────────
        //
        // It lists every policy's entries, not only the ones that belong to
        // every policy: an address refused without saying where is the
        // question this page exists to answer.
        let mut all = ctx.clone();
        all.insert("scope", "all");
        all.insert("sel_policy", "");
        all.insert("reach", "every policy, old and new (2 sites have one)");
        all.insert("entries", &vec![
            serde_json::json!({
                "id": 1, "ip": "198.51.100.0/24", "list_type": "block",
                "reason": "no honest traffic", "added_by": "admin",
                "created_at": "2026-09-20 09:00", "policy_name": null }),
            serde_json::json!({
                "id": 2, "ip": "203.0.113.9", "list_type": "block",
                "reason": "scanner", "added_by": "admin",
                "created_at": "2026-09-20 09:01", "policy_name": "websites" }),
        ]);
        let html_all = tera.render("iplists.html", &all)
            .unwrap_or_else(|e| panic!("the All policies view failed to render: {e:#?}"));
        for (what, why) in [
            ("all policies",        "an every-policy entry is not marked as one"),
            ("?policy=websites",    "an entry does not say which policy's list it is on"),
            ("every policy's counted", "the count does not say how wide it is"),
            ("scope=all",           "a removal here would land on another page"),
            ("for this list",       "a list some policies overrule says nothing"),
        ] {
            assert!(html_all.contains(what), "{why}");
        }
        // And the per-policy view keeps its narrower shape.
        assert!(!html.contains("all policies"), "a policy's own view claims entries it does not own");
        for label in ["OFF", "BLOCK", "CHALLENGE", "NOT LOADED"] {
            assert!(html.contains(label), "the {label} state is not shown");
        }
        assert!(html.contains("does not match the signed manifest"),
                "a list that failed to load does not say why");
        assert!(html.contains("No longer published"), "a withdrawn list is not flagged");
        assert!(html.contains("3 unreadable"), "unreadable lines are not counted");
        assert!(html.contains("The last update failed"), "a failed update is not shown");
        assert!(html.contains("Update now"), "no way to fetch the lists on demand");
        assert!(html.contains("every site using websites (2 sites)"),
                "the page does not say which sites the policy's lists reach");

        // And with nothing mirrored yet, which is every new installation.
        ctx.insert("feeds", &Vec::<String>::new());
        ctx.insert("feeds_error", "nothing has been fetched from the channel yet");
        ctx.insert("feeds_check", &false);
        let html = tera.render("iplists.html", &ctx).expect("renders with no lists");
        assert!(html.contains("nothing has been fetched"), "the empty state does not say why");
        assert!(html.contains("turned off under"), "a disabled channel check is not explained");

        // And an installation with no policy yet, where there is nothing a
        // list could belong to.
        ctx.insert("sel_policy", "");
        ctx.insert("policies", &Vec::<String>::new());
        let html = tera.render("iplists.html", &ctx).expect("renders with no policies");
        assert!(html.contains("Create a policy"), "no way forward with no policies");
        assert!(!html.contains("Published Lists"), "lists shown with no policy to own them");
    }

    #[test]
    fn creating_a_policy_offers_everything_a_policy_holds() {
        // A policy holds rules, country rules, IP lists, published lists and
        // exclusions, and the create page offers all of them: set up on four
        // more pages afterwards, the parts nobody remembered would never get
        // set.
        let tera = tera().expect("templates should build");
        let mut ctx = tera::Context::new();
        for (k, v) in [("username", "t"), ("title", "Create Policy"), ("url", "/policy"),
                       ("check_error", ""), ("checked", "2026-09-18 06:00"),
                       ("lists_error", ""), ("lists_fetched", "2026-09-18 06:00"),
                       ("lists_fetch_error", "")] {
            ctx.insert(k, v);
        }
        ctx.insert("catalog", &Vec::<String>::new());
        ctx.insert("total_available", &0);
        ctx.insert("policies", &vec![serde_json::json!({
            "id": 1, "name": "websites", "rule_engine": "On", "score_threshold": 10,
            "challenge_threshold": 0, "geoip_mode": "off", "geoip_countries": "",
            "rule_count": 99, "enabled_count": 99 })]);
        let list = |id: &str, ranges: usize, unreadable: usize, error: Option<&str>| {
            serde_json::json!({
                "id": id, "name": format!("{id} list"), "description": "Relays.",
                "licence": "CC0", "attribution": "The Tor Project", "version": "2026091801",
                "entries": 1349, "enabled": false, "response": "challenge",
                "ranges": ranges, "unreadable": unreadable, "error": error, "offered": true })
        };
        // Loaded, loaded with lines it could not read, and not loaded at all —
        // a list chosen here must not look ready when it is not.
        ctx.insert("lists", &vec![
            list("tor-exits", 1342, 0, None),
            list("et-compromised", 588, 3, None),
            list("spamhaus-drop", 0, 0, Some("its file does not match the signed manifest")),
        ]);

        let html = tera.render("policy_create.html", &ctx)
            .unwrap_or_else(|e| panic!("policy_create.html failed to render: {e:#?}"));
        for (field, what) in [
            ("copy_from",        "no way to start from an existing policy"),
            ("geoip_mode",       "country rules are not offered"),
            ("geoip_countries",  "no country list"),
            ("ip_block",         "no block list"),
            ("ip_allow",         "no allow list"),
            ("list:tor-exits",   "published lists are not offered"),
        ] {
            assert!(html.contains(field), "{what}");
        }
        // A heading is a set and the rules under it are copies, so taking every
        // rule of a set has to become the set — in the script, which sends the
        // set id rather than the rules, and on the page, which says so.
        assert!(html.contains("the heading ticks itself"),
                "the page does not say a full set ticks its heading");
        for (js, what) in [
            ("ticked.length === all.length",
             "a heading no longer follows the rules under it"),
            ("master.indeterminate = ticked.length > 0",
             "a set that is partly taken looks the same as one nobody touched"),
        ] {
            assert!(html.contains(js), "{what}");
        }
        assert!(html.contains("websites"), "an existing policy is not offered to copy");
        assert!(html.contains("tor-exits list"), "the published list is not named");
        for (what, why) in [
            ("1342 ranges ready", "a loaded list does not say it is ready"),
            ("not loaded",        "a list that failed to load looks the same as a loaded one"),
            ("does not match the signed manifest", "the reason a list is not loaded is hidden"),
            ("3 unreadable lines", "unreadable lines are not counted"),
            ("2026091801",        "the list version is not shown"),
            ("channel updated",   "the channel's own status is missing"),
        ] {
            assert!(html.contains(what), "{why}");
        }

        // With nothing published and no policies yet — a first installation.
        ctx.insert("lists", &Vec::<String>::new());
        ctx.insert("policies", &Vec::<String>::new());
        ctx.insert("lists_error", "nothing has been fetched from the channel yet");
        let first = tera.render("policy_create.html", &ctx).expect("renders");
        // The shared script mentions the form by id and finds nothing, which is
        // the point: there is no policy here yet to switch a rule off in, so
        // neither the form nor a button that posts it is on the page.
        assert!(!html.contains(r#"id="ruleStateForm""#) && !html.contains(r#"form="ruleStateForm""#),
                "the create page offers to change rules in a policy that does not exist yet");
        assert!(first.contains("nothing has been fetched"), "the empty state does not say why");
        assert!(!first.contains("copy_from"), "offers to copy when there is nothing to copy");
    }

    #[test]
    fn a_policys_own_page_shows_everything_it_holds() {
        // Rules, country rules, IP lists and exclusions all belong to the
        // policy, so editing one should not mean four pages. Every tab is
        // rendered here: a field missing from one of them is a 500 on the page
        // an operator opens to change what their sites enforce.
        let tera = tera().expect("templates should build");
        let mut ctx = tera::Context::new();
        for (k, v) in [("username", "t"), ("title", "Policy Settings"), ("url", "/policy"),
                       ("result", ""), ("msg", ""), ("back", "/policy/websites/edit"),
                       ("sel_policy", "websites"), ("search", ""),
                       ("reach", "every site using websites (2 sites)"),
                       ("tab", "iplists"),
                       ("back_iplists", "/policy/websites/edit?tab=iplists"),
                       ("back_exclusions", "/policy/websites/edit?tab=exclusions"),
                       ("check_error", ""), ("checked", "2026-09-18 06:00"),
                       ("feeds_error", ""), ("feeds_fetched", "2026-09-18 06:00"),
                       ("feeds_fetch_error", "")] {
            ctx.insert(k, v);
        }
        ctx.insert("policy", &serde_json::json!({
            "id": 1, "name": "websites", "rule_engine": "On", "score_threshold": 10,
            "challenge_threshold": 5, "geoip_mode": "block", "geoip_countries": "CN,RU",
            "rule_count": 99, "enabled_count": 98 }));
        ctx.insert("show_picker", &false);
        // A country rule is already in force for every policy, which this
        // page has to say before somebody sets one that looks like the whole
        // story.
        ctx.insert("all_geoip_mode", "block");
        ctx.insert("all_geoip_countries", "KP");
        ctx.insert("policies", &Vec::<String>::new());
        // Two sets the policy stands in a different relation to: one it holds
        // half of as loose rules, one it holds as an installed set.
        ctx.insert("catalog", &vec![serde_json::json!({
            "title": "OWASP CRS: Scanners", "code": "913", "key": "913-scanners", "set_id": "owasp-scanners",
            "tier": "basic", "total": 2, "added_count": 0, "set_added": false,
            "source": "OWASP CRS", "short_title": "Scanners", "source_first": true,
            "source_last": false, "source_sets": 2, "source_rules": 3,
            "rules": [
                // In the policy and switched off, which is not the same as in
                // the policy: it applies to nothing, so it is not ticked.
                {"external_id": 913001, "name": "Scanner probe", "description": "",
                 "zone": "ANY", "pattern": "x", "score": 5, "action": "score",
                 "added": false, "off": true},
                {"external_id": 913002, "name": "Another probe", "description": "",
                 "zone": "ANY", "pattern": "y", "score": 5, "action": "score",
                 "added": false, "off": false},
            ]}), serde_json::json!({
            "title": "OWASP CRS: SQL Injection", "code": "942", "key": "942-sqli", "set_id": "owasp-sqli",
            "tier": "basic", "total": 1, "added_count": 1, "set_added": true,
            "source": "OWASP CRS", "short_title": "SQL Injection", "source_first": false,
            "source_last": true, "source_sets": 2, "source_rules": 3,
            "rules": [
                {"external_id": 942001, "name": "Union select", "description": "",
                 "zone": "ARGS", "pattern": "z", "score": 5, "action": "block",
                 "added": true, "off": false},
            ]})]);
        ctx.insert("total_available", &100);
        ctx.insert("rule_count", &99);
        ctx.insert("enabled_count", &98);
        ctx.insert("sites", &vec!["a.example", "b.example"]);
        ctx.insert("entries", &vec![serde_json::json!({
            "id": 7, "ip": "203.0.113.9", "list_type": "block", "reason": "scanner",
            "added_by": "admin", "created_at": "2026-09-18 09:00" })]);
        ctx.insert("allowed", &0);
        ctx.insert("blocked", &1);
        // An address blocked for every policy, which reaches this one and is
        // changed elsewhere.
        ctx.insert("shared", &vec![serde_json::json!({
            "id": 9, "ip": "198.51.100.0/24", "list_type": "block",
            "reason": "no honest traffic", "added_by": "admin",
            "created_at": "2026-09-19 09:00" })]);
        ctx.insert("feeds", &vec![serde_json::json!({
            "id": "tor-exits", "name": "Tor exit nodes", "description": "Relays.",
            "licence": "CC0", "attribution": "The Tor Project", "version": "1",
            "entries": 1349, "enabled": true, "response": "challenge",
            "ranges": 693, "unreadable": 0, "error": null, "offered": true })]);
        ctx.insert("feeds_check", &true);
        ctx.insert("exclusions", &vec![serde_json::json!({
            "id": 3, "policy_name": "websites", "rule_label": "SQLi union",
            "external_id": 942100, "path_prefix": "/dav", "client_cidr": "",
            "note": "WebDAV", "created_at": "2026-09-18 09:00" })]);
        ctx.insert("candidates", &vec![serde_json::json!({
            "value": "e:913015", "label": "913015 — Scanner probe", "set": "owasp-scanners" })]);

        ctx.insert("values", &vec![serde_json::json!({
            "name": "allowed_methods", "label": "Allowed methods", "help": "Methods a request may use.",
            "value": "GET HEAD POST OPTIONS PROPFIND", "changed": true })]);
        ctx.insert("values_read_by", &6);
        let html = tera.render("policy_settings.html", &ctx)
            .unwrap_or_else(|e| panic!("policy_settings.html failed to render: {e:#?}"));

        for (what, why) in [
            ("tab-rules",       "no rules tab"),
            ("tab-countries",   "no countries tab"),
            ("tab-request",     "no request policy tab"),
            ("value_allowed_methods", "a list cannot be edited here"),
            ("<code>%{allowed_methods}</code>", "a list's name is not shown as a rule names it"),
            ("tab-iplists",     "no IP lists tab"),
            ("tab-exclusions",  "no exclusions tab"),
            ("geoip_countries", "country rules cannot be edited here"),
            ("203.0.113.9",     "the policy's IP entries are not shown"),
            ("Tor exit nodes",  "the policy's published lists are not shown"),
            ("SQLi union",      "the policy's exclusions are not shown"),
            ("Exclude this rule", "an exclusion cannot be added here"),
            ("/policy/websites/setup", "rules cannot be added here"),
            // A rule already installed is shown as such, and is not a choice:
            // offering it again is how "nothing was added" happens.
            ("in this policy",         "a rule the policy holds is not marked"),
            ("cat-held",               "a held rule is offered as a selection"),
            ("already here",           "the heading does not say how many are installed"),
            ("installed as a set",     "a set the policy holds is not said to be installed"),
            // Two scopes now, and a page that shows only one of them reads as
            // the whole rule.
            ("Already in force here",  "the every-policy country rule is not shown"),
            ("Also in force here",     "what reaches this policy from every policy is not shown"),
            // One rule of a set is often the one rule that is wrong here, so
            // the tick beside it is two-way: unticking switches that rule off
            // and it stays off through later updates of its set.
            ("untick to switch it off", "a rule the policy holds cannot be unticked"),
            (r#"name="off_ids""#,      "unticked rules have nowhere to be submitted"),
            ("tick to switch it back on", "a rule already off cannot be switched back on"),
            (r#"data-off="1""#,        "a rule that is off is not marked as still being here"),
            ("in this policy, off",    "a rule switched off is not said to be in the policy"),
            // Deleting it outright is a different act with a different
            // consequence, so it is asked for separately.
            ("remove:942001",          "a rule in the policy cannot be deleted from here"),
            ("/rules/state",           "the delete button has nowhere to post"),
            (r#"form="ruleStateForm""#, "the button would post the selection form it sits in"),
            // Tera escapes "/" in an attribute, so this is matched on the part
            // that survives escaping; the browser decodes it before posting.
            ("websites&#x2F;edit",     "a form does not return to this page"),
        ] {
            assert!(html.contains(what), "{why}");
        }
        assert!(!html.contains("remove:913002"),
                "a rule the policy does not hold is offered for removal");
        // A held rule that cannot be unticked is the whole of the original
        // complaint, so the disabled attribute must not come back with it.
        assert!(!html.contains(r#"class="cat-held" data-cat="942" data-id="942001" checked disabled"#),
                "a held rule is rendered disabled again");

        // The state form is declared beside the selection form. Nested forms do
        // not survive parsing, so the buttons would lose the action they name.
        let state_at = html.find("id=\"ruleStateForm\"").expect("no state form");
        let select_at = html.find("id=\"policyForm\"").expect("no selection form");
        assert!(state_at < select_at, "the state form is inside the selection form");

        // Every category has a heading checkbox, the installed set included:
        // unticking one of its rules is exactly when that heading has to stop
        // claiming the whole set, and a heading nobody can untick cannot.
        assert_eq!(html.matches("class=\"cat-master\"").count(), 2,
                   "a category is missing its heading checkbox");
        assert!(!html.contains("checked disabled\n                       title=\"This set"),
                "an installed set's heading is frozen again");

        // Both sets come from one source, so they sit in one group with one
        // box over them, and each heading drops the prefix the group carries.
        assert_eq!(html.matches("class=\"panel panel-default src-group\"").count(), 1,
                   "two sets from one source are not in one group");
        assert_eq!(html.matches("class=\"src-master\"").count(), 1,
                   "the source group has no box of its own");
        assert!(html.contains("2 sets</span>"), "the group does not say how many sets it holds");
        assert!(!html.contains("OWASP CRS: Scanners\n"), "a set heading repeats its source");
        // A set is told apart by its file name, not its code: a paranoia-level-2
        // set shares its base set's code, and keyed by code, ticking one ticked
        // both — which is how Basic sets came to clear seven of its eight.
        assert!(html.contains("data-cat=\"913-scanners\"") && !html.contains("data-cat=\"913\""),
                "the picker keys sets by their code again");

        // The panels are the shared ones: on a policy's page they come without
        // the selector and search box that belong to the standalone pages.
        assert!(!html.contains("every policy</option>"), "the exclusions picker leaked in");
        assert!(!html.contains("Search address or reason"), "the IP list search box leaked in");

        // The tab named in the query is the one that opens, and each panel's
        // forms return to their own tab rather than to the first one.
        assert!(html.contains(r#"class="tab-pane active" id="tab-iplists""#)
                || html.contains(r#"class="tab-pane active"  id="tab-iplists""#),
                "the tab asked for is not the one opened");
        assert!(html.contains("tab=iplists"), "the IP list forms do not return to their tab");
        assert!(html.contains("tab=exclusions"), "the exclusion forms do not return to their tab");
    }

    /// The page that replaced a panel named after one of the three kinds it
    /// governed, and the one that showed nothing at all about the third.
    /// The Policy Manager lists the updates a policy can take, and says which
    /// wait for an upgrade instead of offering them.
    #[test]
    fn the_policy_manager_separates_updates_waiting_for_an_upgrade() {
        let tera = tera().expect("templates should build");
        let mut ctx = tera::Context::new();
        for (k, v) in [("username", "t"), ("title", "Policy Manager"), ("url", "/policy"),
                       ("result", ""), ("msg", ""), ("rule_check_error", "")] {
            ctx.insert(k, v);
        }
        ctx.insert("rule_check_fetched", &serde_json::Value::Null);
        ctx.insert("policies", &Vec::<serde_json::Value>::new());
        ctx.insert("rule_updates", &vec![
            serde_json::json!({ "policy_id": 1, "policy_name": "websites", "set_id": "owasp-rfi",
                "set_name": "Remote file inclusion", "have": 1, "offered": 2, "requires": "", "needs_upgrade": false }),
            serde_json::json!({ "policy_id": 1, "policy_name": "websites", "set_id": "owasp-sqli",
                "set_name": "SQL injection", "have": 7, "offered": 8, "requires": "9.0.0", "needs_upgrade": true }),
        ]);
        let html = tera.render("policy.html", &ctx)
            .unwrap_or_else(|e| panic!("policy.html failed to render: {e:#?}"));
        assert!(html.contains("Rule set updates are available"));
        assert_eq!(html.matches(">Review</a>").count(), 1, "an update needing an upgrade was offered for review");
        assert!(html.contains("SQL injection v8 for websites") && html.contains("(needs 9.0.0)"),
                "the update waiting for an upgrade is not named");
    }

    #[test]
    fn the_updates_page_shows_all_three_kinds() {
        let tera = tera().expect("templates should build");
        let mut ctx = tera::Context::new();
        for (k, v) in [("username", "t"), ("title", "Updates"), ("url", "/updates"),
                       ("result", ""), ("msg", ""),
                       ("rules_url", ""), ("rules_default", "https://repo.example/rules"),
                       ("rules_checked", "2026-09-22 07:00"), ("rules_error", ""),
                       ("lists_url", ""), ("lists_default", "https://repo.example/lists"),
                       ("lists_fetched", "2026-09-22 07:00"), ("lists_error", ""),
                       ("geo_url", ""), ("geo_default", "https://repo.example/geo"),
                       ("geo_fetched", "2026-09-22 07:00"), ("geo_error", "")] {
            ctx.insert(k, v);
        }
        for (k, v) in [("check_enabled", true), ("auto_lists", true),
                       ("auto_geo", true), ("auto_rules", false)] {
            ctx.insert(k, &v);
        }
        ctx.insert("offered_sets", &vec![serde_json::json!({
            "id": "owasp-rfi", "name": "Remote file inclusion", "version": 2,
            "tier": "basic", "description": "Remote file inclusion.", "rules": 12 })]);
        ctx.insert("signatures", &12);
        ctx.insert("uncounted", &0);
        ctx.insert("behind", &vec![
            serde_json::json!({
                "policy_id": 1, "policy_name": "websites", "set_id": "owasp-rfi",
                "set_name": "Remote file inclusion", "have": 1, "offered": 2,
                "requires": "", "needs_upgrade": false }),
            serde_json::json!({
                "policy_id": 1, "policy_name": "websites", "set_id": "owasp-sqli",
                "set_name": "SQL injection", "have": 7, "offered": 8,
                "requires": "9.0.0", "needs_upgrade": true }),
        ]);
        ctx.insert("rule_updates_waiting", &1);
        ctx.insert("upgrade_waiting", &1);
        ctx.insert("upgrade_to", &"9.0.0");
        ctx.insert("is_admin", &true);
        ctx.insert("lists", &vec![serde_json::json!({
            "id": "tor-exits", "name": "Tor exit nodes", "description": "Relays.",
            "licence": "CC0", "attribution": "The Tor Project", "version": "2026092201",
            "entries": 1349, "enabled": true, "response": "challenge", "ranges": 1342,
            "unreadable": 0, "error": null, "offered": true, "from_all": false,
            "all_choice": null, "overrides": 0 })]);
        ctx.insert("lists_in_use", &serde_json::json!({ "tor-exits": 2 }));
        ctx.insert("geo", &serde_json::json!({
            "source": "bundled", "database_type": "DBIP-Country-Lite",
            "built": "2026-07-01", "age_days": 83, "ip_version": 6, "nodes": 1119298 }));
        ctx.insert("geo_previous", &false);
        // Nothing held: the switch above is on, so a fetch goes straight into
        // force and there is never anything waiting.
        ctx.insert("geo_held", &serde_json::Value::Null);

        let html = tera.render("updates.html", &ctx)
            .unwrap_or_else(|e| panic!("updates.html failed to render: {e:#?}"));

        // One update applied from here, one that waits for an upgrade and says so.
        assert_eq!(html.matches("Apply to websites").count(), 1, "an update needing an upgrade was offered to apply");
        assert!(html.contains("needs EasyWAF 9.0.0"), "an update needing an upgrade did not say so");
        // The navigation: a number on the Policy Manager, and the upgrade waiting.
        assert!(html.contains("title=\"Rule set updates a policy can take\">1</span>"),
                "the Policy Manager does not show the rule set updates waiting");
        assert!(html.contains("1 rule set update(s) need EasyWAF 9.0.0"), "the upgrade waiting is not shown");
        assert!(html.contains("title=\"Rule set updates that need EasyWAF 9.0.0\""),
                "Settings does not mark an upgrade waiting when nothing else is");

        for (what, why) in [
            // The three kinds, in one place.
            ("Rule sets",          "rule sets are not on the updates page"),
            ("IP lists",           "IP lists are not on the updates page"),
            ("Country database",   "the country database is still invisible"),
            // What each one says about itself.
            ("2026-07-01",         "the country database does not say when it was built"),
            ("83 day",             "the age is left as arithmetic for the reader"),
            ("DBIP-Country-Lite",  "the country database does not say what it is"),
            ("2026092201",         "a list does not give its version"),
            ("1342 ranges",        "a list does not say what is in force"),
            ("2 policies",         "a list does not say who uses it"),
            ("v1",                 "a policy behind does not say what it holds"),
            ("<strong>12</strong> signatures in", "the mirror does not total its signatures"),
            ("v2",                 "a policy behind does not say what is offered"),
            // And the two stages, named where somebody acts on them.
            ("Update now",         "nothing can be fetched by hand"),
            ("/updates/rules/fetch", "rule sets cannot be fetched by hand"),
            ("/updates/lists/fetch", "IP lists cannot be fetched by hand"),
            ("/updates/geo/fetch",   "the country database cannot be fetched by hand"),
            // Tera escapes the slashes in a URL, so the field is what is
            // asserted on rather than the placeholder inside it.
            ("name=\"geo_url\"",  "the country database channel cannot be pointed elsewhere"),
            ("Apply to websites",  "a policy behind cannot be brought up to date here"),
        ] {
            assert!(html.contains(what), "{why}");
        }
        // Applying returns to the page it was pressed on.
        assert!(html.contains(r#"name="back" value="/updates""#),
                "applying from here would land on another page");

        // The way in for an appliance with no outbound access, one form per
        // kind, and the country database saying what it cannot promise.
        for (what, why) in [
            ("/updates/rules/upload", "a rule bundle cannot be uploaded"),
            ("/updates/lists/upload", "a list bundle cannot be uploaded"),
            ("/updates/geo/upload",   "a country database cannot be uploaded"),
            ("multipart/form-data",   "the upload forms cannot carry a file"),
            ("sets.toml.asc",         "the rule bundle does not say it needs its signature"),
            ("Not signature-checked", "an uploaded database does not say it is unverified"),
        ] {
            assert!(html.contains(what), "{why}");
        }
    }

    /// Every stored form of a time becomes an element the browser can convert,
    /// and still reads correctly — in UTC, saying so — if it never does.
    #[test]
    fn a_time_is_sent_as_utc_for_the_browser_to_localise() {
        // SQLite's own format, which is most of what EasyWAF stores.
        let e = time_element("2026-09-25 09:51:07");
        assert!(e.contains(r#"datetime="2026-09-25T09:51:07Z""#), "{e}");
        assert!(e.contains("data-s"), "seconds were dropped: {e}");
        assert!(e.contains(">2026-09-25 09:51:07 UTC</time>"),
                "without the script the text must be the UTC value, labelled: {e}");
        assert!(e.contains(r#"title="2026-09-25 09:51:07 UTC""#),
                "the UTC value is not kept for matching against a log: {e}");

        // An hour key, from the dashboard and Traffic Monitor, stays an hour.
        let h = time_element("2026-09-25 09:00");
        assert!(h.contains(r#"datetime="2026-09-25T09:00:00Z""#), "{h}");
        assert!(!h.contains("data-s"), "an hour grew seconds: {h}");

        // RFC 3339 with an offset is normalised to UTC before it is sent.
        let r = time_element("2026-09-25T12:51:00+03:00");
        assert!(r.contains(r#"datetime="2026-09-25T09:51:00Z""#), "{r}");

        // Nothing to show, and something that is not a time.
        assert_eq!(time_element(""), "");
        assert_eq!(time_element("<soon>"), "&lt;soon&gt;",
                   "an unparsed value must be escaped, since the filter is marked safe");
    }

    /// Marked safe, the filter's output must reach the page as markup — and
    /// escaping it anyway would print the tags on every page with a time.
    #[test]
    fn the_utc_filter_is_not_escaped_twice() {
        let mut tera = tera().expect("templates should build");
        tera.add_raw_template("t", "{{ when | utc }}").unwrap();
        let mut ctx = tera::Context::new();
        ctx.insert("when", "2026-09-25 09:51:07");
        let out = tera.render("t", &ctx).unwrap();
        assert!(out.starts_with("<time "), "the element was escaped: {out}");
    }

    /// The sites list must say what a site is actually getting, not that a
    /// policy exists. Four states read as protection and only one of them is.
    #[test]
    fn the_sites_list_does_not_call_an_idle_policy_protection() {
        let tera = tera().expect("templates should build");

        let render = |policy: Option<i64>, mode: &str, rules: i64| {
            let mut ctx = tera::Context::new();
            for (k, v) in [("username", "t"), ("title", "Sites"), ("url", "/sites"),
                           ("result", ""), ("msg", "")] {
                ctx.insert(k, v);
            }
            ctx.insert("is_admin", &true);
            ctx.insert("policies", &Vec::<serde_json::Value>::new());
            ctx.insert("certs",    &Vec::<serde_json::Value>::new());
            ctx.insert("asking",   &std::collections::HashMap::<String, String>::new());
            ctx.insert("limiting", &std::collections::HashMap::from([
                ("demo".to_string(), "600 requests a minute, watching only".to_string())]));
            ctx.insert("sites", &vec![serde_json::json!({
                "id": 1, "name": "demo", "server_name": "demo.test", "aliases": "",
                "target": "http://10.0.0.8", "upstreams": [], "affinity": false,
                "listen_port": 80, "tls_port": null, "cert_id": null,
                "tls_redirect": false, "enabled": true,
                "waf_policy_id": policy, "policy_mode": mode, "policy_rules": rules,
                "hsts": false, "x_frame": false, "x_frame_value": "SAMEORIGIN",
                "x_content_type": false, "xss_protection": false })]);
            tera.render("sites.html", &ctx)
                .unwrap_or_else(|e| panic!("sites.html failed to render: {e:#?}"))
        };

        // Enforcing, with rules: the one case that is protection, and it says
        // how many rules stand behind the claim.
        let good = render(Some(1), "On", 74);
        assert!(good.contains("Protected"), "an enforcing policy with rules is not reported");
        assert!(good.contains("Rate limit: 600 requests a minute, watching only"),
                "a site that limits its clients does not say so in the list");
        assert!(good.contains("74"), "the claim does not say how many rules back it");

        // A policy switched off inspects nothing at all.
        let off = render(Some(1), "Off", 74);
        assert!(off.contains("Policy off"), "a policy switched off reads as protection");
        assert!(!off.contains("Protected"), "a policy switched off is still called protected");

        // Nothing to refuse with.
        let empty = render(Some(1), "On", 0);
        assert!(empty.contains("No rules"), "a policy with no rules reads as protection");

        // Inspected and recorded, never refused.
        let watching = render(Some(1), "DetectionOnly", 12);
        assert!(watching.contains("Detection only"),
                "detection only reads as though something is being refused");

        // And no policy at all, which was already right.
        assert!(render(None, "", 0).contains("Not inspected"));
    }

    /// The rule that hides what a viewer cannot use, both ways round. It is
    /// one line in the layout and everything else depends on it, so a
    /// refactor that renames the class or drops the guard has to fail here
    /// rather than on somebody's screen.
    #[test]
    fn a_viewer_is_not_offered_what_a_viewer_cannot_do() {
        let tera = tera().expect("templates should build");

        let render = |is_admin: Option<bool>| {
            let mut ctx = tera::Context::new();
            for (k, v) in [("username", "t"), ("title", "Sites"), ("url", "/sites"),
                           ("result", ""), ("msg", "")] {
                ctx.insert(k, v);
            }
            if let Some(a) = is_admin {
                ctx.insert("is_admin", &a);
            }
            ctx.insert("sites",    &Vec::<serde_json::Value>::new());
            ctx.insert("policies", &Vec::<serde_json::Value>::new());
            ctx.insert("certs",    &Vec::<serde_json::Value>::new());
            tera.render("sites.html", &ctx)
                .unwrap_or_else(|e| panic!("sites.html failed to render: {e:#?}"))
        };

        let hide = ".admin-only { display: none !important; }";
        assert!(render(Some(false)).contains(hide),
                "a viewer is shown controls that will refuse them");
        assert!(!render(Some(true)).contains(hide),
                "an administrator is shown nothing to act with");

        // The page that forgets to pass it renders as a viewer, because that
        // is the direction which fails safely.
        assert!(render(None).contains(hide),
                "a page that omits is_admin renders as an administrator");
    }

    /// Whether the element whose opening tag holds `marker` sits inside, or
    /// is itself, an element marked admin-only, which the layout hides from
    /// a viewer. Walks the tags before the marker keeping a stack of the open
    /// ones; comments, void elements and the bodies of scripts and styles
    /// open nothing.
    fn hidden_from_a_viewer(html: &str, marker: &str) -> bool {
        const VOID: [&str; 8] = ["input", "br", "meta", "link", "img", "hr", "source", "wbr"];
        let end = html.find(marker).unwrap_or_else(|| panic!("{marker} is not on the page"));
        let mut rest = &html[..end];
        let mut open: Vec<(String, bool)> = Vec::new();

        while let Some(lt) = rest.find('<') {
            rest = &rest[lt..];
            if rest.starts_with("<!--") {
                match rest.find("-->") {
                    Some(e) => { rest = &rest[e + 3..]; continue; }
                    None => break,
                }
            }
            // No closing '>' before the marker: this is the marker's own tag.
            let Some(gt) = rest.find('>') else { break };
            let tag = &rest[1..gt];
            rest = &rest[gt + 1..];

            if let Some(closing) = tag.strip_prefix('/') {
                let name = closing.trim().to_ascii_lowercase();
                // Pops anything left unclosed inside it, as a browser does.
                if let Some(at) = open.iter().rposition(|(n, _)| *n == name) {
                    open.truncate(at);
                }
                continue;
            }
            if tag.starts_with('!') || tag.ends_with('/') {
                continue;
            }
            let name = tag.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
            if VOID.contains(&name.as_str()) {
                continue;
            }
            if name == "script" || name == "style" {
                let close = format!("</{name}>");
                match rest.find(&close) {
                    Some(e) => { rest = &rest[e + close.len()..]; continue; }
                    None => break,
                }
            }
            open.push((name, tag.contains("admin-only")));
        }

        // The marker's own tag, read whole: its class may come after it.
        let own_start = end - rest.len();
        let own_end = end + html[end..].find('>').unwrap_or(html.len() - end);
        let own_tag_hidden = rest.starts_with('<') && html[own_start..own_end].contains("admin-only");
        own_tag_hidden || open.iter().any(|(_, hidden)| *hidden)
    }

    /// A viewer reads a policy's rules; only the controls that change them
    /// are an administrator's. The bulk form is hidden from a viewer, so it
    /// must not hold the table: hiding it would hide every rule with it.
    #[test]
    fn a_viewer_reads_a_policys_rules_without_its_controls() {
        let tera = tera().expect("templates should build");

        let render = |is_admin: bool| {
            let mut ctx = tera::Context::new();
            for (k, v) in [("username", "t"), ("title", "WAF Rules"), ("url", "/policy"),
                           ("result", ""), ("msg", "")] {
                ctx.insert(k, v);
            }
            ctx.insert("is_admin", &is_admin);
            ctx.insert("policy", &serde_json::json!({
                "id": 1, "name": "websites", "rule_engine": "On", "score_threshold": 10 }));
            ctx.insert("rules", &vec![serde_json::json!({
                "id": 42, "name": "Union select probe", "description": "",
                "zone": "ARGS", "pattern": "union", "score": 5, "action": "score",
                "enabled": true })]);
            ctx.insert("total_rules", &1);
            ctx.insert("enabled_rules", &1);
            ctx.insert("custom_count", &0);
            ctx.insert("other_policies", &Vec::<serde_json::Value>::new());
            tera.render("policy_rules.html", &ctx)
                .unwrap_or_else(|e| panic!("policy_rules.html failed to render: {e:#?}"))
        };

        let viewer = render(false);
        assert!(viewer.contains("Union select probe"), "the rule is not rendered");
        assert!(!hidden_from_a_viewer(&viewer, r#"id="rulesTable""#),
                "a viewer cannot see the rules table");

        // The controls stay an administrator's. The bar is checked too so
        // the walk above is shown to find something when there is one.
        for control in [r#"id="bulkForm""#, r#"id="bulkBar""#, r#"id="chkAll""#,
                        r#"data-id="42""#, r#"formaction="/policy/websites/rules/42/toggle""#,
                        r#"formaction="/policy/websites/rules/42/delete""#] {
            assert!(hidden_from_a_viewer(&viewer, control),
                    "a viewer is offered {control}, which will refuse them");
        }

        let admin = render(true);
        assert!(admin.contains(r#"action="/policy/websites/rules/bulk""#),
                "an administrator has no bulk form to submit");
        assert!(admin.contains(r#"data-id="42""#), "an administrator has no row to select");
    }

    /// The Rule Editor lists every policy's rules. A viewer reads them and may
    /// open a rule, whose page a viewer can read, but is not offered Pause or
    /// Delete, which would refuse them.
    #[test]
    fn a_viewer_reads_every_rule_without_pause_or_delete() {
        let tera = tera().expect("templates should build");

        let render = |is_admin: bool| {
            let mut ctx = tera::Context::new();
            for (k, v) in [("username", "t"), ("title", "Rule Editor"), ("url", "/rules"),
                           ("result", ""), ("msg", "")] {
                ctx.insert(k, v);
            }
            ctx.insert("is_admin", &is_admin);
            ctx.insert("groups", &vec![serde_json::json!({
                "title": "SQL Injection", "code": "942", "enabled": 1, "total": 1,
                "policies": 1,
                "rules": [{"id": 42, "policy_name": "websites", "name": "Union select probe",
                           "zone": "ARGS", "pattern": "union", "score": 5,
                           "action": "score", "enabled": true}] })]);
            ctx.insert("total_rules", &1);
            ctx.insert("enabled_rules", &1);
            ctx.insert("focus", &0);
            ctx.insert("duplicates", &Vec::<serde_json::Value>::new());
            tera.render("rules_all.html", &ctx)
                .unwrap_or_else(|e| panic!("rules_all.html failed to render: {e:#?}"))
        };

        let viewer = render(false);
        assert!(!hidden_from_a_viewer(&viewer, r#"id="rule-42""#),
                "a viewer cannot see the rule");
        assert!(!hidden_from_a_viewer(&viewer, r#"href="/rules/42/edit""#),
                "a viewer cannot open the rule to read it");
        for control in [r#"formaction="/rules/42/toggle""#, r#"formaction="/rules/42/delete""#] {
            assert!(hidden_from_a_viewer(&viewer, control),
                    "a viewer is offered {control}, which will refuse them");
        }

        let admin = render(true);
        assert!(admin.contains(r#"formaction="/rules/42/toggle""#),
                "an administrator cannot pause a rule");
        assert!(admin.contains(r#"formaction="/rules/42/delete""#),
                "an administrator cannot delete a rule");
    }

    /// An installation that applies the country database by hand must be able
    /// to see what is waiting and put it in force — and must not be told that
    /// what is waiting is what its lookups are using.
    #[test]
    fn a_held_country_database_says_so_and_can_be_applied() {
        let tera = tera().expect("templates should build");
        let mut ctx = tera::Context::new();
        for (k, v) in [("username", "t"), ("title", "Updates"), ("url", "/updates"),
                       ("result", ""), ("msg", ""),
                       ("rules_url", ""), ("rules_default", "https://repo.example/rules"),
                       ("rules_checked", ""), ("rules_error", ""),
                       ("lists_url", ""), ("lists_default", "https://repo.example/lists"),
                       ("lists_fetched", ""), ("lists_error", ""),
                       ("geo_url", ""), ("geo_default", "https://repo.example/geo"),
                       ("geo_fetched", "2026-09-23 07:00"), ("geo_error", "")] {
            ctx.insert(k, v);
        }
        for (k, v) in [("check_enabled", true), ("auto_lists", true),
                       ("auto_geo", false), ("auto_rules", false)] {
            ctx.insert(k, &v);
        }
        // In force: the one that was there before. Offered: the one fetched
        // and waiting. The page must not confuse them.
        ctx.insert("geo", &serde_json::json!({
            "source": "channel", "database_type": "DBIP-Country-Lite",
            "built": "2026-07-01", "age_days": 84, "ip_version": 6, "nodes": 1119298 }));
        ctx.insert("geo_previous", &true);
        ctx.insert("geo_held", &serde_json::json!({
            "id": "dbip-country-lite", "name": "DB-IP Lite country", "description": "",
            "licence": "CC BY 4.0", "attribution": "DB-IP", "version": "20260901",
            "database_type": "DBIP-Country-Lite", "built": "2026-09-01",
            "ip_version": 6, "nodes": 1355429, "bytes": 8182135 }));

        let html = tera.render("updates.html", &ctx)
            .unwrap_or_else(|e| panic!("updates.html failed to render: {e:#?}"));

        assert!(html.contains("/updates/geo/apply"),
                "a held country database cannot be applied from the page");
        assert!(html.contains("2026-09-01"),
                "the page does not say when the waiting database was built");
        assert!(html.contains("2026-07-01"),
                "the page no longer says what is actually answering lookups");
        assert!(html.contains("fetched and is waiting"),
                "the page does not say that something is waiting");
    }

    /// With nothing held there is nothing to apply, and offering the button
    /// anyway would be a page inviting somebody to press a refusal.
    #[test]
    fn nothing_held_offers_nothing_to_apply() {
        let tera = tera().expect("templates should build");
        let mut ctx = tera::Context::new();
        for (k, v) in [("username", "t"), ("title", "Updates"), ("url", "/updates"),
                       ("result", ""), ("msg", ""),
                       ("rules_url", ""), ("rules_default", ""), ("rules_checked", ""),
                       ("rules_error", ""), ("lists_url", ""), ("lists_default", ""),
                       ("lists_fetched", ""), ("lists_error", ""),
                       ("geo_url", ""), ("geo_default", ""), ("geo_fetched", ""),
                       ("geo_error", "")] {
            ctx.insert(k, v);
        }
        for (k, v) in [("check_enabled", true), ("auto_lists", true),
                       ("auto_geo", true), ("auto_rules", false)] {
            ctx.insert(k, &v);
        }
        ctx.insert("geo", &serde_json::json!({
            "source": "bundled", "database_type": "DBIP-Country-Lite",
            "built": "2026-07-01", "age_days": 84, "ip_version": 6, "nodes": 1119298 }));
        ctx.insert("geo_previous", &false);
        ctx.insert("geo_held", &serde_json::Value::Null);

        let html = tera.render("updates.html", &ctx)
            .unwrap_or_else(|e| panic!("updates.html failed to render: {e:#?}"));
        assert!(!html.contains("/updates/geo/apply"),
                "the page offers an apply button with nothing to apply");
    }


    #[test]
    fn the_exclusions_page_is_reachable_from_the_menu() {
        // Reachable from the Security Policy menu, which is where someone
        // looking for it looks — not only from an icon on the policy list.
        let tera = tera().expect("templates should build");
        let mut ctx = tera::Context::new();
        for (k, v) in [("username", "t"), ("title", "Rule Exclusions"),
                       ("url", "/exclusions"), ("sel_policy", ""),
                       ("result", ""), ("msg", "")] {
            ctx.insert(k, v);
        }
        ctx.insert("policies", &vec!["prod", "staging"]);
        ctx.insert("show_picker", &true);
        ctx.insert("back", "");
        ctx.insert("candidates", &Vec::<String>::new());
        ctx.insert("sites", &Vec::<String>::new());
        ctx.insert("reach", "");
        ctx.insert("exclusions", &vec![serde_json::json!({
            "id": 1, "policy_name": "prod",
            "rule_label": "Scanner probe", "external_id": 913015,
            "path_prefix": "", "client_cidr": "203.0.113.0/24",
            "note": "office range", "created_at": "2026-09-08 10:00:00" })]);

        let html = tera.render("policy_exclusions.html", &ctx).expect("renders");
        // Tera escapes "/" as &#x2F; in HTML, so these are matched on the
        // parts that survive escaping rather than on the literal URLs.
        assert!(html.contains("203.0.113.0"), "the client block is not shown");
        assert!(html.contains("prod"), "the policy column is missing");
        assert!(html.contains("exclusions") && html.contains("remove"),
                "no way to un-exclude");
        assert!(html.contains("Scanner probe") && html.contains("office range"),
                "the exclusion row did not render");

        // The menu entry that makes the page findable at all — it was reachable
        // only from an unlabelled icon before.
        assert!(html.contains("Rule Exclusions</a>"),
                "the Security Policy menu has no Rule Exclusions entry");

        // One policy selected: where exclusions are added, and where the page
        // must say how many sites an exclusion reaches before anyone adds one.
        ctx.insert("sel_policy", "websites");
        ctx.insert("sites", &vec!["a.example", "b.example"]);
        ctx.insert("reach", "every site using websites (2 sites)");
        ctx.insert("candidates", &vec![serde_json::json!({
            "value": "e:913015", "label": "913015 — Scanner probe", "set": "owasp-scanners" })]);
        let selected = tera.render("policy_exclusions.html", &ctx).expect("renders");
        assert!(selected.contains("Exclude this rule"), "no way to add an exclusion");
        assert!(selected.contains("every site using websites (2 sites)"),
                "the reach of an exclusion is not stated");
        assert!(!selected.contains("<th>Policy</th>"),
                "the policy column is repeated for a single policy");

        // And the empty state, so an installation with none says so.
        ctx.insert("exclusions", &Vec::<String>::new());
        let empty = tera.render("policy_exclusions.html", &ctx).expect("renders");
        assert!(empty.contains("No exclusions"), "the empty state is missing");
    }

    #[test]
    fn a_path_that_climbs_out_finds_nothing() {
        assert!(Static::get("../Cargo.toml").is_none());
        assert!(Static::get("/etc/passwd").is_none());
    }

    #[test]
    fn a_certificate_in_use_that_expired_is_flagged_in_the_menu_and_the_list() {
        let tera = tera().expect("templates should build");
        let mut ctx = tera::Context::new();
        ctx.insert("username", "t");
        ctx.insert("title", "Certificate Management");
        ctx.insert("url", "/certs");
        ctx.insert("is_admin", &true);
        ctx.insert("result", "");
        ctx.insert("msg", "");
        ctx.insert("soon_days", &crate::cert_watch::SOON_DAYS);
        ctx.insert("certs_expired", &1);
        ctx.insert("certs_expiring", &1);
        ctx.insert("cert_problems", &vec![
            crate::cert_watch::Problem { cert: "shop".into(), used_by: vec!["Shop".into(), "Blog".into()],
                                         expired: true, days_left: 0, days_ago: 3 },
            crate::cert_watch::Problem { cert: "api".into(), used_by: vec!["API".into()],
                                         expired: false, days_left: 5, days_ago: 0 },
        ]);
        ctx.insert("certs", &vec![
            serde_json::json!({ "id": 1, "name": "shop", "domain": "shop.example.com",
                "not_before": "x", "not_after": "y", "days_left": -4, "auto_renew": false,
                "used_by": ["Shop", "Blog"], "is_management": false }),
            serde_json::json!({ "id": 2, "name": "api", "domain": "api.example.com",
                "not_before": "x", "not_after": "y", "days_left": 5, "auto_renew": true,
                "used_by": ["API"], "is_management": false }),
            serde_json::json!({ "id": 3, "name": "old", "domain": null,
                "not_before": null, "not_after": null, "days_left": null, "auto_renew": false,
                "used_by": [], "is_management": false }),
        ]);
        let html = tera.render("certs.html", &ctx)
            .unwrap_or_else(|e| panic!("certs.html failed to render: {e:#?}"));

        assert!(html.contains("title=\"1 certificate in use expired\">1</span>"), "the menu does not show the expired certificate");
        assert!(html.contains("title=\"1 certificate in use expiring soon\">1</span>"), "Certificate Manager does not show the expiring one");
        assert!(html.contains("expired 3 days ago."), "the list does not say when it expired");
        assert!(html.contains("Served by Shop, Blog."), "the list does not name the sites affected");
        assert!(html.contains("expires in 5 days."));
        assert!(html.contains("label-danger\">expired</span>"), "the table does not mark the expired certificate");
        assert!(html.contains("5 days left</span>"));
        assert_eq!(html.matches(">automatic</span>").count(), 1);
        assert_eq!(html.matches(">manual</a>").count(), 2);
    }

    #[test]
    fn nothing_in_use_expiring_puts_nothing_in_the_menu() {
        let tera = tera().expect("templates should build");
        let mut ctx = tera::Context::new();
        ctx.insert("username", "t");
        ctx.insert("title", "Certificate Management");
        ctx.insert("url", "/certs");
        ctx.insert("result", "");
        ctx.insert("msg", "");
        ctx.insert("soon_days", &crate::cert_watch::SOON_DAYS);
        ctx.insert("cert_problems", &Vec::<crate::cert_watch::Problem>::new());
        ctx.insert("certs", &Vec::<serde_json::Value>::new());
        let html = tera.render("certs.html", &ctx).unwrap();
        assert!(!html.contains("in use expired") && !html.contains("in use expiring"));
    }

    /// The certificate page for an uploaded certificate, under one ACME setup.
    fn uploaded_certificate_page(configured: bool, staging: bool) -> String {
        let tera = tera().expect("templates should build");
        let (pem, _) = crate::routes::certs::tests::sample();
        let detail = crate::routes::certs::inspect("shop", &pem, true).unwrap();
        let mut ctx = tera::Context::new();
        ctx.insert("username", "t");
        ctx.insert("title", "Certificate: shop");
        ctx.insert("url", "/certs");
        ctx.insert("is_admin", &true);
        ctx.insert("name", "shop");
        ctx.insert("result", "");
        ctx.insert("msg", "");
        ctx.insert("acme_domain", &Option::<String>::None);
        ctx.insert("acme_failures", &0);
        ctx.insert("acme_configured", &configured);
        ctx.insert("acme_staging", &staging);
        match crate::routes::certs::letsencrypt_names(&detail) {
            Ok(n)  => ctx.insert("le_names", &n),
            Err(e) => ctx.insert("le_blocker", &e),
        }
        ctx.insert("cert", &detail);
        tera.render("cert_detail.html", &ctx)
            .unwrap_or_else(|e| panic!("cert_detail.html failed to render: {e:#?}"))
    }

    #[test]
    fn an_uploaded_certificate_says_why_it_cannot_switch_to_lets_encrypt() {
        // The sample covers an IP address as well as a name.
        let html = uploaded_certificate_page(true, false);
        assert!(html.contains("cannot renew it"), "an uploaded certificate does not say it is never renewed");
        assert!(html.contains("which a Let&#x27;s Encrypt replacement would drop"),
                "the reason it cannot be switched is not given");
        assert!(!html.contains("/letsencrypt\""), "a switch that would drop a name was offered");
    }

    #[test]
    fn the_switch_is_offered_only_once_production_lets_encrypt_is_set_up() {
        let tera = tera().expect("templates should build");
        let render = |configured: bool, staging: bool| {
            let mut ctx = tera::Context::new();
            for (k, v) in [("username", "t"), ("title", "Certificate: www"), ("url", "/certs"), ("name", "www"),
                           ("result", ""), ("msg", "")] {
                ctx.insert(k, v);
            }
            ctx.insert("is_admin", &true);
            ctx.insert("acme_domain", &Option::<String>::None);
            ctx.insert("acme_failures", &0);
            ctx.insert("acme_configured", &configured);
            ctx.insert("acme_staging", &staging);
            ctx.insert("le_names", &["www.example.com", "example.com"]);
            ctx.insert("cert", &serde_json::json!({
                "name": "www", "subject": { "is_empty": true }, "issuer": { "is_empty": true },
                "not_before": "a", "not_after": "b", "days_left": 40, "expired": false,
                "not_yet_valid": false, "self_signed": false, "serial": "01", "sig_alg": "x",
                "key_type": "x", "sans": ["www.example.com", "example.com"],
                "dns_names": ["www.example.com", "example.com"], "has_ip_names": false,
                "fingerprint": "ff", "chain_len": 2, "has_key": true }));
            tera.render("cert_detail.html", &ctx)
                .unwrap_or_else(|e| panic!("cert_detail.html failed to render: {e:#?}"))
        };
        let ready = render(true, false);
        assert!(ready.contains("action=\"/certs/www/letsencrypt\""), "the switch is not offered");
        assert!(ready.contains("<code>www.example.com</code>") && ready.contains("<code>example.com</code>"),
                "the names that would be requested are not listed");

        let staging = render(true, true);
        assert!(!staging.contains("/letsencrypt\""), "a staging switch was offered");
        assert!(staging.contains("<strong>staging</strong>"));

        let unset = render(false, false);
        assert!(!unset.contains("/letsencrypt\""), "a switch was offered with no ACME account");
        assert!(unset.contains("set a Let's Encrypt contact address"));
    }
}
