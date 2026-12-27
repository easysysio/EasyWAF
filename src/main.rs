// =========================================================
// main.rs — EasyWAF
// Entry point. Starts two servers in the same process:
//   • Management GUI — configured gui_port (default 8080)
//   • HTTP proxy     — one listener per unique listen_port;
//                      new ports can be added at runtime via
//                      AppState::port_tx without restarting.
// Both share the SQLite pool and module pipeline.
// =========================================================

mod assets;
mod acme;
mod audit;
mod backup;
mod auth;
mod cert;
mod challenge;
mod crs_tests;
mod set_check;
mod cert_watch;
mod channel;
mod clock;
mod config;
mod db;
mod error;
mod export;
mod forwarded;
mod gateway;
mod ha;
mod ha_net;
mod geo;
mod geo_update;
mod import;
mod iplist;
mod iplist_feeds;
mod modules;
mod logging;
mod pgp_verify;
mod proxy;
mod routes;
mod rules_update;
mod settings;
mod slow_clients;
mod rate_limit;
mod smart_protect;
mod tls;
mod upstream;

#[cfg(all(test, unix))]
mod packaging_tests;

use auth::make_key;
use axum::{
    extract::FromRef,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use axum_server::tls_rustls::RustlsConfig;
use axum::http::{header, HeaderValue};
use tower_http::set_header::SetResponseHeaderLayer;
use std::net::SocketAddr;
use axum_extra::extract::cookie::Key;
use modules::{geoip::GeoIpModule, waf::WafModule, Pipeline};
use sqlx::SqlitePool;
use std::sync::Arc;
use tera::Tera;
use tokio::sync::mpsc;
use tracing::info;
use tracing_subscriber::{fmt, EnvFilter};

/// The account name and password that 0.4.0 and 0.4.1 seeded on first run.
///
/// Nothing creates this account any more: first run asks for a username and
/// password instead. They remain only so an installation upgraded from those
/// versions can still be told it is carrying a credential everybody knows —
/// the startup warning and the banner on the account page both check for it.
pub const DEFAULT_USERNAME: &str = "admin";
pub const DEFAULT_PASSWORD: &str = "admin";

// ─── AppState ────────────────────────────────────────────

/// Shared state for the management GUI handlers.
#[derive(Clone)]
pub struct AppState {
    pub db:       SqlitePool,
    pub tera:     Arc<Tera>,
    pub config:   Arc<config::Config>,
    pub key:      Key,
    /// Send a port number here to make the proxy bind a new listener at
    /// runtime — no restart needed. The proxy ignores already-bound ports.
    pub port_tx:  mpsc::Sender<proxy::BindRequest>,
    /// Flow lines to a collector, and the audit trail to disk. Cloning is
    /// cheap: everything that can block lives in the task behind it.
    pub logger:   logging::Logger,
}

/// Required so SignedCookieJar can extract the Key from AppState.
impl FromRef<AppState> for Key {
    fn from_ref(state: &AppState) -> Self {
        state.key.clone()
    }
}

/// Required so the Viewer and Admin extractors can check a session against the
/// account it names — a signed cookie says who minted it, not whether that
/// account still exists, is still enabled, or still holds that role.
impl FromRef<AppState> for sqlx::SqlitePool {
    fn from_ref(state: &AppState) -> Self {
        state.db.clone()
    }
}

// ─── main ────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    // A command rather than the service. Run before anything else starts:
    // it needs no configuration, no database and no listener.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("test-crs") {
        std::process::exit(crs_tests::run(&args[1..]));
    }
    if args.first().map(String::as_str) == Some("check-set") {
        std::process::exit(set_check::run(&args[1..]));
    }

    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // rustls needs a process-wide crypto provider chosen explicitly, since
    // axum-server is built with tls-rustls-no-provider to keep aws-lc-rs (and
    // its C build) out of the aarch64 cross-compile.
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("install rustls crypto provider");

    let cfg = config::load("config.toml");

    // A restore staged by the previous run is swapped in before anything opens
    // the database — or, if the last start swapped one in and never came up,
    // undone. See backup.rs for why the order of that matters.
    backup::apply_staged_restore().await;
    let db  = db::init(&config::database_url()).await;
    backup::finish_restore(&db).await;
    // Whether this node is a primary, a replica or on its own: asked by the
    // proxy and by every GUI request, so held in memory.
    ha::load(&db).await;

    // Country lookups are done per request, so the database is opened once here.
    geo::init(cfg.proxy.geoip_db.as_deref().unwrap_or(""));

    // Generated and stored on first run, so no installation is left signing
    // cookies with a key published in the repository.
    let secret = auth::ensure_secret(&db).await;

    warn_if_default_password(&db).await;

    // Loaded once into memory: this is consulted on every proxied request.
    forwarded::reload(&db).await;
    // Published list contents, from the mirror: no network is needed for them
    // to be in force from the first request. Each policy's own lists are built
    // on first use and whenever the configuration changes.
    iplist_feeds::reload();
    // How much of each request body the rules inspect; the rest streams on.
    proxy::set_inspection_limit(routes::settings::get_body_inspect_kb(&db).await as usize * 1024);
    // How many refusals, in what window, block an address, and for how long.
    smart_protect::load(&db).await;

    // ── Build module pipeline ─────────────────────────────
    // Modules run in order for every proxied request. Every request is
    // recorded whatever they decide: the proxy queues its traffic row itself.
    let mut pipeline = Pipeline::new();
    // Country rules run before the pattern rules: if a whole country is denied
    // there is nothing to gain from scoring its payloads first.
    pipeline.add(GeoIpModule::new(db.clone()));
    pipeline.add(WafModule::new(db.clone()));
    let pipeline = Arc::new(pipeline);

    // ── Build reqwest client ──────────────────────────────
    // Connect and idle timeouts, never a total one — see UPSTREAM_IDLE_TIMEOUT
    // for the truncated downloads a total timeout produced.
    let upstream_client = |verify: bool| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(proxy::UPSTREAM_CONNECT_TIMEOUT)
            .read_timeout(proxy::UPSTREAM_IDLE_TIMEOUT)
            .danger_accept_invalid_certs(!verify)
            .build()
            .expect("reqwest client")
    };
    let client = upstream_client(true);
    // For the sites that have said their backend's certificate is its own.
    let client_unverified = upstream_client(false);

    // ── Channel: GUI → proxy for dynamic port binding ─────
    // Buffer of 32 is plenty — port changes are infrequent.
    let (port_tx, port_rx) = mpsc::channel::<proxy::BindRequest>(32);

    // Certificates are resolved per TLS handshake from an in-memory map, so
    // it has to be populated before any HTTPS listener starts accepting.
    if let Err(e) = tls::reload(&db).await {
        tracing::error!("Could not load site certificates: {}", e);
    }

    // ── Start proxy server (background task) ──────────────
    // Started before anything that logs, so a log directory that cannot be
    // opened is reported once at boot rather than on the first request.
    let logger = logging::init(&cfg.logging);
    // Where flow lines go is a setting rather than a line in config.toml, so
    // it is applied here — once the database is open — and again on every
    // save of the Settings page.
    logger.set_collector(routes::settings::syslog_target(&db).await);

    let proxy_state = proxy::ProxyState {
        db:         db.clone(),
        pipeline:   pipeline.clone(),
        client,
        client_unverified,
        secret:     secret.clone(),
        challenges: challenge::ChallengeStore::new(),
        is_tls:     false,
        traffic:    modules::traffic::TrafficWriter::start(db.clone(), logger.clone()),
        logger:     logger.clone(),
    };
    tokio::spawn(async move {
        proxy::start(proxy_state, port_rx).await;
    });

    // ── Configuration sync between nodes ──────────────────
    // The replica's loop runs on every node and acts only on a replica, so
    // joining one needs nothing started. A primary's listener comes up here,
    // and a port it cannot have is reported rather than fatal: the sites
    // matter more than the sync.
    ha::spawn_replica_task(db.clone(), ha::Reload { port_tx: port_tx.clone(), logger: logger.clone() });
    if ha::role() == ha::Role::Primary
        && let Err(e) = ha_net::start_server(db.clone(), logger.clone()).await
    {
        tracing::error!("The sync port for replicas did not come up: {}", e);
    }

    // ── Traffic retention ─────────────────────────────────
    // Prunes traffic_events on the schedule set in Settings. Off by default.
    modules::traffic::spawn_retention_task(db.clone());
    acme::spawn_renewal_task(db.clone());
    // Before anything reads rules and before the sync task starts: the
    // packaged sets become the initial contents of the one directory
    // everything reads, so a first run with no network still has rules.
    rules_update::seed_cache_from_bundle();
    routes::updates::refresh_waiting(&db).await;
    rules_update::spawn_check_task(db.clone());
    iplist_feeds::spawn_task(db.clone());
    geo_update::spawn_task(db.clone());
    backup::spawn_schedule(db.clone());

    // ── Build management GUI ──────────────────────────────
    let tera = assets::tera()
        .unwrap_or_else(|e| panic!("Template loading failed: {}", e));
    let key = make_key(&secret);

    let gui_state = AppState {
        db:      db.clone(),
        tera:    Arc::new(tera),
        config:  Arc::new(cfg.clone()),
        key,
        port_tx,
        logger:  logger.clone(),
    };

    let app = Router::new()
        .route("/",                      get(routes::dashboard::get_dashboard))
        .route("/setup",                 get(routes::setup::get_setup).post(routes::setup::post_setup))
        .route("/login",                 get(routes::login::get_login).post(routes::login::post_login))
        .route("/logout",                get(routes::login::get_logout))
        .route("/sites",                 get(routes::sites::get_sites))
        .route("/sites/new",             get(routes::sites::get_site_new))
        .route("/sites/create",          post(routes::sites::post_site_create))
        .route("/sites/{name}/edit",     get(routes::sites::get_site_edit))
        .route("/sites/{name}/update",   post(routes::sites::post_site_update))
        .route("/sites/{name}/acme",     post(routes::sites::post_site_acme))
        .route("/sites/{name}/rate-preview", get(routes::sites::get_rate_preview))
        .route("/sites/{name}/toggle",   post(routes::sites::post_site_toggle))
        .route("/sites/{name}/delete",   post(routes::sites::post_site_delete))
        // The per-site exclusions page, which older bookmarks point to,
        // redirects to the policy that holds them.
        .route("/sites/{name}/exclusions",
               get(routes::exclusions::get_site_exclusions))
        // One click from the traffic row that showed the block.
        .route("/exclusions/from-traffic",
               post(routes::exclusions::post_exclusion_from_traffic))
        // Every rule not running, per policy — ?policy= selects one, which is
        // also where one is added. One page, because the menu needs one URL.
        .route("/exclusions",             get(routes::exclusions::get_exclusions))
        .route("/exclusions/add",         post(routes::exclusions::post_exclusion_add))
        .route("/exclusions/{id}/remove", post(routes::exclusions::post_exclusion_remove))
        // A policy's addresses allowed past every check and refused before any
        // of them, and its published lists. ?policy= selects the policy.
        .route("/iplists",             get(routes::iplists::get_iplists))
        .route("/iplists/add",         post(routes::iplists::post_ip_add))
        .route("/iplists/{id}/remove", post(routes::iplists::post_ip_remove))
        .route("/iplists/feeds/{id}/save", post(routes::iplists::post_feed_save))
        .route("/iplists/update",      post(routes::iplists::post_feeds_update))
        .route("/account",               get(routes::account::get_account))
        // Who may sign in, and what they may do. Administrator-only, and
        // guarded so no action can leave the installation with none.
        .route("/accounts",               get(routes::accounts::get_accounts))
        .route("/accounts/create",        post(routes::accounts::post_account_create))
        .route("/accounts/{id}/role",     post(routes::accounts::post_account_role))
        .route("/accounts/{id}/toggle",   post(routes::accounts::post_account_toggle))
        .route("/accounts/{id}/password", post(routes::accounts::post_account_password))
        .route("/accounts/{id}/signout",  post(routes::accounts::post_account_signout))
        .route("/accounts/{id}/delete",   post(routes::accounts::post_account_delete))
        .route("/account/password",      post(routes::account::post_account_password))
        .route("/settings",              get(routes::settings::get_settings))
        .route("/settings/update",       post(routes::settings::post_settings_update))
        .route("/certs",                 get(routes::certs::get_certs))
        .route("/certs/new",             get(routes::certs::get_cert_new))
        .route("/certs/create",          post(routes::certs::post_cert_create))
        .route("/certs/request",         get(routes::certs::get_cert_acme))
        .route("/certs/acme",            post(routes::certs::post_cert_acme))
        .route("/certs/{name}",          get(routes::certs::get_cert_detail))
        .route("/certs/{name}/delete",   post(routes::certs::post_cert_delete))
        .route("/certs/{name}/letsencrypt", post(routes::certs::post_cert_letsencrypt))
        .route("/policy",                get(routes::policy::get_policies))
        .route("/policy/new",            get(routes::policy::get_policy_new).layer(rule_page()))
        .route("/policy/create",         post(routes::policy::post_policy_create))
        .route("/policy/{name}/edit",    get(routes::policy::get_policy_edit).layer(rule_page()))
        .route("/policy/{name}/update",  post(routes::policy::post_policy_update))
        // Rule sets and rules added from the policy's own page, the same
        // choice the create page offers.
        .route("/policy/{name}/setup",   post(routes::policy::post_policy_setup))
        .route("/policy/{name}/delete",  post(routes::policy::post_policy_delete))
        .route("/policy/{name}/rules/update/{set_id}",
               post(routes::policy::post_apply_rule_update))
        .route("/policy/{name}/rules/revert/{set_id}",
               post(routes::policy::post_revert_rule_set))
        .route("/policy/{name}/rules",                get(routes::rules::get_rules).layer(rule_page()))
        .route("/policy/{name}/rules/new",            get(routes::rules::get_rule_new))
        .route("/policy/{name}/rules/create",         post(routes::rules::post_rule_create))
        .route("/policy/{name}/rules/bulk",           post(routes::rules::post_bulk_rules))
        .route("/policy/{name}/rules/sets",           get(routes::policy::get_rule_sets))
        .route("/policy/{name}/rules/remove/{set_id}", post(routes::policy::post_remove_rule_set))
        .route("/policy/{name}/rules/catalog",        get(routes::rules::get_rules_catalog).layer(rule_page())
                                                         .post(routes::rules::post_rules_catalog))
        .route("/policy/{name}/rules/{id}/toggle",    post(routes::rules::post_rule_toggle))
        .route("/policy/{name}/rules/{id}/delete",    post(routes::rules::post_rule_delete))
        .route("/policy/{name}/rules/state",          post(routes::rules::post_rule_state))
        .route("/rules",                 get(routes::rules::get_all_rules).layer(rule_page()))
        .route("/rules/new",             get(routes::rules::get_custom_rule_new))
        .route("/rules/create",          post(routes::rules::post_custom_rule_create))
        .route("/rules/{id}/edit",       get(routes::rules::get_rule_edit_global))
        .route("/rules/{id}/update",     post(routes::rules::post_rule_update_global))
        .route("/rules/{id}/clone",      post(routes::rules::post_rule_clone))
        // A policy's custom rules, copied into another policy — the same way
        // installing a set copies its rules in.
        .route("/policy/{name}/rules/share",
               post(routes::rules::post_share_custom_rules))
        .route("/rules/{id}/toggle",     post(routes::rules::post_rule_toggle_global))
        .route("/rules/{id}/delete",     post(routes::rules::post_rule_delete_global))
        .route("/smart-protect",          get(routes::smart_protect::get_smart_protect))
        .route("/smart-protect/settings", post(routes::smart_protect::post_settings))
        .route("/smart-protect/unblock",  post(routes::smart_protect::post_unblock))
        .route("/realms",                         get(routes::realms::get_realms))
        .route("/realms/create",                  post(routes::realms::post_realm_create))
        .route("/realms/{name}",                  get(routes::realms::get_realm))
        .route("/realms/{name}/update",           post(routes::realms::post_realm_update))
        .route("/realms/{name}/sign-out",         post(routes::realms::post_realm_sign_out))
        .route("/realms/{name}/delete",           post(routes::realms::post_realm_delete))
        .route("/realms/{name}/test",             post(routes::realms::post_realm_test))
        .route("/realms/{name}/accounts/add",     post(routes::realms::post_account_add))
        .route("/realms/{name}/accounts/{user}/password", post(routes::realms::post_account_password))
        .route("/realms/{name}/accounts/{user}/toggle",   post(routes::realms::post_account_toggle))
        .route("/realms/{name}/accounts/{user}/delete",   post(routes::realms::post_account_delete))
        // Configuration sync between nodes: becoming a primary and adding
        // replicas on one, joining and leaving on the other.
        .route("/ha",                     get(routes::ha::get_ha))
        .route("/ha/primary",             post(routes::ha::post_primary))
        .route("/ha/primary/stop",        post(routes::ha::post_primary_stop))
        .route("/ha/replicas/add",        post(routes::ha::post_replica_add))
        .route("/ha/replicas/{id}/remove", post(routes::ha::post_replica_remove))
        .route("/ha/join",                post(routes::ha::post_join))
        .route("/ha/sync",                post(routes::ha::post_sync))
        .route("/ha/leave",               post(routes::ha::post_leave))
        .route("/tutorial",               get(routes::tutorial::get_tutorial))
        .route("/tutorial/https",         post(routes::tutorial::post_https))
        .route("/tutorial/hide",          post(routes::tutorial::post_hide))
        .route("/backup",                get(routes::backup::get_backup))
        .route("/backup/snapshot",       post(routes::backup::post_snapshot))
        .route("/backup/schedule",       post(routes::backup::post_schedule))
        .route("/backup/take",           post(routes::backup::post_take))
        .route("/backup/stored/{name}",  post(routes::backup::post_stored))
        .route("/backup/restore/apply",  post(routes::backup::post_restore_apply))
        .route("/backup/restore/discard",post(routes::backup::post_restore_discard))
        .route("/backup/before-restore", post(routes::backup::post_before_restore))
        .route("/backup/export",         post(routes::backup::post_export))
        .route("/backup/import/apply",   post(routes::backup::post_import_apply))
        .route("/backup/import/discard", post(routes::backup::post_import_discard))
        .route("/backup/import/upload",
               post(routes::backup::post_import_upload)
                   .layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024)))
        // No size limit, deliberately: an administrator is restoring their own
        // database, which is as large as it is. It streams to disk rather than
        // memory, so the disk is the limit, and only an administrator reaches it.
        .route("/backup/restore/upload",
               post(routes::backup::post_restore_upload)
                   .layer(axum::extract::DefaultBodyLimit::disable()))
        .route("/updates",               get(routes::updates::get_updates))
        .route("/updates/settings",      post(routes::updates::post_updates_settings))
        .route("/updates/{kind}/fetch",  post(routes::updates::post_update_now))
        .route("/updates/lists/apply",   post(routes::updates::post_apply_lists))
        .route("/updates/geo/apply",     post(routes::updates::post_apply_geo))
        .route("/updates/geo/revert",    post(routes::updates::post_revert_geo))
        // An uploaded bundle is the way in for an appliance with no outbound
        // access, and a country database is about eight megabytes — well past
        // the two the default body limit allows, which refuses it before any
        // of this is reached. Raised for this route alone.
        .route("/updates/{kind}/upload",
               post(routes::updates::post_upload)
                   .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024)))
        .route("/geoip",                 get(routes::geoip::get_geoip))
        .route("/geoip/all",             post(routes::geoip::post_geoip_all))
        .route("/traffic",               get(routes::traffic::get_traffic))
        // Static assets come out of the binary, with Cache-Control: no-cache
        // so the browser always revalidates — a stale cached stylesheet after
        // an upgrade looks like a broken GUI.
        .route("/static/{*path}", get(assets::serve_static))
        // Inside the audit layer, so a refused cross-origin request is still
        // in the trail — an attempt is exactly what an audit should show.
        .layer(axum::middleware::from_fn(auth::same_origin_only))
        // A replica's configuration is the primary's: a change made here would
        // be undone by the next sync, so it is refused with where to make it.
        .layer(axum::middleware::from_fn(routes::ha::replica_guard))
        // The interface is never framed by another page: framing is how a
        // click meant for something harmless lands on Restore or Import.
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")))
        // And it loads nothing from anywhere but itself: every script, style
        // and font it uses is compiled in (static/vendor), so the browser is
        // told to refuse anything else. An injected tag pointing at another
        // host would not load, and nothing an administrator does is sent
        // outside. Inline scripts and styles are allowed because the pages
        // carry their own.
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(INTERFACE_CSP)))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::REFERRER_POLICY, HeaderValue::from_static("same-origin")))
        // Last, so it wraps every route above it: the audit trail is a
        // property of the router, not something each handler remembers.
        .layer(axum::middleware::from_fn_with_state(
            gui_state.clone(),
            audit::record,
        ))
        .with_state(gui_state);

    // ── Management interface: TLS, with plain HTTP redirecting to it ──
    // The certificate is generated on first run and reused afterwards, so the
    // GUI is never served over plain HTTP — the only thing on gui_port is a
    // redirect, which carries no session cookie because the cookie is Secure.
    let chosen = routes::settings::get_management_cert(&db).await;
    let (cert_name, cert_pem, key_pem) = cert::resolve_management(&db, &chosen)
        .await
        .expect("management certificate");

    // Built from the same profile and cipher settings as the proxied sites,
    // rather than from rustls's defaults. A policy that restricts ciphers
    // means the administrative interface too — it would be an odd appliance
    // whose own front door was the one exception to its TLS policy.
    let profile = routes::settings::get_tls_profile(&db).await;
    let suites  = routes::settings::get_tls_ciphers(&db).await;
    let tls = RustlsConfig::from_config(
        tls::single_cert_config(profile, &suites, &cert_pem, &key_pem)
            .expect("management TLS configuration"),
    );

    let redirect_addr: SocketAddr = format!("0.0.0.0:{}", cfg.proxy.gui_port)
        .parse()
        .expect("gui_port address");
    let tls_addr: SocketAddr = format!("0.0.0.0:{}", cfg.proxy.gui_tls_port)
        .parse()
        .expect("gui_tls_port address");

    spawn_https_redirect(redirect_addr, cfg.proxy.gui_tls_port);

    // Bind before announcing. bind_rustls binds lazily inside serve(), so
    // logging first would claim the GUI is listening and then panic if the
    // port were taken — the least helpful thing to find in a log when the
    // service will not start.
    let listener = match tls::bind_listener(tls_addr) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(
                "Cannot bind the management GUI to {}: {}. Another process is \
                 probably using the port — check with: ss -lntp | grep {}",
                tls_addr, e, cfg.proxy.gui_tls_port
            );
            std::process::exit(1);
        }
    };

    let server = match axum_server::from_tcp_rustls(listener, tls) {
        Ok(s) => slow_clients::limit(s),
        Err(e) => {
            tracing::error!("Cannot serve the management GUI on {}: {}", tls_addr, e);
            std::process::exit(1);
        }
    };

    info!("Management GUI listening on https://{} (certificate '{}')", tls_addr, cert_name);
    // with_connect_info, so the audit trail can say where a change came from.
    // The management interface is reached directly — there is no proxy in
    // front of it to forward an address — so the peer is the client.
    // The GUI server is the process's last word, so stopping is arranged around
    // it: whichever finishes first ends the wait, and the database is closed on
    // the way out.
    let serving = server.serve(app.into_make_service_with_connect_info::<SocketAddr>());

    tokio::select! {
        result = serving => {
            if let Err(e) = result {
                tracing::error!("Management GUI server error: {}", e);
                close_database(&db).await;
                std::process::exit(1);
            }
        }
        reason = stop_signal() => {
            info!("Stopping on {reason}");
        }
        // A restore has been staged. Closed cleanly like any stop, then exited
        // with a code systemd's Restart=on-failure answers, so the next start
        // is the one that swaps it in.
        () = backup::restart_requested() => {
            info!("Stopping to apply a restore — the service manager starts EasyWAF again");
            close_database(&db).await;
            std::process::exit(backup::RESTART_CODE);
        }
    }

    close_database(&db).await;
}

// ─── rule_page ───────────────────────────────────────────

/// Gzip for the pages that list rules, which run to megabytes of HTML once a
/// few policies hold every set: the rule library, a policy's rules and its
/// settings, the create page and All Rules.
///
/// Only those. Compressing a page that carries a secret beside text a request
/// can choose lets the compressed length give the secret away (BREACH), and a
/// rule list carries none — the rest of the interface has little to gain and
/// is left as it is.
fn rule_page() -> tower_http::compression::CompressionLayer {
    tower_http::compression::CompressionLayer::new()
}

// ─── Stopping ────────────────────────────────────────────

/// What the management interface's pages may load, and from where: itself.
const INTERFACE_CSP: &str = "default-src 'self'; \
     script-src 'self' 'unsafe-inline'; \
     style-src 'self' 'unsafe-inline'; \
     img-src 'self' data:; \
     font-src 'self'; \
     connect-src 'self'; \
     form-action 'self'; \
     base-uri 'self'; \
     frame-ancestors 'none'";

/// Wait for the signal a service manager stops a process with.
///
/// SIGTERM is what `systemctl stop` and `systemctl restart` send, and Ctrl-C is
/// what a person running it in a terminal sends. Handling both lets the process
/// finish cleanly rather than be killed where it stands.
async fn stop_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s)  => s,
            Err(e) => {
                tracing::warn!("Cannot listen for SIGTERM: {e}");
                std::future::pending::<()>().await;
                unreachable!()
            }
        };
        tokio::select! {
            _ = term.recv()             => "SIGTERM",
            _ = tokio::signal::ctrl_c() => "Ctrl-C",
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "Ctrl-C"
    }
}

/// Close the pool, which checkpoints the write-ahead log.
///
/// Without it a stopped EasyWAF would leave recent writes in `easywaf.db-wal`,
/// and the `.db` file on its own would not be the database. That is safe —
/// SQLite recovers the log on the next open — but it makes the obvious backup,
/// copying the one file, quietly incomplete. Stopping leaves a file that stands
/// on its own.
async fn close_database(db: &SqlitePool) {
    let _ = sqlx::raw_sql("PRAGMA wal_checkpoint(TRUNCATE)").execute(db).await;
    db.close().await;
    info!("Database closed");
}

// ─── spawn_https_redirect ────────────────────────────────

/// Serve nothing but redirects on the plain-HTTP management port.
///
/// An operator who types the old address, or a bookmark from before TLS, still
/// arrives somewhere useful instead of at a connection reset. Nothing else is
/// served here: the GUI itself only exists over TLS.
fn spawn_https_redirect(addr: SocketAddr, tls_port: u16) {
    let app = Router::new().fallback(move |req: axum::extract::Request| async move {
        redirect_to_https(req, tls_port)
    });

    tokio::spawn(async move {
        match tls::bind_listener(addr).and_then(axum_server::from_tcp) {
            Ok(server) => {
                info!("Management HTTP redirect listening on http://{}", addr);
                let server = slow_clients::limit(server);
                if let Err(e) = server.serve(app.into_make_service()).await {
                    tracing::error!("Management redirect server error: {}", e);
                }
            }
            // A failure here must not stop the GUI itself from serving: the
            // redirect is a convenience, the TLS listener is the product.
            Err(e) => tracing::error!(
                %addr,
                "Could not bind the management HTTP redirect port: {}", e
            ),
        }
    });
}

/// Build the redirect to the same host on the TLS port.
///
/// 307 rather than a permanent redirect: `gui_tls_port` is configurable, and a
/// permanently cached redirect would keep sending a browser to a port that no
/// longer listens, with no way to clear it but the user's cache.
fn redirect_to_https(req: axum::extract::Request, tls_port: u16) -> Response {
    let host = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let host = host_without_port(host);

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");

    if host.is_empty() {
        return (StatusCode::BAD_REQUEST, "Missing Host header").into_response();
    }

    let location = if tls_port == 443 {
        format!("https://{}{}", host, path_and_query)
    } else {
        format!("https://{}:{}{}", host, tls_port, path_and_query)
    };

    Redirect::temporary(&location).into_response()
}

/// Strip the port from a Host header value.
///
/// An IPv6 literal arrives bracketed — `[::1]:8080` — so splitting on the
/// first colon would cut the address in half. The brackets are kept, since
/// that is how the address has to appear in the redirect URL too.
fn host_without_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return match rest.find(']') {
            Some(end) => &host[..end + 2],
            None => host,
        };
    }
    host.split(':').next().unwrap_or("")
}

// ─── warn_if_default_password ────────────────────────────

/// Warn on every start while an account still has the password 0.4.x seeded.
///
/// Nothing seeds `admin`/`admin` any more — a new installation sets its own
/// password at first run — but an installation upgraded from 0.4.0 or 0.4.1 may
/// still be carrying it, and the account that has it is the one that can change
/// everything. Repeated each start rather than logged once at creation: a
/// default credential stays dangerous until it is changed, and the single start
/// that mentioned it is long out of the journal by the time anyone looks.
async fn warn_if_default_password(db: &SqlitePool) {
    if routes::account::is_default_password(db, DEFAULT_USERNAME).await {
        tracing::warn!(
            "The '{}' account is still using the password seeded by an earlier \
             version. Change it under Account in the GUI — anyone who can reach \
             the management port knows it.",
            DEFAULT_USERNAME
        );
    }
}
