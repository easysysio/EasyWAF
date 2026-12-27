// =========================================================
// ha_net.rs — EasyWAF
// How a primary and its replicas reach and trust each other.
//
// Mutual TLS on a port of its own, with a private
// certificate authority the primary creates when it becomes
// one. Each replica proves who it is with a certificate that
// authority signed for it, and the primary looks the
// certificate up on every request: removing a replica's row
// is what refuses it, with no revocation list to keep.
//
// The one moment the replica cannot yet check anything is
// joining. The code it is given covers that: half of it is a
// one-time secret the primary holds only as a hash, and half
// is the start of the authority's SHA-256, so the replica
// refuses to send the secret to anything that does not
// present a certificate from that authority. A code read off
// the screen over somebody's shoulder is good for one join,
// within the hour, and only on the network path to the real
// primary.
//
// Hostnames play no part. Replicas reach a primary by IP as
// often as by name, and the only certificate a replica
// accepts is one its own pinned authority signed, so checking
// a name on top would only add a way to get it wrong.
// =========================================================

use crate::ha::Node;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use std::sync::Arc;
use std::time::Duration;

/// The name in the primary's sync certificate, and the only one a replica
/// checks it against.
const SERVER_NAME: &str = "easywaf-ha-primary";

/// Years an HA certificate is good for. They are this deployment's own, never
/// shown to a browser, and a replica whose certificate expired would stop
/// syncing with nothing changed by anybody.
const VALID_YEARS: i64 = 20;

/// Connections the sync port serves at once. A handful of replicas need a
/// few; anything past this is somebody else, and is closed on arrival.
const MAX_CONNECTIONS: usize = 64;

// ─── The code ────────────────────────────────────────────

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn unbase32(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let v = B32.iter().position(|b| *b as char == c.to_ascii_uppercase())? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// The first half of the authority's SHA-256, which a code carries.
fn pin_of(der: &[u8]) -> [u8; 16] {
    use sha2::Digest;
    let d = sha2::Sha256::digest(der);
    let mut pin = [0u8; 16];
    pin.copy_from_slice(&d[..16]);
    pin
}

fn first_der(pem: &str) -> Result<CertificateDer<'static>, String> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .ok_or("no certificate")?
        .map_err(|e| format!("certificate: {e}"))
}

/// A new code to join, for display, and the hash of its secret to store.
pub fn new_code(ca_pem: &str) -> Result<(String, String), String> {
    let mut secret = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
    let pin = pin_of(first_der(ca_pem)?.as_ref());
    let mut both = secret.to_vec();
    both.extend_from_slice(&pin);
    let text = base32(&both);
    let grouped = text.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join("-");
    Ok((grouped, crate::channel::sha256_hex(&secret)))
}

/// A code as typed back: its secret and its pin.
fn read_code(code: &str) -> Result<([u8; 16], [u8; 16]), String> {
    let bytes = unbase32(code.trim()).ok_or("that is not a code from a primary: it has characters no code has")?;
    if bytes.len() != 32 {
        return Err("that is not a whole code from a primary: check it was copied in full".into());
    }
    let (mut secret, mut pin) = ([0u8; 16], [0u8; 16]);
    secret.copy_from_slice(&bytes[..16]);
    pin.copy_from_slice(&bytes[16..]);
    Ok((secret, pin))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|i| text.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect()
}

// ─── The authority ───────────────────────────────────────

/// What a node becoming the primary creates.
pub struct Authority {
    pub ca_name:     String,
    pub ca_cert:     String,
    pub ca_key:      String,
    pub server_cert: String,
    pub server_key:  String,
}

fn validity(p: &mut CertificateParams) {
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::days(1);
    p.not_after = now + time::Duration::days(365 * VALID_YEARS);
}

/// The authority's parameters. Rebuilt from its name to sign with: what
/// signing takes from the issuer is its name and key, and both are stored.
fn ca_params(name: &str) -> Result<CertificateParams, String> {
    let mut p = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    validity(&mut p);
    Ok(p)
}

fn leaf(name: &str, sans: Vec<String>, purpose: ExtendedKeyUsagePurpose) -> Result<CertificateParams, String> {
    let mut p = CertificateParams::new(sans).map_err(|e| e.to_string())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    p.distinguished_name = dn;
    p.is_ca = IsCa::NoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![purpose];
    validity(&mut p);
    Ok(p)
}

pub fn new_authority() -> Result<Authority, String> {
    let mut tag = [0u8; 4];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut tag);
    let ca_name = format!("EasyWAF HA {}", hex(&tag));
    let ca_key = KeyPair::generate().map_err(|e| e.to_string())?;
    let ca = ca_params(&ca_name)?.self_signed(&ca_key).map_err(|e| e.to_string())?;

    let server_key = KeyPair::generate().map_err(|e| e.to_string())?;
    let server = leaf("EasyWAF HA primary", vec![SERVER_NAME.to_string()], ExtendedKeyUsagePurpose::ServerAuth)?
        .signed_by(&server_key, &ca, &ca_key)
        .map_err(|e| e.to_string())?;

    Ok(Authority {
        ca_name,
        ca_cert: ca.pem(),
        ca_key: ca_key.serialize_pem(),
        server_cert: server.pem(),
        server_key: server_key.serialize_pem(),
    })
}

/// A certificate for a replica, signed by this primary's authority.
fn issue_client(n: &Node, name: &str) -> Result<(String, String), String> {
    let ca_key = KeyPair::from_pem(n.ca_key.as_deref().ok_or("no authority key")?).map_err(|e| e.to_string())?;
    let ca = ca_params(n.ca_name.as_deref().ok_or("no authority name")?)?
        .self_signed(&ca_key)
        .map_err(|e| e.to_string())?;
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = leaf(name, Vec::new(), ExtendedKeyUsagePurpose::ClientAuth)?
        .signed_by(&key, &ca, &ca_key)
        .map_err(|e| e.to_string())?;
    Ok((cert.pem(), key.serialize_pem()))
}

// ─── The primary's side ──────────────────────────────────

static SERVER: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>> = std::sync::Mutex::new(None);

/// Listen for replicas, on the port this node holds. Replaces a listener
/// already running.
pub async fn start_server(db: SqlitePool, logger: crate::logging::Logger) -> Result<(), String> {
    let n = crate::ha::node(&db).await;
    let chain = format!(
        "{}{}",
        n.server_cert.as_deref().ok_or("no sync certificate")?,
        n.ca_cert.as_deref().ok_or("no authority")?
    );
    let profile = crate::routes::settings::get_tls_profile(&db).await;
    let suites = crate::routes::settings::get_tls_ciphers(&db).await;
    let config = crate::tls::mutual_config(
        profile,
        &suites,
        &chain,
        n.server_key.as_deref().ok_or("no sync key")?,
        n.ca_cert.as_deref().unwrap_or(""),
    )?;
    let port = n.port as u16;
    let addr: std::net::SocketAddr = ([0, 0, 0, 0], port).into();
    let listener = crate::tls::bind_listener(addr)
        .and_then(tokio::net::TcpListener::from_std)
        .map_err(|e| format!("cannot listen on port {port}: {e}"))?;
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));

    let task = tokio::spawn(async move {
        loop {
            let (tcp, from) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("Sync port accept failed: {}", e);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                drop(tcp);
                continue;
            };
            let acceptor = acceptor.clone();
            let db = db.clone();
            let logger = logger.clone();
            tokio::spawn(async move {
                let _slot = slot;
                let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await else {
                    return;
                };
                let peer = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| crate::channel::sha256_hex(c.as_ref()));
                let svc = hyper::service::service_fn(move |req| {
                    handle(db.clone(), logger.clone(), peer.clone(), from, req)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(10))
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    if let Ok(mut s) = SERVER.lock()
        && let Some(old) = s.replace(task)
    {
        old.abort();
    }
    tracing::info!(port, "Listening for replicas");
    Ok(())
}

pub fn stop_server() {
    if let Ok(mut s) = SERVER.lock()
        && let Some(old) = s.take()
    {
        old.abort();
    }
}

type Reply = hyper::Response<axum::body::Body>;

fn reply(status: u16, body: impl Into<axum::body::Body>) -> Reply {
    hyper::Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(body.into())
        .unwrap_or_else(|_| hyper::Response::new(axum::body::Body::empty()))
}

#[derive(Serialize, Deserialize)]
struct EnrolRequest {
    /// The code's secret, in hex.
    secret: String,
}

/// What a replica is given when it joins.
#[derive(Serialize, Deserialize)]
pub struct Enrolled {
    pub name:        String,
    pub ca_cert:     String,
    pub client_cert: String,
    pub client_key:  String,
}

async fn handle(
    db: SqlitePool,
    logger: crate::logging::Logger,
    peer: Option<String>,
    from: std::net::SocketAddr,
    req: hyper::Request<hyper::body::Incoming>,
) -> Result<Reply, std::convert::Infallible> {
    if crate::ha::role() != crate::ha::Role::Primary {
        return Ok(reply(503, "this node is no longer the primary"));
    }
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let header = |name: &str| {
        req.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(128).collect::<String>()
    };
    let have = header("x-easywaf-have");
    let version = header("x-easywaf-version");

    if method == hyper::Method::POST && path == "/enrol" {
        let body = axum::body::to_bytes(axum::body::Body::new(req.into_body()), 16 * 1024).await;
        return Ok(enrol_reply(&db, &logger, from, body.ok()).await);
    }

    // Everything else is for a replica that has joined.
    let Some(fingerprint) = peer else {
        return Ok(reply(401, "a replica's certificate is needed"));
    };
    let known = sqlx::query("SELECT id, name FROM ha_peers WHERE fingerprint = ?")
        .bind(&fingerprint)
        .fetch_optional(&db)
        .await
        .ok()
        .flatten();
    let Some(known) = known else {
        tracing::warn!(from = %from, "A replica the primary does not list asked to sync");
        return Ok(reply(403, "the primary does not list this replica: it was removed there"));
    };
    let id: i64 = known.get("id");

    if method == hyper::Method::GET && path == "/config" {
        let snap = match crate::ha::snapshot(&db).await {
            Ok(s) => s,
            Err(e) => return Ok(reply(500, format!("the primary could not read its configuration: {e}"))),
        };
        let bytes = snap.to_bytes();
        let digest = crate::ha::hash(&bytes);
        let _ = sqlx::query(
            "UPDATE ha_peers SET last_seen = datetime('now'), last_address = ?, last_version = ?, last_hash = ?
             WHERE id = ?",
        )
        .bind(from.ip().to_string())
        .bind(&version)
        .bind(&have)
        .bind(id)
        .execute(&db)
        .await;
        if have == digest {
            return Ok(reply(304, ""));
        }
        let name: String = known.get("name");
        tracing::info!(replica = %name, hash = crate::channel::short(&digest), "Sending the configuration to a replica");
        logger.audit(crate::audit::sync_line(&name, "replica", &from.ip().to_string(), "/config", "ok",
            &format!("sent configuration {}", crate::channel::short(&digest))));
        let r = hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .header("x-easywaf-hash", &digest)
            .body(axum::body::Body::from(bytes))
            .unwrap_or_else(|_| reply(500, "response"));
        return Ok(r);
    }

    if method == hyper::Method::GET
        && let Some(token) = path.strip_prefix("/acme/")
    {
        return Ok(match crate::acme::answer(token) {
            Some(a) => reply(200, a),
            None => reply(404, ""),
        });
    }
    Ok(reply(404, "not found"))
}

async fn enrol_reply(
    db: &SqlitePool,
    logger: &crate::logging::Logger,
    from: std::net::SocketAddr,
    body: Option<axum::body::Bytes>,
) -> Reply {
    let refuse = || async {
        // Not worth guessing at: a code is 128 bits, and this makes trying
        // slower still.
        tokio::time::sleep(Duration::from_millis(500)).await;
        tracing::warn!(from = %from, "Refused a replica's code");
        logger.audit(crate::audit::sync_line("-", "replica", &from.ip().to_string(), "/enrol", "refused",
            "a code that is wrong, used or expired"));
        reply(403, "the primary does not accept that code: it is wrong, used, or more than an hour old")
    };
    let Some(req) = body.and_then(|b| serde_json::from_slice::<EnrolRequest>(&b).ok()) else {
        return reply(400, "not an enrolment request");
    };
    let Some(secret) = unhex(&req.secret) else { return refuse().await };
    let hash = crate::channel::sha256_hex(&secret);
    let row = sqlx::query(
        "SELECT id, name FROM ha_peers
         WHERE code_hash = ? AND fingerprint IS NULL AND code_expires > datetime('now')",
    )
    .bind(&hash)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some(row) = row else { return refuse().await };
    let (id, name): (i64, String) = (row.get("id"), row.get("name"));

    let n = crate::ha::node(db).await;
    let (cert, key) = match issue_client(&n, &name) {
        Ok(x) => x,
        Err(e) => return reply(500, format!("the primary could not issue a certificate: {e}")),
    };
    let fingerprint = match first_der(&cert) {
        Ok(d) => crate::channel::sha256_hex(d.as_ref()),
        Err(e) => return reply(500, e),
    };
    let stored = sqlx::query(
        "UPDATE ha_peers SET fingerprint = ?, enrolled_at = datetime('now'), code_hash = NULL,
             code_expires = NULL, last_address = ? WHERE id = ? AND fingerprint IS NULL",
    )
    .bind(&fingerprint)
    .bind(from.ip().to_string())
    .bind(id)
    .execute(db)
    .await;
    if !matches!(stored, Ok(r) if r.rows_affected() == 1) {
        return refuse().await;
    }
    tracing::info!(replica = %name, from = %from, "A replica joined");
    logger.audit(crate::audit::sync_line(&name, "replica", &from.ip().to_string(), "/enrol", "ok", "joined"));
    let body = Enrolled { name, ca_cert: n.ca_cert.unwrap_or_default(), client_cert: cert, client_key: key };
    hyper::Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(serde_json::to_vec(&body).unwrap_or_default()))
        .unwrap_or_else(|_| reply(500, "response"))
}

// ─── The replica's side ──────────────────────────────────

/// Accepts the primary's certificate if it chains to the pinned authority:
/// the stored one once joined, or while joining, the one in the presented
/// chain whose hash the code carries.
#[derive(Debug)]
struct PrimaryVerifier {
    ca:  Option<CertificateDer<'static>>,
    pin: Option<[u8; 16]>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PrimaryVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let ca = match (&self.ca, &self.pin) {
            (Some(ca), _) => ca.clone(),
            (None, Some(pin)) => intermediates
                .iter()
                .find(|c| &pin_of(c.as_ref()) == pin)
                .map(|c| c.clone().into_owned())
                .ok_or_else(|| {
                    rustls::Error::General(
                        "the server at that address is not the primary that issued the code".into(),
                    )
                })?,
            (None, None) => return Err(rustls::Error::General("no authority to check the primary against".into())),
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca).map_err(|e| rustls::Error::General(format!("the primary's authority: {e}")))?;
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
            .build()
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        let name = ServerName::try_from(SERVER_NAME).map_err(|e| rustls::Error::General(e.to_string()))?;
        inner.verify_server_cert(end_entity, &[], &name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn client_with(verifier: PrimaryVerifier, identity: Option<(&str, &str)>, timeout: Duration) -> Result<reqwest::Client, String> {
    let builder = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let config = match identity {
        Some((cert, key)) => {
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert.as_bytes())
                .collect::<Result<_, _>>()
                .map_err(|e| format!("this node's certificate: {e}"))?;
            let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|e| format!("this node's key: {e}"))?;
            builder.with_client_auth_cert(chain, key).map_err(|e| e.to_string())?
        }
        None => builder.with_no_client_auth(),
    };
    reqwest::Client::builder()
        .use_preconfigured_tls(config)
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn joined_client(n: &Node, timeout: Duration) -> Result<(reqwest::Client, String), String> {
    let address = n.primary_address.clone().ok_or("this node has no primary")?;
    let ca = first_der(n.ca_cert.as_deref().ok_or("this node holds no authority")?)?;
    let client = client_with(
        PrimaryVerifier { ca: Some(ca), pin: None, provider: provider() },
        Some((n.client_cert.as_deref().unwrap_or(""), n.client_key.as_deref().unwrap_or(""))),
        timeout,
    )?;
    Ok((client, address))
}

/// `host`, `host:port`, or either with https:// in front, as somebody types
/// it. The port defaults to the primary's default one.
pub fn normalise_address(raw: &str) -> Result<String, String> {
    let a = raw.trim().trim_start_matches("https://").trim_end_matches('/');
    if a.is_empty() || a.contains('/') || a.contains(char::is_whitespace) {
        return Err("give the primary's address as a host name or IP address, with :port if it is not 8444".into());
    }
    let has_port = if a.starts_with('[') { a.contains("]:") } else { a.matches(':').count() == 1 };
    if a.matches(':').count() > 1 && !a.starts_with('[') {
        return Err("put an IPv6 address in brackets, as [2001:db8::1]:8444".into());
    }
    Ok(if has_port { a.to_string() } else { format!("{a}:{}", crate::ha::DEFAULT_PORT) })
}

fn transport(e: reqwest::Error) -> String {
    // The TLS refusal is the useful part, and reqwest puts it at the end of
    // its chain of causes.
    let mut msg = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        msg = s.to_string();
        source = s.source();
    }
    format!("could not reach the primary: {msg}")
}

/// Join: send the code's secret to the primary the code names.
pub async fn enrol(address: &str, code: &str) -> Result<Enrolled, String> {
    let (secret, pin) = read_code(code)?;
    let client = client_with(PrimaryVerifier { ca: None, pin: Some(pin), provider: provider() }, None, Duration::from_secs(30))?;
    let r = client
        .post(format!("https://{address}/enrol"))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&EnrolRequest { secret: hex(&secret) }).unwrap_or_default())
        .send()
        .await
        .map_err(transport)?;
    let status = r.status();
    let text = r.text().await.map_err(transport)?;
    if !status.is_success() {
        return Err(text.chars().take(300).collect());
    }
    serde_json::from_str(&text).map_err(|e| format!("the primary's answer could not be read: {e}"))
}

/// Ask the primary for its configuration. `None` when it is what this node
/// last applied.
pub async fn fetch(n: &Node) -> Result<Option<(Vec<u8>, String)>, String> {
    let (client, address) = joined_client(n, Duration::from_secs(120))?;
    let r = client
        .get(format!("https://{address}/config"))
        .header("x-easywaf-have", n.applied_hash.as_deref().unwrap_or(""))
        .header("x-easywaf-version", env!("CARGO_PKG_VERSION"))
        .send()
        .await
        .map_err(transport)?;
    match r.status().as_u16() {
        304 => Ok(None),
        200 => {
            let said = r.headers().get("x-easywaf-hash").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let bytes = r.bytes().await.map_err(transport)?.to_vec();
            let digest = crate::ha::hash(&bytes);
            if !said.is_empty() && said != digest {
                return Err("the configuration arrived damaged".into());
            }
            Ok(Some((bytes, digest)))
        }
        _ => {
            let status = r.status();
            let text = r.text().await.unwrap_or_default();
            Err(format!("the primary answered {}: {}", status.as_u16(), text.chars().take(300).collect::<String>()))
        }
    }
}

/// The primary's answer to an ACME challenge. The CA may reach any node
/// behind the load balancer, and only the primary, which renews, holds the
/// token.
pub async fn acme_from_primary(db: &SqlitePool, token: &str) -> Option<String> {
    if token.len() > 256 || !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return None;
    }
    let n = crate::ha::node(db).await;
    let (client, address) = joined_client(&n, Duration::from_secs(5)).ok()?;
    let r = client.get(format!("https://{address}/acme/{token}")).send().await.ok()?;
    if !r.status().is_success() {
        return None;
    }
    r.text().await.ok()
}

// ─── Tests ───────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    async fn scratch() -> SqlitePool {
        let url = format!(
            "sqlite://{}?mode=rwc",
            std::env::temp_dir()
                .join(format!("easywaf-ha-net-{}-{}.db", std::process::id(), rand::random::<u64>()))
                .display()
        );
        let db = crate::db::init(&url).await;
        crate::auth::ensure_secret(&db).await;
        db
    }

    #[tokio::test]
    async fn a_replica_joins_copies_and_is_refused_once_removed() {
        let primary = scratch().await;
        let replica = scratch().await;
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        crate::ha::become_primary(&primary, port, crate::logging::Logger::disabled()).await.unwrap();
        let address = format!("127.0.0.1:{port}");

        // A code for another primary is refused before its secret is sent.
        let other = new_authority().unwrap();
        let (foreign, _) = new_code(&other.ca_cert).unwrap();
        let e = enrol(&address, &foreign).await.err().expect("a code for another primary was accepted");
        assert!(e.contains("not the primary that issued the code"), "{e}");

        let code = crate::ha::add_peer(&primary, "waf2").await.unwrap();
        let joined = enrol(&address, &code).await.unwrap();
        assert_eq!(joined.name, "waf2");
        let again = enrol(&address, &code).await.err().expect("a code was used twice");
        assert!(again.contains("does not accept that code"), "{again}");

        sqlx::query("UPDATE ha_node SET role = 'replica', primary_address = ?, ca_cert = ?, client_cert = ?, client_key = ?")
            .bind(&address).bind(&joined.ca_cert).bind(&joined.client_cert).bind(&joined.client_key)
            .execute(&replica).await.unwrap();
        let mut n = crate::ha::node(&replica).await;
        let (bytes, digest) = fetch(&n).await.unwrap().expect("nothing was sent to a new replica");
        let snap: crate::ha::Snapshot = serde_json::from_slice(&bytes).unwrap();
        assert!(snap.tables.contains_key("sites"));
        n.applied_hash = Some(digest);
        assert!(fetch(&n).await.unwrap().is_none(), "an unchanged configuration was sent again");

        crate::acme::publish("tok-abc_123", "tok-abc_123.thumbprint");
        assert_eq!(acme_from_primary(&replica, "tok-abc_123").await.as_deref(), Some("tok-abc_123.thumbprint"));
        crate::acme::withdraw("tok-abc_123");
        assert_eq!(acme_from_primary(&replica, "tok-abc_123").await, None);

        let id = crate::ha::peers(&primary).await[0].id;
        crate::ha::remove_peer(&primary, id).await.unwrap();
        let e = fetch(&n).await.expect_err("a removed replica was still sent the configuration");
        assert!(e.contains("removed"), "{e}");

        stop_server();
        crate::ha::reset(&primary).await.unwrap();
    }

    #[test]
    fn base32_round_trips() {
        for n in 0..40usize {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(unbase32(&base32(&bytes)).unwrap()[..n], bytes[..]);
        }
    }

    #[test]
    fn a_code_carries_its_secret_and_the_authority_pin() {
        let a = new_authority().unwrap();
        let (code, stored) = new_code(&a.ca_cert).unwrap();
        let (secret, pin) = read_code(&code.to_lowercase()).unwrap();
        assert_eq!(crate::channel::sha256_hex(&secret), stored);
        assert_eq!(pin, pin_of(first_der(&a.ca_cert).unwrap().as_ref()));
        assert!(read_code(&code[..code.len() - 5]).is_err(), "a cut-off code was read");
        assert!(read_code("not a code!").is_err());
    }

    #[test]
    fn addresses_get_the_default_port() {
        assert_eq!(normalise_address("10.0.0.2").unwrap(), "10.0.0.2:8444");
        assert_eq!(normalise_address(" https://waf1.lan:9000/ ").unwrap(), "waf1.lan:9000");
        assert_eq!(normalise_address("[2001:db8::1]").unwrap(), "[2001:db8::1]:8444");
        assert_eq!(normalise_address("[2001:db8::1]:9").unwrap(), "[2001:db8::1]:9");
        assert!(normalise_address("2001:db8::1").is_err());
        assert!(normalise_address("waf1/x").is_err());
    }

    #[test]
    fn a_replica_certificate_chains_to_the_authority() {
        let a = new_authority().unwrap();
        let n = Node { ca_name: Some(a.ca_name.clone()), ca_key: Some(a.ca_key.clone()), ..Default::default() };
        let (cert, _key) = issue_client(&n, "waf2").unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(first_der(&a.ca_cert).unwrap()).unwrap();
        let v = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
        v.verify_client_cert(&first_der(&cert).unwrap(), &[], UnixTime::now())
            .expect("the primary would refuse the certificate it issued");

        // And one from another primary's authority is refused.
        let other = new_authority().unwrap();
        let m = Node { ca_name: Some(other.ca_name), ca_key: Some(other.ca_key), ..Default::default() };
        let (foreign, _) = issue_client(&m, "waf2").unwrap();
        assert!(v.verify_client_cert(&first_der(&foreign).unwrap(), &[], UnixTime::now()).is_err());
    }
}
