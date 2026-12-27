// =========================================================
// tls.rs — EasyWAF
// TLS for proxied sites: SNI certificate selection and the
// appliance-wide TLS profile.
//
// Many sites can share one HTTPS port, each presenting its
// own certificate. rustls decides which to present from the
// server name in the ClientHello, so the mapping from name
// to certificate has to be resolvable synchronously and
// without touching the database — `ResolvesServerCert` is a
// blocking trait method on the handshake path. It is
// therefore an in-memory map, rebuilt by `reload` whenever a
// site or certificate changes.
//
// The TLS version and cipher suites are NOT per site. rustls
// fixes them on the listener when the port is bound, before
// any server name is known, so they are one appliance-wide
// setting rather than a per-site choice.
// =========================================================

use crate::error::Result;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, SupportedCipherSuite};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

/// Server name (lower-cased) to the certificate that site presents.
type CertMap = RwLock<HashMap<String, Arc<CertifiedKey>>>;

static CERTS: OnceLock<CertMap> = OnceLock::new();

fn certs() -> &'static CertMap {
    CERTS.get_or_init(|| RwLock::new(HashMap::new()))
}

// ─── TlsProfile ──────────────────────────────────────────

/// Which TLS versions a listener accepts.
///
/// rustls implements no weak ciphers — there is no RC4, 3DES, CBC-SHA1, or
/// anything below TLS 1.2 to choose from — so this is a version floor rather
/// than an OpenSSL-style security level. Which of the strong suites are
/// offered is a separate setting; see `parse_suites`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsProfile {
    /// TLS 1.2 and 1.3. The default: 1.3 where the client supports it, 1.2 for
    /// everything else.
    Compatible,
    /// TLS 1.3 only. Refuses 1.2 clients outright.
    Modern,
}

impl TlsProfile {
    /// Parse the stored setting, falling back to the safer-to-serve option.
    ///
    /// An unrecognised value becomes `Compatible` rather than `Modern`: a
    /// typo in a setting should not start refusing connections from clients
    /// that were working a moment ago.
    pub fn from_setting(value: &str) -> Self {
        match value.trim().to_lowercase().as_str() {
            "modern" => TlsProfile::Modern,
            _ => TlsProfile::Compatible,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            TlsProfile::Modern => "modern",
            TlsProfile::Compatible => "compatible",
        }
    }
}

// ─── Cipher suites ───────────────────────────────────────

/// Every cipher suite this build can offer, in rustls's preference order.
///
/// Derived from the provider rather than hard-coded, so the list stays correct
/// if rustls adds or removes one. Note what is absent: there are **no CBC
/// suites at all**, and no TLS 1.2 suite without forward secrecy — every one
/// is ECDHE with AEAD. A policy that forbids CBC is therefore satisfied by
/// construction here, whatever is selected.
pub fn all_suites() -> Vec<SupportedCipherSuite> {
    rustls::crypto::ring::default_provider().cipher_suites
}

/// The IANA-style name of a suite, e.g. `TLS13_AES_128_GCM_SHA256`.
pub fn suite_name(suite: &SupportedCipherSuite) -> String {
    format!("{:?}", suite.suite())
}

/// Every suite name, space-separated — what an unset configuration means.
pub fn all_suite_names() -> String {
    all_suites()
        .iter()
        .map(suite_name)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Resolve a configured suite list into rustls suites.
///
/// Accepts names separated by spaces, commas or newlines, so a list can be
/// pasted from a policy document without reformatting. An empty configuration
/// means every supported suite.
///
/// Unknown names are an error rather than being skipped: a compliance policy
/// that names a suite this build cannot offer is a mismatch the operator has
/// to know about, and silently ignoring the name would leave them believing a
/// restriction is in force that is not.
pub fn parse_suites(configured: &str) -> std::result::Result<Vec<SupportedCipherSuite>, String> {
    let wanted: Vec<String> = configured
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(|t| t.trim().to_uppercase())
        .filter(|t| !t.is_empty())
        .collect();

    if wanted.is_empty() {
        return Ok(all_suites());
    }

    let available = all_suites();
    let mut chosen = Vec::new();
    let mut unknown = Vec::new();

    for name in &wanted {
        match available.iter().find(|s| suite_name(s).eq_ignore_ascii_case(name)) {
            // Preserve rustls's own preference order rather than the order the
            // operator happened to type: the server picks from its list, and
            // rustls orders by strength.
            Some(s) => {
                if !chosen.iter().any(|c| suite_name(c) == suite_name(s)) {
                    chosen.push(*s);
                }
            }
            None => unknown.push(name.clone()),
        }
    }

    if !unknown.is_empty() {
        return Err(format!(
            "not supported by this build: {}. Available: {}",
            unknown.join(", "),
            all_suite_names()
        ));
    }

    if chosen.is_empty() {
        return Err("no cipher suites selected — TLS could not be negotiated at all".to_string());
    }

    chosen.sort_by_key(|s| {
        available
            .iter()
            .position(|a| suite_name(a) == suite_name(s))
            .unwrap_or(usize::MAX)
    });
    Ok(chosen)
}

/// Whether a selection can actually negotiate under a version floor.
///
/// TLS 1.3 and 1.2 use disjoint suites, so "modern" with only 1.2 suites
/// selected would refuse every connection while looking configured.
pub fn suites_usable_with(profile: TlsProfile, suites: &[SupportedCipherSuite]) -> bool {
    let has_13 = suites.iter().any(|s| matches!(s, SupportedCipherSuite::Tls13(_)));
    match profile {
        TlsProfile::Modern => has_13,
        // Compatible negotiates 1.3 where it can and 1.2 otherwise, so either
        // family alone still serves someone.
        TlsProfile::Compatible => !suites.is_empty(),
    }
}

// ─── SniResolver ─────────────────────────────────────────

/// Chooses the certificate to present from the ClientHello's server name.
#[derive(Debug)]
pub struct SniResolver;

impl ResolvesServerCert for SniResolver {
    /// Returns None when the client sent no server name, or named a site with
    /// no certificate. rustls then fails the handshake, which is the correct
    /// outcome: presenting some other site's certificate would be worse than
    /// refusing.
    fn resolve(&self, hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?.to_lowercase();
        certs().read().ok()?.get(&name).cloned()
    }
}

/// Whether a handshake for this server name would be given a certificate.
#[cfg(test)]
pub(crate) fn serves(name: &str) -> bool {
    certs().read().is_ok_and(|m| m.contains_key(&name.to_lowercase()))
}

// ─── server_config ───────────────────────────────────────

/// Build the TLS configuration a listener is bound with.
pub fn server_config(profile: TlsProfile, suites: &[SupportedCipherSuite]) -> Arc<ServerConfig> {
    Arc::new(
        base_builder(profile, suites)
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SniResolver)),
    )
}

/// A TLS configuration presenting one fixed certificate — the management
/// interface, which serves a single name rather than resolving by SNI.
///
/// It honours the same profile and suite selection as the proxied sites: a
/// policy that restricts ciphers almost certainly means the administrative
/// interface too, and it would be strange for the appliance's own front door
/// to be the exception.
pub fn single_cert_config(
    profile: TlsProfile,
    suites: &[SupportedCipherSuite],
    cert_pem: &str,
    key_pem: &str,
) -> std::result::Result<Arc<ServerConfig>, String> {
    let (chain, key) = parse_pem(cert_pem, key_pem)?;
    base_builder(profile, suites)
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map(Arc::new)
        .map_err(|e| format!("TLS configuration: {e}"))
}

/// A server that asks for a client certificate from `ca_pem`'s authority and
/// lets one without connect too: the sync port, where a replica joining has
/// no certificate yet and every other request is refused without one.
pub(crate) fn mutual_config(
    profile: TlsProfile,
    suites: &[SupportedCipherSuite],
    chain_pem: &str,
    key_pem: &str,
    ca_pem: &str,
) -> std::result::Result<Arc<ServerConfig>, String> {
    let (chain, key) = parse_pem(chain_pem, key_pem)?;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(c.map_err(|e| format!("authority PEM: {e}"))?).map_err(|e| format!("authority: {e}"))?;
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .allow_unauthenticated()
        .build()
        .map_err(|e| format!("client verification: {e}"))?;
    base_builder(profile, suites)
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map(Arc::new)
        .map_err(|e| format!("TLS configuration: {e}"))
}

/// Shared construction of the builder, so both listener kinds get identical
/// version and cipher handling.
fn base_builder(
    profile: TlsProfile,
    suites: &[SupportedCipherSuite],
) -> rustls::ConfigBuilder<ServerConfig, rustls::WantsVerifier> {
    let provider = rustls::crypto::CryptoProvider {
        cipher_suites: suites.to_vec(),
        ..rustls::crypto::ring::default_provider()
    };

    let versions: &[&rustls::SupportedProtocolVersion] = match profile {
        TlsProfile::Modern => &[&rustls::version::TLS13],
        TlsProfile::Compatible => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };

    ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        // Only fails when the provider offers nothing usable for the versions
        // asked for, which the settings form rejects before it can be stored.
        .expect("TLS provider supports the configured versions")
}

/// Bind a TCP listener ready to be handed to `axum_server::from_tcp_rustls`.
///
/// The socket must be non-blocking. axum-server 0.8 adopts it with tokio's
/// `TcpListener::from_std`, which panics on a blocking socket — and
/// `std::net::TcpListener::bind` returns a blocking one. Nothing in the type
/// system catches this: it compiles, binds, logs that it is listening, and
/// panics on the first connection attempt.
///
/// Bound here rather than left to `serve()` so a port already in use is an
/// error the caller can report against the port, instead of a panic from
/// inside the server after it has claimed to be listening.
pub fn bind_listener(addr: std::net::SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let listener = std::net::TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

// ─── reload ──────────────────────────────────────────────

/// Rebuild the server-name to certificate map from the database.
///
/// Called at startup and after any change to a site or a certificate. A site
/// whose certificate is missing or unparseable is left out with a warning
/// rather than aborting the rebuild — one bad certificate must not take TLS
/// down for every other site sharing the port.
pub async fn reload(db: &SqlitePool) -> Result<usize> {
    // Aliases are unioned in rather than joined: a site answering for three
    // names presents the same certificate on all three, and SNI is matched on
    // the name the client asked for. A site whose certificate does not cover
    // an alias still serves it here — and fails in the client's browser, which
    // is the honest place for that to show up.
    let rows = sqlx::query!(
        r#"SELECT s.server_name as "server_name!",
                  c.name        as "cert_name!",
                  c.cert_pem,
                  c.key_pem
           FROM   sites s
           JOIN   certs c ON c.id = s.cert_id
           WHERE  s.enabled = 1 AND s.tls_port IS NOT NULL

           UNION ALL

           SELECT a.name  as "server_name!",
                  c.name  as "cert_name!",
                  c.cert_pem,
                  c.key_pem
           FROM   site_aliases a
           JOIN   sites s ON s.id = a.site_id
           JOIN   certs c ON c.id = s.cert_id
           WHERE  s.enabled = 1 AND s.tls_port IS NOT NULL"#
    )
    .fetch_all(db)
    .await?;

    let mut map: HashMap<String, Arc<CertifiedKey>> = HashMap::new();

    for r in rows {
        let (Some(cert_pem), Some(key_pem)) = (r.cert_pem, r.key_pem) else {
            tracing::warn!(
                site = %r.server_name,
                cert = %r.cert_name,
                "TLS: certificate has no PEM content — site will not serve HTTPS"
            );
            continue;
        };

        match certified_key(&cert_pem, &key_pem) {
            Ok(key) => {
                map.insert(r.server_name.to_lowercase(), Arc::new(key));
            }
            Err(e) => tracing::warn!(
                site = %r.server_name,
                cert = %r.cert_name,
                "TLS: certificate could not be loaded ({}) — site will not serve HTTPS",
                e
            ),
        }
    }

    let count = map.len();
    if let Ok(mut slot) = certs().write() {
        *slot = map;
    }
    tracing::info!(sites = count, "TLS: certificate map reloaded");
    // What is served just changed, so what the navigation warns about may have.
    crate::cert_watch::refresh(db).await;
    Ok(count)
}

// ─── certified_key ───────────────────────────────────────

/// Parse a PEM certificate chain and private key into a rustls key.
fn certified_key(cert_pem: &str, key_pem: &str) -> std::result::Result<CertifiedKey, String> {
    let (chain, key) = parse_pem(cert_pem, key_pem)?;
    let signing_key = any_supported_type(&key).map_err(|e| {
        if ec_curve_spelled_out(&key) {
            "this EC key spells its curve out in full instead of naming it. TLS \
             clients, browsers included, accept only named curves such as P-256, and \
             so does EasyWAF. OpenSSL and LibreSSL write keys this way unless told not \
             to: generate a new key with -pkeyopt ec_param_enc:named_curve and issue \
             the certificate again from it — the certificate carries the same spelled-out \
             curve, so converting the key alone would leave the two not matching."
                .to_string()
        } else {
            format!("unsupported key type: {e}")
        }
    })?;
    Ok(CertifiedKey::new(chain, signing_key))
}

/// Whether an EC private key gives its curve as explicit parameters rather
/// than a curve name.
///
/// Worth recognising because the refusal it causes reads "failed to parse
/// private key as RSA, ECDSA, or EdDSA" — for a key that *is* ECDSA, which
/// sends people looking in the wrong place. The curve sits in one of two
/// spots depending on how the key is wrapped; a name is an OID (tag 0x06), and
/// spelled out it is a SEQUENCE (tag 0x30).
///
/// Found by walking the structure field by field, not by searching for a tag
/// byte: the private key before the curve is random bytes, and about one key in
/// ten has the byte a search would stop on.
fn ec_curve_spelled_out(key: &PrivateKeyDer<'_>) -> bool {
    const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let der = key.secret_der();
    let curve_tag = || -> Option<u8> {
        let (_, mut at, _) = der_element(der, 0, 0x30)?;
        match key {
            // PrivateKeyInfo: version, then AlgorithmIdentifier { id-ecPublicKey, curve }.
            PrivateKeyDer::Pkcs8(_) => {
                (_, _, at) = der_element(der, at, 0x02)?;
                let (_, alg, _) = der_element(der, at, 0x30)?;
                let (_, oid, after) = der_element(der, alg, 0x06)?;
                if der.get(oid..after)? != EC_PUBLIC_KEY {
                    return None;
                }
                der.get(after).copied()
            }
            // ECPrivateKey: version, the private key, then [0] { curve }.
            PrivateKeyDer::Sec1(_) => {
                (_, _, at) = der_element(der, at, 0x02)?;
                (_, _, at) = der_element(der, at, 0x04)?;
                let (_, params, _) = der_element(der, at, 0xA0)?;
                der.get(params).copied()
            }
            _ => None,
        }
    };
    curve_tag() == Some(0x30)
}

/// One DER element at `at`, if its tag is `tag`: (tag, where its content
/// starts, where the next element starts).
fn der_element(der: &[u8], at: usize, tag: u8) -> Option<(u8, usize, usize)> {
    if *der.get(at)? != tag {
        return None;
    }
    let first = *der.get(at + 1)? as usize;
    let (len, start) = if first < 0x80 {
        (first, at + 2)
    } else {
        // Long form: the low bits say how many length bytes follow. A key is
        // never large enough to need more than two.
        let n = first & 0x7F;
        if n == 0 || n > 2 {
            return None;
        }
        let len = der.get(at + 2..at + 2 + n)?.iter().fold(0, |acc, b| acc << 8 | *b as usize);
        (len, at + 2 + n)
    };
    (start + len <= der.len()).then_some((tag, start, start + len))
}

/// Check that a stored certificate and key can actually serve TLS.
///
/// Used before a certificate is accepted for the management interface, so an
/// unusable one is refused while the operator is still on the page rather than
/// discovered at the next start, when the GUI that could fix it is the thing
/// that fails.
pub fn validate_pem(cert_pem: &str, key_pem: &str) -> std::result::Result<(), String> {
    let ck = certified_key(cert_pem, key_pem)?;

    // Both halves parsing is not enough: a certificate and a key can each be
    // perfectly valid and belong to different pairs. rustls compares the
    // SubjectPublicKeyInfo of the key against the certificate's, which is the
    // only thing that actually establishes they go together.
    //
    // Caught here rather than at the handshake, where the symptom is every
    // client failing to connect with a signature error and nothing pointing at
    // the certificate as the cause.
    ck.keys_match().map_err(|e| match e {
        rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch) =>
            "the private key does not belong to this certificate".to_string(),
        rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown) =>
            "the key type could not be checked against the certificate".to_string(),
        // Anything else means the certificate itself could not be read far
        // enough to compare, so reporting it as a key mismatch would send
        // someone looking at the wrong half.
        other => {
            let text = other.to_string();
            if text.contains("UnsupportedCertVersion") {
                "this is an X.509 v1 certificate. TLS requires v3 — one generated \
                 with no extensions at all, which a real CA never issues. Regenerate \
                 it with a subjectAltName."
                    .to_string()
            } else {
                format!("the certificate could not be read: {text}")
            }
        }
    })
}

/// Decode a stored certificate into the chain and key rustls wants.
///
/// Shared by both listener kinds: SNI needs a `CertifiedKey`, a single-name
/// listener needs the chain and key separately, and neither should differ in
/// what it accepts as a valid certificate.
fn parse_pem(
    cert_pem: &str,
    key_pem: &str,
) -> std::result::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| format!("certificate PEM: {e}"))?;

    if chain.is_empty() {
        return Err("no certificate found in PEM".to_string());
    }

    // A missing key arrives as NoItemsFound, whose own wording says nothing
    // about what was being looked for. The distinction matters when someone
    // has pasted a certificate into the key field.
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| match e {
        rustls::pki_types::pem::Error::NoItemsFound => "no private key found in PEM".to_string(),
        other => format!("private key PEM: {other}"),
    })?;

    Ok((chain, key))
}

// ─── Tests ───────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #[test]
    fn the_restriction_reaches_the_listener_configuration() {
        // The setting is only worth anything if it survives into the config a
        // socket is actually bound with — assert on the built ServerConfig
        // rather than trusting that the builder honoured the provider.
        let chosen = parse_suites("TLS13_AES_256_GCM_SHA384").unwrap();
        let cfg = server_config(TlsProfile::Modern, &chosen);
        let offered: Vec<String> = cfg.crypto_provider().cipher_suites.iter().map(suite_name).collect();
        assert_eq!(offered, vec!["TLS13_AES_256_GCM_SHA384"]);
    }

    #[test]
    fn empty_configuration_means_every_suite() {
        assert_eq!(parse_suites("  ").unwrap().len(), all_suites().len());
    }

    #[test]
    fn unknown_suite_is_rejected_not_ignored() {
        // An operator pasting a policy that names a suite rustls does not have
        // must be told, not left believing the restriction took effect.
        let err = parse_suites("TLS_RSA_WITH_AES_128_CBC_SHA").unwrap_err();
        assert!(err.contains("not supported"), "{err}");
    }

    #[test]
    fn names_are_parsed_regardless_of_separator_or_case() {
        let a = parse_suites("TLS13_AES_128_GCM_SHA256, tls13_aes_256_gcm_sha384").unwrap();
        let b = parse_suites("TLS13_AES_256_GCM_SHA384 TLS13_AES_128_GCM_SHA256").unwrap();
        assert_eq!(a.len(), 2);
        // Both orderings normalise to rustls's own preference order.
        assert_eq!(
            a.iter().map(suite_name).collect::<Vec<_>>(),
            b.iter().map(suite_name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn duplicates_collapse() {
        let s = parse_suites("TLS13_AES_128_GCM_SHA256 TLS13_AES_128_GCM_SHA256").unwrap();
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn modern_needs_a_tls13_suite() {
        // TLS 1.3 and 1.2 use disjoint suites, so a 1.2-only selection under
        // the TLS 1.3-only profile would refuse every connection.
        let only_12 = parse_suites("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").unwrap();
        assert!(!suites_usable_with(TlsProfile::Modern, &only_12));
        assert!(suites_usable_with(TlsProfile::Compatible, &only_12));

        let with_13 = parse_suites("TLS13_AES_128_GCM_SHA256").unwrap();
        assert!(suites_usable_with(TlsProfile::Modern, &with_13));
    }

    #[test]
    fn no_cbc_or_legacy_suite_can_be_selected() {
        // The compliance claim made in the GUI, asserted rather than assumed:
        // there is nothing weak in the provider to select in the first place.
        for name in all_suites().iter().map(suite_name) {
            for banned in ["CBC", "RC4", "3DES", "NULL", "MD5"] {
                assert!(!name.contains(banned), "{name} contains {banned}");
            }
        }
    }

    use super::*;

    /// An unrecognised or empty profile must fall back to accepting more
    /// clients, not fewer — a bad setting should not refuse connections that
    /// were working.
    /// A certificate and its own key, plus a key from a different pair.
    fn pair() -> (String, String, String) {
        use rcgen::{CertificateParams, KeyPair};
        let k1 = KeyPair::generate().unwrap();
        let c1 = CertificateParams::new(vec!["a.example.com".into()])
            .unwrap()
            .self_signed(&k1)
            .unwrap();
        let k2 = KeyPair::generate().unwrap();
        (c1.pem(), k1.serialize_pem(), k2.serialize_pem())
    }

    #[test]
    fn a_matching_pair_is_accepted() {
        let (cert, key, _) = pair();
        assert!(validate_pem(&cert, &key).is_ok());
    }

    #[test]
    fn a_key_from_a_different_pair_is_rejected() {
        // Both halves are individually valid, which is exactly why parsing
        // alone would let this through — and it would then bind the port and
        // fail every handshake, looking like a working configuration.
        let (cert, _, other_key) = pair();
        let err = validate_pem(&cert, &other_key).unwrap_err();
        assert!(err.contains("does not belong"), "{err}");
    }

    #[test]
    fn swapped_fields_are_rejected() {
        // Pasting the key into the certificate box and vice versa.
        let (cert, key, _) = pair();
        assert!(validate_pem(&key, &cert).is_err());
    }

    #[test]
    fn profile_falls_back_to_compatible() {
        assert_eq!(TlsProfile::from_setting("modern"), TlsProfile::Modern);
        assert_eq!(TlsProfile::from_setting("MODERN"), TlsProfile::Modern);
        assert_eq!(TlsProfile::from_setting("compatible"), TlsProfile::Compatible);
        assert_eq!(TlsProfile::from_setting(""), TlsProfile::Compatible);
        assert_eq!(TlsProfile::from_setting("banana"), TlsProfile::Compatible);
    }

    /// Garbage PEM must be reported, not panic — it arrives from a form.
    #[test]
    fn malformed_pem_is_an_error() {
        assert!(certified_key("not a certificate", "not a key").is_err());
        assert!(certified_key("", "").is_err());
    }
}

#[cfg(test)]
mod curve_tests {
    // Throwaway keys made for these tests with LibreSSL, which spells the
    // curve out unless told ec_param_enc:named_curve — exactly how an operator
    // on a Mac produces the key this message is for.
    const EXPLICIT_CERT: &str = include_str!("../tests/fixtures/ec-explicit.crt");
    const EXPLICIT_PKCS8: &str = include_str!("../tests/fixtures/ec-explicit.key");
    const EXPLICIT_SEC1: &str = include_str!("../tests/fixtures/ec-explicit-sec1.key");
    const NAMED_CERT: &str = include_str!("../tests/fixtures/ec-named.crt");
    const NAMED_KEY: &str = include_str!("../tests/fixtures/ec-named.key");
    // A SEC1 key whose private key bytes include 0xA0, the tag the curve
    // parameters start with — the case a byte search mistook for them.
    const A0_CERT: &str = include_str!("../tests/fixtures/ec-explicit-sec1-a0.crt");
    const A0_KEY: &str = include_str!("../tests/fixtures/ec-explicit-sec1-a0.key");

    #[test]
    fn a_spelled_out_curve_is_named_as_the_problem() {
        for (what, cert, key) in [
            ("PKCS#8", EXPLICIT_CERT, EXPLICIT_PKCS8),
            ("SEC1", EXPLICIT_CERT, EXPLICIT_SEC1),
            ("SEC1 with 0xA0 in the private key", A0_CERT, A0_KEY),
        ] {
            let e = super::validate_pem(cert, key).unwrap_err();
            assert!(e.contains("spells its curve out") && e.contains("named_curve"),
                    "{what}: the refusal does not say what is wrong with the key: {e}");
        }
    }

    #[test]
    fn a_named_curve_is_still_accepted() {
        super::validate_pem(NAMED_CERT, NAMED_KEY).expect("an ordinary P-256 key was refused");
    }
}
