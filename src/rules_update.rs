// =========================================================
// rules_update.rs — EasyWAF
// Noticing that a newer rule set has been published.
//
// This module only *looks*. It fetches the channel manifest,
// caches it, and compares each policy's installed version
// against what is offered. Applying an update is a separate,
// deliberate action — an auto-applied bad rule is an outage
// across every site using that policy, and a bad rule does
// block real traffic.
//
// The cached manifest is treated as *unverified*: it says
// what versions exist, which is enough to raise a notice.
// Anything that changes what traffic is refused re-fetches
// and verifies before touching a rule.
// =========================================================

use crate::error::Result;
use serde::Serialize;
use sqlx::SqlitePool;
use std::time::Duration;

/// How often to look. Rule updates are not urgent — the point is that an
/// administrator finds out within a day, not within a minute.
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);

/// Settings keys.
pub const KEY_URL:      &str = "rule_update_url";
pub const KEY_ENABLED:  &str = "rule_update_check";
const KEY_MANIFEST:     &str = "rule_manifest_cache";
const KEY_FETCHED:      &str = "rule_manifest_fetched";
const KEY_ERROR:        &str = "rule_manifest_error";
const KEY_MIRROR_ERROR: &str = "rule_mirror_error";

pub const DEFAULT_URL: &str = "https://repo.easysys.io/easywaf/rules";

// ─── Manifest ────────────────────────────────────────────

/// One set as the channel offers it.
#[derive(Debug, Clone, Serialize)]
pub struct OfferedSet {
    pub id:          String,
    pub name:        String,
    pub version:     i64,
    pub tier:        String,
    /// Empty when the channel does not carry one. Older channels do not, and a
    /// missing description is a set that reads plainly, not one that fails.
    pub description: String,
    /// The oldest EasyWAF this version of the set is written for, or empty.
    pub requires:    String,
    /// The set's file in the channel, as the manifest names it.
    pub file:        String,
    /// How many rules the mirrored copy of the file holds. `None` until
    /// `with_rule_counts` reads it, and when the mirror has no readable copy.
    pub rules:       Option<usize>,
}

/// Whether a set's `requires` is newer than this EasyWAF. One that cannot be
/// read counts as newer: a set is not applied on a guess that it fits.
pub fn needs_newer(requires: &str) -> bool {
    if requires.is_empty() {
        return false;
    }
    match (crate::backup::version(requires), crate::backup::version(env!("CARGO_PKG_VERSION"))) {
        (Some(theirs), Some(ours)) => theirs > ours,
        _ => true,
    }
}

/// Parse the manifest. Hand-rolled rather than via a TOML struct because the
/// manifest is written by a different repository on its own schedule: an
/// unknown key it gains later must not stop an installation reading the
/// versions it does understand.
pub fn parse_manifest(text: &str) -> Vec<OfferedSet> {
    let mut out = Vec::new();
    for block in text.split("[[sets]]").skip(1) {
        let value = |key: &str| -> Option<String> {
            for line in block.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix(key) {
                    let rest = rest.trim_start();
                    if let Some(v) = rest.strip_prefix('=') {
                        return Some(v.trim().trim_matches('"').to_string());
                    }
                }
            }
            None
        };
        let (Some(id), Some(version)) = (value("id"), value("version")) else {
            continue;
        };
        let Ok(version) = version.parse::<i64>() else { continue };
        out.push(OfferedSet {
            name:        value("name").unwrap_or_else(|| id.clone()),
            tier:        value("tier").unwrap_or_else(|| "basic".into()),
            description: value("description").unwrap_or_default(),
            requires:    value("requires").unwrap_or_default(),
            file:        value("file").unwrap_or_default(),
            rules:       None,
            id,
            version,
        });
    }
    out
}

/// One set as the catalogue shows it, for a particular policy.
#[derive(Debug, Clone, Serialize)]
pub struct CatalogSet {
    pub id:          String,
    pub name:        String,
    pub description: String,
    pub tier:        String,
    /// What the channel offers. `None` for a set this policy holds that the
    /// channel has stopped publishing — worth showing rather than hiding, since
    /// the rules are still enforcing.
    pub offered:     Option<i64>,
    /// What this policy holds, if anything.
    pub held:        Option<i64>,
    /// The oldest EasyWAF the version offered is written for, or empty.
    pub requires:    String,
    /// `new`, `current`, `update`, `withdrawn`, or `upgrade` — offered, and
    /// written for a newer EasyWAF than this. Decided here so the template
    /// does not have to compare two optional numbers, which is where a display
    /// that quietly says the wrong thing comes from.
    pub status:      String,
    pub rules:       i64,
}

/// Every set the channel offers, plus any this policy holds that it no longer
/// does, in one list.
///
/// This is what makes an optional set installable. `available()` reports only
/// sets a policy already has, because an update to something nobody installed
/// is not news — so a set nobody has installed is found here or nowhere.
pub async fn catalog(db: &SqlitePool, policy_id: i64) -> Result<Vec<CatalogSet>> {
    let offered = match cached_manifest(db).await {
        Some(text) => parse_manifest(&text),
        None       => Vec::new(),
    };

    let held = sqlx::query!(
        r#"SELECT set_id as "set_id!", version as "version!", name as "name!"
           FROM   policy_rule_sets WHERE policy_id = ?"#,
        policy_id
    )
    .fetch_all(db)
    .await?;

    // How many rules of each set this policy actually has, so the page can say
    // what installing one brought rather than only that it happened.
    let counts = sqlx::query!(
        r#"SELECT rule_set as "set_id!", COUNT(*) as "n!: i64"
           FROM   waf_rules
           WHERE  policy_id = ? AND rule_set IS NOT NULL AND external_id IS NOT NULL
           GROUP  BY rule_set"#,
        policy_id
    )
    .fetch_all(db)
    .await?;
    let count_of = |id: &str| -> i64 {
        counts.iter().find(|c| c.set_id == id).map(|c| c.n).unwrap_or(0)
    };

    let mut out: Vec<CatalogSet> = offered
        .iter()
        .map(|o| {
            let have = held.iter().find(|h| h.set_id == o.id).map(|h| h.version);
            // A version written for a newer EasyWAF is not one to apply here,
            // whether it would be new to this policy or an update to it.
            let status = if needs_newer(&o.requires) && have.is_none_or(|v| o.version > v) {
                "upgrade"
            } else {
                match have {
                    None                     => "new",
                    Some(v) if o.version > v => "update",
                    Some(_)                  => "current",
                }
            };
            CatalogSet {
                id:          o.id.clone(),
                name:        o.name.clone(),
                description: o.description.clone(),
                tier:        o.tier.clone(),
                offered:     Some(o.version),
                held:        have,
                requires:    o.requires.clone(),
                status:      status.to_string(),
                rules:       count_of(&o.id),
            }
        })
        .collect();

    // Installed but no longer published. Still enforcing, so still shown.
    for h in &held {
        if !offered.iter().any(|o| o.id == h.set_id) {
            out.push(CatalogSet {
                id:          h.set_id.clone(),
                name:        h.name.clone(),
                description: String::new(),
                tier:        String::new(),
                offered:     None,
                held:        Some(h.version),
                requires:    String::new(),
                status:      "withdrawn".to_string(),
                rules:       count_of(&h.set_id),
            });
        }
    }

    // By name, so the sets from one source — "OWASP CRS: …", "ET Open: …" —
    // sit together. Each row says whether the policy holds it.
    out.sort_by_key(|c| c.name.to_lowercase());
    Ok(out)
}

// ─── Available updates ───────────────────────────────────

/// A set a policy holds at an older version than the channel offers.
#[derive(Debug, Serialize)]
pub struct AvailableUpdate {
    pub policy_id:   i64,
    pub policy_name: String,
    pub set_id:      String,
    pub set_name:    String,
    pub have:        i64,
    pub offered:     i64,
    /// The oldest EasyWAF the offered version is written for, or empty.
    pub requires:    String,
    /// Whether that is newer than this one: the update waits for an upgrade,
    /// not for a person.
    pub needs_upgrade: bool,
}

/// Everything out of date, one row per policy and set.
///
/// A set is only reported for a policy that actually holds it. An update to a
/// set nobody has installed is not news, and reporting it would train people to
/// ignore the notice.
pub async fn available(db: &SqlitePool) -> Result<Vec<AvailableUpdate>> {
    let Some(text) = cached_manifest(db).await else {
        return Ok(Vec::new());
    };
    let offered = parse_manifest(&text);
    if offered.is_empty() {
        return Ok(Vec::new());
    }

    let held = sqlx::query!(
        r#"SELECT prs.policy_id as "policy_id!", p.name as "policy_name!",
                  prs.set_id as "set_id!", prs.version as "version!"
           FROM   policy_rule_sets prs
           JOIN   policies p ON p.id = prs.policy_id"#
    )
    .fetch_all(db)
    .await?;

    let mut out = Vec::new();
    for h in held {
        if let Some(o) = offered.iter().find(|o| o.id == h.set_id)
            && o.version > h.version
        {
            out.push(AvailableUpdate {
                policy_id:   h.policy_id,
                policy_name: h.policy_name,
                set_id:      h.set_id,
                set_name:    o.name.clone(),
                have:        h.version,
                offered:     o.version,
                requires:    o.requires.clone(),
                needs_upgrade: needs_newer(&o.requires),
            });
        }
    }
    out.sort_by(|a, b| (&a.policy_name, &a.set_id).cmp(&(&b.policy_name, &b.set_id)));
    Ok(out)
}

// ─── Checking ────────────────────────────────────────────

/// Fetch the manifest and cache it.
///
/// Failure is stored, not shouted. A WAF is often on a network with no
/// outbound access at all, and a proxy that logged an error every few hours
/// because a repository is unreachable would train its operator to ignore its
/// log — which is the one thing a security appliance cannot afford.
pub async fn check(db: &SqlitePool) {
    if !enabled(db).await {
        return;
    }

    let base = url(db).await;
    let target = format!("{}/sets.toml", base.trim_end_matches('/'));

    let result = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build();
    let Ok(client) = result else { return };

    match client.get(&target).send().await {
        Ok(r) if r.status().is_success() => match r.text().await {
            Ok(body) => {
                let sets = parse_manifest(&body);
                if sets.is_empty() {
                    crate::settings::record(db, KEY_ERROR, "the manifest could not be parsed").await;
                    return;
                }
                let previous = cached_manifest(db).await.unwrap_or_default();
                crate::settings::record(db, KEY_MANIFEST, &body).await;
                crate::settings::record(db, KEY_FETCHED, &crate::clock::rfc3339(crate::clock::now())).await;
                crate::settings::record(db, KEY_ERROR, "").await;

                // Logged only when it changes, so a working installation is
                // silent rather than repeating itself every six hours.
                if previous != body {
                    tracing::info!(sets = sets.len(), "Rule channel manifest updated");
                }
            }
            Err(e) => crate::settings::record(db, KEY_ERROR, &format!("could not read the manifest: {e}")).await,
        },
        Ok(r)  => crate::settings::record(db, KEY_ERROR, &format!("channel returned HTTP {}", r.status())).await,
        Err(e) => crate::settings::record(db, KEY_ERROR, &format!("channel unreachable: {e}")).await,
    }
}

/// Check at startup and every few hours after.
pub fn spawn_check_task(db: SqlitePool) {
    tokio::spawn(async move {
        loop {
            check(&db).await;

            // Mirror after checking, on the same schedule and behind the same
            // switch. A failure is stored the way a failed check is: an
            // appliance with no outbound access is the ordinary case, and one
            // that filled its log every six hours about a repository it cannot
            // reach would teach its operator to stop reading the log.
            if enabled(&db).await {
                match sync_cache(&db).await {
                    Ok(_)  => crate::settings::record(&db, KEY_MIRROR_ERROR, "").await,
                    Err(e) => crate::settings::record(&db, KEY_MIRROR_ERROR, &e).await,
                }
            }

            // Rule sets wait for an administrator unless this installation has
            // said otherwise, in the knowledge that a new pattern can refuse
            // traffic that was fine yesterday and that there is no way back
            // yet. Every application is logged by name: an update applied
            // without being asked for must at least be findable afterwards.
            // Never on a replica: its rules are the primary's, which applies
            // them there, and they arrive with the next copy.
            if crate::ha::role() != crate::ha::Role::Replica
                && crate::routes::updates::auto(&db, crate::routes::updates::KEY_AUTO_RULES).await
            {
                for u in available(&db).await.unwrap_or_default() {
                    match apply(&db, u.policy_id, &u.set_id).await {
                        Ok(msg) => tracing::info!(policy = %u.policy_name, set = %u.set_id,
                                                  "Applied automatically: {msg}"),
                        Err(e)  => tracing::warn!(policy = %u.policy_name, set = %u.set_id,
                                                  "Automatic apply refused: {e}"),
                    }
                }
            }

            crate::routes::updates::refresh_waiting(&db).await;

            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    });
}

// ─── Applying ────────────────────────────────────────────

/// The pinned signing key, compiled into the binary.
///
/// Compiled in rather than read from a file, so the trust anchor is not
/// something an installation can be missing: a missing anchor is a build error
/// rather than a runtime one, which is the right end to find it.
///
/// The key arrives with the binary either way, reviewed by whoever cut the
/// release, rather than over the same connection as the thing it vouches for.
/// Fetching it from the channel at run time would verify the channel against
/// itself.
const BUNDLED_KEY: &str = include_str!("../rules/key.gpg");

/// Where an operator's own key would sit, if they run their own channel.
const KEY_OVERRIDE: &str = "rules/key.gpg";

/// The trust anchor: the key the channel is signed with.
///
/// The compiled-in key, unless a file has been deliberately placed — an
/// operator pointing EasyWAF at a channel of their own signs it with their own
/// key, and there would otherwise be no way to say so short of rebuilding.
///
/// The override is logged every time it is used. A substituted trust anchor is
/// exactly the thing that must not be silent, and the packages do not ship
/// this file, so its presence is always somebody's decision.
pub(crate) fn trusted_key() -> String {
    key_from(KEY_OVERRIDE)
}

/// `trusted_key` with the override path named, so the fallback can be tested
/// without changing the process's working directory — which the tests run in
/// parallel with others that read `rules/`.
fn key_from(override_path: &str) -> String {
    match std::fs::read_to_string(override_path) {
        Ok(key) => {
            tracing::warn!(
                path = override_path,
                "Verifying rule updates with a key from disk, not the one built into \
                 this binary. Remove the file to go back to the pinned key."
            );
            key
        }
        // Infallible, which is the point: there is no state in which an
        // installation has nothing to verify against.
        Err(_) => BUNDLED_KEY.to_string(),
    }
}

/// Fetch one set, verified, and install it into a policy.
///
/// Order matters: the manifest is fetched and its signature checked *before*
/// anything is read from it, and the set is checked against the hash in that
/// verified manifest before a single rule is written. Nothing touches the
/// database until both hold.
pub async fn apply(db: &SqlitePool, policy_id: i64, set_id: &str) -> std::result::Result<String, String> {
    let key = trusted_key();

    // The mirror first. It holds the manifest, its signature and the sets, and
    // is verified here exactly as the network copy would be — reading from disk
    // changes where the bytes come from, not what has to be proved about them.
    // A mirror that is missing, incomplete or stale falls through to the
    // network rather than failing.
    if let Some(result) = apply_from_cache(db, policy_id, set_id, &key).await {
        return result;
    }

    let base = url(db).await;
    let base = base.trim_end_matches('/');

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| format!("{e}"))?;

    let fetch = |u: String| {
        let c = client.clone();
        async move {
            let r = c.get(&u).send().await.map_err(|e| format!("{u}: {e}"))?;
            if !r.status().is_success() {
                return Err(format!("{u}: HTTP {}", r.status()));
            }
            r.bytes().await.map(|b| b.to_vec()).map_err(|e| format!("{u}: {e}"))
        }
    };

    let manifest = fetch(format!("{base}/sets.toml")).await?;
    let signature = fetch(format!("{base}/sets.toml.asc")).await?;
    let signature = String::from_utf8(signature).map_err(|_| "the signature is not text".to_string())?;

    let signer = crate::pgp_verify::verify_detached(&key, &manifest, &signature)?;
    let manifest = String::from_utf8(manifest).map_err(|_| "the manifest is not text".to_string())?;

    // Everything below is read from a manifest whose signature has been
    // checked, so the file name and hash are as trustworthy as the versions.
    let entry = manifest_entry(&manifest, set_id)
        .ok_or_else(|| format!("the channel does not offer a set called '{set_id}'"))?;
    fits_here(set_id, &entry)?;

    let body = fetch(format!("{base}/{}", entry.file)).await?;
    let digest = crate::channel::sha256_hex(&body);
    if digest != entry.sha256 {
        return Err(format!(
            "{} does not match the signed manifest: {} rather than {}",
            entry.file, crate::channel::short(&digest), crate::channel::short(&entry.sha256)
        ));
    }

    let text = String::from_utf8(body).map_err(|_| "the rule set is not text".to_string())?;
    let count = crate::routes::rules::install_set(db, policy_id, set_id, entry.version, &text)
        .await
        .map_err(|e| format!("{e}"))?;

    tracing::info!(policy_id, set_id, version = entry.version, rules = count,
                   "Applied a rule set update, signed by {}", signer);
    Ok(format!("{} updated to v{} — {} rules, signed by {}", set_id, entry.version, count, signer))
}

/// One set's entry in the manifest, including what the versions alone omit.
struct ManifestEntry {
    file:     String,
    sha256:   String,
    version:  i64,
    requires: String,
}

/// Refuse a version of a set written for a newer EasyWAF, with what to do.
fn fits_here(set_id: &str, entry: &ManifestEntry) -> std::result::Result<(), String> {
    if needs_newer(&entry.requires) {
        return Err(format!(
            "{set_id} v{} is written for EasyWAF {} or later, and this is {}. Upgrade, then apply it",
            entry.version, entry.requires, env!("CARGO_PKG_VERSION")
        ));
    }
    Ok(())
}

fn manifest_entry(manifest: &str, set_id: &str) -> Option<ManifestEntry> {
    for block in manifest.split("[[sets]]").skip(1) {
        let value = |key: &str| -> Option<String> {
            block.lines().find_map(|l| {
                let l = l.trim();
                l.strip_prefix(key)
                    .and_then(|r| r.trim_start().strip_prefix('='))
                    .map(|v| v.trim().trim_matches('"').to_string())
            })
        };
        if value("id").as_deref() != Some(set_id) {
            continue;
        }
        return Some(ManifestEntry {
            file:     value("file")?,
            sha256:   value("sha256")?,
            version:  value("version")?.parse().ok()?,
            requires: value("requires").unwrap_or_default(),
        });
    }
    None
}

/// Install a set from the on-disk mirror, or `None` if it cannot serve this one.
///
/// `None` means "not here, try the network" and is not a failure: a first run
/// has no mirror, and a set published since the last sync is not in it yet.
/// `Some(Err(..))` is a real refusal — the mirror exists and does not verify,
/// which is worth reporting rather than silently reaching past.
async fn apply_from_cache(
    db: &SqlitePool,
    policy_id: i64,
    set_id: &str,
    key: &str,
) -> Option<std::result::Result<String, String>> {
    let dir = cache_dir();
    let manifest = tokio::fs::read(dir.join("sets.toml")).await.ok()?;
    let signature = tokio::fs::read_to_string(dir.join("sets.toml.asc")).await.ok()?;

    let signer = match crate::pgp_verify::verify_detached(key, &manifest, &signature) {
        Ok(s)  => s,
        Err(e) => return Some(Err(format!("the mirrored manifest does not verify: {e}"))),
    };
    let manifest = String::from_utf8(manifest).ok()?;
    let entry = manifest_entry(&manifest, set_id)?;
    if let Err(e) = fits_here(set_id, &entry) {
        return Some(Err(e));
    }

    let name = std::path::Path::new(&entry.file).file_name()?;
    let body = tokio::fs::read(dir.join("sets").join(name)).await.ok()?;

    let digest = crate::channel::sha256_hex(&body);
    if digest != entry.sha256 {
        // Not a fall-through. The file is here and is not what the signed
        // manifest describes, which is exactly the case worth refusing loudly.
        return Some(Err(format!(
            "the mirrored copy of {} does not match the signed manifest: {} rather than {}",
            entry.file,
            crate::channel::short(&digest),
            crate::channel::short(&entry.sha256)
        )));
    }

    let text = match String::from_utf8(body) {
        Ok(t)  => t,
        Err(_) => return Some(Err(format!("{} is not valid UTF-8", entry.file))),
    };

    let count = match crate::routes::rules::install_set(db, policy_id, set_id, entry.version, &text)
        .await
    {
        Ok(c)  => c,
        Err(e) => return Some(Err(format!("{e}"))),
    };

    Some(Ok(format!(
        "{set_id} updated to v{} — {count} rules, signed by {signer}, from the local mirror",
        entry.version
    )))
}

// ─── Local cache ─────────────────────────────────────────

/// Where the channel is mirrored on disk.
///
/// Beside the database, never inside `rules/`. That directory is shipped by the
/// .deb and .rpm, so a process writing there would have every package upgrade
/// either clobber the mirror or leave dpkg asking about modified files. The
/// database's directory is already the one place an installation owns and a
/// package does not.
pub fn cache_dir() -> std::path::PathBuf {
    let url = crate::config::database_url();
    let path = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .unwrap_or(&url);
    let parent = std::path::Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    parent.join("rules-cache")
}

/// The one directory anything reads rule sets from at runtime.
///
/// There is deliberately only one. The package ships `rules/`, that seeds this
/// on first run, the channel refreshes it, and every reader looks here. The
/// alternative — a bundle and a mirror, each authoritative for different
/// callers — needed a rule per caller about which to use, and rules like that
/// are learned by being caught out by them.
///
/// Falls back to the bundle if seeding never managed to run, so a broken or
/// read-only data directory degrades to reading the packaged sets instead of
/// leaving the GUI with no rules to show.
pub fn rules_source() -> std::path::PathBuf {
    let cache = cache_dir().join("sets");
    let usable = std::fs::read_dir(&cache)
        .map(|mut d| {
            d.any(|e| {
                e.ok().is_some_and(|e| {
                    e.file_name().to_str().is_some_and(|n| n.ends_with(".rules.toml"))
                })
            })
        })
        .unwrap_or(false);
    if usable { cache } else { std::path::PathBuf::from("rules") }
}

/// Copy the packaged sets into the mirror, once, when it is empty.
///
/// This is what makes one directory enough. A first run has no network and
/// therefore no mirror; without a seed every reader would have to fall back to
/// the bundle, which is the two-source design again with extra steps.
///
/// No signature is written. The bundle is trusted because it arrived inside a
/// package that was itself verified, not because of anything in the directory —
/// and a seeded mirror therefore cannot satisfy `apply_from_cache`, which wants
/// a signature. That is correct rather than unfortunate: content that came with
/// the binary is fine to *import*, and a channel *update* should still be proved
/// before it overwrites a rule.
pub fn seed_cache_from_bundle() {
    let cache = cache_dir();
    let sets = cache.join("sets");
    let already = std::fs::read_dir(&sets)
        .map(|mut d| d.any(|e| e.is_ok()))
        .unwrap_or(false);
    if already {
        return;
    }

    let bundle = std::path::Path::new("rules");
    let Ok(entries) = std::fs::read_dir(bundle) else { return };

    if std::fs::create_dir_all(&sets).is_err() {
        tracing::warn!(dir = %sets.display(), "Could not create the rule directory");
        return;
    }

    let mut copied = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(n) = name.to_str() else { continue };
        if !n.ends_with(".rules.toml") {
            continue;
        }
        if std::fs::copy(entry.path(), sets.join(n)).is_ok() {
            copied += 1;
        }
    }

    // The bundle's own manifest, which is what lets Import tell basic from
    // optional. Absent on an installation built before the bundle carried one;
    // Import then falls back to taking everything, which for a bundle that only
    // ever held basic sets is the same answer.
    let _ = std::fs::copy(bundle.join("sets.toml"), cache.join("sets.toml"));

    if copied > 0 {
        tracing::info!(sets = copied, dir = %sets.display(), "Seeded the rule directory from the packaged sets");
    }
}

/// Mirror the channel to disk: the manifest, its signature, and every set.
///
/// The signature and the manifest are stored **beside** the sets rather than
/// checked once and thrown away. Verifying at download and trusting the disk
/// afterwards would make this directory a way to install rules — and on a WAF,
/// installing rules is how you switch protection off. Applying still verifies;
/// it simply reads what it verifies from here instead of the network.
///
/// Written to a staging directory and renamed into place, so a mirror is never
/// half a version: an interrupted sync leaves the previous one intact.
pub async fn sync_cache(db: &SqlitePool) -> std::result::Result<usize, String> {
    let key = trusted_key();
    let base = url(db).await;
    let base = base.trim_end_matches('/');

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| format!("{e}"))?;
    let fetch = |u: String| {
        let c = client.clone();
        async move {
            let r = c.get(&u).send().await.map_err(|e| format!("{u}: {e}"))?;
            if !r.status().is_success() {
                return Err(format!("{u}: HTTP {}", r.status()));
            }
            r.bytes().await.map(|b| b.to_vec()).map_err(|e| format!("{u}: {e}"))
        }
    };

    let manifest = fetch(format!("{base}/sets.toml")).await?;
    let signature = fetch(format!("{base}/sets.toml.asc")).await?;
    let signature_text =
        String::from_utf8(signature).map_err(|_| "the signature is not text".to_string())?;

    // Verified before anything is fetched, so a channel that cannot prove
    // itself is not even read from — and verified again by install_bundle,
    // which is the one place that writes the mirror.
    crate::pgp_verify::verify_detached(&key, &manifest, &signature_text)?;
    let manifest_text =
        String::from_utf8(manifest.clone()).map_err(|_| "the manifest is not text".to_string())?;

    // Every file in hand before anything is written, so the mirror is built
    // from a complete bundle whether it arrived over HTTP or was carried in on
    // a memory stick.
    let mut files: std::collections::HashMap<String, Vec<u8>> =
        std::collections::HashMap::new();
    for set in parse_manifest(&manifest_text) {
        let Some(entry) = manifest_entry(&manifest_text, &set.id) else { continue };
        let body = fetch(format!("{base}/{}", entry.file)).await?;
        files.insert(basename(&entry.file), body);
    }

    let written = install_bundle(&manifest, &signature_text, &files)?;
    tracing::info!(sets = written, "Mirrored the rule channel to disk");
    Ok(written)
}

/// The name a file is stored under in the mirror, which is its last path
/// component and never the path the manifest gave: nothing a channel says may
/// decide where a file is written.
fn basename(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string())
}

/// Build the mirror from a manifest, its detached signature, and the files it
/// names — however they arrived.
///
/// The download and an uploaded bundle are the same act from here on: the
/// signature is checked before anything is written, every file is checked
/// against the hash the signed manifest gives for it, and the new mirror is
/// staged and renamed into place, so a refused bundle leaves yesterday's rules
/// exactly where they were. An upload is a different transport, never a lower
/// bar.
pub fn install_bundle(
    manifest:  &[u8],
    signature: &str,
    files:     &std::collections::HashMap<String, Vec<u8>>,
) -> std::result::Result<usize, String> {
    let key = trusted_key();
    crate::pgp_verify::verify_detached(&key, manifest, signature)?;
    let manifest_text =
        String::from_utf8(manifest.to_vec()).map_err(|_| "the manifest is not text".to_string())?;

    let offered = parse_manifest(&manifest_text);
    if offered.is_empty() {
        return Err("that manifest offers no rule sets".to_string());
    }

    let dir = cache_dir();
    let stage = dir.with_extension("new");
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(stage.join("sets")).map_err(|e| format!("{}: {e}", stage.display()))?;

    let mut written = 0usize;
    let staged: std::result::Result<(), String> = (|| {
        for set in &offered {
            let Some(entry) = manifest_entry(&manifest_text, &set.id) else { continue };
            let name = basename(&entry.file);
            let Some(body) = files.get(&name) else {
                return Err(format!(
                    "{} is named in the manifest and is not in the bundle", entry.file));
            };

            let digest = crate::channel::sha256_hex(body);
            if digest != entry.sha256 {
                return Err(format!(
                    "{} does not match the signed manifest: {} rather than {}",
                    entry.file,
                    crate::channel::short(&digest),
                    crate::channel::short(&entry.sha256)
                ));
            }

            std::fs::write(stage.join("sets").join(&name), body)
                .map_err(|e| format!("{name}: {e}"))?;
            written += 1;
        }
        std::fs::write(stage.join("sets.toml"), manifest)
            .map_err(|e| format!("sets.toml: {e}"))?;
        std::fs::write(stage.join("sets.toml.asc"), signature.as_bytes())
            .map_err(|e| format!("sets.toml.asc: {e}"))
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(e);
    }

    // Both under the same parent, so these are renames rather than copies. The
    // one it replaces is kept until the swap has worked.
    let old = dir.with_extension("old");
    let _ = std::fs::remove_dir_all(&old);
    if dir.exists() {
        std::fs::rename(&dir, &old).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    if let Err(e) = std::fs::rename(&stage, &dir) {
        let _ = std::fs::rename(&old, &dir);
        return Err(format!("{}: {e}", dir.display()));
    }
    let _ = std::fs::remove_dir_all(&old);

    Ok(written)
}

// ─── Settings ────────────────────────────────────────────

/// Whether this installation may reach its update channels at all.
///
/// One switch for rule sets and published IP lists alike: the reason to turn
/// it off is an installation with no outbound access, which is true of both.
pub async fn enabled(db: &SqlitePool) -> bool {
    match crate::settings::get(db, KEY_ENABLED).await {
        Some(v) => !matches!(v.trim().to_lowercase().as_str(), "0" | "false" | "no" | "off"),
        None    => true,
    }
}

pub async fn url(db: &SqlitePool) -> String {
    match crate::settings::get(db, KEY_URL).await {
        Some(v) if !v.trim().is_empty() => v.trim().to_string(),
        _                               => DEFAULT_URL.to_string(),
    }
}

/// What went wrong mirroring the channel to disk, if anything.
pub async fn mirror_status(db: &SqlitePool) -> (usize, Option<String>) {
    let mut sets = 0;
    if let Ok(mut d) = tokio::fs::read_dir(cache_dir().join("sets")).await {
        while let Ok(Some(e)) = d.next_entry().await {
            if e.file_name().to_string_lossy().ends_with(".rules.toml") {
                sets += 1;
            }
        }
    }
    let error = crate::settings::get(db, KEY_MIRROR_ERROR).await.filter(|v| !v.trim().is_empty());
    (sets, error)
}

/// When the manifest was last fetched, and what went wrong if anything.
pub async fn status(db: &SqlitePool) -> (Option<String>, Option<String>) {
    let fetched = crate::settings::get(db, KEY_FETCHED).await.filter(|v| !v.trim().is_empty());
    let error   = crate::settings::get(db, KEY_ERROR).await.filter(|v| !v.trim().is_empty());
    (fetched, error)
}

/// Every set the mirrored manifest offers, with its version.
///
/// What the channel has, as distinct from what a policy holds — the Updates
/// page shows both, and the difference between them is the whole notion of
/// being behind.
pub async fn offered(db: &SqlitePool) -> Vec<OfferedSet> {
    match cached_manifest(db).await {
        Some(text) => parse_manifest(&text),
        None       => Vec::new(),
    }
}

/// The same sets, each with how many rules its mirrored file holds.
///
/// Read from the mirror on disk, which is what a policy installs from, so the
/// numbers are the rules an installation would get rather than a figure the
/// manifest claims. A set whose file is missing or unreadable keeps `None`.
pub async fn with_rule_counts(mut sets: Vec<OfferedSet>) -> Vec<OfferedSet> {
    let dir = cache_dir().join("sets");
    tokio::task::spawn_blocking(move || {
        for set in &mut sets {
            if set.file.is_empty() {
                continue;
            }
            set.rules = std::fs::read_to_string(dir.join(basename(&set.file)))
                .ok()
                .and_then(|text| count_rules(&text));
        }
        sets
    })
    .await
    .unwrap_or_default()
}

/// How many `[[rules]]` a set file holds, or `None` if it is not TOML.
///
/// Counted from the parsed document rather than the rule format, so a set
/// written for a newer EasyWAF is still counted.
fn count_rules(text: &str) -> Option<usize> {
    let doc: toml::Table = toml::from_str(text).ok()?;
    Some(doc.get("rules").and_then(|r| r.as_array()).map_or(0, |r| r.len()))
}

async fn cached_manifest(db: &SqlitePool) -> Option<String> {
    crate::settings::get(db, KEY_MANIFEST).await.filter(|v| !v.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_set_written_for_a_newer_easywaf_is_not_offered_as_an_update() {
        let here = env!("CARGO_PKG_VERSION");
        assert!(!needs_newer(""), "no requires is any version");
        assert!(!needs_newer(here) && !needs_newer("0.1.0"));
        assert!(needs_newer("99.0.0"));
        assert!(needs_newer("soon"), "a requires that cannot be read is not guessed to fit");

        let text = "[[sets]]\nid = \"a\"\nversion = 2\nrequires = \"99.0.0\"\n\n[[sets]]\nid = \"b\"\nversion = 1\n";
        let sets = parse_manifest(text);
        assert_eq!((sets[0].requires.as_str(), sets[1].requires.as_str()), ("99.0.0", ""));

        let entry = ManifestEntry { file: "f".into(), sha256: "s".into(), version: 2, requires: "99.0.0".into() };
        let e = fits_here("a", &entry).expect_err("applied");
        assert!(e.contains("99.0.0") && e.contains(here), "{e}");
    }

    const MANIFEST: &str = r#"
generated = "2026-09-06T00:00:00Z"

[[sets]]
id      = "owasp-sqli"
name    = "SQL injection"
band    = 942
version = 3
file    = "sets/942-sqli.rules.toml"
sha256  = "abc"
tier    = "basic"

[[sets]]
id      = "wordpress"
name    = "WordPress"
band    = 955
version = 1
file    = "sets/955-wordpress.rules.toml"
tier    = "optional"
"#;

    #[test]
    fn a_set_file_is_counted_by_its_rules() {
        let text = "[set]\nid = \"a\"\nversion = 1\n\n[[rules]]\nid = 1\n# [[rules]] in a comment\n\n[[rules]]\nid = 2\nfuture_key = \"x\"\n";
        assert_eq!(count_rules(text), Some(2));
        assert_eq!(count_rules("[set]\nid = \"a\"\n"), Some(0));
        assert_eq!(count_rules("not [ toml"), None);
    }

    #[test]
    fn reads_ids_and_versions() {
        let sets = parse_manifest(MANIFEST);
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0].id, "owasp-sqli");
        assert_eq!(sets[0].version, 3);
        assert_eq!(sets[0].tier, "basic");
        assert_eq!(sets[1].tier, "optional");
        assert_eq!(sets[0].file, "sets/942-sqli.rules.toml");
    }

    #[test]
    fn an_unknown_key_does_not_stop_it_reading_the_rest() {
        // The manifest is written by another repository on its own schedule.
        // A field added there later must not blind an installation to the
        // versions it does understand.
        let with_extra = MANIFEST.replace(
            "band    = 942",
            "band    = 942\nsomething_new = \"added later\"\nnested = { a = 1 }",
        );
        let sets = parse_manifest(&with_extra);
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0].version, 3);
    }

    #[test]
    fn a_set_without_a_version_is_skipped_not_guessed() {
        let broken = MANIFEST.replace("version = 3", "");
        let sets = parse_manifest(&broken);
        assert_eq!(sets.len(), 1, "the unusable entry is dropped, the other kept");
        assert_eq!(sets[0].id, "wordpress");
    }

    #[test]
    fn nonsense_yields_nothing_rather_than_a_panic() {
        assert!(parse_manifest("").is_empty());
        assert!(parse_manifest("<html>404</html>").is_empty());
    }

    // ── The pinned key ───────────────────────────────────

    #[test]
    fn the_pinned_key_is_compiled_in_and_parses() {
        // Embedding the key only helps if the embedded bytes are a usable key.
        // Otherwise the failure has moved from "no anchor at runtime" to "a
        // broken anchor at runtime", which is worse for being harder to see.
        use pgp::composed::{Deserializable, SignedPublicKey};

        assert!(BUNDLED_KEY.contains("BEGIN PGP PUBLIC KEY BLOCK"),
                "the compiled-in key is not an armoured public key");

        let (key, _) = SignedPublicKey::from_string(BUNDLED_KEY)
            .expect("the compiled-in key should parse as a PGP public key");
        assert!(!key.details.users.is_empty(), "the key carries no user id");
    }

    #[test]
    fn with_no_key_on_disk_the_pinned_one_is_used() {
        // The whole point: there is no state in which an installation has
        // nothing to verify against.
        let missing = std::env::temp_dir().join("easywaf-no-such-key.gpg");
        let _ = std::fs::remove_file(&missing);

        let key = key_from(missing.to_str().expect("a utf-8 temp path"));
        assert_eq!(key, BUNDLED_KEY, "should have fallen back to the pinned key");
    }

    #[test]
    fn a_key_placed_on_disk_overrides_the_pinned_one() {
        // An operator running their own channel signs it with their own key.
        // Rebuilding the binary should not be the only way to say so.
        let path = std::env::temp_dir().join("easywaf-override-key.gpg");
        std::fs::write(&path, "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmine\n")
            .expect("should be able to write a temp file");

        let key = key_from(path.to_str().expect("a utf-8 temp path"));
        let _ = std::fs::remove_file(&path);

        assert!(key.contains("mine"), "the file on disk should have won");
        assert_ne!(key, BUNDLED_KEY);
    }
}
