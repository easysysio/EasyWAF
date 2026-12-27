# Roadmap — 0.4.0 onwards

Agreed sequence. Each minor is one feature; fixes found while testing between
them ship as patch releases (`0.4.1`, `0.4.2`) rather than accumulating into the
next minor, so a release's notes stay about its feature.

| Release | Feature |
|---|---|
| 0.4.0 | TLS termination, certificate management, self-service password change — **released 2026-09-04** |
| 0.5.0 | ACME / Let's Encrypt (see [acme.md](acme.md)) — **released 2026-09-05** |
| 0.6.0 | Updating the rule sets and the country database (see [rule-repository.md](rule-repository.md)) — **released 2026-09-06** |
| 0.7.0 | Rule exclusions narrowed to a client, added from Traffic Monitor — **released 2026-09-08** |
| 0.8.0 | User management and roles — **released 2026-09-09** |
| 0.9.0 | Flow logs over syslog, audit log on disk (see [logging.md](logging.md)) — **released 2026-09-09** |
| 0.10.0 | IP allow/block lists, addable with one click from Traffic Monitor (see [ip-lists.md](ip-lists.md)) — **released 2026-09-13** |
| 0.11.0 | Engine: streaming bodies and cached rules (see [proxy-performance.md](proxy-performance.md)), plus the decoders CRS rules assume (see [request-transformations.md](request-transformations.md)) — **released 2026-09-16** |
| 0.12.0 | Published IP lists — Tor exits, bad reputation, compromised hosts — synced from a signed channel (see [ip-lists.md](ip-lists.md)) — **released 2026-09-16** |
| 0.13.0 | Load balancing across upstreams, with health checks (see [load-balancing.md](load-balancing.md)) — **released 2026-09-21** |
| 0.13.1 | Updates in one place: signatures, IP lists and the country database, with upload for an appliance off the grid (see [updates.md](updates.md)) — **released 2026-09-22** |
| 0.13.2 | Rule set rollback: keep the version an update replaced, per policy, so it can be put back — **released 2026-09-22** |
| 0.13.3 | Hardening before 1.0: stopping leaves a database that stands on its own, and the country database gets the signed channel 0.13.1 left it without (see [updates.md](updates.md)) — **released 2026-09-23** |
| 0.13.4 | What the interface claims matches what the system does: one rule picker rather than two, so a policy cannot hold a set it has no rules of; a creation form needs an administrator to open; and the sites list says what a site is getting rather than that a policy exists — **released 2026-09-24** |
| 0.13.5 | Times in the viewer's own time zone, with UTC kept in each tooltip for matching against logs — **released 2026-09-25** |
| 0.14.0 | Backup, restore and configuration export: snapshots on demand and on a schedule, restore that undoes itself, and a readable export that imports with a preview (see [backup-restore.md](backup-restore.md)) — **released 2026-09-27** |
| 0.14.1 | What the 0.14.0 review found: a site with an HTTPS port and no certificate, changes sent to the interface from a sibling subdomain, and site headers missing from EasyWAF's own pages; and the unambiguous signatures block on their own — **released 2026-09-27** |
| 0.14.2 | Simpler and faster: sites held in memory and traffic recorded by one batched writer — five times the throughput at under half the CPU — and the *Import OWASP rules* button removed, which could mark a rule update applied that was not — **released 2026-09-28** |
| 0.14.3 | The Dashboard and Traffic Monitor charts follow the window as it widens, not only as it narrows — **released 2026-09-29** |
| 0.14.4 | What a correctness review found: a forged client address behind a proxy, exclusions reaching past their path, WebSocket handshakes forwarded unchecked, an open redirect after a challenge, sign-in without a limit on attempts, sessions the server never expired; and the proxy's handler split into the steps it takes — **released 2026-09-29** |
| 0.15.0 | Smart Protect: an address a policy's rules keep refusing is blocked for a while — a checkbox on the policy, the numbers under Settings, the blocks listed with a way out, and a preview from recorded traffic (see [smart-protect.md](smart-protect.md)) — **released 2026-10-01** |
| 1.0.0 | Hardening, and a way in: slow and HTTP/2 connections that could hold every descriptor, a service running as root, an interface that loaded its libraries from other hosts, a block page that told the visitor which rule matched; HTTPS backends with a certificate of their own; and a tutorial that sets up the first site step by step — **released 2026-10-02** |
| 1.0.1 | What a review of the request path found: header values with a byte that is not ASCII were not inspected, root-anchored rules were walked past by `//.env` and `/a/b/../../.env`, compressed request bodies were not read, a POST could be sent to two backends, and an abandoned upload counted against the backend. Seven optional rule sets were written for the channel beside it: exploit probes, AI crawlers, AI assistants, Node.js and NoSQL, bad bots, web shells, IIS — **released 2026-10-03** |
| 1.1.0 | Authentication gateway: a sign-in in front of a site or a path, with local accounts or LDAP (see [auth-gateway.md](auth-gateway.md)) — **released 2026-10-07** |
| 1.1.1 | A directory realm is tested one step at a time — connection, search account, base, filter, one person, their password and groups — where the page said only whether a sign-in worked; and groups are read whatever case the directory names the attribute in — **released 2026-10-07** |
| 1.1.2 | A site's sign-in can ask for a CAPTCHA, checked before the name and password are looked at — **released 2026-10-09** |
| 1.2.0 | Targeted zones: a rule reads one header, one argument, the cookies or the path alone, one value at a time, and arguments include a form or JSON body (see [targeted-zones.md](targeted-zones.md)) — **released 2026-10-14** |
| 1.2.1 | Rule sets rebuilt from OWASP CRS: an update removes the rules a set's new version dropped, `easywaf test-crs` runs CRS's own regression tests in the engine, the converter is installed with EasyWAF, and a value carrying a path is read normalised as CRS's file-access rules assume — **released 2026-10-14** |
| 1.3.0 | Rules with several conditions, all of which must hold, and rules that must not match; and the ET Open rules this makes convertible, rebuilt daily (see [conditions.md](conditions.md)) — **released 2026-10-14** |
| 1.3.1 | Rule sets listed by name, so each source's sit together, with the picker headed by the sets' own names; the converters free of escapes a later Python refuses; and documentation describing the basic sets as built from OWASP CRS — **released 2026-10-14** |
| 1.3.2 | XML and multipart bodies read for rules — `XML`, `XML_ATTR`, `FILE_NAME`, upload fields as arguments — and a body that does not parse read whole; CRS's rules that also read XML convert exactly, 83 at paranoia level 1 where 16 did — **released 2026-10-14** |
| 1.3.3 | rustls updated to 0.23.46 for four advisories, quinn-proto updated, and CRS's tests read with a maintained YAML parser — **released 2026-10-15** |
| 1.3.4 | CRS's chained rules converted as rules with several conditions, and its negated operators where the variable holds one value; four more protocol-enforcement rules reach the sets — **released 2026-10-15** |
| 1.4.0 | The header block, the request line and the protocol as zones, and the ET Open and CRS rules that read them — **released 2026-10-15** |
| 1.5.0 | Decodings a rule names — `cmdLine`, `replaceComments`, `base64Decode` and the rest — and the CRS and ET Open rules that need them — **released 2026-10-18** |
| 1.6.0 | Lists a policy sets — allowed methods, content types, charsets and HTTP versions, restricted extensions and headers — and CRS's rules on them as an optional request policy set; and CRS's rules matched as ModSecurity matches them: from each value as parsed, zones with exceptions and names by pattern, the body ModSecurity holds; counts, numbers, a second look at a matched value and libinjection; and CRS's paranoia level 2 as optional sets — **released 2026-10-22** |
| 1.6.1 | Rule set updates counted on Security Policy and the Policy Manager, and only those this version can apply; tokio updated for RUSTSEC-2026-0386 — **released 2026-10-28** |
| 1.7.0 | Per-site rate limiting (see [rate-limiting.md](rate-limiting.md)) — **released 2026-11-04** |
| 1.7.1 | The signatures in the rule set mirror counted on the Updates page, per set and in total — **released 2026-11-04** |
| 1.7.2 | DShield's recommended block list on the published list channel, and the record of why CINS Army cannot be — **released 2026-11-06** |
| 1.7.3 | A certificate issued while creating a site is served at once, rather than refused until the site was saved again — **released 2026-11-07** |
| 1.7.4 | Rule pages light enough for several full policies, and a viewer can read a policy's rules — **released 2026-11-14** |
| 1.7.5 | Dashboard and filtered Traffic Monitor read only their window, however long the traffic history, and a clean `cargo audit` — **released 2026-11-14** |
| 1.7.6 | New installations keep 30 days of traffic, and every push runs clippy and `cargo audit` — **released 2026-11-15** |
| 1.7.7 | The unmaintained `chrono` crates are gone: times are handled with `time` — **released 2026-11-18** |
| 1.7.8 | `cookie` and `url` updated for their security advisories — **released 2026-12-01** |
| 1.7.9 | Expired and expiring certificates are flagged in the menu, and an uploaded certificate can switch to Let's Encrypt renewal — **released 2026-12-05** |
| 1.7.10 | `serde_json` 1.0.157, so crafted JSON request bodies can no longer overflow the proxy's stack — **released 2026-12-09** |
| 1.7.11 | Clicking an hour zooms the Traffic Monitor chart into its minutes, labelled in the viewer's time zone — **released 2026-12-10** |
| 1.7.12 | The dashboard's chart zooms into a clicked hour, and converters for the Snort community rules and Nuclei's CVE templates ship for the new optional sets — **released 2026-12-10** |
| 1.7.13 | A management account can sign in with an LDAP password, the first-run account cannot be deleted, and a click on the dashboard's chart opens Traffic Monitor zoomed into that hour — **released 2026-12-13** |
| 1.7.14 | The rule converters' checked file accesses are marked for SonarCloud, which its security analysis ignores; the findings are marked as false positives in SonarCloud instead — **released 2026-12-22** |
| 1.7.15 | `maxminddb` 0.34.1 for RUSTSEC-2026-0712, and the converters' NOSONAR comments removed — **released 2026-12-25** |
| 1.8.0 | Configuration sync between nodes — HA (see [ha-config-sync.md](ha-config-sync.md)): primary and replicas, applied live, one-time code to join, mutual TLS; with the rule picker grouped by source — **released 2026-12-27** |
| 1.9.0 | Learning and hardening modes — URL allowlisting (see [url-learning.md](url-learning.md)) |

## Rate limiting before HA (Yariv, 2026-11-01)

Swapped at Yariv's request: rate limiting is 1.7.0 and HA 1.8.0. The HA note
held sync first so that rate limiting would choose what a limit means across
nodes; it chooses here, and the choice is the per-node one. Each node counts
its own traffic, said on the page and in the limitations, because sharing
counters needs a store between nodes and most balancers keep a client on one
node anyway. HA inherits a decided semantic rather than an open question.

## Policy lists for CRS's configured values before HA (Yariv, 2026-10-18)

CRS's method allowlist, content type, charset and HTTP version checks, and its
restricted extensions and headers compare a request with lists CRS configures
(`tx.allowed_methods`); a pattern alone cannot read them. As lists each policy
sets, the six rules convert, in an optional set: CRS's defaults refuse WebDAV's
methods and an upload's `application/octet-stream`, which is what Yariv's own
Nextcloud sends. Put as 1.6.0; HA, rate limiting and URL learning move to
1.7.0, 1.8.0 and 1.9.0.

Added to 1.6.0 before it was cut (Yariv, 2026-10-21): matching CRS's rules
as ModSecurity does. Every rule was matched against every decoded form of a
value, so a CRS rule saw decodings it never declared — `&lt;?` as `<?` — and
its exceptions (`!REQUEST_HEADERS:Cookie`) widened it. Ten of the 126 at
paranoia level 1 failed CRS's own tests; with the value as parsed, exceptions
and ModSecurity's REQUEST_BODY, one does.

## Decoding per rule before HA (Yariv, 2026-10-18)

Of the engine features left that CRS and ET Open rules need, decoding gains
most across both: 20 of CRS's paranoia-1 request rules were refused for a
transformation (`cmdLine` for remote code execution, comment and whitespace
removal for SQL injection), and about 60 of ET's in-scope rules for stripping
whitespace or decoding base64. Put as 1.5.0; HA, rate limiting and URL learning
move to 1.6.0, 1.7.0 and 1.8.0.

## The header block before HA (Yariv, 2026-10-15)

Of ET Open's rules from 2015 on in the four files taken, about 110 were refused
for reading what no zone held: the headers as lines (an order, one header
following another, a pcre over them), the request line, the protocol. One
engine feature covers them all, and CRS's 920100 and 932170 read the request
line too. Put as 1.4.0; HA, rate limiting and URL learning move to 1.5.0, 1.6.0
and 1.7.0.

## Conditions and ET Open before HA (Yariv, 2026-10-14)

An ET Open rule is several conditions that must all hold — a method, a URI, a
body — or several strings in any order, which one regular expression cannot
say. Of ET Open's 7,092 BSD-licensed rules for requests to a server, about 9%
fit one pattern; with conditions about 95% do, and CRS's chained protocol rules
with them. Put as 1.3.0, publishing ET's rules from 2015 on as optional sets;
HA, rate limiting and URL learning move to 1.4.0, 1.5.0 and 1.6.0.

As built: about 2,200 of ET's rules from 2015 on convert, in four optional sets
rebuilt daily by `github2repo.sh --et`. CRS's chained rules mostly still do
not: they count variables (`&ARGS`), or re-test the value that matched
(`MATCHED_VARS`), which a condition — reading a zone, not a value — cannot.

## Targeted zones before HA (Yariv, 2026-10-14)

Raised by a review of CRS 4.30.0 for what could be imported. Nearly everything
that does not convert comes down to one gap: CRS tests one part of a request —
`User-Agent` alone, each argument, the cookies — where a rule here sees five
blocks of text, so 80 of the 86 rules that convert at paranoia level 1 inspect
more than CRS means and stay unpublished. Put first, as 1.2.0, because it
improves every rule on the one node already running, and conditions,
libinjection and multipart parsing all build on it. HA, rate limiting and URL
learning keep their order and move down one: 1.3.0, 1.4.0 and 1.5.0. Where an
older section gives one of their old numbers, it is the number the feature had
when that section was written.

## 1.0, and the numbers after it

Yariv's decision, 2026-10-01: 1.0.0 is cut once the review of 0.15.0 is fixed,
and it is a hardening release rather than a feature. Cut on 2026-10-02, with a
tutorial added and a second review of the changes themselves. The four features that were
0.16.0 to 0.19.0 keep their order and become 1.1.0 to 1.4.0. Where the sections
below give one of the old numbers, it is the number the feature had when that
section was written.

## Next patch

**Hostname aliases — done in 0.9.1.** Deferred twice before that: 0.5.2 went to
a header-copying fix that broke cookie-based logins, and 0.5.4 to two bundled
rules that blocked ordinary traffic. A site matched one `server_name` exactly,
so two names for one application meant two sites with duplicate settings kept
in step by hand, and any divergence was a bug that appeared on only one name.

A site now answers for any number of hostnames, all with the same upstream,
policy, ports and headers. The names live in `site_aliases` rather than a
column, because `UNIQUE(name)` is what stops two sites claiming the same
hostname and a check in application code cannot promise that. ACME requests one
certificate covering every name on the site, and renewal re-requests all of
them — a renewal that quietly dropped the aliases would break them a month
later with nothing pointing at why.

## Candidates, not yet scheduled

Recorded so they are not lost. No version assigned — these are worth doing,
not yet ordered against each other.

**Private keys encrypted in the database — after HA (Yariv, 2026-10-05).** Raised when he asked how to export a certificate with its
key: the answer was one `sqlite3` command, which is the problem. Certificate
keys, the ACME account key and the session-signing secret sit in the database in
the clear, so a snapshot or any copy of the file is all of them.

What encryption buys is that the database alone stops being a secret. It does
not protect against whoever can act as the service on a running host — the
service has to decrypt the keys to serve TLS — and the design should say so
rather than imply otherwise.

The decision that matters is where the decrypting key lives. In the database:
nothing gained. A passphrase typed at start: the service cannot restart
unattended, which breaks upgrades and the restart after a restore. Recommended:
a key file beside the database, readable by the service account only, with
sealing by systemd credentials (TPM where there is one) as an option.

Known costs, to be designed for and not discovered: a snapshot no longer
restores on a new host without the key file, so backup documentation changes;
losing the file loses every key; and HA has to share the key between nodes,
which is the argument for building this before HA and not after. No download of
a key from the interface, before or after — declined the same day.

**After HA** (then 1.2.0, now 1.3.0) — Yariv's choice over putting it first. The cost
is the one named above and is accepted knowingly: HA is built on keys held in
the clear, and the sync has to be revisited when they are not. Whether this then
takes 1.3.0, moving rate limiting and URL learning down, or follows all four, is
not decided.

**A Vault integration, raised the same day as a thought, not a decision.** Three
different things go by that name, and they are not the same size:

  * *Vault holds the decrypting key* (its transit engine). The database holds
    ciphertext and EasyWAF asks Vault to decrypt at start. The key never rests
    on the host, and several nodes share it without copying a file between
    them — which is the HA problem above, solved elsewhere.
  * *Vault holds the keys themselves* (its key-value store). The database holds
    a reference. More to go wrong for the same protection.
  * *Vault issues the certificates* (its PKI engine), as Let's Encrypt does now.
    A different feature: a certificate source, not a place to keep a key.

What any of them costs: EasyWAF stops being self-contained. It cannot bring up
HTTPS without reaching Vault unless it keeps a decrypted copy somewhere, which
is the thing being avoided; and it has to prove who it is to Vault, with a token
or a role credential that is itself a secret on the host. That is a fair trade
where Vault is already run, and a poor one for a single appliance.

So the shape to build towards: encryption with a *key source* that can be
changed — a file by default, a systemd credential, Vault's transit engine —
so Vault is something an installation can choose and nothing an installation
needs. OpenBao, the open-source fork, speaks the same API.

**Rule attribution — done in 0.5.5.** Traffic Monitor shows the score and
every rule that contributed to it. It is what makes disabling a rule, cloning
it to tune (0.6.0), excluding it for the client it wrongly blocked (0.7.0) and
allowlisting that client outright (0.10.0) reachable in one click from the row
that prompted them. Two of the four are done; the prediction held, which is why
the remaining two are expected to reuse the same row.

**Authentication gateway — scheduled on 2026-09-22, now 1.1.0 (see
[auth-gateway.md](auth-gateway.md)).** Proposed 2026-09-10. The rules ask what
a request is and the challenge asks whether there is a person; this asks who
they are, and puts a sign-in in front of a site — or in front of `/admin` on
one — with local accounts or LDAP. It is the first thing in EasyWAF that needs
an identity and a session rather than a verdict on a request.

**Slotted at 0.16.0 on 2026-09-22**, after six releases as a candidate. The
argument that eventually carried it is the one recorded here from the start:
it is a new capability rather than a refinement of an existing one, and it
protects something on the author's own estate the week it ships. What kept it
waiting was the usual order in this roadmap — a hole in shipped behaviour
before a new capability — and 0.11.0's missing decoders were such a hole, since
CRS rules assume transformations EasyWAF did not perform and so did not match
what they were written to match. That hole is closed.

**Reverse-proxy parity — WebSockets, HTTP/2, path routing, multiple
upstreams.** Found on 2026-09-04 while checking whether ACME alone would let
EasyWAF replace Traefik in front of the author's own sites. It would: none of
these blocks that migration. They are recorded because they block *someone*,
and because a product described as a reverse proxy is expected to have them.

* **WebSockets — done.** They did not work and failed quietly: `connection` and
  `upgrade` are in `HOP_HEADERS` ([proxy/mod.rs](../../src/proxy/mod.rs)) and
  were stripped before forwarding, with no `on_upgrade`, no 101 handling and no
  `copy_bidirectional`. Upgrades now take a separate connection path through
  hyper, since reqwest has no protocol-upgrade API at all. The question it
  raised was answered rather than avoided: a tunnelled connection is inspected
  once, at the handshake, and the README says so — the frames after it are not
  HTTP and there is nothing for HTTP rules to match. An upgrade to an
  `https://` upstream is refused rather than half-worked.
* **No HTTP/2 to clients.** No ALPN is configured, and rustls will not
  negotiate `h2` without it. Adding `alpn_protocols` is small; making the proxy
  actually serve h2 is not.
* **Routing is Host-only and exact.** No path prefixes, no wildcard server
  names — `WHERE server_name = ?`. Two applications behind one hostname cannot
  be expressed.
* **One `target` per site.** No load balancing across upstreams, no health
  checks, no failover to a second backend.

**Response inspection.** Everything today inspects requests; the other half of
a WAF catches what leaks out — stack traces, SQL errors, directory listings,
card numbers — which is what CRS reserves the 950xxx band for. The cost is
real and worth deciding deliberately rather than discovering: the proxy
currently streams responses back to the client (`Body::from_stream`), so
inspecting them means buffering, trading away the streaming behaviour it has
today.

**Rule dry-run — cheaper-sounding than it is.** "This pattern would have
matched N of the last 10,000 requests" would be an excellent guard against
shipping a rule like 0.3.1's. But `traffic_events` stores only method, host,
path and country — **no headers and no body** — and both 0.3.1 false positives
were header-zone matches, so a replay over stored history would have caught
neither. It would work for `URL` and `ARGS` zone rules only, unless a bounded
sample of complete requests is also retained for testing, which is a
substantially larger feature. Recorded here mainly so nobody later assumes it
is a small one.

## The authentication gateway, scheduled at last

Proposed 2026-09-10 and left unscheduled for six releases; given 0.16.0 by
Yariv on 2026-09-22.

Its own note made the argument and it still holds: this is a **new capability
rather than a refinement of an existing one**. The rules ask what a request is,
the challenge asks whether there is a person, and nothing in the product asks
who they are. Identity is not a property of a request — it is established once
and carried — which is why it needs a session and the other two do not, and why
it cannot be bolted onto either of them later.

**Before HA, deliberately.** A signed-in session is per-node state of exactly
the kind that note reserves a column for, alongside upstream health, Smart
Protect's blocks and rate-limit counters. Designing the sync with sessions
already in existence is cheaper than amending it for them afterwards — which is
the same argument that put Smart Protect before HA, and it is now true of two
features rather than one.

**After export, which is a known cost** — the same one recorded below for Smart
Protect. The export format gains fields for the gateway in 0.16.0; it is built
in 0.14.0 to expect that.

## Smart Protect, and why it is after export

Yariv's placement, 2026-09-22, chosen over putting it before export.

The argument for going first was the one that moved load balancing ahead of
export: a model change belongs before the format that has to represent it, and
Smart Protect adds per-policy settings and a notion of a block that expires.
**The cost of the order chosen is therefore known in advance** — the export
format ships in 0.14.0 and gains fields in 0.15.0 — so backup/export is to be
built for that from the start: a versioned document whose reader ignores keys
it does not know, rather than a fixed shape that has to be reworked. Written
down here so it is a requirement rather than a surprise.

Two things the order does get right. Smart Protect still lands **before HA**,
whose note reserves a per-node column for state that must never sync — upstream
health, rate-limit counters, learned URL sets — and a temporary block belongs
in exactly that column. And it lands **before rate limiting**, which counts
events per client in a sliding window as Smart Protect does; the counter is
built once, for the concrete case, and the second feature uses it.

**Rollback is 0.13.2, before all of it.** 0.13.1 shipped a switch that applies
rule set updates to every policy without asking, and said plainly that there is
no way back from one. Keeping the version an update replaced is what turns that
switch from a gamble into a decision, and it is small enough to be a patch.

## Why this order

**TLS is first because everything about the management plane is currently
exposed.** The GUI seeds `admin`/`admin`, is served over plain HTTP, and its
session and CAPTCHA clearance cookies travel in the clear with no way to set
`Secure` on them.

It also fixes a live bug: the per-site **HSTS toggle does nothing today**.
A user agent must ignore a `Strict-Transport-Security` header received over
insecure transport (RFC 6797 §8.1), so that checkbox has been inert since
0.1.0. TLS is what makes it real.

**ACME is separated from TLS, but immediately follows it.** It is the riskiest
piece and the two are independently useful. TLS with an uploaded or self-signed certificate is
shippable and testable on its own, while ACME needs the domain publicly
reachable, is governed by Let's Encrypt rate limits that punish retry loops,
and its hard part is not issuance but unattended renewal sixty days later.
Bundling them would hold working HTTPS behind the harder half.

**ACME moved ahead of user management on 2026-09-04, deliberately reversing the
argument below.** The reason is dogfooding: EasyWAF's author runs Traefik in
front of their own sites and will migrate once certificates renew themselves,
and running real traffic through the product is the fastest way to find what
testing does not. On a single-operator instance roles are close to moot, so the
release that unblocks production use should not sit behind them.

The cost is real and was accepted rather than waved away: the retrofit argued
for below gets one release larger, and ACME's own state — accounts, renewal
schedules, per-site enablement — is part of what roles will later have to
govern. One release is a marginal increase on a retrofit already sized at 40
call sites, and the argument for roles-first is about *cost growth*, not about
correctness, so paying slightly more later to get real traffic sooner is a
trade worth taking once. It is not a licence to keep deferring it: everything
after 0.8.0 assumes roles exist.

**Rule updates moved ahead of user management on 2026-09-06, reversing the
argument below a second time.** The day EasyWAF took production traffic it
needed two bundled rules corrected — one reading `; nc_token=` as "semicolon,
then netcat", one calling any two adjacent percent-escapes double encoding —
and there was no way to deliver either except a migration that rewrites rows in
place. That works for two rules and does not scale to twenty: importing skips
what is already present, so a corrected rule reaches nobody who has imported
it, and every future correction would need its own migration.

The rule set is also the part of EasyWAF that will be wrong most often. It is
pattern-matching against every application anyone puts behind it, and the
failure mode is blocking real traffic — which is worse than a missed attack for
an operator deciding whether to trust the product. A WAF that cannot ship a
rule fix is a WAF whose mistakes are permanent.

The same cost applies as before: the authorization retrofit grows by another
release, and rule sets, their versions and their provenance become more state
for roles to govern. Accepted for the same reason and with the same caveat —
everything after 0.8.0 assumes roles exist, and this is the last time that
argument gets deferred.

**User management comes next, and before everything except TLS, ACME and rule
updates, because the authorization surface only grows.** There are 40 separate
`get_session(&jar)` checks across the handlers today, each a binary "is anyone
logged in". Roles turn every one into an authorization decision, which wants
centralising into an extractor rather than 40 hand-written checks — one of
which someone will eventually forget, and the forgotten one will be a POST
handler a read-only user can call. Certificates, ACME, updates and logging each
add routes, so every release taken first makes that retrofit larger.

It also shares a theme with 0.4.0: TLS protects the channel to the management
plane, users and roles protect access to it, and doing them adjacently keeps
that code open once. And it precedes the audit log deliberately — a trail
recording that "admin did X" says little when every operator is `admin`.

That reasoning stands on its own terms; what changed is which cost is being
paid. The original trade accepted that ACME slipped a release, on the grounds
that manual renewal is a calendar reminder while a missed authorization check
is a vulnerability. Both halves are still true — the retrofit is still the
thing to protect, and roles are still next.

**Rule and database updates come before flow logs** because 0.3.0 already laid
their groundwork — the replaceable country-database reader and the rule import
provenance — and that lineage is fresher than the logging work, which has a
cross-repository dependency (see [logging.md](logging.md)) that can proceed in
parallel meanwhile.

**Load balancing precedes backup and export, for the reason export follows rule
updates: it changes what a core object is.** A site has exactly one upstream
today, and several is a different shape rather than an extra column — so an
export format written first would encode the single-target model and need
reworking as soon as a site has a pool. Model changes belong before the format
that has to represent them. It follows rule updates rather than preceding them
because refreshing rules is closer to what EasyWAF is for: a WAF that cannot
update its rules is a worse WAF, while one that cannot balance two backends is a
proxy with a gap that a separate load balancer already fills for anyone who hit
it. It is scheduled rather than left a candidate because the status quo quietly
requires that second load balancer behind EasyWAF for any application running
more than one instance, which undercuts the premise of a self-contained
appliance.

**Backup and export follow rule updates and load balancing, because 0.6.0
decides what a rule is.** That release makes vendor rules immutable and turns an edit into a clone
held as a custom rule. An export written before it would encode the present
model — every rule equally editable — and need reworking immediately; written
after, it can record the distinction that matters, so only an installation's
own rules travel in full while vendor sets travel as a reference to a version.
Putting it before rate limiting and learning then means those two are designed
with a format already in place rather than retrofitted into one, since each
adds exportable state. IP lists now precede it instead, so its state is one the
export format has to accommodate rather than one designed around it — a small
cost, accepted to close the policy-less gap sooner. It displaces flow logs, which is the cheapest thing to displace for the
reason given above.

The counter-argument is recorded rather than dismissed: every release it waits
is another release in which losing the host loses the configuration. If that
becomes urgent, the **snapshot** half can be pulled forward on its own — it is
schema-agnostic, so it neither depends on the rule model nor churns as the
schema grows. Only the structured export has to wait.

**Node sync follows export and logging, and precedes rate limiting and
learning.** It is 0.14.0's export applied continuously — the same question of
what constitutes this appliance's configuration, expressed portably — so
building the two apart would produce two definitions of that, drifting. The
traffic half of high availability is deliberately not built: each node records
what it saw and EasyLog (0.9.0) aggregates it, which is why logging was moved
ahead of it rather than left to follow.

It comes *before* rate limiting and learning because both change meaning on
more than one node, and that is cheaper to design in than to retrofit. Counters
are per node, so two nodes serve twice the configured limit unless the semantic
is chosen deliberately; and a node that sees half the traffic learns half the
URLs, so hardening on a partial set blocks what the other node learned. Neither
is a defect to be fixed afterwards — each is a decision those releases have to
make, and they can only make it if node sync is already on the map.

**Learning and hardening come last** because they are the one feature that
inverts the model everything else follows — describing what the application
legitimately exposes rather than what an attack looks like — and because they
lean on almost everything before them: the traffic history that seeds a
learned set, the verdict pipeline that decides which requests are safe to
learn from, and the detect-before-enforce pattern that by then has been built
three times over. It is also the feature most able to cause an outage, which
is a reason to build it when the surrounding machinery is settled rather than
while it is still moving.

**IP lists and rate limiting are both identity/volume signals rather than
payload inspection, share a pipeline position — checked early, before GeoIP and
WAF — and rate limiting must respect the allowlist override from 0.10.0.** They
were scheduled adjacent to each other for that reason, and the note said both
were easy slots to pull forward, since neither assumes anything from the
releases ahead of it.

**IP lists were pulled forward to 0.10.0 on 2026-09-08, which is that clause
being used.** The urgent need is the gap in [ip-lists.md](ip-lists.md): a site
with no policy attached gets no WAF and no country rules, and until IP lists
exist there is no way to refuse a single address on such a site. Rule
exclusions (0.7.0) cannot close it, because they live inside the WAF module and
so exist only where a policy does.

Rate limiting stays at 0.16.0. The adjacency was convenience rather than
dependency — the direction of the dependency is that rate limiting needs the
allowlist, which now simply exists five releases earlier. They were always two
releases rather than one because they differ in shape: an IP list is a set
lookup, rate limiting is a counter with a time window and its own
state-management questions.

## What 0.1.0 already left in place

The schema anticipated most of 0.4.0, 0.5.0 and 0.8.0:

* `certs` — `cert_pem`, `key_pem`, `domain`, `not_before`, `not_after`,
  `acme_domain`, `acme_expires`
* `acme_accounts` — account key and directory URL, one per installation
* `sites` — `cert_id` and `acme_enabled`

So the data model is largely there; what is missing is the serving and issuing.

## Constraints settled before coding 0.4.0 (released; kept for the reasoning)

**A port is TLS or plain, not both.** Listeners are bound per *port* and shared
by every site on that port ([proxy/mod.rs](../../src/proxy/mod.rs)), so TLS is
configured on the listener, not on the site. Site A cannot serve HTTP while
site B serves HTTPS on the same port. Several sites on 443 therefore need
certificate selection by **SNI** — a rustls certificate resolver keyed on
`server_name`. This may change how sites and ports relate, so it is worth
settling before writing code rather than discovering it halfway.

**A self-service password change belongs here**, not deferred to user
management with the
rest of user management. There is currently no way to change the password
outside the database, and "change my own password" is not throwaway work — it
survives unchanged into a multi-user world, while closing the unchangeable
`admin`/`admin` gap now rather than two releases out. The README presently tells
operators to firewall port 8080 as a workaround for its absence.

## Constraints to settle before coding 0.8.0 (users and roles)

**Which roles, minimally.** Two to begin with — `admin` (everything) and
`viewer` (dashboard, traffic, the read-only pages) — adding an `operator` tier
later only if it is actually wanted. Three roles invented up front usually
leaves one that is never used.

**Enforce centrally.** The 40 `get_session` call sites should become a
requirement a handler declares, not a check it remembers to make.

**The schema is bare.** `users` holds `id`, `username`, `password_hash`,
`created_at` — no role, no enabled flag, no email. `SessionData` carries
`user_id` and `username` but no role, so it must carry one or look it up per
request. Decide too what prevents the last remaining admin from deleting or
demoting themselves.

**Sessions cannot be revoked, and 0.4.0 left it that way.** They are stateless
signed cookies, so changing a password does not invalidate one already issued —
it stays valid for its remaining 8 hours, in any browser that holds it. Fixing
it needs a server-side check per request (a session epoch on the user row,
compared on every load), which means `get_session` becomes async and every one
of its call sites is touched. That is the same refactor this release needs for
roles, so the two belong together rather than being done twice. Until then the
honest statement — made on the account page — is that other sessions expire
rather than end.

## Constraint to settle before coding 0.5.0 (ACME)

**Do not use `acme_webroot`.** It is a placeholder from 0.1.0, but EasyWAF
already owns port 80, so it should answer `/.well-known/acme-challenge/<token>`
from the proxy itself. That needs no filesystem shared with a backend, works
while the upstream is down, and removes a class of misconfiguration. The proxy
already special-cases a path for CAPTCHA verification, so the pattern exists.

Renewal deserves as much design as issuance: a periodic job (the traffic
retention sweep is the existing pattern), backoff that respects Let's Encrypt's
rate limits, and somewhere in the GUI that shows when a certificate last
renewed and when it will next be attempted — a renewal that fails silently is
an outage scheduled ninety days out.

**HTTP-01 only; wildcard certificates are out of scope for 0.5.0.** A wildcard
requires DNS-01, which means credentials for a DNS provider's API and a
provider abstraction behind it — a materially larger feature than answering a
challenge on a port EasyWAF already owns. Confirmed on 2026-09-04 that the
migration driving this release needs neither, so scoping it out is a decision
rather than an omission. Anyone needing a wildcard uploads one under
Certificates, which has worked since 0.4.0.
