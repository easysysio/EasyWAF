# Changelog

All notable changes to EasyWAF are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Version bumps and tags are created only after explicit approval.

---

## [Unreleased]

### Changed
- A page's result message lines up with the page's own boxes instead of running wider, every one has an × to close it, and a closed one does not come back on a reload.
- Success messages still fade after 5 seconds; error messages now stay until they are closed.
- SonarQube Cloud analysis runs as a GitHub Actions workflow on every push to main and every pull request, instead of SonarCloud's automatic analysis. No coverage is reported to it, as before.

## [1.8.0] — 2026-12-27

### Added
- High availability: one node is the primary and replicas copy its configuration within 30 seconds of a change, applied live with no restart, and keep serving their last copy when the primary can't be reached (Settings → High Availability).
- A replica joins with a one-time code from the primary, and the two talk over mutual TLS on a port of their own (8444 by default); removing a replica on the primary refuses it from then on.
- A replica's interface is read-only, with a banner on every page naming its primary; changes made there are refused with where to make them.
- Replicas share the primary's session key, so sign-ins, site sign-ins, solved CAPTCHAs and backend pins hold on every node.
- Only the primary renews certificates, and a replica asked for a Let's Encrypt challenge passes on the primary's answer.
- Joins and copies between nodes are written to the audit log as `SYNC` lines.

### Changed
- The rule picker groups sets by source — EasyWAF, ET Open, Nuclei, OWASP CRS, Snort — and a source can be ticked whole, opened to choose sets, or opened further to choose rules.
- Creating a security policy no longer warns about having no rules before anything is chosen; the warning, and a confirmation, come when Create is pressed with no rules selected.

### Fixed
- The bar holding Create Policy and Apply to this policy, held at the bottom of the page, is in the theme's colour and no longer shows the rows behind it: it was white in dark mode on the create page and see-through on the others.
- **Basic sets** in the rule picker took only the scanner set: a paranoia-level-2 set shares its base set's number, and the picker told sets apart by that number, so clearing the level-2 set cleared its base set too. Ticking or unticking one of the pair also changed the other; on a policy's page, unticking a level-2 set switched off its base set's rules as well.

## [1.7.15] — 2026-12-25

### Changed
- `maxminddb` is 0.34.1, which fixes RUSTSEC-2026-0712: a crafted GeoIP database could make decoding expand data without limit.
- The rule converters no longer carry NOSONAR comments, which SonarCloud's security analysis ignores; their 11 path findings are marked as false positives in SonarCloud instead.

## [1.7.14] — 2026-12-22

### Changed
- The rule converters' file accesses are marked for SonarCloud as covered by their working-directory check, which its analysis does not follow into the helper functions.

## [1.7.13] — 2026-12-13

### Added
- A management account can take its password from an LDAP directory: choose a directory realm when creating it under Settings → Accounts, and the directory is asked at each sign-in.

### Changed
- The account created at first-run setup (`admin` by default) can no longer be deleted, only suspended.
- The last enabled administrator whose password is kept in EasyWAF cannot be removed even if others sign in with a directory, so a directory outage cannot lock everybody out.
- Clicking an hour on the dashboard's requests chart opens Traffic Monitor zoomed into that hour's minutes, rather than zooming the dashboard's own chart first.

## [1.7.12] — 2026-12-10

### Added
- Optional rule sets converted from the Snort community rules (web application and server attacks, about 440 rules) and from Nuclei's high and critical CVE templates (about 1,700 rules), with the converters `snort2easywaf.py` and `nuclei2easywaf.py` that rebuild them shipped in the packages.

### Changed
- Clicking an hour on the dashboard's requests chart zooms that chart into the hour's minutes, with links back to the 24 hours and on to the hour's requests in Traffic Monitor.

## [1.7.11] — 2026-12-10

### Fixed
- Clicking an hour on the dashboard or Traffic Monitor chart zooms the Traffic Monitor chart into that hour's minutes, and its bars are labelled in your own time zone as the dashboard's are, rather than in UTC.

## [1.7.10] — 2026-12-09

### Security
- `serde_json` moves to 1.0.157 (RUSTSEC-2026-0650, RUSTSEC-2026-0649); the first matters because the WAF parses JSON request bodies from clients, where crafted input could overflow the stack.

## [1.7.9] — 2026-12-05

### Added
- The Certificates menu shows how many certificates in use have expired (red) or have fewer than 14 days left (amber), and the Certificates page lists each with the sites serving it.
- An uploaded certificate can be switched to Let's Encrypt from its page: EasyWAF issues a replacement for the same names under the same name, and renews it automatically from then on.
- The certificate list shows whether each certificate renews automatically or manually, and marks expired and expiring ones.

### Changed
- `pin-project-lite` moves to 0.2.19, since 0.2.17 was yanked, so `cargo audit` is clean again.
- The configuration generation is cached per database file, so tests running side by side no longer read each other's and fail at random.

## [1.7.8] — 2026-12-01

### Security
- `cargo audit` passes again: `cookie` moves to 0.18.3 (RUSTSEC-2026-0594) and `url` to 2.5.9 (RUSTSEC-2026-0592), and RUSTSEC-2026-0620 in `curve25519-dalek` is recorded with why releases are not affected (its AVX-512 code needs a nightly compiler), since no `pgp` release takes the fix yet.

## [1.7.7] — 2026-11-18

### Changed
- EasyWAF no longer depends on the unmaintained `chrono`, `chrono-tz` and `chrono-tz-build` (RUSTSEC-2026-0543, -0555, -0559): times are handled with `time`, which it already used, and Tera is built with only the `urlencode` filter its templates use.

## [1.7.6] — 2026-11-15

### Changed
- A new installation keeps 30 days of traffic history instead of everything; an existing one keeps the retention it already has, so upgrading deletes nothing.
- Clippy, with warnings as errors, and `cargo audit` run on every push and pull request, and before a release builds: a tag that fails either publishes nothing.
- The packages' homepage is the documentation site, and the unused `anyhow` dependency is gone.

## [1.7.5] — 2026-11-14

### Security
- `cargo audit` passes again: `quinn-udp` moves to 0.5.16 for RUSTSEC-2026-0538 (never compiled into EasyWAF), and RUSTSEC-2026-0459 in bundled SQLite is recorded with why EasyWAF cannot be reached by it, since no sqlx release takes the fixed `libsqlite3-sys` yet.

### Fixed
- The dashboard and a filtered Traffic Monitor no longer slow down as traffic history grows: a site's or a verdict's requests are indexed by time, so a view reads only its window (dashboard on three million logged requests: about 3 s before, 0.06 s now). The first start after upgrading builds the new indexes, which takes a few seconds per million logged requests.

## [1.7.4] — 2026-11-14

### Changed
- The rule pages are much lighter with many rules installed: sent gzipped, with less markup per row, and the rule sets parsed once rather than on every view (All Rules with three full policies: 19.9 MB sent before, 0.6 MB now).
- Searching a rule list waits until typing pauses and opens only the categories with a match, and ticking a rule in the picker counts each category within its own panel instead of searching the whole page for it.

### Fixed
- The first rule's pause button on a policy's Rules page works; its form sat inside the bulk-action form, where a browser drops it.
- A viewer opening a policy's Rules page sees its rules; the table sat inside the admin-only bulk-action form and was hidden with it.
- A viewer on the Rule Editor is no longer offered Pause and Delete buttons that would refuse them.
- Deleting a rule whose name holds an apostrophe asks before deleting instead of doing nothing.
- The About box and the Docker README link to the documentation at `easywaf.easysys.io`.
- The rule converters stop on a path outside their working directory with a `raise`, a form SonarCloud recognises as ending the path check.

## [1.7.3] — 2026-11-07

### Fixed
- **A certificate issued while creating a site is served at once:** the site refused every HTTPS connection (`ERR_SSL_PROTOCOL_ERROR`) until it was saved again or EasyWAF restarted; the same for *Request certificate* on a site that already had an HTTPS port.

## [1.7.2] — 2026-11-06

### Added
- **DShield's recommended block list on the published list channel:** the 20 networks its sensors saw scanning the most over three days, refreshed daily, with a challenge suggested.

## [1.7.1] — 2026-11-04

### Added
- **The Updates page counts the signatures in the rule set mirror:** each set's number beside its version, and the total across every set.

## [1.7.0] — 2026-11-04

### Added
- **Rate limiting, per site:** how many requests one client may make within 10 seconds, a minute, 5 minutes or an hour, set on the site's page with a mode like a policy's — off until switched on, and in DetectionOnly marked `WOULD BLOCK` in Traffic Monitor rather than refused.
- **A client over the limit is refused with 429 and a `Retry-After`**, or shown the CAPTCHA when the site asks for that: a page load only, and not past twice the limit. Every request counts, refused ones too; an IPv6 client counts by its /64; allow-listed addresses and trusted proxies are never counted.
- **A preview of a limit against the site's recorded traffic**, beside the fields: how many requests would have been over it, how many of those were served, and the busiest addresses' most requests within a window.
- **The sites list says which sites limit their clients**, and export and import carry a site's limit.

### Changed
- **Rate limiting is 1.7.0 and configuration sync between nodes 1.8.0**, swapped; a limit counts on each node, which the documentation says.

### Fixed
- **Panels that fold open can be opened from the keyboard:** the rule picker's sets and the policy's *Use these custom rules in another policy* panel; and no page moves the focus by itself on loading.
- Snapshots, restores, imports and update-channel downloads read and write their files without holding up the server's other work while the disk responds.
- Every form field has a label a screen reader announces, and every table has headings, hidden where the page shows none.
- `modsec2easywaf.py` takes a rule message's macros out in linear time, so a message with a long run of spaces no longer slows it down.

### Security
- **The rule converters refuse a `@pmFromFile` that is not a plain `.data` name beside the rules**, which could have copied any readable file into a converted set; they also read only `.conf` or `.rules` files and write only `.toml` sets and `.txt` reports, never through a link.
- The rule converters read and write nothing outside the directory they run from.
- **The release workflow pins every action to a full commit**, and only the job that publishes the release can write to the repository.

---

## [1.6.1] — 2026-10-28

### Security
- **tokio updated to 1.54.1**, for RUSTSEC-2026-0386: `AsyncFd`'s safe constructors could reach a use-after-free. EasyWAF does not call them; a netlink library it depends on does.
- RUSTSEC-2026-0387, timing variability in `crypto-bigint`, is recorded as not applying: it leaks secret integers, and EasyWAF's only use of it, through `pgp`, is verifying public signatures. No release of `pgp` takes the fixed version yet.

### Changed
- **The menu shows rule set updates where they are applied:** Security Policy and its Policy Manager carry the number of updates a policy can take, as Settings and Updates do.
- **An update written for a newer EasyWAF is no longer counted as waiting.** The menus' numbers are of what can be applied here; an update needing an upgrade is marked with the version it needs on Updates (and on Settings when nothing else waits), listed apart under the Policy Manager's banner, and shown as needing that version on the Updates page, where it was offered an Apply button the update then refused.

---

## [1.6.0] — 2026-10-22

### Security
- **rustls-webpki updated to 0.103.16**, for RUSTSEC-2026-0382: certificate verification could accept a distrusted intermediate. And **webpki-roots and webpki-root-certs to 1.0.10**, for RUSTSEC-2026-0381 and 0383: the bundled roots still trusted emSign's distrusted intermediates. Both are what EasyWAF verifies backends and Let's Encrypt with.

### Added
- **Lists a policy sets for its rules.** A pattern names one as `%{allowed_methods}` and reads the policy's list as an alternation of its words: allowed methods, content types, charsets and HTTP versions, restricted file extensions and headers, each starting as OWASP CRS's default, set on the policy's new Request policy tab. A `*` in a word stands for a type name's characters, as in `application/*+json`. A rule set or import naming a list this version does not know is refused. Carried by export and import.
- **An optional rule set, OWASP CRS: request policy**, with CRS's method allowlist (911100), content type, charset and HTTP version checks (920420, 920480, 920430), and restricted extensions and headers (920440, 920450), all passing CRS's tests. It requires EasyWAF 1.6.0, and is optional because CRS's defaults refuse WebDAV's methods and file uploads sent by PUT.
- **A rule can be matched exactly as ModSecurity matches it.** `none` first among its decodings starts them from each value once, as ModSecurity's parsers hand it over — a query or form argument and the path decoded once, everything else as it arrived — rather than from every form. CRS's rules are converted that way: at paranoia level 1, 125 of 126 pass CRS's tests, where 116 did, and 933100, 920610, 942240 and 941110 no longer match, or miss, what CRS's tests say.
- **Zones narrow by a pattern of names and take exceptions:** `COOKIE:/^__utm/`, `HEADER|!HEADER:Cookie`, `ARG_NAME|!ARG_NAME:/^json\./`. CRS's rules excluding a header or matching names by pattern convert exactly, where they read more than CRS did: one rule at paranoia level 1 is still widened, where ten were.
- **`BODY_UNPARSED`**, the body unless it is read as JSON, XML or multipart — what ModSecurity holds as `REQUEST_BODY`, which CRS's rules now read. 920540 also holds only off JSON, as CRS's 920539 makes it.
- `utf8toUnicode`, CRS's decoding of full-width and other characters beyond ASCII for `urlDecodeUni` to fold.
- **Counts, numbers and a second look at a matched value.** `&ARG`, `&HEADER:Host` and every zone read a value at a time give how many values it has as one number; `length` gives a value's length; and the CRS converter writes `@eq`, `@gt`, `@ge`, `@lt` and `@le` as patterns on the number. `MATCHED` reads the values the condition before it matched, as ModSecurity's `MATCHED_VARS`. CRS's rules on a missing Host, a POST without a length, two Content-Types, a GET with Transfer-Encoding and PHP function names called convert, among them.
- **libinjection**, as the decodings `detectSQLi` and `detectXSS`, through `barbacane-libinjection`, a pure Rust port: CRS's 942100 and 941100, its strongest SQL injection and XSS rules, convert and pass CRS's tests.
- **`BASENAME`**, the path's last segment, which CRS's REQUEST_BASENAME rules read.
- **Optional rule sets of CRS's paranoia level 2**, one beside each band's level-1 set — protocol, protocol attack, file inclusion, RCE, PHP, generic, XSS, SQL injection — holding that level's rules alone, for a site that wants stricter checks and accepts more false positives.
- **`HEADER_LINE`**, each header as a line of its own, and **`REQUEST`**, the request as one text: request line, header block and body. The ET converter reads Suricata's `http.request_header`, its contents outside any buffer and `http.start` into them, and its `isdataat` as a length after the match before; with the CRS converter's `@validateByteRange` as a character class, 39 more ET rules and five more CRS rules, among them 920270's null byte at paranoia level 1.

### Changed
- A converted CRS rule's name leaves out what ModSecurity fills in when it logs, such as `(%{MATCHED_VAR})`.
- A CRS pattern on bytes is read as one on characters where it means the same — a range to `\xff` is every character beyond ASCII — and refused where it does not: one matching UTF-8 a byte at a time, as seven rules above paranoia level 1 do, never matches text.

### Fixed
- `easywaf test-crs` sends a request with a body with its Content-Length, as CRS's test runner does, gives the rules no body a request carries with neither a length nor a transfer coding, as no HTTP/1.1 server reads one, and reports a rule that does not compile instead of stopping. `easywaf check-set` leaves a URL case's fragment out, and sends a Host and a POST's Content-Length, as a browser does.
- `%u00AB`, `%u2039`, `%u2019` and the other guillemets and typographic quotes decode to `<`, `>`, `'` and `"`, as ModSecurity's best-fit map has them; and an AWS JSON body (`application/x-amz-json-1.1`) is read as JSON, as CRS reads it.

---

## [1.5.0] — 2026-10-18

### Added
- **A rule names the decodings it is matched after.** `transforms` on a rule, or on one of its conditions, applies `cmdLine`, `replaceComments`, `removeCommentsChar`, `removeWhitespace`, `compressWhitespace`, `trim`, `base64Decode`, `base64Runs`, `escapeSeqDecode`, `dotPrefix` and the decodings the forms already make, in order, to each form of each value; `multiMatch` also matches before the first and after each one. A rule set naming one requires EasyWAF 1.5.0. Shown on the rule's page, carried by clone, copy, rollback, export and import.
- The CRS converter names the transformations a rule declares beyond what the forms cover, rather than refusing it: at paranoia level 1, 19 more CRS rules convert and pass CRS's tests — remote code execution (`cmdLine`), SQL injection (comment and whitespace removal), PHP, XSS, Node.js and Java, and none remains refused for a transformation.
- The ET converter names `strip_whitespace`, `compress_whitespace` and `dotprefix`, and reads `base64_decode`/`base64_data` as each run of base64 in the buffer decoded: 48 more ET rules at the sets' scope.

### Fixed
- **Two CRS rules declaring `t:compressWhitespace` were matched without it**, so a payload with doubled spaces passed a pattern written for single ones. They now name the decoding.

---

## [1.4.0] — 2026-10-15

### Added
- **Three zones: `HEADER_BLOCK`, `REQUEST_LINE` and `PROTOCOL`.** `HEADER_BLOCK` is the headers as lines, `Name: value` and a line break each, for a rule about how headers sit together; `REQUEST_LINE` is `GET /path?query HTTP/1.1` with the path as it arrived; `PROTOCOL` is `HTTP/1.1`, `HTTP/2.0` or `HTTP/3.0`. A rule set using them requires EasyWAF 1.4.0.
- The ET Open converter reads Suricata's header block, request line and protocol buffers into these zones, and a pcre with the `H` or `D` flag; at the ET sets' scope this adds about 75 rules. The CRS converter reads `REQUEST_LINE` and `REQUEST_PROTOCOL`, adding CRS's invalid request line rule (920100) and its Shellshock rule on the request line (932170).

### Fixed
- **ET rules that lowercase a buffer before matching (`to_lowercase`, `header_lowercase`) were converted to match case-sensitively**, so `/ADMIN` passed a rule written for `/admin`. They now match without regard to case, as Suricata does.
- The converters refuse a pattern using a named backreference (`(?P=name)`, `\k<name>`), which the engine cannot compile, rather than leaving it for the gate to find.
- `easywaf check-set` sends a space in a `URL` case encoded, as a browser does; a raw one made a request no client sends, and CRS's request line rules fired on it.
- The CRS converter's help no longer says chains are refused.

---

## [1.3.4] — 2026-10-15

### Changed
- The CRS converter turns a chained rule into one rule with several conditions, all of which must hold, and converts a negated operator where the variable holds one value — the method, the path, a named header — and a named header it negates must be present, as ModSecurity does not evaluate one a request lacks. `@streq`, `@beginsWith`, `@endsWith`, `@contains`, `@containsWord` and `@within` are converted as the patterns they are. Of CRS 4.30.0's paranoia-1 request rules this adds seven to the protocol enforcement band, four of which pass CRS's own tests. A link that re-tests the value an earlier one matched, reads CRS's own variables or counts is still refused.

---

## [1.3.3] — 2026-10-15

### Security
- **rustls updated to 0.23.46**, for RUSTSEC-2026-0346 to 0349: TLS secrets in client session `Debug` output, data sent to the outer server after an ECH rejection, a 1 GiB allocation from Brotli-compressed certificates before authentication, and an unauthenticated ServerHello downgrading later connections to classical key exchange. rustls is what EasyWAF serves and makes every TLS connection with.
- quinn-proto updated to 0.11.19, for RUSTSEC-2026-0338, 0340 and 0343. It is in the lock file through reqwest but is not built into EasyWAF; updated so `cargo audit` is clean.

### Changed
- `easywaf test-crs` reads CRS's test files with yaml-rust2, where it used serde_yaml, which is deprecated and brought in unsafe-libyaml, which is unmaintained (RUSTSEC-2024-0449). It reads the same 5,177 requests from CRS 4.30.0's tests, with the same results.

---

## [1.3.2] — 2026-10-14

### Added
- **XML and multipart bodies are read for rules.** `XML` is an XML body's text and `XML_ATTR` each of its attributes' values, as CRS's `XML:/*` and `XML://@*` read them; a DTD is read, no external entity is fetched, and entity expansion deep or wide enough to be a billion-laughs attack is refused. A `multipart/form-data` upload's fields are arguments (`ARG`), and its files' names are `FILE_NAME`.
- The CRS converter maps `XML:/*`, `XML://@*`, `FILES` and `MULTIPART_FILENAME` onto them. Of CRS 4.30.0's request rules at paranoia level 1 it converts 83 exactly, where it converted 16: the rules CRS also points at XML no longer have to read the whole raw body.

### Changed
- **A body that says how it is written and cannot be read that way is read whole.** JSON or XML cut off at the inspection limit, or written so a parser gives up, and a multipart body without its boundary, are each shown to the rules as one value, so a malformed body cannot hide what it carries.
- `easywaf test-crs` completes a body's `Content-Type` as go-ftw does, as CRS's tests expect.

---

## [1.3.1] — 2026-10-14

### Changed
- A policy's Rule Sets page and its rule picker list sets by name, so those from one source — "OWASP CRS: …", "ET Open: …", "EasyWAF: …" — sit together. The picker's headings are the sets' own names, where they were made from file names.
- The documentation describes the basic rule sets as what they now are: built from OWASP CRS, rebuilt from each CRS release, and named "OWASP CRS: …" in the channel.

### Fixed
- The CRS and ET converters installed with EasyWAF raised `SyntaxWarning: invalid escape sequence` under Python 3.12, which a later Python makes an error. And the ET converter wrote one condition several times where several negated contents on a header each required the header.

---

## [1.3.0] — 2026-10-14

### Added
- **A rule can have several conditions, all of which must hold.** Each is a zone and a pattern of its own — the method is `POST`, the URI names `/xmlrpc.php`, the body holds `pingback.ping` — and any of them, the first included, can be negated: it holds when its pattern matches nothing, so "no `Referer`" is a condition. In a set file they are `negate = true` and `[[rules.and]]` tables. A rule without either is what it was.
- `easywaf check-set <set> [<cases>]` loads a rule set as installing it would, names each rule with a zone or pattern this version cannot read, and with a file of ordinary requests, each rule that fires on one.
- A converter for Suricata's HTTP rules (`scripts/suricata2easywaf.py`, installed at `/usr/share/easywaf/`), for ET Open: buffers onto zones, chained contents into one pattern, separate ones into conditions, the fast pattern first. Of ET Open's BSD-licensed rules for requests to a server created from 2015 on, it converts about 2,200; none fires on the ordinary requests EasyWAF's sets are checked against, and together they cost about 77 µs per request.
- A rule's page shows its further conditions and whether it is negated. They are not edited there; a rule with several conditions comes from a set or an import.

### Changed
- Installing a rule set with a key in a rule that this version does not read is refused, naming the key, where it was ignored and the rule installed without it.

---

## [1.2.1] — 2026-10-14

### Changed
- **Applying a rule set update removes the set's rules the new version no longer has.** They were left on the policy, still matching and scoring, so a set rebuilt from upstream — where rules are renumbered and retired every release — scored one attack under an old number and a new one. *Put back* restores the removed rules with the rest of the previous version. Rules you cloned are never touched.

### Added
- `easywaf test-crs <set> <tests>` checks a rule set converted from OWASP CRS against CRS's own regression tests, run through this engine, and names each rule that fires where CRS says it must not, or stays silent where it must.
- **A value carrying a path is also read normalised**, as CRS's `normalizePathWin` reads it: backslashes made slashes, repeated slashes merged and `.` and `..` segments resolved. `/etc/./passwd`, `/etc//passwd` and `..\..\windows\win.ini` are read as the files they name. CRS's rules for OS files, restricted files such as `.env`, and AI coding tool directories assume this, and now convert.
- The ModSecurity converter is installed with EasyWAF, at `/usr/share/easywaf/modsec2easywaf.py`, and can scale CRS's scores (`--score-scale 2`) so a policy's threshold of 10 blocks what CRS's threshold of 5 does.

---

## [1.2.0] — 2026-10-14

### Added
- **A rule can read one part of a request, one value at a time.** New zones: `PATH` (the path without its query), `ARG` and `ARG:name` (argument values), `ARG_NAME`, `HEADER` and `HEADER:Name` (header values), `HEADER_NAME`, `COOKIE`, `COOKIE:name`, `COOKIE_NAME` and `METHOD`. Each value is matched on its own, so `^` and `$` mean the start and end of the value, as rules written for ModSecurity assume. The five zones a rule has always named read what they read before.
- Arguments come from a body sent as a form or as JSON as well as from the query string. A JSON leaf is named by its own key, so `ARG:password` means the same in both.
- A rule can name several zones joined by `|`, such as `ARG|COOKIE`, and matches once.
- The custom-rule and rule-edit pages take any zone, with the zones suggested as you type, and refuse one that is not a zone with the list of those that are.
- A rule set's entry in the channel can say which EasyWAF it needs (`requires`). One written for a newer EasyWAF is shown as *needs EasyWAF …* on a policy's rule sets, with no button to apply it.

### Changed
- A rule naming a zone this version does not read is not run, and the journal says so. It was read as `ANY`, inspecting everything.
- Installing or updating a rule set that uses a zone this version does not read is refused, with the set, the rule and the zone named, before any rule is written. An import refuses such a rule the same way.

- The ModSecurity converter (`scripts/modsec2easywaf.py`) maps variables onto the targeted zones: `REQUEST_HEADERS:User-Agent` to `HEADER:User-Agent`, `ARGS` to `ARG`, `REQUEST_COOKIES_NAMES` to `COOKIE_NAME`, `REQUEST_FILENAME` to `PATH`, and several variables to one rule naming several zones. Of CRS 4.30.0's request rules at paranoia level 1 it converts 16 exactly, where it converted 5.

### Fixed
- The ModSecurity converter (`scripts/modsec2easywaf.py`) refused rules for a possessive quantifier they did not have: `\?+` and `\*+` are one or more literal `?` and `*`. And it converted, as exact, rules anchored to one argument or header value, which EasyWAF's zones — the whole query string, every header joined — would have missed. Those are refused now.

### Changed
- The documentation site counts visits with Google Analytics, for a visitor who accepts: it asks first, and loads nothing from Google until then. EasyWAF itself is unchanged and sends nothing anywhere.

---

## [1.1.2] — 2026-10-09

### Added
- **A site's sign-in can ask for a CAPTCHA.** *Ask for a CAPTCHA with the sign-in*, under **Sign-in** on the site's page, adds an image to the form whose characters have to be typed with the name and password. A wrong answer ends the attempt there: the name and password are not looked at, and a directory is not asked. A client signing in with HTTP Basic is not asked for one.

---

## [1.1.1] — 2026-10-07

### Added
- **Test the directory**, on a directory realm's page, goes through a sign-in one step at a time and says how each went: connecting, the search account, the base, the filter, and — given a name — finding that person, their password and their groups. *Test the connection* needs no visitor's name or password, and *Try a sign-in* without a password checks only that the filter finds that person. It replaces a single line that said whether a sign-in worked.

### Fixed
- A directory's groups were not passed to the application when the groups attribute was typed in a different case than the directory returns it — `memberof` for Active Directory's or Samba's `memberOf`.

---

## [1.1.0] — 2026-10-07

### Added
- **A site can ask its visitors to sign in.** The whole site or chosen paths, with paths that are never asked, so `/admin` can need a sign-in while an API and a sync client's WebDAV do not. The application behind needs no change, and is told who the visitor is in a header.
- Names and passwords come from a **realm**: accounts kept in EasyWAF, or a directory over LDAP, LDAPS or StartTLS. These are not the accounts that open EasyWAF's own interface, and cannot be.
- A sign-in lasts eight hours, or one hour unused, unless the realm says otherwise. Disabling an account, changing its password or signing everyone out ends sessions at once.
- **Settings → Sign-in Realms** makes and edits realms: a realm's accounts, a directory's connection with a *Try a sign-in* button that says what the directory answered, and *Sign everyone out*. A site chooses its realm, its paths and its headers under **Sign-in** on its own page.
- **HTTP Basic** can be accepted as well, for clients that cannot fill in a form.
- A visitor who has signed in is not also shown a CAPTCHA. Signing in never raises what the rules allow: a signed-in request is inspected and blocked like any other.
- The sites list says which sites ask for a sign-in, and with which realm.
- **Export and import carry realms and each site's sign-in settings.** A directory's search password travels only with *include private keys*, and a realm's accounts only with *include accounts*; without them an import keeps the password already stored for a realm of that name, and never removes an account.
- Sign-ins, refusals and sign-outs are in the audit log. Traffic Monitor and the flow line name a signed-in visitor (`user=`), and the flow line has a new verdict, `unauthenticated`, for a request sent to the sign-in page.

### Security
- The headers that name a visitor to the application are removed from every request to a site that uses the gateway, before the gateway sets them. A client cannot name itself.
- What needs a sign-in is decided on the path as the application will read it. `//admin`, `/public/../admin` and `/ADMIN` are all `/admin`.
- A sign-in is only asked for, and a session only accepted, over HTTPS.
- Ten failed sign-ins from an address, or fifty for one name from anywhere, and further attempts wait ten minutes.

---

## [1.0.1] — 2026-10-03

### Security
- **A header with one byte that is not ASCII was not inspected at all.** Its whole value was left out of what the rules read, and still forwarded: Shellshock in a `User-Agent` was refused, and the same with one stray byte appended was served. Every rule that reads headers was affected — scanners, Log4Shell, the bot sets. Header values are now read whatever bytes they hold.
- **A rule anchored to the start of the path could be walked past by writing the path another way.** `/.env` was refused; `//.env` and `/a/b/../../.env` were served — the second rewritten to `/.env` by EasyWAF itself on its way to the backend. The rules now also read the path as a backend will: dot segments resolved and repeated slashes merged.
- **A compressed request body was not inspected.** With `Content-Encoding: gzip` the rules were matched against the compressed bytes, while a backend that inflates request bodies — Express does by default — received the payload. Bodies sent as gzip or deflate are inflated before they are read, as far as bodies are inspected.
- A client's own `Forwarded`, `X-Original-URL`, `X-Rewrite-URL`, `True-Client-IP` and similar headers are no longer passed to the backend, where a framework that honours them would take the client's word for its address or serve a different path than the rules read. A trusted proxy's are passed on.
- A CAPTCHA can be answered once: a wrong answer uses the image up, where the same one could be guessed at for three minutes. And one address can hold 50 waiting challenges, not all 10,000 — which let a single client have every other visitor told to come back later.

### Fixed
- **A request could be carried out twice on a site with several backends.** Any failure was retried on another backend, whatever the request: a POST that reached a backend which then died was sent again to the next. Now only a request that never left — the connection was not made — or one that is safe to repeat (GET, HEAD, PUT, DELETE) is retried.
- **A visitor abandoning an upload counted against the backend.** Three cancelled uploads in a row took a working backend out of the rotation, logged it as unreachable and recorded 502s. It is recorded as the 400 it is, and the backend's standing is untouched.
- **Behind a proxy that terminates TLS, the site did not know its visitors used HTTPS.** `X-Forwarded-Proto` was overwritten with `http`, HSTS was not sent, cookies were not marked Secure, and *Redirect HTTP to HTTPS* redirected for ever. A trusted proxy's `X-Forwarded-Proto` is now believed.
- A visitor whose browser sends a cookie that is not ASCII could never get past a CAPTCHA, and lost session affinity: the whole `Cookie` header was unreadable.
- A WebSocket handshake the backend refuses reaches the client with the backend's explanation, where it arrived with a length and no body. The upgrade path also gives up on a backend that does not answer.
- A `Host` header written with its trailing dot — `example.com.` — reaches the site, where it got a 404.

### Added
- **A new optional rule set on the channel, *Exploit probes*:** the exact requests scanners send to every address for one known hole each — PHPUnit, Laravel Ignition, ThinkPHP, PHP-CGI, Drupalgeddon, Shellshock, Exchange ProxyShell, router and VPN-appliance firmware. Every rule blocks, so Smart Protect refuses a scanner a few requests into its list. It needs no upgrade: tick it on a policy's Rules tab once it is published.
- The *Java and Tomcat* set (version 4) blocks the Spring Boot actuator endpoints that return the environment or a heap dump.
- **An optional set for Node.js and document databases, *Node.js and NoSQL*:** a query operator where a password or token was expected (`password[$ne]=x`), operators that run code (`$where`), prototype pollution (`__proto__`), constructor sandbox escapes, node-serialize and EJS option injection. Operators on ordinary fields are left alone, since Strapi, Feathers and similar frameworks use them as their query language.
- **Three more optional sets.** *Web shells*: the request made after getting in — a shell by its known name, a script under `.well-known` or an uploads directory, and the dialects of WSO, China Chopper and AntSword. *IIS and ASP.NET*: `web.config` backups, `trace.axd` and `elmah.axd`, short-name enumeration, `::$DATA`, .NET deserialization gadgets and SharePoint ToolShell. *Bad bots*: SEO crawlers, site copiers, address harvesters and internet scanners by what they call themselves, each a rule to untick.
- **Two more optional sets, which are a policy rather than a protection.** *AI crawlers* refuses the crawlers that collect content to train models, and — as a rule of its own, to untick if you want to stay in their results — those that index it for AI search. *AI assistants and agents* refuses pages fetched because a person asked an assistant, and is separate so that refusing crawlers does not refuse readers.
- A rule set that is not bundled can be tested through the engine itself: `cargo test a_set_does_what_its_cases_say`, given a set file and a file of cases.

---

## [1.0.0] — 2026-10-02

### Security
- **A few hundred slow connections could take every site down.** A connection that never finished its headers, or never sent anything, was held open for ever, each holding a file descriptor; at the limit, every site and the management interface stopped answering. A connection now has 30 seconds to send a request, a kept-alive one 30 seconds between requests, and the inspected start of a body may not go 30 seconds without a byte arriving — on the sites' ports and the interface's alike.
- One address — or one IPv6 /64 — may hold at most 1,024 connections at once, so a single machine cannot use up the descriptors by opening them faster than they time out. A trusted proxy is exempt.
- **A connection that opens as HTTP/2 is disconnected.** None is advertised, but one opened that way was served anyway, without any of the limits above — it could be held open for ever — and without being routable, since such a request carries no `Host` header.
- The service's descriptor limit is raised from the default 1,024 to 65,536.
- **The packaged service no longer runs as root.** It runs as its own account, `easywaf`, with the one extra right it needs — binding ports below 1024 — and with `/usr`, `/etc`, home directories and devices out of its reach. The package creates the account and hands it `/opt/easywaf` and `/var/log/easywaf`.
- **The management interface loads nothing from outside.** Bootstrap, jQuery, DataTables, metisMenu, Chart.js, Font Awesome and the two fonts came from six other hosts, unchecked; they are now compiled into the binary, so the interface works on a host with no internet access and no outside host can change what runs in an administrator's browser.
- The interface sends a content security policy that allows scripts, styles, fonts and requests only from itself.
- **A blocked request is no longer told which rule matched.** The 403 named the rule, or the score and the threshold — directions for getting under it next time. It is now a page saying the request was blocked, with the time and the visitor's address as a reference; the rule, score and reason are in Traffic Monitor as before.
- A form's return path cannot lead off the appliance: `/\host`, which a browser reads as another site, was accepted from a signed-in administrator's own form.

### Added
- **A site can reach an HTTPS backend that has a self-signed or private-CA certificate.** Tick *Do not verify the backend's certificate* on the site; it is off by default, and other sites are unaffected. Such a backend used to answer 502 with no way round it.
- **A tutorial that sets a site up, one step at a time.** Six steps, each a short form that does the thing: the site, a check that it answers, HTTPS from Let's Encrypt in one press, a policy in DetectionOnly put on the site, daily snapshots, and what to do over the following days.
- On a new installation the tutorial opens when an administrator signs in, until one finishes it or presses **Don't show this again**; it stays under **Tutorial** in the menu. An installation that is upgraded is not shown it at sign-in.
- The documentation has the same route at more length, as a tutorial page.

### Fixed
- When a backend cannot be reached, the log says why — refused, timed out, or *invalid peer certificate* — rather than only "error sending request".
- The Traffic Monitor chart no longer asks for a tick at every whole number, which Chart.js had to cap on a busy hour.
- Deleting a policy lifts its Smart Protect blocks, which stayed on the Smart Protect page until each ran out.
- Creating a policy under a name already in use says so, where it answered with an error page.
- A site's hostname must be a hostname, as its aliases already had to be. One containing a space or a quote was saved, and could never match a request.

### Changed
- The versions after this one are renumbered: a sign-in in front of a site is 1.1.0, configuration sync between nodes 1.2.0, rate limiting 1.3.0 and URL allowlisting 1.4.0.
- The README, the documentation's home page and *What EasyWAF does not do* describe the product as it is: Smart Protect, load balancing, IP lists, backup and export were missing from the first two, and the README's own list of limits had fallen behind the documentation's, which it now points to.

### Upgrading
- The package creates the `easywaf` account if it is not already there — on a first install and on an upgrade alike — and gives it `/opt/easywaf` and `/var/log/easywaf`; nothing needs doing on a standard installation. If your database is somewhere else (`DATABASE_URL`), make that place writable by `easywaf` before upgrading.
- During the upgrade a running service is stopped, its files are handed to the account, and it is started again — in that order, so the old service, still running as root, cannot create a file the account then cannot open. If the account cannot be created the upgrade says so and leaves the service running as it was.
- Commands run by hand against the database should now be run as the account — `sudo -u easywaf sqlite3 /opt/easywaf/easywaf.db` — or the files they create belong to root and the service cannot open them. `sudo /usr/lib/easywaf/service-account` puts that right: it is what the package runs, and can be run by hand.
- Anything that read the text of a 403 from EasyWAF — a monitoring check matching "WAF block rule matched", say — should look at the status code instead; the body is now HTML and says only that the request was blocked.
- To go back to running as root, `sudo systemctl edit easywaf` and set `User=root` and `Group=root` under `[Service]`.

---

## [0.15.0] — 2026-10-01

### Added
- **Smart Protect: an address a policy's rules keep refusing is refused outright for a while.** Every request was judged alone, so a scanner firing two hundred probes got two hundred separate refusals and carried on. By default, three refusals within a minute block the address for ten minutes.
- **Enable Smart Protect** is a checkbox on each security policy, off by default. In DetectionOnly it records what it would have refused and refuses nothing; with the policy Off it does nothing.
- **Settings → Smart Protect** holds the numbers — how many refusals, within how many seconds, for how many minutes — set once for every policy, and in force as soon as they are saved.
- The same page lists every address blocked right now, with the policy, the refusal that completed the count and the time left, and an **Unblock** button.
- **A preview from your own traffic.** The same page replays a policy's recorded traffic through any numbers you try and says how many addresses they would have blocked — and how many of the requests refused that way had in fact been served successfully, which is what a false positive looks like. It changes nothing, and is offered for every policy, on or off.
- Only refusals by the rules count: not a rule that matched on a request that was served, a CAPTCHA, or a country refusal. A block lasts exactly as long as it says; requests made while blocked do not extend it.
- An address on a policy's allow list is never blocked, and neither is a trusted proxy. An IPv6 client is counted and blocked by its /64.
- Blocks are kept in memory on the node that made them, never written to an IP list, and cleared by a restart. The switch and the numbers travel in a configuration export.

### Removed
- The **Updates** tab on Settings → General, which held nothing but a note pointing to Settings → Updates; the menu already names that page.

### Upgrading
- Nothing changes until you tick **Enable Smart Protect** on a policy: it is off for every existing one. Try the preview on **Settings → Smart Protect** against your own traffic first.

---

## [0.14.4] — 2026-09-29

### Security
- **A client could pass itself off as another address behind a proxy that adds its own `X-Forwarded-For` line.** Only the first line was read — the one the client wrote — so behind HAProxy's `option forwardfor`, for one, a forged address was taken as the client's, and IP lists, country rules and challenge clearance all went by it. Every line is now read, in order, as the one list HTTP says they are. Only installations with trusted proxies configured were affected.
- **A rule excluded for a path was also skipped for requests that only looked as if they were under it.** `/files/../admin` counted as under `/files`, and so did the encoded `%2e%2e` form — and the request reached the application as `/admin`, with the rule off. A prefix also covered longer names: `/files` covered `/filesystem`. An exclusion's path is now compared with the path the application receives, a whole segment at a time.
- **WebSocket handshakes were forwarded with the client's headers as they arrived.** An `X-Forwarded-For` the client wrote reached the application unchecked, `X-Real-IP` and `X-Forwarded-Proto` were not sent, and `Host` was replaced with the backend's address, which an application comparing `Origin` with `Host` refuses. A handshake now carries the same forwarding headers as any other request, the browser's `Host`, and every value of a repeated header.
- **After solving a challenge, a crafted link could send the visitor to another site.** The return path had only to start with `/`, and `//evil.example/` does. It must now be a single-slash path on the same site.
- **Sign-in had no limit on attempts.** An address is now refused for the rest of a 15-minute window after 10 failed sign-ins in it. Counted per address, not per account, so nobody can lock an administrator out.
- **How long a refused sign-in took said whether the account existed** — about 2 ms for an unknown name against 230 for a known one. Both now take the same time.
- **A session's eight hours are enforced by the server**, not only by the cookie's lifetime in the browser, so a copied cookie stops working when the session would have ended. Cookies issued before this release carry no start time, so everyone signs in once more after upgrading.
- The challenge clearance cookie is marked `Secure` over HTTPS.

### Fixed
- Waiting challenges are capped at 10,000. Each draws an image and is kept for three minutes, so a flood of requests crossing a challenge threshold cost memory and CPU without limit; past the cap a visitor is asked to try again in a minute, before any image is drawn.

### Changed
- Code that described things it no longer did was corrected or removed: comments claiming a new port needs a restart, that alerts and blocks were "not yet produced", and a 32 MB body limit; a pipeline module that did nothing; and fields and an error variant nothing used. The proxy's request handler, one function of about 570 lines, is split into its steps — each a function of its own, named for what it does — so it reads top to bottom as the list of what happens to a request.
- Comments say what the code does and why; how it used to behave is left to this changelog and the git history. A version is still named where code exists to handle what an older release left behind, such as a cookie with no role or a config file with keys since removed.

### Upgrading
- Everyone signs in once more: sessions issued before this release carry no start time, so the server refuses them.
- An exclusion's path now covers whole path segments: `/api/upload` no longer covers `/api/uploads`. Add an exclusion for each path it was meant to reach.
- If the management interface is reached through a proxy — EasyWAF itself or another — list that proxy under **Settings → Proxy**, or every sign-in counts against the proxy's one address.

---

## [0.14.3] — 2026-09-29

### Fixed
- **The charts on the Dashboard and in Traffic Monitor follow the window when it gets wider, not only narrower.** Each kept its aspect ratio, and Chart.js caps a growing chart at its container's current height — which, in a panel exactly as tall as the chart, meant a chart could shrink and never grow back. Each chart now has a box of its own with a set height, and fills its width at any size.

---

## [0.14.2] — 2026-09-28

### Changed
- **The proxy holds every site in memory instead of looking each request's site up in the database.** That query was about half of what a request cost. A saved change to a site, its backends, its aliases or its certificate reaches the proxy within a second, as rule changes already did.
- A traffic row no longer reads the site's name back from the database after it is written, and the syslog line is built only when syslog is on.
- **Traffic rows are written by one task, in batches, from a bounded queue.** Every request used to start its own insert, and several at once fought over SQLite's single write lock: with a backlog, rows went in at about 2,850 a second and the backlog grew without limit. With both changes, 100,000 blocked requests are served at 38,000 a second — 68,000 over kept-alive connections — against 7,400 on 0.14.1, all in Traffic Monitor by the time the last one is answered, at under 100 µs of CPU each including the write where 0.14.1 took about 225. A flood that fills the queue drops rows rather than slowing the proxy, and the journal reports how many, as syslog lines already did.
- A status the background tasks keep — when a channel was last fetched, the last scheduled snapshot, the outcome of a restore — is reported in the journal if it cannot be saved, instead of being dropped without a word.

### Removed
- **The *Import OWASP rules* button on a policy's rules page.** It added only the rules a policy did not have, but recorded each set at the newest version — so a policy that had not applied an update was marked as having it, the update left the Updates page, and the policy went on running the old rules. The *Rule Sets* page installs and updates sets correctly, and keeps the version it replaced so it can be put back.

### Fixed
- The message 0.14.1 gives for an EC key that spells its curve out now shows for every such key. About one `EC PRIVATE KEY` in ten still got "failed to parse private key as RSA, ECDSA, or EdDSA", because the check searched for a byte that the random private key could also contain.

---

## [0.14.1] — 2026-09-27

### Security
- **Changes to the management interface can only come from the interface itself.** The session cookie's `SameSite=Lax` kept it off requests from other sites, but a sibling subdomain is the same site — so with the interface at waf.example.com, a script on app.example.com, perhaps an application EasyWAF proxies, could have sent a restore or an import with an administrator's session. A change the browser says came from another page is now refused; pages can still be linked to from anywhere.
- The management interface can no longer be framed by another page, and does not send its URLs to the libraries it loads.

### Fixed
- **A site could be saved with an HTTPS port and no certificate, and then nobody could reach it.** Its HTTPS port refused every handshake, and with "redirect to HTTPS" on, plain HTTP sent every visitor there — while the sites list said the site was active and protected. The form now refuses the combination, as the import already did; a site that still ends up that way, after a certificate request that failed, keeps serving plain HTTP rather than redirecting to a port that cannot answer, and the sites list says *HTTPS — no certificate*.
- A site's security headers — HSTS, X-Frame-Options, X-Content-Type-Options, X-XSS-Protection — are sent on every response for that site, including EasyWAF's own block page, challenge page and gateway errors, not only on what the upstream returns. A visitor whose first response was one of those never received the HSTS the site's settings promised.
- HSTS is sent only over HTTPS, as RFC 6797 requires.
- An EC key that spells its curve out rather than naming it is refused with a message saying so and how to make one that works, instead of "failed to parse private key as RSA, ECDSA, or EdDSA" for a key that is ECDSA. The `openssl` on a Mac makes keys this way by default.
- The documentation said a site with an HTTPS port and no certificate did not bind the port; it did, once saved while EasyWAF ran.

### Changed
- Five signatures with no innocent reading — `UNION SELECT`, `WAITFOR DELAY`, `INTO OUTFILE`/`DUMPFILE`, `LOAD_FILE` and double-encoded `%252e%252e` — now block on their own at the default threshold, where before each needed a second rule to match beside it. `UNION SELECT` no longer matches words that contain it, as in "reunion selection". These arrive through the rule channel as SQL injection v3 and Local file inclusion v4, and take effect when an administrator applies the update.
- The rule sets bundled for a first start without network are refreshed to the published channel — scanners v4, local file inclusion v4, remote file inclusion v2, SQL injection v3 — so a new installation no longer starts on the ones from 2026-09-07 and waits for its first update to catch up.

---

## [0.14.0] — 2026-09-27

### Added
- **Settings → Backup**, for administrators only. **Download a snapshot**: the whole database, taken while EasyWAF runs and consistent without stopping it — including writes not yet folded into the main file, which a copy of the file would miss. The page says plainly that a snapshot is a secret: it holds every private key, every password hash and the key that signs sessions. It is sent uncacheable, written readable by its owner only, and not kept on the appliance after the download.
- **Scheduled snapshots**, off until an administrator switches them on: one a day, the newest few kept (seven unless you say otherwise), in `backups/` beside the database, readable by EasyWAF's own account only. Checked hourly against the newest snapshot rather than timed from the last start, so an appliance that restarts every day still takes one, and a restart never takes a second. **Take one now** proves it works without waiting a day; each kept snapshot can be downloaded; lowering the number kept prunes at once; and a failure — usually a full disk — is shown on the page. They guard against a bad change or a damaged database, and the page says plainly that they do not guard against losing the host unless that directory is copied off it.
- **Restore a snapshot** from the same page. An upload is checked before anything else happens — that it is SQLite, undamaged by SQLite's own integrity check, an EasyWAF database, and not from a newer EasyWAF than this one — and then **held**, with the page showing what it holds: the version that last ran it, its sites, policies, rules, certificates, accounts and newest traffic. Nothing is replaced until a second button says so, because the likeliest mistake is the wrong file.
- A restore replaces the whole database, so it is applied by a restart: EasyWAF stops cleanly and exits with a code that systemd's `Restart=on-failure` answers, and the next start swaps the snapshot in before anything opens the database. The page in between waits for the service to come back. Sites are not served for those few seconds, and you sign in afterwards with the snapshot's own accounts.
- **A restore either works or undoes itself.** The database it replaces is kept whole first, and a marker is written before the swap; a start that finds the marker still there knows the restored database never came up, puts the previous one back, and says so on the page. The swap is ordered so a power cut between any two steps loses nothing. The replaced database stays downloadable, one generation back.
- **Export the configuration** as a readable TOML file: policies with the rule sets they hold and the rules they switched off, rules written here in full, exclusions, sites with their upstreams, aliases and ports, certificates, IP entries, published-list choices, country rules and settings. Objects are named, never numbered, and everything is sorted, so two exports of the same configuration differ only in their timestamp and a diff between two shows what changed. A rule from an installed set travels as a reference to the set, since it cannot have been edited; only what is this installation's own travels in full.
- An export leaves out, always, traffic history, the session key, the ACME account key, this host's own management certificate and every piece of state the appliance keeps about itself. **Private keys** and **accounts** are each in only when their own box is ticked, and a file carrying either says so at the top, in its header, and in a confirmation before it downloads.
- **Import a configuration**: an exported file makes this installation match it. What the file has is created or changed, and what only this installation has is removed — except accounts, which are only ever added or updated and never the account running the import, and this appliance's own management certificate. An upload is read strictly and held, and a **preview** lists every addition, change and removal and every reason it cannot go ahead, before anything is written.
- An import refuses what it cannot apply faithfully, by name: a key it does not know (a misspelling is not silently ignored; a file from a newer EasyWAF says to upgrade), a setting that belongs to one host such as the session key, a rule pattern that does not compile or a zone the engine would read as *any*, a site whose policy is not in the file or whose certificate nobody has the key for, a site with nothing to forward to, and a port the management interface already uses.
- An import is applied to a copy of the database and swapped in by the same restart a restore uses, so it gains the same guarantees: a failure changes nothing, a result that will not start is put back, and every listener and cache comes back matching the new configuration. Rule sets are installed from this installation's own channel, verified as always; the preview says when that will be a different version from the one exported. Sessions carry on.
- A **Backup and restore** page in the documentation, covering all of the above.
- Every settings key is classified as travelling or staying local, and a test fails for one that is neither — so a setting added later cannot leak into exports, or silently drop out of them, without somebody deciding.
- Every start records which version the database was last run by, so a snapshot says where it came from and a restore can refuse one from a newer EasyWAF.

### Security
- **rustls 0.23.45** (from 0.23.40), for RUSTSEC-2026-0285: earlier releases accepted TLS 1.3 handshake messages across encryption-level boundaries. One copy of rustls serves the management interface, every site's HTTPS, the upstream client and ACME, so all of them take the fix; the minimum is raised in `Cargo.toml` as well, so nothing can resolve back below it.

- `.gitignore` covers what a run from the source checkout writes beside the database: the database a restore replaced and the one it is swapping in — both whole copies, with every private key and password hash — as well as `backups/` and the country database in `geo/`.

### Changed
- The README and the limitations page no longer list backup and export as missing, and the README no longer lists load balancing, which arrived in 0.13.0.

---

## [0.13.5] — 2026-09-25

### Fixed
- **Times are shown in your own time zone.** The interface printed times as it stores them, in UTC — some labelled, most not — so at 12:51 in Israel the dashboard's latest hour read 09:00, and a Traffic Monitor row, an account's creation, an exclusion or a certificate attempt each read three hours behind the clock beside it. Every page now shows times in the browser's time zone, the dashboard names that zone, and each time keeps its UTC value in a tooltip for matching against logs, which stay in UTC. With scripts off the page shows UTC and says so.
- Clicking an hour on the dashboard still opens exactly that hour in Traffic Monitor, now labelled in the same zone as the bar that was clicked.

---

## [0.13.4] — 2026-09-24

### Fixed
- **A policy could report holding rule sets it had not one rule of.** The Rule Library page applied a selection by inserting the ticked rules and deleting the unticked ones, and never recorded which sets were installed — so a policy's Rule Sets page could say a set was *up to date at v2* while the policy inspected none of those requests, the update check compared a version nobody was running, and rollback offered to put back a version that was not there. Starting up now forgets a holding with no rules behind it. A set whose rules are merely switched off is untouched: off is a decision, and it survives.
- **Unticking a rule in the Rule Library deleted it** instead of switching it off, so the next update of its set inserted it again and it started matching with nobody told. It now switches off, as the other two pages that carry the same picker already did.
- Ticking a set's heading in the Rule Library installs it *as a set* — recorded, verified, and offered an update when the channel publishes a newer version — rather than copying its rules in loose.

- **Four pages offered a viewer a form they could not submit.** Creating a site, a policy, a policy rule or a custom rule each rendered for a viewer and refused on click; they now need an administrator to open, as requesting a certificate already did. Nothing linked to them from a viewer's screen, which is why it went unnoticed.

### Changed
- **The sites list says what a site is getting rather than that a policy exists.** *Protected* meant only that a policy was attached — so a policy switched off, a policy set to detection only, and a policy with no rules switched on all read as protection while a SQL injection went straight through. Each now says which it is, and *Protected* carries the number of rules standing behind the claim.
- The Rule Library is now the same picker as the policy's own pages rather than a second implementation of it, so it gains what that one learned: the set headings that follow their rules, **Basic sets**, and a message naming everything that happened rather than only what was added.

---

## [0.13.3] — 2026-09-23

### Added
- The country database is fetched from its own signed channel, the last of the three to get one: the manifest is verified against the key this installation pins, the database checked against the hash that manifest gives, and it takes effect on the next request rather than at the next restart. *Update now* stops saying there is nothing to fetch, because now there is.
- The country database channel can be pointed elsewhere, beside the other two, and lowers no bar when it is: same signature, same hashes.
- With *applied as it arrives* turned off for the country database, a fetch waits instead — named on the page with what it is and when it was built, counted in the Settings badge, and put in force by one button. What is answering lookups does not change until then.

### Fixed
- Stopping EasyWAF now leaves a database that stands on its own. The process handled no signals, so `systemctl stop`, `systemctl restart` and Ctrl-C all killed it where it stood and SQLite's write-ahead log was never checkpointed — while the documented backup is to stop the service and copy `easywaf.db`. A backup taken that way could be almost empty, with the data sitting in the `-wal` file beside it. SIGTERM and Ctrl-C are now caught, the log checkpointed and the pool closed before exit.

### Changed
- The backup instructions lead with `sqlite3 easywaf.db ".backup"`, which is safe while EasyWAF is running, and say which versions a plain `cp` with the service stopped is safe for.
- README and the limitations page no longer claim less than the product does: roles arrived in 0.8.0, the audit log in 0.9.0, and Traffic Monitor has named the rule that blocked a request since 0.5.5.

---

## [0.13.2] — 2026-09-22

### Added
- The version of a rule set that an update replaced is kept, per policy, and *put back vN* on the policy's Rule Sets page restores those rules exactly and deletes anything the newer version added. One step back — what the last update replaced — leaving alone the two things no version owns: whether a rule is switched on, and any rule cloned from the set.

## [0.13.1] — 2026-09-22

### Added
- **Settings → Updates**: rule sets, published IP lists and the country database in one page, each saying what it holds, when it last arrived and what is waiting to be applied — replacing a panel named after one of the three, and showing the country database, which nothing in the interface reported before.
- The country database now says what it is, when it was built and how long ago, what it covers, where it came from, and whether that path was signature-verified.
- **Update now** for each kind, including rule sets, whose fetch existed with nothing calling it. It says what it found, and is refused — with the way in named — on an installation that has turned checking off.
- **Upload**, for an appliance with no outbound access: a rule set or IP list bundle — the manifest, its signature and the files it names — is checked exactly as a download is, so a bundle whose signature does not verify or whose files do not match their hashes is refused and the mirror is left as it was. A country database can be uploaded too, and is marked as what it is: nobody signs those, so it is checked for being a database and recorded as unverified.
- The country database an update replaced is kept, and can be put back from the page — the only way back there is, since rule sets are overwritten in place.
- Every policy that is behind is listed in one place, with the same apply as its own page, and applying from there returns there.

- A count in the Settings menu of what has arrived and not been applied — rule sets a policy holds at an older version than the mirror offers, and a list bundle fetched on an installation that applies lists by hand. A channel that cannot be reached is not counted: that is a different fact and it appears on the page.
- With IP lists set to apply by hand, a fetched bundle is held and what is serving traffic does not change until it is applied; with rule sets set to apply automatically, every policy holding an updated set is brought up to date on the next check, and each one is logged by name.

### Changed
- The update channels and the switch that governs them moved from Settings → General to Settings → Updates, which now owns them; the three kinds each have their own "apply as it arrives" switch, on for lists and the country database and off for rule sets.

## [0.13.0] — 2026-09-21

### Added
- A site's upstream is now a row rather than a column, so a site can have more than one: requests go round the pool in turn, weighted for backends on unequal hardware. A site with one upstream behaves exactly as before, and every traffic record names the upstream that served it.
- A site is created and edited through the same fields: the Upstream field takes one backend or several, one per line, each with an optional weight after the URL (`http://10.0.0.8:3000 3`) and `off` to park one, with session affinity beside it. On an existing site it arrives filled in with the whole pool, so editing that text is how a backend is added, removed, reweighted or parked — and the message afterwards names what changed.
- Under the Upstream field, a line says what each backend is doing now — in rotation, failing, switched off, or out and when it will be tried again — which is what this node has seen and is not shared between nodes. A site can never be left with nothing to forward to.
- **Session affinity**, per site and off by default: a client stays on the backend that first served it, pinned by a cookie this installation signs rather than by its address, since many clients share one address behind NAT. A client whose backend goes out of rotation is pinned to another rather than refused.
- A backend that stops answering is taken out of the rotation after three failures in a row and let back in by a single request thirty seconds later, and a request that can safely be sent again is retried on another backend rather than failing — so one dead backend of several costs nothing. When every backend is down the answer says so, instead of repeating the message for one unreachable upstream.

### Changed
- Security Policy → IP Lists → All policies now lists every entry in the installation, each with the policy whose list it is on — or *all policies* for the ones that belong to all of them — so an address can be found without opening each policy in turn; the search box matches the policy name too, and a published list that some policies answer for themselves says how many.

## [0.12.3] — 2026-09-19

### Added
- IP lists have a second scope: **All policies**, under Security Policy → IP Lists. An address or a published list set there applies on every policy — the ones that exist and the ones made later — without being copied into any of them, and a policy's own page shows what reaches it from there.
- A policy can still decide a published list for itself, which overrules the every-policy choice, and *Follow all policies* beside the list gives that decision back.
- Country rules have the same second scope: one rule under Security Policy → GeoLocation Rules applies on every policy, old and new, on top of each policy's own — a request refused by either is refused, and the policy pages say what is already in force from there.

## [0.12.2] — 2026-09-19

### Added
- Creating a policy now sets up everything it holds — country rules, IP lists and published lists alongside the rule sets — arranged in tabs, instead of leaving three more pages to visit afterwards.
- A new policy can be started from an existing one, copying its rules, installed sets, exclusions, IP entries, published-list choices and country rules; the two are independent afterwards.
- The tick beside a rule in a policy's rule list now says whether that rule applies: untick one the policy holds to switch it off — it stays in the policy, matches nothing, and stays off through every later update of its set — and tick it again to switch it back on, so one rule of a set can go without the set; delete beside it removes the rule outright, which the set's next install or update undoes.
- A policy's own page carries everything it holds in the same tabs — rules, country rules, IP lists and exclusions — instead of a settings form with links elsewhere; the IP list and exclusion panels there are the same ones those pages show.

### Changed
- Ticking every rule of a set now ticks the set itself, so it is installed as a set and offered an update when a newer version is published, instead of leaving copies that nothing will ever correct; unticking any one of them releases the set again.
- A set's heading follows the rules under it both ways: rules the policy already holds count towards it, so a policy holding all of a set's rules one by one is offered the set itself, and it lets go the moment one rule is unticked — a set the policy holds as a set included, which used to be shown ticked and frozen. Unticking a heading switches its whole set off.

## [0.12.1] — 2026-09-17

### Added
- The GNU GPL v3 licence text is now in the repository and installed by the .deb and .rpm packages, and the licence is stated precisely as GPL-3.0-or-later.

### Changed
- IP lists — your own allow and block lists and the published lists — now belong to a security policy and apply on the sites using it, so the public websites can block Tor exits while an application on its own policy does not; a site with no policy has no IP lists, and upgrading copies every existing entry and list choice into every policy.
- IP lists follow their policy's mode: in DetectionOnly a listed address is served and recorded as would block or would challenge, and with the policy Off the lists do nothing.
- Rule exclusions belong to a policy instead of a site, still narrowable to a path and a client, and are added under Security Policy → Rule Exclusions; the per-site exclusions page redirects there.
- Blocking, allowing and excluding from Traffic Monitor act on the row's site's policy and say how many sites that covers before you confirm.

### Security
- Upgrading moves each rule exclusion to its site's policy, so one made for a site that shares its policy now applies on all of that policy's sites; the start-up log names every exclusion that widened, and every one dropped because its site had no policy.

### Upgrading
- A site with no policy loses the IP lists it had; the start-up log names each one. Attach a policy to keep them.

## [0.12.0] — 2026-09-16

### Added
- Published IP lists — hijacked netblocks, compromised hosts and Tor exit nodes — fetched from the signed channel and refreshed daily, each switched on separately under Security Policy → IP Lists and set to challenge or block; none does anything until switched on, a refused request names the list that refused it, and your own allow list overrules all of them.

### Changed
- The update switch under Settings → Rule Updates now covers the published IP lists as well as rule sets, and a new field there sets where the lists are fetched from.

## [0.11.0] — 2026-09-16

### Added
- Rules now see through the escapes the Core Rule Set assumes have been undone before matching — HTML entities (`&lt;`, `&#60;`, `&#x3c;`), JavaScript escapes (`\x3c`, `\u003c`, octal), CSS escapes (`\3c`) and IIS-style `%u003c` — so an attack hidden behind one of them is caught by the rule written to catch it rather than passing as ordinary text.

### Changed
- Inspection no longer reads each site's policy, rules and exclusions from the database on every request, which makes it about fifteen times faster at 138 rules; a change to a rule, policy or exclusion now takes effect within a second rather than on the very next request.
- Request bodies are no longer read whole before being forwarded: the rules inspect the first 128 KB, set under Settings → Proxy, and the rest streams to the site as it arrives. The 32 MB upload limit is gone, and a 200 MB upload now costs a few MB of memory where a 30 MB one used to take 400 MB.
- The documentation site has the easysys.io and easylog.easysys.io design: a landing page for EasyWAF, with the existing overview moved to its own page and every documentation page themed to match in light and dark.

### Security
- Bytes of a request body past the inspection limit are forwarded without being inspected, so a payload padded past it is not seen. Raise the limit under Settings → Proxy if every site takes only small, structured request bodies.

## [0.10.2] — 2026-09-15

### Security
- A request could get past every rule that needs decoded text by adding one escape that does not decode to UTF-8, such as `%FF`, anywhere in the same field — EasyWAF stopped decoding that field, while the application behind it decoded the rest and received the attack. Affects every release before 0.10.2; upgrade.

## [0.10.1] — 2026-09-15

### Fixed
- Downloads and media streams taking longer than thirty seconds were cut off mid-transfer, after the response had already started with a 200, leaving a truncated file; upstream connections now time out only when they stop moving.

## [0.10.0] — 2026-09-13

### Added
- IP allow and block lists, installation-wide: a blocked address is refused before any rule runs — including on a site with no policy, where the WAF would do nothing — and an allowed one skips the WAF, the country rules and the CAPTCHA alike.
- Block and Allow on every Traffic Monitor row, beside the client address, with a badge instead when it is already on a list.
- Security Policy → IP Lists, to search what has accumulated, see who added each entry and why, and take entries off again.
- Entries are ranges as well as addresses, so a whole CIDR block can be refused with one row.

### Changed
- The site settings page follows the same order as the create-site form, field for field, with the Let's Encrypt request beside the certificate picker instead of in a section at the bottom of the page.

## [0.9.2] — 2026-09-10

### Added
- A documentation site, built with MkDocs from `docs/` in this repository: overview, installation, first run, sites, TLS, policies, traffic, accounts, logging, configuration, troubleshooting, and a current list of what EasyWAF does not do.

### Changed
- Creating a policy starts with nothing selected, and a **Basic sets** button ticks the eight that assume nothing about the application behind the proxy. They used to be ticked on arrival, so every new policy carried them whether or not anyone had decided to.
- Creating a policy with no rules says so on the form and in the message afterwards, rather than reporting that it was created with 0 rules.
- The create-site form asks whether to request a Let's Encrypt certificate before offering the list of existing ones, and says why that list goes inert when it does.
- The create-site form's Let's Encrypt checkbox says it covers the site's aliases as well, which it has done since 0.9.1.

## [0.9.1] — 2026-09-10

### Added
- A site can answer for more than one hostname: aliases share its upstream, policy, ports and headers, so two names for one application no longer means two sites kept in step by hand.
- A certificate requested for a site now covers every hostname it answers for, and renewal re-requests all of them.

## [0.9.0] — 2026-09-09

### Added
- Flow logs over syslog: one line per proxied request, sent to a collector with the site, client, method, path, verdict, score and rules. Off by default.
- Settings › Logging: the syslog collector's address and port, applied to the running proxy on save rather than at the next restart.
- Logging configuration in `config.toml`: the directory the audit log is written to — `/var/log/easywaf` on every installation, created by the systemd unit — and how many days of files are kept.
- Audit log: every change made through the management interface is written to `/var/log/easywaf/audit.log` with the account, the client address, the outcome and — when a save was refused — the reason.
- Sign-ins, failed sign-ins and sign-outs appear in the audit log, a failed one naming the account that was tried.
- `docs/design/easylog-easywaf-type.md` — the wire format EasyWAF emits, specified for EasyLog to implement a parser against.

### Fixed
- `scripts/modsec2easywaf.py` converted CRS rules of every paranoia level. CRS runs level 1 by default and higher levels are opt-in, so 53% of the output was rules CRS itself would not run. It now takes `--max-paranoia`, default 1.

## [0.8.1] — 2026-09-09

### Fixed
- Signing in after a session ended looped between the login page and the dashboard until the browser gave up with ERR_TOO_MANY_REDIRECTS. The login page decided "already signed in" from the cookie alone while every other page checked the database.
- Logging out did not always remove the session cookie: the removal did not name the path the cookie was set with, so the browser kept it.

## [0.8.0] — 2026-09-09

### Added
- Accounts have roles: `admin` sees and changes everything, `viewer` sees the
  dashboard, traffic, sites, policies, rules, exclusions and certificates but
  changes nothing. Every account existing before the upgrade becomes an admin.
- Account management under Settings › Accounts: create, change role, reset a
  password, sign out everywhere, suspend, delete.
- Accounts can be suspended rather than deleted, keeping their history, and
  their last sign-in is recorded.
- Sessions can be ended. A password change, role change, suspension or "sign
  out everywhere" invalidates that account's sessions immediately, instead of
  leaving them valid for up to eight hours.
- The interface reflects the role: controls a viewer cannot use are not offered,
  and the header shows a `viewer` badge.

### Changed
- Authorisation is declared per route rather than checked by each handler, so a
  page that needs an administrator cannot be written without saying so.
- Settings is administrator-only. Certificates are readable by viewers —
  private keys are never rendered — but uploading, requesting and deleting are
  not.

### Security
- A session no longer outlives the password that created it.
- No action can leave the installation without an enabled administrator: the
  last one cannot be demoted, suspended or deleted, and no account can suspend
  or delete itself.

## [0.7.3] — 2026-09-08

### Added
- Clicking a chart filters the traffic it stands for: a Traffic Monitor bar narrows to that hour, and a dashboard bar or verdict slice opens Traffic Monitor already narrowed.

### Changed
- A sub-threshold match is labelled SCORED rather than DETECTED, and shows its score — the old word read as though an enforcing policy had stopped enforcing.

## [0.7.2] — 2026-09-08

### Fixed
- Rule Exclusions now appears in the Security Policy menu, as one page across all policies with a filter.

## [0.7.1] — 2026-09-08

### Added
- A site with no policy attached now says so, on the dashboard, in the sites list and beside the policy selector. It is the one state in which nothing is inspected.

### Fixed
- Excluding a rule from Traffic Monitor failed with "invalid digit found in string". The exclusion was saved; only the confirmation was lost.

## [0.7.0] — 2026-09-08

### Added
- A rule exclusion can name the clients it applies to, so one client's false positive no longer needs the rule weakened for everyone.
- Traffic Monitor rows carry an "exclude for this IP" button, and mark a rule already excluded for that client.
- A Rule Exclusions page per policy lists every rule not running, with the client and path each covers, and removes them.

## [0.6.12] — 2026-09-08

### Added
- A policy's custom rules can be copied into another policy, skipping any rule the target already holds by pattern.
- `scripts/modsec2easywaf.py` converts ModSecurity rules, refusing with a reason the ones it cannot convert faithfully.

### Changed
- A cloned rule is a custom rule and no longer sits in the set it came from, while still recording where it came from.

### Fixed
- The Traffic Monitor graph ignored the verdict filter, so the table filtered while the graph showed everything. It also gained a Detected series.

## [0.6.11] — 2026-09-08

### Changed
- The rule-signing key is compiled into the binary, so an installation cannot be missing the thing it verifies updates against. A key on disk still wins, and says so in the log.

### Fixed
- DetectionOnly reported nothing it detected: traffic records now say what the WAF would have done.
- A request that matched rules but stayed under the threshold left no trace, in every mode. Those are now recorded with their score and rules.
- `assets::tera()` returned an instance that could not render, because the layout's `version()` function was registered separately.

## [0.6.10] — 2026-09-07

### Added
- A site can exclude a rule, optionally under a path prefix, so a false positive on one site does not weaken the rule for every site sharing the policy.
- `scripts/prune-debris.sh` finds and removes rule rows left behind before 0.6.6 that inflate a request's score.

### Changed
- The Create Policy page asks for the policy first, and for sets and rules as one question instead of two.
- The site form takes a list of ports per protocol ("80, 8080") instead of a primary port plus a separate extras field.

## [0.6.9] — 2026-09-07

### Added
- Rule sets are read from one directory: the package seeds it, the channel refreshes it, and every reader looks there.
- The rule channel is mirrored to disk, so installing a set no longer needs the network.
- Rule sets can be chosen while creating a policy, rather than only afterwards.

### Fixed
- A rule taken singly from the Rule Library recorded no set, so it was never offered updates.
- Deleting a policy silently removed WAF protection from every site using it. It is now refused while a site holds it.

## [0.6.8] — 2026-09-07

### Fixed
- The Rule Editor filed correctly-installed rules under "Custom / Manual".

## [0.6.7] — 2026-09-07

### Fixed
- The Rule Editor's group headers counted rows rather than rules.

## [0.6.6] — 2026-09-07

### Added
- The Rule Editor warns about custom rules that duplicate an installed one, since both match and both add their score.

### Removed
- The "Seed defaults" button and the hardcoded rules behind it, which duplicated the published sets.

## [0.6.5] — 2026-09-07

### Added
- A site can answer on more than two ports.

### Fixed
- A rule saved from the rule editor appeared to vanish.

## [0.6.4] — 2026-09-07

### Added
- Rule sets imported before 0.6.0 are adopted automatically, so those policies start being offered updates.

## [0.6.3] — 2026-09-07

### Fixed
- The Rule Sets page was almost unreachable, having no entry point unless an update was already pending.
- Uploading a certificate under an existing name detached it from every site using it.
- A slow certificate authority was reported as a failed validation; the ACME timeout is now 120 seconds.
- The certificate authority's own explanation of a failure is now reported first.

## [0.6.2] — 2026-09-06

### Changed
- Templates and static assets are compiled into the binary, so EasyWAF is one executable.

### Fixed
- `rules/key.gpg` was missing from the .deb and .rpm, so 0.6.0 and 0.6.1 could not apply any rule update.

## [0.6.1] — 2026-09-06

### Added
- A Rule Sets page: browse what the channel publishes, and install or update per policy.

### Changed
- Port 80 is bound whether or not a site asks for it, because HTTP-01 validation always arrives there.
- `proxy.http_port` and `proxy.acme_webroot` are accepted but ignored, with a warning.

### Fixed
- A certificate request that timed out now says what timed out.

## [0.6.0] — 2026-09-06

### Added
- EasyWAF notices when a newer rule set is published, and can apply it — verified by signature and hash before anything is written.
- A new site can request its certificate from the create form.

### Changed
- Settings is organised into tabs.
- The rule channel is configurable and the update check can be turned off.
- Imported rules are read-only; customising one means cloning it, so an update cannot silently revert an edit.
- Rule sets describe themselves, and EasyWAF records which set and version each policy holds.

### Fixed
- Requesting a certificate reported neither success nor failure.

## [0.5.6] — 2026-09-06

### Changed
- `scripts/fetch-rules.sh` refreshes `rules/` from the published channel, verifying the signature.
- Rule set files are named `<band>-<slug>.rules.toml`.

### Fixed
- Migration 012 never reached the installations that had EasyWAF longest.
- Rule 913015 scored an application's own admin pages.
- The URL zone ran the path into the query, so a rule anchored to the end of a path never matched when a query was present.
- Stray empty boxes beside the table pagination on four pages.

## [0.5.5] — 2026-09-05

### Added
- Traffic Monitor says which rules produced a verdict, and what each contributed.

## [0.5.4] — 2026-09-05

### Fixed
- Rule 932012 blocked ordinary traffic from any application whose cookies contain a semicolon.
- Rule 920002 treated ordinary URL encoding as a double-encoding attack.

## [0.5.3] — 2026-09-05

### Changed
- `X-Frame-Options` is a choice per site rather than always `DENY`.

## [0.5.2] — 2026-09-05

### Fixed
- Only the last of any repeated response header reached the client, which broke cookie-based logins upstream.

## [0.5.1] — 2026-09-05

### Added
- Forwarding headers are sent to the upstream: `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Real-IP`.
- WebSockets are proxied.

### Fixed
- An uploaded certificate is now checked against its key.

## [0.5.0] — 2026-09-05

### Added
- Let's Encrypt certificates, issued and renewed by EasyWAF.
- `X-Forwarded-For` support behind a trusted-proxy list, so a client IP is believed only from an address you name.
- A Docker Hub overview (`docker/README.md`).

### Fixed
- Uploading a certificate never worked: the form posted field names the handler did not read.

### Upgrading
- Nothing to do. A migration adds renewal-tracking columns; existing certificates are untouched.

## [0.4.3] — 2026-09-05

### Added
- Certificate details: subject, issuer, validity, SANs, fingerprint and chain length.
- The management interface's certificate is chosen in Settings.

### Fixed
- A certificate in use can no longer be deleted.
- Deleting a certificate now rebuilds the SNI map.
- Reading a certificate no longer shells out to the `openssl` binary.

## [0.4.2] — 2026-09-05

### Changed
- The administrator account is created at first run instead of being seeded as `admin`/`admin`.
- `secret` is gone from `config.toml`; the cookie signing key is generated and stored on first run.
- `database_url` is gone from `config.toml`, replaced by the `DATABASE_URL` environment variable.

### Fixed
- The account page's default-password banner described the wrong thing.

### Upgrading
- Nothing breaks and nothing needs editing. An existing `config.toml` still parses; removed keys are ignored with a warning.
- An `admin` account that 0.4.0 or 0.4.1 seeded keeps its password `admin` through the upgrade. If you never changed it, change it now under **Account → Change Password**.

## [0.4.1] — 2026-09-04

### Changed
- `rustls-pemfile` removed (RUSTSEC-2025-0134, unmaintained).

## [0.4.0] — 2026-09-04

### Added
- The management interface is served over TLS, with a self-signed certificate generated on first run.
- HTTPS for proxied sites, with an optional per-site HTTP-to-HTTPS redirect.
- TLS profile and configurable cipher suites in Settings.
- Self-service password change.
- `gui_tls_port` (default 8443) serves the GUI; `gui_port` (8080) redirects to it.
- `scripts/dev-db.sh`.

### Changed
- The session cookie is marked `Secure`.

### Fixed
- A TLS listener logged "listening" before it had bound the port.

### Upgrading from 0.3.x
- The GUI moves to HTTPS on port 8443. The browser will warn about the self-signed certificate on first visit.
- If you firewalled 8080 to keep the interface private and opened nothing else, open 8443 to the same callers before upgrading: 8080 now only redirects there.

## [0.3.1] — 2026-09-04

### Changed
- Rule ids match their OWASP CRS category.

### Fixed
- `SQLi: SQL comment stripping` (942007) false-positived on almost all traffic.
- A multi-encoding-form fix introduced a second false positive on percent-encoded headers.

## [0.3.0] — 2026-09-04

### Added
- Country rules on a policy: block a list of countries, or allow only those named.
- Offline IP geolocation, using the DB-IP Lite country database compiled into the binary.
- Container image `easysysio/easywaf`, multi-arch amd64 and arm64.
- Groundwork for updating rules and the country database.

### Security
- A country rule never fires on an address with no country, such as a private range.

## [0.2.4] — 2026-09-03

### Added
- Enable and disable a site from Site Management.
- A configurable maintenance message for disabled sites.
- Favicon, and a dashboard screenshot in the README.

## [0.2.3] — 2026-09-03

### Added
- `scripts/waf-test.sh` fires representative attacks at a site and reports what was blocked.
- README.

### Fixed
- Percent-encoded payloads bypassed most WAF rules.
- Upgrading or removing the package left the old service running.

## [0.2.2] — 2026-09-03

### Added
- Dashboard charts: requests per hour and a verdict split.
- A Settings section for installation-wide options.
- Traffic retention, so the events table does not grow without bound.

### Changed
- WAF rule patterns are compiled once instead of per request.

### Fixed
- The Traffic Monitor's per-hour chart never rendered.
- Dashboard panels disagreed about their time window.

## [0.2.1] — 2026-09-02

### Added
- CAPTCHA challenge for suspicious-but-plausible requests.
- Dashboard: traffic per site, and a total-requests card.

### Changed
- Site forms say what shape each field expects.
- Repository moved to `https://github.com/easysysio/EasyWAF`.

### Fixed
- The About modal showed a hard-coded version.
- Site hostnames are normalised on save.

### Security
- `cargo audit` is clean.

## [0.2.0] — 2026-09-02

### Added
- WAF rules engine: per-policy pattern inspection across URL, args, body and headers, with scoring and thresholds.
- Rule Editor, custom rules, bulk selection, and rule selection during policy creation.
- OWASP rule files in `rules/`, importable per policy.
- Traffic Monitor: every proxied request, with filters.
- Per-site listen port, bound dynamically without a restart.
- Light and dark themes, following the OS setting by default.
- Release CI producing .deb and .rpm for x86_64 and arm64.

### Fixed
- Two OWASP rule files failed to import silently.
- Bulk rule selection did not work.

## [0.1.0] — 2026-09-01

### Added
- Self-contained HTTP reverse proxy, virtual-hosted by `Host:` header.
- Management GUI on a separate port, with sites, certificates, policies and GeoIP rules.
- SQLite storage, created on first run.
- Module pipeline for async inspection, and a traffic logger writing every request.
- Dashboard with a 24-hour traffic summary.
