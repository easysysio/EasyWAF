# Design note — configuration sync between EasyWAF nodes

Status: **built in 1.8.0** — see [How 1.8.0 built it](#how-180-built-it) at the
end for what was decided, and where it departs from what is written above it.
The user's guide is [High availability](../high-availability.md).

## What this is, and what it is not

Two or more EasyWAF nodes serving the same sites, with the same configuration,
so that losing one does not lose the service. Something in front of them —
DNS round-robin, a load balancer, keepalived with a VIP — decides which node a
request reaches. EasyWAF's job is to make the nodes *identical*, not to
distribute the traffic.

**Traffic is not synchronised.** Each node records what it saw. Seeing it in
one place is EasyLog's job (0.9.0), which is the right split: aggregating logs
is a solved problem in a product that already exists, and replicating a
high-write append-only table between nodes would be the most expensive and
least valuable thing to build.

So this is **configuration replication**, and it is worth being explicit about
what stays per-node, because "HA" invites the assumption that everything is
shared:

| Shared | Per-node |
|---|---|
| Sites, policies, rules, GeoIP rules, IP lists | Traffic events |
| Certificates, settings | Login sessions |
| | CAPTCHA clearance |
| | Rate-limit counters |
| | Learned URL sets |

The right-hand column is not an oversight; each entry is a decision with a
consequence, and the ones that bite are below.

## Topology: one writable node

Two shapes are possible and only one is worth building.

**Primary/replica.** One node owns the configuration; the others pull from it
and serve their GUI read-only, with a banner naming the primary. Changes have
one source, so there is nothing to reconcile.

**Multi-master.** Both nodes accept edits and reconcile. This requires an
answer to "site X was edited on both nodes during a partition" for every table,
and the honest answers are last-writer-wins (silently discards an operator's
work) or a merge UI (a feature in its own right, larger than this one).

Take primary/replica. The failure it is designed for is a node dying, and a
dead primary means configuration is temporarily read-only — an inconvenience,
while the traffic keeps being served by the replica, which is the entire point.
Promoting a replica should be a deliberate, documented operator action rather
than something automatic; automatic promotion needs consensus to avoid two
nodes both believing they are primary, and that is a distributed-systems
problem this product should not take on to avoid an occasional manual step.

## It is 0.14.0's export, applied continuously

This is why it follows backup/export rather than preceding it. The question
"what constitutes this appliance's configuration, expressed portably, without
primary keys that mean nothing on another host" is exactly what
[backup-restore.md](backup-restore.md) has to answer. Sync is that document
plus a transport, a schedule and a conflict rule.

If the two are designed apart they will disagree — two definitions of what
configuration is, drifting. Built adjacently, sync is a consumer of the export
format, and the format gets a second real user, which is the best way to find
out whether it was right.

## The interactions that actually matter

**Rate limiting counts per node, so limits multiply.** With two nodes and a
limit of 100 requests a minute, a client spread across both gets 200. Rate
limiting (1.7.0) chose the per-node meaning and documents it: a limit is what
one node allows. Sync carries a site's limit like any other site setting; the
counts stay on each node. Dividing by node count, or sharing counters through a
store, remains possible later and is not part of this.

**Learning mode on split traffic learns a partial set.** Each node sees roughly
half the requests, so each learns roughly half the URLs. Switching to hardening
on either node then blocks legitimate traffic the *other* node learned about.
Learning results must therefore either replicate, or learning must run on one
node while the others are drained — and that is a design decision belonging to
[url-learning.md](url-learning.md), which is why sync precedes it too.

**ACME must renew on exactly one node.** If every node renews independently
they duplicate issuance, and Let's Encrypt's rate limits punish exactly that.
The primary renews; the resulting certificate replicates like any other
configuration. Since ACME (0.5.0) lands well before this, its design should
avoid assuming it is alone — at minimum leaving room for a "this node renews"
flag rather than making it an implicit truth.

**Sessions do not survive a node change unless the nodes share `secret`.**
Session cookies are signed with the key derived from `config.toml`'s `secret`.
Two nodes with different secrets means a load balancer moving an administrator
between them logs them out, apparently at random. `secret` is host
configuration and lives outside the database, so **sync cannot fix this** — it
has to be documented as a deployment requirement, and the GUI should warn when
it detects a peer whose signing key disagrees.

## Private keys cross the network

Certificates must replicate — both nodes serve the same sites — so `key_pem`
travels between hosts. This is the same constraint that shapes the export
format, one step more exposed, because now it is on a wire rather than in a
file someone chose to create.

Consequences to settle before coding: the transport is TLS with **mutual**
authentication, not a bearer token over HTTPS — a replica must prove which node
it is, not merely know a shared string that leaks the moment it appears in
anyone's shell history. The primary should be able to enumerate and revoke
peers, a peer's first enrolment should be an explicit approval on the primary
rather than anything automatic, and every sync should be recorded in the audit
log (0.9.0) with what changed and which peer received it.

## Open questions

* **Pull or push?** A replica polling the primary keeps every connection
  outbound from the replica and needs no inbound port on it; a primary pushing
  propagates faster. Polling is likely right, with an interval, and the GUI
  showing each peer's last-sync time and drift.
* **All-or-nothing, or per-object?** A replica that applies half a
  configuration is the same hazard as a half-applied restore.
* **What happens to a replica that cannot reach the primary?** It should keep
  serving its last good configuration indefinitely and say so prominently,
  never degrade or stop.
* **Does the replica's GUI allow local override?** Recommendation: no, with one
  exception worth considering — the IP allow/block list, since 0.10.0's whole
  premise is fixing a problem on the spot, and requiring a round trip to the
  primary during an incident undermines it. If allowed, it must be visibly
  temporary and reconciled explicitly.

## How 1.8.0 built it

Decided with Yariv on 2026-12-27, and built that day.

* **Primary/replica, pull, every 30 seconds.** A replica asks with the hash of
  what it last applied, and the primary answers 304 when nothing has changed, so
  asking costs one small request.
* **Applied live, all or nothing.** Yariv chose live application over reusing
  the import's restart. A replica empties and refills the configuration tables
  in one transaction, on a connection with foreign keys off so no cascade fires
  while a table is refilled, checks them with `foreign_key_check` before the
  commit, and rolls the whole copy back on any failure. The writes move the
  configuration generation, so the proxy reloads as it does after a GUI edit;
  what is read once into memory (certificates, trusted proxies, Smart Protect's
  settings, body limit, syslog target, ports) is refreshed the way its own
  settings page refreshes it. About 140 ms for 3,900 rules.
* **Tables, not the export format.** This departs from the section above on
  reusing 0.14.0's export. An export carries an installed rule set as a
  reference, and an import installs whatever version the channel offers now —
  which is not the version the primary enforces when an update is waiting
  there. Copying the rows carries the primary's exact rules, ids included. The
  cost is that both nodes run the same schema; a replica compares the
  primary's columns with its own and refuses a mismatch, keeping its last copy.
  What counts as configuration is still one definition: every table is listed
  in `ha.rs` as synced or local, a test fails on one that is neither, and the
  settings that travel are the export's own `EXPORTED_SETTINGS`.
* **One-time code to join.** Yariv chose a code over approval on the primary.
  The code is a 128-bit secret, kept on the primary only as a hash, good for an
  hour and one join, plus the first half of the SHA-256 of the primary's
  certificate authority, so the replica refuses to send the secret to anything
  that is not that primary.
* **Mutual TLS on its own port (8444).** The primary creates a private
  certificate authority when it becomes one and issues each replica a
  certificate at its join. Every request is looked up by the client
  certificate's fingerprint, so removing a replica's row refuses it; no
  revocation list. Hostnames are not checked: the pinned authority is the trust.
* **The cookie secret is shared,** contrary to the section above, which assumed
  it lived in `config.toml`. It has been in the database since first run, so a
  replica takes the primary's when it joins and restarts once to sign with it.
  Sessions, site sign-ins, CAPTCHA clearances and upstream pins then hold on
  every node. A pending CAPTCHA is still answered on the node that showed it.
* **ACME on the primary only.** Joining turns `acme_renew_here` off. A replica
  asked for an HTTP-01 token it does not hold asks the primary over the sync
  port, since the CA may reach any node. Automatic rule-set updates are skipped
  on a replica too: its rules are the primary's.
* **No local override on a replica,** Yariv's decision: its GUI is read-only,
  IP lists included. What concerns only the node is still allowed — Smart
  Protect unblocks, its own update downloads, snapshots and exports.
* **Promotion is manual.** *Leave the primary* makes a replica's configuration
  its own; it can then become the primary.

