# High availability

Two or more EasyWAF nodes can serve the same sites with the same configuration,
so losing one node doesn't lose the service. One node is the **primary**, and you
configure it as usual. Each **replica** copies the primary's configuration and
keeps it in step.

EasyWAF keeps the nodes identical. It doesn't decide which node a request
reaches: put something in front of them for that, such as DNS with several
addresses, a load balancer, or keepalived with a shared address.

It's under **Settings → High Availability**, for administrators.

## How it works

- **Changes reach every replica within 30 seconds.** A replica asks the primary
  every 30 seconds. When the configuration has changed, it copies it in one step
  and carries on serving: there's no restart and no moment without traffic.
- **A replica can't be changed.** Its pages can be read, and every page says it's
  a replica. A change made on a replica would be undone by the next copy, so it's
  refused, with a message saying to make it on the primary.
- **A replica that can't reach the primary keeps going.** It serves the last
  configuration it copied, for as long as it has to, and its High Availability
  page says it isn't syncing and why.
- **Promoting a replica is a decision you make.** If the primary is lost for
  good, choose **Leave the primary** on a replica. Its configuration becomes its
  own to change, and you can make it the new primary. Nothing promotes a replica
  by itself: two nodes each deciding they're the primary is a worse failure than
  waiting for you.

## Setting it up

1. **Run the same EasyWAF version on every node.** A replica refuses a copy from
   a primary whose configuration has a different shape, and says which versions
   they are. See [Upgrading](#upgrading).
2. **On the primary**, choose **Make this node the primary**. It listens for
   replicas on port **8444**, or the port you give it. Only the replicas need to
   reach that port, so a firewall can keep everything else out.
3. **Still on the primary**, type a name for the replica under **New replica**
   and choose **Add replica**. The page shows a code. It's shown only that once,
   and it's good for one join within 60 minutes.
4. **On the replica**, under **Join a primary**, enter the primary's address and
   the code. Tick the box and choose **Join**.

Joining replaces the replica's configuration with the primary's: its sites,
policies, certificates, accounts and settings. Its traffic history is cleared.
EasyWAF then restarts once by itself, to sign sessions with the primary's key.
Sign in again with an account from the primary.

The primary's page lists each replica: when it last asked, from which address,
on which version, and whether it has applied the latest change (**in step**) or
not yet (**behind**).

!!! warning "Every node binds the same ports"
    The sites listen on the same ports on every node, because they're the same
    sites. So the management ports in each node's `config.toml` must not be ones
    a site uses, and two nodes can't share a host.

## What is copied, and what stays on each node

| Copied from the primary | Kept on each node |
|---|---|
| Sites, with their upstreams, ports and aliases | Traffic history |
| Security policies, their rule sets and rules, exclusions, IP lists, country rules | Smart Protect's blocked addresses |
| Certificates, private keys included | Rate-limit counts |
| Sign-in realms and their accounts | Failed sign-in counts |
| Management accounts | When each account last signed in |
| Settings | This node's own management certificate, and which certificate its management page uses |
| The key that signs sessions, once, when the replica joins | The rule, list and country downloads it keeps |

Installed rule sets arrive as the exact rules the primary enforces, at the
version the primary has. A rule set update that the primary hasn't applied isn't
applied on a replica either, even if the replica has downloaded it.

Because the nodes share the key that signs sessions, a signed-in administrator, a
visitor signed in to a site, a client that solved a CAPTCHA, and a client pinned
to one backend all stay valid whichever node a request reaches.

## Certificates and Let's Encrypt

**Only the primary renews certificates.** If every node renewed on its own, each
one would request the same certificate, and Let's Encrypt limits how often that
can happen. Joining switches renewal off on the replica.

Let's Encrypt checks a domain by fetching a token over port 80. That request
can reach any node behind the load balancer, but only the primary holds the
token. So when a replica gets a check it has no answer for, it asks the primary
and serves the primary's answer. The new certificate then reaches the replicas
with the next copy.

## Things to know

- **Rate limits count on each node.** With two nodes, a client whose requests are
  spread across both can make up to twice a site's limit. Most load balancers
  keep a client on one node. See [Rate limiting](rate-limiting.md#how-it-counts).
- **A CAPTCHA is answered on the node that showed it.** A client sent to another
  node partway through is shown a new one. Once it's solved, it's good on every
  node.
- **Traffic is recorded where it was served.** To see every node's traffic in
  one place, send it to [EasyLog](https://easysys.io) or another syslog collector
  (see [Logging](logging.md)).
- **Each node downloads its own updates.** Rule sets, IP lists and the country
  database come from the update channel to each node. The published IP list
  contents and the country database can therefore differ for a few hours between
  nodes. Which lists a policy uses is copied.
- **The connection between nodes is mutually authenticated.** The primary creates
  a private certificate authority when it becomes one, and gives each replica a
  certificate signed by it when the replica joins. The replica, in turn, checks
  the primary's certificate against that authority. The code includes a check on
  it, so a replica never sends a code to a server that isn't that primary.
- **Every join and every copy is in the audit log** on both nodes, as a `SYNC`
  line naming the other node.

## Removing a replica

On the primary, choose **Remove** beside it. From then on, the primary refuses
it. The replica keeps serving the configuration it has, and its page says the
primary no longer lists it. Choose **Leave the primary** on the replica to make
its configuration its own again.

The primary can stop being one once no replicas are listed: choose **Stop being
the primary**. Its configuration doesn't change.

## Upgrading

A replica applies a copy only from a primary whose configuration has exactly
the shape of its own. An EasyWAF release that changes that shape can't sync
with the previous one. Upgrade every node together.

The safe order is:

1. **Upgrade the replicas.** They keep serving their last copy, and their pages
   say they aren't syncing while the primary is on the older version.
2. **Upgrade the primary.** The replicas copy its configuration again at their
   next turn.

A release that doesn't change the shape syncs across versions, and the
primary's page shows each replica's version, so you can tell a node that was
missed.
