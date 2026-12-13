# Accounts and roles

## Roles

| Role | Can |
|---|---|
| `admin` | See and change everything |
| `viewer` | See the dashboard, traffic, sites, policies, rules, exclusions and certificates. Change nothing |

The interface reflects the role: controls a viewer cannot use are not offered,
and the header shows a `viewer` badge. A viewer who reaches an administrator's
page by URL gets a 403 that says why, rather than being bounced to a login form
they have already completed.

Authorisation is declared per route rather than checked by each handler, so a
page that needs an administrator cannot be written without saying so.

A viewer can see a certificate's details — subject, issuer, validity, the names
it covers, its fingerprint — because that page shows only what the certificate
says about itself in public. The private key is never rendered and cannot be
exported.

## Managing accounts

**Settings → Accounts**: create an account, change a role, reset a password, sign
an account out everywhere, suspend it, or delete it.

**Suspending** keeps the account and its history and refuses it a session.
Deleting removes it. Each account's last sign-in is recorded, so a dormant
account is visible — which is usually the reason to suspend one.

EasyWAF refuses to leave itself without an administrator: the last enabled admin
whose password is kept in EasyWAF cannot be demoted, suspended or deleted. The
account created at [first run](first-run.md) — `admin`, unless you named it
something else — cannot be deleted at all, only suspended.

### Signing in with an LDAP password

An account can take its password from a directory instead of keeping one in
EasyWAF:

1. Describe the directory as a realm under **Settings → Sign-in Realms**, and
   test it there. See [Sign-in](sign-in.md#a-directory).
2. Under **Settings → Accounts**, add an account with the name the directory
   knows the person by, choose *password in* that realm, and choose a role.

EasyWAF looks the name up as you create the account, and refuses one the
directory does not have. From then on the directory is asked at each sign-in,
and the password is changed there and not here.

**The role is EasyWAF's, and so is the list of who gets in.** Being in the
directory, or in one of its groups, opens nothing until an account is made. The
realm's filter still applies: somebody it no longer finds cannot sign in.

A directory that cannot be reached signs in nobody, which is why one
administrator with a password kept in EasyWAF always has to remain. Somebody
removed from the directory keeps a session they already have for up to 8 hours;
suspend the account, or sign it out, to end it at once.

Only a directory can be used. The accounts of a local realm are for sites, and
do not open EasyWAF.

## Sessions

A session lasts 8 hours from sign-in. The server enforces that itself, so a
copied cookie stops working when the session would have ended, whatever the
browser keeps. Each request also checks the account behind the cookie rather
than trusting the cookie alone, which is what makes the following take effect
immediately rather than within 8 hours:

- changing a password
- changing a role — a demoted administrator is a viewer on their next request
- suspending or deleting an account
- **sign out everywhere**

After **10 failed sign-ins from one address within 15 minutes**, that address
is refused for the rest of the 15 minutes without the password being checked.
The limit is per address, not per account, so nobody can lock an administrator
out by guessing at their name. The address is the one EasyWAF sees, or the
client a [trusted proxy](configuration.md) reports.

Everyone whose password is kept here changes it under **Account → Change Password**,
which is available to viewers as well: an account changing its own password is
not an administrative act.
