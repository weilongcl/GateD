<p align="center">
  <img src="assets/logo.svg" width="110" alt="GateD logo">
</p>
<h1 align="center">GateD</h1>
<p align="center">
  <b>A self-service front gate for a home network.</b><br>
  Ports stay invisible to the internet until an authorized client signs in
  and whitelists their own IP through an access portal. No VPN software required.
</p>

---

## Remote access without client software

Most remote-access approaches put software on the client side first, and
that is the part that never goes smoothly:

- **VPNs** need a client, a profile, and a walkthrough per person and
  per device. Smart TVs, consoles, IoT gadgets, and a guest's phone
  often cannot run one at all.
- **Plain port forwards** leave services scannable by the entire
  internet.
- **Hosted relays and tunnels** move household traffic through
  third-party infrastructure, with the bandwidth limits and privacy
  exposure that implies.

GateD takes the other approach: a visitor knocks with any browser through a CDN proxy — issued credentials, plus an optional TOTP second factor for additional protection — and the whole appliance ships as a single container. Portal, firewall, port
forwards, reverse-proxy vhosts, TLS issuance, dynamic DNS, and
housekeeping cron arrive prewired, so published ports answer with
silence until an authorized client signs in.

## Fronted by a CDN edge

The Access Portal is reachable only through a CDN's published edge
ranges, while the services are entirely hidden. Three providers are
supported:

- **Cloudflare** (default). DNS-level proxying; the portal record is an
  ordinary proxied A/CNAME record and the edge needs no origin-side
  configuration.
- **AWS CloudFront**. A distribution fronted by a free ACM certificate
  on an always-free tier, with a working IPv4-only switch on every
  account.
- **Gcore**. A lightweight CDN resource on a free plan, with automatic
  edge TLS.

The selected provider drives the edge allow-rules, the range-refresh
cron, the trusted-proxy list, and the header the portal reads for the
visitor's real IP. Switching providers is one dropdown in Settings.

## Dynamic DNS on a schedule

The gate hostname tracks a changing WAN IP on a cron-driven check.
Supported providers: **Cloudflare** (API-token zone updates), the
**DynDNS protocol** shared by No-IP, ChangeIP, Hurricane Electric,
Namecheap, and most dyn-compatible services, **DuckDNS**, **deSEC**, and
**any custom update URL** built from `{IP}` `{HOSTNAME}` `{USER}`
`{PASS}` `{TOKEN}` placeholders. One entry can carry several hostnames,
API calls fire only when the address actually changes, and each row can
be pushed on demand from the UI.

## A home for game servers past their last security update

Older game servers are a natural fit, including ones that stopped
receiving updates. The game port stays forwarded full-time, friends
knock once in a browser (credential, optional MFA for extra protection)
and join from anywhere, and the rest of the
internet still sees a stealth port. The iptables + socat path is
performant enough to add no noticeable latency in normal play
(Minecraft, Valheim, co-op titles).

## How access works

<p align="center">
  <img src="assets/diagram.svg" width="920" alt="How GateD works: browser knock through the CDN edge, IP whitelisted at the gate, direct access after">
</p>

1. From outside — the owner's laptop on hotel wifi, a relative at their
   own house, a device on someone else's network — a browser opens the
   portal address, a page reachable only through the CDN's edge network,
   so random scanners cannot find the backend services.
2. Signing in with an issued credential whitelists that connection's
   real source IP (carried in the CDN header) for the configured
   duration: an hour, a week, or permanently. Credentials can carry a
   TOTP second factor — the portal asks for it at sign-in once enrolled,
   and newly issued or admin-reset credentials are forced through a
   password reset plus MFA setup at first use.
3. That IP then reaches whatever was published: proxied web apps,
   forwarded TCP/UDP ports, anything. Every other source still gets
   silence.

Nothing is installed or configured on the client side. Any device with a
browser can knock, and devices that cannot even do that (a smart TV on
the same wifi as a whitelisted phone) still pass through, since they
share the same public IP. The CDN front is optional: with portal
exposure off, GateD works as a LAN-side whitelist for home services.
Every knock lands in the audit log, and access revokes per credential
and per IP from the admin UI.

<p align="center">
  <img src="assets/portal.svg" width="380" alt="The Access Portal page: detected IP, duration picker, Apply button, reset-password and manage-MFA tabs">
</p>
<p align="center"><sub>
  The page a visitor sees after signing in. It sits behind HTTP basic
  auth, so until credentials pass the request is answered with a 401
  challenge — none of this UI loads.
</sub></p>

## What's in the box

| Module | What it does |
|---|---|
| **Access Portal** | The outside-facing doorbell. Per-client credentials, timed or permanent grants, real client IP via the CDN header. Every knock is audit-logged, and each credential is individually revocable from the admin UI. |
| **MFA / TOTP** | Optional second factor on every portal credential — QR-code enrollment, codes verified before the whitelist grant — and on the admin login. New or admin-reset credentials are forced through password change plus MFA setup at first sign-in. |
| **Port forwards** | Raw TCP/UDP listeners (socat) for anything that is not web traffic: SSH, Synology Drive, game servers, WireGuard. A listener goes live when added in the UI, and edits restart it automatically. |
| **HTTP/S vhosts** | Reverse proxy for LAN web services through the gate, with optional basic auth on top as a second lock for services with weak or missing logins. |
| **TLS automation** | Built-in certbot: issues real certificates, bundles every hostname into one SAN lineage, and auto-relinks certs onto the right vhosts after every issuance or renewal. |
| **Firewall core** | An iptables whitelist in the container's own network namespace. LAN always allowed, grants expire on schedule, CDN edge rules managed automatically. |
| **Dynamic DNS** | The gate hostname tracks a changing WAN IP on a schedule. Cloudflare, DynDNS, DuckDNS, deSEC, or any custom update URL. |
| **Cron manager** | The housekeeping jobs (CDN range refresh, DDNS, cert sweep, security updates, log rotation) are visible, schedulable, and runnable on demand, with live output in the UI. |
| **Backups** | One `/config` directory holds all state. Snapshot and restore from the UI; moving hosts means moving a folder. |
| **Admin API** | A Bearer-key endpoint for scripting whitelist grants (`list`/`add`/`remove`), served on the admin listener, so automations can open the gate too. |

## Deploy

One container, one mounted directory, one compose file:

```bash
docker pull ghcr.io/weilongcl/gated:latest
cd docker && docker compose up -d
```

`docker compose up -d` alone builds from source when the image is not
already present.

The admin UI lives at `https://<host>:54321` with a self signed cert. After the admin account is
created, the **Firewall & Docker** tab generates the exact compose port
list and router NAT rules to paste.

**Full install & technical guide → [INSTALL.md](INSTALL.md)** —
requirements, CDN provider setup (Cloudflare / CloudFront / Gcore), the
step-by-step walkthrough, worked example, security model, and internals.

## Recommended domain setup

One root domain is enough. The layout that matches the security model:

- **Root domain** — `example.com` either serves no content at all or
  fronts a single hardened static page through the CDN. A static page
  presents nothing to attack, and subdomains are not immediately visible via dns public records.
- **Access portal subdomain** — `gate.example.com`, the one record
  proxied through the CDN, carrying the knock path.
- **Direct-access subdomains** — one per service
  (`photos.example.com`, `dsm.example.com`), DNS-only records pointing
  at the WAN IP. Traffic flows straight to the host for latency and
  bandwidth while the whitelist filters who gets through.

Registering additional unrelated domains for more obscurity is possible
(the portal accepts any proxied FQDN pointed at the host), but the
returns diminish quickly and the extra records are not recommended.

## Revoking access mid-session

Removing a whitelist entry (from the Whitelist tab, or a timed grant
expiring on its own) does two things at once: the source IP's ACCEPT
rule is deleted, and the kernel connection table is flushed for that
address. New connection attempts are dropped immediately, and in-flight
sessions die within seconds:

- **TCP forwards (socat)** — an open SSH session, sync stream, or game
  connection is cut the moment the flush lands; the relayed side
  errors out on its next packet.
- **UDP forwards (socat)** — an active flow such as a WireGuard tunnel
  stops passing traffic as soon as its tracking entry is deleted.
- **HTTP/S vhosts (Apache)** — keep-alive and WebSocket connections
  close on their next exchange; fresh connections get silence.


## Limitations

- **Dual-stack clients.** A whitelist entry authorizes one address
  rather than a device. Depending on the client's network and the CDN
  configuration, the same client may knock over one IP family and
  connect over the other — IPv6 to the portal, IPv4 to a DNS-only
  service, or the reverse — and GateD sees two different sources with
  no rule matching the second. The portal always shows the detected IP
  before applying, and the admin can add the other family by hand on
  the Whitelist tab.
- **Large corporate egress.** Corporate networks with many static
  egress routes can hand the same user a different source IP per
  connection, so a self-service knock may not cover the next request.
  The workaround is manual: the admin whitelists the company's egress
  range as a CIDR on the Whitelist tab rather than relying on the
  access portal.
- **Mobile networks.** IPs change frequently. Driving across country means frequent IP whitelisting is needed.


## Final Note

GateD is a personal project for home use and is not suitable for large
business networks. It was built to serve a household plus occasional
remote clients, and it is not designed or tested to scale to larger networks. It will not pass any corporate security zero trust sniff tests.

GateD leverages security by obscurity as one layer of its model
rather than its only control. The Access Portal is hardened in its own
right — PHP-side basic auth against bcrypt credentials, per-source-IP
rate limiting on failed logins (three free attempts, then five per
hour, then 429), TOTP second factors on both the portal and the admin
login, `X-Robots-Tag: noindex`, and reachability restricted
to the CDN's published edge ranges. Behind it, forwarded ports return
silence rather than refusals, so there is no service banner to
fingerprint. Backend services are still expected to carry their own
authentication: the whitelist thins the crowd to authorized IPs
rather than verifying anyone. Without prior knowledge of the knock
endpoint, the service endpoints, and the published ports, a scanner has
little to aim at, and the odds of a random probe finding either are low
by construction.

The honest ranking places GateD below a well-deployed VPN and well
above an exposed port forward. Even the VPN comparison is debatable in
practice, since client misconfiguration, weak keys, and the human
factor in distributing credentials erode the theoretical gap.


