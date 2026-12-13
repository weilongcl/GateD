# GateD — Install & Technical Guide

> Looking for the overview? Start at [README.md](README.md). This document
> is the full setup walkthrough: requirements, CDN provider setup, the
> step-by-step sequence, worked example, security model, and internals.

GateD is a self-service IP whitelist gate for services that should be
reachable from anywhere without being scannable by everyone. A small
Apache/PHP page, the **Access Portal**, is reachable only from the CDN's
edge IPs and lets a visitor whitelist their own source IP for a chosen
duration. Whitelisted sources can then reach forwarded TCP/UDP services
(a NAS's sync/backup ports, SSH, WireGuard); every other source hits
`INPUT DROP`. The knock is a browser visit, so no client software is
required on any device.

## Quick start (Docker)

```bash
docker pull ghcr.io/weilongcl/gated:latest   # or skip to build from source
cd docker
docker compose up -d
```

Then, in order:

1. Open `https://<host-ip>:54321` (self-signed warning expected) and
   create the admin account.
2. **Settings tab**: set the GateD FQDN and CDN provider; add Access
   Portal credentials.
3. **HTTP/S vhosts** and **Port forwards** tabs: publish the services.
4. **Firewall & Docker tab**: copy the generated `ports:` block into
   `docker-compose.yml`, run `docker compose up -d` again, then create
   the printed NAT rules on the router.

**Portainer alternative:** pull `ghcr.io/weilongcl/gated:latest` on the
host (or load the offline tarball with
`docker load < docker/gated-latest.tar.gz` — same image tag), paste
`docker-compose.yml` into a stack, set the `CONFIG_DIR` environment
variable to the host path for state, deploy.

Requirements in one line: a Linux Docker host, `cap_add: NET_ADMIN`
(already in the compose file), a proxied FQDN on a supported CDN, and a
router that can port-forward. The sections below cover each in detail.

## Core principle

Everything is denied by default and stays that way. GateD sets
`INPUT DROP` inside its own network namespace, so every forwarded port
answers the internet with silence rather than a refusal. Scanners
cannot tell the ports exist.

Two kinds of forwarders sit behind that wall: Apache, which reverse-
proxies HTTP/S vhosts and can see the real client IP, and socat, which
passes raw TCP/UDP byte streams. Neither one makes an access decision.
They are dumb pipes. The only decision lives in iptables, and it is a
single question: is this source IP on the whitelist?

The knock is a browser visit. A visitor opens the Access Portal through
the CDN (the only path the firewall lets reach it), passes basic
auth, and picks a duration. The portal writes one `ACCEPT` rule for
that source IP. From that moment the forwarders work for them, until
the rule expires and the port goes silent again. Apache and socat keep
running throughout; they simply stop seeing packets.

<p align="center"><img src="assets/diagram.svg" alt="GateD network diagram: a browser knocks on the Access Portal via the CDN edge; the portal writes an iptables whitelist entry; whitelisted traffic then reaches Apache proxies and socat forwards to LAN backends; everything else hits INPUT DROP" width="920"></p>

Because the filter is upstream of the services, none of them need to
know GateD exists. A backend gets the same traffic it would on an
open port, from a much smaller set of sources.

- `INPUT DROP` is the default policy. LAN CIDRs and the CDN's
  published edge ranges are always allowed — scoped to the gate's own
  listen ports (5443/580), so even the edge cannot reach the forwards.
- `WHITELIST` entries are per-source-IP ACCEPTs, auto-expiring via `at`.
  Timed and permanent rules persist under `/config/state/` and replay
  at boot.
- The portal trusts the CDN's real-client-IP header (`CF-Connecting-IP`
  on Cloudflare; see the provider table), which is only authoritative
  because the firewall drops non-edge sources first.

## Requirements

- A **Linux host** with Docker. Source-IP whitelisting needs native
  iptables; Docker Desktop on macOS/Windows masks client source IPs
  behind its userland proxy (fine for dev, useless for real
  enforcement).
- The compose file grants **`cap_add: NET_ADMIN`** — required, not
  optional. The whitelist is enforced by iptables inside the
  container's own network namespace, so the container needs permission
  to manage its own tables; without it the container exits at boot. The
  capability is scoped: it only filters traffic destined for this
  container, and it cannot touch host rules or other containers'
  traffic. To grant it outside compose, the equivalent is
  `docker run --cap-add NET_ADMIN ...`. A running container cannot
  gain a capability, so after adding the line to
  `docker-compose.yml` an existing container must be recreated:

  ```bash
  docker compose up -d --force-recreate
  ```

- A public FQDN for the **Access Portal** on a **proxied DNS record**
  through one of the supported CDN providers (see the provider section
  below), pointing at the WAN IP. Only the portal needs the proxy,
  since that is what carries visitors' real IPs. Apps and forwards can
  use DNS-only records (see below). Set the provider's TLS mode so the
  edge accepts the self-signed cert on the origin hop (SSL/TLS "Full"
  on Cloudflare).
- A router/firewall that can port-forward to this host.

## CDN providers

GateD needs exactly one thing from its front layer: a proxy that
forwards the visitor's real IP in a header *and* comes from a published
set of edge IPs the firewall can trust. Pick one in **Settings → GateD
FQDN + CDN provider** (`CDN_PROVIDER` in the conf); the same value
drives the edge-range allow rules, the range-refresh cron, the
`mod_remoteip` trusted-proxy list, and the header the portal reads.

| Provider | Free tier | How the portal FQDN is proxied | Real-IP header | Edge ranges source |
|---|---|---|---|---|
| **Cloudflare** (default) | Yes | DNS record, Proxied (orange cloud) — origin is just `https://<WAN>:443` | `CF-Connecting-IP` | `cloudflare.com/ips-v4` + `ips-v6` |
| **AWS CloudFront** | Always-free tier (1 TB/mo) | Distribution with the portal FQDN as an alternate domain name + free ACM cert (us-east-1); origin = `https://<WAN IP>:5443` | `CloudFront-Viewer-Address` (portal); `X-Forwarded-For` (Apache remoteip) | `ip-ranges.amazonaws.com/ip-ranges.json`, `service == CLOUDFRONT` |
| **Gcore** | Free plan (~1 TB/mo) | CDN resource with a custom domain; origin = `https://<WAN IP>:5443` | `X-Forwarded-For` / `X-Real-IP` | `api.gcore.com/cdn/public/net-list` |

Cloudflare remains the simplest setup: DNS-level proxying means the
portal FQDN needs no origin-server config at all. CloudFront and Gcore
both terminate on their own distribution/resource objects, so the extra
steps are registering the FQDN there and letting them issue their edge
cert. All three deliver the same guarantee GateD is built on: the
header arrives set by the edge, and the firewall only accepts
connections from that edge's ranges, so a visitor cannot spoof the
header directly.

## Cloudflare dashboard settings

Everything below lives in the zone's dashboard
(`dash.cloudflare.com` → pick the domain). GateD depends on the
first two; the rest are recommendations.

**A note on proxying:** only the **Access Portal's** record needs the
orange cloud. That is the one place the visitor's real IP has to
survive the trip (it arrives in `CF-Connecting-IP`). Everything else
(app vhosts and every port forward) can be **DNS-only** (grey cloud).
Traffic then flows straight to the host rather than detouring through
Cloudflare, which is what bandwidth-heavy or latency-sensitive services
want (media streaming, game servers, sync clients). Whitelisting still
protects all of it, because the only way to get whitelisted is a visit
through the proxied portal.

| Setting | Where | What to use | Why |
|---|---|---|---|
| Portal DNS record | **DNS → Records** | A/CNAME for the portal FQDN → the WAN IP, **Proxied** (orange cloud) | Only proxied traffic carries the visitor's real IP in `CF-Connecting-IP`; without it nobody can whitelist themselves. The edge hits the WAN on 443 — the firewall translates to 5443, no Cloudflare port config needed |
| App/forward DNS records | **DNS → Records** | DNS-only (grey cloud) is fine, or no record at all for forwards | Clients connect by IP + port; the whitelist already filters who gets through, and direct routing keeps latency low |
| SSL/TLS mode | **SSL/TLS → Overview** → Configure | **Full** | Tells Cloudflare to accept GateD's self-signed origin cert on the CF→origin hop |
| Always Use HTTPS | **SSL/TLS → Edge Certificates** | On | HTTP visitors get bounced to HTTPS before they reach the gate |
| Minimum TLS version | **SSL/TLS → Edge Certificates** | TLS 1.2 | Drops old protocol versions at the edge |
| WebSockets | **Network** | On (default) | Only matters if *forward ws/wss* is ticked on a vhost |
| Bot fight mode | **Security → Settings** | On | Free bot filtering before traffic reaches GateD |
| Cache | **Rules → Cache Rules** | Bypass cache for the app/portal FQDNs | The portal and most self-hosted apps must never serve cached responses; the default (everything uncached) is already safe |
| Security level | **Security → Settings** | Medium (default) | Optional extra challenge layer at the edge |

Two things to avoid: making the **portal's** record DNS-only (grey
cloud kills the real-IP signal GateD runs on) or using **Cloudflare
Tunnel** (a different exposure model entirely; GateD replaces it and
the two do not compose). App and forward records can safely be
grey-cloud.

**On IPv6:** Cloudflare auto-generates AAAA records for proxied
hostnames (the **IPv6 Compatibility** feature, on by default). IPv6
terminates at the Cloudflare edge, the edge reaches the origin over
IPv4, and the visitor's real IPv6 address still arrives in
`CF-Connecting-IP` — so the portal whitelists the IPv6 address. That is
harmless for proxied vhosts but creates the dual-stack mismatch below
for direct services, so turning it off is recommended where possible.

The dashboard toggle was removed from most zones years ago.
It remains changeable only on zones where the flag stayed editable (`editable: true`). Where it works, it is the
cleanest fix for the dual-stack mismatch below; where it does not, the
mitigations apply.

- Dashboard: **Network → IPv6 Compatibility → off** (shown only on
  zones where the setting is still editable — most zones do not have
  this toggle).
- API (works even where the toggle is hidden, if the zone is editable):

  1. **Get the zone ID** — domain → **Overview** page → "Zone ID" in
     the right sidebar.
  2. **Create a token** — My Profile → **API Tokens** → Create Token →
     "Create Custom Token". Permissions: `Zone → Zone Settings → Edit`.
     Zone Resources: `Include → Specific zone → the domain`. (The
     Global API Key works too, with `X-Auth-Email` + `X-Auth-Key`
     headers instead of `Authorization: Bearer`.)
  3. **Turn it off:**

     ```bash
     curl -X PATCH "https://api.cloudflare.com/client/v4/zones/ZONE_ID/settings/ipv6" \
       -H "Authorization: Bearer API_TOKEN" \
       -H "Content-Type: application/json" \
       --data '{"value":"off"}'
     ```

  4. **Verify** — same URL with `GET` should return `"value":"off"`:

     ```bash
     curl "https://api.cloudflare.com/client/v4/zones/ZONE_ID/settings/ipv6" \
       -H "Authorization: Bearer API_TOKEN"
     ```

  If the PATCH errors or `editable` comes back `false`, the zone cannot
  turn it off — the mitigations below cover that case. Note that even
  with it off, some IPv6 traffic can still arrive (e.g. via Tor); that
  is an edge case the whitelist handles anyway.

The IPv6 that matters is the **host's own**: if the host has a global
IPv6 address, clients on grey-cloud records (or the bare AAAA of any
hostname pointing at it) can reach the forwarded ports directly over
IPv6, completely outside the IPv4 ruleset. Turn on **IPv6 lockdown**
in Settings (`IPV6_ENABLED=yes`) to apply the same rules to ip6tables.
Leave it off on IPv4-only hosts. For direct (grey-cloud) records the
family choice happens at DNS level: publish only an A record for a
hostname whose traffic should stay on IPv4 — Cloudflare serves exactly
the records created and synthesizes nothing for unproxied names.

**Dual-stack caveat:** a whitelist entry authorizes one address, rather
than a device. If a visitor reaches the portal over IPv6, their
whitelisted address is the IPv6 one; if their direct connection to a
grey-cloud service then leaves over IPv4, GateD sees a different source
with no matching rule and drops it (and vice versa). Turning off IPv6
Compatibility (above) prevents this entirely by forcing portal visits
onto IPv4; otherwise the portal always shows the detected IP before
applying, and admins can add the other family by hand on the Whitelist
tab. Proxied vhosts are unaffected — their traffic always enters the
gate from Cloudflare's IPv4 edge.

## AWS CloudFront setup

CloudFront fronts the portal with a **distribution** instead of a DNS
toggle, so setup is heavier — in exchange every account gets a working
IPv4-only switch.

| Setting | Where | What to use | Why |
|---|---|---|---|
| Origin | Distribution → **Origins** | A DNS name that resolves to the WAN IP (the DDNS hostname is ideal — see Dynamic DNS), origin protocol **HTTPS only**, HTTPS port **443** | CloudFront needs a resolvable origin and must reach the portal listener (the firewall translates `443 → 5443`) |
| Origin TLS | same | The origin cert **must be publicly trusted** — CloudFront rejects self-signed | Issue one first via GateD's **Certbot** page (HTTP-01 rides `80 → 580`) |
| Alternate domain name + cert | Distribution → **Settings** | `gate.example.com`, with a free **ACM public cert in us-east-1** (DNS-validated: create the CNAME it gives in the DNS provider) | Without this the distribution only answers on `*.cloudfront.net`, which the FQDN cannot point at |
| Viewer protocol | **Behaviors** → default | **Redirect HTTP to HTTPS** | Same hardening as Always Use HTTPS elsewhere |
| Allowed HTTP methods | **Behaviors** → default | **GET, HEAD, OPTIONS, PUT, POST, PATCH, DELETE** | The portal POSTs the whitelist request |
| Caching | **Behaviors** → default | Managed policy **CachingDisabled** | Portal responses must never be cached |
| DNS | the DNS provider | `gate.example.com` → CNAME to the distribution domain (`d…cloudfront.net`) | A plain CNAME covers both families — no AAAA needed |
| Portal DNS records for apps/forwards | the DNS provider | A records straight to the WAN IP — CloudFront is only on the portal path | Same reasoning as grey-cloud: latency + bandwidth |

`CloudFront-Viewer-Address` is added to origin requests automatically —
no origin-request policy needed. Set `CDN_PROVIDER=cloudfront` in
Settings so the edge allow rules and the portal's IP read match.

**IPv4-only:** fully supported on every account — **Distribution →
Settings → Edit → uncheck "Enable IPv6"** (the `IsIPV6Enabled` /
`IPV6Enabled` flag in the API/CLI). The distribution stops answering
AAAA queries, so visitors land on IPv4 only. The only wrinkle: the
DNS **must** use a CNAME to the distribution domain (a Route 53
*alias* needs a separate AAAA alias or IPv6 clients fail to resolve).
This is the clean dual-stack fix Cloudflare only offers on Enterprise
zones.

## Gcore setup

Gcore sits between the two: a resource object like CloudFront, a
lighter console.

| Setting | Where | What to use | Why |
|---|---|---|---|
| CDN resource | **CDN → Resources → Create** | Custom domain `gate.example.com` | The proxied portal FQDN |
| Origin | Resource → **Origin groups** | The WAN IP (or DDNS hostname), pull protocol **HTTPS**, port **443** | Edge → portal listener (the firewall translates `443 → 5443`) |
| Origin TLS | Origin group | If origin verification rejects GateD's self-signed cert, issue a real one via the **Certbot** page | Same constraint as CloudFront |
| Edge TLS | Resource → **SSL** | Free auto-issued Let's Encrypt for the custom domain | Gcore handles issuance/renewal at the edge |
| DNS | the DNS provider | `gate.example.com` → CNAME to the resource's `*.gcdn.co` delivery name | Ties the FQDN to the resource |
| Caching | Resource → rules | Bypass / off for the portal path | Portal must never serve cached responses |

`X-Forwarded-For` carries the visitor IP automatically; set
`CDN_PROVIDER=gcore` in Settings so the edge ranges come from Gcore's
published net-list.

**IPv4-only:** IPv6 delivery is controlled at the **account** level —
CDN → account settings → **Enable IPv6 delivery** — per Gcore's docs
it is a toggleable delivery setting, rather than per-resource. If the
plan doesn't expose it, the `*.gcdn.co` CNAME decides the family;
fall back to the generic mitigations (portal shows the detected IP
before applying; admin adds the other family on the Whitelist tab;
`IPV6_ENABLED` lockdown covers the host's own v6 path).

## Setup sequence

There are two pages to keep straight before starting:

- The **admin UI** is the control panel. It lives on port **54321**,
  on the home network only; visitors never see it.
- The **Access Portal** is the door visitors knock on. From the
  internet it arrives on the usual **443**, and the firewall DNATs
  `WAN:443 → this host:5443` — GateD's publish port, 5-prefixed like
  the port forwards. Docker then maps `5443:5443` onto the container's
  fixed internal listener. HTTP-01 rides `WAN:80 → :580 → :580` if
  certs are issued. Publish ports are host-side only, configurable in
  Settings; the Firewall & Docker tab generates the matching compose +
  NAT lines.

  The shifted ports are LAN-internal only: the WAN edge keeps speaking
  canonical ports (`443`, `22`, `80` for HTTP-01), the firewall does
  the translation, and GateD hands traffic to the services on *their*
  real ports — `443` and `22` again. Clients never see a nonstandard
  port; the CDN needs no port config at all.

Everything else is plumbing between the internet and the services.

### Step 1 — Start the container and log in

```bash
docker pull ghcr.io/weilongcl/gated:latest
cd docker && docker compose up -d
```

**Portainer instead?** Pull `ghcr.io/weilongcl/gated:latest` (or load
`docker/gated-latest.tar.gz` on an offline host), paste
`docker-compose.yml` into
a stack, set the `CONFIG_DIR` env var to the host path for state,
deploy, then pick up at the next paragraph.

Wait ~10 seconds, then open `https://<host-ip>:54321` in a browser.
The certificate warning is expected; the admin UI makes its own
self-signed cert on first boot. Proceed through it, and the first
screen prompts for the **admin account** — the login for the control
panel, so make it strong.

Behind the scenes the container has already locked itself down: it
drops inbound traffic by default, starts the scheduler that expires
whitelist entries, and fires up the web server. The `cap_add:
NET_ADMIN` line in compose is what makes that lockdown possible — it
lets the container manage iptables inside its own network namespace;
the host's firewall rules are never touched. (The manual equivalent
for a plain `docker run` is `--cap-add NET_ADMIN`; for an existing
compose deployment, add the line and run
`docker compose up -d --force-recreate`.) Everything it saves
(settings, users, certs) goes into the `CONFIG_DIR` folder mounted
at `/config`, so it all survives rebuilds.

### Step 2 — Tell it what to serve (HTTP/S vhosts tab)

For every website or web app to be reachable, add a vhost:

- **FQDN**: the public name visitors type, e.g. the subdomain set
  up in Cloudflare DNS pointing at the home IP.
- **Backend URL**: where the app actually lives on the network,
  like `http://192.168.1.10:5000`.
- **Listen ports**: the HTTPS port for TLS. Safe to turn on right away
  even without a certificate: the vhost serves a temporary self-signed
  one and swaps in a real cert automatically when one is issued later.
  The HTTP option only generates a redirect to HTTPS; plain-HTTP sites
  must be written by hand in the advanced editor.

Three checkboxes cover common extras: **forward ws/wss** if the app
uses WebSockets (jellyfin, dashboards, chat apps), **ignore cert
errors** if the backend's own HTTPS cert is self-signed, and **require
sign-in** to put the same Access Portal username/password prompt in
front of the app, useful for apps with no login of their own. Sign-in
failures land in that vhost's own log.

This works for subdomains too. Several vhosts can point at the same
downstream server (or a downstream reverse proxy that does its own
routing); the visitor's requested name is preserved all the way down —
see *Putting GateD in front of an existing reverse proxy* below for
that setup.

### Step 3 — Set up the Access Portal (Settings tab)

The Access Portal is the page visitors open to whitelist themselves.
First decide whether the internet can reach it at all:

- **Expose the Access Portal to the internet via the CDN** (the
  `PORTAL_WAN` checkbox): **off by default.** While off, the FQDN and
  provider inputs are greyed out, the CDN edge allow rules do not
  exist (turning it off wipes them on save), and the CDN range-refresh
  cron is commented out with a marker explaining why. The portal still
  answers the LAN and already-whitelisted IPs — fine when only the
  admin manages access. Turn it on when visitors need to
  self-whitelist.

With exposure on, two things to do:

1. **GateD FQDN**: the public DNS name for the portal itself (again,
   a CDN-proxied record pointing at the WAN IP).
2. **Access Portal credentials**: the username/password visitors must
   enter before they can whitelist an IP. A bootstrap login was
   generated on first boot (printed once in `docker logs`); replace it
   or add more here. Each user gets their own login, so when someone
   leaves their credential is deleted rather than rotating a shared
   one. The comment field is a private note for the admin ("for
   alice@isp-example.com — holiday visit"), never shown to the visitor.

The portal is meant to be an unlisted door. It sits behind basic auth
(crawlers get a 401), sends `X-Robots-Tag: noindex`, and tells visitors
nothing until they authenticate — knowing it exists is half the knock.
For more obscurity it can live on **any** FQDN pointed at this host,
rather than necessarily a subdomain of the main zone: a throwaway
domain or an unrelated name works, as long as its record is proxied
through the CDN and `GATE_HOSTNAME` is set to it.

### Step 4 — Forward non-web services (Port forwards tab)

Vhosts only handle web (HTTP) traffic. For raw-socket services (sync
clients, backup agents, game servers, SSH, WireGuard) add a forward
here:

- **Target host/IP** and **target port**: where the service lives.
- **Listen port**: what the outside world connects to. Convention:
  prefix a 5 (real port 6690 → listen port 56690) so it is memorable
  and off the well-known port scanners look at.
- **Protocol**: TCP for most things; UDP for WireGuard, DNS, QUIC;
  TCP+UDP spawns both listeners on the same port.

Rule of thumb: if it is a website/API → vhost (the backend learns each
visitor's real IP). If it is a binary protocol → forward (the backend
sees only GateD's IP, and the whitelist is the only filter, so keep
durations short).

Each forward's listen port also has to be published out of the GateD
container and NAT'd on the router — Steps 7-9 generate and apply both,
and the same two steps repeat whenever a forward is added later.

Forwarded ports need no service-specific DNS endpoint at all, because
the listener is driven by the port number: socat passes whatever
arrives on its listen port and never inspects the name the client
dialed. Any existing vhost FQDN therefore works as the connection
address — `ssh photos.example.com -p 22` reaches the forward just as
a dedicated name would — as does any other record pointing at the WAN
IP, or the bare IP itself. The one exception is the Access Portal's
FQDN: it resolves to the CDN edge rather than the host, and the edge
does not carry the forwarded ports. GateD only ever sees the client's
source IP rather than the name they used.

**Latency notes for game servers and other time-sensitive traffic.** A
forwarded packet's path is `WAN → firewall DNAT → container iptables →
socat → backend` — a userspace relay, rather than a kernel fast-path.
In practice the added latency is sub-millisecond to ~1 ms plus the
docker bridge hop, invisible in normal play (Minecraft, Valheim, co-op
titles), and bandwidth is a non-issue for typical game traffic (a few
Mbps). Two caveats: socat burns more CPU per packet than kernel NAT
under heavy throughput (watch the container on 100 Mbps+ media/sync
loads), and an expiring whitelist entry drops players mid-session —
pick durations that cover play, or use the `?permanent=1` admin option.
For measured-tournament-grade latency where players feel single-digit
jitter, forward the service directly and skip GateD; the trade here is
a small constant per-packet cost for the self-service whitelist.

### Step 5 — TLS certificates (TLS / certbot tab) — *optional*

**Most setups can skip this.** When visitors connect, they actually
talk to the CDN edge first, and the edge already presents a real,
trusted certificate for the domain. The hop from the edge to the house
uses the self-signed cert GateD generated, which is fine because
Cloudflare's SSL mode "Full" accepts self-signed origin certs.

The only reasons to issue certs here: services accessed directly
without a CDN in front, or a "Full (strict)" mode requirement. To do
so, enter the FQDNs (comma-separated covers multiple names on one
cert) and run. The table shows each cert's coverage and expiry, and
renewals happen automatically on the cron schedule below.

### Step 6 — Schedules (Cron tab)

Four jobs live here, each with its own schedule card:

- **Certificate renewal** — Let's Encrypt renewals via certbot
  (default: weekly overnight).
- **CDN edge refresh** — re-pulls the provider's published edge ranges
  and reapplies the allow rules. Commented out automatically while the
  Access Portal is not exposed to the internet — the Settings toggle
  writes the marker; saving a new schedule keeps the line disabled.
- **DDNS check** — detects the public IPv4 and updates the DDNS
  entries configured on the Dynamic DNS page when it changes
  (default: hourly; provider API calls only fire on a change).
- **Log rotation** — rotates every log under `/config/logs/`
  (default: weekly overnight; any single file past 50MB rotates early).
- **Log quota** — enforces a 500MB hard cap on total size under
  `/config/logs/`: rotates oversized files, then vacuums the oldest
  rotated archives (default: hourly, timed just after the rotation job).

Each card rewrites only its own crontab line; the `@reboot` firewall
rebuild and anything else is preserved. All of them survive container
rebuilds.

### Dynamic DNS (Dynamic DNS tab) — *optional*

If the WAN IP changes and the portal or forwards resolve by name,
the DDNS updater keeps records pointed at the current address. Add one
entry per provider — Cloudflare, the DynDNS protocol (No-IP, ChangeIP,
Hurricane Electric, Namecheap and most others share this API), DuckDNS,
deSEC, or a fully custom URL template with `{IP}` `{HOSTNAME}` `{USER}`
`{PASS}` `{TOKEN}` placeholders — and enable the master switch. An
entry can carry several comma-separated hostnames; each gets its own
provider call and its own line in `ddns.log`, and a failing entry never
blocks the rest. **Run now** per row pushes that entry immediately and
proves its credentials work; entries live in `/config/ddns-entries.tsv`
and a legacy single-provider config keeps working until the first entry
is added.

### Step 7 — Collect the wiring instructions (Firewall & Docker tab)

This tab reads the actual config and generates the wiring. For a setup
with publish ports `5443`/`580` and forwards "SSH host" (`522`, TCP),
"WireGuard" (`51820`, UDP) and "Synology Drive" (`56690`, TCP), the
first card prints the compose snippet:

```yaml
services:
  gate:
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
    ports:
      - "5443:5443"        # portal + vhosts
      - "580:580"          # Let's Encrypt HTTP-01 and https redirect
      - "54321:54321"      # admin UI — LAN only, never router-forward it
      - "522:522"          # port forward: SSH host
      - "51820:51820/udp"  # port forward: WireGuard
      - "56690:56690"      # port forward: Synology Drive
```

And the second card prints the router NAT table — the WAN side keeps
the canonical port clients dial, the firewall translates onto GateD's:

| Service | Protocol | Port | Target IP | Target port |
|---|---|---|---|---|
| Portal + vhosts | TCP | `443` | `<host LAN IP>` | `5443` |
| HTTPS redirect + Let's Encrypt | TCP | `80` | `<host LAN IP>` | `580` |
| Port forward: SSH host | TCP | `22` | `<host LAN IP>` | `522` |
| Port forward: WireGuard | UDP | `51820` | `<host LAN IP>` | `51820` |
| Port forward: Synology Drive | TCP | `6690` | `<host LAN IP>` | `56690` |

The host's LAN IP is detected from the address used to open the page
and filled into Target IP automatically; if the admin UI was opened by
name or localhost, the card warns and shows `<this host>` until it is
reopened as `https://<host LAN IP>:54321`. Every rule must point at
this host — forwarding straight to the app server leaves a direct
WAN→app path that bypasses GateD — and `54321` is never forwarded: the
admin UI stays inside the LAN.

The tab also carries two helpers. The **downstream vhost generator**
emits a starting-point Apache vhost for a server *behind* GateD — pick
a saved proxy vhost and the gate's IP, and it produces the right listen
port, a TLS skeleton, and the `mod_remoteip`/`X-Forwarded-For` trust
lines so the app sees real visitor IPs. And the **requirements
checklist** recaps the non-negotiables: `cap_add: NET_ADMIN`,
`restart: unless-stopped`, the `./config → /config` mount, and a real
Linux host or bridged Linux VM — Docker Desktop, rootless Docker, or a
NAT'd VM hides the real client IP behind a proxy address, and
whitelisting cannot work.

### Step 8 — Apply the docker part

Copy the generated `ports:` lines into the `ports:` section of the
Docker config that runs GateD — `docker-compose.yml` for a CLI deploy,
or the stack definition in Portainer — then `docker compose up -d`
(or redeploy the stack). The changed config makes Docker recreate the
container on its own; a plain `restart` would not pick the new port
up. Each line publishes one listen port out of the container; forwards
only work end-to-end when the port is published.

Docker publishes are static, so this step repeats on every change:
each newly added forward needs its listen port pasted into the same
Docker config and the container recreated before traffic can
reach it — plus the matching router NAT rule from Step 9. Until the
recreate happens the socat listener exists but nothing outside can
reach it; the Firewall & Docker tab always prints the current full
block, so it is safe to re-copy the whole thing each time.

(Later, for updates: run `./reimage.sh`, which rebuilds with fresh
packages and keeps all of `./config`.)

### Step 9 — Apply the router part

In the router's port-forwarding settings, create each NAT rule the tab
printed, forwarding each WAN port to **the GateD host's LAN IP** rather
than straight to the backend. If a rule bypasses GateD, that service is
wide open.

Also check two router settings while there: turn **UPnP and
NAT-PMP off** at the WAN edge (they let apps punch their own holes).

### Verification

From a phone on cellular (not the home WiFi), try the forwarded
service; it should fail. Then open `https://<gate-fqdn>/`, log in,
choose a duration, and try again; the service responds. On the
**Whitelist** tab the entry appears with its expiry, plus an audit log
of every add and remove with the user who did it.

## A worked example

A complete setup: one host (`192.168.1.50`) gating a NAS
(`192.168.1.30`) and an app server (`192.168.1.40`), WAN IP
`203.0.113.10`, domain `example.com`.

**Cloudflare DNS:**

| Record | Points at | Mode |
|---|---|---|
| `gate.example.com` | `203.0.113.10` (the Access Portal) | **Proxied** (required) |
| `photos.example.com` | `203.0.113.10` (Immich on the app server) | DNS-only (media = bandwidth) |
| `dsm.example.com` | `203.0.113.10` (Synology DSM) | DNS-only |
| `home.example.com` | `203.0.113.10` (convenience name for the forwards) | DNS-only |

**HTTP/S vhosts tab:**

| FQDN | Backend URL | Extras |
|---|---|---|
| `photos.example.com` | `http://192.168.1.40:2283` | forward ws/wss |
| `dsm.example.com` | `https://192.168.1.30:5001` | ignore cert errors + require sign-in |

**Settings tab:** GateD FQDN `gate.example.com`, publish ports
`5443`/`580`, portal credentials `alice@isp-example.com`/`bob@isp-example.com`
(one per family member).

**Port forwards tab:**

| Name | Listen | Target | Proto |
|---|---|---|---|
| SSH host | `522` | `192.168.1.50:22` | TCP (SSH into the GateD host itself) |
| WireGuard | `51820` | `192.168.1.30:51820` | UDP (WireGuard on the NAS) |
| Synology Drive | `56690` | `192.168.1.30:6690` | TCP (Synology Drive sync) |

**Firewall & Docker tab then generates** two blocks. The compose
snippet:

```yaml
services:
  gate:
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
    ports:
      - "5443:5443"        # portal + vhosts
      - "580:580"          # Let's Encrypt HTTP-01 and https redirect
      - "54321:54321"      # admin UI — LAN only, never router-forward it
      - "522:522"          # port forward: SSH host
      - "51820:51820/udp"  # port forward: WireGuard
      - "56690:56690"      # port forward: Synology Drive
```

And the router NAT table:

| Service | Protocol | Port | Target IP | Target port |
|---|---|---|---|---|
| Portal + vhosts | TCP | `443` | `192.168.1.50` | `5443` |
| HTTPS redirect + Let's Encrypt | TCP | `80` | `192.168.1.50` | `580` |
| Port forward: SSH host | TCP | `22` | `192.168.1.50` | `522` |
| Port forward: WireGuard | UDP | `51820` | `192.168.1.50` | `51820` |
| Port forward: Synology Drive | TCP | `6690` | `192.168.1.50` | `56690` |

**In use:** Alice, on hotel WiFi, opens `https://gate.example.com`
(plain 443 — the firewall lands it on GateD's 5443), signs
in as `alice@isp-example.com`, picks 12 hours. Her laptop and the hotel TV (same
egress IP) can now reach `https://photos.example.com` (443 again at
the app server) and `ssh home.example.com` (22 again at the NAS). The
shifted 5443/522 exist only between the firewall and GateD — clients
never see them. Everyone else on the internet still hits a closed
port.

## Putting GateD in front of an existing reverse proxy

For those already running a reverse proxy — Traefik, Nginx Proxy
Manager, or similar — GateD can be configured in front of it rather
than replacing it. The two coexist: the proxy keeps its routers,
middleware, and service discovery, and GateD only narrows who is
allowed to connect at all:

```
internet → GateD (stealth ports, whitelist, TLS) → Traefik → services
```

**Vhosts.** Add one GateD vhost per public hostname, all with the same
**Backend URL** pointing at the proxy's internal HTTP entrypoint on the
LAN. The visitor's requested hostname is preserved all the way down
(`ProxyPreserveHost` is on in the template), so the downstream proxy's
`Host()` rules keep matching unchanged, and `X-Forwarded-Proto: https`
is set so it does not redirect-loop trying to upgrade a request that is
already TLS at the edge. Apache adds `X-Forwarded-For` automatically.

For Traefik specifically, add GateD's container IP to
`entryPoints.<name>.forwardedHeaders.trustedIPs` (and
`proxyProtocol.trustedIPs` if PROXY protocol is enabled) — without it
Traefik ignores the forwarded headers and sees every request as coming
from GateD, which breaks IP-based middlewares and log hygiene. Other
proxies need their equivalent "trusted proxy" setting. If the
downstream proxy only speaks HTTPS with an internal cert, either point
the vhost at `https://...` and tick **ignore cert errors**, or use its
plain HTTP entrypoint — the hop is LAN-side. Tick **forward ws/wss**
for apps that use WebSockets.

**Cert migration.** GateD becomes the only public
TLS terminator, and Traefik's ACME resolver must stop trying to
issue for the fronted hostnames: requests terminate at GateD, so
Traefik-issued certs are never presented to clients anyway, and its
HTTP-01/TLS-ALPN renewals would fail against the gate and spam errors.
In order:

1. Enumerate every public hostname the proxy serves on the **TLS /
   certbot** tab and issue one SAN lineage covering them. HTTP-01
   rides the gate's own maintenance window, so no extra ports or DNS
   changes are needed.
2. Remove `certresolver` from the affected Traefik routers/entrypoints
   (or disable the resolver entirely if nothing else uses it).
   `acme.json` can stay; it simply stops renewing those names.
3. Traefik no longer needs WAN ports at all — move the router's
   `80`/`443` NAT rules from Traefik to GateD, and un-publish its
   listener ports in compose. Its entrypoints become LAN-only.

Until step 3, Traefik keeps serving directly, so the migration has no
downtime window. Anything Traefik terminates on non-HTTP (raw TCP/UDP
entrypoints) is recreated on the **Port forwards** tab, aimed either at
Traefik's listener or at the service directly.

The trade to be aware of: every new public hostname now needs an entry
in both systems — a GateD vhost plus whatever Traefik config it always
needed — and the GateD side is the deliberately static list, so heavily
dynamic environments feel the double-entry. In exchange the proxy's
whole attack surface drops to "reachable only by whitelisted IPs," its
per-hostname logs and middleware keep working, and nothing about how
it routes changes.

## Bare-metal alternative

`install.sh` deploys the same system directly on a Debian/Ubuntu host:
no docker, no admin UI. It installs packages, writes scoped sudoers,
builds the firewall, and optionally issues certs. Manage afterwards via
`update-config.sh` and `files/`. The Docker path above is the
recommended deployment.

## Security model (know the trade-offs)

**Scope first.** GateD is a home-lab tool built for a single household.
Obscurity is the model here, and the gate is not a substitute for real
access control. The software is not designed for organizations or any
audience beyond family-scale use.

- GateD's value is **stealth**: forwarded ports are filtered rather
  than merely unauthenticated. Source-IP spoofing is infeasible over
  TCP.
- IP identity is a weak credential; shared egress (CGNAT, offices) can
  cover strangers under one /32. Everything behind GateD still needs
  its own authentication — the whitelist thins the crowd, it does not
  verify anyone.
- **The strictest posture leaves the portal unexposed.** With the
  *Access Portal exposure* checkbox off (`PORTAL_WAN=no`, the
  default), no internet path to the portal exists at all: the CDN edge
  allow rules are wiped and the range-refresh cron is commented out.
  Whitelisting still works from the LAN and already-whitelisted IPs —
  for family-scale setups where only the admin adds users, that is the
  strongest configuration.
- `ALLOW_PERMANENT` reveals a hidden no-expiry option on the Access
  Portal via `?permanent=1`; enable only if portal users should grant
  non-expiring access.
- All whitelist changes (admin UI + Access Portal) are audit-logged to
  `/config/logs/whitelist-audit.log` with actor and detail.

## Limitations

- **Linux host required** for real whitelist semantics (see above).
- **IPv6 is opt-in** (`IPV6_ENABLED=yes` in Settings) — enable it when
  the host has a global IPv6 address; unnecessary on IPv4-only hosts.
- **Dual-stack clients** can knock on one family and connect on the
  other; a whitelist entry covers one address (see the dual-stack
  caveat under Cloudflare settings).
- **Multi-egress corporate networks** can source the same user's
  traffic from different IPs per connection; whitelist the corporate
  egress CIDR manually on the Whitelist tab rather than relying on
  self-service.
- **Debian-family image internals**: `iptables`, `at`, `cron`,
  Debian Apache layout.

## Layout

```
install.sh                       bare-metal installer (Debian/Ubuntu, root)
files/
  index.php                      the Access Portal page
  ip-whitelist.sh                WHITELIST chain manager (sudo'd by PHP)
  setup-whitelist-firewall.sh    builds INPUT policy; runs @reboot
  update-cdn-whitelist.sh        refreshes CDN edge ranges (per CDN_PROVIDER)
  ddns-update.sh                 public-IP detect + DDNS provider update
  whitelist-maint-mode.sh        open/restore window for certbot
  tcp-forward-setup.sh           socat passthrough unit installer (tcp+udp)
  tcp-forward-run.sh             per-listener exec (TCP_LISTEN / UDP_LISTEN)
  update-config.sh               post-install port/IP management
  gate-admin.sh                  whitelisted privileged ops for the admin UI
  gate.vhost.conf                Access Portal vhost template
  proxy.vhost.conf               reverse-proxy vhost template
  gated.conf.example             annotated config
docker/                          image: Dockerfile, entrypoint, compose,
                                 admin vhost, reimage.sh
docker/admin/                    admin UI (PHP, HTTPS :54321)
docker/docker-compose.dev.yml    + Pebble ACME test CA overlay (dev only)
```
