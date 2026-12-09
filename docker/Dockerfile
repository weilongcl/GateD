# Published image: ghcr.io/weilongcl/gated (multi-arch via docker/publish.sh,
# amd64 tarball via docker/save-tarball.sh).
FROM debian:12-slim
LABEL org.opencontainers.image.source="https://github.com/weilongcl/GateD" \
      org.opencontainers.image.description="GateD — self-service IP-whitelisting appliance for self-hosted services"
ENV DEBIAN_FRONTEND=noninteractive

# Same package set as install.sh — no systemd needed in a container:
# the entrypoint starts atd, cron, and apache directly.
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
      apache2 libapache2-mod-php socat at cron sudo curl iptables conntrack \
      iproute2 python3 python3-venv python3-augeas augeas-lenses \
      ca-certificates openssl logrotate \
    && rm -rf /var/lib/apt/lists/*

# Certbot via pip venv — Debian pins 2.1.0, which masks ACME error
# responses with an AttributeError crash (fixed upstream in 2.3.0), and
# bookworm-backports does not carry certbot. Pinned to a known-good
# release rather than latest; bump deliberately. --system-site-packages
# reuses the apt python3-augeas bindings so no compiler is needed.
RUN python3 -m venv --system-site-packages /opt/certbot-venv \
 && /opt/certbot-venv/bin/pip -q install --no-cache-dir --upgrade pip \
 && /opt/certbot-venv/bin/pip -q install --no-cache-dir \
      certbot==5.10.0 certbot-apache==5.10.0 \
 && ln -sf /opt/certbot-venv/bin/certbot /usr/local/bin/certbot

COPY files/index.php /var/www/gated/index.php
COPY files/mfa.php /var/www/gated/mfa.php
COPY files/portal-lib.php /var/www/gated/portal-lib.php
COPY files/assets/ /var/www/gated/assets/
COPY files/api/ /var/www/gate-api/
COPY docker/admin/ /var/www/gate-admin/
COPY files/assets/fonts.css /var/www/gate-admin/assets/fonts.css
COPY files/assets/qrcode.js /var/www/gate-admin/assets/qrcode.js
COPY files/assets/fonts/ /var/www/gate-admin/assets/fonts/
COPY files/ip-whitelist.sh \
     files/setup-whitelist-firewall.sh \
     files/update-cdn-whitelist.sh \
     files/whitelist-maint-mode.sh \
     files/tcp-forward-setup.sh \
     files/tcp-forward-run.sh \
     files/update-config.sh \
     files/ddns-update.sh \
     files/security-update.sh \
     files/cert-relink.sh \
     files/wl-expire.sh \
     files/log-guard.sh \
     files/gate-admin.sh \
     /usr/local/sbin/
COPY files/gate.vhost.conf /usr/share/gated/gate.vhost.conf
COPY files/proxy.vhost.conf /usr/share/gated/proxy.vhost.conf
COPY docker/admin.vhost.conf /usr/share/gated/admin.vhost.conf

# Same deployment steps as install.sh, minus systemd/prompts.
# ServerName is rendered from the mounted config at container start.
RUN chmod 0755 /usr/local/sbin/*.sh \
 && mkdir -p /var/lib/gated /var/www/acme-challenge \
 && printf 'www-data ALL=(root) NOPASSWD: /usr/local/sbin/ip-whitelist.sh add *, /usr/local/sbin/ip-whitelist.sh remove *, /usr/local/sbin/ip-whitelist.sh permanent *, /usr/local/sbin/gate-admin.sh *\n' \
      > /etc/sudoers.d/ip-whitelist \
 && chmod 0440 /etc/sudoers.d/ip-whitelist \
 && cp /usr/share/gated/gate.vhost.conf \
      /etc/apache2/sites-available/gated.conf \
 && a2enmod ssl headers auth_basic authn_file proxy proxy_http proxy_wstunnel rewrite remoteip substitute >/dev/null 2>&1 || true \
 && printf 'IncludeOptional /config/cdn-remoteip.conf\n' \
      > /etc/apache2/conf-enabled/00-cdn-remoteip.conf \
 && ln -s update-cdn-whitelist.sh /usr/local/sbin/update-cloudflare-whitelist.sh \
 && sed -ri 's/^#?ServerTokens .*/ServerTokens Prod/; s/^#?ServerSignature .*/ServerSignature Off/' \
      /etc/apache2/conf-available/security.conf \
 && printf 'TraceEnable Off\n' >> /etc/apache2/conf-available/security.conf \
 && for ini in /etc/php/*/apache2/php.ini; do \
      sed -ri 's/^expose_php = .*/expose_php = Off/; s/^;?session\.use_strict_mode = .*/session.use_strict_mode = 1/' "$ini"; \
    done \
 && a2dissite 000-default >/dev/null 2>&1 || true \
 && ln -s ../sites-available/gated.conf /etc/apache2/sites-enabled/000-gate.conf \
 && date -Is > /etc/gated-build

COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh

EXPOSE 580 5443 54321
ENTRYPOINT ["/entrypoint.sh"]
