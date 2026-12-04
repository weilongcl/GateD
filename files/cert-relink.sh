#!/usr/bin/env bash
# cert-relink.sh — sweep every cert reference back onto the right lineage:
#   * gate portal cert  -> the lineage covering GATE_HOSTNAME (SAN-aware),
#                          or the self-signed admin pair when dangling
#   * vhost certs       -> dangling paths reset to admin pair, then
#                          relink-vhost-certs re-points whatever a lineage
#                          covers (fallbacks, stale links, hand edits)
# Runs after every successful certbot job and on a daily cron so a missed
# issuance path self-heals instead of stranding vhosts on the wrong cert.
set -uo pipefail
CONFIG_DIR="${CONFIG_DIR:-/config}"
LE="$CONFIG_DIR/letsencrypt"
changed=0

# certbot creates live/archive root:0700 — the admin UI reads them as
# www-data for the TLS table. Dirs only; privkey files stay 600.
chmod 0755 "$LE/live" "$LE/archive" 2>/dev/null || true

GH="$(grep -oP 'GATE_HOSTNAME="\K[^"]+' /etc/gated.conf 2>/dev/null || true)"
if [[ -n "$GH" ]]; then
  # Coverage check, not a name check — a gate FQDN bundled as a SAN under
  # a differently-named lineage still counts.
  covered=''
  for ld in "$LE"/live/*/; do
    [[ -f "${ld}cert.pem" ]] || continue
    while read -r n; do
      [[ -n "$n" ]] || continue
      if [[ "$n" == "$GH" ]]; then covered="${ld%/}"; break; fi
      if [[ "$n" == \*.* ]]; then
        suffix="${n#\*.}"
        case "$GH" in
          *."$suffix")
            pre="${GH%.$suffix}"
            [[ -n "$pre" && "$pre" != *.* ]] && covered="${ld%/}"
            ;;
        esac
      fi
      [[ -n "$covered" ]] && break
    done < <(openssl x509 -in "${ld}cert.pem" -noout -ext subjectAltName 2>/dev/null \
             | grep -o 'DNS:[^, ]*' | cut -d: -f2 || true)
    [[ -n "$covered" ]] && break
  done
  if [[ -n "$covered" ]]; then
    if [[ -f "$LE/renewal-hooks/deploy/relink-gate-cert.sh" ]]; then
      RENEWED_LINEAGE="$covered" \
        bash "$LE/renewal-hooks/deploy/relink-gate-cert.sh" 2>/dev/null || true
    else
      # bare-metal: no deploy hook written — relink directly.
      ln -sfn "$covered/fullchain.pem" "$CONFIG_DIR/certs/gate.crt"
      ln -sfn "$covered/privkey.pem"   "$CONFIG_DIR/certs/gate.key"
      changed=1
    fi
  fi
fi
# Dangling gate links fall back to the self-signed pair regardless of
# whether a hostname is configured (e.g. its covering lineage was deleted).
if [[ ! -e "$CONFIG_DIR/certs/gate.crt" || ! -e "$CONFIG_DIR/certs/gate.key" ]]; then
  ln -sfn "$CONFIG_DIR/certs/admin.crt" "$CONFIG_DIR/certs/gate.crt"
  ln -sfn "$CONFIG_DIR/certs/admin.key" "$CONFIG_DIR/certs/gate.key"
  echo "cert-relink: gate cert reset to fallback"
  changed=1
fi

# Deleted lineages leave vhosts pointing at paths that no longer exist —
# drop them back to the self-signed pair, then let relink-vhost-certs
# re-cover them if another lineage matches.
for vf in "$CONFIG_DIR"/vhosts/*.conf; do
  [[ -f "$vf" ]] || continue
  # Snakeoil paths never exist in this image — an old template emitted them.
  # Apache honors the LAST SSLCertificateFile, so these lines either sat
  # dead-last (breaking configtest entirely) or shadowed the real cert.
  if grep -q 'ssl-cert-snakeoil' "$vf"; then
    sed -i "s|/etc/ssl/certs/ssl-cert-snakeoil.pem|$CONFIG_DIR/certs/admin.crt|;
            s|/etc/ssl/private/ssl-cert-snakeoil.key|$CONFIG_DIR/certs/admin.key|" "$vf"
    echo "cert-relink: snakeoil cert refs reset to fallback: $(basename "$vf")"
    changed=1
  fi
  # tr -d '\r': CRLF endings would make the -e check see a phantom path.
  cf="$(awk '$1=="SSLCertificateFile"{print $2; exit}' "$vf" | tr -d '\r')"
  if [[ -n "$cf" && ! -e "$cf" ]]; then
    sed -i "s|SSLCertificateFile .*|SSLCertificateFile $CONFIG_DIR/certs/admin.crt|;
            s|SSLCertificateKeyFile .*|SSLCertificateKeyFile $CONFIG_DIR/certs/admin.key|" "$vf"
    echo "cert-relink: vhost cert reset to fallback: $(basename "$vf")"
    changed=1
  fi
done

[[ -f "$LE/renewal-hooks/deploy/relink-vhost-certs.sh" ]] \
  && bash "$LE/renewal-hooks/deploy/relink-vhost-certs.sh" || true

# graceful only while Apache is already running — during boot it is not,
# and starting it here would preempt the entrypoint's foreground exec.
if [[ $changed == 1 ]] && pidof apache2 >/dev/null 2>&1 \
   && apachectl configtest >/dev/null 2>&1; then
  apachectl graceful || true
fi
echo "cert-relink: sweep complete"
