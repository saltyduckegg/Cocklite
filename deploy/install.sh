#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
mode=${1:?bootstrap or deploy}
domain=${2:?HTTPS hostname}
[[ $domain == tunnel || $domain =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]+$ ]]
[[ $(id -u) == 0 ]]
sha256sum --check SHA256SUMS
state=/var/lib/cocklite
cli() { runuser -u cocklite -- /usr/local/bin/cocklite --root "$state" "$@"; }
if [[ $mode == bootstrap ]]; then
    id cocklite >/dev/null 2>&1 || useradd --system --home-dir "$state" --shell /usr/sbin/nologin cocklite
    install -d -o cocklite -g cocklite -m 0700 "$state"
    install -m 0755 cocklite /usr/local/bin/cocklite
    if [[ ! -f $state/recipient.key ]]; then cli init-server; fi
    if [[ -f $state/signer.pub ]]; then cmp signer.pub "$state/signer.pub"; else install -o cocklite -m 0600 signer.pub "$state/signer.pub"; fi
    printf '\nRecipient public key: '
    cat "$state/recipient.pub"
    echo
    exit 0
fi
[[ $mode == deploy ]]
cmp signer.pub "$state/signer.pub"
cmp recipient.pub "$state/recipient.pub"
test -x /usr/local/bin/mihomo
if [[ $domain == tunnel ]]; then
    [[ $4 =~ ^[0-9]+$ && $4 -ge 1024 && $4 -le 65535 && $4 != 18291 ]]
    sed -i "/^ExecStart=/s/$/ --health-port $4/" cocklite.service
else
command -v caddy >/dev/null
# This host must explicitly delegate this site to the gateway.
grep -Fxq 'import /etc/caddy/cocklite.caddy' /etc/caddy/Caddyfile
sed 's/{$COCKLITE_DOMAIN}/'"$domain"'/g' Caddyfile > site
install -m 0644 site /etc/caddy/cocklite.caddy
caddy validate --config /etc/caddy/Caddyfile
fi
unit=/etc/systemd/system/cocklite.service
unit_changed=1
if [[ -f $unit ]] && cmp -s cocklite /usr/local/bin/cocklite && cmp -s cocklite.service "$unit"; then
    unit_changed=0
fi
if (( unit_changed )); then
    install -m 0755 cocklite /usr/local/bin/cocklite.next
    mv -f /usr/local/bin/cocklite.next /usr/local/bin/cocklite
    install -m 0644 cocklite.service "$unit"
    systemctl daemon-reload
fi
systemctl enable cocklite
if systemctl is-active --quiet cocklite; then
    (( unit_changed )) && systemctl restart cocklite
else
    systemctl start cocklite
fi
if ! systemctl is-active --quiet cocklite; then
    journalctl -u cocklite -n 80 --no-pager >&2 || true
    exit 1
fi
if [[ $domain != tunnel ]]; then systemctl reload caddy; fi
for i in {1..120}; do if cli status >/dev/null 2>&1; then break; fi; sleep 1; done
file=$(mktemp "$state/incoming.XXXXXX")
trap 'rm -f "$file"' EXIT
install -o cocklite -m 0600 members.pack "$file"
preview=$(cli preview "$file")
echo "$preview"
revision=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])' <<<"$preview")
if python3 -c 'import json,sys; sys.exit(not json.load(sys.stdin)["removed"])' <<<"$preview"; then
    [[ ${3:-} == "$revision" ]] || { echo 'Review removals and rerun with -ConfirmRevision' >&2; exit 2; }
fi
cli apply "$file" "$revision"
cli status
