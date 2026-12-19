#!/bin/bash
# Disposable Ubuntu CI runner only: this installs a dedicated test service.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${COCKLITE_RUNNER:-} == github-hosted ]]
[[ ! -e /var/lib/cocklite && ! -e /usr/local/bin/cocklite ]]
umask 077
work=$(mktemp -d)
trap 'if sudo systemctl cat cocklite.service >/dev/null 2>&1; then sudo systemctl stop cocklite || true; fi; rm -rf "$work"' EXIT
sudo install -m 0755 "$RUNNER_TEMP/mihomo" /usr/local/bin/mihomo
if [[ ! -x /usr/sbin/sshd ]]; then sudo apt-get update && sudo apt-get install -y openssh-server; fi
sudo systemctl start ssh
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
mkdir -p ~/.ssh
cat "$work/key.pub" >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
echo "127.0.0.1 $(cat /etc/ssh/ssh_host_ed25519_key.pub)" > "$work/known"
cp target/release/cocklite deploy/{Caddyfile,cocklite.service,install.sh} "$work/"
cd "$work"
./cocklite --root . init-signer
transfer() {
    local mode=$1
    shift
    local files=(cocklite install.sh Caddyfile cocklite.service signer.pub "$@")
    sha256sum "${files[@]}" > SHA256SUMS
    tar -cf - SHA256SUMS "${files[@]}" | ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$work/known" -i key 127.0.0.1 \
        "set -eu; umask 077; d=\$(mktemp -d); trap 'rm -rf -- \$d' EXIT; cd \$d; tar -xf -; sudo -n bash install.sh $mode tunnel -1 18081"
}
transfer bootstrap
sudo cat /var/lib/cocklite/recipient.pub > recipient.pub
[[ -s recipient.pub ]]
mkdir codex_accounts
python3 - <<'PY'
import base64, json, pathlib
node = dict(type='http', server='127.0.0.1', port=1)
binding = dict(version=2, sourceId='synthetic', sourceName='synthetic', itemId='demo',
               name='account-node', names={'account-node': 'Synthetic node'},
               outbounds=[dict(type='mihomo', tag='account-node', proxy=node)])
url = 'cockpit-proxy://' + base64.urlsafe_b64encode(json.dumps(binding).encode()).decode().rstrip('=')
account = dict(id='demo', account_id='synthetic', tokens=dict(access_token='expired', refresh_token='fake'), egress_proxy_url=url)
pathlib.Path('codex_accounts/demo.json').write_text(json.dumps(account))
pathlib.Path('codex_local_access.json').write_text('{"accountIds":["demo"]}')
PY
./cocklite --root . export . members.pack
transfer deploy recipient.pub members.pack
sudo systemctl is-enabled cocklite
sudo systemctl is-active --quiet cocklite
sudo systemctl restart cocklite
sudo systemctl is-active --quiet cocklite
curl --retry 12 --retry-connrefused --retry-delay 1 -fsS http://127.0.0.1:18081/healthz
sudo -u cocklite /usr/local/bin/cocklite --root /var/lib/cocklite status | grep -F '"id":"demo"'
[[ $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18291/v1/models) == 401 ]]
sudo cat /var/lib/cocklite/api.key | awk '{print "Authorization: Bearer " $0}' > auth
curl -fsS -H @auth http://127.0.0.1:18291/v1/models | grep -F gpt-5.4
