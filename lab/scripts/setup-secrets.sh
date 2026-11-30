#!/usr/bin/env bash
# Prepares lab/.secrets (git-ignored) for a deploy. A deploy replaces every node, so:
#   kept       the Ansible SSH key made here, and the passwords and WireGuard keys Ansible
#              generates, because Ansible installs them on the new nodes;
#   forgotten  what the old nodes handed out: their SSH host keys and the firewalls' API keys;
#   made again any secret that a power cut or a killed run left empty or unreadable.
set -euo pipefail
secrets=${LAB_SECRETS_DIR:-$(cd "$(dirname "$0")/.." && pwd)/.secrets}
mkdir -p "$secrets"
chmod 0700 "$secrets"

# A power cut can leave a file written just before it empty, and no secret here is valid
# empty. Removed, it is made again: below for the SSH key, by Ansible for the rest.
find "$secrets" -type f -empty ! -name known_hosts -print -delete \
    | sed 's/^/removed empty secret /'

key=$secrets/id_ed25519
if ! ssh-keygen -y -P "" -f "$key" > /dev/null 2>&1; then
    if [ -e "$key" ]; then echo "lab SSH key $key does not load; making a new one"; fi
    rm -f "$key" "$key.pub"
    ssh-keygen -q -t ed25519 -N "" -C ansible@msp-lab -f "$key"
fi
[ -s "$key.pub" ] || ssh-keygen -y -P "" -f "$key" > "$key.pub"

# Ansible records the new nodes' host keys on its first connection to each, and creates new
# API keys on the firewalls. The firewall specs rendered beside those keys are removed with
# them; Ansible renders the specs on every run.
: > "$secrets/known_hosts"
rm -f "$secrets"/opnsense-*.json
echo "lab secrets in $secrets"
