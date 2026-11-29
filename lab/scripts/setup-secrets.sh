#!/usr/bin/env bash
# Lab-only secrets, created once and git-ignored: the Ansible SSH key and the directory that
# Ansible fills with generated passwords and WireGuard keys.
set -euo pipefail
secrets=$(cd "$(dirname "$0")/.." && pwd)/.secrets
mkdir -p "$secrets"
chmod 0700 "$secrets"
[ -f "$secrets/id_ed25519" ] || ssh-keygen -q -t ed25519 -N "" -C ansible@msp-lab -f "$secrets/id_ed25519"
touch "$secrets/known_hosts"
echo "lab secrets in $secrets"
