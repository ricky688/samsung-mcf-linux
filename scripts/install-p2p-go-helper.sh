#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${REPO_ROOT}/scripts/samsung-mcf-p2p-go.sh"
DST="/usr/local/libexec/samsung-mcf-p2p-go"
SUDOERS="/etc/sudoers.d/samsung-mcf-p2p"
TARGET_USER="${SUDO_USER:-$USER}"

echo "Installing root-owned P2P GO helper to ${DST}..."
sudo install -d -m 0755 /usr/local/libexec
sudo install -o root -g root -m 0755 "${SRC}" "${DST}"

echo "Granting passwordless sudo for ${TARGET_USER} to run ONLY ${DST}..."
TMP_SUDOERS="$(mktemp)"
trap 'rm -f "$TMP_SUDOERS"' EXIT
printf '%s ALL=(root) NOPASSWD: %s *\n' "${TARGET_USER}" "${DST}" >"${TMP_SUDOERS}"
sudo visudo -cf "${TMP_SUDOERS}"
sudo install -o root -g root -m 0440 "${TMP_SUDOERS}" "${SUDOERS}"

echo "Configuring NetworkManager to leave concurrent P2P interfaces unmanaged..."
NM_CONF="/etc/NetworkManager/conf.d/99-samsung-mcf-p2p-unmanaged.conf"
TMP_NM="$(mktemp)"
cat >"${TMP_NM}" <<'EOF'
[keyfile]
unmanaged-devices=interface-name:p2p-wl*;interface-name:p2p-dev-*
EOF
sudo install -d -m 0755 /etc/NetworkManager/conf.d
sudo install -o root -g root -m 0644 "${TMP_NM}" "${NM_CONF}"
rm -f "${TMP_NM}"
sudo nmcli general reload conf || true
for dev in $(nmcli -t -f DEVICE,TYPE device status | awk -F: '$2=="wifi-p2p"{print $1}'); do
    sudo nmcli device set "$dev" managed no || true
done

if command -v ufw >/dev/null 2>&1 && sudo ufw status | grep -q '^Status: active'; then
    echo "Allowing DHCP (UDP 67) and Storage Share TCP strictly on p2p-wl in UFW..."
    sudo ufw allow in on p2p-wl to any port 67 proto udp comment 'Samsung MCF P2P DHCP' >/dev/null
    sudo ufw allow in on p2p-wl from 192.168.49.0/24 proto tcp comment 'Samsung MCF P2P Storage Share' >/dev/null
fi

echo "Done! You can now run: galaxy-storage --p2p"
