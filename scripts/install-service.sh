#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_SRC="${REPO_ROOT}/target/release/mcf-cli"
BIN_DST="${HOME}/.local/bin/mcf-cli"
UNIT_SRC="${REPO_ROOT}/packaging/systemd/samsung-mcf-clipboard.service"
UNIT_DIR="${HOME}/.config/systemd/user"
UNIT_DST="${UNIT_DIR}/samsung-mcf-clipboard.service"
CFG_DIR="${HOME}/.config/samsung-mcf-linux"
ENV_SRC="${REPO_ROOT}/packaging/systemd/daemon.env.example"
ENV_DST="${CFG_DIR}/daemon.env"

if [[ ! -x "${BIN_SRC}" ]]; then
    echo "Building mcf-cli (--release)..."
    (cd "${REPO_ROOT}" && cargo build --release)
fi

mkdir -p "${HOME}/.local/bin" "${UNIT_DIR}" "${CFG_DIR}"
install -m 0755 "${BIN_SRC}" "${BIN_DST}.new"
mv -f "${BIN_DST}.new" "${BIN_DST}"
install -m 0755 "${REPO_ROOT}/scripts/galaxy-storage.sh" "${HOME}/.local/bin/galaxy-storage"
install -m 0644 "${UNIT_SRC}" "${UNIT_DST}"

if [[ ! -f "${ENV_DST}" ]]; then
    install -m 0600 "${ENV_SRC}" "${ENV_DST}"
    echo "Created ${ENV_DST} — edit MCF_BT_PEERS with your Galaxy device BT MAC."
else
    echo "Keeping existing ${ENV_DST}."
fi

systemctl --user daemon-reload
echo ""
echo "Installed:"
echo "  Binary:  ${BIN_DST}"
echo "  Service: ${UNIT_DST}"
echo "  Config:  ${ENV_DST}"
echo ""
echo "Next steps:"
echo "  1. Edit ${ENV_DST} and set your Galaxy device BT MAC (from: bluetoothctl devices Paired)"
echo "  2. Enable & start: systemctl --user enable --now samsung-mcf-clipboard.service"
echo "  3. View logs:      journalctl --user -u samsung-mcf-clipboard.service -f"
