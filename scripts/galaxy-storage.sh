#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/samsung-mcf-linux/daemon.env"
if [[ -f "$ENV_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$ENV_FILE"
fi

MCF_BIN="${MCF_BIN:-$HOME/.local/bin/mcf-cli}"
if [[ ! -x "$MCF_BIN" ]]; then
    MCF_BIN="$(command -v mcf-cli || true)"
fi
if [[ -z "${MCF_BIN:-}" || ! -x "$MCF_BIN" ]]; then
    echo "Error: mcf-cli not found in ~/.local/bin or PATH." >&2
    exit 1
fi

# Pick default BT MAC from MCF_STORAGE_PEER or first --bt-peer in MCF_BT_PEERS.
PEER_MAC="${MCF_STORAGE_PEER:-}"
if [[ -z "$PEER_MAC" && -n "${MCF_BT_PEERS:-}" ]]; then
    PEER_MAC="$(printf '%s\n' "$MCF_BT_PEERS" | grep -oE '([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}' | head -n 1 || true)"
fi

TCP_PORT="${MCF_STORAGE_TCP_PORT:-1764}"
SUBCMD="storage-mount"
EXTRA_ARGS=()

for arg in "$@"; do
    case "$arg" in
        status)
            SUBCMD="storage-status"
            ;;
        mount)
            SUBCMD="storage-mount"
            ;;
        -h|--help)
            cat <<'EOF'
Usage: galaxy-storage [mount|status] [BT_MAC] [extra mcf-cli flags...]

Examples:
  galaxy-storage                     # Mount default Galaxy device (from daemon.env)
  galaxy-storage --p2p               # Force Wi-Fi Direct / P2P (AP-isolated Wi-Fi)
  galaxy-storage status              # Query ksmbd status without mounting
  galaxy-storage AA:BB:CC:DD:EE:FF   # Mount a specific Galaxy phone/tablet
EOF
            exit 0
            ;;
        *)
            if [[ "$arg" =~ ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$ ]]; then
                PEER_MAC="$arg"
            else
                EXTRA_ARGS+=("$arg")
            fi
            ;;
    esac
done

if [[ -z "$PEER_MAC" ]]; then
    echo "Error: no Galaxy BT MAC found. Pass it as an argument or set MCF_BT_PEERS in $ENV_FILE." >&2
    exit 1
fi

exec "$MCF_BIN" "$SUBCMD" --bt-peer "$PEER_MAC" --tcp-port "$TCP_PORT" "${EXTRA_ARGS[@]}"
