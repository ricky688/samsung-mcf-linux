#!/usr/bin/env bash
set -euo pipefail

# Root helper for Samsung MCF Wi-Fi Direct Group Owner (GO) mode.
# Runs a standalone wpa_supplicant (no D-Bus) on a virtual interface (p2p-wl-mcf)
# so NetworkManager neither disconnects the primary STA Wi-Fi nor tears down the GO.

STA_IFACE=""
GO_IFACE="p2p-wl"
CTRL_DIR="/run/samsung-mcf-wpa"
WPA_CONF="/run/samsung-mcf-wpa.conf"
WPA_PID="/run/samsung-mcf-wpa.pid"
WPA_LOG="/run/samsung-mcf-wpa.log"
STATE_FILE="/run/samsung-mcf-p2p.state"
DNSMASQ_PID="/run/samsung-mcf-p2p-dnsmasq.pid"
DNSMASQ_LEASES="/run/samsung-mcf-p2p-dnsmasq.leases"
GO_IP="192.168.49.1"
GO_SUBNET="192.168.49.0"

find_sta_iface() {
    for d in /sys/class/net/*; do
        [[ -d "${d}/wireless" ]] || continue
        local name
        name="$(basename "$d")"
        [[ "$name" == p2p-* ]] && continue
        echo "$name"
        return 0
    done
    return 1
}

stop_go() {
    if [[ -f "$DNSMASQ_PID" ]]; then
        local pid
        pid="$(cat "$DNSMASQ_PID" 2>/dev/null || true)"
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
        rm -f "$DNSMASQ_PID" "$DNSMASQ_LEASES"
    fi

    if [[ -f "$WPA_PID" ]]; then
        local wpid
        wpid="$(cat "$WPA_PID" 2>/dev/null || true)"
        if [[ -n "$wpid" ]] && kill -0 "$wpid" 2>/dev/null; then
            local c_iface
            c_iface="$(find_ctrl_iface)"
            wpa_cli -p "$CTRL_DIR" -i "$c_iface" P2P_GROUP_REMOVE "$GO_IFACE" >/dev/null 2>&1 || true
            kill "$wpid" 2>/dev/null || true
            sleep 0.2
            kill -9 "$wpid" 2>/dev/null || true
        fi
        rm -f "$WPA_PID"
    fi

    rm -rf "$CTRL_DIR" "$WPA_CONF" "$STATE_FILE"

    if [[ -d "/sys/class/net/${GO_IFACE}" ]]; then
        iw dev "$GO_IFACE" del >/dev/null 2>&1 || true
    fi
}

release_system_p2p_dev() {
    local sta="$1"
    local dbg="/run/samsung-mcf-p2p-debug.log"
    : >"$dbg"
    chmod 0644 "$dbg" 2>/dev/null || true

    local wdev
    for wdev in $(iw dev | awk '/wdev /{w=$2} /type P2P-device/{print w}'); do
        echo "releasing P2P-device wdev=${wdev}" >>"$dbg"
        iw wdev "$wdev" p2p stop >>"$dbg" 2>&1 || true
        iw wdev "$wdev" del >>"$dbg" 2>&1 || true
    done
    sleep 0.2
    echo "iw dev after release:" >>"$dbg"
    iw dev >>"$dbg" 2>&1 || true
}

find_ctrl_iface() {
    if [[ -S "${CTRL_DIR}/p2p-dev-${GO_IFACE}" ]]; then
        echo "p2p-dev-${GO_IFACE}"
    else
        echo "${GO_IFACE}"
    fi
}

try_start_freq() {
    local ctrl_iface="$1"
    local freq="$2"
    local out
    if [[ "$freq" =~ ^[0-9]+$ && "$freq" -gt 0 ]]; then
        out="$(wpa_cli -p "$CTRL_DIR" -i "$ctrl_iface" P2P_GROUP_ADD "freq=${freq}" 2>&1 || true)"
    else
        out="$(wpa_cli -p "$CTRL_DIR" -i "$ctrl_iface" P2P_GROUP_ADD 2>&1 || true)"
    fi
    [[ "$out" == *"OK"* ]] || return 1

    for _ in $(seq 1 25); do
        local st
        st="$(wpa_cli -p "$CTRL_DIR" -i "$GO_IFACE" status 2>/dev/null || true)"
        if printf '%s\n' "$st" | grep -q '^wpa_state=COMPLETED'; then
            return 0
        fi
        sleep 0.1
    done
    wpa_cli -p "$CTRL_DIR" -i "$ctrl_iface" P2P_GROUP_REMOVE "$GO_IFACE" >/dev/null 2>&1 || true
    return 1
}

start_go() {
    local req_freq="${1:-5200}"
    stop_go

    STA_IFACE="$(find_sta_iface)" || {
        echo '{"ok":false,"error":"no primary wireless interface found"}'
        exit 1
    }

    # Free iwlwifi's single P2P-device slot from the system wpa_supplicant
    # without touching the primary STA interface (e.g. wlp0s20f3).
    release_system_p2p_dev "$STA_IFACE"

    iw dev "$STA_IFACE" interface add "$GO_IFACE" type managed
    ip link set "$GO_IFACE" up

    mkdir -p "$CTRL_DIR"
    cat >"$WPA_CONF" <<EOF
ctrl_interface=${CTRL_DIR}
p2p_no_group_iface=1
device_name=Linux-MCF-PC
device_type=1-0050F204-1
config_methods=virtual_push_button physical_display keypad
EOF

    rm -f "$WPA_LOG"
    wpa_supplicant -B -i "$GO_IFACE" -D nl80211 -c "$WPA_CONF" -P "$WPA_PID" -f "$WPA_LOG"
    chmod 0644 "$WPA_LOG" 2>/dev/null || true

    for _ in $(seq 1 20); do
        [[ -S "${CTRL_DIR}/${GO_IFACE}" ]] && break
        sleep 0.1
    done
    if [[ ! -S "${CTRL_DIR}/${GO_IFACE}" ]]; then
        stop_go
        echo '{"ok":false,"error":"standalone wpa_supplicant control socket did not appear"}'
        exit 1
    fi
    sleep 0.2

    local ctrl_iface
    ctrl_iface="$(find_ctrl_iface)"

    local started=0
    for f in "$req_freq" 5745 2437 0; do
        if try_start_freq "$ctrl_iface" "$f"; then
            started=1
            break
        fi
    done

    if [[ "$started" -ne 1 ]]; then
        stop_go
        echo '{"ok":false,"error":"P2P_GROUP_ADD failed on standalone wpa_supplicant"}'
        exit 1
    fi

    ip addr replace "${GO_IP}/24" dev "$GO_IFACE"

    # Allow push-button WPS so the Galaxy phone joins immediately without PIN prompt.
    # Do NOT call P2P_LISTEN here — P2P_LISTEN pulls the radio off the GO operating channel.
    wpa_cli -p "$CTRL_DIR" -i "$GO_IFACE" WPS_PBC >/dev/null 2>&1 || true

    # Start a minimal DHCP-only dnsmasq bound strictly to the P2P GO interface.
    dnsmasq \
        --interface="$GO_IFACE" \
        --bind-interfaces \
        --port=0 \
        --dhcp-range=192.168.49.10,192.168.49.50,12h \
        --dhcp-leasefile="$DNSMASQ_LEASES" \
        --pid-file="$DNSMASQ_PID" \
        --no-resolv \
        --no-hosts

    local mac p2p_dev_mac ssid status_out actual_freq
    status_out="$(wpa_cli -p "$CTRL_DIR" -i "$GO_IFACE" status 2>/dev/null || true)"
    p2p_dev_mac="$(printf '%s\n' "$status_out" | awk -F= '$1=="p2p_device_address"{print toupper($2); exit}')"
    if [[ -n "$p2p_dev_mac" ]]; then
        mac="$p2p_dev_mac"
    else
        mac="$(cat "/sys/class/net/${GO_IFACE}/address" 2>/dev/null | tr '[:lower:]' '[:upper:]' || true)"
    fi
    ssid="$(printf '%s\n' "$status_out" | awk -F= '$1=="ssid"{print $2; exit}')"
    actual_freq="$(printf '%s\n' "$status_out" | awk -F= '$1=="freq"{print $2; exit}')"

    cat >"$STATE_FILE" <<EOF
sta_iface=${STA_IFACE}
go_iface=${GO_IFACE}
EOF

    printf '{"ok":true,"iface":"%s","ip":"%s","subnet":"%s","mac":"%s","ssid":"%s","freq":%s}\n' \
        "$GO_IFACE" "$GO_IP" "$GO_SUBNET" "$mac" "$ssid" "${actual_freq:-0}"
}

case "${1:-}" in
    start)
        start_go "${2:-5200}"
        ;;
    stop)
        stop_go
        echo '{"ok":true}'
        ;;
    status)
        if [[ -d "/sys/class/net/${GO_IFACE}" && -S "${CTRL_DIR}/${GO_IFACE}" ]]; then
            printf '{"ok":true,"iface":"%s","ip":"%s"}\n' "$GO_IFACE" "$GO_IP"
        else
            echo '{"ok":false}'
        fi
        ;;
    *)
        echo "usage: $0 {start [freq]|stop|status}" >&2
        exit 2
        ;;
esac
