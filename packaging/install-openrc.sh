#!/bin/sh
set -eu

PREFIX=${1:-/}
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

install -d -m 755 "$PREFIX/etc/init.d"
install -m 755 "$SCRIPT_DIR/usque-supervisor.openrc" "$PREFIX/etc/init.d/usque-supervisor"
install -m 755 "$SCRIPT_DIR/usque-gateway-alias.openrc" "$PREFIX/etc/init.d/usque-gateway"

SERVICES="mesh-ingress masque telemetry dex wireguard openvpn gateway-tun proxy-ingress dns web-gui"
for service in $SERVICES; do
    case "$service" in
        masque)
            dependencies="    after usque-mesh-ingress\n    use usque-mesh-ingress"
            ;;
        telemetry|dex)
            dependencies="    after usque-masque\n    use usque-masque"
            ;;
        gateway-tun|proxy-ingress)
            dependencies="    after usque-masque usque-wireguard usque-openvpn\n    use usque-masque usque-wireguard usque-openvpn"
            ;;
        web-gui)
            dependencies="    after usque-proxy-ingress usque-dns\n    use usque-proxy-ingress usque-dns"
            ;;
        *)
            dependencies=""
            ;;
    esac
    sed -e "s|@SERVICE@|$service|g" -e "s|@DEPENDENCIES@|$dependencies|g" \
        "$SCRIPT_DIR/openrc-service.sh" > "$PREFIX/etc/init.d/usque-$service"
    chmod 755 "$PREFIX/etc/init.d/usque-$service"
done

if [ "${INSTALL_RUNLEVEL:-1}" = "1" ] && command -v rc-update >/dev/null 2>&1; then
    rc-update add usque-supervisor default
    for service in $SERVICES; do
        rc-update add "usque-$service" default
    done
fi
