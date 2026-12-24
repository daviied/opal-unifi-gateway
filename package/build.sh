#!/bin/sh
# Builds dist/opal-unifi_<version>.ipk for the Opal (little-endian MIPS).
set -eu
cd "$(dirname "$0")/.."
V=${1:-$(cat VERSION)}
ARCH=${GOARCH:-mipsle}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/data/usr/bin" "$W/data/usr/lib/opal-unifi" "$W/data/etc/init.d" "$W/data/etc/config" "$W/data/usr/share/opal-unifi" "$W/control" dist
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH GOMIPS=softfloat go build -trimpath -ldflags "-s -w -X main.version=$V${UPDATE_URL:+ -X main.updateURL=$UPDATE_URL}" -o "$W/data/usr/lib/opal-unifi/opal-unifi" ./cmd/opal-unifi
# The update code of older versions asks for the version in a place where the
# program crashes on the Opal. This script answers without the program.
cat > "$W/data/usr/bin/opal-unifi" <<C
#!/bin/sh
[ "\$1" = version ] && { echo "$V"; exit 0; }
exec /usr/lib/opal-unifi/opal-unifi "\$@"
C
chmod 755 "$W/data/usr/bin/opal-unifi"
install -m755 package/files/opal-unifi.init "$W/data/etc/init.d/opal-unifi"
install -m600 package/files/opal-unifi.config "$W/data/etc/config/opal-unifi"
install -m755 package/files/firewall.sh "$W/data/usr/share/opal-unifi/firewall.sh"
install -m644 THIRD_PARTY.txt "$W/data/usr/share/opal-unifi/THIRD_PARTY.txt"
# "all", because GL.iNet uses its own architecture name for the Opal.
cat > "$W/control/control" <<C
Package: opal-unifi
Version: $V
Architecture: all
Maintainer: opal-unifi
Section: net
Priority: optional
Installed-Size: $(du -sk "$W/data" | cut -f1)
Description: Shows and controls a GL.iNet Opal in UniFi as a gateway
C
echo /etc/config/opal-unifi > "$W/control/conffiles"
cat > "$W/control/postinst" <<'C'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
# Do not run the program here. On the Opal it crashes in this script when an
# update starts it, but it operates as a service.
case "$(uname -m)" in
	@MACHINE@) ;;
	*) echo "This package is only for the GL.iNet Opal."; exit 1 ;;
esac
/etc/init.d/opal-unifi enable
/etc/init.d/opal-unifi restart
echo "Open http://$(uci -q get network.lan.ipaddr):8089"
exit 0
C
cat > "$W/control/prerm" <<'C'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
/etc/init.d/opal-unifi stop
/etc/init.d/opal-unifi disable
# The program can be in the middle of a change. Wait until it stops.
i=0
while ps w | grep -q "[o]pal-unifi run" && [ $i -lt 15 ]; do sleep 1; i=$((i + 1)); done
# An upgrade keeps the settings. A removal puts the old settings back.
[ "$1" = upgrade ] || [ "$PKG_UPGRADE" = 1 ] || /usr/bin/opal-unifi restore || echo "The old settings did not come back. Run: opal-unifi restore"
exit 0
C
case $ARCH in mips*) M='mips*' ;; *) M='*' ;; esac
sed -i "s/@MACHINE@/$M/" "$W/control/postinst"
chmod 755 "$W/control/postinst" "$W/control/prerm"
echo 2.0 > "$W/debian-binary"
T="tar --numeric-owner --owner=0 --group=0 --sort=name --mtime=@${SOURCE_DATE_EPOCH:-0} -C"
$T "$W/control" -czf "$W/control.tar.gz" .
$T "$W/data" -czf "$W/data.tar.gz" .
OUT="dist/opal-unifi_$V${2:-}.ipk"
$T "$W" -czf "$OUT" ./debian-binary ./control.tar.gz ./data.tar.gz
# The automatic update reads this file from the last release.
printf '{"version":"%s","file":"%s","sha256":"%s"}\n' "$V" "${OUT#dist/}" "$(sha256sum "$OUT" | cut -d' ' -f1)" > "dist/update${2:-}.json"
ls -l "$OUT"
