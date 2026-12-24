# $1 = package, $2 = its version, $3 = file for the version that failed
B=/usr/bin/opal-unifi
O=/tmp/opal-unifi.old
say() { logger -t opal-unifi "update: $1"; }
works() {
	i=0
	while [ $i -lt 30 ]; do
		sleep 2
		[ "$($B version 2>/dev/null)" = "$1" ] && wget -q -O /dev/null http://127.0.0.1:8089/ 2>/dev/null && return 0
		i=$((i + 1))
	done
	return 1
}
cp $B $O || exit 1
opkg install "$1" 2>&1 | logger -t opal-unifi
rm -f "$1" /etc/config/opal-unifi-opkg
if works "$2"; then
	say "version $2 is installed"
	rm -f $O "$3"
	exit 0
fi
say "version $2 did not start, put the old version back"
mkdir -p "${3%/*}"
echo "$2" > "$3"
/etc/init.d/opal-unifi stop
cp $O $B.new && chmod 755 $B.new && mv $B.new $B
rm -f $O
/etc/init.d/opal-unifi enable
/etc/init.d/opal-unifi start
exit 1
