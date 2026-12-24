#!/bin/sh
# Installs the last release on the Opal and shows what occurs:
#   curl -fsSL https://raw.githubusercontent.com/daviied/opal-unifi-gateway/main/package/install.sh | sh
BASE=${BASE:-https://github.com/daviied/opal-unifi-gateway/releases/latest/download}
B=/usr/bin/opal-unifi
D=/etc/opal-unifi/install
RUN=/var/run/opal-unifi.version
S=/etc/init.d/opal-unifi

say() { echo "== $1"; }
stop() { say "$1"; rm -rf /etc/opal-unifi/install; exit 1; }
# Waits until the service writes its version.
wait_for() {
	i=0
	while [ $i -lt 20 ]; do
		[ "$(cat $RUN 2>/dev/null)" = "$V" ] && return 0
		sleep 1
		i=$((i + 1))
	done
	return 1
}
done_ok() {
	rm -rf /etc/opal-unifi/install /etc/opal-unifi/update-failed
	say "OK: version $V operates. Open http://$(uci -q get network.lan.ipaddr):8089"
	exit 0
}

main() {
	[ -f /etc/openwrt_release ] || stop "Run this on the Opal, not on your computer."
	say "$(uname -m) $(uname -r), now installed: $($B version 2>&1)"
	free | sed -n 2p
	mkdir -p $D/new
	curl -fsSL -o $D/update.json "$BASE/update.json" || stop "The download failed. Examine the internet connection and DNS of the Opal."
	V=$(jsonfilter -i $D/update.json -e '@.version')
	F=$(jsonfilter -i $D/update.json -e '@.file')
	H=$(jsonfilter -i $D/update.json -e '@.sha256')
	[ -n "$V" ] && [ -n "$F" ] && [ -n "$H" ] || stop "The release data is not valid."
	curl -fsSL -o $D/p.ipk "$BASE/$F" || stop "The download of the package failed."
	[ "$(sha256sum $D/p.ipk | cut -d' ' -f1)" = "$H" ] || stop "The downloaded package is damaged. Try again."
	[ -f $B ] && cp $B $D/old
	say "method 1: opkg installs version $V"
	rm -f $RUN
	opkg install $D/p.ipk 2>&1
	rm -f /etc/config/opal-unifi-opkg
	wait_for && done_ok

	say "method 2: copy the program of version $V"
	tar -xzOf $D/p.ipk ./data.tar.gz | tar -xz -C $D/new || stop "The package does not open."
	[ -x $D/new$B ] || stop "The package has no program."
	$S stop
	cp $D/new$B $B.new && chmod 755 $B.new && mv $B.new $B || stop "The program could not be copied."
	mkdir -p /usr/share/opal-unifi
	cp $D/new/usr/share/opal-unifi/* /usr/share/opal-unifi/
	cp $D/new$S $S
	$S enable
	$S start
	wait_for && done_ok

	say "both methods failed. Send all of this text:"
	ls -l $B
	$B version; echo "version: exit $?"
	$S stop
	sleep 1
	$B run & P=$!
	sleep 12
	if kill -0 $P 2>/dev/null; then echo "run: operates"; kill $P; else wait $P; echo "run: exit $?"; fi
	logread | grep opal-unifi | tail -25
	dmesg | tail -15
	if [ -f $D/old ]; then
		say "put the old program back"
		cp $D/old $B.new && chmod 755 $B.new && mv $B.new $B
	fi
	$S start
	rm -rf /etc/opal-unifi/install
	exit 1
}

# The shell reads the full file before it starts, and curl uses the standard
# input, so the commands get an empty one.
main </dev/null
