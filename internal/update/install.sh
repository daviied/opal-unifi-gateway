# $1 = package, $2 = its version, $3 = file for the version that failed,
# $4 = the version now, $5 = file that the program writes when it operates
B=/usr/bin/opal-unifi
P=/usr/lib/opal-unifi/opal-unifi
O=/etc/opal-unifi/old-program
DB=/usr/lib/opkg/status
say() { logger -t opal-unifi "update: $1"; }
works() {
	i=0
	while [ $i -lt 45 ]; do
		sleep 2
		[ "$(cat "$5" 2>/dev/null)" = "$2" ] && return 0
		# The package script can fail before it starts the service.
		[ $i = 10 ] || [ $i = 25 ] && /etc/init.d/opal-unifi start
		i=$((i + 1))
	done
	return 1
}
mkdir -p "${O%/*}"
cp $B $O && cp $P $O.bin || exit 1
# The Opal has little memory, so stop the program before the installation.
/etc/init.d/opal-unifi stop
rm -f "$5"
opkg install "$1" 2>&1 | logger -t opal-unifi
rm -f "$1" /etc/config/opal-unifi-opkg
/etc/init.d/opal-unifi enable
if works "$@"; then
	say "version $2 is installed"
	rm -f $O $O.bin "$3"
	exit 0
fi
say "version $2 did not start, put the old version back"
free | logger -t opal-unifi
echo "$2" > "$3"
/etc/init.d/opal-unifi stop
cp $O.bin $P.new && chmod 755 $P.new && mv $P.new $P
cp $O $B.new && chmod 755 $B.new && mv $B.new $B
rm -f $O $O.bin
# opkg must know the old version, or it does not install the new one again.
awk -v v="$4" '/^Package: /{p=($2=="opal-unifi")} p&&/^Version: /{$0="Version: " v} {print}' $DB > $DB.new && [ -s $DB.new ] && mv $DB.new $DB
rm -f $DB.new
/etc/init.d/opal-unifi start
exit 1
