# Opal for UniFi

This program makes a GL.iNet Opal (GL-SFT1200) show in UniFi as a gateway. UniFi can then control the Opal. The Opal can be its own site.

> [!WARNING]
> One real Opal uses this program now. There, the settings of the router and the Wi-Fi applied. Most tests used a virtual router with OpenWrt 18.06 (the Opal's base system) and a real UniFi OS Server 6.0.24 with Network 10.6.109. Keep the GL.iNet recovery page (U-Boot) in mind before you start.

In UniFi, the Opal shows as up to three devices:

| Device in UniFi | What it is |
| --- | --- |
| Gateway Lite (UXG Lite), or Gateway Max (optional) | The router |
| UAP-AC-Lite | The Wi-Fi. It shows only if you turn on Wi-Fi control. |
| USW Flex Mini | The two LAN ports. It shows only if you turn on LAN port control, and not with the Gateway Max. |

UniFi has no "Opal" model, so the program uses the names of similar devices.

## Install

1. Connect to the Opal: `ssh root@192.168.8.1`
2. Run this command on the Opal:
   ```sh
   curl -fsSL https://raw.githubusercontent.com/daviied/opal-unifi-gateway/main/package/install.sh | sh
   ```
   The last line must start with `== OK`. The same command installs a newer version and keeps your settings. If it fails, it shows the reason.
3. Open `http://192.168.8.1:8089`. Log in with the router password.

The package uses approximately 10 MB of flash.

## Connect to UniFi

1. In UniFi, make a new site for the Opal. One site can have only one gateway.
2. On the Opal page, type the address of the UniFi server. Click **Save**.
3. In the new site, adopt the **Gateway Lite**.
4. Look at **Set by UniFi** on the Opal page. It shows what UniFi will change.
5. Turn on **Let UniFi control this router**. Click **Save**.
6. If you want UniFi Wi-Fi, turn on **Let UniFi control the Wi-Fi**. Click **Save**. Adopt the **UAP-AC-Lite** in the same site.

7. If you want to set the LAN ports in UniFi, turn on **Let UniFi control the LAN ports**. Click **Save**. Adopt the **USW Flex Mini** in the same site.

The Opal must reach TCP port 8080 of the UniFi server. If the server is at a different location, use a VPN between the two. If you open port 8080 to the internet, permit only the address of the Opal.

At adoption, UniFi learns the LAN address and the DHCP range of the Opal. Thus the LAN address stays the same.

## LAN ports

| Port of the USW Flex Mini | On the Opal |
| --- | --- |
| 1 and 2 | The two LAN ports |
| 3 and 4 | Not used |
| 5 | The connection to the router inside the Opal. Do not change it. |

With the Gateway Max there is no Flex Mini. The ports are on the gateway:

| Port of the Gateway Max | On the Opal |
| --- | --- |
| 1 and 2 | The two LAN ports. Port 1 is the one next to the WAN port. |
| 3 | USB internet |
| 4 | Repeater |
| 5 | The WAN port |

The list of all ports in UniFi also shows a port 9. That is the access point inside the Opal.

The access point and the switch each use a second address of the LAN, so that UniFi does not warn of an address conflict. The Opal selects free addresses at the end of the LAN, for example `192.168.8.254` and `192.168.8.253`.

In the UniFi topology, the devices with a cable are on ports 1 and 2. The access point is below the gateway, and the Wi-Fi devices are below the access point. The switch of the Opal does not tell which device is on which port. If both ports are in use, the Opal learns it when you disconnect one cable for 30 seconds. Before that, the port of a device can be wrong.

The topology can show the internet traffic of each client (**Show Internet Traffic**). It needs **Traffic Identification** in UniFi. The numbers come from the connection table of the router, for IPv4.

A device that disconnects goes away in UniFi after some seconds. The exception is a device behind your own switch: its port on the Opal stays active, and UniFi keeps the device for some minutes.

The Opal reports to UniFi only as often as UniFi asks for it, each 10 to 14 seconds. It needs this, or it shows the Opal as offline. If a device connects or disconnects, the Opal reports it at once. The reports use about 40 MB of data for each day. With **Show the internet traffic faster in UniFi** on the Opal page, the Opal reports each 3 seconds while devices have traffic. If a Wi-Fi device goes away late, run `opal-unifi watch` on the Opal while you connect and disconnect it.

A port shows as active in UniFi when a cable with a device is connected. The Opal page shows the same state. To see what the switch reports while you move a cable, run `opal-unifi ports` on the Opal.

You can set the native network, the tagged networks, and turn a port off. An "off" port has no traffic, but its light can stay on. Speed, isolation and storm control are not possible.

The WAN port is not in this device and does not change. The Opal uses VLAN 2 for its WAN port, so a UniFi network with VLAN 2 operates only on Wi-Fi. To use it on the LAN ports, give it a different number in UniFi.

This function uses the switch settings of the Opal. If the program does not find them, the page shows an error and nothing changes.

## Use as a portable network

The Opal does the routing, Wi-Fi, DHCP and firewall by itself. It keeps the UniFi settings, also after a restart.

UniFi OS Server does not run on the Opal. It stays on your server or computer. While the Opal cannot reach it:

- the network continues to operate
- UniFi shows the Opal as offline
- you cannot change the UniFi settings

When the Opal reaches the server again, it goes online and gets the new changes.

For hotel or phone internet, make the repeater or USB connection on the GL.iNet page. Keep **Let UniFi change the internet connection** off. For the link to UniFi, set a VPN client (WireGuard) on the GL.iNet page. If the link stops after a change from UniFi, the app starts this VPN client again. A change then has four minutes to work, not two. With **Connection to UniFi** on the Opal page, select how the app connects to the controller: **Automatic**, **VPN client of the router** or **Internet (WAN)**. Automatic uses the VPN if a private controller address does not answer on the internet connection. This does not change the traffic of your devices.

### Gateway Lite or Gateway Max

With **Gateway in UniFi** on the Opal page, select how the Opal shows:

| Selection | Internet | LAN ports |
|---|---|---|
| **Gateway Lite with a USW Flex Mini** | One connection. Select the source on the GL.iNet page. | Ports 1 and 2 of the Flex Mini |
| **Gateway Max, one internet connection** | Port 5 always shows the connection in use: Ethernet, repeater or USB. Select the source on the GL.iNet page. | Ports 1 and 2 of the gateway |
| **Gateway Max, three internet connections** | Each source has its own port. Set the order in UniFi, see below. | Ports 1 and 2 of the gateway |

UniFi needs a new adoption to change between Gateway Lite and Gateway Max, but not between the two selections of the Gateway Max. If you go from three connections to one, delete `Repeater` and `USB` in **Settings > Internet**.

### Select the internet connection in UniFi

UniFi can set which connection the Opal uses first: Ethernet, repeater or USB. For this, the Opal shows as a Gateway Max, because UniFi permits only one internet connection for a Gateway Lite.

1. On the Opal page, set **Gateway in UniFi** to **Gateway Max, three internet connections**. Save.
2. In UniFi, remove the Gateway Lite. After about one minute, a **Gateway Max** shows. Adopt it. The networks of the site stay. If you have a **USW Flex Mini** from the Opal, remove it too, and set its port settings again on the ports 1 and 2 of the gateway.
3. Go to **Settings > Internet**. Select **Create New**, name it `Repeater`, set **Port 4**. Then make `USB` with **Port 3**. Port 5 is always Ethernet.
4. At **WAN Mode**, keep **Failover Only**. Move the rows to set the order. Apply.

- The list shows only the connections that operate now.
- If the first connection stops, the Opal uses the next one. The program for multi-WAN of the GL.iNet firmware does this. The Opal sets its order if it knows the format. If not, the page tells you to set the order on the GL.iNet page.
- The name and password of the repeater Wi-Fi stay on the GL.iNet page.
- Load balancing is not possible.
- To go back, select **Gateway Lite with a USW Flex Mini**, remove the Gateway Max and adopt the Gateway Lite and the USW Flex Mini.

`opal-unifi wan` on the Opal shows how it selects the connection. The output has no passwords or Wi-Fi names.

### Link to your home (WireGuard)

This connects the network of the Opal and your home in both directions. The two must use different addresses. Example: home `192.168.1.0/24`, Opal `192.168.25.0/24`.

At home (a UniFi gateway with a public address):

1. **Settings > VPN > VPN Server**: make a WireGuard server.
2. Add a client `Opal`. Turn on the option for the networks behind the client and add the network of the Opal, `192.168.25.0/24`. Download the configuration file.

In the site of the Opal:

1. **Settings > VPN > VPN Client**: make a WireGuard client with the file.
2. Make a static route: destination `192.168.1.0/24`, type **Interface**, interface = the VPN client.
3. To let the home connect to devices on the Opal, turn on **Let networks behind a VPN client connect to this network** on the Opal page. Without it, only the Opal side can start connections.

Devices at home see the connections with the VPN address of the Opal.

## What works

The settings are tested with a real UniFi OS Server and a simulated Opal. Items with "Not tested" need a test on a real Opal.

### Gateway

| Function | Result |
| --- | --- |
| Status, traffic, CPU, memory, internet delay, clients | Yes |
| LAN address, VLAN networks, guest networks, network isolation, internet off for a network | Yes |
| DHCP: range, lease time, gateway, DNS, domain, fixed addresses, NTP, WINS, TFTP, WPAD, own options, network boot, UniFi controller | Yes |
| DNS records: A, wildcard, CNAME, MX, TXT, SRV, a DNS server for a domain | Yes |
| Firewall rules, groups, blocked clients | Yes, IPv4 only |
| Port forwards, static routes | Yes. Routes through a WireGuard client or server too. |
| Connection timeouts, time zone, time servers, remote log | Yes |
| mDNS between networks | Yes, no package necessary |
| Dynamic DNS (dyndns, No-IP, Afraid, Namecheap, Cloudflare, own server and others) | Yes, no package necessary. Not tested with the real services. |
| UPnP | Needs `miniupnpd`. Not tested on a real Opal. |
| Smart queues | Needs `sqm-scripts`. Not tested on a real Opal. They follow the internet connection to the repeater. |
| Order of the internet connections: Ethernet, repeater, USB | Optional, off by default. Needs a new adoption. Not tested on a real Opal. |
| VPN server (WireGuard) | Needs WireGuard. Not tested on a real Opal. |
| Internet (WAN): DHCP, static, PPPoE, VLAN, DNS, MAC clone | Optional, off by default. PPPoE and VLAN are not tested live. |
| Restart from UniFi, Locate | Yes |
| VPN client (WireGuard) with traffic routes for devices, networks and addresses | Needs WireGuard. Tested with simulated tunnels, not on a real Opal. If the VPN is off, the traffic of the route stops, also if the kill switch in UniFi is off. |
| Traffic routes for domains | Only if the DNS server of the Opal has the `ipset` function (`dnsmasq-full`) |
| Encrypted DNS | Yes. If no encrypted server answers, for example at a hotel login page, the Opal uses the normal DNS servers. |
| OpenVPN, IPsec, Teleport, L2TP | No. UniFi does not send them to this model, or the Opal does not have them. Use the GL.iNet page. |
| IDS/IPS, traffic identification, country block, traffic rules, content filter | No. The Opal does not have sufficient memory or functions. |
| Speed test, guest portal, IPv6, SNMP, load balancing | No |
| Firmware update from UniFi | No. Use the GL.iNet page. |

If a setting needs a package, the Opal page shows **Install the missing packages**. The Opal downloads them from its own package list.

### Site Magic (test only)

The Opal page has the switch **Site Magic test**. It is off by default. If it is on, the Opal tells UniFi that it can do Site Magic, and records what UniFi sends. It does not make a VPN and does not change the router. To go back, turn the switch off. The recording has no keys, passwords or public addresses.

### LAN ports (switch)

| Setting | Result |
| --- | --- |
| Native VLAN, tagged VLANs, port off, names, link state, clients on each port | Yes |
| Static address | Yes |
| Speed, STP, isolation, storm control, rate limit, mirror, jumbo frames, 802.1X | No. The driver of the switch in the Opal has no setting for them. |

### Access point

These settings are tested with a simulated radio. The Wi-Fi software of the Opal can refuse some of them. If the Wi-Fi does not start, the program applies only the basic settings and tells you on the Opal page.

| Setting | Result |
| --- | --- |
| Name, password (WPA2), hidden name, VLAN, client isolation | Yes |
| Channel, channel width, transmit power | Yes. A repeater connection keeps its own channel. |
| Schedule, MAC address filter, maximum number of clients | Yes |
| Minimum signal (RSSI), "Reconnect" for a client | Yes |
| Minimum data rate, DTIM, U-APSD, group rekey | Yes |
| Fast roaming (802.11r), 802.11k, BSS transition, PMF | If the Wi-Fi software of the Opal has them |
| Multicast enhancement, proxy ARP | If the Wi-Fi software of the Opal has them |
| RADIUS login (WPA2 Enterprise) | If the Opal has the full hostapd |
| Speed limit for each client | Needs `tc` and `kmod-sched`. Not tested on a real Opal. |
| Lights on or off, Locate, static address | Yes |
| WPA3, WPA2/WPA3 | If the Wi-Fi software of the Opal has it. If not, WPA2/WPA3 networks use WPA2. Not tested on a real Opal. |
| Private pre-shared keys | Each password can have its own network (VLAN), if the Wi-Fi software of the Opal can do it. The app makes sure that the VLAN is there. If it is not, the app removes the passwords for other networks after two minutes, and the Opal page tells you. The network is WPA2. Not tested on a real Opal. |
| Band steering, Hotspot 2.0, mesh, a VLAN from RADIUS | No |

The Opal page shows each UniFi setting that the Opal cannot apply. The program does not change an unknown firewall rule into a wider one. It does not apply that rule.

## Safety

- The program saves the old settings before each change.
- After a change, the Opal must reach UniFi again in 2 minutes. If not, the old settings come back.
- If the power stops during a change, the old settings also come back.
- A repeater (Wi-Fi to internet) connection stays.
- The settings page does not open from the internet side.

## Update

Open the Opal page and look at **Updates**.

- **Check for updates** looks for the last release. If there is a newer version, click **Update to ...**.
- **Install updates automatically** does this each day. It is off by default.

Your settings stay, and the network continues to operate. If the new version does not start in two minutes, the old version comes back. The automatic update does not try that version again.

The Opal can download updates only if this repository is public.

## Stop or remove

- Turn off the control settings to get your old settings back. The Opal continues to show in UniFi.
- `opkg remove opal-unifi` gives the old settings back and removes the program.
- `opal-unifi restore` on the command line does the same without the removal.

If you removed the Opal from UniFi and it does not come back, click **Reset the UniFi link** on the Opal page.

## Build

You need Go. Run `package/build.sh 0.1.0`. The package goes to `dist/`.

To make a release, change the number in `VERSION` and push to `main`. GitHub Actions builds the package and makes the release.

## Notes

- This is not a product of Ubiquiti or GL.iNet. A UniFi update can break it. Update UniFi only after you make a backup.
- The UniFi protocol code is [unifi-emu](https://oddparts.dev/unifi-emu) (MIT license). See `THIRD_PARTY.txt`.
