# 2026-11-30 01:23:45 by RouterOS 7.23.5
# software id =
#
/interface bridge add name=br-lan vlan-filtering=yes
/interface wireguard add listen-port=51820 mtu=1420 name=wg-msp
/interface vlan add interface=br-lan name=vlan10-users vlan-id=10
/interface vlan add interface=br-lan name=vlan20-servers vlan-id=20
/interface list add name=WAN
/interface list add name=LAN
/ip pool add name=pool-users ranges=10.20.10.100-10.20.10.199
/ip dhcp-server add address-pool=pool-users interface=vlan10-users lease-time=1h name=dhcp-users
/interface bridge port add bridge=br-lan frame-types=admit-only-untagged-and-priority-tagged interface=ether3 pvid=10
/ip address add address=203.0.113.6/30 interface=ether2 network=203.0.113.4
/ip address add address=10.20.10.1/24 interface=vlan10-users network=10.20.10.0
/ip firewall filter add action=accept chain=input comment="msp: established" connection-state=established,related,untracked
/ip firewall filter add action=drop chain=input comment="msp: drop rest" log=yes log-prefix=in-drop
/ip firewall nat add action=masquerade chain=srcnat comment="msp: outbound NAT" out-interface-list=WAN
/ip route add dst-address=0.0.0.0/0 gateway=203.0.113.5
/system identity set name=sitea-rtr
