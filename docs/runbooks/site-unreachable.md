# Site unreachable

Alerts: `SiteTunnelDown`, `ScrapeTargetDown`, `RouterInterfaceDown`.

1. Scope it. One host down is a host problem; every target of a site down is the tunnel or the
   edge. Check the "Site tunnels" panel in Grafana.
2. Tunnel state on the hub:
   `/interface wireguard peers print detail where comment~"sitea"`. A `last-handshake` older
   than two minutes means no tunnel.
3. Can the hub reach the site's WAN at all? `/ping 203.0.113.6 count=3` from hq-rtr. No answer:
   ISP or site edge is down; call the client contact and the ISP.
4. WAN up, no handshake: compare keys. The peer's public key on the hub must match
   `lab/.secrets/wireguard/<site>.pub`; on OPNsense check VPN > WireGuard > Status.
5. Handshake fine, traffic not passing: check the forward chain counters
   (`/ip firewall filter print stats where chain=forward`) and the logged drops
   (`/log print where message~"fwd-drop"`).
6. After the fix, run `make lab-backup` and read the drift report; a hand edit made during the
   incident must go into the inventory or be removed.
