# Site resolver not resolving

Alert: `DnsResolverDown`. Monitoring asks each site edge for a public name at the edge's LAN
address, so the alert covers the resolver, the path to it and its upstream.

1. From hq-mon, ask the edge directly: `dig @<edge LAN address> app.sitea.internal` (a local
   name) and `dig @<edge LAN address> www.example.net` (forwarded).
   - Neither answers: the edge or the tunnel is down; see
     [site-unreachable](site-unreachable.md).
   - Local names answer, forwarded ones fail (SERVFAIL): the upstream is unreachable from the
     edge. RouterOS: `/ip dns print` and `/tool ping 203.0.113.1`. OPNsense: Services, Unbound
     DNS, Query Forwarding, and the Unbound log.
2. RouterOS only: `/ip dns print` must show `allow-remote-requests: yes`, and the input chain
   must still accept port 53 from the LAN list (`/ip firewall filter print where dst-port=53`).
3. Never fix it by opening port 53 on the WAN: an edge that answers the internet is an open
   resolver used in reflection attacks. `make lab-test` checks that every edge refuses the
   internet.
