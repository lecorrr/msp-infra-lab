# Onboarding a new client site

1. Pick the next /16 (10.40.0.0/16) and tunnel address (10.255.0.4).
2. `group_vars/all.yml`: add the edge to `msp_wireguard.members`, and the site to `msp_sites`
   with its `domain` (`<site>.internal`). Name its servers `<site>-<name>`: that is how they get
   their DNS records.
3. Add the edge to the `routeros` or `opnsense` group with its `host_vars` (WAN, VLANs or LAN).
4. Add the servers with their `linux_interfaces`; add policy checks to
   `tests/network/matrix.yml`, including deny checks towards every other client and a check
   that the internet cannot use the new edge as a resolver.
5. `make check`, then run the playbooks. The hub learns the new peer and route on the same run.
6. Run `make lab-monitoring`: the new edge's tunnel and DNS probes must be up. Then run
   `make lab-backup` to version its router configuration.
