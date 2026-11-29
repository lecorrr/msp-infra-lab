# Onboarding a new client site

1. Pick the next /16 (10.40.0.0/16) and tunnel address (10.255.0.4).
2. `group_vars/all.yml`: add the edge to `msp_wireguard.members` and `msp_sites`.
3. Add the edge to the `routeros` or `opnsense` group with its `host_vars` (WAN, VLANs or LAN).
4. Add the servers with their `linux_interfaces`; add policy checks to
   `tests/network/matrix.yml`, including deny checks towards every other client.
5. `make check`, then run the playbooks. The hub learns the new peer and route on the same run.
6. Confirm the new site's tunnel probe in Grafana and run `make lab-backup` to version its
   router configuration.
