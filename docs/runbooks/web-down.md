# Client web application down

Alerts: `WebsiteDown`, `LoadBalancerBackendDown`. One server down is practised by
`make lab-lb-drill`: clients see no errors, because HAProxy retries a refused connection on
another server, and the alert arrives about two and a half minutes later.

1. From hq-mon: `curl -sv http://10.20.20.10/`. A 503 from HAProxy means no healthy backend.
2. HAProxy view: `curl -s http://10.20.20.10:8405/stats` from hq-mon, or
   `echo "show servers state" | socat stdio /run/haproxy/admin.sock` on sitea-lb.
3. On the failing backend: `systemctl status nginx`, `journalctl -u nginx -n 50`,
   `curl -s localhost/healthz`.
4. Backend healthy locally but marked down: nftables on the app server allows port 80 only from
   10.20.20.10; check `nft list ruleset` for a hand edit.
5. To take a node out for maintenance without alerts flapping:
   `echo "disable server apps/sitea-app1" | socat stdio /run/haproxy/admin.sock`.
