# Database failover and replica rebuild

Alerts: `PostgresDown`, `PostgresReplicationLag`. Practised by `make lab-drill`.

## Primary lost

1. Confirm the primary is really gone, not just unreachable from HQ: check from sitea-db2
   (`pg_isready -h 10.20.20.31`). Promoting while the old primary still takes writes splits the
   data.
2. Promote: `sudo -u postgres pg_ctlcluster 17 main promote` on sitea-db2, then
   `select pg_is_in_recovery();` must return `f`.
3. Point clients at the new primary (in this lab, nothing writes through HAProxy yet).
4. Record the time from detection to verified write; the drill report has the same fields.

## Rebuild the old primary as the new replica

1. Swap `app_db_primary` and `app_db_replica` in `ansible/inventory/lab/group_vars/all.yml`.
2. On the old primary: `sudo systemctl stop postgresql@17-main` and move its data directory
   aside.
3. `cd ansible && uv run ansible-playbook playbooks/servers.yml --limit postgres` creates the
   slot on the new primary and clones the replica.
4. Check `select status from pg_stat_wal_receiver;` returns `streaming` on the replica.
