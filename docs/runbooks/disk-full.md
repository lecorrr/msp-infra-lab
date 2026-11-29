# Disk space low

Alert: `DiskSpaceLow` (under 10% free for 10 minutes).

1. `df -h` and `du -xh --max-depth=1 / | sort -h | tail` on the host.
2. Usual causes: journald (`journalctl --vacuum-size=200M`), apt cache (`apt-get clean`),
   PostgreSQL WAL kept for a dead replication slot
   (`select slot_name, active, pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)) from pg_replication_slots;`).
3. A slot that is inactive because its replica is gone holds WAL forever: drop it only after
   confirming the replica will be rebuilt (`select pg_drop_replication_slot('sitea_db2');`).
4. On hq-backup, retention is `pg_backup_keep` dumps; lower it in the inventory, never by hand.
