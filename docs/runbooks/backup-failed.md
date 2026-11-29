# Backup failed or stale

Alerts: `BackupFailed`, `BackupStale`.

1. On hq-backup: `systemctl status msp-pg-backup.service` and
   `journalctl -u msp-pg-backup.service -n 50`.
2. Typical causes and checks:
   - replica down or not streaming: see [db-failover](db-failover.md);
   - tunnel down: see [site-unreachable](site-unreachable.md);
   - authentication: `/root/.pgpass` and the `backup` role's `pg_hba` entry on the replica;
   - disk full on hq-backup: see [disk-full](disk-full.md).
3. Run it by hand: `sudo systemctl start msp-pg-backup.service`; the alert clears when the next
   run succeeds.
4. Restore test into a scratch database before closing the incident:
   `createdb scratch && pg_restore -d scratch /srv/backups/sitea/<newest>.dump`.
