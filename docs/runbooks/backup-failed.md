# Backup failed, stale or not restorable

Alerts: `BackupFailed`, `BackupStale`, `RestoreTestFailed`, `RestoreTestStale`.

## Backup failed or stale

1. On hq-backup: `systemctl status msp-pg-backup.service` and
   `journalctl -u msp-pg-backup.service -n 50`.
2. Typical causes and checks:
   - replica down or not streaming: see [db-failover](db-failover.md);
   - tunnel down: see [site-unreachable](site-unreachable.md);
   - authentication: `/root/.pgpass` and the `backup` role's `pg_hba` entry on the replica;
   - disk full on hq-backup: see [disk-full](disk-full.md).
3. Run it by hand: `sudo systemctl start msp-pg-backup.service`; the alert clears when the next
   run succeeds.
4. Prove the new backup restores before closing the incident (next section, step 3).

## Restore test failed or stale

The weekly `msp-pg-restore-test` restores the newest dump into a throwaway PostgreSQL server
on hq-backup and records what came back in `/var/lib/msp-pg-backup/restore-test.json`.

1. `journalctl -u msp-pg-restore-test.service -n 50`: a `pg_restore` error means the dump is
   damaged or incomplete; take a new backup (above) and test that one.
2. "no dump to restore": backups stopped; see the section above.
3. Run it by hand: `sudo systemctl start msp-pg-restore-test.service`, then read the report.
   From the control node, `make lab-restore` does both and compares every table with the source.
4. Roles and grants are not in the dump: they are code in the `postgresql` role, so a rebuild
   runs the playbook first and restores the data into it.
