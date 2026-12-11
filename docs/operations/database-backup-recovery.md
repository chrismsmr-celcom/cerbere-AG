# Database backup and recovery

The scheduled GitHub Actions backup job creates a PostgreSQL or SQLite backup,
encrypts it with [age](https://age-encryption.org/), and uploads only the
encrypted `.age` artifact. The workflow intentionally fails closed: it never
creates a placeholder database, silently changes database engines, or uploads
an unencrypted backup.

## Required GitHub Actions configuration

Configure these repository secrets before enabling the scheduled workflow:

- `DATABASE_URL`: production PostgreSQL connection URL when using PostgreSQL.
- `AGENTGUARD_DB_TYPE`: explicitly set to `postgres` or `sqlite`. If omitted,
  the workflow selects PostgreSQL when `DATABASE_URL` is configured and SQLite
  otherwise.
- `AGENTGUARD_DB_PATH`: required for SQLite and must point to the real database
  file on the runner. The scheduled runner is ephemeral, so SQLite backups are
  only useful when the database file is made available to that runner.
- `BACKUP_AGE_RECIPIENT`: the age public recipient, normally an `age1...`
  value generated from the recovery private key.

For PostgreSQL, set `DATABASE_URL` and preferably set
`AGENTGUARD_DB_TYPE=postgres` explicitly. Do not put the age private key in
GitHub Actions secrets used by the backup workflow.

## Generate and protect the recovery key

On a trusted machine with age installed:

```bash
age-keygen -o cerbere-backup-key.txt
```

The command prints a public recipient beginning with `age1`. Store that public
recipient as the repository secret `BACKUP_AGE_RECIPIENT`. Keep the generated
private key file offline in a secure, access-controlled location with a second
protected copy. Never commit the private key to the repository.

Anyone who obtains the private key can decrypt every backup encrypted for its
recipient. Rotate the recipient by updating the GitHub secret and securely
retaining the old private key until all backups encrypted to it have expired.

## Restore

Download the desired encrypted artifact from the GitHub Actions run, then on a
trusted recovery machine:

```bash
age --decrypt --identity cerbere-backup-key.txt --output backup.dump backup.dump.age
```

For PostgreSQL custom-format backups, restore into a newly created target
database after verifying the target and backup:

```bash
pg_restore --list backup.dump
pg_restore --no-owner --no-privileges --dbname "$RESTORE_DATABASE_URL" backup.dump
```

For SQLite, decrypt to a `.db` file and verify it before replacing any live
database:

```bash
age --decrypt --identity cerbere-backup-key.txt --output backup.db backup.db.age
sqlite3 backup.db 'PRAGMA integrity_check;'
```

Always test restores periodically. A successful upload is not proof that a
backup is recoverable. GitHub artifact retention is 30 days; this is not a
substitute for a separate, independently controlled off-site backup.


## Automated restore verification

The `Backup Restore Verification` workflow runs on relevant pull requests,
pushes to `main`, weekly, and on manual dispatch. It uses disposable local
PostgreSQL and SQLite databases; it does not read production database secrets
or upload backup artifacts.

For each engine, the workflow:

1. Creates a small database with known recovery-probe rows.
2. Runs the real backup script.
3. Generates a temporary age key pair and encrypts the backup.
4. Deletes the plaintext backup before decrypting it again.
5. Restores the decrypted PostgreSQL archive into a separate disposable
   database, or opens the restored SQLite file.
6. Verifies database integrity and exact expected records.

A successful workflow proves that the tested backup format can complete a
local encryption/decryption/restore round trip. It does not prove that
production credentials, network access, retention, or the production recovery
environment are correctly configured. Keep performing controlled recovery
drills against an isolated environment.
