# Updating a self-hosted Cerbere AG instance

This guide applies to installations started with the repository's Docker Compose
configuration. The Compose file runs the published container image from GHCR;
it does not build the application from the local source tree.

## Standard update (Linux, macOS, Windows PowerShell)

Run these commands from the directory containing `docker-compose.yml` and
your existing `.env` file:

```sh
# Back up PostgreSQL before upgrading (Linux/macOS)
docker compose exec -T postgres pg_dump -U agentguard agentguard > cerbere-before-upgrade.sql

# Download the currently published collector image
docker compose pull collector

# Recreate only the collector, using the Compose-managed network
docker compose up -d --no-deps --force-recreate collector

# Check startup and schema migration status
docker compose ps
docker compose logs --tail=100 collector
docker compose exec collector python -m collector.cli migrate --status
```

PowerShell backup equivalent:

```powershell
docker compose exec -T postgres pg_dump -U agentguard agentguard | Out-File -FilePath .\cerbere-before-upgrade.sql -Encoding utf8
```

The update command deliberately recreates only `collector`. PostgreSQL and Redis
are not recreated, and their named volumes are not removed. Compose attaches the
new collector to the declared `agentguard_network`; do not use a manual
`docker network connect` as a permanent fix.

Wait for the collector health status to become `healthy` before using the
dashboard. If it does not, inspect `docker compose logs --tail=100 collector`
and `docker compose ps`.

## Important: image update vs source build

The default `docker-compose.yml` sets `image: ghcr.io/christopherdikesa/cerbere-ag:latest`
(or the value of `CERBERE_IMAGE`). It has no `build:` configuration.
Consequently, `docker compose up --build` does **not** build your local checkout
into the running image. To install a published update, use `docker compose pull
collector` followed by the recreate command above.

If you intentionally build a custom image from source, follow the repository's
developer build instructions and use a Compose override that defines a
`build:` section. Do not assume a local dashboard build changes the published
GHCR image.

## If the collector cannot resolve `postgres` or `redis`

First verify that the services are on the same Compose network:

```sh
docker inspect agentguard-collector --format '{{json .NetworkSettings.Networks}}'
docker inspect agentguard-postgres --format '{{json .NetworkSettings.Networks}}'
docker inspect agentguard-redis --format '{{json .NetworkSettings.Networks}}'
```

The collector, PostgreSQL and Redis should all be attached to the same
Compose-managed network. If the collector is missing from that network, recreate
it through Compose:

```sh
docker compose up -d --no-deps --force-recreate collector
```

Do not delete containers or volumes as a first troubleshooting step. In
particular, **never run `docker compose down -v`** to update or troubleshoot:
the `-v` option deletes persistent data volumes.

## Rollback

Change `CERBERE_IMAGE` in `.env` to the previous known-good release tag, then
pull and recreate only the collector:

```sh
docker compose pull collector
docker compose up -d --no-deps --force-recreate collector
```

If the newer release already applied a database migration, restore the
pre-upgrade PostgreSQL backup before running older application code. Cerbere
does not automatically downgrade database schemas.

## TLS Compose overlay

If your installation uses `docker-compose.tls.yml`, include both Compose files
in every command above, for example:

```sh
docker compose -f docker-compose.yml -f docker-compose.tls.yml pull collector
docker compose -f docker-compose.yml -f docker-compose.tls.yml up -d --no-deps --force-recreate collector
```

Keep using the same Compose project name and file set that were used to create
the installation.
