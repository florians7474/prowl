#!/bin/sh
# Start Prowl in development mode: live code from this checkout with auto-reload,
# so iterating needs only `git pull` (no image rebuild).
exec docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d "$@"
