#!/usr/bin/env bash
# Starts or stops the auth-kit server's compose stack on this repo's ports
# (project authkit-tokencheck: auth 3110, fake backend 3210, Postgres 5435).
#
#   scripts/stack.sh up   [path to a github.com/geoctrl/auth-kit-server checkout, default ../server]
#   scripts/stack.sh down [path]
set -euo pipefail

cmd="${1:?usage: stack.sh up|down [server dir]}"
server="${2:-$(dirname "$0")/../../server}"
compose=(docker compose -p authkit-tokencheck -f "$server/compose.yaml")

export AUTH_PORT="${AUTH_PORT:-3110}"
export BACKEND_PORT="${BACKEND_PORT:-3210}"
export PG_PORT="${PG_PORT:-5435}"
# Server image this repo is tested against. The default is the tag the server's compose.yaml builds
# locally; set AUTH_KIT_IMAGE=ghcr.io/geoctrl/auth-kit-server:0.1.4 to use the published image.
export AUTH_KIT_IMAGE="${AUTH_KIT_IMAGE:-auth-kit-server:0.1.4}"

case "$cmd" in
  up)
    "${compose[@]}" up -d --wait
    for _ in $(seq 1 60); do
      curl -fsS "http://localhost:$AUTH_PORT/health" >/dev/null && exit 0
      sleep 1
    done
    echo "auth service did not become healthy on :$AUTH_PORT" >&2
    exit 1
    ;;
  down)
    "${compose[@]}" down -v
    ;;
  *)
    echo "usage: stack.sh up|down [server dir]" >&2
    exit 2
    ;;
esac
