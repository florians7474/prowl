#!/bin/sh
# Start the local Metasploit RPC daemon (bound to localhost inside the container), then
# run the engine. The engine talks to msfrpcd over RPC so an exploit session stays alive
# and the interface can open an interactive shell on it. msfrpcd takes a short while to
# load all modules after boot; the engine handles that by reporting "still starting".
set -e

MSF_RPC_PORT="${MSF_RPC_PORT:-55553}"
# A localhost-only password, generated per container run so none is baked into the image.
if [ -z "$MSF_RPC_PASS" ]; then
    MSF_RPC_PASS="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
fi
export MSF_RPC_PASS MSF_RPC_PORT

if command -v msfrpcd >/dev/null 2>&1; then
    echo "[prowl] starting msfrpcd on 127.0.0.1:${MSF_RPC_PORT}"
    msfrpcd -P "$MSF_RPC_PASS" -S -a 127.0.0.1 -p "$MSF_RPC_PORT" >/tmp/msfrpcd.log 2>&1 &
else
    echo "[prowl] msfrpcd not found; the exploitation step will report Metasploit unavailable"
fi

exec python main.py
