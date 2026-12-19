#!/bin/sh
# Start msfrpcd (only when a password is set) in the background, then run the engine.
# Metasploit lives in this same image; the engine talks to it over local RPC.
set -e

if [ -n "$MSF_RPC_PASS" ]; then
    echo "[prowl] starting msfrpcd on 127.0.0.1:${MSF_RPC_PORT:-55553}"
    msfrpcd -P "$MSF_RPC_PASS" -S -a 127.0.0.1 -p "${MSF_RPC_PORT:-55553}" &
else
    echo "[prowl] MSF_RPC_PASS not set; exploitation brick (Pounce) disabled"
fi

exec python main.py
