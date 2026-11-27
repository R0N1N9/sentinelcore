#!/usr/bin/env sh
# Start the Sentinel Core daemon and dashboard.
cd "$(dirname "$0")" && exec python3 -m sentinelcore serve "$@"
