#!/usr/bin/env bash
# Laptop side: read the endpoint of a running serve_victim job, store its API key in .env
# (ESH_OPEN_KEY) and hold an SSH tunnel localhost:18000 -> <node>:<port>. Keep it running
# while `run_eval --victim open` runs.
#
#   GAIVI_USER=<user> bash scripts/gaivi/tunnel.sh <jobid>
set -euo pipefail
JOB=${1:?usage: tunnel.sh <slurm job id>}
HOST=${GAIVI_HOST:-gaivi.cse.usf.edu}
GU=${GAIVI_USER:-$USER}
LPORT=${ESH_OPEN_PORT:-18000}
SSH=${SSH:-ssh}
cd "$(dirname "$0")/../.."

read -r NODE PORT KEY < <($SSH -o BatchMode=yes "$GU@$HOST" \
  'cat /data/${USER%%@*}/esh/logs/endpoint_'"$JOB" 2>/dev/null)
[ -n "${KEY:-}" ] || { echo "no endpoint file for job $JOB yet"; exit 1; }

umask 077
{ grep -v '^ESH_OPEN_KEY=' .env || true; echo "ESH_OPEN_KEY=$KEY"; } > .env.tmp
mv .env.tmp .env
echo "[tunnel] localhost:$LPORT -> $NODE:$PORT (key stored in .env)"
exec $SSH -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 \
  -N -L "$LPORT:$NODE:$PORT" "$GU@$HOST"
