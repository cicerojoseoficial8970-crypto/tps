#!/data/data/com.termux/files/usr/bin/sh
# Launcher do TPS sem instalacao (python -m tps).
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PYTHONPATH="$DIR${PYTHONPATH:+:$PYTHONPATH}" exec python -m tps "$@"
