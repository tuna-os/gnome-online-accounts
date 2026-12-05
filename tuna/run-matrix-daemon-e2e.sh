#!/usr/bin/bash
# Runs matrix-daemon-e2e.py inside a private session bus with an unlocked
# gnome-keyring, as a container entry point:
#
#   podman run --rm --network host -v "$PWD:/src" -v "$BUILD:/b" -w /src \
#     -e GOA_MATRIX_TEST_SERVER=http://127.0.0.1:18008 \
#     -e GOA_MATRIX_TEST_USER=alice -e GOA_MATRIX_TEST_PASSWORD=... \
#     <image with the GOA build deps, gnome-keyring and dbus-daemon> \
#     tuna/run-matrix-daemon-e2e.sh
#
# Point it only at a throwaway homeserver: it signs in and revokes devices.
set -euo pipefail
export HOME=$(mktemp -d) XDG_CONFIG_HOME XDG_DATA_HOME XDG_RUNTIME_DIR
XDG_CONFIG_HOME=$HOME/.config XDG_DATA_HOME=$HOME/.local/share XDG_RUNTIME_DIR=$HOME/run
mkdir -p "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR"
chmod 0700 "$XDG_RUNTIME_DIR"
exec dbus-run-session -- bash -c '
  eval "$(printf "e2e" | gnome-keyring-daemon --unlock --components=secrets)"
  export GNOME_KEYRING_CONTROL
  python3 tuna/matrix-daemon-e2e.py
  status=$?
  [ $status -eq 0 ] || { echo "--- goa-daemon log"; tail -40 /tmp/goa-daemon.log; }
  exit $status'
