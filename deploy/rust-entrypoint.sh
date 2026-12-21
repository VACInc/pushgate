#!/bin/sh
# The edge runs the app and the independent readiness check from one image.
set -eu

if [ "$#" -eq 0 ]; then
    exec /usr/local/bin/pushgate-server
fi
if [ "$#" -eq 7 ] && [ "$1" = uvicorn ] && [ "$2" = server.app.main:create_app ] &&
    [ "$3" = --factory ] && [ "$4" = --host ] && [ "$6" = --port ]; then
    export PUSHGATE_LISTEN="$5:$7"
    exec /usr/local/bin/pushgate-server
fi
if [ "$#" -eq 5 ] && [ "$1" = python ] && [ "$2" = /opt/readyz.py ]; then
    exec /usr/local/bin/pushgate-server --readyz-sidecar "$3" "$4" "$5"
fi
echo 'Unexpected edge service command' >&2
exit 64
