#!/bin/sh
set -eu
case "${1-}" in
    config|pair|up|restart|stop) action=$1; shift ;;
    *) echo 'Usage: sh install-kit/install.sh {config|pair|up|restart|stop} [verified kit options]' >&2; exit 1 ;;
esac
kit_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$kit_dir/../scripts/check-install-kit.py" "$@" --compose-action "$action"
