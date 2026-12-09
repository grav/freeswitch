#!/bin/sh
set -eu
case "$(uname -s)" in
    Linux) ;;
    *) exit 77 ;;
esac
directory=$(CDPATH= cd -- "$(dirname -- "$0")/registration_refresh" && pwd)
if python3 -B "$directory/check_replacement.py"; then
    printf "%s\n" "Negative control unexpectedly passed the source model" >&2
    exit 1
fi
python3 -B -m unittest discover -s "$directory" -p test_pause_registration.py -v
if [ -z "${FREESWITCH_BIN:-}" ]; then
    FREESWITCH_BIN=$(make --no-print-directory -s -C "$directory/../.." print_registration_test_binary)
    export FREESWITCH_BIN
fi
exec python3 -B "$directory/run_native.py" "$@"
