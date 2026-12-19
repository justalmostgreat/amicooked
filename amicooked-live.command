#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ -t 1 ] && [ "${TERM:-}" != dumb ]; then printf '\033[2J\033[H'; fi
./amicooked scan --scope mac --share
if [ -t 0 ] && [ -t 1 ]; then
    printf '\nPress Return to finish.'
    IFS= read -r _ || :
fi
