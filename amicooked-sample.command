#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec ./amicooked demo --walkthrough
