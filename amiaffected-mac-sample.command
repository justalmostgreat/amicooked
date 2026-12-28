#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec ./amiaffected-mac demo --walkthrough
