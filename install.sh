#!/bin/sh
# Source install for the current account. Build tools and Git come from your PATH.
set -eu
umask 077
cd "$(dirname "$0")"
root=$(pwd -P)
fail() { printf '%s\n' "$*" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || fail 'This beta requires an Apple Silicon Mac and a native arm64 Terminal.'
command -v cargo >/dev/null || fail 'Install the Rust toolchain from https://rustup.rs and try again.'
/usr/bin/xcrun --find clang >/dev/null || fail 'Install the macOS command line tools with xcode-select --install.'
/usr/bin/python3 -ISB -c 'import sys, sqlite3; sys.exit(sys.version_info < (3,9))' || fail 'Automatic refresh needs Apple developer tools with Python 3.9 or later.'
prefix=${AMIAFFECTED_MAC_PREFIX:-${CARGO_HOME:-"$HOME/.cargo"}}
case "$prefix" in /*) ;; *) fail 'Use an absolute installation prefix.' ;; esac
bin="$prefix/bin/amiaffected-mac"
releases="$prefix/lib/amiaffected-mac"
check_target() {
    if [ -L "$bin" ]; then
        case "$(readlink "$bin")" in
            "$releases"/build.*/amiaffected-mac) ;;
            *) fail "A different command already exists at $bin. Choose another AMIAFFECTED_MAC_PREFIX." ;;
        esac
    elif [ -e "$bin" ]; then
        fail "Existing file left unchanged at $bin. Choose another AMIAFFECTED_MAC_PREFIX."
    fi
}
check_target
export CARGO_TARGET_DIR="$root/rust/target"
echo 'Am I Affected?    /    Building the Rust scanner locally'
./scripts/build-native.sh
echo 'Verifying the bundled advisory database…'
temp=$(mktemp -d "$root/dist/.catalog.XXXXXXXX")
trap 'rm -f "$temp/amiaffected-mac.sqlite" "$temp/amiaffected-mac-link"; rmdir "$temp" 2>/dev/null || true' EXIT
/usr/bin/gzip -dc data/amiaffected-mac.sqlite.gz > "$temp/amiaffected-mac.sqlite"
(cd "$temp" && /usr/bin/shasum -a 256 -c "$root/data/SHA256SUMS")
./dist/amiaffected-mac --catalog "$temp/amiaffected-mac.sqlite" demo --walkthrough >/dev/null
mv -f "$temp/amiaffected-mac.sqlite" dist/amiaffected-mac.sqlite
mkdir -p "$releases" "$prefix/bin"
if [ -L "$bin" ] && [ -f "$bin" ] && cmp -s dist/amiaffected-mac "$bin" &&
    cmp -s dist/amiaffected-mac.sqlite "$(dirname "$(readlink "$bin")")/amiaffected-mac.sqlite"; then
    "$bin" demo --walkthrough >/dev/null
    echo "Already current at $bin"
    exit 0
fi
build=$(mktemp -d "$releases/build.XXXXXXXX")
cp dist/amiaffected-mac dist/amiaffected-mac.sqlite "$build/"
"$build/amiaffected-mac" demo --walkthrough >/dev/null
check_target
ln -s "$build/amiaffected-mac" "$temp/amiaffected-mac-link"
mv -f "$temp/amiaffected-mac-link" "$bin"
"$bin" demo --walkthrough >/dev/null
echo "Installed $bin"
case ":$PATH:" in
    *":$prefix/bin:"*) echo 'Try  amiaffected-mac demo --walkthrough' ;;
    *) printf 'Try  "%s" demo --walkthrough\n' "$bin" ;;
esac
echo 'Your packages and assistant settings were left alone.'
