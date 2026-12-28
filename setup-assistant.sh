#!/bin/sh
# For a local assistant after permission. No device inventory or patches.
set -eu
umask 077
cd "$(dirname "$0")"
fail() { printf '%s\n' "$*" >&2; exit 1; }
usage='Use ./setup-assistant.sh codex|claude [--check|--connect]'
case "${1-}" in codex|claude) client=$1 ;; *) fail "$usage" ;; esac
[ "$#" -le 2 ] || fail "$usage"
case "${2-}" in ''|--check|--connect) mode=${2-} ;; *) fail "$usage" ;; esac
[ "$(uname -sm)" = 'Darwin arm64' ] || fail 'For a real check, use a local session on an Apple Silicon Mac. The Court Timer example works in chat.'
/usr/bin/xcode-select --print-path >/dev/null 2>&1 &&
    /usr/bin/xcrun --find clang >/dev/null 2>&1 ||
    fail 'Apple command line tools are missing. Offer the Apple installer with permission, or show Court Timer.'
/usr/bin/python3 -ISB -c 'import sqlite3,sys;sys.exit(sys.version_info < (3,9))' ||
    fail 'This install needs Apple developer tools with Python 3.9 or later.'
/usr/bin/python3 -ISB assistant/install-skill.py "$client" --check
# GUI apps can have a shorter PATH than a login shell.
if ! command -v cargo >/dev/null && [ -x "$HOME/.cargo/bin/cargo" ]; then
    PATH="$HOME/.cargo/bin:$PATH"
    export PATH
fi
command -v cargo >/dev/null && cargo --version >/dev/null &&
    rustc --version >/dev/null ||
    fail 'Rust and Cargo are needed to build this version. Ask before adding them or show Court Timer.'
if ! command -v "$client" >/dev/null; then
    echo 'The client command is unavailable. A saved connection will stay pending. The demo and a separately approved check can still run here.'
fi
if [ "$mode" = --check ]; then
    echo 'Build tools found. No installation attempted. Saving a skill or connection may still require permission.'
    exit 0
fi
./install.sh </dev/null
bin="${AMIAFFECTED_MAC_PREFIX:-${CARGO_HOME:-"$HOME/.cargo"}}/bin/amiaffected-mac"
"$bin" --version
# A sandbox may allow the build but protect assistant settings, even after a
# successful preview. A blocked save must never hide the demo or trigger a scan.
echo 'The scanner is installed. The following result is simulated. No personal scan ran.'
"$bin" demo --walkthrough </dev/null
if ! /usr/bin/python3 -ISB assistant/install-skill.py "$client"; then
    echo 'Setup partly complete. The scanner works. The skill could not be saved and verified. No new connection was attempted.' >&2
    echo 'If permission was denied, ask in chat before retrying the save. Otherwise keep existing files and review the error.' >&2
    exit 2
fi
if [ "$mode" = --connect ] && command -v "$client" >/dev/null; then
    # Never replace an existing registration. Avoid displaying other server settings.
    registered=no
    if [ "$client" = codex ]; then
        # Codex add can replace an existing entry. Only add on explicit absence.
        absent=$(codex mcp get amiaffected-mac --json 2>&1 >/dev/null) || {
            if [ "$absent" = "Error: No MCP server named 'amiaffected-mac' found." ] &&
                codex mcp add amiaffected-mac -- "$bin" mcp --scope mac >/dev/null 2>&1; then
                registered=yes
            fi
        }
    else
        # Claude Code add refuses a duplicate user entry.
        if claude mcp add --transport stdio --scope user amiaffected-mac -- "$bin" mcp --scope mac >/dev/null 2>&1; then
            registered=yes
        fi
    fi
    if [ "$registered" = yes ]; then
        echo 'Saved this client’s Mac connection. Confirm the five tools in a new local chat.'
    else
        echo 'No new connection confirmed. An entry may already exist. Check it in the client before relying on it. Do not overwrite settings.'
    fi
fi
