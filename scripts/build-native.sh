#!/bin/sh
# Paths in Rust panic messages must not identify the person who built the binary.
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
# Use Cargo's separator so that spaces in the project or home path are preserved.
sep=$(printf '\037')
flags="--remap-path-prefix=$HOME=/build/home${sep}--remap-path-prefix=$PWD=/build/amiaffected-mac"
export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS:+$CARGO_ENCODED_RUSTFLAGS$sep}$flags"
cargo build --locked --release --manifest-path rust/Cargo.toml
exe=rust/target/release/amiaffected-mac
if LC_ALL=C grep -aFq '/Users/' "$exe"; then
    echo 'Local user path found in the Rust executable. Check the build path mapping.' >&2
    exit 1
fi
codesign --verify --strict "$exe"
cp "$exe" dist/amiaffected-mac
dist/amiaffected-mac --version
