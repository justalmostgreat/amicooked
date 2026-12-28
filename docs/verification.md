# Verifying a candidate

These are maintainer checks. End users can stay in chat. No command below scans your personal device or schedules a real job. The tests create private profiles and fictional projects.

## Source build

Use a Rust toolchain with the 2024 edition and a working native C compiler for bundled SQLite and TLS. The staged release used Rust 1.94.1. The lockfile is committed. The initial Cargo fetch requires dependency access. With the cache prepared, run in the repository root.

```sh
cargo fmt --manifest-path rust/Cargo.toml --check
cargo clippy --offline --locked --manifest-path rust/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --release --manifest-path rust/Cargo.toml -- --include-ignored
cargo build --offline --locked --release --manifest-path rust/Cargo.toml
```

## Black-box checks

Use Python 3.10 or newer. Substitute the verified path of an extracted release to check the exact shipping executable. For Windows use the actual .exe path and an available Python 3 command.

```sh
python3 -B tests/first_use.py rust/target/release/amiaffected
python3 -B tests/approved_edits.py rust/target/release/amiaffected
python3 -B tests/chat_cards.py rust/target/release/amiaffected
python3 -B tests/candidate_guard.py rust/target/release/amiaffected
python3 -B tests/daily_worker.py rust/target/release/amiaffected
python3 -B tests/quick.py rust/target/release/amiaffected
```

The first test checks setup, both clients' files, reinstallation, removal, blocked folders, independent guide recovery, offline demos, PHP fixtures, the five MCP tools, failed inputs and cache recovery. The second checks approved edits, stale plans, lockfiles, linked files, preservation of other bytes and undo. The chat card checks cover both assistant entry points, the old six-warning proposal, narrow edits, undo, locks, malformed files, empty folders, language coverage, denied actions and redaction. A fictional future advisory checks that newly unsafe releases and ambiguous rules can invalidate an older preview. The test runner excludes developer tools from the scanner's search path. Rust tests add simulated daily checks with an in-memory scheduler, alerts, pause, scope changes, partial updates, withdrawals and malformed responses. The Mac test also asks Apple's property-list validator to check the generated file in a temporary directory.

For the Windows task script, run the following on a PowerShell 7 test host. It replaces the account name and all scheduler commands with test data and in-memory stand-ins. It never registers a job.

```powershell
pwsh -NoProfile -NonInteractive -File tests/windows_tasks.ps1 -Source rust/src/schedule.ps1
```

## Producing assets

The binary embeds the compressed catalog and skill at compile time. The checksum in `data/SHA256SUMS` refers to the uncompressed database. Normal builds use the supplied data directly. The historical `scripts/catalog_packagist.py` migration accepts the 0.4.0 unpacked catalog plus matching public Packagist ZIP and change list. `scripts/promote-seed.py` accepts only a fully refreshed, validated public catalog from an isolated staging account. Never distribute a personal profile.

`scripts/release-evidence.py` reads a maintainer-supplied copy of the [public Guzzle p2 index](https://repo.packagist.org/p2/guzzlehttp/guzzle.json). It regenerates `data/packagist-releases.json` using stable version numbers only. The scanner never requests this package-specific URL based on project data.

Package the finished, signed executables as `BIN/<platform>/amiaffected`, adding `.exe` on Windows. The six platform names are listed in `scripts/package.py`. The supplied `notices/Third-party.txt` covers the provided lockfile and toolchain runtimes. For a changed toolchain, regenerate the notices using the locked Cargo metadata, the LLVM-MinGW runtime folder and the musl copyright file.

```sh
python3 -B scripts/package.py BIN OUT
```

This writes six ZIP files, SHA256SUMS, START.md and go.py in OUT. The script verifies the archive entries, modes and decompressed bytes. Repeat with the same already-signed inputs and tool versions to compare archive hashes. This check does not promise bit-for-bit identical compiler output across systems. Copy the final guide, checksums and launcher into the tagged source. Update the launcher SHA-256 in PROMPT.txt and README.md. If signing changes the files, update the signature description in `scripts/start.template.md` and regenerate everything.

## One-time check

Run `python3 -B tests/launcher.py OUT` on a supported system. This exercises both response modes without network access. It checks all six payloads, rejects tampering and runs the actual native scanner offline on a fictional project. The quick test above also verifies scope limits, error cards and cleanup.

For an online trial, use an empty local test folder containing only the sample `composer.json` from the README. Open a new local chat, paste PROMPT.txt exactly and time from Send until the full card is visible. Count workspace trust, chat questions and system approvals separately. Keep default protections. Reply `Details` and confirm no second scan. Compare project bytes and contents before and after. Do not infer chat latency from a scanner benchmark.

## Native launch checks

Before claiming native support, verify the downloaded files on fresh target systems with default protections, including Intel Macs and native Windows. Test both assistants with ordinary user accounts. Confirm the one-prompt release download, denial and recovery, a scoped sample scan and an approved edit, test and undo. For an explicitly authorized disposable OS account, separately confirm registration, the next scheduled run, desktop notification, suppression of a repeated alert and removal. Verify there are no surviving tasks. Mock checks alone cannot certify any desktop scheduler or publisher prompt.
