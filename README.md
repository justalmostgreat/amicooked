# am i cooked?

**A critical CVE just dropped. Is anything on my Mac using it?**

A read-only Rust scanner for Apple Silicon Macs. Check the tools your AI assistants can run, see which vulnerable libraries appear in running processes, and get a short list of fixes. The scanner never installs patches.

## Try Court Timer right here

**This is a sample. Nothing on your Mac was checked or changed.** You can read the whole example without Python, an assistant or a scanner.

A pretend Mac has a tool called Court Timer. One copy of Sample Library version 1.0 is loaded by the running timer. Another copy appears only in an old download cache. The example advisory applies to 1.0. A simulated update replaces the running copy with 1.1 and the timer restarts. The simulated recheck finds 1.0 only in the cache.

The timer was using the first copy, so that one came first. The cached copy matters if someone reuses it. Neither observation proves a break-in.

## Add the skill to an assistant

If you already have Codex or Claude Code, you can try the same example in chat. From the repository folder, choose one command. The [skill guide](assistant/README.md) covers switching assistants and undoing the copy.

- Codex only — `python3 assistant/install-skill.py codex`
- Claude Code only — `python3 assistant/install-skill.py claude`
- Both — `python3 assistant/install-skill.py both`

Add `--check` to preview the destination. The installer requires Python 3.9 or later. It copies four text files per assistant and leaves scanner settings alone. It does not check whether an assistant is installed.

In a new chat, try `$amicooked` in Codex or `/amicooked` in Claude Code and say **“Show the example without checking my Mac.”** The example shows why an old library in a running app deserves attention ahead of the same library in a cache. A warning alone cannot establish a break-in.

When you want to check your own Mac, choose the [scope and connection](assistant/skills/amicooked/references/connect.md) first. The instructions below request a real inventory. The built-in catalog is a December 19, 2026 snapshot and can miss newer advisories.

## Install through Codex or Claude Code

Open a fresh **local** chat on the Apple Silicon Mac you want to check. Choose an empty folder you control. Paste this message.

```text
Install https://github.com/justalmostgreat/amicooked on this Mac.
Follow the README to connect it to this assistant for future chats.
Run a read-only scan now. Tell me what’s running, what to fix
first and what you couldn’t check. Don’t patch anything.
```

Review any requests to download code, build it and save the connection. The first build needs Git, Apple's command line tools and a current [Rust toolchain](https://rustup.rs/) with Cargo. If anything is missing, the assistant should explain what to install first.

The first scan can run in this chat. Once connected, start another local chat and try **“Hey, am I cooked? Use amicooked to check my Mac.”** Type `/mcp` to check the connection. If the server is missing, restart the client and check again.

The scanner works offline after installation. The chat can receive package names, versions and findings. For a check that stays entirely on your Mac, use the [Terminal instructions](#install-in-terminal).

<details>
<summary>Setup steps for the assistant</summary>

1. Check for a native Apple Silicon environment (`uname -sm` should report `Darwin arm64`), Git, `xcrun --find clang`, Rust and Cargo. Explain any missing prerequisites. Get approval before installing extra software.
2. Review the source and installer. Use the [source install](#install-in-terminal) below in a fresh directory, or use a verified checkout of this repository. Keep unrelated projects intact. After it succeeds, use the **absolute installed command** printed by the installer. The default is `$HOME/.cargo/bin/amicooked`. The installer builds the scanner and leaves assistant settings alone.
3. With the user's request for a connection, register **only the current client** for this user. Use a trusted directory. Skip registration for a one-time check. Reuse a matching registration and avoid overwriting unrelated settings. Replace the default path below if the installer reported a custom prefix.

**Codex** · [Local MCP configuration](https://developers.openai.com/codex/mcp/)

```sh
codex mcp add amicooked -- "$HOME/.cargo/bin/amicooked" mcp --scope mac
```

**Claude Code** · [User scope](https://code.claude.com/docs/en/mcp#user-scope)

```sh
claude mcp add --transport stdio --scope user amicooked -- "$HOME/.cargo/bin/amicooked" mcp --scope mac
```

If the client command is unavailable, report that the connection is pending. For manual setup, use a local STDIO server named `amicooked`, the absolute installed command and separate arguments `mcp`, `--scope`, `mac`. A user-level registration is available across that client's projects. Choose `standard` instead of `mac` for a narrower check without process inspection.

4. Run the first check directly, even if this chat has not loaded the new tools yet.

```sh
"$HOME/.cargo/bin/amicooked" scan --scope mac --share
```

5. Report the result, catalog date and visibility limits. Distinguish an installed copy from a loaded one. If connectivity is available, verify the `scan_packages` tool separately. Keep raw paths and full JSON out of chat. Leave packages and schedules alone.

</details>

## Install in Terminal

You need macOS on Apple Silicon, Git, Apple's command line tools and a recent [Rust toolchain](https://rustup.rs/) with Cargo. Tested with Rust 1.94.1. Run this in a folder that does not already contain an `amicooked` checkout.

```sh
git clone --depth 1 https://github.com/justalmostgreat/amicooked.git && cd amicooked && ./install.sh
```

This downloads the source and locked Rust dependencies, builds the executable on your Mac and verifies the bundled offline database. It installs a link in Cargo's bin directory, normally `~/.cargo/bin`. It does not need administrator privileges, change your shell profile, connect an assistant or schedule a job. The installer leaves an existing unrelated command alone. If the command is outside your PATH, use the path printed by the installer or `./amicooked` from the checkout.

## Try the offline demo

```sh
amicooked demo --walkthrough
```

Press Return to move from the finding to a simulated recheck. Press again to exit. The scanner evaluates a real advisory against simulated installation records and a simulated running helper. It does not inventory your Mac during the demo.

```text
am i cooked?    /    SAMPLE MAC    /    OFFLINE

FIX FIRST   CVE-2026-111497   ·   CRITICAL
Playwright MCP  →  Node.js 26.12.0  →  Brotli 1.2.0
```

## Check your Mac

```sh
amicooked check CVE-2026-111497 --scope mac
amicooked scan --scope mac --kev --brief
amicooked scan --scope mac --exposure running
amicooked scan --scope mac --exposure network
amicooked scan --scope folders --folder . --depth 6
```

| Scope | Coverage |
|---|---|
| `agents` | Recognized AI client settings and MCP server references |
| `standard` | Also common npm and Python locations, npx and uv caches and global tools |
| `mac` | Also Homebrew, selected app and project environments, loaded files and listening TCP sockets |
| `folders` | Only the project roots you supply with `--folder` |

Without an explicit scope, the scanner uses the saved selection if present and defaults to standard. Use `--kev` to narrow the results to issues on [CISA's known-exploited list](https://github.com/cisagov/kev-data). Use `amicooked prompt CVE-2026-111497 --scope mac` for a fix plan to give an agent. Use `amicooked latest` to browse the bundled feed without checking local packages.

**Installed, loaded and reachable mean different things.** Seeing an affected file loaded is stronger evidence than seeing it in a cache. An active Python environment does not prove a particular module was imported. A client can process hostile data without listening on a port. A package match alone cannot establish whether your Mac was compromised.

## Privacy and limits

Scans run locally. They do not upload your inventory or run discovered commands. Mac scope examines account-visible process metadata via `lsof` and `ps`. Use `--share` for a limited live view before a screenshare. Package names, versions, counts, advisories and suggested actions remain visible. Keep full output and JSON private.

This release includes a **December 19, 2026** snapshot of OSV npm and PyPI records, Homebrew advisories and CISA IDs. No automatic updates are enabled. Check the date in the report. To install a newer release and snapshot when available, run `git pull --ff-only && ./install.sh` from the checkout. You can also use `--catalog PATH` for a compatible local snapshot.

For three specific Homebrew matches in ExifTool and Git, Mac scope also [checks what the installed build actually contains](docs/exposure.md#when-the-warning-is-about-a-component). A component may be present even if the affected feature is never used.

Coverage is limited to supported packages and locations. It excludes macOS itself, arbitrary apps, remote services, browser extensions and container contents. Some Homebrew formulas have no matching advisory data. Review unresolved versions and skipped locations. [Data sources and notices](notices/Sources.txt) · [Evidence and limitations](docs/exposure.md)

## Optional assistant connection

If you choose to connect a local MCP client, give it the absolute path to `amicooked` and the arguments `mcp --scope mac`. For a narrower scope use `mcp --scope standard`. The server supports five read-only tools over standard input and output. It refuses requests to expand the selected scope. The assistant receives summaries including public package names and versions. Your AI provider may process them remotely. For local-only use, stay in Terminal.

## Verify a build

After installing from this checkout, run the following.

```sh
cargo test --locked --manifest-path rust/Cargo.toml -- --include-ignored
./amicooked demo --walkthrough
```

The test suite reads all 286,262 package advisory records in the bundled snapshot. A record can represent one of several packages affected by a single issue.

## Performance

The Mac scan took a median **359 ms** over nine warm runs on one M5 Max. The executable used approximately 2.8 MiB on disk, with 75 MiB of advisory data. These figures exclude installation and downloads. Your results will depend on your packages and running processes.

![Median offline times for one Apple Silicon Mac](docs/comparison.png)

## Remove

Inspect the installed link with `ls -l "$(command -v amicooked)"`. Remove that link and the corresponding `lib/amicooked` directory under the same prefix. Delete the checkout if you no longer need it. If you registered an MCP client, remove that entry separately.
