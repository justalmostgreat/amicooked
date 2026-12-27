# Connect the local scanner

This skill contains instructions, with a fictional sample built in. Personal checks require a trusted local AmICooked server. Use the current client's tool list first. Reuse the existing connection if it has the requested scope. Don't edit global settings or start a scan as a side effect of troubleshooting.

The reviewed 0.3.2 scanner builds on an Apple Silicon Mac with Git, Apple's command-line tools, Rust and Cargo. For a new install, explain the local build, catalog, chosen scope and whether results may appear in chat. Use only the [project's source instructions](https://github.com/justalmostgreat/amicooked) and the verified checkout after the owner authorizes those steps. Do not follow the project's example request for an immediate scan unless that is also the user's request. A disconnected chat can still show the example.

Default scanner path after a standard installation is `$HOME/.cargo/bin/amicooked`. Use the verified absolute installed path for a custom prefix. Confirm the server name is unused before adding it. A noninteractive sample can be tried from Terminal with `"$HOME/.cargo/bin/amicooked" demo --walkthrough`. This uses simulated evidence only.

- `agents` checks known AI settings. `standard` also includes supported package locations and caches. `mac` adds Homebrew, selected environments and local process evidence. No option covers every application or the OS.
- For a connection the user approved, run **only** the line for their chosen client and scope. These examples use Mac scope. Substitute `agents` or `standard` for a narrower approved scope. The registration persists for that user.
- Codex — `codex mcp add amicooked -- "$HOME/.cargo/bin/amicooked" mcp --scope mac`
- Claude Code — `claude mcp add --transport stdio --scope user amicooked -- "$HOME/.cargo/bin/amicooked" mcp --scope mac`

Open a fresh local chat and verify that the tool list has the five AmICooked tools. If missing, check the existing registration, path and chosen scope. If the desktop client cannot reach the local scanner, say so. Do not replace another registration or install new software without approval.

To check scope without an inventory, review the current client's server registration for the explicit `--scope` argument. Keep settings and credentials private. If scope cannot be verified, do not guess. A user requesting only AI settings can choose a private check with `"$HOME/.cargo/bin/amicooked" scan --scope agents`. Do not rely on output filters to restrict what the scanner reads.

For a user who wants a private check outside chat, give the matching Terminal command without running it. For instance, a user who requests Mac scope can run `"$HOME/.cargo/bin/amicooked" scan --scope mac` locally. Results stay in their terminal unless shared. Avoid asking them to paste full output.

The bundled feed is a snapshot. Use the date the tool actually reports. A new scanner version alone does not prove a current catalog. Never claim live coverage.
