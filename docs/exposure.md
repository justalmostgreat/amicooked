# What the Mac scan can tell you

A version match answers “Is there a copy here that the advisory covers?” To decide what to fix first, the scanner also checks the installation, which processes have its files loaded, and which of those processes have listening TCP sockets. The scan is a snapshot of the current account.

## Try these checks

Use `./amiaffected-mac` for a local Rust build or `amiaffected-mac` if it is already on your PATH.

```sh
amiaffected-mac scan --scope mac --brief --no-prompt
amiaffected-mac scan --scope mac --kev --exposure running
amiaffected-mac scan --scope mac --exposure network
amiaffected-mac check CVE-2026-48710 --scope mac --offline
```

For chat, launch the local server with `amiaffected-mac mcp --scope mac`. The assistant can call `scan_packages` with `exposure` set to `running` or `network`. The owner must choose that scope before the server starts. Other scopes skip this process inspection. To change scope, update your client's launch arguments and restart the MCP connection.

## What counts as evidence

| Observation | What it supports | What still needs checking |
|---|---|---|
| Homebrew receipt or installed Python metadata | A specific package and version is present | The application may use a different copy |
| Declared dependency | An installed package or formula declares another dependency | Dependencies may be optional, shared or unused |
| Environment in use | A mapped file belongs to that exact site-packages directory, or the owning program is running | An individual Python import or bundled component may never have been used |
| Library, extension or executable loaded | The full mapped path and file number match a file in the installation | The affected function may never have run |
| Loopback listener | The same process listens on an address local to this Mac | Other local apps, forwarding services and proxies can still reach or expose it |
| Network listener | The same process listens on a wildcard or non-loopback address | Firewall rules, network routes, authentication and app features determine who can actually reach the issue |
| No TCP listener observed | No listening TCP socket appeared for that process in this snapshot | Client-side bugs, other transports, earlier activity and hidden services remain possible |

A listener on a different process never proves that a matched library is exposed. Permission failures appear as incomplete visibility. For example, a client decoding untrusted web responses can be at risk without a listener. A Python web middleware bug might require a running server that relies on a specific request property.

## How the list is ordered

1. Affected code loaded in a process comes first when CISA lists the issue as exploited or the issue is high or critical and the same process listens beyond loopback.
2. Next come other installed or configured CISA matches, serious loaded findings and network-related priority matches. The scanner uses severity, command links and runtime evidence to break ties.
3. Lower-priority matches and project declarations follow. Cache-only matches come last among affected versions. Unknown versions remain unresolved. A downloaded copy can become a risk again when a tool runs it.

The short list groups related work by owning formula or app environment where possible. Detailed results retain the individual versions. A minimum fixed release can still have other advisories. Use a current compatible release, restart affected applications and scan again. The tool makes no package changes.

## What is read

Mac scope includes standard scope and any folders you selected. It also reads the following data.

- Default Intel and Apple Silicon Homebrew Cellars. Core formula names, versions and revisions come from installation directories with a receipt. Dependencies come from direct runtime dependency entries. The scanner inventories native libraries in common lib directories and mapped keg files. It does not use a dylib filename as a package version.
- Python metadata in common app bundle layouts in `/Applications` and `~/Applications`, in Homebrew lib and libexec folders and in virtual environments under common development roots. Those roots are `~/Documents/repos`, `~/Documents/ChatGPT`, `~/Code`, `~/Projects`, `~/Developer`, `~/LRuns`, `~/.venvs`, the Poetry virtualenv cache, and the usual home Miniconda and Anaconda environment directories. Automatic searches are limited to five levels under development roots and ten levels in app bundles, with a shared 24,000-directory limit. Add `--folder` to include another project. The scanner does not search the entire disk.
- Python package names, versions, unconditional dependency declarations and installation markers. Environment markers and optional extras are excluded from inferred ownership. An extension listed in the package's own RECORD can confirm a direct load. Ordinary Python source files rarely remain mapped.
- The Mac's `lsof` utility reports user-owned mapped files and current TCP listeners. The scanner briefly examines selected Node and Python process arguments using `ps` for recognized helper labels. The process arguments and environment are never saved or included in output. The scanner never connects to a discovered app or port. It checks public feeds separately unless you choose `--offline`. Local JSON and detailed terminal output can contain machine-specific evidence. Keep them private.

This is partial coverage. Other accounts, protected processes, short-lived commands, static libraries, nonstandard installations, renamed or deleted files, and apps with embedded runtimes can escape detection. A scan after an upgrade should follow a restart of the affected tools. A TCP socket does not show whether a vulnerable operation is accessible. UDP, firewall rules, tunnels, reverse proxies and Internet access are outside this check.

## Advisory data

Version matching runs locally. The catalog uses [OSV](https://google.github.io/osv.dev/data/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [Homebrew's public advisory data](https://github.com/Homebrew/advisory-database). Homebrew advisories can cover a resource bundled inside a formula. The scanner compares numeric dotted versions and Homebrew revisions. Other version formats may remain unknown. Severity for Homebrew uses [FIRST CVSS v3 base metrics](https://www.first.org/cvss/v3.1/specification-document) when present. Formulae without matching advisory data are unassessed. A low-confidence mapping needs confirmation from the vendor.

The catalog also has an explicit [upstream Brotli decoder mapping](https://github.com/advisories/GHSA-9v8h-qqgm-4m35) when Homebrew lacks its own entry. It accounts for fixed branches 1.0.10, 1.1.1 and 1.2.1. Only a mapped decoder counts as live evidence for that issue. A formula bundling a separate copy needs its own update. Before each check the scanner tries to refresh public data. Matching always uses a local database. Read [how updates work](updates.md).

## When the warning is about a component

A Homebrew package can change what it ships while a catalog rule still covers the whole package. In Mac scope, three specific matches now get an extra read-only check for each installed copy.

- **ExifTool and certificate trust** · For [CVE-2024-39689](https://github.com/advisories/GHSA-248v-346w-9cwc), the scanner looks for the affected root in the bundled certificate store. It can also recognize a Homebrew build that omits the Mozilla::CA module.
- **ExifTool and compression** · For [CVE-2020-8927](https://nvd.nist.gov/vuln/detail/CVE-2020-8927), the scanner checks the formula, install receipts, the decoder link in the compiled module and its installed target. An old static copy may still need manual verification.
- **Git and server authentication** · For [CVE-2026-86219](https://www.cve.org/CVERecord?id=2026-86219), the scanner reads the bundled Perl module version. An affected version remains visible and still counts for severity checks. The flaw involves server authentication. Git's email tool is a client. Seeing a Git process alone cannot establish that the affected server code ran.

If the evidence is missing or inconsistent, the result stays unverified. A targeted `check` also shows copies that passed the component check. Other formula matches still rely on advisory ranges. None of these checks executes a discovered program or certifies a package's integrity.

## JSON for local tools

`stats.mac` describes visibility and the formula inventory. `exposure_summary` counts distinct processes and CISA IDs in the displayed rows. `rows[].evidence[].exposure` separates the runtime state from network evidence and lists each observed process. Read `proof` and `network` together for that same process. `fix_plan` summarizes the prioritized work. When present, `rows[].evidence[].component` gives the component name, optional version, verdict and reason. In this release, `status`, `counts`, `returned` and `fix_plan` reflect the active scan filters. The inventory totals in `stats` still describe the entire scope.
