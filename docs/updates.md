# The warning list

The 0.5.3 preview contains a catalog checked on **December 28, 2026 at 07:09 UTC**. It has 311,857 package records and 1,867 entries from CISA’s known-exploited list. The counts include rows from multiple sources. The same warning can have several entries. The check time says when the app reached the providers. Each provider may have older data.

| Package source | Bundled records |
| --- | ---: |
| npm | 237,313 |
| Python on PyPI | 32,031 |
| PHP on Packagist | 25,071 |
| Homebrew | 17,442 |

## Before each check

If an advisory disappears from a bulk OSV list, the scanner checks the individual OSV record by its public ID. An active record with the right ID and a valid, current timestamp stays in the comparison. The next refresh checks it again even when the index hasn’t changed. A confirmed withdrawal can remove it. Missing or invalid evidence leaves the old warning in place and marks the check incomplete.

Details distinguish lists that changed from lists the provider confirmed were unchanged. Records confirmed outside the index are counted in `verified_by_id`. No package list is sent.

The scanner checks the public feeds before matching versions locally. It does this for scans, targeted advisory checks, reports requested through the tool server, previewing project fixes and the opt-in daily worker. The demo always uses the bundled list. Applying or undoing a reviewed change never silently downloads a different plan.

- [OSV](https://google.github.io/osv.dev/data/) publishes change lists for npm, PyPI and Packagist. The app compares them to saved indexes and retrieves changed public records by advisory ID. The IDs come from the public feeds. They do not depend on what is on the computer.
- The [Packagist public advisory feed](https://packagist.org/apidoc#list-security-advisories) adds warnings that can arrive ahead of OSV. This is a global download. A local digest avoids rewriting unchanged entries. For PHP, the scanner combines the affected ranges for a shared warning before checking an update. A warning with an unreadable range can block a suggestion.
- [CISA’s known-exploited catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) adds context about real-world use of a flaw. Its [public data feed](https://github.com/cisagov/kev-data) cannot tell whether this person was attacked.
- The [Homebrew advisory database](https://github.com/Homebrew/advisory-database) is checked for Mac device scope and the public news view. Ordinary project checks skip that large archive.

Each online check uses the same fixed HTTPS sources for a given scope. The scanner sends no inventory, file paths or project-specific query. Public data services can see ordinary network information, including an IP address. The assistant is a separate service. Package names, versions and findings returned in chat may go to that provider.

## If the internet is down

The one-time prompt needs a connection to download the checked release. That copy starts with its bundled warning list and keeps any refresh in a temporary folder for this run only. If the feeds are unavailable after download, it can still compare with the bundled data. A previously verified local ZIP or installation also works offline with `--offline`.

An offline request uses saved data, with no feed calls. Without a connection an ordinary check tries the feeds, reports failed or partial updates and uses the last usable data. A clean install can always unpack the bundled list. A chat connection may still be required to use Codex or Claude Code.

Each changed source is validated on a private copy of the database. The app rejects malformed or older data, validates the database and replaces the saved file only after success. An invalid update cannot silently mark a failed source current. A damaged cache falls back to the verified built-in snapshot. The local file integrity check is not a publisher signature.

A foreground pass attempts up to 48 changed entries per OSV ecosystem. The daily worker attempts up to 512 per ecosystem and allows more time. Project checks share a five-second network budget. Data processing and the chat take additional time. A long gap or a large feed change can take multiple passes. Pending changes and failed sources mean newer warnings could be missing. No network call can guarantee discovery of an unpublished flaw.

The update mechanism changes advisory data only. New operating system behavior, new package formats, upstream feed changes or bugs may still require a future app release.

[Full source credits](../notices/Sources.txt)
