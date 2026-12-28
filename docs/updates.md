# How the warning list stays current

The scanner checks public feeds before each `scan`, `check`, `prompt` or `latest` request. The same check runs for the assistant tools `scan_packages`, `check_cve`, `fix_prompt` and `latest_cves`. The scanner always matches versions locally. It never patches your software.

## What leaves the Mac

With automatic checks on, the scanner sends HTTPS requests to public data sources. The requests are the same for two people with the same saved catalog, even if their installed software is different. Providers can see an IP address, file tags and requests for changed public warning IDs. The scanner sends no inventory, private paths or user queries to the update feeds. Assistant responses can still share package names, versions and findings with the chat provider.

- [OSV](https://google.github.io/osv.dev/data/) publishes change lists for npm and PyPI. The updater compares modification dates with the last saved list and fetches new or corrected records from Google Cloud Storage. It verifies removed IDs against OSV before retiring them.
- [Homebrew](https://github.com/Homebrew/advisory-database) publishes warning records. The scanner checks the source archive tag and parses only advisory JSON in memory. It never extracts or runs repository code.
- [CISA](https://github.com/cisagov/kev-data) publishes a list of issues attackers have used. This changes priority. It cannot tell you whether someone attacked your computer.

## Reading a result

- **Checked** means all four sources responded successfully. Their own publication processes can lag. The catalog date records the saved data, which can be older than a successful check that found no changes.
- **Partial** identifies failed feeds or changes still queued. A healthy source can advance even if another fails. To keep one scan bounded, the updater handles up to 48 changed records for each of npm and PyPI per check. Repeat `amiaffected-mac latest --limit 1` to catch up without inspecting any local software.
- **Update unavailable** means the check used saved data. This can happen without internet, when an update is already running or if the cache is unwritable. The next check retries.
- **Offline** skips the updater. Use `amiaffected-mac scan --scope mac --offline`, launch the assistant server with `mcp --scope mac --offline`, or set `offline` to true on an individual check. A call cannot override server-level offline mode. An explicit `--catalog PATH` also disables updates. The demo, assistant setup and AI tool list never poll feeds.

## How the cache works

The app includes an offline database and an embedded Python helper. Updates use Apple's Python 3.9 or later and system curl. HTTPS verification, fixed addresses, download limits, expected identifiers, record validation, timestamp checks and SQLite checks protect the import. The service downloads data only. It does not download a replacement program or install a background job. It relies on the providers’ HTTPS endpoints and has no independent release-signing service.

Validated changes go to a private copy. Failed sources roll back separately. A successful refresh replaces `~/Library/Application Support/AmIAffectedMac/catalog.sqlite` atomically. An unusable local cache falls back to the shipped database. A large changed archive can take several seconds. The scanner gives its helper at most 29 seconds before continuing with saved data. Apple developer tools are needed for automatic refresh. The offline scanner runs without the helper.

## What a finding means

Each supported affected match includes a conditional explanation. The scanner uses the known warning or a recognized impact in its summary. It uses fixed sentences, never web instructions or a guess based only on severity. When the notice is too vague it asks you to verify the impact. The JSON fields are `catalog.refresh`, `rows[].worst_case` and, for grouped Mac recommendations, `fix_plan[].worst_case`. A match cannot establish that someone broke in.
