# What can you tell from a match?

| The scanner saw | What that means | What it cannot establish |
| --- | --- | --- |
| A version written in a project file | The project specifies that version | Whether anyone installed it |
| A resolved entry in a lockfile | A package manager selected that version | Whether the running app uses it |
| Installed metadata | A copy appears to be present | Whether any of its code ran |
| An old cache entry | A tool kept a copy | Whether the tool will reuse it |
| A visible native module loaded by a process | There is stronger evidence of active use | Whether the affected feature ran or someone exploited it |

A warning can describe a serious outcome even when the vulnerable feature is never used. An empty folder, skipped file or version range is a reason to check coverage. It cannot establish that the project is clear.

## Start with one project

The assistant defaults to the chosen folder. It reads recognized project metadata, supported tool configuration files and local installed package metadata. It skips common build, hidden and dependency trees except specific known paths. A typical check descends up to eight directory levels. It skips linked or unreadable files, sets size and count limits, and reports coverage issues where detected. Avoid broad folders such as a home directory. It does not invoke a package manager, install dependencies, load PHP code or run project scripts.

| Ecosystem | Evidence the app can read |
| --- | --- |
| PHP Composer | `composer.lock` including development packages, `composer.json` if the lock is absent, and version 1 or 2 `vendor/composer/installed.json` |
| JavaScript | npm package manifests, `package-lock.json`, npm shrinkwrap and installed `node_modules` metadata |
| Python | Supported requirements and pyproject entries, uv, Poetry and Pipenv locks, and installed Python package metadata in recognized environments |

A range like `^7.4` does not specify the exact installed version. Unresolved branches and unsupported constraints stay unverified. PHP itself and system extensions are outside this package check. Yarn, pnpm and Bun lockfiles are not parsed.

The scanner checks recognized tool settings to identify packages. Settings may contain sensitive data. The direct local JSON report can contain paths or labels. For an approved chat use the limited share view. Avoid posting raw JSON publicly.

## Optional broader access

- **Standard** adds supported assistant settings, common package locations and tool caches for the current account. The user has to select that broader scope.
- **Device on Windows and Linux** adds limited evidence from native modules in supported npm and Python installs. The scanner checks visible module filenames owned by the current account. It may miss protected processes, renamed files or short-lived activity. It does not check listening sockets, Windows Update, Linux distribution packages, PHP script usage or every application.
- **Device on Mac** adds the default Homebrew locations, selected common project and Python application paths, visible file mappings and TCP listeners. A listening port on the same process is a reason to look closer. It cannot prove public internet access. Other processes, container contents, protected folders and static libraries may be missing.

The app uses access granted to the local session. It never asks for administrator rights. A host app, OS or company policy can block access. Daily jobs can have different permissions from the assistant. Keep a one-time check available and report skipped coverage.

## Limits of a version match

The app compares local metadata to records in the [warning list](updates.md). Some package names have no records. A few Mac package checks also consider evidence about a specific bundled component. Missing evidence can leave a result unresolved. Check the owning app, the precise version and the warning's conditions before choosing a fix. Never infer a compromised computer, a stolen password or a data breach from an advisory match.
