# Your choices after the first check

## The first result

The [one-time check](../PROMPT.txt) needs no setup. It uses a temporary scanner, displays one card and stops. Reply **Details** in that chat to see the evidence from the same check. The scanner removes its temporary files on normal exit. Your assistant can retain the chat. Permission prompts depend on your app and computer.

The card shows the highest-priority package, what a matching warning could mean under the conditions it needs and one recommendation. Counts cover the checked project. In a project with several packages, changing one version can leave other warnings in place.

If you want the built-in edit and undo, a saved offline list or a daily check, ask your assistant to use the [setup guide](../START.md). One decision can cover setup and a review of the open project. Editing or scheduling needs its own approval.

The scanner checks every available range for the proposed package. If its public sources fail during an online check, the result uses saved evidence and withholds the edit. An explicit offline request previews against the saved list and labels its date. A lockfile or uncertain version can require manual review. A boundary for one warning alone is never enough to choose the update.

For the sample dependency, the app checks a snapshot of [published Guzzle releases](https://repo.packagist.org/p2/guzzlehttp/guzzle.json). It prefers the newest recorded patch in the first compatible minor line free of known matches. This list is frozen at build time. A future warning can rule out every saved candidate. Other packages use the known fixed boundaries and can require separate verification of release availability.

## Daily checks

Ask the assistant to preview a daily check of the same project. Its private schedule records the chosen scope and folder paths, local time and notification preference. It uses the account’s own permissions. The default is around 9 AM local time while signed in. Login, power, system policy, folder permissions and the scheduler can affect timing. Missing support leaves one-time checks available.

Only after you opt in can the assistant activate it. It should confirm the app reports both enabled and registered. The job runs the installed scanner with the fixed arguments `daily run`. It never launches a model, runs your project or edits project files. It can use the public feeds, or stay offline if you choose.

An important new match includes a high or critical warning, an entry in the known-exploited list, or a newly observed affected native load. The app remembers private comparison values and counts so the same unchanged warning need not trigger another alert. A newly incomplete check can also prompt review. Notifications are generic. System settings or a missing notification service can suppress them.

Ask the assistant to show daily status to see the last run, age, update state, counts and whether the result belongs to the current schedule. An old result or a check from another folder should never be treated as current. With permission the assistant can run a fresh review in the saved scope. To stop, ask it to disable daily checks. The app pauses the saved scope before removing its task. If removal fails, a later retry can finish cleanup.

## A fix you can undo

The scanner can preview one exact, plain version in a root `package.json`, `requirements.txt` or `composer.json`. It looks for a higher same-major version outside all matching published ranges. For a 0.x dependency it also stays on the same minor line. A proposal cannot guarantee package availability or compatibility.

The assistant should show you the package, old version, new version and exact file. A scan, a general setup approval or a notification cannot authorize that edit. Once you choose it, the scanner checks the plan again, stores the prior version and file fingerprints, changes one version and checks the result against saved data. It restores the old pin if that verification fails. You can request undo while the file still matches the approved edit. A changed file requires review so your later work is preserved.

A project version edit does not install software. Tests require your separate approval. For lockfiles, indirect dependencies, version ranges and installed copies, the assistant needs to review the normal package manager and proposed changes with you. Generated lockfiles must stay consistent. Project tooling, extra network access or a restart may be required. A scan never authorizes running untrusted project scripts.
