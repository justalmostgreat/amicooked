# Am I Affected?

**Which packages in my project have security warnings, and what should I do first?**

Open one local project in **Codex or Claude Code** and paste the line below. One card shows what could go wrong, what the check found and what to do first. Leave Terminal closed.

**Unsigned preview 0.5.3** · Run only if you trust the source. One temporary check, no install or edits. The chat provider can see the results. Your app may ask for permission.

```text
Am I Affected? Read https://raw.githubusercontent.com/justalmostgreat/amicooked/v0.5.3/QUICK.md with your web reader. Run its one Python command here with internet access. Unsigned preview. No install or edits. Show just the card. Keep the result for Details.
```

[Copy the same line as plain text](PROMPT.txt) · [Review the command and source](QUICK.md) · [Get a verified local copy](START.md)

Mac, Windows or Linux · npm, Python and PHP Composer · Your assistant needs web access, local commands and a trusted Python 3.9+.

Reply **Details** for the evidence behind the card. The assistant can use the same result without running another check.

## What you’ll see

Here’s a fictional shop checked against the bundled lists from December 28, 2026.

**AM I AFFECTED? · REVIEW THIS UPDATE**

| **Guzzle** | **7.4.4 → 7.19.2** · 17 warnings · 1 package |
|---|---|
| **Worst case** | With certain sign-in settings, a redirect could send login details to the wrong site. Someone there could use that account. |
| **Evidence** | Listed in `composer.json`. No proof it ran or anyone got in. |
| **My call** | I’d update before launch. Test first. The app could break. |

*Offline · saved 2026-12-28 UTC · newer warnings may be missing · No edits or installation*

**Details for nerds/agents** · Reply `Details`

<details>
<summary>Details for nerds/agents</summary>

In chat, reply **Details** to see the evidence from that same check without running it again. Here’s how to read the example.

Opening a new folder can bring up a separate trust prompt. If the app asks to run the one-time check, review the source and scope first. The prompt requests no permanent access. Leave your security settings as they are.

- The shop’s file lists one exact package version. The scanner found 17 matches for that version. A match alone can’t tell whether anyone used the affected feature.
- [CVE-2022-31090](https://github.com/guzzle/guzzle/security/advisories/GHSA-25mq-v84q-4j7r) explains the sign-in example. The scanner compares versions. It never tries the attack.
- The proposed version appeared in the recorded release list and avoided these 17 matches in the saved data. The scanner didn’t run the shop’s code or test the update. New warnings can change the recommendation.
- To reproduce the example, put only this fictional `composer.json` in an empty project. No packages need to be installed.

```json
{"name":"demo/shop","require":{"guzzlehttp/guzzle":"7.4.4","php":"^8.0"}}
```

The first prompt needs a trusted Python 3.9+ and internet. The [command](QUICK.md) checks the [launcher](go.py) against a SHA-256 checksum before running it in isolated mode. It downloads one release ZIP, checks both the ZIP and the scanner, and runs the native scanner from a private temporary folder. The temporary copy is cleaned up on normal exit. With a verified local copy, the native scanner can also work offline without Python.

The scanner checks public lists without sending the services a package list. Your chat provider can see names, versions and warnings. Mac builds have a local signature without Apple notarization. Windows builds lack a publisher signature. Checksums detect changed files but cannot prove who published them. Leave system protections on if blocked.

If a warning disappears from a public index, this version checks the individual record. Active warnings stay in the comparison. An unverified change leaves the old entry intact and marks the result incomplete.

</details>

## Want to keep it?

Ask your assistant to use the [setup guide](START.md) if you want a saved scanner, an edit you can undo or daily checks. Setup is optional. A change to one version needs your approval and a new check. Installing dependencies and running tests are separate decisions. Daily checks stay off until you choose them.

[What the app reads](docs/exposure.md) · [How updates work](docs/updates.md) · [Daily checks and fixes](docs/controls.md)

## Where it works

| System | Download | Daily checks |
| --- | --- | --- |
| macOS 15+ | Apple Silicon or Intel | The signed-in user’s launch agent |
| Windows 10/11 | x64 or ARM64 | Task Scheduler with Windows PowerShell and a limited user account |
| Linux | x86-64 or ARM64 | A running systemd user session. Desktop alerts also need notify-send |

The chat needs to be signed in and able to run local tools. The temporary launcher uses Python’s built-in archive reader. Without Python, use the [native guide](START.md) and an available archive reader. Linux on a remote server, WSL and containers see their own environment. A cloud-only chat cannot check the laptop in front of you. Use the session where the project actually lives.

For a follow-up, ask your assistant to review Am I Affected daily checks, stop them or undo the last approved edit. If a shortcut couldn’t be saved, the setup guide explains how to recover the instructions from a verified local app.

## Limits

The tool checks supported software against known warnings. It cannot certify a computer, find every vulnerable installation, detect every attack or establish that a vulnerable code path ran. Operating system updates, PHP itself, arbitrary desktop apps, remote services and unsupported package managers are outside coverage. The broader Mac check adds Homebrew and more runtime detail. Linux and Windows have limited evidence for native modules. No whole-device inspection happens in the demo.

## For maintainers

[Install paths and optional tool server](assistant/README.md) · [Build and reproduce the checks](docs/verification.md) · [Data credits](notices/Sources.txt) · [Bundled dependencies](notices/Third-party.txt)
