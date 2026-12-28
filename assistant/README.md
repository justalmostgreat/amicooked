# Am I Affected? for Codex and Claude Code

## Try Court Timer right here

**This is a sample. Nothing on your Mac was checked or changed.** You can read the whole example without Python, an assistant or a scanner.

A pretend Mac has a tool called Court Timer. One copy of Sample Library version 1.0 is loaded by the running timer. Another copy appears only in an old download cache. The example advisory applies to 1.0. In this fictional warning, opening a damaged scoreboard file could freeze the timer during a game. A simulated update replaces the running copy with 1.1 and the timer restarts. The simulated recheck finds 1.0 only in the cache.

The timer was using the first copy, so that one came first. The cached copy matters if someone reuses it. Neither observation proves a break-in.

## Ask about a public warning

The skill asks the assistant to explain what could realistically go wrong and when. It can also use the assistant’s own web access for a specific public warning when you request it. This lookup shares the warning ID with the public source. The separate Mac scanner checks public feeds automatically before scanning. Looking up a single warning in chat does not change its database.

Try this in a chat with web access, even without a scanner.

> Read the current public notice for CVE-2026-111497 and verify it with Node.js. Explain in one sentence what has to happen and the worst realistic outcome. Cite the source. Don’t check my Mac.

A good reply explains that the vulnerable decoder has to unpack harmful data. The program could crash, expose data in memory or run someone else’s code with its permissions. The notice alone says nothing about your Mac. [Node.js advisory](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases)

The installer leaves a different existing copy alone. You can read the skill without installing it.

## Add the skill to an assistant

If you have the ZIP, unzip it first. Open README.md as text to read the example. In Terminal, use the folder containing install-skill.py. In the repository, that folder is called `assistant`.

The installer copies four text files per assistant into your personal skills folder. It needs Python 3.9 or later. It uses no network, refuses to replace a different skill, and never runs the scanner.

| Where to add it | Run in the unzipped folder |
| --- | --- |
| Codex | `python3 install-skill.py codex` |
| Claude Code | `python3 install-skill.py claude` |
| Both | `python3 install-skill.py both` |

To check the destinations without writing anything, add `--check` to one line. You can also copy the entire `skills/amiaffected-mac` folder by hand into [Codex’s personal skills folder](https://developers.openai.com/codex/skills/) at `~/.agents/skills/`, or [Claude Code’s](https://code.claude.com/docs/en/skills) at `~/.claude/skills/`. The Claude installer respects `CLAUDE_CONFIG_DIR` when specified. Use one installation method per client.

## Try it in a chat

A successful copy verifies the files only. If you don’t have that assistant, the example above still works. Otherwise open a new local chat. In Codex use `$amiaffected-mac`. In Claude Code use `/amiaffected-mac` after a personal installation. The optional plugin layout is for local validation and plugin loading. If you load it as a plugin instead of copying the skill, Claude namespaces it as `/amiaffected-mac-assistant:amiaffected-mac`.

> Show me the example. Do not check my Mac.

You should see a fictional timer using an outdated library, a simulated update and a remaining cached copy. No actual device change or scan should be reported.

## Connect your scanner only if you want personal answers

Follow [the connection guide](skills/amiaffected-mac/references/connect.md) for the local `amiaffected-mac` scanner that comes with this release. The reviewed 0.4.0 scanner needs an Apple Silicon Mac and a local build. This package includes no native binaries, databases, background service, hooks, credentials or hidden installers. The skill alone does not grant access to a computer.

After connection, a useful first request is “Show the three most recent entries in the saved catalog. Stay offline. Don't inspect my packages.” For a check of your own software, ask explicitly and choose your scope. A local check can put package names and versions in the conversation. For results that stay out of chat, use the Terminal instructions in the guide.

The scanner ships with data from December 27, 2026. It checks the four public feeds before each vulnerability check and falls back to saved data if a feed is unavailable. Ask for an offline check to skip those requests. Check the actual date in the result, especially for new warnings. A match does not prove a break-in. A result with no matches cannot certify your whole Mac.

## Switch assistants or undo

To switch, add the skill to the other assistant first. Choosing one leaves the other copy in place. Repeating the same install leaves a matching copy alone.

To undo, move only the `amiaffected-mac` folder you added to a safe spot outside the skills folder. Open a fresh chat. Use `~/.agents/skills/` for Codex and `~/.claude/skills/` for Claude Code, or `$CLAUDE_CONFIG_DIR/skills/` if you chose a custom Claude folder. To restore the skill, move the folder back if its spot is still empty.

Each copy includes its own example and connection guide. You can put the unzipped folder away. Removing a skill leaves any separate scanner connection in place.
